const invoke = (command, args = {}) =>
  window.__TAURI__.core.invoke(command, args);
const mode = new URLSearchParams(location.search).get("mode") || "main";
const app = document.querySelector("#app");
const escapeHtml = (value) =>
  String(value ?? "").replace(/[&<>"']/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  })[character]);
const brandLogo = (size = 28) =>
  `<img class="brand-logo" src="logo.png" alt="Neosco Launcher logo" width="${size}" height="${size}">`;

const phaseLabels = {
  ready: ["Ready", "ok"],
  "service-stopped": ["Service offline", "warn"],
  "service-mismatch": ["Different versions", "warn"],
  "service-unreachable": ["Console offline", "warn"],
  "package-mismatch": ["Package update required", "warn"],
  blocked: ["Admin access blocked", "bad"],
  unavailable: ["Engine unavailable", "warn"],
  failed: ["Startup failed", "bad"],
};

function phaseBadge(phase) {
  const [label, kind] = phaseLabels[phase] || [phase || "Unknown", ""];
  return `<span class="badge ${kind}">${escapeHtml(label)}</span>`;
}

function errorText(error) {
  return typeof error === "string" ? error : error?.message || String(error);
}

function renderLoading(title, message) {
  app.innerHTML = `<section class="card">
    <div class="brand-title">${brandLogo(32)}<h1>${escapeHtml(title)}</h1></div>
    <p role="status" aria-busy="true">${escapeHtml(message)}</p>
  </section>`;
}

function renderError(message) {
  app.innerHTML = `<section class="card">
    <div class="brand-title">${brandLogo(32)}<h1>Neosco Launcher Desktop</h1></div>
    <div class="banner error" role="alert">${escapeHtml(message)}</div>
    <div class="actions"><button type="button" id="retry-error">Retry</button></div>
  </section>`;
  document.querySelector("#retry-error").addEventListener("click", () => location.reload());
}

function actionErrorPanel(message) {
  return message
    ? `<div class="banner error" role="alert">${escapeHtml(message)}</div>`
    : "";
}

function logsBlock(state) {
  return `<h3>Engine logs</h3>
    <div class="grid">
      <div class="stat"><strong>Engine output log</strong><span><code>${escapeHtml(state.engineLog)}</code></span></div>
      <div class="stat"><strong>Launcher log</strong><span><code>${escapeHtml(state.launcherLog)}</code></span></div>
      <div class="stat"><strong>Desktop log</strong><span><code>${escapeHtml(state.desktopLog)}</code></span></div>
    </div>
    ${state.logTail ? `<pre aria-label="Recent engine log">${escapeHtml(state.logTail)}</pre>` : ""}`;
}

async function openLogs(feedbackEl) {
  try {
    await invoke("desktop_open_logs");
  } catch (error) {
    if (feedbackEl) {
      feedbackEl.innerHTML = actionErrorPanel(errorText(error));
    }
  }
}

function renderSetup(state) {
  app.innerHTML = `<section class="card">
    <div class="row"><div class="brand-title">${brandLogo(28)}<h1>First-run setup</h1></div><span class="spacer"></span>${phaseBadge("ready")}</div>
    <p>The bundled engine is running, but no administrator account exists yet.
    Keep the setup code private and enter it on the setup form in the launcher window.</p>
    <h2>Setup code</h2>
    ${state.setupCode ? `<code class="token secret" id="setup-code">${escapeHtml(state.setupCode)}</code>` : `<div class="banner warn">Setup code unavailable; open the engine log below.</div>`}
    <div class="actions">
      <button type="button" id="copy-code" ${state.setupCode ? "" : "disabled"}>Copy setup code</button>
      <button type="button" class="primary" id="continue-setup">Copy code and continue</button>
      <button type="button" id="setup-logs">Open log folder</button>
    </div>
    <div id="setup-feedback"></div>
    ${logsBlock(state)}
  </section>`;
  const feedback = document.querySelector("#setup-feedback");
  document.querySelector("#copy-code")?.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(state.setupCode || "");
      feedback.innerHTML = '<p role="status">Setup code copied.</p>';
    } catch {
      feedback.innerHTML = '<p role="status">Select and copy the setup code above.</p>';
    }
  });
  document.querySelector("#continue-setup")?.addEventListener("click", async (event) => {
    const button = event.currentTarget;
    button.disabled = true;
    try {
      if (state.setupCode && !button.dataset.manual) {
        try {
          await navigator.clipboard.writeText(state.setupCode);
        } catch {
          button.disabled = false;
          button.dataset.manual = "true";
          button.textContent = "I copied the code · Continue";
          feedback.textContent = "Clipboard unavailable. Select the code above and copy it before continuing.";
          return;
        }
      }
      const url = await invoke("desktop_enter_console");
      location.replace(url);
    } catch (error) {
      button.disabled = false;
      feedback.innerHTML = actionErrorPanel(errorText(error));
    }
  });
  document.querySelector("#setup-logs")?.addEventListener("click", () => openLogs(feedback));
}

const serviceLabels = {
  upgrade: "Upgrade service",
  restart: "Restart service",
  stop: "Stop service",
  start: "Start service",
};
let servicePending = false;
let installPending = false;
let quitPending = false;

function serviceControls(state) {
  const actions = state.serviceActions || [];
  if (!actions.length) return "";
  return `<div class="actions service-controls">
    ${actions.map((key) => `<button type="button" data-service="${key}"
      class="${key === "stop" ? "danger" : "primary"}" ${state.busy ? "disabled" : ""}>${serviceLabels[key]}</button>`).join("")}
  </div>
  <p class="note">${actions.includes("start")
    ? "Starts the installed Mac service. macOS will ask for administrator permission."
    : "Service controls leave applications running. To stop applications too, choose Quit…"} </p>
  <div role="status" id="service-progress"></div>`;
}

function reviewService(state, action, button) {
  if (action === "start") return Promise.resolve(true);
  const dialog = document.createElement("dialog");
  dialog.setAttribute("aria-labelledby", "review-title");
  dialog.setAttribute("aria-describedby", "review-effect");
  const stop = action === "stop";
  const effect = stop
    ? "The console and public listener will close until the service starts again. The service stays installed and can start at boot."
    : "The console and public listener will briefly go offline. The desktop will reconnect after it verifies the new process and version.";
  dialog.innerHTML = `<form method="dialog">
    <h2 id="review-title">${serviceLabels[action]}?</h2>
    <div class="service-build">${escapeHtml(state.runningVersion || "Current Mac service")}
      ${action === "upgrade" ? " → " + escapeHtml(state.expectedVersion) : ""}</div>
    <p id="review-effect">${effect}</p>
    <p>Application processes stay running. macOS will ask for administrator permission.</p>
    <div class="actions">
      <button type="submit" value="cancel" autofocus>Cancel</button>
      <button type="submit" class="${stop ? "danger" : "primary"}" value="confirm">Confirm ${action}</button>
    </div>
  </form>`;
  document.body.append(dialog);
  return new Promise((resolve) => {
    dialog.addEventListener("close", () => {
      dialog.remove();
      button.focus();
      resolve(dialog.returnValue === "confirm");
    }, { once: true });
    dialog.showModal();
  });
}

function bindServiceControls(state) {
  for (const button of app.querySelectorAll("[data-service]")) {
    button.addEventListener("click", async () => {
      if (servicePending) return;
      servicePending = true;
      const action = button.dataset.service;
      const progress = document.querySelector("#service-progress");
      const enabled = app.querySelectorAll("button:enabled");
      try {
        if (!await reviewService(state, action, button)) return;
        enabled.forEach((item) => { item.disabled = true; });
        progress.textContent = "Checking the service, requesting permission and verifying the result…";
        const next = await invoke("desktop_control_service", {
          request: {
            action,
            enginePid: state.enginePid ?? null,
            expectedVersion: state.expectedVersion,
            runningVersion: state.runningVersion ?? null,
          },
        });
        if (mode === "status") {
          lastState = next;
          renderStatus(next);
        } else if (next.phase === "ready" && !next.actionError) {
          await prepareMain();
        } else {
          renderMainNotice(next);
        }
      } catch (error) {
        progress.innerHTML = actionErrorPanel(errorText(error));
      } finally {
        servicePending = false;
        enabled.forEach((item) => { item.disabled = false; });
      }
    });
  }
}

let recoveryPending = false;

function recoveryList(entries, empty) {
  if (!entries.length) return `<p class="note">${escapeHtml(empty)}</p>`;
  return `<ul class="plain">${entries.map((entry) => `<li><code>${escapeHtml(entry)}</code></li>`).join("")}</ul>`;
}

function openRecoveryDialog() {
  if (recoveryPending || document.querySelector("dialog.recovery-dialog")) return;
  const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  let recovered = false;
  let mainPrepareScheduled = false;
  const dialog = document.createElement("dialog");
  dialog.className = "recovery-dialog";
  dialog.setAttribute("aria-labelledby", "recovery-title");
  const header = (title, closeLabel = "Close recovery") => `<div class="titlebar"><h2 id="recovery-title">${title}</h2>
    <button type="button" data-recovery-close aria-label="${closeLabel}">×</button></div>`;
  dialog.innerHTML = `${header("Restore local admin access")}
    <p role="status">Checking the saved allowlist…</p>`;
  document.body.append(dialog);
  dialog.addEventListener("close", () => {
    dialog.remove();
    if (recovered && mode === "main" && !mainPrepareScheduled) {
      mainPrepareScheduled = true;
      void prepareMain();
    } else if (opener && opener.isConnected) {
      opener.focus();
    }
  }, { once: true });
  dialog.addEventListener("cancel", (event) => {
    if (recoveryPending) event.preventDefault();
  });
  dialog.showModal();
  const close = () => dialog.close();
  dialog.querySelector("[data-recovery-close]").addEventListener("click", close);
  Promise.resolve()
    .then(() => invoke("desktop_admin_recovery_preview"))
    .then((preview) => {
      if (!dialog.isConnected) return;
      const current = preview.current || [];
      const proposed = preview.proposed || [];
      const reset = preview.reset || [];
      const added = proposed.filter((entry) => !current.includes(entry));
      const removedOnReset = current.filter((entry) => !reset.includes(entry));
      dialog.innerHTML = `${header("Restore local admin access")}
        <p>This launcher is blocking the local desktop from opening the console. Review the exact allowlist changes before restoring access.</p>
        <div class="quit-choice">
          <h3>Keep existing addresses</h3>
          <p>${added.length
            ? `Adds ${added.map((entry) => `<code>${escapeHtml(entry)}</code>`).join(", ")}.`
            : "The loopback entries are already present."}</p>
          <p class="note">Existing entries kept:</p>
          ${recoveryList(current, "No existing entries.")}
          <button type="button" class="primary" id="recovery-preserve" ${added.length ? "" : "disabled"}>Add loopback access</button>
        </div>
        <div class="quit-choice">
          <h3>Reset to loopback only</h3>
          <p>Replaces the whole allowlist with the default loopback entries.${
            removedOnReset.length
              ? ` Removes ${removedOnReset.map((entry) => `<code>${escapeHtml(entry)}</code>`).join(", ")}.`
              : " No other entries would be removed."
          }</p>
          <p class="note">Resulting allowlist:</p>
          ${recoveryList(reset, "No entries.")}
          <label class="toggle"><input type="checkbox" id="recovery-reset-confirm" />
            I understand this replaces the current allowlist</label>
          <button type="button" class="danger" id="recovery-reset" disabled>Reset to loopback only</button>
        </div>
        <div id="recovery-feedback"></div>
        <div class="actions"><button type="button" id="recovery-cancel">Cancel</button></div>`;
      const feedback = dialog.querySelector("#recovery-feedback");
      const buttons = () => dialog.querySelectorAll("button, input");
      const closeButtons = dialog.querySelectorAll("[data-recovery-close]");
      closeButtons.forEach((button) => button.addEventListener("click", close));
      dialog.querySelector("#recovery-cancel").addEventListener("click", close);
      const confirmReset = dialog.querySelector("#recovery-reset-confirm");
      const resetButton = dialog.querySelector("#recovery-reset");
      confirmReset.addEventListener("change", () => { resetButton.disabled = !confirmReset.checked; });
      const restore = async (resetMode) => {
        if (recoveryPending) return;
        recoveryPending = true;
        buttons().forEach((item) => { item.disabled = true; });
        feedback.innerHTML = '<p role="status">Restoring local admin access and checking the result…</p>';
        try {
          const result = await invoke("desktop_recover_admin_access", { reset: resetMode });
          recoveryPending = false;
          recovered = true;
          if (!dialog.isConnected) return;
          const addedEntries = result.addresses.filter((entry) => !result.previous.includes(entry));
          const removedEntries = result.previous.filter((entry) => !result.addresses.includes(entry));
          let summary = "Local admin access restored.";
          if (result.mode === "reset") {
            summary += ` Reset the allowlist to ${result.addresses.join(", ")}.`;
            if (removedEntries.length) summary += ` Removed ${removedEntries.join(", ")}.`;
          } else {
            if (addedEntries.length) summary += ` Added ${addedEntries.join(", ")}.`;
            if (removedEntries.length) summary += ` Removed ${removedEntries.join(", ")}.`;
            if (!addedEntries.length && !removedEntries.length) summary += " The allowlist did not change.";
          }
          if (mode === "status") {
            try { await refreshStatus(true); } catch { /* The dialog still reports the confirmed result. */ }
          } else if (mode === "quit") {
            try { await renderQuit(); } catch { /* Keep the confirmation visible. */ }
          }
          dialog.innerHTML = `${header("Local admin access restored")}
            <p role="status" id="recovery-summary">${escapeHtml(summary)}</p>
            <p>Open the console to continue. Its settings will reload from the updated allowlist.</p>
            <div id="recovery-feedback"></div>
            <div class="actions">
              <button type="button" id="recovery-success-close">Close</button>
              <button type="button" class="primary" id="recovery-open-console">Open console</button>
            </div>`;
          const closeSuccess = () => {
            close();
          };
          dialog.querySelector("[data-recovery-close]").addEventListener("click", closeSuccess);
          dialog.querySelector("#recovery-success-close").addEventListener("click", closeSuccess);
          dialog.querySelector("#recovery-open-console").addEventListener("click", async () => {
            const successFeedback = dialog.querySelector("#recovery-feedback");
            const openButtons = dialog.querySelectorAll("button");
            openButtons.forEach((button) => { button.disabled = true; });
            try {
              if (mode === "main") {
                mainPrepareScheduled = true;
                close();
                await prepareMain();
              } else if (mode === "status") {
                await refreshStatus(true);
                await invoke("desktop_open_console");
                close();
              } else {
                await invoke("desktop_prepare");
                await invoke("desktop_open_console");
                close();
                await invoke("desktop_cancel_quit");
              }
            } catch (error) {
              successFeedback.innerHTML = actionErrorPanel(errorText(error));
              openButtons.forEach((button) => { button.disabled = false; });
            }
          });
        } catch (error) {
          recoveryPending = false;
          if (!dialog.isConnected) return;
          buttons().forEach((item) => { item.disabled = false; });
          const preserve = dialog.querySelector("#recovery-preserve");
          if (preserve) preserve.disabled = !added.length;
          const confirm = dialog.querySelector("#recovery-reset-confirm");
          const reset = dialog.querySelector("#recovery-reset");
          if (reset) reset.disabled = !confirm?.checked;
          feedback.innerHTML = actionErrorPanel(errorText(error));
        }
      };
      dialog.querySelector("#recovery-preserve").addEventListener("click", () => restore(false));
      resetButton.addEventListener("click", () => restore(true));
    })
    .catch((error) => {
      if (!dialog.isConnected) return;
      dialog.innerHTML = `${header("Restore local admin access")}
        ${actionErrorPanel(errorText(error))}
        <div class="actions"><button type="button" id="recovery-cancel">Close</button></div>`;
      dialog.querySelector("[data-recovery-close]").addEventListener("click", close);
      dialog.querySelector("#recovery-cancel").addEventListener("click", close);
    });
}

function renderMainNotice(state) {
  const service = state.phase === "service-mismatch";
  const pkg = state.phase === "package-mismatch";
  const failed = state.phase === "failed";
  const stopped = state.phase === "service-stopped";
  const title = state.adminAccessBlocked ? "Restore local access" : stopped ? "Mac service stopped"
    : state.phase === "service-unreachable" ? "Mac service running, console unavailable"
    : state.phase === "ready" ? "Mac service ready"
    : service ? (state.serviceActions?.includes("upgrade") ? "Upgrade the Mac service" : "Service version mismatch")
    : pkg
      ? "Package-managed engine update required"
      : "Launcher could not start";
  app.innerHTML = `<section class="card">
    <div class="row"><div class="brand-title">${brandLogo(28)}<h1>${title}</h1></div><span class="spacer"></span>${phaseBadge(state.adminAccessBlocked ? "blocked" : state.phase)}</div>
    <div class="banner ${failed ? "error" : "warn"}">${escapeHtml(state.notice || state.error || "The engine is not ready.")}</div>
    ${actionErrorPanel(state.actionError)}
    <div class="grid">
      <div class="stat"><strong>Desktop bundled version</strong><span>${escapeHtml(state.expectedVersion)}</span></div>
      <div class="stat"><strong>Running engine version</strong><span>${escapeHtml(state.runningVersion || "Unavailable")}</span></div>
      <div class="stat"><strong>Engine mode</strong><span>${state.serviceMode ? "Service mode · " + escapeHtml(state.serviceManager || "") : "User mode"}</span></div>
      <div class="stat"><strong>Engine URL</strong><span>${escapeHtml(state.engineUrl || "Unavailable")}</span></div>
    </div>
    ${serviceControls(state)}
    <div class="actions">
      ${state.adminAccessBlocked ? '<button type="button" class="primary" id="reset-admin-access">Restore loopback admin access</button>' : ""}
      <button type="button" class="${state.adminAccessBlocked || state.serviceActions?.length ? "" : "primary"}" id="retry">Check again</button>
      ${(service || pkg) && state.engineUrl ? '<button type="button" id="open-browser">Open existing console in browser</button>' : ""}
      <button type="button" id="open-status">Desktop status and service</button>
      ${failed ? '<button type="button" id="open-logs-main">Open log folder</button>' : ""}
      <button type="button" id="quit-dialog">Quit…</button>
    </div>
    <div id="notice-feedback"></div>
    ${logsBlock(state)}
  </section>`;
  const feedback = document.querySelector("#notice-feedback");
  document.querySelector("#reset-admin-access")?.addEventListener("click", openRecoveryDialog);
  bindServiceControls(state);
  document.querySelector("#retry").addEventListener("click", () => prepareMain());
  document.querySelector("#open-browser")?.addEventListener("click", async (event) => {
    const button = event.currentTarget;
    button.disabled = true;
    try {
      await invoke("desktop_open_browser");
    } catch (error) {
      feedback.innerHTML = actionErrorPanel(errorText(error));
    } finally {
      button.disabled = false;
    }
  });
  document.querySelector("#open-status").addEventListener("click", async () => {
    try {
      await invoke("desktop_open_status");
    } catch (error) {
      feedback.innerHTML = actionErrorPanel(errorText(error));
    }
  });
  document.querySelector("#open-logs-main")?.addEventListener("click", () => openLogs(feedback));
  document.querySelector("#quit-dialog").addEventListener("click", async () => {
    try {
      await invoke("desktop_open_quit");
    } catch (error) {
      feedback.innerHTML = actionErrorPanel(errorText(error));
    }
  });
}

async function prepareMain() {
  app.innerHTML = `<section class="card loading"><img class="brand-logo loading-logo" src="logo.png" alt="Neosco Launcher logo" width="56" height="56"><h1>Neosco Launcher</h1><p>Discovering or starting the local engine…</p></section>`;
  try {
    const state = await invoke("desktop_prepare");
    if (state.phase === "ready") {
      if (state.setupRequired) {
        renderSetup(state);
      } else if (state.navigateUrl) {
        location.replace(state.navigateUrl);
      } else if (state.busy) {
        renderMainNotice({ ...state, notice: "Another desktop operation is in progress. Check again shortly." });
      } else {
        renderMainNotice({ ...state, phase: "failed", error: "Could not create an internal one-time sign-in URL. Open the log folder for details." });
      }
    } else {
      renderMainNotice(state);
    }
  } catch (error) {
    renderError(errorText(error));
  }
}

let statusTimer;
let lastState = null;
let statusRefreshing = false;

function renderStatus(state) {
  const engine = state;
  const phase = engine.adminAccessBlocked ? "blocked" : engine.phase === "failed" ? "unavailable" : engine.phase;
  const userOffline = !engine.serviceMode && !engine.engineUrl;
  const serviceButton = engine.serviceMode
    ? serviceControls(engine) || `<p>Check the registered service in ${escapeHtml(engine.serviceManager || "the host service manager")}.</p>`
    : engine.adminAccessBlocked
      ? "<p>Restore local access before installing a service.</p>"
    : userOffline
      ? "<p>Connect to the engine before installing a service.</p>"
    : engine.serviceSupported
      ? `<p>Currently running under your account. Installing a service briefly interrupts the console while applications stay running. The service starts at boot.</p>
         <details><summary>Manual installation command</summary><code>${escapeHtml(engine.serviceInstallCommand)}</code></details>
         <div class="actions">
           <button type="button" class="primary" id="install-service" ${state.serviceInstallAllowed && !state.busy ? "" : "disabled"}>Install as service</button>
           <span class="note">Requires administrator privileges. Your system may prompt for authorization.</span>
         </div>`
      : `<div class="banner warn">Native host services are not supported on this operating system.</div>`;
  const download = state.lastDownload
    ? `<div class="stat">
         <strong>Last download</strong>
         <span>${escapeHtml(state.lastDownload.suggestedName || "Download")} · ${
           state.lastDownload.success === true
             ? "saved"
             : state.lastDownload.success === false
               ? "failed"
               : "in progress"
         }</span>
         <p class="note">${escapeHtml(state.lastDownload.path || "")}${
           state.lastDownload.error ? " — " + escapeHtml(state.lastDownload.error) : ""
         }</p>
       </div>`
    : `<p class="note">No downloads from this desktop session yet.</p>`;
  const connected =
    Boolean(engine.engineUrl) &&
    !engine.adminAccessBlocked &&
    ["ready", "service-mismatch", "package-mismatch"].includes(phase);
  const statusSummary =
    state.notice ||
    state.error ||
    (connected
      ? "The engine is connected through the loopback admin listener and local discovery credential."
      : "The engine is unavailable.");
  app.innerHTML = `<div class="row">
      <div class="brand-title">${brandLogo(32)}<div><h1>Neosco Launcher Desktop</h1><p class="note">Desktop shell ${escapeHtml(state.desktopVersion)}</p></div></div>
      <span class="spacer"></span>
      ${phaseBadge(phase)}
    </div>
    <section class="card">
      <h2>Engine status</h2>
      <p>${escapeHtml(statusSummary)}</p>
      ${actionErrorPanel(state.actionError)}
      <div class="grid">
        <div class="stat"><strong>Desktop bundled version</strong><span>${escapeHtml(engine.expectedVersion || "Unknown")}</span></div>
        <div class="stat"><strong>Running engine version</strong><span>${escapeHtml(engine.runningVersion || "Unavailable")}</span></div>
        <div class="stat"><strong>Build match</strong><span>${!engine.runningVersion ? "Unavailable" : engine.matchOk ? "Matches" : "Mismatch"}</span></div>
        <div class="stat"><strong>Mode</strong><span>${engine.serviceMode ? "Service mode · " + escapeHtml(engine.serviceManager || "") : "User mode"}</span></div>
        <div class="stat"><strong>Engine ownership</strong><span>${userOffline ? "Unavailable" : engine.desktopManaged ? (engine.serviceMode ? "Desktop package · service" : engine.engineOwned ? "Started by this desktop" : "Reconnected desktop engine") : engine.owner === "package" ? "System package" : "External user process"}</span></div>
        <div class="stat"><strong>Public listener</strong><span>${escapeHtml(engine.publicAddress || "Unavailable")}</span></div>
        <div class="stat"><strong>Admin listener</strong><span>${escapeHtml(engine.engineUrl || "Unavailable")}</span></div>
        <div class="stat"><strong>Tray restore</strong><span>${state.trayAvailable ? "Available" : "Unavailable — closing opens the quit prompt"}</span></div>
      </div>
      ${engine.publicFallback ? `<div class="banner info">Preferred public port ${escapeHtml(engine.preferredPublicPort)} was unavailable. Using <strong>${escapeHtml(engine.publicAddress)}</strong> for this engine session; the choice stays stable until the engine restarts.</div>` : ""}
      <div class="actions">
        ${engine.adminAccessBlocked ? '<button type="button" class="primary" id="restore-access">Restore loopback admin access</button>' : ""}
        ${engine.setupRequired ? '<button type="button" id="show-setup">Show setup code</button>' : ""}
        ${userOffline && !engine.adminAccessBlocked && !state.busy ? '<button type="button" id="start-user">Start engine and resume configured apps</button>' : ""}
        ${engine.phase === "ready" ? '<button type="button" class="primary" id="open-console">Open console</button>' : ""}
        ${engine.engineUrl && !engine.adminAccessBlocked ? '<button type="button" id="open-browser">Open in browser</button>' : ""}
        <button type="button" id="recheck" ${state.busy ? "disabled" : ""}>${state.busy ? "Working…" : "Recheck engine"}</button>
        <button type="button" id="quit-dialog">Quit…</button>
      </div>
      <div id="status-feedback"></div>
    </section>
    <section class="card">
      <h2>${engine.serviceMode ? "Host service" : "Install as service"}</h2>
      ${serviceButton}
      <div id="service-feedback"></div>
    </section>
    <section class="card">
      <h2>Logs and diagnostics</h2>
      ${logsBlock(engine)}
      <div class="actions">
        <button type="button" id="open-logs">Open log folder</button>
      </div>
    </section>
    <section class="card">
      <h2>Downloads</h2>
      <p class="note">Downloads save to <code>${escapeHtml(state.downloadsDir || "Unavailable")}</code> with collision-safe filenames.</p>
      ${download}
      <div class="actions"><button type="button" id="open-downloads">Open downloads folder</button></div>
    </section>
    <section class="card">
      <h2>Updates and ownership</h2>
      <p>${escapeHtml(engine.desktopUpdateNote)}</p>
      <p class="note">External links open in your system browser. One-time browser sessions are creation-only explicit actions through the local discovery credential.</p>
    </section>`;
  bindServiceControls(state);
  const feedback = document.querySelector("#status-feedback");
  document.querySelector("#open-console")?.addEventListener("click", async () => {
    try {
      await invoke("desktop_open_console");
    } catch (error) {
      feedback.innerHTML = actionErrorPanel(errorText(error));
    }
  });
  document.querySelector("#open-browser")?.addEventListener("click", async (event) => {
    const button = event.currentTarget;
    button.disabled = true;
    try {
      await invoke("desktop_open_browser");
      await refreshStatus();
    } catch (error) {
      feedback.innerHTML = actionErrorPanel(errorText(error));
    } finally {
      button.disabled = false;
    }
  });
  document.getElementById("restore-access")?.addEventListener("click", openRecoveryDialog);
  for (const [id, command] of [["show-setup", "desktop_show_setup"], ["start-user", "desktop_prepare"]]) {
    document.getElementById(id)?.addEventListener("click", async (event) => {
      const button = event.currentTarget;
      button.disabled = true;
      try {
        await invoke(command);
        await refreshStatus(true);
      } catch (error) {
        feedback.innerHTML = actionErrorPanel(errorText(error));
      } finally { button.disabled = false; }
    });
  }
  document.querySelector("#recheck")?.addEventListener("click", async (event) => {
    const button = event.currentTarget;
    button.disabled = true;
    try {
      await refreshStatus(true);
    } finally {
      button.disabled = false;
    }
  });
  document.querySelector("#quit-dialog")?.addEventListener("click", async () => {
    try {
      await invoke("desktop_open_quit");
    } catch (error) {
      feedback.innerHTML = actionErrorPanel(errorText(error));
    }
  });
  document.querySelector("#open-logs")?.addEventListener("click", () => openLogs(feedback));
  document.querySelector("#open-downloads")?.addEventListener("click", async () => {
    try {
      await invoke("desktop_open_downloads");
    } catch (error) {
      feedback.innerHTML = actionErrorPanel(errorText(error));
    }
  });
  document.querySelector("#install-service")?.addEventListener("click", async (event) => {
    const button = event.currentTarget;
    if (installPending) return;
    installPending = true;
    button.disabled = true;
    button.textContent = "Installing…";
    let installError = null;
    try {
      await invoke("desktop_install_service");
    } catch (error) {
      installError = errorText(error);
    } finally {
      installPending = false;
    }
    await refreshStatus();
    const currentButton = document.querySelector("#install-service");
    if (currentButton) {
      currentButton.disabled = !(lastState?.serviceInstallAllowed && !lastState?.busy);
      currentButton.textContent = "Install as service";
    }
    if (installError) {
      const currentFeedback = document.querySelector("#service-feedback");
      if (currentFeedback && lastState?.actionError !== installError) {
        currentFeedback.innerHTML = actionErrorPanel(installError);
      }
    }
  });
}

async function refreshStatus(refreshService = false) {
  if (servicePending || recoveryPending || installPending || statusRefreshing) return;
  statusRefreshing = true;
  try {
    const state = await invoke("desktop_state", { refreshService });
    if (servicePending || recoveryPending || installPending) return;
    if (
      !lastState ||
      JSON.stringify(state) !== JSON.stringify(lastState) ||
      !document.querySelector("#recheck")
    ) {
      lastState = state;
      renderStatus(state);
    }
  } catch (error) {
    const message = errorText(error);
    const feedback = document.querySelector("#status-feedback");
    if (lastState && feedback) {
      feedback.innerHTML = actionErrorPanel(message);
    } else {
      renderError(message);
    }
  } finally {
    statusRefreshing = false;
  }
}

function startStatus() {
  if (!lastState) {
    renderLoading("Neosco Launcher Desktop", "Checking engine status…");
  }
  refreshStatus(true);
  window.addEventListener("focus", () => refreshStatus(true));
  statusTimer = setInterval(() => { if (!document.hidden) refreshStatus(true); }, 5000);
  window.addEventListener("beforeunload", () => clearInterval(statusTimer));
}

let lastQuitProblem = "";

async function renderQuit(problem = "") {
  if (!document.querySelector("#quit-leave")) {
    renderLoading("Quit Neosco Launcher?", "Checking engine status…");
  }
  let state;
  try {
    state = await invoke("desktop_state", { refreshService: true });
  } catch (error) {
    state = { error: errorText(error) };
  }
  const canStopService = state.serviceActions?.includes("stop");
  const running = Boolean(state.engineUrl) && !state.busy && !state.adminAccessBlocked &&
    ["ready", "service-mismatch", "package-mismatch"].includes(state.phase);
  const reconnected = running && !state.serviceMode && state.desktopManaged && !state.engineOwned && state.enginePid && state.matchOk;
  if (problem && !problem.includes("unconfirmed")) problem += " Shutdown remains unconfirmed.";
  lastQuitProblem = problem;
  const offline = state.busy ? "An engine operation is in progress. Check again when it finishes."
    : state.error || state.notice || "The engine is unavailable. Applications may still be running.";
  const stopOwned = state.engineOwned && !state.serviceMode;
  app.innerHTML = `<section class="card">
    <div class="brand-title">${brandLogo(32)}<h1>Quit Neosco Launcher?</h1></div>
    <div id="quit-feedback">${actionErrorPanel(problem)}</div>
    ${running ? `
      <div class="quit-choice">
        <strong>Keep everything running</strong>
        <p>Close only this window. Leave the engine and applications as they are.</p>
        <button type="button" id="quit-leave">Quit desktop only</button>
      </div>
      <div class="quit-choice">
        <strong>${stopOwned ? "Stop everything" : "Stop applications only"}</strong>
        <p>${stopOwned
          ? "Stop applications and the local engine. The console and public listener will close."
          : "Leave the engine running. The console at " + escapeHtml(state.engineUrl) + " remains available if the engine is running."}</p>
        <button type="button" class="danger" id="quit-stop">${stopOwned ? "Stop everything and quit" : "Stop applications and quit"}</button>
      </div>
      ${reconnected ? `<div class="quit-choice"><strong>Stop everything</strong>
        <p>This desktop reconnected to an existing local engine. Stop its applications and close both listeners.</p>
        <button type="button" class="danger" id="quit-engine">Stop everything and quit</button></div>` : ""}
      ${canStopService ? `<div class="quit-choice">
        <strong>Stop everything</strong>
        <p>Stop applications and the Mac service. Both ports close. The service stays installed and can start again at boot.</p>
        <button type="button" class="danger" id="quit-service">Stop everything and quit</button>
      </div>` : ""}
    ` : `<p class="banner warn">${escapeHtml(offline)}</p>
      <p>The desktop cannot verify application shutdown. Quitting closes only this app.</p>
      <button type="button" id="quit-leave" ${state.busy ? "disabled" : ""}>Quit desktop only</button>`}
    <div class="actions">
      ${state.adminAccessBlocked ? '<button type="button" id="quit-restore">Restore loopback admin access</button>' : ""}
      ${problem || !running ? '<button type="button" class="primary" id="manage-service">Desktop status and service</button><button type="button" id="quit-recheck">Check again</button>' : ""}
      <button type="button" id="quit-cancel">Cancel</button>
    </div>
  </section>`;
  const feedback = document.querySelector("#quit-feedback");
  const runQuit = async (choice) => {
    if (quitPending) return;
    quitPending = true;
    const buttons = app.querySelectorAll("button");
    buttons.forEach((button) => { button.disabled = true; });
    feedback.setAttribute("role", "status");
    feedback.textContent = choice === "leave-running" ? "Quitting…" : "Stopping applications and checking the result…";
    try {
      await invoke("desktop_quit", { choice, enginePid: state.enginePid ?? null });
    } catch (error) {
      quitPending = false;
      await renderQuit(errorText(error));
    }
  };
  document.querySelector("#quit-recheck")?.addEventListener("click", async (event) => {
    const button = event.currentTarget;
    button.disabled = true;
    button.textContent = "Checking…";
    feedback.innerHTML = '<p role="status" aria-busy="true">Checking engine status…</p>';
    await renderQuit(problem);
  });
  document.querySelector("#quit-engine")?.addEventListener("click", () => runQuit("stop-desktop"));
  document.querySelector("#quit-restore")?.addEventListener("click", openRecoveryDialog);
  document.querySelector("#manage-service")?.addEventListener("click", async () => {
    try {
      await invoke("desktop_open_status");
      await invoke("desktop_cancel_quit");
    } catch (error) {
      feedback.innerHTML = actionErrorPanel(errorText(error));
    }
  });
  document.querySelector("#quit-stop")?.addEventListener("click", () => runQuit("stop-apps"));
  document.querySelector("#quit-service")?.addEventListener("click", () => runQuit("stop-service"));
  document.querySelector("#quit-leave").addEventListener("click", () => runQuit("leave-running"));
  document.querySelector("#quit-cancel").addEventListener("click", async () => {
    try {
      await invoke("desktop_cancel_quit");
    } catch (error) {
      feedback.innerHTML = actionErrorPanel(errorText(error));
    }
  });
}

if (mode === "main") {
  prepareMain();
} else if (mode === "status") {
  startStatus();
} else if (mode === "quit") {
  renderQuit();
  window.addEventListener("focus", () => {
    if (!quitPending && !recoveryPending) renderQuit(lastQuitProblem);
  });
} else {
  prepareMain();
}
