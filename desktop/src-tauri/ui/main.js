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

function setText(el, value) {
  if (!el) return;
  const next = String(value ?? "");
  if (el.textContent !== next) el.textContent = next;
}

function patchPhaseBadge(el, phase) {
  if (!el) return;
  const [label, kind] = phaseLabels[phase] || [phase || "Unknown", ""];
  const nextClass = kind ? `badge ${kind}` : "badge";
  if (el.className !== nextClass) el.className = nextClass;
  setText(el, label);
}

function focusFallback(fallbackEl) {
  if (document.querySelector("dialog[open]")) return;
  if (fallbackEl && fallbackEl.isConnected && !fallbackEl.hidden && !fallbackEl.disabled) {
    fallbackEl.focus();
    return;
  }
  const safe = app.querySelector("button:not([hidden]):not(:disabled)");
  if (safe) safe.focus();
}

function setVisible(el, visible, fallbackEl) {
  if (!el) return;
  const hadFocus = !visible && (document.activeElement === el || el.contains(document.activeElement));
  el.hidden = !visible;
  if (hadFocus) focusFallback(fallbackEl);
}

function setDisabled(el, disabled, fallbackEl) {
  if (!el) return;
  const hadFocus = disabled && document.activeElement === el;
  el.disabled = disabled;
  if (hadFocus) focusFallback(fallbackEl);
}

function patchAlertContainer(el, message) {
  if (!el) return;
  const next = String(message || "");
  if (el.dataset.alertMessage === next) return;
  el.dataset.alertMessage = next;
  el.innerHTML = actionErrorPanel(next);
}

function errorText(error) {
  return typeof error === "string" ? error : error?.message || String(error);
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
    ${state.logTail ? `<pre aria-label="Recent engine log" tabindex="0">${escapeHtml(state.logTail)}</pre>` : ""}`;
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
    <div id="setup-feedback" role="status" aria-live="polite"></div>
    ${logsBlock(state)}
  </section>`;
  const feedback = document.querySelector("#setup-feedback");
  document.querySelector("#copy-code")?.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(state.setupCode || "");
      feedback.innerHTML = "<p>Setup code copied.</p>";
    } catch {
      feedback.innerHTML = "<p>Select and copy the setup code above.</p>";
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
  <div role="status" aria-live="polite" id="service-progress"></div>`;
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

function bindServiceControls(stateOrGetter) {
  const getState = typeof stateOrGetter === "function" ? stateOrGetter : () => stateOrGetter;
  for (const button of app.querySelectorAll("[data-service]")) {
    button.addEventListener("click", async () => {
      const state = getState();
      if (!state || servicePending) return;
      servicePending = true;
      const action = button.dataset.service;
      const progress = document.querySelector("#service-progress");
      const enabled = [...app.querySelectorAll("button:not([hidden]):enabled")];
      try {
        if (!await reviewService(state, action, button)) return;
        enabled.forEach((item) => { item.disabled = true; });
        if (progress) progress.textContent = "Checking the service, requesting permission and verifying the result…";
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
        if (progress) progress.innerHTML = actionErrorPanel(errorText(error));
      } finally {
        servicePending = false;
        if (mode === "status" && lastState) {
          patchStatus(lastState);
        } else {
          enabled.forEach((item) => { item.disabled = false; });
        }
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
  dialog.innerHTML = `<div class="titlebar">
      <h2 id="recovery-title" tabindex="-1">Restore local admin access</h2>
      <button type="button" data-recovery-close aria-label="Close recovery">×</button>
    </div>
    <div id="recovery-body">
      <p role="status" aria-live="polite">Checking the saved allowlist…</p>
    </div>`;
  document.body.append(dialog);
  const titleEl = dialog.querySelector("#recovery-title");
  const bodyEl = dialog.querySelector("#recovery-body");
  const close = () => dialog.close();
  dialog.querySelector("[data-recovery-close]").addEventListener("click", close);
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
  titleEl.focus();
  Promise.resolve()
    .then(() => invoke("desktop_admin_recovery_preview"))
    .then((preview) => {
      if (!dialog.isConnected) return;
      const current = preview.current || [];
      const proposed = preview.proposed || [];
      const reset = preview.reset || [];
      const added = proposed.filter((entry) => !current.includes(entry));
      const removedOnReset = current.filter((entry) => !reset.includes(entry));
      setText(titleEl, "Restore local admin access");
      bodyEl.innerHTML = `<p>This launcher is blocking the local desktop from opening the console. Review the exact allowlist changes before restoring access.</p>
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
        <div id="recovery-feedback" role="status" aria-live="polite"></div>
        <div class="actions"><button type="button" id="recovery-cancel">Cancel</button></div>`;
      const feedback = bodyEl.querySelector("#recovery-feedback");
      const buttons = () => dialog.querySelectorAll("button, input");
      bodyEl.querySelector("#recovery-cancel").addEventListener("click", close);
      const preserveButton = bodyEl.querySelector("#recovery-preserve");
      const confirmReset = bodyEl.querySelector("#recovery-reset-confirm");
      const resetButton = bodyEl.querySelector("#recovery-reset");
      confirmReset.addEventListener("change", () => { resetButton.disabled = !confirmReset.checked; });
      const focusPreviewPrimary = () => {
        if (preserveButton && !preserveButton.disabled) {
          preserveButton.focus();
        } else if (confirmReset) {
          confirmReset.focus();
        } else {
          titleEl.focus();
        }
      };
      focusPreviewPrimary();
      const restore = async (resetMode) => {
        if (recoveryPending) return;
        recoveryPending = true;
        buttons().forEach((item) => { item.disabled = true; });
        feedback.innerHTML = "<p>Restoring local admin access and checking the result…</p>";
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
          setText(titleEl, "Local admin access restored");
          dialog.querySelector("[data-recovery-close]").disabled = false;
          bodyEl.innerHTML = `<p role="status" aria-live="polite" id="recovery-summary">${escapeHtml(summary)}</p>
            <p>Open the console to continue. Its settings will reload from the updated allowlist.</p>
            <div id="recovery-feedback"></div>
            <div class="actions">
              <button type="button" id="recovery-success-close">Close</button>
              <button type="button" class="primary" id="recovery-open-console">Open console</button>
            </div>`;
          bodyEl.querySelector("#recovery-success-close").addEventListener("click", close);
          const openConsoleButton = bodyEl.querySelector("#recovery-open-console");
          openConsoleButton.addEventListener("click", async () => {
            const successFeedback = bodyEl.querySelector("#recovery-feedback");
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
              openConsoleButton.focus();
            }
          });
          openConsoleButton.focus();
        } catch (error) {
          recoveryPending = false;
          if (!dialog.isConnected) return;
          buttons().forEach((item) => { item.disabled = false; });
          if (preserveButton) preserveButton.disabled = !added.length;
          if (resetButton) resetButton.disabled = !confirmReset?.checked;
          feedback.innerHTML = actionErrorPanel(errorText(error));
          focusPreviewPrimary();
        }
      };
      preserveButton.addEventListener("click", () => restore(false));
      resetButton.addEventListener("click", () => restore(true));
    })
    .catch((error) => {
      if (!dialog.isConnected) return;
      setText(titleEl, "Restore local admin access");
      bodyEl.innerHTML = `${actionErrorPanel(errorText(error))}
        <div class="actions"><button type="button" id="recovery-cancel">Close</button></div>`;
      const cancelButton = bodyEl.querySelector("#recovery-cancel");
      cancelButton.addEventListener("click", close);
      cancelButton.focus();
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
    <div id="notice-feedback" role="status" aria-live="polite"></div>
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

function mountStatus() {
  app.innerHTML = `<div id="status-view">
    <div class="row">
      <div class="brand-title">${brandLogo(32)}<div><h1>Neosco Launcher Desktop</h1><p class="note">Desktop shell <span id="status-desktop-version"></span></p></div></div>
      <span class="spacer"></span>
      <span id="status-phase-badge" class="badge"></span>
    </div>
    <section class="card">
      <h2>Engine status</h2>
      <p id="status-summary"></p>
      <div id="status-action-error"></div>
      <div class="grid">
        <div class="stat"><strong>Desktop bundled version</strong><span id="stat-expected-version"></span></div>
        <div class="stat"><strong>Running engine version</strong><span id="stat-running-version"></span></div>
        <div class="stat"><strong>Build match</strong><span id="stat-build-match"></span></div>
        <div class="stat"><strong>Mode</strong><span id="stat-mode"></span></div>
        <div class="stat"><strong>Engine ownership</strong><span id="stat-ownership"></span></div>
        <div class="stat"><strong>Public listener</strong><span id="stat-public-address"></span></div>
        <div class="stat"><strong>Admin listener</strong><span id="stat-admin-url"></span></div>
        <div class="stat"><strong>Tray restore</strong><span id="stat-tray"></span></div>
      </div>
      <div id="status-public-fallback" class="banner info" hidden></div>
      <div class="actions">
        <button type="button" class="primary" id="restore-access" hidden>Restore loopback admin access</button>
        <button type="button" id="show-setup" hidden>Show setup code</button>
        <button type="button" id="start-user" hidden>Start engine and resume configured apps</button>
        <button type="button" class="primary" id="open-console" hidden>Open console</button>
        <button type="button" id="open-browser" hidden>Open in browser</button>
        <button type="button" id="recheck">Recheck engine</button>
        <button type="button" id="quit-dialog">Quit…</button>
      </div>
      <div id="status-feedback" role="status" aria-live="polite"></div>
    </section>
    <section class="card">
      <h2 id="service-card-title">Install as service</h2>
      <div id="service-controls-panel" hidden>
        <div class="actions service-controls">
          <button type="button" data-service="upgrade" class="primary" hidden>${serviceLabels.upgrade}</button>
          <button type="button" data-service="restart" class="primary" hidden>${serviceLabels.restart}</button>
          <button type="button" data-service="stop" class="danger" hidden>${serviceLabels.stop}</button>
          <button type="button" data-service="start" class="primary" hidden>${serviceLabels.start}</button>
        </div>
        <p class="note" id="service-controls-note"></p>
        <div role="status" aria-live="polite" id="service-progress"></div>
      </div>
      <p id="service-manager-note" hidden></p>
      <p id="service-blocked-note" hidden>Restore local access before installing a service.</p>
      <p id="service-offline-note" hidden>Connect to the engine before installing a service.</p>
      <div id="service-install-panel" hidden>
        <p id="service-install-desc"></p>
        <details id="service-install-details"><summary>Manual installation command</summary><code id="service-install-command"></code></details>
        <div class="actions">
          <button type="button" class="primary" id="install-service">Install as service</button>
          <span class="note">Requires administrator privileges. Your system may prompt for authorization.</span>
        </div>
      </div>
      <div id="service-unsupported" class="banner warn" hidden>Native host services are not supported on this operating system.</div>
      <div id="service-feedback" role="status" aria-live="polite"></div>
    </section>
    <section class="card">
      <h2>Logs and diagnostics</h2>
      <h3>Engine logs</h3>
      <div class="grid">
        <div class="stat"><strong>Engine output log</strong><span><code id="log-engine-path"></code></span></div>
        <div class="stat"><strong>Launcher log</strong><span><code id="log-launcher-path"></code></span></div>
        <div class="stat"><strong>Desktop log</strong><span><code id="log-desktop-path"></code></span></div>
      </div>
      <pre id="status-log-tail" aria-label="Recent engine log" tabindex="0" hidden></pre>
      <div class="actions">
        <button type="button" id="open-logs">Open log folder</button>
      </div>
    </section>
    <section class="card">
      <h2>Downloads</h2>
      <p class="note">Downloads save to <code id="downloads-dir"></code> with collision-safe filenames.</p>
      <div id="download-last" class="stat" hidden>
        <strong>Last download</strong>
        <span id="download-last-status"></span>
        <p class="note" id="download-last-detail"></p>
      </div>
      <p id="download-empty" class="note">No downloads from this desktop session yet.</p>
      <div class="actions"><button type="button" id="open-downloads">Open downloads folder</button></div>
    </section>
    <section class="card">
      <h2>Updates and ownership</h2>
      <p id="status-update-note"></p>
      <p class="note">External links open in your system browser. One-time browser sessions are creation-only explicit actions through the local discovery credential.</p>
    </section>
  </div>`;
  bindServiceControls(() => lastState);
  const feedback = document.querySelector("#status-feedback");
  document.querySelector("#open-console").addEventListener("click", async () => {
    try {
      await invoke("desktop_open_console");
    } catch (error) {
      feedback.innerHTML = actionErrorPanel(errorText(error));
    }
  });
  document.querySelector("#open-browser").addEventListener("click", async (event) => {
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
  document.getElementById("restore-access").addEventListener("click", openRecoveryDialog);
  for (const [id, command] of [["show-setup", "desktop_show_setup"], ["start-user", "desktop_prepare"]]) {
    document.getElementById(id).addEventListener("click", async (event) => {
      const button = event.currentTarget;
      button.disabled = true;
      try {
        await invoke(command);
        await refreshStatus(true);
      } catch (error) {
        feedback.innerHTML = actionErrorPanel(errorText(error));
      } finally {
        button.disabled = false;
      }
    });
  }
  document.querySelector("#recheck").addEventListener("click", async (event) => {
    const button = event.currentTarget;
    const wasFocused = document.activeElement === button;
    button.disabled = true;
    try {
      await refreshStatus(true);
    } finally {
      button.disabled = Boolean(lastState?.busy);
      if (wasFocused && !button.disabled && document.activeElement === document.body) {
        button.focus();
      }
    }
  });
  document.querySelector("#quit-dialog").addEventListener("click", async () => {
    try {
      await invoke("desktop_open_quit");
    } catch (error) {
      feedback.innerHTML = actionErrorPanel(errorText(error));
    }
  });
  document.querySelector("#open-logs").addEventListener("click", () => openLogs(feedback));
  document.querySelector("#open-downloads").addEventListener("click", async () => {
    try {
      await invoke("desktop_open_downloads");
    } catch (error) {
      feedback.innerHTML = actionErrorPanel(errorText(error));
    }
  });
  document.querySelector("#install-service").addEventListener("click", async (event) => {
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

function patchStatus(state) {
  const engine = state;
  const phase = engine.adminAccessBlocked ? "blocked" : engine.phase === "failed" ? "unavailable" : engine.phase;
  const userOffline = !engine.serviceMode && !engine.engineUrl;
  const recheckBtn = document.querySelector("#recheck");
  const quitBtn = document.querySelector("#quit-dialog");
  const fallbackFocus = state.busy ? quitBtn : recheckBtn;

  setText(document.querySelector("#status-desktop-version"), state.desktopVersion || "");
  patchPhaseBadge(document.querySelector("#status-phase-badge"), phase);
  setText(
    document.querySelector("#status-summary"),
    state.notice || state.error || "The engine is connected through the loopback admin listener and local discovery credential.",
  );
  patchAlertContainer(document.querySelector("#status-action-error"), state.actionError);

  setText(document.querySelector("#stat-expected-version"), engine.expectedVersion || "Unknown");
  setText(document.querySelector("#stat-running-version"), engine.runningVersion || "Unavailable");
  setText(
    document.querySelector("#stat-build-match"),
    !engine.runningVersion ? "Unavailable" : engine.matchOk ? "Matches" : "Mismatch",
  );
  setText(
    document.querySelector("#stat-mode"),
    engine.serviceMode ? "Service mode · " + (engine.serviceManager || "") : "User mode",
  );
  setText(
    document.querySelector("#stat-ownership"),
    userOffline
      ? "Unavailable"
      : engine.desktopManaged
        ? (engine.serviceMode ? "Desktop package · service" : engine.engineOwned ? "Started by this desktop" : "Reconnected desktop engine")
        : engine.owner === "package"
          ? "System package"
          : "External user process",
  );
  setText(document.querySelector("#stat-public-address"), engine.publicAddress || "Unavailable");
  setText(document.querySelector("#stat-admin-url"), engine.engineUrl || "Unavailable");
  setText(
    document.querySelector("#stat-tray"),
    state.trayAvailable ? "Available" : "Unavailable — closing opens the quit prompt",
  );

  const fallbackBanner = document.querySelector("#status-public-fallback");
  if (engine.publicFallback) {
    const key = `${engine.preferredPublicPort || ""}|${engine.publicAddress || ""}`;
    if (fallbackBanner.dataset.fallbackKey !== key) {
      fallbackBanner.dataset.fallbackKey = key;
      fallbackBanner.innerHTML = `Preferred public port ${escapeHtml(engine.preferredPublicPort)} was unavailable. Using <strong>${escapeHtml(engine.publicAddress)}</strong> for this engine session; the choice stays stable until the engine restarts.`;
    }
    fallbackBanner.hidden = false;
  } else {
    fallbackBanner.hidden = true;
  }

  setDisabled(recheckBtn, Boolean(state.busy), quitBtn);
  setText(recheckBtn, state.busy ? "Working…" : "Recheck engine");
  setVisible(document.querySelector("#restore-access"), Boolean(engine.adminAccessBlocked), fallbackFocus);
  setVisible(document.querySelector("#show-setup"), Boolean(engine.setupRequired), fallbackFocus);
  setVisible(
    document.querySelector("#start-user"),
    Boolean(userOffline && !engine.adminAccessBlocked && !state.busy),
    fallbackFocus,
  );
  setVisible(document.querySelector("#open-console"), engine.phase === "ready", fallbackFocus);
  setVisible(
    document.querySelector("#open-browser"),
    Boolean(engine.engineUrl && !engine.adminAccessBlocked),
    fallbackFocus,
  );

  setText(
    document.querySelector("#service-card-title"),
    engine.serviceMode ? "Host service" : "Install as service",
  );
  const actions = engine.serviceActions || [];
  const showServiceControls = Boolean(engine.serviceMode && actions.length);
  const showServiceManagerNote = Boolean(engine.serviceMode && !actions.length);
  const showServiceBlocked = Boolean(!engine.serviceMode && engine.adminAccessBlocked);
  const showServiceOffline = Boolean(!engine.serviceMode && !engine.adminAccessBlocked && userOffline);
  const showServiceInstall = Boolean(!engine.serviceMode && !engine.adminAccessBlocked && !userOffline && engine.serviceSupported);
  const showServiceUnsupported = Boolean(!engine.serviceMode && !engine.adminAccessBlocked && !userOffline && !engine.serviceSupported);

  setVisible(document.querySelector("#service-controls-panel"), showServiceControls, fallbackFocus);
  for (const button of app.querySelectorAll("#service-controls-panel [data-service]")) {
    const key = button.dataset.service;
    setVisible(button, showServiceControls && actions.includes(key), fallbackFocus);
    setDisabled(button, Boolean(state.busy || servicePending), fallbackFocus);
  }
  setText(
    document.querySelector("#service-controls-note"),
    actions.includes("start")
      ? "Starts the installed Mac service. macOS will ask for administrator permission."
      : "Service controls leave applications running. To stop applications too, choose Quit…",
  );

  setVisible(document.querySelector("#service-manager-note"), showServiceManagerNote, fallbackFocus);
  setText(
    document.querySelector("#service-manager-note"),
    `Check the registered service in ${engine.serviceManager || "the host service manager"}.`,
  );
  setVisible(document.querySelector("#service-blocked-note"), showServiceBlocked, fallbackFocus);
  setVisible(document.querySelector("#service-offline-note"), showServiceOffline, fallbackFocus);
  setVisible(document.querySelector("#service-install-panel"), showServiceInstall, fallbackFocus);
  setText(
    document.querySelector("#service-install-desc"),
    showServiceInstall
      ? "Currently running under your account. Installing a service briefly interrupts the console while applications stay running. The service starts at boot."
      : "",
  );
  setText(document.querySelector("#service-install-command"), engine.serviceInstallCommand || "");
  const installBtn = document.querySelector("#install-service");
  if (!installPending) {
    setDisabled(installBtn, !(state.serviceInstallAllowed && !state.busy), fallbackFocus);
    setText(installBtn, "Install as service");
  }
  setVisible(document.querySelector("#service-unsupported"), showServiceUnsupported, fallbackFocus);

  setText(document.querySelector("#log-engine-path"), engine.engineLog || "");
  setText(document.querySelector("#log-launcher-path"), engine.launcherLog || "");
  setText(document.querySelector("#log-desktop-path"), engine.desktopLog || "");
  const logPre = document.querySelector("#status-log-tail");
  const nextLogTail = engine.logTail || "";
  if (nextLogTail) {
    logPre.hidden = false;
    if (logPre.textContent !== nextLogTail) {
      const scrollTop = logPre.scrollTop;
      const scrollLeft = logPre.scrollLeft;
      logPre.textContent = nextLogTail;
      logPre.scrollTop = scrollTop;
      logPre.scrollLeft = scrollLeft;
    }
  } else {
    setVisible(logPre, false, fallbackFocus);
    setText(logPre, "");
  }

  setText(document.querySelector("#downloads-dir"), state.downloadsDir || "Unavailable");
  const hasDownload = Boolean(state.lastDownload);
  document.querySelector("#download-last").hidden = !hasDownload;
  document.querySelector("#download-empty").hidden = hasDownload;
  if (hasDownload) {
    const statusText = state.lastDownload.success === true
      ? "saved"
      : state.lastDownload.success === false
        ? "failed"
        : "in progress";
    setText(
      document.querySelector("#download-last-status"),
      `${state.lastDownload.suggestedName || "Download"} · ${statusText}`,
    );
    setText(
      document.querySelector("#download-last-detail"),
      `${state.lastDownload.path || ""}${state.lastDownload.error ? " — " + state.lastDownload.error : ""}`,
    );
  }
  setText(document.querySelector("#status-update-note"), engine.desktopUpdateNote || "");
}

function renderStatus(state) {
  if (!app.querySelector("#status-view")) {
    mountStatus();
  }
  patchStatus(state);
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
  refreshStatus(true);
  window.addEventListener("focus", () => refreshStatus(true));
  statusTimer = setInterval(() => { if (!document.hidden) refreshStatus(true); }, 5000);
  window.addEventListener("beforeunload", () => clearInterval(statusTimer));
}

let lastQuitProblem = "";
let lastQuitState = null;

function mountQuit() {
  app.innerHTML = `<section class="card" id="quit-view">
    <div class="brand-title">${brandLogo(32)}<h1>Quit Neosco Launcher?</h1></div>
    <div id="quit-feedback" role="status" aria-live="polite"></div>
    <div id="quit-running-choices" hidden>
      <div class="quit-choice" id="quit-choice-leave">
        <strong>Keep everything running</strong>
        <p>Close only this window. Leave the engine and applications as they are.</p>
        <button type="button" id="quit-leave">Quit desktop only</button>
      </div>
      <div class="quit-choice" id="quit-choice-stop">
        <strong id="quit-stop-title">Stop applications only</strong>
        <p id="quit-stop-desc"></p>
        <button type="button" class="danger" id="quit-stop">Stop applications and quit</button>
      </div>
      <div class="quit-choice" id="quit-choice-engine" hidden>
        <strong>Stop everything</strong>
        <p>This desktop reconnected to an existing local engine. Stop its applications and close both listeners.</p>
        <button type="button" class="danger" id="quit-engine"></button>
      </div>
      <div class="quit-choice" id="quit-choice-service" hidden>
        <strong>Stop everything</strong>
        <p>Stop applications and the Mac service. Both ports close. The service stays installed and can start again at boot.</p>
        <button type="button" class="danger" id="quit-service"></button>
      </div>
    </div>
    <div id="quit-offline-panel" hidden>
      <p class="banner warn" id="quit-offline-banner"></p>
      <p>The desktop cannot verify application shutdown. Quitting closes only this app.</p>
      <button type="button" id="quit-leave-offline">Quit desktop only</button>
    </div>
    <div class="actions">
      <button type="button" id="quit-restore" hidden>Restore loopback admin access</button>
      <button type="button" class="primary" id="manage-service" hidden>Desktop status and service</button>
      <button type="button" id="quit-recheck" hidden>Check again</button>
      <button type="button" id="quit-cancel">Cancel</button>
    </div>
  </section>`;
  const feedback = document.querySelector("#quit-feedback");
  const runQuit = async (choice) => {
    if (quitPending) return;
    quitPending = true;
    const buttons = app.querySelectorAll("button");
    buttons.forEach((button) => { button.disabled = true; });
    feedback.dataset.alertMessage = "";
    feedback.textContent = choice === "leave-running" ? "Quitting…" : "Stopping applications and checking the result…";
    try {
      await invoke("desktop_quit", { choice, enginePid: lastQuitState?.enginePid ?? null });
    } catch (error) {
      quitPending = false;
      await renderQuit(errorText(error));
      if (document.activeElement === document.body) {
        focusFallback(document.querySelector("#quit-cancel"));
      }
    }
  };
  document.querySelector("#quit-recheck").addEventListener("click", () => renderQuit(lastQuitProblem));
  document.querySelector("#quit-engine").addEventListener("click", () => runQuit("stop-desktop"));
  document.querySelector("#quit-restore").addEventListener("click", openRecoveryDialog);
  document.querySelector("#manage-service").addEventListener("click", async () => {
    try {
      await invoke("desktop_open_status");
      await invoke("desktop_cancel_quit");
    } catch (error) {
      feedback.dataset.alertMessage = "";
      feedback.innerHTML = actionErrorPanel(errorText(error));
    }
  });
  document.querySelector("#quit-stop").addEventListener("click", () => runQuit("stop-apps"));
  document.querySelector("#quit-service").addEventListener("click", () => runQuit("stop-service"));
  document.querySelector("#quit-leave").addEventListener("click", () => runQuit("leave-running"));
  document.querySelector("#quit-leave-offline").addEventListener("click", () => runQuit("leave-running"));
  document.querySelector("#quit-cancel").addEventListener("click", async () => {
    try {
      await invoke("desktop_cancel_quit");
    } catch (error) {
      feedback.dataset.alertMessage = "";
      feedback.innerHTML = actionErrorPanel(errorText(error));
    }
  });
}

function patchQuit(state, problem) {
  const canStopService = Boolean(state.serviceActions?.includes("stop"));
  const running = Boolean(state.engineUrl) && !state.busy && !state.adminAccessBlocked &&
    ["ready", "service-mismatch", "package-mismatch"].includes(state.phase);
  const reconnected = Boolean(
    running && !state.serviceMode && state.desktopManaged && !state.engineOwned && state.enginePid && state.matchOk,
  );
  const offline = state.busy ? "An engine operation is in progress. Check again when it finishes."
    : state.error || state.notice || "The engine is unavailable. Applications may still be running.";
  const stopOwned = Boolean(state.engineOwned && !state.serviceMode);
  const cancelBtn = document.querySelector("#quit-cancel");

  patchAlertContainer(document.querySelector("#quit-feedback"), problem);
  setVisible(document.querySelector("#quit-running-choices"), running, cancelBtn);
  setVisible(document.querySelector("#quit-offline-panel"), !running, cancelBtn);

  setText(document.querySelector("#quit-stop-title"), stopOwned ? "Stop everything" : "Stop applications only");
  setText(
    document.querySelector("#quit-stop-desc"),
    stopOwned
      ? "Stop applications and the local engine. The console and public listener will close."
      : "Leave the engine running. The console at " + (state.engineUrl || "") + " remains available if the engine is running.",
  );
  setText(
    document.querySelector("#quit-stop"),
    !running ? "" : stopOwned ? "Stop everything and quit" : "Stop applications and quit",
  );
  const showEngine = running && reconnected;
  const showService = running && canStopService;
  setVisible(document.querySelector("#quit-choice-engine"), showEngine, cancelBtn);
  setText(document.querySelector("#quit-engine"), showEngine ? "Stop everything and quit" : "");
  setVisible(document.querySelector("#quit-choice-service"), showService, cancelBtn);
  setText(document.querySelector("#quit-service"), showService ? "Stop everything and quit" : "");

  setText(document.querySelector("#quit-offline-banner"), offline);
  setDisabled(document.querySelector("#quit-leave-offline"), Boolean(state.busy || quitPending), cancelBtn);

  const showRecoveryActions = Boolean(problem || !running);
  setVisible(document.querySelector("#quit-restore"), Boolean(state.adminAccessBlocked), cancelBtn);
  setVisible(document.querySelector("#manage-service"), showRecoveryActions, cancelBtn);
  setVisible(document.querySelector("#quit-recheck"), showRecoveryActions, cancelBtn);

  for (const id of ["quit-leave", "quit-stop", "quit-engine", "quit-service", "quit-restore", "manage-service", "quit-recheck", "quit-cancel"]) {
    setDisabled(document.getElementById(id), Boolean(quitPending), cancelBtn);
  }
}

async function renderQuit(problem = "") {
  let state;
  try {
    state = await invoke("desktop_state", { refreshService: true });
  } catch (error) {
    state = { error: errorText(error) };
  }
  if (quitPending) return;
  if (problem && !problem.includes("unconfirmed")) problem += " Shutdown remains unconfirmed.";
  lastQuitState = state;
  lastQuitProblem = problem;
  if (!app.querySelector("#quit-view")) {
    mountQuit();
  }
  patchQuit(state, problem);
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
  window.addEventListener("keydown", (event) => {
    if (event.key !== "Escape" || event.defaultPrevented) return;
    if (quitPending || recoveryPending || document.querySelector("dialog[open]")) return;
    event.preventDefault();
    void invoke("desktop_cancel_quit").catch((error) => {
      const feedback = document.querySelector("#quit-feedback");
      if (feedback) {
        feedback.dataset.alertMessage = "";
        feedback.innerHTML = actionErrorPanel(errorText(error));
      }
    });
  });
} else {
  prepareMain();
}
