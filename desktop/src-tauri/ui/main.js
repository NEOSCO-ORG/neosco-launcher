const invoke = (command, args = {}) =>
  window.__TAURI__.core.invoke(command, args);
const mode = new URLSearchParams(location.search).get("mode") || "main";
const app = document.querySelector("#app");
const desktopTitle = "Neosco Launcher Desktop";

function setDesktopTitle(section) {
  const next = section ? `${section} - ${desktopTitle}` : desktopTitle;
  if (document.title !== next) {
    document.title = next;
  }
}

function normalizeTheme(value) {
  return value === "light" || value === "dark" ? value : "system";
}

function applyDesktopTheme(value) {
  const next = normalizeTheme(value);
  document.documentElement.dataset.theme = next;
  return next;
}

function syncThemeFromState(state) {
  if (typeof state?.theme === "string") {
    applyDesktopTheme(state.theme);
  }
}

if (typeof window.__NEOSCO_THEME__ === "string") {
  applyDesktopTheme(window.__NEOSCO_THEME__);
}
window.addEventListener("neosco-theme", (event) => {
  applyDesktopTheme(event?.detail);
});
const escapeHtml = (value) =>
  String(value ?? "").replace(/[&<>"']/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  })[character]);
const brandLogo = (size = 28) =>
  `<img class="brand-logo" src="logo.png" alt="" width="${size}" height="${size}">`;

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

let statusRefs = null;
let announceFrame = 0;

function clearStatusView() {
  delete app.dataset.view;
  statusRefs = null;
}

function announceStatus(message) {
  const announcer = document.querySelector("#status-announcer");
  const text = String(message || "").trim();
  if (!announcer || !text) return;
  if (announceFrame) {
    cancelAnimationFrame(announceFrame);
    announceFrame = 0;
  }
  if (announcer.textContent === text) {
    announcer.textContent = "";
    announceFrame = requestAnimationFrame(() => {
      announceFrame = 0;
      announcer.textContent = text;
    });
  } else {
    announcer.textContent = text;
  }
}

function renderLoading(title, message) {
  app.innerHTML = `<section class="card">
    <div class="brand-title">${brandLogo(32)}<h1>${escapeHtml(title)}</h1></div>
    <p role="status" aria-busy="true">${escapeHtml(message)}</p>
  </section>`;
}

function renderError(message) {
  setDesktopTitle("Error");
  clearStatusView();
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

function logsBlock(state, headingLevel = 2) {
  const level =
    Number.isInteger(headingLevel) && headingLevel >= 1 && headingLevel <= 6
      ? headingLevel
      : 2;
  const headingTag = `h${level}`;
  return `<${headingTag} class="logs-heading">Engine logs</${headingTag}>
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
  setDesktopTitle("First-run setup");
  clearStatusView();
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
  install: "Install as service",
  upgrade: "Upgrade service",
  restart: "Restart service",
  stop: "Stop service",
  start: "Start service",
};
let servicePending = false;
let installPending = false;
let quitPending = false;
let updateCheckPending = false;
let updateApplyPending = false;
let latestDesktopUpdate = null;

function updateEffectCopy(state) {
  if (state?.phase === "service-stopped") {
    return "The verified app bundle will be replaced while the Mac service remains stopped. Running applications stay untouched. macOS may ask for administrator permission.";
  }
  if (state?.serviceMode && state?.serviceManager === "launchd") {
    return "The Mac service will briefly restart with the new build while running applications stay online. macOS will ask for administrator permission.";
  }
  if (state?.serviceMode && state?.serviceManager === "windows") {
    return "The Windows service will briefly stop and restart with the new build while running applications stay online. Windows will ask for administrator permission.";
  }
  return "The desktop app will verify and run the signed installer, restart any desktop-owned user engine without stopping applications, and relaunch.";
}

function safeReleaseHref(raw) {
  if (!raw) return "";
  try {
    const parsed = new URL(String(raw));
    if (
      parsed.protocol === "https:" &&
      parsed.hostname.toLowerCase() === "github.com"
    ) {
      return parsed.href;
    }
  } catch {
    return "";
  }
  return "";
}

function updatePanelMarkup(update, state) {
  if (!update) return "";
  if (update.available && update.installerAvailable && update.supported) {
    const commit = update.commit ? ` · ${escapeHtml(String(update.commit).slice(0, 12))}` : "";
    const notes = update.notes ? `<p class="note">${escapeHtml(update.notes)}</p>` : "";
    return `<div class="update-box">
      <div class="stat">
        <strong>Version ${escapeHtml(update.version)} available</strong>
        <span>${escapeHtml(update.current || state?.desktopVersion || "")} → ${escapeHtml(update.version)}${commit}</span>
        ${notes}
      </div>
      <div class="actions">
        <button type="button" class="primary" data-update-apply ${state?.busy || updateApplyPending ? "disabled" : ""}>Update to ${escapeHtml(update.version)}</button>
      </div>
    </div>`;
  }
  if (update.available) {
    const href = safeReleaseHref(update.releaseUrl);
    const reason = !update.supported
      ? "One-click desktop updates are available on Windows and macOS."
      : "This release does not include signed desktop installer metadata for one-click install.";
    return `<div class="update-box">
      <div class="stat">
        <strong>Version ${escapeHtml(update.version)} available</strong>
        <p class="note">${escapeHtml(reason)}</p>
        ${href ? `<p class="note"><a href="${escapeHtml(href)}" target="_blank" rel="noreferrer">Download installer for ${escapeHtml(update.version)} ↗</a></p>` : ""}
      </div>
    </div>`;
  }
  if (update.error) {
    return `<div class="banner warn" role="status">${escapeHtml(update.error)}</div>`;
  }
  const current = update.version || update.current || state?.desktopVersion || "";
  return `<p class="note">Desktop app is up to date${current ? ` (${escapeHtml(current)})` : ""}.</p>`;
}

function reviewDesktopUpdate(update, state, triggerButton) {
  if (!update || !update.version || !update.sha256) return;
  if (document.querySelector("dialog[open]")) return;
  const dialog = document.createElement("dialog");
  dialog.setAttribute("aria-labelledby", "update-review-title");
  dialog.setAttribute("aria-describedby", "update-review-effect");
  const commit = update.commit ? ` · ${escapeHtml(String(update.commit).slice(0, 12))}` : "";
  const notes = update.notes ? `<p>${escapeHtml(update.notes)}</p>` : "";
  dialog.innerHTML = `<form method="dialog" id="update-review-form">
    <h2 id="update-review-title">Update desktop to ${escapeHtml(update.version)}?</h2>
    <div class="service-build">${escapeHtml(update.current || state?.desktopVersion || "")} → ${escapeHtml(update.version)}${commit}</div>
    <p id="update-review-effect">${escapeHtml(updateEffectCopy(state))}</p>
    <div class="stat"><strong>Verified installer SHA-256</strong><span><code>${escapeHtml(update.sha256)}</code></span></div>
    ${notes}
    <div id="update-review-feedback" role="alert" aria-live="assertive"></div>
    <div class="actions">
      <button type="button" id="update-review-cancel" autofocus>Cancel</button>
      <button type="button" class="primary" id="update-review-confirm">Install update</button>
    </div>
  </form>`;
  document.body.append(dialog);
  const cancelBtn = dialog.querySelector("#update-review-cancel");
  const confirmBtn = dialog.querySelector("#update-review-confirm");
  const feedback = dialog.querySelector("#update-review-feedback");
  const close = () => {
    if (updateApplyPending) return;
    dialog.close();
  };
  dialog.addEventListener("cancel", (event) => {
    if (updateApplyPending) {
      event.preventDefault();
    }
  });
  dialog.addEventListener("close", () => {
    dialog.remove();
    if (triggerButton && triggerButton.isConnected) {
      triggerButton.focus();
    }
  }, { once: true });
  cancelBtn.addEventListener("click", close);
  confirmBtn.addEventListener("click", async () => {
    if (updateApplyPending) return;
    updateApplyPending = true;
    cancelBtn.disabled = true;
    confirmBtn.disabled = true;
    confirmBtn.textContent = "Downloading & verifying…";
    feedback.innerHTML = `<p class="note" role="status">Downloading and verifying the signed installer…</p>`;
    try {
      await invoke("desktop_apply_update", {
        version: update.version,
        sha256: update.sha256,
      });
      feedback.innerHTML = `<p class="note" role="status">Installing verified update and relaunching…</p>`;
    } catch (error) {
      updateApplyPending = false;
      cancelBtn.disabled = false;
      confirmBtn.disabled = false;
      confirmBtn.textContent = "Install update";
      feedback.innerHTML = actionErrorPanel(errorText(error));
      cancelBtn.focus();
    }
  });
  dialog.showModal();
  cancelBtn.focus();
}

function bindUpdateApply(container, update, state) {
  const applyButton = container?.querySelector("[data-update-apply]");
  if (!applyButton || !update) return;
  applyButton.addEventListener("click", () => {
    reviewDesktopUpdate(update, state, applyButton);
  });
}

async function runDesktopUpdateCheck({
  button,
  container,
  feedback,
  state,
  autoReview = false,
}) {
  if (updateCheckPending || updateApplyPending) return null;
  updateCheckPending = true;
  if (button) {
    button.disabled = true;
    button.textContent = "Checking…";
  }
  if (feedback) feedback.innerHTML = "";
  try {
    const update = await invoke("desktop_check_update");
    latestDesktopUpdate = update;
    if (container) {
      container.innerHTML = updatePanelMarkup(update, state);
      bindUpdateApply(container, update, state);
    }
    if (autoReview && update?.available && update.installerAvailable && update.supported) {
      const trigger = container?.querySelector("[data-update-apply]") || button;
      reviewDesktopUpdate(update, state, trigger);
    }
    return update;
  } catch (error) {
    if (feedback) feedback.innerHTML = actionErrorPanel(errorText(error));
    return null;
  } finally {
    updateCheckPending = false;
    if (button) {
      button.disabled = false;
      button.textContent = "Check for updates";
    }
  }
}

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

function confirmDesktopDialog({
  title,
  subtitle = "",
  effect = "",
  bodyHtml = "",
  note = "",
  checkboxLabel = "",
  confirmLabel = "Confirm",
  cancelLabel = "Cancel",
  danger = false,
  triggerButton = null,
  canCancel = () => true,
  idPrefix = "review",
}) {
  if (document.querySelector("dialog[open]")) return Promise.resolve(false);
  const opener =
    triggerButton instanceof HTMLElement
      ? triggerButton
      : document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null;
  const dialog = document.createElement("dialog");
  const titleId = `${idPrefix}-title`;
  const effectId = `${idPrefix}-effect`;
  const checkboxId = `${idPrefix}-confirm-check`;
  dialog.setAttribute("aria-labelledby", titleId);
  if (effect) {
    dialog.setAttribute("aria-describedby", effectId);
  }
  const hasCheckbox = Boolean(checkboxLabel);
  dialog.innerHTML = `<form method="dialog">
    <h2 id="${titleId}">${escapeHtml(title)}</h2>
    ${subtitle ? `<div class="service-build">${subtitle}</div>` : ""}
    ${effect ? `<p id="${effectId}">${escapeHtml(effect)}</p>` : ""}
    ${bodyHtml}
    ${note ? `<p>${escapeHtml(note)}</p>` : ""}
    ${hasCheckbox ? `<label class="toggle"><input type="checkbox" id="${checkboxId}" />${escapeHtml(checkboxLabel)}</label>` : ""}
    <div class="actions">
      <button type="submit" value="cancel" autofocus>${escapeHtml(cancelLabel)}</button>
      <button type="submit" class="${danger ? "danger" : "primary"}" value="confirm"${hasCheckbox ? " disabled" : ""}>${escapeHtml(confirmLabel)}</button>
    </div>
  </form>`;
  document.body.append(dialog);
  const cancelBtn = dialog.querySelector('button[value="cancel"]');
  const confirmBtn = dialog.querySelector('button[value="confirm"]');
  const checkbox = hasCheckbox ? dialog.querySelector(`#${checkboxId}`) : null;
  if (checkbox && confirmBtn) {
    checkbox.addEventListener("change", () => {
      confirmBtn.disabled = !checkbox.checked;
    });
  }
  dialog.addEventListener("cancel", (event) => {
    if (!canCancel()) {
      event.preventDefault();
    }
  });
  return new Promise((resolve) => {
    dialog.addEventListener("close", () => {
      dialog.remove();
      if (opener && opener.isConnected) {
        opener.focus();
      }
      resolve(dialog.returnValue === "confirm" && (!checkbox || checkbox.checked));
    }, { once: true });
    dialog.showModal();
    cancelBtn?.focus();
  });
}

function reviewService(state, action, button) {
  if (action === "start") return Promise.resolve(true);
  const stop = action === "stop";
  const install = action === "install";
  const effect = stop
    ? "The console and public listener will close until the service starts again. The service stays installed and can start at boot."
    : install
      ? "Installing the host service briefly interrupts the console and public listener while switching from your user account to a boot service."
      : "The console and public listener will briefly go offline. The desktop will reconnect after it verifies the new process and version.";
  const versionLine = install
    ? escapeHtml(state.expectedVersion || state.runningVersion || "Host service")
    : `${escapeHtml(state.runningVersion || "Current Mac service")}${action === "upgrade" ? " → " + escapeHtml(state.expectedVersion) : ""}`;
  const note = install
    ? "Application processes stay running. Your system will prompt for administrator privileges."
    : "Application processes stay running. macOS will ask for administrator permission.";
  return confirmDesktopDialog({
    title: `${serviceLabels[action]}?`,
    subtitle: versionLine,
    effect,
    note,
    checkboxLabel: stop
      ? "I understand that stopping the host service closes the console and public listener"
      : "",
    confirmLabel: `Confirm ${action}`,
    danger: stop,
    triggerButton: button,
    idPrefix: "review",
  });
}

async function runServiceAction(button, state) {
  if (servicePending || !state) return;
  servicePending = true;
  const action = button.dataset.service;
  const progress = document.querySelector("#service-progress");
  const enabled = app.querySelectorAll("button:enabled");
  let completedInStatus = false;
  try {
    if (!await reviewService(state, action, button)) return;
    enabled.forEach((item) => { item.disabled = true; });
    if (progress) {
      progress.textContent = "Checking the service, requesting permission and verifying the result…";
    }
    const next = await invoke("desktop_control_service", {
      request: {
        action,
        enginePid: state.enginePid ?? null,
        expectedVersion: state.expectedVersion,
        runningVersion: state.runningVersion ?? null,
      },
    });
    if (mode === "status") {
      completedInStatus = true;
      if (progress && progress.isConnected) progress.textContent = "";
      const prevState = lastState;
      lastState = next;
      renderStatus(next, prevState);
    } else if (next.phase === "ready" && !next.actionError) {
      await prepareMain();
    } else {
      renderMainNotice(next);
    }
  } catch (error) {
    if (progress && progress.isConnected) {
      progress.innerHTML = actionErrorPanel(errorText(error));
    }
  } finally {
    servicePending = false;
    if (mode === "status" && statusRefs && lastState) {
      syncStatusButtonStates(lastState);
      if (!completedInStatus) {
        enabled.forEach((item) => {
          if (item.isConnected && !item.matches("#recheck, #install-service, [data-service]")) {
            item.disabled = false;
          }
        });
      }
    } else {
      enabled.forEach((item) => { item.disabled = false; });
    }
  }
}

function bindServiceControls(state) {
  for (const button of app.querySelectorAll("[data-service]")) {
    button.addEventListener("click", () => runServiceAction(button, state));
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
  clearStatusView();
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
  setDesktopTitle(title);
  app.innerHTML = `<section class="card">
    <div class="row"><div class="brand-title">${brandLogo(28)}<h1>${title}</h1></div><span class="spacer"></span>${phaseBadge(state.adminAccessBlocked ? "blocked" : state.phase)}</div>
    <div class="banner ${failed ? "error" : "warn"}" role="${failed ? "alert" : "status"}">${escapeHtml(state.notice || state.error || "The engine is not ready.")}</div>
    ${actionErrorPanel(state.actionError)}
    <div class="grid">
      <div class="stat"><strong>Desktop bundled version</strong><span>${escapeHtml(state.expectedVersion)}</span></div>
      <div class="stat"><strong>Running engine version</strong><span>${escapeHtml(state.runningVersion || "Unavailable")}</span></div>
      <div class="stat"><strong>Engine mode</strong><span>${state.serviceMode ? "Service mode · " + escapeHtml(state.serviceManager || "") : "User mode"}</span></div>
      <div class="stat"><strong>Engine URL</strong><span>${escapeHtml(state.engineUrl || "Unavailable")}</span></div>
    </div>
    ${serviceControls(state)}
    <div id="notice-update">${updatePanelMarkup(latestDesktopUpdate || state.desktopUpdate, state)}</div>
    <div class="actions">
      ${state.adminAccessBlocked ? '<button type="button" class="primary" id="reset-admin-access">Restore loopback admin access</button>' : ""}
      <button type="button" class="${state.adminAccessBlocked || state.serviceActions?.length ? "" : "primary"}" id="retry">Check again</button>
      <button type="button" id="check-updates-main">Check for updates</button>
      ${(service || pkg) && state.engineUrl ? '<button type="button" id="open-browser">Open existing console in browser</button>' : ""}
      <button type="button" id="open-status">Desktop status and service</button>
      ${failed ? '<button type="button" id="open-logs-main">Open log folder</button>' : ""}
      <button type="button" id="quit-dialog">Quit…</button>
    </div>
    <div id="notice-feedback" role="status" aria-live="polite"></div>
    ${logsBlock(state)}
  </section>`;
  const feedback = document.querySelector("#notice-feedback");
  const noticeUpdate = document.querySelector("#notice-update");
  const checkUpdatesMain = document.querySelector("#check-updates-main");
  bindUpdateApply(noticeUpdate, latestDesktopUpdate || state.desktopUpdate, state);
  checkUpdatesMain?.addEventListener("click", () => {
    void runDesktopUpdateCheck({
      button: checkUpdatesMain,
      container: noticeUpdate,
      feedback,
      state,
    });
  });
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
  clearStatusView();
  app.innerHTML = `<section class="card loading"><img class="brand-logo loading-logo" src="logo.png" alt="" width="56" height="56"><h1>Neosco Launcher</h1><p>Discovering or starting the local engine…</p></section>`;
  try {
    const state = await invoke("desktop_prepare");
    syncThemeFromState(state);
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
let recheckPending = false;
let lastRefreshHadError = false;

function effectiveStatusPhase(state) {
  return state.adminAccessBlocked
    ? "blocked"
    : state.phase === "failed"
      ? "unavailable"
      : state.phase;
}

function servicePanelKey(engine, userOffline) {
  if (engine.serviceMode) {
    const actions = engine.serviceActions || [];
    return actions.length
      ? `controls:${actions.join(",")}`
      : `manager:${engine.serviceManager || ""}`;
  }
  if (engine.adminAccessBlocked) return "blocked";
  if (userOffline) return "user-offline";
  if (engine.serviceSupported) return "install";
  return "unsupported";
}

function servicePanelMarkup(engine, userOffline) {
  if (engine.serviceMode) {
    return (
      serviceControls(engine) ||
      `<p>Check the registered service in ${escapeHtml(engine.serviceManager || "the host service manager")}.</p>`
    );
  }
  if (engine.adminAccessBlocked) {
    return "<p>Restore local access before installing a service.</p>";
  }
  if (userOffline) {
    return "<p>Connect to the engine before installing a service.</p>";
  }
  if (engine.serviceSupported) {
    return `<p>Currently running under your account. Installing a service briefly interrupts the console while applications stay running. The service starts at boot.</p>
      <details><summary>Manual installation command</summary><code data-field="service-install-command">${escapeHtml(engine.serviceInstallCommand)}</code></details>
      <div class="actions">
        <button type="button" class="primary" id="install-service" ${engine.serviceInstallAllowed && !engine.busy ? "" : "disabled"}>Install as service</button>
        <span class="note">Requires administrator privileges. Your system may prompt for authorization.</span>
      </div>`;
  }
  return '<div class="banner warn">Native host services are not supported on this operating system.</div>';
}

function focusFallbackButton(card, excluded = new Set()) {
  const buttons = Array.from(card.querySelectorAll("button")).filter(
    (button) => !excluded.has(button) && !button.hidden,
  );
  const target =
    buttons.find((button) => !button.disabled) ||
    buttons[0] ||
    (statusRefs?.recheck && !statusRefs.recheck.hidden && !statusRefs.recheck.disabled
      ? statusRefs.recheck
      : statusRefs?.quitDialog);
  if (target && target.isConnected && !target.hidden) {
    target.focus();
  }
}

function syncStatusButtonStates(state) {
  if (!statusRefs || !state) return;
  statusRefs.recheck.disabled = Boolean(state.busy) || recheckPending || servicePending;
  statusRefs.recheck.textContent = state.busy ? "Working…" : "Recheck engine";
  if (!servicePending) {
    for (const button of statusRefs.serviceBody.querySelectorAll("[data-service]")) {
      button.disabled = Boolean(state.busy);
    }
    statusRefs.quitDialog.disabled = false;
    statusRefs.openLogs.disabled = false;
    statusRefs.openDownloads.disabled = false;
    statusRefs.restoreAccess.disabled = false;
    statusRefs.openConsole.disabled = false;
  }
  const installButton = statusRefs.serviceBody.querySelector("#install-service");
  if (installButton && !installPending) {
    installButton.disabled = !(state.serviceInstallAllowed && !state.busy) || servicePending;
    installButton.textContent = "Install as service";
  }
}

function announceStatusChanges(prevState, nextState) {
  const parts = [];
  const prevPhase = effectiveStatusPhase(prevState);
  const nextPhase = effectiveStatusPhase(nextState);
  if (nextPhase !== prevPhase) {
    const [label] = phaseLabels[nextPhase] || [nextPhase || "Unknown"];
    parts.push(`Engine status: ${label}.`);
  }
  const prevError = prevState.actionError || prevState.error || "";
  const nextError = nextState.actionError || nextState.error || "";
  if (nextError && nextError !== prevError) {
    parts.push(nextError);
  }
  const prevDownload = prevState.lastDownload;
  const nextDownload = nextState.lastDownload;
  if (
    nextDownload &&
    (nextDownload.success === true || nextDownload.success === false) &&
    (!prevDownload ||
      prevDownload.path !== nextDownload.path ||
      prevDownload.suggestedName !== nextDownload.suggestedName ||
      prevDownload.success !== nextDownload.success)
  ) {
    const name = nextDownload.suggestedName || "Download";
    if (nextDownload.success === true) {
      parts.push(`Download saved: ${name}.`);
    } else {
      parts.push(
        `Download failed: ${name}${nextDownload.error ? ` — ${nextDownload.error}` : ""}.`,
      );
    }
  }
  if (parts.length) {
    announceStatus(parts.join(" "));
  }
}

function mountStatusView() {
  if (typeof setDesktopTitle === "function") setDesktopTitle("Desktop status and service");
  app.innerHTML = `<div class="row">
      <div class="brand-title">${brandLogo(32)}<div><h1>Neosco Launcher Desktop</h1><p class="note">Desktop shell <span data-field="desktop-version"></span></p></div></div>
      <span class="spacer"></span>
      <span class="badge" data-field="phase-badge"></span>
    </div>
    <section class="card" id="engine-status-card">
      <h2>Engine status</h2>
      <p data-field="engine-summary"></p>
      <div data-field="action-error"></div>
      <div class="grid">
        <div class="stat"><strong>Desktop bundled version</strong><span data-field="expected-version"></span></div>
        <div class="stat"><strong>Running engine version</strong><span data-field="running-version"></span></div>
        <div class="stat"><strong>Build match</strong><span data-field="build-match"></span></div>
        <div class="stat"><strong>Mode</strong><span data-field="engine-mode"></span></div>
        <div class="stat"><strong>Engine ownership</strong><span data-field="engine-ownership"></span></div>
        <div class="stat"><strong>Public listener</strong><span data-field="public-listener"></span></div>
        <div class="stat"><strong>Admin listener</strong><span data-field="admin-listener"></span></div>
        <div class="stat"><strong>Tray restore</strong><span data-field="tray-restore"></span></div>
      </div>
      <div class="banner info" data-field="public-fallback" hidden>Preferred public port <span data-field="preferred-public-port"></span> was unavailable. Using <strong data-field="fallback-public-address"></strong> for this engine session; the choice stays stable until the engine restarts.</div>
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
    <section class="card" id="service-card">
      <h2 data-field="service-heading"></h2>
      <div id="service-body"></div>
      <div id="service-feedback"></div>
    </section>
    <section class="card">
      <h2>Logs and diagnostics</h2>
      <h3>Engine logs</h3>
      <div class="grid">
        <div class="stat"><strong>Engine output log</strong><span><code data-field="engine-log"></code></span></div>
        <div class="stat"><strong>Launcher log</strong><span><code data-field="launcher-log"></code></span></div>
        <div class="stat"><strong>Desktop log</strong><span><code data-field="desktop-log"></code></span></div>
      </div>
      <pre aria-label="Recent engine log" data-field="log-tail" tabindex="0" hidden></pre>
      <div class="actions">
        <button type="button" id="open-logs">Open log folder</button>
      </div>
    </section>
    <section class="card">
      <h2>Downloads</h2>
      <p class="note">Downloads save to <code data-field="downloads-dir"></code> with collision-safe filenames.</p>
      <div class="stat" data-field="last-download" hidden>
        <strong>Last download</strong>
        <span data-field="download-status"></span>
        <p class="note" data-field="download-detail"></p>
      </div>
      <p class="note" data-field="no-downloads">No downloads from this desktop session yet.</p>
      <div class="actions"><button type="button" id="open-downloads">Open downloads folder</button></div>
    </section>
    <section class="card" id="updates-card">
      <h2>Updates and ownership</h2>
      <p data-field="update-note"></p>
      <div id="status-update"></div>
      <div class="actions">
        <button type="button" id="check-updates-status">Check for updates</button>
      </div>
      <div id="status-update-feedback" role="status" aria-live="polite"></div>
      <p class="note">External links open in your system browser. One-time browser sessions are creation-only explicit actions through the local discovery credential.</p>
    </section>`;
  app.dataset.view = "status";
  const q = (selector) => app.querySelector(selector);
  statusRefs = {
    desktopVersion: q('[data-field="desktop-version"]'),
    phaseBadge: q('[data-field="phase-badge"]'),
    engineCard: q("#engine-status-card"),
    engineSummary: q('[data-field="engine-summary"]'),
    actionError: q('[data-field="action-error"]'),
    expectedVersion: q('[data-field="expected-version"]'),
    runningVersion: q('[data-field="running-version"]'),
    buildMatch: q('[data-field="build-match"]'),
    engineMode: q('[data-field="engine-mode"]'),
    engineOwnership: q('[data-field="engine-ownership"]'),
    publicListener: q('[data-field="public-listener"]'),
    adminListener: q('[data-field="admin-listener"]'),
    trayRestore: q('[data-field="tray-restore"]'),
    publicFallback: q('[data-field="public-fallback"]'),
    preferredPublicPort: q('[data-field="preferred-public-port"]'),
    fallbackPublicAddress: q('[data-field="fallback-public-address"]'),
    restoreAccess: q("#restore-access"),
    showSetup: q("#show-setup"),
    startUser: q("#start-user"),
    openConsole: q("#open-console"),
    openBrowser: q("#open-browser"),
    recheck: q("#recheck"),
    quitDialog: q("#quit-dialog"),
    statusFeedback: q("#status-feedback"),
    serviceCard: q("#service-card"),
    serviceHeading: q('[data-field="service-heading"]'),
    serviceBody: q("#service-body"),
    serviceFeedback: q("#service-feedback"),
    engineLog: q('[data-field="engine-log"]'),
    launcherLog: q('[data-field="launcher-log"]'),
    desktopLog: q('[data-field="desktop-log"]'),
    logTail: q('[data-field="log-tail"]'),
    openLogs: q("#open-logs"),
    downloadsDir: q('[data-field="downloads-dir"]'),
    lastDownload: q('[data-field="last-download"]'),
    downloadStatus: q('[data-field="download-status"]'),
    downloadDetail: q('[data-field="download-detail"]'),
    noDownloads: q('[data-field="no-downloads"]'),
    openDownloads: q("#open-downloads"),
    updateNote: q('[data-field="update-note"]'),
    updatesCard: q("#updates-card"),
    statusUpdate: q("#status-update"),
    checkUpdatesStatus: q("#check-updates-status"),
    statusUpdateFeedback: q("#status-update-feedback"),
    serviceKey: null,
    lastActionError: "",
  };

  const feedback = statusRefs.statusFeedback;
  statusRefs.checkUpdatesStatus?.addEventListener("click", () => {
    void runDesktopUpdateCheck({
      button: statusRefs.checkUpdatesStatus,
      container: statusRefs.statusUpdate,
      feedback: statusRefs.statusUpdateFeedback,
      state: lastState,
    });
  });
  statusRefs.openConsole.addEventListener("click", async () => {
    try {
      await invoke("desktop_open_console");
    } catch (error) {
      feedback.innerHTML = actionErrorPanel(errorText(error));
    }
  });
  statusRefs.openBrowser.addEventListener("click", async (event) => {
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
  statusRefs.restoreAccess.addEventListener("click", openRecoveryDialog);
  statusRefs.showSetup.addEventListener("click", async () => {
    statusRefs.showSetup.disabled = true;
    try {
      await invoke("desktop_show_setup");
      await refreshStatus(true);
    } catch (error) {
      feedback.innerHTML = actionErrorPanel(errorText(error));
    } finally {
      statusRefs.showSetup.disabled = false;
    }
  });
  statusRefs.startUser.addEventListener("click", async () => {
    statusRefs.startUser.disabled = true;
    try {
      const state = await invoke("desktop_prepare");
      if (!applyStatusState(state)) {
        await refreshStatus(true);
      }
    } catch (error) {
      feedback.innerHTML = actionErrorPanel(errorText(error));
    } finally {
      statusRefs.startUser.disabled = false;
    }
  });
  statusRefs.recheck.addEventListener("click", async () => {
    const wasFocused = document.activeElement === statusRefs.recheck;
    recheckPending = true;
    statusRefs.recheck.disabled = true;
    try {
      await refreshStatus(true);
    } finally {
      recheckPending = false;
      statusRefs.recheck.disabled = Boolean(lastState?.busy) || servicePending;
      if (wasFocused && !statusRefs.recheck.disabled && document.activeElement === document.body) {
        statusRefs.recheck.focus();
      }
    }
  });
  statusRefs.quitDialog.addEventListener("click", async () => {
    try {
      await invoke("desktop_open_quit");
    } catch (error) {
      feedback.innerHTML = actionErrorPanel(errorText(error));
    }
  });
  statusRefs.openLogs.addEventListener("click", () => openLogs(feedback));
  statusRefs.openDownloads.addEventListener("click", async () => {
    try {
      await invoke("desktop_open_downloads");
    } catch (error) {
      feedback.innerHTML = actionErrorPanel(errorText(error));
    }
  });
  statusRefs.serviceBody.addEventListener("click", async (event) => {
    const serviceButton = event.target.closest("[data-service]");
    if (serviceButton && statusRefs.serviceBody.contains(serviceButton)) {
      await runServiceAction(serviceButton, lastState);
      return;
    }
    const installButton = event.target.closest("#install-service");
    if (!installButton || !statusRefs.serviceBody.contains(installButton)) return;
    if (installPending || !lastState) return;
    installPending = true;
    let confirmed = false;
    let installError = null;
    try {
      confirmed = await reviewService(lastState, "install", installButton);
      if (!confirmed) return;
      installButton.disabled = true;
      installButton.textContent = "Installing…";
      await invoke("desktop_install_service");
    } catch (error) {
      installError = errorText(error);
    } finally {
      installPending = false;
    }
    if (!confirmed) return;
    await refreshStatus();
    const currentButton = statusRefs?.serviceBody.querySelector("#install-service");
    if (currentButton) {
      currentButton.disabled = !(lastState?.serviceInstallAllowed && !lastState?.busy);
      currentButton.textContent = "Install as service";
    }
    if (installError) {
      const currentFeedback = statusRefs?.serviceFeedback;
      if (currentFeedback && lastState?.actionError !== installError) {
        currentFeedback.innerHTML = actionErrorPanel(installError);
      }
    }
  });
}

function patchStatusView(state) {
  const engine = state;
  const phase = effectiveStatusPhase(engine);
  const [phaseLabel, phaseKind] = phaseLabels[phase] || [phase || "Unknown", ""];
  const userOffline = !engine.serviceMode && !engine.engineUrl;

  statusRefs.desktopVersion.textContent = state.desktopVersion ?? "";
  statusRefs.phaseBadge.className = phaseKind ? `badge ${phaseKind}` : "badge";
  statusRefs.phaseBadge.textContent = phaseLabel;

  const connected =
    Boolean(engine.engineUrl) &&
    !engine.adminAccessBlocked &&
    ["ready", "service-mismatch", "package-mismatch"].includes(phase);
  statusRefs.engineSummary.textContent =
    state.notice ||
    state.error ||
    (connected
      ? "The engine is connected through the loopback admin listener and local discovery credential."
      : "The engine is unavailable.");
  const nextActionError = state.actionError || "";
  if (nextActionError !== statusRefs.lastActionError) {
    statusRefs.lastActionError = nextActionError;
    statusRefs.actionError.innerHTML = actionErrorPanel(nextActionError);
  }

  statusRefs.expectedVersion.textContent = engine.expectedVersion || "Unknown";
  statusRefs.runningVersion.textContent = engine.runningVersion || "Unavailable";
  statusRefs.buildMatch.textContent = !engine.runningVersion
    ? "Unavailable"
    : engine.matchOk
      ? "Matches"
      : "Mismatch";
  statusRefs.engineMode.textContent = engine.serviceMode
    ? "Service mode · " + (engine.serviceManager || "")
    : "User mode";
  statusRefs.engineOwnership.textContent = userOffline
    ? "Unavailable"
    : engine.desktopManaged
      ? engine.serviceMode
        ? "Desktop package · service"
        : engine.engineOwned
          ? "Started by this desktop"
          : "Reconnected desktop engine"
      : engine.owner === "package"
        ? "System package"
        : "External user process";
  statusRefs.publicListener.textContent = engine.publicAddress || "Unavailable";
  statusRefs.adminListener.textContent = engine.engineUrl || "Unavailable";
  statusRefs.trayRestore.textContent = state.trayAvailable
    ? "Available"
    : "Unavailable — closing opens the quit prompt";

  statusRefs.publicFallback.hidden = !engine.publicFallback;
  if (engine.publicFallback) {
    statusRefs.preferredPublicPort.textContent = String(engine.preferredPublicPort ?? "");
    statusRefs.fallbackPublicAddress.textContent = engine.publicAddress || "";
  }

  statusRefs.recheck.disabled = Boolean(state.busy) || recheckPending || servicePending;
  statusRefs.recheck.textContent = state.busy ? "Working…" : "Recheck engine";

  const conditionalButtons = [
    [statusRefs.restoreAccess, Boolean(engine.adminAccessBlocked)],
    [statusRefs.showSetup, Boolean(engine.setupRequired)],
    [statusRefs.startUser, Boolean(userOffline && !engine.adminAccessBlocked && !state.busy)],
    [statusRefs.openConsole, engine.phase === "ready"],
    [statusRefs.openBrowser, Boolean(engine.engineUrl && !engine.adminAccessBlocked)],
  ];
  const hidingButtons = new Set(
    conditionalButtons.filter(([, visible]) => !visible).map(([button]) => button),
  );
  if (hidingButtons.has(document.activeElement)) {
    focusFallbackButton(statusRefs.engineCard, hidingButtons);
  }
  for (const [button, visible] of conditionalButtons) {
    button.hidden = !visible;
  }

  statusRefs.serviceHeading.textContent = engine.serviceMode
    ? "Host service"
    : "Install as service";
  const nextServiceKey = servicePanelKey(engine, userOffline);
  if (nextServiceKey !== statusRefs.serviceKey) {
    const hadFocus = statusRefs.serviceBody.contains(document.activeElement);
    statusRefs.serviceBody.innerHTML = servicePanelMarkup(engine, userOffline);
    statusRefs.serviceKey = nextServiceKey;
    if (hadFocus) {
      focusFallbackButton(statusRefs.serviceCard);
    }
  } else if (nextServiceKey === "install") {
    const commandEl = statusRefs.serviceBody.querySelector(
      '[data-field="service-install-command"]',
    );
    if (commandEl) {
      commandEl.textContent = engine.serviceInstallCommand || "";
    }
  }

  syncStatusButtonStates(state);

  statusRefs.engineLog.textContent = engine.engineLog || "";
  statusRefs.launcherLog.textContent = engine.launcherLog || "";
  statusRefs.desktopLog.textContent = engine.desktopLog || "";
  if (engine.logTail) {
    statusRefs.logTail.hidden = false;
    if (statusRefs.logTail.textContent !== engine.logTail) {
      const prevScrollTop = statusRefs.logTail.scrollTop;
      const prevScrollLeft = statusRefs.logTail.scrollLeft;
      statusRefs.logTail.textContent = engine.logTail;
      statusRefs.logTail.scrollTop = prevScrollTop;
      statusRefs.logTail.scrollLeft = prevScrollLeft;
    }
  } else {
    statusRefs.logTail.hidden = true;
    statusRefs.logTail.textContent = "";
  }

  statusRefs.downloadsDir.textContent = state.downloadsDir || "Unavailable";
  if (state.lastDownload) {
    statusRefs.lastDownload.hidden = false;
    statusRefs.noDownloads.hidden = true;
    const outcome =
      state.lastDownload.success === true
        ? "saved"
        : state.lastDownload.success === false
          ? "failed"
          : "in progress";
    statusRefs.downloadStatus.textContent = `${state.lastDownload.suggestedName || "Download"} · ${outcome}`;
    statusRefs.downloadDetail.textContent = `${state.lastDownload.path || ""}${
      state.lastDownload.error ? " — " + state.lastDownload.error : ""
    }`;
  } else {
    statusRefs.lastDownload.hidden = true;
    statusRefs.noDownloads.hidden = false;
  }

  statusRefs.updateNote.textContent = engine.desktopUpdateNote || "";
  const activeUpdate = latestDesktopUpdate || state.desktopUpdate || null;
  const nextUpdateKey = activeUpdate
    ? `${JSON.stringify(activeUpdate)}:${Boolean(state.busy)}:${Boolean(updateApplyPending)}`
    : "";
  if (
    statusRefs.statusUpdate &&
    nextUpdateKey !== (statusRefs.statusUpdate.dataset.key || "")
  ) {
    statusRefs.statusUpdate.dataset.key = nextUpdateKey;
    statusRefs.statusUpdate.innerHTML = updatePanelMarkup(activeUpdate, state);
    bindUpdateApply(statusRefs.statusUpdate, activeUpdate, state);
  }
  if (statusRefs.checkUpdatesStatus && !updateCheckPending) {
    statusRefs.checkUpdatesStatus.disabled = Boolean(state.busy || updateApplyPending);
  }
}

function renderStatus(state, prevState = null) {
  if (app.dataset.view !== "status" || !statusRefs || !statusRefs.recheck?.isConnected) {
    mountStatusView();
  }
  patchStatusView(state);
  if (prevState) {
    announceStatusChanges(prevState, state);
  }
}

function applyStatusState(state) {
  if (!state || typeof state !== "object") return false;
  syncThemeFromState(state);
  if (servicePending || recoveryPending || installPending || updateApplyPending) return true;
  if (lastRefreshHadError && statusRefs?.statusFeedback) {
    statusRefs.statusFeedback.innerHTML = "";
    lastRefreshHadError = false;
  }
  if (
    !lastState ||
    JSON.stringify(state) !== JSON.stringify(lastState) ||
    app.dataset.view !== "status" ||
    !document.querySelector("#recheck")
  ) {
    const prevState = lastState;
    lastState = state;
    renderStatus(state, prevState);
  }
  return true;
}

async function refreshStatus(refreshService = false) {
  if (
    servicePending ||
    recoveryPending ||
    installPending ||
    updateCheckPending ||
    updateApplyPending ||
    statusRefreshing
  ) {
    return;
  }
  statusRefreshing = true;
  try {
    const state = await invoke("desktop_state", { refreshService });
    applyStatusState(state);
  } catch (error) {
    const message = errorText(error);
    const feedback = document.querySelector("#status-feedback");
    if (lastState && feedback) {
      lastRefreshHadError = true;
      feedback.innerHTML = actionErrorPanel(message);
    } else {
      renderError(message);
    }
  } finally {
    statusRefreshing = false;
  }
}

async function triggerStatusUpdateCheck() {
  if (!statusRefs?.updatesCard?.isConnected) return;
  statusRefs.updatesCard.scrollIntoView({ block: "nearest" });
  await runDesktopUpdateCheck({
    button: statusRefs.checkUpdatesStatus,
    container: statusRefs.statusUpdate,
    feedback: statusRefs.statusUpdateFeedback,
    state: lastState,
    autoReview: true,
  });
}

function startStatus() {
  if (typeof setDesktopTitle === "function") setDesktopTitle("Desktop status and service");
  if (!lastState) {
    renderLoading("Neosco Launcher Desktop", "Checking engine status…");
  }
  const initialRefresh = refreshStatus(true);
  if (new URLSearchParams(location.search).get("checkUpdate") === "1") {
    void initialRefresh.then(() => triggerStatusUpdateCheck());
  }
  window.addEventListener("neosco-desktop-update-request", () => {
    void triggerStatusUpdateCheck();
  });
  window.addEventListener("focus", () => refreshStatus(true));
  statusTimer = setInterval(() => { if (!document.hidden) refreshStatus(true); }, 5000);
  window.addEventListener("beforeunload", () => clearInterval(statusTimer));
}

let lastQuitProblem = "";
let lastQuitState = null;
let quitRefreshing = false;
let quitRefreshPromise = null;
let pendingQuitProblem = null;

function mountQuit() {
  if (typeof setDesktopTitle === "function") setDesktopTitle("Quit Neosco Launcher");
  clearStatusView();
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
  document.querySelector("#quit-recheck").addEventListener("click", async (event) => {
    const button = event.currentTarget;
    button.disabled = true;
    button.textContent = "Checking…";
    const feedback = document.querySelector("#quit-feedback");
    if (feedback) {
      delete feedback.dataset.alertMessage;
      feedback.innerHTML = '<p role="status" aria-busy="true">Checking engine status…</p>';
    }
    await renderQuit(lastQuitProblem);
  });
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

  const recheckBtn = document.querySelector("#quit-recheck");
  if (recheckBtn && !quitPending) recheckBtn.textContent = "Check again";
  for (const id of ["quit-leave", "quit-stop", "quit-engine", "quit-service", "quit-restore", "manage-service", "quit-recheck", "quit-cancel"]) {
    setDisabled(document.getElementById(id), Boolean(quitPending), cancelBtn);
  }
}

async function renderQuit(problem = "") {
  if (quitRefreshing) {
    if (problem) pendingQuitProblem = problem;
    await quitRefreshPromise;
    if (pendingQuitProblem !== null && !quitPending) {
      const nextProblem = pendingQuitProblem;
      pendingQuitProblem = null;
      return renderQuit(nextProblem);
    }
    const recheckBtn = document.querySelector("#quit-recheck");
    if (recheckBtn && !quitPending) {
      recheckBtn.textContent = "Check again";
      recheckBtn.disabled = false;
    }
    return;
  }
  quitRefreshing = true;
  const run = (async () => {
    if (!app.querySelector("#quit-view")) {
      if (typeof setDesktopTitle === "function") setDesktopTitle("Quit Neosco Launcher");
      renderLoading("Quit Neosco Launcher?", "Checking engine status…");
    }
    let state;
    try {
      state = await invoke("desktop_state", { refreshService: true });
      if (typeof syncThemeFromState === "function") syncThemeFromState(state);
    } catch (error) {
      state = { error: errorText(error) };
    }
    if (quitPending) return;
    let finalProblem = pendingQuitProblem !== null ? pendingQuitProblem : problem;
    pendingQuitProblem = null;
    if (finalProblem && !finalProblem.includes("unconfirmed")) {
      finalProblem += " Shutdown remains unconfirmed.";
    }
    lastQuitState = state;
    lastQuitProblem = finalProblem;
    if (!app.querySelector("#quit-view")) {
      mountQuit();
    }
    patchQuit(state, finalProblem);
  })();
  quitRefreshPromise = run;
  try {
    await run;
  } finally {
    quitRefreshing = false;
    quitRefreshPromise = null;
  }
  if (pendingQuitProblem !== null && !quitPending) {
    const nextProblem = pendingQuitProblem;
    pendingQuitProblem = null;
    await renderQuit(nextProblem);
  }
}

if (mode === "main") {
  setDesktopTitle("Starting");
  prepareMain();
} else if (mode === "status") {
  setDesktopTitle("Desktop status and service");
  startStatus();
} else if (mode === "quit") {
  setDesktopTitle("Quit Neosco Launcher");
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
  setDesktopTitle("Starting");
  prepareMain();
}
