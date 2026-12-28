import { expect, test, type Page } from "@playwright/test";
import { resolve } from "node:path";

const ready = {
  phase: "ready",
  serviceMode: true,
  serviceManager: "launchd",
  serviceActions: ["restart", "stop"],
  desktopManaged: true,
  engineOwned: false,
  enginePid: 100,
  engineUrl: "http://127.0.0.1:20000/neosco-launcher/",
  runningVersion: "0.7.4+new",
  expectedVersion: "0.7.4+new",
  matchOk: true,
};
const stopped = {
  ...ready,
  phase: "service-stopped",
  serviceActions: ["start"],
  engineUrl: null,
  enginePid: null,
  runningVersion: null,
  matchOk: false,
};
const mismatch = {
  ...ready,
  phase: "service-mismatch",
  runningVersion: "0.7.2+old",
  matchOk: false,
  serviceActions: ["upgrade", "stop"],
};
type Args = Record<string, unknown>;
async function desktop(
  page: Page,
  invoke: (command: string, args: Args) => unknown,
) {
  const calls: { command: string; args: Args }[] = [];
  await page.exposeFunction("desktopInvoke", (command: string, args: Args) => {
    calls.push({ command, args });
    return invoke(command, args);
  });
  await page.addInitScript(() => {
    const host = window as unknown as {
      __TAURI__: unknown;
      desktopInvoke: unknown;
    };
    host.__TAURI__ = { core: { invoke: host.desktopInvoke } };
  });
  await page.route("https://desktop.test/**", (route) => {
    const file = new URL(route.request().url()).pathname.slice(1);
    if (
      ![
        "index.html",
        "main.js",
        "style.css",
        "tokens.css",
        "logo.png",
      ].includes(file)
    )
      return route.abort();
    return route.fulfill({ path: resolve("../desktop/src-tauri/ui", file) });
  });
  await page.setViewportSize({ width: 560, height: 530 });
  return calls;
}

test("Mac quit choices use a freshly checked process and starting is explicit", async ({
  page,
}) => {
  const calls = await desktop(page, (command) =>
    command === "desktop_state" ? ready : stopped,
  );
  for (const [label, choice] of [
    ["Quit desktop only", "leave-running"],
    ["Stop applications and quit", "stop-apps"],
    ["Stop everything and quit", "stop-service"],
  ] as const) {
    await page.goto("https://desktop.test/index.html?mode=quit");
    await expect(page.getByText(/20000.*remains available/)).toBeVisible();
    expect(calls.at(-1)).toEqual({
      command: "desktop_state",
      args: { refreshService: true },
    });
    await page.getByRole("button", { name: label }).click();
    await expect
      .poll(() => calls.at(-1))
      .toEqual({ command: "desktop_quit", args: { choice, enginePid: 100 } });
  }
  await page.goto("https://desktop.test/index.html");
  const start = page.getByRole("button", { name: "Start service" });
  await expect(start).toBeVisible();
  expect(calls.at(-1)).toEqual({ command: "desktop_prepare", args: {} });
  await start.click();
  await expect
    .poll(() => calls.at(-1))
    .toEqual({
      command: "desktop_control_service",
      args: {
        request: {
          action: "start",
          enginePid: null,
          expectedVersion: ready.expectedVersion,
          runningVersion: null,
        },
      },
    });
});

test("review an upgrade on the mismatch screen without stopping applications", async ({
  page,
}) => {
  let upgraded = false;
  const calls = await desktop(page, (command) => {
    if (command === "desktop_control_service") {
      upgraded = true;
      return ready;
    }
    return upgraded ? { ...ready, setupRequired: true } : mismatch;
  });
  await page.goto("https://desktop.test/index.html");
  const upgrade = page.getByRole("button", { name: "Upgrade service" });
  await upgrade.click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("0.7.2+old → 0.7.4+new");
  await expect(dialog).toContainText("Application processes stay running");
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toHaveCount(0);
  expect(calls.map((c) => c.command)).toEqual(["desktop_prepare"]);
  await upgrade.click();
  await dialog.getByRole("button", { name: "Confirm upgrade" }).click();
  await expect(
    page.getByRole("heading", { name: "First-run setup" }),
  ).toBeVisible();
  expect(calls[1]).toEqual({
    command: "desktop_control_service",
    args: {
      request: {
        action: "upgrade",
        enginePid: 100,
        expectedVersion: ready.expectedVersion,
        runningVersion: mismatch.runningVersion,
      },
    },
  });
  expect(calls.map((c) => c.command)).toEqual([
    "desktop_prepare",
    "desktop_control_service",
    "desktop_prepare",
  ]);
});

test("service controls follow current state and retain a cancellation message", async ({
  page,
}) => {
  let current: object = ready;
  const calls = await desktop(page, (command, args) => {
    if (command === "desktop_control_service") {
      current =
        (args.request as Args).action === "stop"
          ? stopped
          : {
              ...ready,
              actionError: "Administrator authorization was cancelled.",
            };
    }
    return current;
  });
  await page.goto("https://desktop.test/index.html?mode=status");
  await expect(
    page.getByRole("button", { name: "Install as service" }),
  ).toHaveCount(0);
  await page.getByRole("button", { name: "Restart service" }).click();
  await page.getByRole("button", { name: "Confirm restart" }).click();
  await expect(page.getByRole("alert")).toContainText("cancelled");
  await page.getByRole("button", { name: "Stop service" }).click();
  const stopDialog = page.getByRole("dialog", { name: "Stop service?" });
  await expect(stopDialog).toContainText("stays installed");
  const confirmStopBtn = stopDialog.getByRole("button", {
    name: "Confirm stop",
  });
  await expect(confirmStopBtn).toBeDisabled();
  await stopDialog
    .getByLabel(
      "I understand that stopping the host service closes the console and public listener",
    )
    .check();
  await expect(confirmStopBtn).toBeEnabled();
  await confirmStopBtn.click();
  await expect(
    page.getByRole("button", { name: "Start service" }),
  ).toBeVisible();
  await expect(page.getByRole("button", { name: "Open console" })).toHaveCount(
    0,
  );
  expect(
    calls
      .filter((c) => c.command === "desktop_control_service")
      .map((c) => (c.args.request as Args).action),
  ).toEqual(["restart", "stop"]);
});

test("failed quit refreshes an offline service and offers recovery without claiming shutdown", async ({
  page,
}) => {
  let online = true;
  const calls = await desktop(page, (command) => {
    if (command === "desktop_quit") {
      online = false;
      throw new Error("Could not confirm that applications stopped.");
    }
    return online
      ? ready
      : {
          ...ready,
          phase: "service-unreachable",
          engineUrl: null,
          notice: "Console unavailable.",
        };
  });
  await page.goto("https://desktop.test/index.html?mode=quit");
  await page.getByRole("button", { name: "Stop everything and quit" }).click();
  await expect(page.getByRole("alert")).toContainText("Could not confirm");
  await expect(page.getByText("Console unavailable.")).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Stop everything and quit" }),
  ).toHaveCount(0);
  await expect(
    page.getByRole("button", { name: "Quit desktop only" }),
  ).toBeEnabled();
  await page
    .getByRole("button", { name: "Desktop status and service" })
    .click();
  await expect
    .poll(() => calls.map((c) => c.command))
    .toEqual([
      "desktop_state",
      "desktop_quit",
      "desktop_state",
      "desktop_open_status",
      "desktop_cancel_quit",
    ]);
});

test("a detached desktop engine can be stopped without treating it as a service", async ({
  page,
}) => {
  const calls = await desktop(page, () => ({
    ...ready,
    serviceMode: false,
    serviceActions: [],
    serviceManager: null,
  }));
  await page.goto("https://desktop.test/index.html?mode=quit");
  await page.getByRole("button", { name: "Stop everything and quit" }).click();
  await expect
    .poll(() => calls.at(-1))
    .toEqual({
      command: "desktop_quit",
      args: { choice: "stop-desktop", enginePid: 100 },
    });
});

test("status recheck is read-only and recovery previews before adding loopback access", async ({
  page,
}) => {
  let blocked = true;
  const calls = await desktop(page, (command) => {
    if (command === "desktop_admin_recovery_preview")
      return {
        current: ["192.0.2.1/32"],
        proposed: ["192.0.2.1/32", "127.0.0.1/32", "::1/128"],
        reset: ["127.0.0.1/32", "::1/128"],
      };
    if (command === "desktop_recover_admin_access") {
      blocked = false;
      return {
        mode: "preserve",
        previous: ["192.0.2.1/32"],
        addresses: ["192.0.2.1/32", "127.0.0.1/32", "::1/128"],
      };
    }
    if (command === "desktop_open_console") return null;
    return {
      ...ready,
      serviceMode: false,
      serviceActions: [],
      adminAccessBlocked: blocked,
      ...(blocked ? { phase: "failed" } : {}),
    };
  });
  await page.goto("https://desktop.test/index.html?mode=status");
  await page.getByText("Recheck engine").click();
  await expect(page.getByText("Restore loopback admin access")).toBeVisible();
  await expect(page.getByText("Admin access blocked")).toBeVisible();
  await expect(page.getByText("Startup failed")).toHaveCount(0);
  expect(calls.every((c) => c.command === "desktop_state")).toBe(true);
  const before = calls.length;
  await page.getByText("Restore loopback admin access").click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("Adds 127.0.0.1/32, ::1/128.");
  await expect(dialog).toContainText("192.0.2.1/32");
  await expect(
    dialog.getByRole("button", { name: "Reset to loopback only" }),
  ).toBeDisabled();
  await dialog.getByRole("button", { name: "Add loopback access" }).click();
  await expect(dialog.getByRole("status")).toContainText(
    "Local admin access restored. Added 127.0.0.1/32, ::1/128.",
  );
  expect(calls.slice(before).map((c) => [c.command, c.args])).toEqual([
    ["desktop_admin_recovery_preview", {}],
    ["desktop_recover_admin_access", { reset: false }],
    ["desktop_state", { refreshService: true }],
  ]);
  await expect(page.getByText("Admin access blocked")).toHaveCount(0);
  await dialog.getByRole("button", { name: "Open console" }).click();
  await expect
    .poll(() => calls.at(-1))
    .toEqual({ command: "desktop_open_console", args: {} });
  await expect(dialog).toHaveCount(0);
});

test("full allowlist reset requires confirmation and quit opens a fresh console", async ({
  page,
}) => {
  let blocked = true;
  const calls = await desktop(page, (command, args) => {
    if (command === "desktop_admin_recovery_preview")
      return {
        current: ["192.0.2.1/32", "198.51.100.7/32"],
        proposed: [
          "192.0.2.1/32",
          "198.51.100.7/32",
          "127.0.0.1/32",
          "::1/128",
        ],
        reset: ["127.0.0.1/32", "::1/128"],
      };
    if (command === "desktop_recover_admin_access") {
      blocked = false;
      return {
        mode: args.reset ? "reset" : "preserve",
        previous: ["192.0.2.1/32", "198.51.100.7/32"],
        addresses: ["127.0.0.1/32", "::1/128"],
      };
    }
    if (
      command === "desktop_prepare" ||
      command === "desktop_open_console" ||
      command === "desktop_cancel_quit"
    )
      return command === "desktop_prepare" ? ready : null;
    if (command === "desktop_state")
      return {
        ...ready,
        adminAccessBlocked: blocked,
        ...(blocked
          ? { phase: "failed", serviceMode: false, serviceActions: [] }
          : {}),
      };
    return ready;
  });
  await page.goto("https://desktop.test/index.html?mode=quit");
  await expect(page.getByText("Stop everything and quit")).toHaveCount(0);
  await page
    .getByRole("button", { name: "Restore loopback admin access" })
    .click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("Adds 127.0.0.1/32, ::1/128.");
  await expect(dialog).toContainText("198.51.100.7/32");
  const reset = dialog.getByRole("button", { name: "Reset to loopback only" });
  await expect(reset).toBeDisabled();
  await dialog
    .getByLabel("I understand this replaces the current allowlist")
    .check();
  await expect(reset).toBeEnabled();
  await reset.click();
  await expect(dialog.getByRole("status")).toContainText(
    "Local admin access restored. Reset the allowlist to 127.0.0.1/32, ::1/128. Removed 192.0.2.1/32, 198.51.100.7/32.",
  );
  expect(
    calls.find((call) => call.command === "desktop_recover_admin_access")?.args,
  ).toEqual({ reset: true });
  await expect(
    page.getByRole("button", { name: "Stop everything and quit" }),
  ).toBeVisible();
  await dialog.getByRole("button", { name: "Open console" }).click();
  await expect
    .poll(() =>
      calls.slice(-3).map((call) => [call.command, call.args] as const),
    )
    .toEqual([
      ["desktop_prepare", {}],
      ["desktop_open_console", {}],
      ["desktop_cancel_quit", {}],
    ]);
  await expect(dialog).toHaveCount(0);
});

test("failed shutdown stays unconfirmed after checking again", async ({
  page,
}) => {
  await desktop(page, (c) => {
    if (c === "desktop_quit") throw Error("Cannot reach the launcher");
    return ready;
  });
  await page.goto("https://desktop.test/index.html?mode=quit");
  await page.getByText("Stop applications and quit").click();
  await page.getByText("Check again").click();
  await expect(page.getByRole("alert")).toContainText("unconfirmed");
});

test("offline user engines do not claim a running owner or suggest installing a service", async ({
  page,
}) => {
  const calls = await desktop(page, () => ({
    ...stopped,
    phase: "failed",
    serviceMode: false,
    serviceManager: "",
    serviceSupported: true,
    serviceActions: [],
    error: "Engine offline",
  }));
  await page.goto("https://desktop.test/index.html?mode=status");
  await expect(page.getByText("Engine unavailable")).toBeVisible();
  await expect(
    page.getByText(/Reconnected desktop engine|Currently running under/),
  ).toHaveCount(0);
  await expect(
    page.getByRole("button", { name: "Install as service" }),
  ).toHaveCount(0);
  await page.getByRole("button", { name: "Recheck engine" }).click();
  await expect(
    page.getByRole("button", {
      name: "Start engine and resume configured apps",
    }),
  ).toBeVisible();
  expect(calls.every((c) => c.command === "desktop_state")).toBe(true);
});

test("inline code uses explicit high-contrast foreground color and pre code inherits dark block styling", async ({
  page,
}) => {
  await desktop(page, () => ({
    ...ready,
    setupRequired: true,
    setupCode: "TEST-SETUP-CODE",
    logTail: "engine log line",
  }));

  await page.goto("https://desktop.test/index.html?mode=status");
  const noteCode = page.locator(".note > code").first();
  await expect(noteCode).toBeVisible();
  await expect(noteCode).toHaveCSS("color", "rgb(20, 32, 57)");
  await expect(noteCode).toHaveCSS("background-color", "rgb(238, 243, 251)");

  await page.goto("https://desktop.test/index.html");
  const tokenCode = page.locator("code.token");
  await expect(tokenCode).toBeVisible();
  await expect(tokenCode).toHaveCSS("color", "rgb(20, 32, 57)");
  await expect(tokenCode).toHaveCSS("background-color", "rgb(238, 243, 251)");

  const preCodeStyle = await page.evaluate(() => {
    const pre = document.querySelector("pre");
    if (!pre) throw new Error("missing pre element");
    const code = document.createElement("code");
    code.textContent = "nested log output";
    pre.append(code);
    const style = getComputedStyle(code);
    return {
      color: style.color,
      backgroundColor: style.backgroundColor,
      borderTopWidth: style.borderTopWidth,
      paddingTop: style.paddingTop,
    };
  });
  expect(preCodeStyle).toEqual({
    color: "rgb(235, 242, 255)",
    backgroundColor: "rgba(0, 0, 0, 0)",
    borderTopWidth: "0px",
    paddingTop: "0px",
  });
});

test("status view scopes live announcements and preserves focus, log scroll, and details state across polls", async ({
  page,
}) => {
  const initialLogs = Array.from(
    { length: 40 },
    (_, i) =>
      `2026-12-25T10:00:${String(i).padStart(2, "0")}Z engine line ${i}`,
  ).join("\n");
  let current: Record<string, unknown> = {
    ...ready,
    serviceMode: false,
    serviceManager: null,
    serviceActions: [],
    serviceSupported: true,
    serviceInstallAllowed: true,
    serviceInstallCommand: "neosco-launcher service install",
    logTail: initialLogs,
  };
  await desktop(page, () => current);
  await page.goto("https://desktop.test/index.html?mode=status");

  await expect(page.locator("#app")).not.toHaveAttribute("aria-live");
  const announcer = page.locator("#status-announcer");
  await expect(announcer).toHaveAttribute("role", "status");
  await expect(announcer).toHaveAttribute("aria-live", "polite");
  await expect(announcer).toHaveAttribute("aria-atomic", "true");
  await expect(announcer).toHaveClass(/sr-only/);
  await expect(announcer).toHaveText("");

  await page.locator("details summary").click();
  await expect(page.locator("details")).toHaveAttribute("open", "");

  const openConsole = page.getByRole("button", { name: "Open console" });
  await openConsole.focus();

  const logPre = page.locator('pre[aria-label="Recent engine log"]');
  await logPre.evaluate((el) => {
    el.scrollTop = 48;
  });
  await page.evaluate(() => {
    const win = window as unknown as {
      __focusedRef?: Element | null;
    };
    win.__focusedRef = document.activeElement;
  });

  current = {
    ...current,
    logTail: `${initialLogs}\n2026-12-25T10:01:00Z engine line 40`,
  };
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));

  await expect(logPre).toContainText("engine line 40");
  await expect(announcer).toHaveText("");
  await expect(page.locator("details")).toHaveAttribute("open", "");
  const preserved = await page.evaluate(() => {
    const win = window as unknown as {
      __focusedRef?: Element | null;
    };
    const pre = document.querySelector('pre[aria-label="Recent engine log"]');
    return {
      sameNode: document.activeElement === win.__focusedRef,
      activeId: document.activeElement?.id ?? "",
      scrollTop: pre?.scrollTop ?? 0,
    };
  });
  expect(preserved).toEqual({
    sameNode: true,
    activeId: "open-console",
    scrollTop: 48,
  });

  current = {
    ...current,
    lastDownload: {
      suggestedName: "backup.zip",
      path: "/tmp/backup.zip",
      success: true,
    },
  };
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(announcer).toContainText("Download saved: backup.zip.");

  current = {
    ...stopped,
    actionError: "Service stopped unexpectedly.",
  };
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(openConsole).toHaveCount(0);
  await expect(announcer).toContainText("Engine status: Service offline.");
  await expect(announcer).toContainText("Service stopped unexpectedly.");
  await expect(page.getByRole("alert")).toContainText(
    "Service stopped unexpectedly.",
  );

  const fallbackFocus = await page.evaluate(() => {
    const active = document.activeElement as HTMLElement | null;
    return {
      tag: active?.tagName ?? "",
      id: active?.id ?? "",
      inEngineCard: Boolean(active?.closest("#engine-status-card")),
    };
  });
  expect(fallbackFocus).toEqual({
    tag: "BUTTON",
    id: "recheck",
    inEngineCard: true,
  });
});

test("recovery dialog toggle meets minimum pointer target size on fine and coarse pointers", async ({
  browser,
}) => {
  const mock = (command: string) => {
    if (command === "desktop_admin_recovery_preview")
      return {
        current: ["192.0.2.1/32"],
        proposed: ["192.0.2.1/32", "127.0.0.1/32", "::1/128"],
        reset: ["127.0.0.1/32", "::1/128"],
      };
    return {
      ...ready,
      serviceMode: false,
      serviceActions: [],
      adminAccessBlocked: true,
      phase: "failed",
    };
  };
  for (const [coarse, minHeight] of [
    [false, 28],
    [true, 44],
  ] as const) {
    const context = await browser.newContext(
      coarse ? { hasTouch: true, isMobile: true } : {},
    );
    try {
      const page = await context.newPage();
      await desktop(page, mock);
      await page.goto("https://desktop.test/index.html?mode=status");
      await page.getByText("Restore loopback admin access").click();
      const toggle = page.locator(".recovery-dialog .toggle");
      await expect(toggle).toBeVisible();
      const metrics = await toggle.evaluate((el) => {
        const rect = el.getBoundingClientRect();
        const input = el.querySelector("input")!.getBoundingClientRect();
        return {
          height: rect.height,
          width: rect.width,
          cursor: getComputedStyle(el).cursor,
          inputWidth: input.width,
          inputHeight: input.height,
        };
      });
      expect(metrics.height).toBeGreaterThanOrEqual(minHeight);
      expect(metrics.width).toBeGreaterThanOrEqual(24);
      expect(metrics.cursor).toBe("pointer");
      expect(metrics.inputWidth).toBeGreaterThanOrEqual(16);
      expect(metrics.inputHeight).toBeGreaterThanOrEqual(16);
    } finally {
      await context.close();
    }
  }
});

test("desktop main, status, and quit views honor light, dark, and system themes", async ({
  page,
}) => {
  let theme = "dark";
  await desktop(page, (command) => {
    if (command === "desktop_prepare") return { ...mismatch, theme };
    return { ...ready, theme };
  });
  for (const mode of ["main", "status", "quit"] as const) {
    theme = "dark";
    await page.emulateMedia({ colorScheme: "light" });
    await page.goto(
      mode === "main"
        ? "https://desktop.test/index.html"
        : `https://desktop.test/index.html?mode=${mode}`,
    );
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await expect(page.locator("html")).toHaveCSS("color-scheme", "dark");
    await expect(page.locator(".card").first()).toHaveCSS(
      "background-color",
      "rgb(23, 34, 55)",
    );

    await page.evaluate(() => {
      window.dispatchEvent(
        new CustomEvent("neosco-theme", { detail: "light" }),
      );
    });
    await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
    await expect(page.locator("html")).toHaveCSS("color-scheme", "light");
    await expect(page.locator(".card").first()).toHaveCSS(
      "background-color",
      "rgb(255, 255, 255)",
    );

    await page.emulateMedia({ colorScheme: "dark" });
    await page.evaluate(() => {
      window.dispatchEvent(
        new CustomEvent("neosco-theme", { detail: "system" }),
      );
    });
    await expect(page.locator("html")).toHaveAttribute("data-theme", "system");
    await expect(page.locator("html")).toHaveCSS("color-scheme", "light dark");
    await expect(page.locator(".card").first()).toHaveCSS(
      "background-color",
      "rgb(23, 34, 55)",
    );
  }
});

test("desktop shell modes update document.title with a single head title element", async ({
  page,
}) => {
  let prepareResult: () => unknown = () => stopped;
  let stateResult: () => unknown = () => ready;
  await desktop(page, (command) => {
    if (command === "desktop_prepare") return prepareResult();
    if (command === "desktop_state") return stateResult();
    return ready;
  });

  let releasePrepare!: () => void;
  const heldPrepare = new Promise<void>((done) => {
    releasePrepare = done;
  });
  prepareResult = () =>
    heldPrepare.then(() => ({
      ...ready,
      setupRequired: true,
      setupCode: "setup-123",
    }));
  await page.goto("https://desktop.test/index.html");
  await expect(page).toHaveTitle("Starting - Neosco Launcher Desktop");
  expect(await page.locator("head title").count()).toBe(1);
  releasePrepare();
  await expect(
    page.getByRole("heading", { name: "First-run setup" }),
  ).toBeVisible();
  await expect(page).toHaveTitle("First-run setup - Neosco Launcher Desktop");
  expect(await page.locator("head title").count()).toBe(1);

  prepareResult = () => stopped;
  await page.goto("https://desktop.test/index.html");
  await expect(page).toHaveTitle(
    "Mac service stopped - Neosco Launcher Desktop",
  );

  prepareResult = () => mismatch;
  await page.goto("https://desktop.test/index.html");
  await expect(page).toHaveTitle(
    "Upgrade the Mac service - Neosco Launcher Desktop",
  );

  prepareResult = () => ({ ...ready, adminAccessBlocked: true });
  await page.goto("https://desktop.test/index.html");
  await expect(page).toHaveTitle(
    "Restore local access - Neosco Launcher Desktop",
  );

  prepareResult = () => {
    throw new Error("Engine IPC failed");
  };
  await page.goto("https://desktop.test/index.html");
  await expect(page.getByRole("alert")).toContainText("Engine IPC failed");
  await expect(page).toHaveTitle("Error - Neosco Launcher Desktop");

  stateResult = () => ready;
  await page.goto("https://desktop.test/index.html?mode=status");
  await expect(page).toHaveTitle(
    "Desktop status and service - Neosco Launcher Desktop",
  );
  expect(await page.locator("head title").count()).toBe(1);

  await page.goto("https://desktop.test/index.html?mode=quit");
  await expect(page).toHaveTitle(
    "Quit Neosco Launcher - Neosco Launcher Desktop",
  );
  expect(await page.locator("head title").count()).toBe(1);
});

test("status and quit windows show loading states while desktop_state is pending and offline status never claims connected", async ({
  page,
}) => {
  let releaseStatus!: () => void;
  let statusGate = new Promise<void>((r) => {
    releaseStatus = r;
  });
  let modeState: Record<string, unknown> = {
    ...stopped,
    phase: "unavailable",
    notice: "",
    error: "",
  };
  await desktop(page, async (command) => {
    if (command === "desktop_state") {
      await statusGate;
      return modeState;
    }
    return null;
  });

  await page.goto("https://desktop.test/index.html?mode=status");
  const statusLoading = page.locator('[role="status"][aria-busy="true"]');
  await expect(statusLoading).toContainText("Checking engine status");
  await expect(statusLoading).toHaveAttribute("aria-busy", "true");
  releaseStatus();
  await expect(page.getByText("The engine is unavailable.")).toBeVisible();
  await expect(
    page.getByText(/The engine is connected through the loopback/),
  ).toHaveCount(0);

  // Quit window initial loading state and #quit-recheck loading state
  statusGate = new Promise<void>((r) => {
    releaseStatus = r;
  });
  await page.goto("https://desktop.test/index.html?mode=quit");
  await expect(statusLoading).toContainText("Checking engine status");
  await expect(statusLoading).toHaveAttribute("aria-busy", "true");
  releaseStatus();
  await expect(page.getByRole("button", { name: "Check again" })).toBeVisible();

  statusGate = new Promise<void>((r) => {
    releaseStatus = r;
  });
  modeState = ready;
  await page.getByRole("button", { name: "Check again" }).click();
  await expect(page.getByRole("button", { name: "Checking…" })).toBeDisabled();
  await expect(statusLoading).toContainText("Checking engine status");
  releaseStatus();
  await expect(
    page.getByRole("button", { name: "Stop everything and quit" }),
  ).toBeVisible();
});

test("desktop notice views keep h1 to h2 order, live region roles, and decorative logo alt text", async ({
  page,
}) => {
  let prepareGate: Promise<void> | null = null;
  let releasePrepare: (() => void) | null = null;
  let prepareResult: () => unknown = () => ({
    ...stopped,
    phase: "failed",
    error: "Bundled engine failed to start.",
    engineLog: "/tmp/engine.log",
    launcherLog: "/tmp/launcher.log",
    desktopLog: "/tmp/desktop.log",
  });
  let stateResult: () => unknown = () => ready;

  await desktop(page, async (command) => {
    if (command === "desktop_prepare") {
      if (prepareGate) await prepareGate;
      return prepareResult();
    }
    if (command === "desktop_state") {
      return stateResult();
    }
    return null;
  });

  // Loading view while desktop_prepare is pending
  prepareGate = new Promise<void>((resolve) => {
    releasePrepare = resolve;
  });
  await page.goto("https://desktop.test/index.html");
  const loadingLogo = page.locator("img.brand-logo.loading-logo");
  await expect(loadingLogo).toBeVisible();
  await expect(loadingLogo).toHaveAttribute("alt", "");
  expect(await loadingLogo.getAttribute("title")).toBeNull();
  await expect(page.getByRole("img")).toHaveCount(0);

  // Failed notice view: h1 -> h2 order, role="alert", decorative logo
  releasePrepare!();
  prepareGate = null;
  const errorBanner = page.locator(".banner.error");
  await expect(errorBanner).toBeVisible();
  await expect(errorBanner).toHaveAttribute("role", "alert");
  await expect(errorBanner).toContainText("Bundled engine failed to start.");
  const failedHeadings = await page
    .locator("h1, h2, h3, h4, h5, h6")
    .evaluateAll((nodes) =>
      nodes.map((node) => ({
        tag: node.tagName.toLowerCase(),
        text: node.textContent?.trim(),
        className: node.className,
      })),
    );
  expect(failedHeadings).toEqual([
    { tag: "h1", text: "Launcher could not start", className: "" },
    { tag: "h2", text: "Engine logs", className: "logs-heading" },
  ]);
  const noticeLogo = page.locator("img.brand-logo");
  await expect(noticeLogo).toHaveAttribute("alt", "");
  expect(await noticeLogo.getAttribute("title")).toBeNull();
  await expect(page.getByRole("img")).toHaveCount(0);

  // Warning notice view: h1 -> h2 order, role="status", decorative logo
  prepareResult = () => ({
    ...stopped,
    notice: "The Mac service is stopped.",
  });
  await page.goto("https://desktop.test/index.html");
  const warnBanner = page.locator(".banner.warn");
  await expect(warnBanner).toBeVisible();
  await expect(warnBanner).toHaveAttribute("role", "status");
  await expect(warnBanner).toContainText("The Mac service is stopped.");
  const warnHeadings = await page
    .locator("h1, h2, h3, h4, h5, h6")
    .evaluateAll((nodes) =>
      nodes.map((node) => ({
        tag: node.tagName.toLowerCase(),
        text: node.textContent?.trim(),
        className: node.className,
      })),
    );
  expect(warnHeadings).toEqual([
    { tag: "h1", text: "Mac service stopped", className: "" },
    { tag: "h2", text: "Engine logs", className: "logs-heading" },
  ]);
  await expect(page.locator("img.brand-logo")).toHaveAttribute("alt", "");
  await expect(page.getByRole("img")).toHaveCount(0);

  // Setup, status, and quit views also keep decorative logos out of the accessibility tree
  prepareResult = () => ({
    ...ready,
    setupRequired: true,
    setupCode: "setup-1234",
  });
  await page.goto("https://desktop.test/index.html");
  await expect(
    page.getByRole("heading", { level: 1, name: "First-run setup" }),
  ).toBeVisible();
  await expect(
    page.getByRole("heading", { level: 2, name: "Engine logs" }),
  ).toBeVisible();
  await expect(page.locator("img.brand-logo")).toHaveAttribute("alt", "");
  await expect(page.getByRole("img")).toHaveCount(0);

  await page.goto("https://desktop.test/index.html?mode=status");
  await expect(
    page.getByRole("heading", { level: 1, name: "Neosco Launcher Desktop" }),
  ).toBeVisible();
  await expect(page.locator("img.brand-logo")).toHaveAttribute("alt", "");
  await expect(page.getByRole("img")).toHaveCount(0);

  await page.goto("https://desktop.test/index.html?mode=quit");
  await expect(
    page.getByRole("heading", { level: 1, name: "Quit Neosco Launcher?" }),
  ).toBeVisible();
  await expect(page.locator("img.brand-logo")).toHaveAttribute("alt", "");
  await expect(page.getByRole("img")).toHaveCount(0);
});

test("installing the desktop host service requires confirmation via reviewService with Cancel focused", async ({
  page,
}) => {
  let installed = false;
  const userMode = {
    ...ready,
    serviceMode: false,
    serviceManager: null,
    serviceActions: [],
    serviceSupported: true,
    serviceInstallAllowed: true,
    serviceInstallCommand: "neosco-launcher service install",
    engineOwned: true,
  };
  const calls = await desktop(page, (command) => {
    if (command === "desktop_install_service") {
      installed = true;
      return null;
    }
    return installed ? ready : userMode;
  });

  await page.goto("https://desktop.test/index.html?mode=status");
  const installBtn = page.getByRole("button", { name: "Install as service" });
  await expect(installBtn).toBeVisible();
  await expect(installBtn).toBeEnabled();

  // Open confirmation dialog and verify impact copy + Cancel autofocus
  await installBtn.click();
  const dialog = page.getByRole("dialog", { name: "Install as service?" });
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText("briefly interrupts the console");
  await expect(dialog).toContainText("administrator privileges");
  const cancelBtn = dialog.getByRole("button", { name: "Cancel" });
  await expect(cancelBtn).toBeFocused();
  expect(
    calls.filter((c) => c.command === "desktop_install_service"),
  ).toHaveLength(0);

  // Cancel closes dialog, performs zero install calls, and restores focus
  await cancelBtn.click();
  await expect(dialog).toHaveCount(0);
  expect(
    calls.filter((c) => c.command === "desktop_install_service"),
  ).toHaveLength(0);
  await expect(installBtn).toBeFocused();

  // Escape closes dialog, performs zero install calls, and restores focus
  await installBtn.click();
  await expect(dialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  expect(
    calls.filter((c) => c.command === "desktop_install_service"),
  ).toHaveLength(0);
  await expect(installBtn).toBeFocused();

  // Confirm invokes desktop_install_service and refreshes status to service mode
  await installBtn.click();
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Confirm install" }).click();
  await expect(dialog).toHaveCount(0);
  await expect(
    page.getByRole("button", { name: "Restart service" }),
  ).toBeVisible();
  expect(
    calls.filter((c) => c.command === "desktop_install_service"),
  ).toHaveLength(1);
});

test("quit mode deduplicates overlapping desktop_state IPCs and preserves failed quit errors", async ({
  page,
}) => {
  let releaseState!: () => void;
  let stateGate = new Promise<void>((resolve) => {
    releaseState = resolve;
  });
  let stateCount = 0;
  const calls = await desktop(page, async (command) => {
    if (command === "desktop_state") {
      stateCount += 1;
      await stateGate;
      return ready;
    }
    if (command === "desktop_quit") {
      throw new Error("Cannot reach the launcher");
    }
    return null;
  });

  await page.goto("https://desktop.test/index.html?mode=quit");
  await expect.poll(() => stateCount).toBe(1);
  // Trigger focus while initial desktop_state is still in flight
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await page.waitForTimeout(50);
  expect(calls.filter((c) => c.command === "desktop_state")).toHaveLength(1);

  releaseState();
  await expect(
    page.getByRole("button", { name: "Stop applications and quit" }),
  ).toBeVisible();

  // Start a focus refresh, then fail desktop_quit while that refresh is still in flight
  stateGate = new Promise<void>((resolve) => {
    releaseState = resolve;
  });
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect.poll(() => stateCount).toBe(2);

  await page
    .getByRole("button", { name: "Stop applications and quit" })
    .click();
  releaseState();
  await expect(page.getByRole("alert")).toContainText(
    "Cannot reach the launcher Shutdown remains unconfirmed.",
  );
  await expect(page.getByRole("button", { name: "Check again" })).toBeEnabled();

  // Clicking #quit-recheck while a focus refresh is in flight resets its label when the in-flight call finishes
  stateGate = new Promise<void>((resolve) => {
    releaseState = resolve;
  });
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect.poll(() => stateCount).toBe(3);
  await page.getByRole("button", { name: "Check again" }).click();
  await expect(page.getByRole("button", { name: "Checking…" })).toBeDisabled();
  expect(calls.filter((c) => c.command === "desktop_state")).toHaveLength(3);
  releaseState();
  await expect(page.getByRole("button", { name: "Check again" })).toBeEnabled();
});

test("status startUser applies desktop_prepare state directly without an extra desktop_state call", async ({
  page,
}) => {
  const offlineUser = {
    ...stopped,
    phase: "failed",
    serviceMode: false,
    serviceManager: "",
    serviceSupported: false,
    serviceActions: [],
    error: "Engine offline",
  };
  const runningUser = {
    ...ready,
    serviceMode: false,
    serviceManager: "",
    serviceActions: [],
    engineOwned: true,
    error: null,
  };
  const calls = await desktop(page, (command) => {
    if (command === "desktop_prepare") return runningUser;
    return offlineUser;
  });

  await page.goto("https://desktop.test/index.html?mode=status");
  const startBtn = page.getByRole("button", {
    name: "Start engine and resume configured apps",
  });
  await expect(startBtn).toBeVisible();
  const stateCallsBefore = calls.filter(
    (c) => c.command === "desktop_state",
  ).length;

  await startBtn.click();
  await expect(
    page.getByRole("button", { name: "Open console" }),
  ).toBeVisible();
  expect(calls.filter((c) => c.command === "desktop_prepare")).toHaveLength(1);
  expect(calls.filter((c) => c.command === "desktop_state")).toHaveLength(
    stateCallsBefore,
  );
});

test("service-stopped screen checks and applies signed desktop updates via reviewed dialog", async ({
  page,
}) => {
  const sha = "a".repeat(64);
  let releaseApply: (() => void) | null = null;
  const calls = await desktop(page, (command) => {
    if (command === "desktop_prepare") {
      return {
        ...stopped,
        notice: "The Mac service is stopped.",
        desktopVersion: "0.7.6",
        desktopUpdateSupported: true,
      };
    }
    if (command === "desktop_check_update") {
      return {
        supported: true,
        keyConfigured: true,
        current: "0.7.6",
        url: "https://github.com/NEOSCO-ORG/neosco-launcher/releases/latest/download/update.json",
        version: "0.7.7",
        commit: "b".repeat(40),
        notes: "Desktop updater fixes",
        available: true,
        installerAvailable: true,
        sha256: sha,
        size: 1024,
        checkedAt: 100,
      };
    }
    if (command === "desktop_apply_update") {
      return new Promise((resolve) => {
        releaseApply = () => resolve({ version: "0.7.7", exiting: true });
      });
    }
    return stopped;
  });

  await page.goto("https://desktop.test/index.html");
  await expect(
    page.getByRole("heading", { level: 1, name: "Mac service stopped" }),
  ).toBeVisible();
  const checkBtn = page.getByRole("button", { name: "Check for updates" });
  await expect(checkBtn).toBeVisible();
  await checkBtn.click();

  const updateBtn = page.getByRole("button", { name: "Update to 0.7.7" });
  await expect(updateBtn).toBeVisible();
  await expect(page.getByText("Desktop updater fixes")).toBeVisible();

  await updateBtn.click();
  const dialog = page.getByRole("dialog", { name: "Update desktop to 0.7.7?" });
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText(sha);
  await expect(dialog).toContainText("Mac service remains stopped");
  const cancelBtn = dialog.getByRole("button", { name: "Cancel" });
  await expect(cancelBtn).toBeFocused();

  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  await expect(updateBtn).toBeFocused();
  expect(
    calls.filter((c) => c.command === "desktop_apply_update"),
  ).toHaveLength(0);

  await updateBtn.click();
  await expect(dialog).toBeVisible();
  const confirmBtn = dialog.getByRole("button", { name: "Install update" });
  await expect(confirmBtn).toBeDisabled();
  await expect(confirmBtn).toHaveClass(/danger/);
  await dialog.getByLabel(/I understand the desktop app will exit/).check();
  await expect(confirmBtn).toBeEnabled();
  await confirmBtn.click();
  await expect(dialog.getByText(/Downloading and verifying/)).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(dialog).toBeVisible();
  expect(calls.filter((c) => c.command === "desktop_apply_update")).toEqual([
    {
      command: "desktop_apply_update",
      args: { version: "0.7.7", sha256: sha },
    },
  ]);
  releaseApply!();
  await expect(
    dialog.getByText(/Installing verified update and relaunching/),
  ).toBeVisible();
});

test("status checkUpdate=1 runs check automatically and shows fallback release link when installer metadata is missing", async ({
  page,
}) => {
  await desktop(page, (command) => {
    if (command === "desktop_state") {
      return {
        ...ready,
        desktopVersion: "0.7.6",
        desktopUpdateSupported: true,
        desktopUpdateNote:
          "Desktop updates are explicit and verified with Ed25519 signatures and SHA-256 checksums.",
      };
    }
    if (command === "desktop_check_update") {
      return {
        supported: true,
        keyConfigured: true,
        current: "0.7.6",
        url: "https://github.com/NEOSCO-ORG/neosco-launcher/releases/latest/download/update.json",
        version: "0.7.7",
        available: true,
        installerAvailable: false,
        releaseUrl:
          "https://github.com/NEOSCO-ORG/neosco-launcher/releases/tag/v0.7.7",
        checkedAt: 100,
      };
    }
    return ready;
  });

  await page.goto("https://desktop.test/index.html?mode=status&checkUpdate=1");
  await expect(page.getByText("Version 0.7.7 available")).toBeVisible();
  await expect(
    page.getByRole("link", { name: /Download installer for 0\.7\.7/ }),
  ).toHaveAttribute(
    "href",
    "https://github.com/NEOSCO-ORG/neosco-launcher/releases/tag/v0.7.7",
  );
  await expect(page.getByRole("button", { name: /^Update to / })).toHaveCount(
    0,
  );
});

test("desktop update state machine clears stale candidates on check error, handles non-exiting apply, and enters unsupported on Linux", async ({
  page,
}) => {
  const sha = "c".repeat(64);
  let checkBehavior: "available" | "error" | "ipc-error" = "available";
  let applyBehavior: "error" | "no-exit" = "error";
  let supported = true;

  await desktop(page, (command) => {
    if (command === "desktop_state") {
      return {
        ...ready,
        desktopVersion: "0.7.6",
        desktopUpdateSupported: supported,
      };
    }
    if (command === "desktop_check_update") {
      if (checkBehavior === "ipc-error") {
        throw new Error("Network timeout checking releases");
      }
      if (checkBehavior === "error") {
        return {
          supported: true,
          keyConfigured: true,
          current: "0.7.6",
          url: "https://github.com/NEOSCO-ORG/neosco-launcher/releases/latest/download/update.json",
          available: false,
          installerAvailable: false,
          checkedAt: 101,
          error: "Signature verification failed",
        };
      }
      return {
        supported: true,
        keyConfigured: true,
        current: "0.7.6",
        url: "https://github.com/NEOSCO-ORG/neosco-launcher/releases/latest/download/update.json",
        version: "0.7.8",
        notes: "Security fixes",
        available: true,
        installerAvailable: true,
        sha256: sha,
        checkedAt: 100,
      };
    }
    if (command === "desktop_apply_update") {
      if (applyBehavior === "error") {
        throw new Error("Administrator authorization was cancelled.");
      }
      return {
        version: "0.7.8",
        exiting: false,
        message: "Verified update staged. Restart the desktop app to finish.",
      };
    }
    return ready;
  });

  await page.goto("https://desktop.test/index.html?mode=status");
  const panel = page.locator("#status-update [data-update-panel]");
  await expect(panel).toHaveAttribute("data-update-status", "idle");

  // idle -> checking -> available
  const checkBtn = page.getByRole("button", { name: "Check for updates" });
  await checkBtn.focus();
  await checkBtn.click();
  await expect(panel).toHaveAttribute("data-update-status", "available");
  await expect(checkBtn).toBeFocused();
  const updateBtn = page.getByRole("button", { name: "Update to 0.7.8" });
  await expect(updateBtn).toBeVisible();

  // available -> checking -> error clears stale Update to button
  checkBehavior = "ipc-error";
  await checkBtn.click();
  await expect(panel).toHaveAttribute("data-update-status", "error");
  await expect(updateBtn).toBeHidden();
  await expect(page.locator("#status-update [role='alert']")).toContainText(
    "Network timeout checking releases",
  );

  // error -> available -> confirming -> applying -> error -> retry -> applied_no_exit
  checkBehavior = "available";
  await checkBtn.click();
  await expect(panel).toHaveAttribute("data-update-status", "available");
  await updateBtn.click();
  await expect(panel).toHaveAttribute("data-update-status", "confirming");

  const dialog = page.getByRole("dialog", { name: "Update desktop to 0.7.8?" });
  await expect(dialog).toBeVisible();
  const confirmBtn = dialog.getByRole("button", { name: "Install update" });
  await expect(confirmBtn).toBeDisabled();
  await dialog
    .getByLabel(/host service will restart and the desktop app will exit/)
    .check();
  await expect(confirmBtn).toBeEnabled();

  // Apply fails -> unlocks controls and avoids nested live roles
  await confirmBtn.click();
  await expect(dialog.locator("#update-review-feedback")).toContainText(
    "Administrator authorization was cancelled.",
  );
  await expect(
    dialog.locator(
      '#update-review-feedback [role="alert"], #update-review-feedback [role="status"]',
    ),
  ).toHaveCount(0);
  await expect(confirmBtn).toBeEnabled();
  await expect(dialog.getByRole("button", { name: "Cancel" })).toBeEnabled();

  // Retry apply with exiting: false -> transitions cleanly to applied_no_exit and unlocks Close
  applyBehavior = "no-exit";
  await confirmBtn.click();
  await expect(panel).toHaveAttribute("data-update-status", "applied_no_exit");
  await expect(dialog.locator("#update-review-feedback")).toContainText(
    "Verified update staged. Restart the desktop app to finish.",
  );
  const closeBtn = dialog.getByRole("button", { name: "Close" });
  await expect(closeBtn).toBeEnabled();
  await expect(closeBtn).toBeFocused();
  await closeBtn.click();
  await expect(dialog).toHaveCount(0);
  await expect(checkBtn).toBeEnabled();

  // Linux unsupported platform hides one-click buttons and shows manual guidance
  supported = false;
  await page.goto("https://desktop.test/index.html?mode=status");
  await expect(panel).toHaveAttribute("data-update-status", "unsupported");
  await expect(
    page.getByRole("button", { name: "Check for updates" }),
  ).toBeHidden();
  await expect(page.getByRole("button", { name: /^Update to / })).toBeHidden();
  await expect(
    page.getByRole("link", { name: /Open GitHub Releases/ }),
  ).toBeVisible();
});

test("continuous status polling preserves keyboard focus inside #status-update", async ({
  page,
}) => {
  const sha = "d".repeat(64);
  let pollCount = 0;

  await desktop(page, (command) => {
    if (command === "desktop_state") {
      pollCount += 1;
      return {
        ...ready,
        desktopVersion: "0.7.6",
        desktopUpdateSupported: true,
        logTail: `poll line ${pollCount}`,
      };
    }
    if (command === "desktop_check_update") {
      return {
        supported: true,
        keyConfigured: true,
        current: "0.7.6",
        url: "https://github.com/NEOSCO-ORG/neosco-launcher/releases/latest/download/update.json",
        version: "0.7.9",
        available: true,
        installerAvailable: true,
        sha256: sha,
        checkedAt: 200,
      };
    }
    return ready;
  });

  await page.goto("https://desktop.test/index.html?mode=status");
  await page.getByRole("button", { name: "Check for updates" }).click();
  const updateBtn = page.getByRole("button", { name: "Update to 0.7.9" });
  await expect(updateBtn).toBeVisible();
  await updateBtn.focus();

  await page.evaluate(() => {
    (
      window as unknown as { __updateFocusNode?: Element | null }
    ).__updateFocusNode = document.activeElement;
  });

  // Trigger multiple status polls that mutate state and invoke patchStatusView
  const beforePolls = pollCount;
  for (let i = 0; i < 3; i += 1) {
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await expect.poll(() => pollCount).toBeGreaterThan(beforePolls + i);
  }

  const focusCheck = await page.evaluate(() => {
    const win = window as unknown as { __updateFocusNode?: Element | null };
    const statusUpdate = document.querySelector("#status-update");
    return {
      sameNode: document.activeElement === win.__updateFocusNode,
      insideStatusUpdate: Boolean(
        statusUpdate && statusUpdate.contains(document.activeElement),
      ),
      text: document.activeElement?.textContent?.trim() ?? "",
    };
  });
  expect(focusCheck).toEqual({
    sameNode: true,
    insideStatusUpdate: true,
    text: "Update to 0.7.9",
  });
});

test("update confirmation dialog scrolls in 560x530 windows without horizontal overflow and renders dark-mode links", async ({
  page,
}) => {
  const sha = "e".repeat(64);
  const longNotes = Array.from(
    { length: 12 },
    (_, i) =>
      `Release note item ${i + 1}: verifies compact dialog vertical scrolling without horizontal overflow.`,
  ).join(" ");

  let supported = true;

  await desktop(page, (command) => {
    if (command === "desktop_state") {
      return {
        ...ready,
        theme: "dark",
        desktopVersion: "0.7.6",
        desktopUpdateSupported: supported,
      };
    }
    if (command === "desktop_check_update") {
      return {
        supported: true,
        keyConfigured: true,
        current: "0.7.6",
        url: "https://github.com/NEOSCO-ORG/neosco-launcher/releases/latest/download/update.json",
        version: "0.8.0",
        notes: longNotes,
        available: true,
        installerAvailable: true,
        sha256: sha,
        checkedAt: 300,
      };
    }
    return ready;
  });

  await page.setViewportSize({ width: 560, height: 530 });
  await page.goto("https://desktop.test/index.html?mode=status");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");

  await page.getByRole("button", { name: "Check for updates" }).click();
  await page.getByRole("button", { name: "Update to 0.8.0" }).click();

  const dialog = page.getByRole("dialog", { name: "Update desktop to 0.8.0?" });
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText("Mac host service will briefly restart");
  await expect(dialog).toContainText(
    "desktop app will exit and active console sessions will disconnect",
  );

  const metrics = await dialog.evaluate((el) => {
    const style = getComputedStyle(el);
    return {
      overflowY: style.overflowY,
      clientHeight: el.clientHeight,
      scrollHeight: el.scrollHeight,
      clientWidth: el.clientWidth,
      scrollWidth: el.scrollWidth,
    };
  });
  expect(metrics.overflowY).toBe("auto");
  expect(metrics.clientHeight).toBeLessThanOrEqual(530);
  expect(metrics.scrollHeight).toBeGreaterThan(metrics.clientHeight);
  expect(metrics.scrollWidth).toBeLessThanOrEqual(metrics.clientWidth + 1);

  await dialog.getByRole("button", { name: "Cancel" }).click();

  // Verify dark-mode link color on release link
  supported = false;
  await page.goto("https://desktop.test/index.html?mode=status");
  const releaseLink = page.getByRole("link", { name: /Open GitHub Releases/ });
  await expect(releaseLink).toBeVisible();
  await expect(releaseLink).toHaveCSS("color", "rgb(155, 186, 255)");
});

test("desktop reviewService enforces stop acknowledgment checkbox, focus restoration, and open-dialog blocking", async ({
  page,
}) => {
  let current: object = ready;
  const calls = await desktop(page, (command, args) => {
    if (command === "desktop_control_service") {
      current = (args.request as Args).action === "stop" ? stopped : ready;
    }
    return current;
  });

  await page.goto("https://desktop.test/index.html?mode=status");
  const stopBtn = page.getByRole("button", { name: "Stop service" });
  const restartBtn = page.getByRole("button", { name: "Restart service" });
  await expect(stopBtn).toBeVisible();

  // Open Stop service review dialog: Cancel focused, Confirm stop disabled until checkbox checked, zero IPC calls
  await stopBtn.click();
  const dialog = page.getByRole("dialog", { name: "Stop service?" });
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText("console and public listener will close");
  const cancelBtn = dialog.getByRole("button", { name: "Cancel" });
  const confirmBtn = dialog.getByRole("button", { name: "Confirm stop" });
  const checkbox = dialog.getByRole("checkbox", {
    name: "I understand that stopping the host service closes the console and public listener",
  });
  await expect(cancelBtn).toBeFocused();
  await expect(confirmBtn).toHaveClass(/danger/);
  await expect(checkbox).not.toBeChecked();
  await expect(confirmBtn).toBeDisabled();
  expect(
    calls.filter((c) => c.command === "desktop_control_service"),
  ).toHaveLength(0);

  // Open-dialog guard blocks stacking a second modal dialog when one is already open
  await restartBtn.click({ force: true });
  await expect(page.locator("dialog[open]")).toHaveCount(1);
  expect(
    calls.filter((c) => c.command === "desktop_control_service"),
  ).toHaveLength(0);

  // Cancel closes dialog, performs zero IPC calls, and restores focus to Stop service
  await cancelBtn.click();
  await expect(dialog).toHaveCount(0);
  expect(
    calls.filter((c) => c.command === "desktop_control_service"),
  ).toHaveLength(0);
  await expect(stopBtn).toBeFocused();

  // Escape closes dialog, performs zero IPC calls, and restores focus to Stop service
  await stopBtn.click();
  await expect(dialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  expect(
    calls.filter((c) => c.command === "desktop_control_service"),
  ).toHaveLength(0);
  await expect(stopBtn).toBeFocused();

  // Checking the acknowledgment checkbox enables Confirm stop and invokes desktop_control_service
  await stopBtn.click();
  await expect(checkbox).not.toBeChecked();
  await expect(confirmBtn).toBeDisabled();
  await checkbox.check();
  await expect(confirmBtn).toBeEnabled();
  await confirmBtn.click();
  await expect(dialog).toHaveCount(0);
  await expect(
    page.getByRole("button", { name: "Start service", exact: true }),
  ).toBeVisible();
  expect(
    calls
      .filter((c) => c.command === "desktop_control_service")
      .map((c) => (c.args.request as Args).action),
  ).toEqual(["stop"]);
});
