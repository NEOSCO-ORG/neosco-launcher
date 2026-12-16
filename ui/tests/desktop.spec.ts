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
    if (!["index.html", "main.js", "style.css", "logo.png"].includes(file))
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
  await expect(page.getByRole("dialog")).toContainText("stays installed");
  await page.getByRole("button", { name: "Confirm stop" }).click();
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

test("status recheck is read-only and recovery is available from status and quit", async ({
  page,
}) => {
  const calls = await desktop(page, () => ({
    ...ready,
    phase: "failed",
    serviceMode: false,
    serviceActions: [],
    adminAccessBlocked: true,
  }));
  await page.goto("https://desktop.test/index.html?mode=status");
  await page.getByText("Recheck engine").click();
  await expect(page.getByText("Restore loopback admin access")).toBeVisible();
  await expect(page.getByText("Admin access blocked")).toBeVisible();
  await expect(page.getByText("Startup failed")).toHaveCount(0);
  expect(calls.every((c) => c.command === "desktop_state")).toBe(true);
  await page.goto("https://desktop.test/index.html?mode=quit");
  await expect(page.getByText("Stop applications and quit")).toHaveCount(0);
  await page.getByText("Restore loopback admin access").click();
  await expect
    .poll(() => calls.some((c) => c.command === "desktop_reset_admin_access"))
    .toBe(true);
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
