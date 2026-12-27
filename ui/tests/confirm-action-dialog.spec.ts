import { expect, test, type Page, type Route } from "@playwright/test";
import { resolve } from "node:path";
import { createServer } from "vite";

type Deferred = {
  promise: Promise<void>;
  resolve: () => void;
};

function defer(): Deferred {
  let resolve!: () => void;
  const promise = new Promise<void>((r) => {
    resolve = r;
  });
  return { promise, resolve };
}

type MockState = {
  running: boolean;
  secrets: string[];
  sharedConsumers: string[];
  windows: {
    id: string;
    app: string;
    starts: number;
    ends: number;
    waiting: boolean;
  }[];
  scheduleHours: number;
  telemetryPaused: boolean;
  telegramPaired: boolean;
  telegramCode: string | null;
  pending: Record<string, Deferred>;
  failures: Record<string, string>;
  posts: { path: string; body: unknown }[];
};

async function mountConsole(page: Page, initial?: Partial<MockState>) {
  const now = Math.floor(Date.now() / 1000);
  const state: MockState = {
    running: true,
    secrets: ["APP_SECRET"],
    sharedConsumers: ["api"],
    windows: [
      {
        id: "win-1",
        app: "api",
        starts: now - 60,
        ends: now + 1800,
        waiting: false,
      },
    ],
    scheduleHours: 12,
    telemetryPaused: false,
    telegramPaired: true,
    telegramCode: null,
    pending: {},
    failures: {},
    posts: [],
    ...initial,
  };

  const distDir = resolve("dist");
  const baseOrigin = "http://127.0.0.1:20000";

  await page.route(`${baseOrigin}/neosco-launcher/**`, async (route: Route) => {
    const req = route.request();
    const url = new URL(req.url());
    const pathname = url.pathname;

    if (!pathname.startsWith("/neosco-launcher/api/v1/")) {
      const rel = pathname.replace(/^\/neosco-launcher\/?/, "");
      if (rel.startsWith("assets/") || rel === "favicon.png") {
        return route.fulfill({ path: resolve(distDir, rel) });
      }
      return route.fulfill({
        path: resolve(distDir, "index.html"),
        contentType: "text/html",
      });
    }

    const apiPath = pathname.slice("/neosco-launcher/api/v1/".length);
    const json = (data: unknown, status = 200) =>
      route.fulfill({
        status,
        contentType: "application/json",
        body: JSON.stringify(data),
      });

    if (apiPath === "events") {
      return route.fulfill({
        status: 200,
        contentType: "text/event-stream",
        body: ": connected\n\n",
      });
    }

    if (req.method() === "POST") {
      const body = req.postDataJSON();
      state.posts.push({ path: apiPath, body });

      if (state.pending[apiPath]) {
        const wait = state.pending[apiPath];
        delete state.pending[apiPath];
        await wait.promise;
      }

      if (state.failures[apiPath]) {
        const message = state.failures[apiPath];
        delete state.failures[apiPath];
        return json({ code: "failed", message }, 400);
      }

      if (apiPath === "environments/prod/apps/api/stop") {
        state.running = false;
        return json({});
      }
      if (apiPath === "environments/prod/apps/api/start") {
        state.running = true;
        return json({});
      }
      if (apiPath === "environments/prod/apps/api/secrets") {
        const payload = body as { name: string; clear?: boolean };
        if (payload.clear) {
          state.secrets = state.secrets.filter((s) => s !== payload.name);
        }
        return json({});
      }
      if (apiPath === "environments/prod/apps/api/shared-secrets") {
        const payload = body as { name: string; clear?: boolean };
        if (payload.clear) {
          state.sharedConsumers = state.sharedConsumers.filter(
            (c) => c !== "api",
          );
        } else if (!state.sharedConsumers.includes("api")) {
          state.sharedConsumers.push("api");
        }
        return json({});
      }
      if (apiPath === "environments/prod/maintenance") {
        const payload = body as { action: string; id: string };
        if (payload.action === "cancel") {
          state.windows = state.windows.filter((w) => w.id !== payload.id);
        }
        return json({});
      }
      if (apiPath === "environments/prod/databases/main/schedule") {
        const payload = body as { hours: number };
        state.scheduleHours = payload.hours;
        return json({});
      }
      if (apiPath === "telemetry") {
        const payload = body as { action: string };
        if (payload.action === "pause") state.telemetryPaused = true;
        if (payload.action === "resume") state.telemetryPaused = false;
        return json({
          enabled: !state.telemetryPaused,
          paused: state.telemetryPaused,
          host: "collector.example.test",
          authenticated: true,
          state: state.telemetryPaused ? "paused" : "accepted",
          auth: "bearer",
          sample: 10,
          level: "error",
          trustParent: false,
          injectApps: false,
          rum: false,
          lastAttempt: now,
          dropped: 0,
        });
      }
      if (apiPath === "telegram") {
        const payload = body as { action: string };
        if (payload.action === "code") {
          state.telegramCode = "PAIR-1234";
          return json({ code: "PAIR-1234" });
        }
        if (payload.action === "unlink") {
          state.telegramPaired = false;
          state.telegramCode = null;
          return json({});
        }
        return json({});
      }
      return json({});
    }

    // GET endpoints
    if (apiPath === "session") {
      return json({
        totp: false,
        username: "alex",
        global: true,
        roles: { prod: "admin" },
        csrf: "test-csrf",
        setupRequired: false,
        version: "0.7.4",
      });
    }
    if (apiPath === "overview") {
      return json({
        address: "http://127.0.0.1:20000",
        publicAddress: "http://127.0.0.1:8080",
        schema: 32,
        firstPort: 20000,
        lastPort: 29999,
        blockSize: 16,
        environments: [
          {
            key: "prod",
            name: "Production",
            port: 20016,
            stableOnly: false,
            apps: [
              { key: "api", status: state.running ? "running" : "stopped" },
            ],
          },
        ],
      });
    }
    if (apiPath === "fleet/spokes") {
      return json([
        {
          key: "edge-eu",
          name: "Edge EU",
          url: "https://edge-eu.example.test",
          allowHttp: false,
          hasCredential: true,
          created: now - 3600,
          updated: now - 600,
        },
      ]);
    }
    if (apiPath === "fleet/links") {
      return json([
        {
          id: "link-1",
          name: "hub-primary",
          role: "admin",
          ipAllow: ["127.0.0.1/32"],
          created: now - 3600,
          rotated: now - 1800,
          lastUsed: now - 120,
        },
      ]);
    }
    if (apiPath === "fleet/overview") {
      return json([]);
    }
    if (apiPath === "rum") {
      return json({ enabled: false });
    }
    if (apiPath === "environments/prod/apps") {
      return json({
        address: "127.0.0.1:8080",
        tls: null,
        paused: false,
        route: {
          port: 0,
          environment: "prod",
          app: "",
          alias: "",
          domain: "",
          default: false,
        },
        windows: state.windows,
        apps: [
          {
            key: "api",
            kind: "process",
            probe: "http",
            running: state.running,
            healthy: state.running,
            stopping: false,
            maintenance: false,
            scheduled: false,
            waiting: false,
            pending: false,
            parallel: false,
            portReady: true,
            desiredState: state.running ? "running" : "stopped",
            observedState: state.running ? "running" : "stopped",
            prefix: "/prod/api/",
            secrets: state.secrets,
            fileVariables: [],
            route: {
              port: 0,
              environment: "prod",
              app: "api",
              alias: "",
              domain: "",
              default: false,
            },
            desired: {
              kind: "process",
              path: "/usr/bin/node",
              args: ["server.js"],
            },
          },
        ],
      });
    }
    if (apiPath === "environments/prod/shared-secrets") {
      return json([
        {
          name: "APP_SHARED",
          file: false,
          environments: ["prod"],
          consumers: state.sharedConsumers,
        },
      ]);
    }
    if (apiPath === "environments/prod/databases") {
      return json([
        {
          key: "main",
          engine: "sqlite",
          host: "",
          port: 0,
          name: "main",
          user: "",
          tls: "none",
        },
      ]);
    }
    if (apiPath === "environments/prod/databases/main/backups") {
      return json([]);
    }
    if (apiPath === "environments/prod/databases/main/schedule") {
      return json({
        hours: state.scheduleHours,
        keep: 7,
        encrypted: false,
        next: now + 3600,
        outcome: "ok",
      });
    }
    if (apiPath === "metrics") {
      return json({
        apps: [],
        launcher: {
          uptimeSeconds: 100,
          heapBytes: 1048576,
          goroutines: 10,
          scrape: false,
        },
      });
    }
    if (apiPath === "telemetry") {
      return json({
        enabled: !state.telemetryPaused,
        paused: state.telemetryPaused,
        host: "collector.example.test",
        authenticated: true,
        state: state.telemetryPaused ? "paused" : "accepted",
        auth: "bearer",
        sample: 10,
        level: "error",
        trustParent: false,
        injectApps: false,
        rum: false,
        lastAttempt: now,
        dropped: 0,
      });
    }
    if (apiPath === "alerts") {
      return json([
        {
          name: "ops-bot",
          kind: "telegram",
          environment: "",
          severity: "warning",
          enabled: true,
        },
      ]);
    }
    if (apiPath === "incidents") {
      return json([]);
    }
    if (apiPath === "telegram") {
      return json({
        status: "connected",
        webhook: false,
        target: "ops-bot",
        handle: "ops_test_bot",
        paired: state.telegramPaired,
      });
    }
    return json({});
  });

  return { state, baseOrigin };
}

test("Applications Stop and Maintenance Cancel window require confirmation, block Escape while pending, and show errors inline", async ({
  page,
}) => {
  const { state, baseOrigin } = await mountConsole(page);
  await page.goto(`${baseOrigin}/neosco-launcher/environments/prod`);

  // 1. Stop running application
  const stopTrigger = page.getByRole("button", { name: "Stop", exact: true });
  await expect(stopTrigger).toBeVisible();
  await stopTrigger.click();

  const stopDialog = page.getByRole("dialog", {
    name: "Stop Production / api?",
  });
  await expect(stopDialog).toBeVisible();
  await expect(stopDialog).toContainText("terminate the running process");
  await expect(
    stopDialog.getByRole("button", { name: "Stop application" }),
  ).toHaveClass(/danger-action/);
  expect(state.posts).toHaveLength(0);

  // Cancel button performs zero API calls and restores focus
  await stopDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(stopDialog).toBeHidden();
  expect(state.posts).toHaveLength(0);
  await expect(stopTrigger).toBeFocused();

  // Escape key performs zero API calls
  await stopTrigger.click();
  await expect(stopDialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(stopDialog).toBeHidden();
  expect(state.posts).toHaveLength(0);

  // Error keeps dialog open and renders Feedback alert
  state.failures["environments/prod/apps/api/stop"] =
    "Process refused shutdown signal.";
  await stopTrigger.click();
  await stopDialog.getByRole("button", { name: "Stop application" }).click();
  await expect(stopDialog).toBeVisible();
  await expect(stopDialog.getByRole("alert")).toContainText(
    "Process refused shutdown signal.",
  );

  // Pending state disables buttons and blocks Escape
  const stopDeferred = defer();
  state.pending["environments/prod/apps/api/stop"] = stopDeferred;
  await stopDialog.getByRole("button", { name: "Stop application" }).click();
  await expect(
    stopDialog.getByRole("button", { name: "Stop application" }),
  ).toBeDisabled();
  await expect(
    stopDialog.getByRole("button", { name: "Cancel" }),
  ).toBeDisabled();
  await page.keyboard.press("Escape");
  await expect(stopDialog).toBeVisible();

  stopDeferred.resolve();
  await expect(stopDialog).toBeHidden();

  // Non-destructive Start remains single-click
  const startCountBefore = state.posts.length;
  await page.getByRole("button", { name: "Start", exact: true }).click();
  await expect.poll(() => state.posts.length).toBe(startCountBefore + 1);
  expect(state.posts.at(-1)).toEqual({
    path: "environments/prod/apps/api/start",
    body: {},
  });

  // 2. Maintenance Cancel window
  const cancelTrigger = page.getByRole("button", { name: "Cancel window" });
  await cancelTrigger.click();
  const cancelDialog = page.getByRole("dialog", {
    name: "Cancel maintenance window?",
  });
  await expect(cancelDialog).toBeVisible();
  await expect(cancelDialog).toContainText("api · prod");
  const postsBeforeCancel = state.posts.length;
  await page.keyboard.press("Escape");
  await expect(cancelDialog).toBeHidden();
  expect(state.posts).toHaveLength(postsBeforeCancel);

  await cancelTrigger.click();
  await cancelDialog.getByRole("button", { name: "Cancel window" }).click();
  await expect(cancelDialog).toBeHidden();
  expect(state.posts.at(-1)).toEqual({
    path: "environments/prod/maintenance",
    body: { action: "cancel", id: "win-1" },
  });
});

test("Nested ConfirmActionDialog stacks cleanly above Secrets and Shared grants modals", async ({
  page,
}) => {
  const { state, baseOrigin } = await mountConsole(page);
  await page.goto(`${baseOrigin}/neosco-launcher/environments/prod`);

  // 3. Process Secrets -> Revoke secret
  await page.getByRole("button", { name: "Secrets (1)" }).click();
  const secretsDialog = page.getByRole("dialog", { name: "Process secrets" });
  await expect(secretsDialog).toBeVisible();
  await secretsDialog.getByRole("button", { name: "APP_SECRET" }).click();
  await secretsDialog.getByRole("button", { name: "Revoke secret" }).click();

  const revokeSecretDialog = page.getByRole("dialog", {
    name: "Revoke secret APP_SECRET?",
  });
  await expect(revokeSecretDialog).toBeVisible();
  await expect(revokeSecretDialog).toContainText("prod/api");
  expect(state.posts).toHaveLength(0);

  // Escape closes only the confirm dialog and preserves parent Secrets dialog state
  await page.keyboard.press("Escape");
  await expect(revokeSecretDialog).toBeHidden();
  await expect(secretsDialog).toBeVisible();
  await expect(secretsDialog.getByLabel("Variable name")).toHaveValue(
    "APP_SECRET",
  );
  expect(state.posts).toHaveLength(0);

  // Confirm revokes and closes both dialogs
  await secretsDialog.getByRole("button", { name: "Revoke secret" }).click();
  await revokeSecretDialog
    .getByRole("button", { name: "Revoke secret" })
    .click();
  await expect(revokeSecretDialog).toBeHidden();
  await expect(secretsDialog).toBeHidden();
  expect(state.posts.at(-1)).toMatchObject({
    path: "environments/prod/apps/api/secrets",
    body: { name: "APP_SECRET", clear: true },
  });

  // 4. Shared grants -> Revoke APP_SHARED vs single-click Grant APP_SHARED
  await page.getByRole("button", { name: "Shared grants" }).click();
  const grantsDialog = page.getByRole("dialog", { name: "Shared grants" });
  await expect(grantsDialog).toBeVisible();
  await grantsDialog.getByRole("button", { name: "Revoke APP_SHARED" }).click();

  const revokeGrantDialog = page.getByRole("dialog", {
    name: "Revoke APP_SHARED?",
  });
  await expect(revokeGrantDialog).toBeVisible();
  await expect(revokeGrantDialog).toContainText("prod/api");
  const postsBefore = state.posts.length;

  await revokeGrantDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(revokeGrantDialog).toBeHidden();
  await expect(grantsDialog).toBeVisible();
  expect(state.posts).toHaveLength(postsBefore);

  await grantsDialog.getByRole("button", { name: "Revoke APP_SHARED" }).click();
  await revokeGrantDialog
    .getByRole("button", { name: "Revoke APP_SHARED" })
    .click();
  await expect(revokeGrantDialog).toBeHidden();
  await expect(grantsDialog).toBeVisible();
  expect(state.posts.at(-1)).toEqual({
    path: "environments/prod/apps/api/shared-secrets",
    body: { name: "APP_SHARED", clear: true },
  });

  // Grant remains single-click without confirmation dialog
  await expect(
    grantsDialog.getByRole("button", { name: "Grant APP_SHARED" }),
  ).toBeVisible();
  await grantsDialog.getByRole("button", { name: "Grant APP_SHARED" }).click();
  await expect
    .poll(() => state.posts.at(-1))
    .toEqual({
      path: "environments/prod/apps/api/shared-secrets",
      body: { name: "APP_SHARED", clear: false },
    });
});

test("Backups Disable schedule, Telemetry Pause export, and Telegram Unlink/Cancel pairing require confirmation", async ({
  page,
}) => {
  const { state, baseOrigin } = await mountConsole(page);

  // 5. Backups -> Disable schedule
  await page.goto(`${baseOrigin}/neosco-launcher/environments/prod/databases`);
  await page.getByText("Backup schedule", { exact: true }).click();
  await page.getByRole("button", { name: "Disable schedule" }).click();
  const disableDialog = page.getByRole("dialog", {
    name: "Disable backup schedule?",
  });
  await expect(disableDialog).toBeVisible();
  await expect(disableDialog).toContainText("stay intact");
  expect(state.posts).toHaveLength(0);

  await disableDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(disableDialog).toBeHidden();
  expect(state.posts).toHaveLength(0);

  await page.getByRole("button", { name: "Disable schedule" }).click();
  await disableDialog.getByRole("button", { name: "Disable schedule" }).click();
  await expect(disableDialog).toBeHidden();
  expect(state.posts.at(-1)).toEqual({
    path: "environments/prod/databases/main/schedule",
    body: { hours: 0 },
  });

  // 6. Telemetry -> Pause export (confirmed) vs Resume export (single-click)
  await page.getByRole("button", { name: "Metrics", exact: true }).click();
  await page.getByRole("button", { name: "Pause export" }).click();
  const pauseDialog = page.getByRole("dialog", {
    name: "Pause OpenTelemetry export?",
  });
  await expect(pauseDialog).toBeVisible();
  await expect(pauseDialog).toContainText("discards all pending queued events");
  const postsBeforePause = state.posts.length;
  await page.keyboard.press("Escape");
  await expect(pauseDialog).toBeHidden();
  expect(state.posts).toHaveLength(postsBeforePause);

  await page.getByRole("button", { name: "Pause export" }).click();
  await pauseDialog.getByRole("button", { name: "Pause export" }).click();
  await expect(pauseDialog).toBeHidden();
  expect(state.posts.at(-1)).toEqual({
    path: "telemetry",
    body: { action: "pause" },
  });

  // Resume export remains single-click
  await page.getByRole("button", { name: "Resume export" }).click();
  await expect
    .poll(() => state.posts.at(-1))
    .toEqual({
      path: "telemetry",
      body: { action: "resume" },
    });

  // 7a. Telegram -> Unlink my account
  await page.getByRole("button", { name: "Alerts", exact: true }).click();
  await page.getByRole("button", { name: "Unlink my account" }).click();
  const unlinkDialog = page.getByRole("dialog", {
    name: "Unlink Telegram account?",
  });
  await expect(unlinkDialog).toBeVisible();
  await expect(unlinkDialog).toContainText("@ops_test_bot");
  const postsBeforeUnlink = state.posts.length;
  await unlinkDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(unlinkDialog).toBeHidden();
  expect(state.posts).toHaveLength(postsBeforeUnlink);

  await page.getByRole("button", { name: "Unlink my account" }).click();
  await unlinkDialog.getByRole("button", { name: "Unlink account" }).click();
  await expect(unlinkDialog).toBeHidden();
  expect(state.posts.at(-1)).toEqual({
    path: "telegram",
    body: { action: "unlink" },
  });

  // 7b. Telegram -> Cancel pairing (preserves code on cancel, clears on confirm)
  await page.getByRole("button", { name: "Create pairing code" }).click();
  await expect(page.getByText("PAIR-1234")).toBeVisible();
  await page.getByRole("button", { name: "Cancel pairing" }).click();
  const cancelPairDialog = page.getByRole("dialog", {
    name: "Cancel Telegram pairing?",
  });
  await expect(cancelPairDialog).toBeVisible();
  await expect(cancelPairDialog).toContainText("pending pairing code");
  await cancelPairDialog
    .getByRole("button", { name: "Cancel", exact: true })
    .click();
  await expect(cancelPairDialog).toBeHidden();
  await expect(page.getByText("PAIR-1234")).toBeVisible();

  await page.getByRole("button", { name: "Cancel pairing" }).click();
  await cancelPairDialog
    .getByRole("button", { name: "Cancel pairing" })
    .click();
  await expect(cancelPairDialog).toBeHidden();
  await expect(page.getByText("PAIR-1234")).toHaveCount(0);
  expect(state.posts.at(-1)).toEqual({
    path: "telegram",
    body: { action: "unlink" },
  });
});

test("ConfirmActionDialog optional checkbox safeguard gates confirmation and resets on close", async ({
  page,
}) => {
  const harnessModule = "/__confirm-dialog-harness.tsx";
  const server = await createServer({
    root: resolve("."),
    base: "/",
    server: { host: "127.0.0.1", port: 0, strictPort: false },
    logLevel: "silent",
    plugins: [
      {
        name: "confirm-dialog-harness",
        resolveId(id) {
          if (id === harnessModule) return id;
        },
        load(id) {
          if (id !== harnessModule) return;
          return `
            import { useState } from "react";
            import { createRoot } from "react-dom/client";
            import { ConfirmDialog } from "/src/ConfirmDialog.tsx";
            import "/src/style.css";

            function Harness() {
              const [open, setOpen] = useState(false);
              const [confirmed, setConfirmed] = useState(0);
              return (
                <main>
                  <button type="button" onClick={() => setOpen(true)}>Open dialog</button>
                  <p data-testid="confirmed">{confirmed}</p>
                  <ConfirmDialog
                    open={open}
                    title="Delete shared secret?"
                    impact={<p>All process grants for this secret will be revoked.</p>}
                    confirmLabel="Confirm deletion"
                    checkboxLabel="I understand this revokes all grants"
                    isPending={false}
                    error={null}
                    onClose={() => setOpen(false)}
                    onConfirm={() => {
                      setConfirmed((n) => n + 1);
                      setOpen(false);
                    }}
                  />
                </main>
              );
            }
            createRoot(document.getElementById("root")!).render(<Harness />);
          `;
        },
        configureServer(vite) {
          vite.middlewares.use("/__harness", async (req, res) => {
            const raw = `<!doctype html><html><body><div id="root"></div><script type="module" src="${harnessModule}"></script></body></html>`;
            const html = await vite.transformIndexHtml(
              req.url || "/__harness",
              raw,
            );
            res.setHeader("Content-Type", "text/html");
            res.end(html);
          });
        },
      },
    ],
  });

  await server.listen();
  try {
    const address = server.httpServer?.address();
    const port = typeof address === "object" && address ? address.port : 5173;
    await page.goto(`http://127.0.0.1:${port}/__harness`);

    const openBtn = page.getByRole("button", { name: "Open dialog" });
    await openBtn.click();

    const dialog = page.getByRole("dialog", { name: "Delete shared secret?" });
    const checkbox = dialog.getByRole("checkbox", {
      name: "I understand this revokes all grants",
    });
    const confirmBtn = dialog.getByRole("button", {
      name: "Confirm deletion",
    });

    await expect(dialog).toBeVisible();
    await expect(checkbox).not.toBeChecked();
    await expect(confirmBtn).toBeDisabled();

    await checkbox.check();
    await expect(confirmBtn).toBeEnabled();

    // Closing resets the checkbox state
    await dialog.getByRole("button", { name: "Cancel" }).click();
    await expect(dialog).toBeHidden();
    await expect(openBtn).toBeFocused();

    await openBtn.click();
    await expect(checkbox).not.toBeChecked();
    await expect(confirmBtn).toBeDisabled();

    await checkbox.check();
    await confirmBtn.click();
    await expect(dialog).toBeHidden();
    await expect(page.getByTestId("confirmed")).toHaveText("1");
  } finally {
    await server.close();
  }
});

test("Canonical ConfirmDialog renders TargetNodeBadge, Cancel-first order, ARIA wiring, styling, and focus restoration consistently", async ({
  page,
}) => {
  const { baseOrigin } = await mountConsole(page);

  async function expectCanonicalDialog(
    dialog: ReturnType<typeof page.getByRole>,
    {
      scope,
      targetText,
      confirmName,
      danger,
    }: {
      scope: "local" | "remote";
      targetText: string;
      confirmName: string;
      danger: boolean;
    },
  ) {
    await expect(dialog).toBeVisible();
    await expect(dialog).toHaveAttribute("aria-labelledby", /.+/);
    await expect(dialog).toHaveAttribute("aria-describedby", /.+/);
    const badge = dialog.locator(".dialog-header .target-node-badge");
    await expect(badge).toBeVisible();
    await expect(badge).toHaveAttribute("data-target-scope", scope);
    await expect(badge).toContainText(targetText);
    await expect(
      dialog.locator('.dialog-header button[aria-label="Close"]'),
    ).toBeVisible();

    const actionButtons = dialog.locator(".actions button");
    await expect(actionButtons).toHaveCount(2);
    await expect(actionButtons.nth(0)).toHaveText("Cancel");
    await expect(actionButtons.nth(1)).toHaveText(confirmName);
    await expect(actionButtons.nth(1)).toHaveClass(
      danger ? /danger-action/ : /primary/,
    );
  }

  // 1. Telemetry same-page consistency (Disable export vs Pause export)
  await page.goto(`${baseOrigin}/neosco-launcher/`);
  await page.getByRole("button", { name: "Metrics", exact: true }).click();
  const disableExportTrigger = page.getByRole("button", {
    name: "Disable export and erase settings",
  });
  await disableExportTrigger.click();
  const disableExportDialog = page.getByRole("dialog", {
    name: "Disable export and erase settings",
  });
  await expectCanonicalDialog(disableExportDialog, {
    scope: "local",
    targetText: "Target: Local launcher",
    confirmName: "Disable and erase",
    danger: true,
  });
  await disableExportDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(disableExportDialog).toBeHidden();
  await expect(disableExportTrigger).toBeFocused();

  const pauseExportTrigger = page.getByRole("button", { name: "Pause export" });
  await pauseExportTrigger.click();
  const pauseExportDialog = page.getByRole("dialog", {
    name: "Pause OpenTelemetry export?",
  });
  await expectCanonicalDialog(pauseExportDialog, {
    scope: "local",
    targetText: "Target: Local launcher",
    confirmName: "Pause export",
    danger: true,
  });
  await pauseExportDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(pauseExportDialog).toBeHidden();
  await expect(pauseExportTrigger).toBeFocused();

  // 2. Telegram same-page consistency (Disable polling vs Unlink account)
  await page.getByRole("button", { name: "Alerts", exact: true }).click();
  const disablePollingTrigger = page.getByRole("button", {
    name: "Disable polling",
  });
  await disablePollingTrigger.click();
  const disablePollingDialog = page.getByRole("dialog", {
    name: "Disable Telegram polling",
  });
  await expectCanonicalDialog(disablePollingDialog, {
    scope: "local",
    targetText: "Target: Local launcher",
    confirmName: "Disable polling",
    danger: true,
  });
  await disablePollingDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(disablePollingDialog).toBeHidden();
  await expect(disablePollingTrigger).toBeFocused();

  const unlinkTrigger = page.getByRole("button", { name: "Unlink my account" });
  await unlinkTrigger.click();
  const unlinkDialog = page.getByRole("dialog", {
    name: "Unlink Telegram account?",
  });
  await expectCanonicalDialog(unlinkDialog, {
    scope: "local",
    targetText: "Target: Local launcher",
    confirmName: "Unlink account",
    danger: true,
  });
  await unlinkDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(unlinkDialog).toBeHidden();
  await expect(unlinkTrigger).toBeFocused();

  // 3. Form-backed non-destructive (Create backup -> primary) vs destructive (Delete database -> danger-action)
  await page.goto(`${baseOrigin}/neosco-launcher/environments/prod/databases`);
  const createBackupTrigger = page.getByRole("button", {
    name: "Create backup",
  });
  await createBackupTrigger.click();
  const createBackupDialog = page.getByRole("dialog", {
    name: "Create backup",
  });
  await expectCanonicalDialog(createBackupDialog, {
    scope: "local",
    targetText: "Target: Local launcher",
    confirmName: "Save backup",
    danger: false,
  });
  await createBackupDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(createBackupDialog).toBeHidden();
  await expect(createBackupTrigger).toBeFocused();

  const deleteDbTrigger = page.getByRole("button", { name: "Delete database" });
  await deleteDbTrigger.click();
  const deleteDbDialog = page.getByRole("dialog", { name: "Delete database" });
  await expectCanonicalDialog(deleteDbDialog, {
    scope: "local",
    targetText: "Target: Local launcher",
    confirmName: "Confirm deletion",
    danger: true,
  });
  await deleteDbDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(deleteDbDialog).toBeHidden();
  await expect(deleteDbTrigger).toBeFocused();

  // 4. Fleet local-hub mutations show Target: Local hub (scope="local")
  await page.getByRole("button", { name: "Fleet", exact: true }).click();
  const removeSpokeTrigger = page.getByRole("button", {
    name: "Remove",
    exact: true,
  });
  await removeSpokeTrigger.click();
  const removeSpokeDialog = page.getByRole("dialog", {
    name: "Remove linked launcher",
  });
  await expectCanonicalDialog(removeSpokeDialog, {
    scope: "local",
    targetText: "Target: Local hub",
    confirmName: "Remove launcher",
    danger: true,
  });
  await removeSpokeDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(removeSpokeDialog).toBeHidden();
  await expect(removeSpokeTrigger).toBeFocused();

  const rotateTrigger = page.getByRole("button", {
    name: "Rotate",
    exact: true,
  });
  await rotateTrigger.click();
  const rotateDialog = page.getByRole("dialog", {
    name: "Rotate link credential",
  });
  await expectCanonicalDialog(rotateDialog, {
    scope: "local",
    targetText: "Target: Local hub",
    confirmName: "Rotate credential",
    danger: true,
  });
  await rotateDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(rotateDialog).toBeHidden();
  await expect(rotateTrigger).toBeFocused();

  const revokeTrigger = page.getByRole("button", {
    name: "Revoke",
    exact: true,
  });
  await revokeTrigger.click();
  const revokeDialog = page.getByRole("dialog", {
    name: "Revoke link credential",
  });
  await expectCanonicalDialog(revokeDialog, {
    scope: "local",
    targetText: "Target: Local hub",
    confirmName: "Revoke credential",
    danger: true,
  });
  await revokeDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(revokeDialog).toBeHidden();
  await expect(revokeTrigger).toBeFocused();
});
