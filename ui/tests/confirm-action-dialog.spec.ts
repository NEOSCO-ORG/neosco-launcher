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
  reloadable?: boolean;
  failedWorker?: boolean;
  stopping: boolean;
  paused: boolean;
  version?: string;
  retainArtifacts: number;
  logging: { sizeMiB: number; retain: number; compress: boolean };
  users: {
    username: string;
    global: boolean;
    roles: Record<string, string>;
    disabled: boolean;
  }[];
  secrets: string[];
  sharedSecrets: {
    name: string;
    file: boolean;
    revision: string;
    environments: string[];
    consumers: string[];
  }[];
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
  auditPolicy: { days: number; mode: "keep" | "archive" | "prune" };
  pending: Record<string, Deferred>;
  failures: Record<string, string>;
  posts: { path: string; body: unknown }[];
};

async function mountConsole(page: Page, initial?: Partial<MockState>) {
  const now = Math.floor(Date.now() / 1000);
  const state: MockState = {
    running: true,
    stopping: false,
    paused: false,
    retainArtifacts: 3,
    logging: { sizeMiB: 50, retain: 5, compress: true },
    users: [
      {
        username: "alex",
        global: true,
        roles: { prod: "admin" },
        disabled: false,
      },
      {
        username: "jordan",
        global: false,
        roles: { prod: "operator" },
        disabled: false,
      },
      {
        username: "sam",
        global: false,
        roles: { prod: "viewer" },
        disabled: true,
      },
    ],
    secrets: ["APP_SECRET"],
    sharedSecrets: [
      {
        name: "GLOBAL_TOKEN",
        file: false,
        revision: "rev-1",
        environments: ["prod"],
        consumers: ["prod/api"],
      },
    ],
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
    auditPolicy: { days: 90, mode: "keep" },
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
        state.stopping = false;
        return json({});
      }
      if (apiPath === "environments/prod/apps/api/logging") {
        const payload = body as {
          sizeMiB: number;
          retain: number;
          compress: boolean;
        };
        state.logging = {
          sizeMiB: payload.sizeMiB,
          retain: payload.retain,
          compress: payload.compress,
        };
        return json({});
      }
      if (apiPath === "users") {
        const payload = body as {
          username: string;
          create?: boolean;
          disabled: boolean;
          global: boolean;
          roles: Record<string, string>;
        };
        const existing = state.users.find(
          (u) => u.username === payload.username,
        );
        if (existing) {
          existing.disabled = payload.disabled;
          existing.global = payload.global;
          existing.roles = payload.roles;
        } else {
          state.users.push({
            username: payload.username,
            global: payload.global,
            roles: payload.roles,
            disabled: payload.disabled,
          });
        }
        return json({});
      }
      if (apiPath === "environments/prod/apps/api/start") {
        state.running = true;
        return json({});
      }
      if (apiPath === "environments/prod/lifecycle") {
        const payload = body as { action: string; downtime?: boolean };
        if (payload.action === "stop") {
          state.paused = true;
          state.running = false;
          return json([{ app: "api", status: "stopped" }]);
        }
        if (payload.action === "start") {
          state.paused = false;
          state.running = true;
          return json([{ app: "api", status: "started" }]);
        }
        if (payload.action === "restart") {
          state.paused = false;
          state.running = true;
          return json([{ app: "api", status: "restarted" }]);
        }
        return json([]);
      }
      if (apiPath === "environments/prod/apps/api/retention") {
        const payload = body as { retain: number };
        state.retainArtifacts = payload.retain;
        return json({});
      }
      if (apiPath === "shared-secrets") {
        const payload = body as { name: string; clear?: boolean };
        if (payload.clear) {
          state.sharedSecrets = state.sharedSecrets.filter(
            (s) => s.name !== payload.name,
          );
        }
        return json({});
      }
      if (apiPath === "environments/prod/databases/main/query") {
        const payload = body as { write?: boolean };
        if (payload.write) {
          return json({
            columns: [],
            rows: [],
            truncated: false,
            affected: 1,
          });
        }
        return json({
          columns: ["value"],
          rows: [["1"]],
          truncated: false,
        });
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
      if (apiPath === "audit/retention") {
        const payload = body as {
          days: number;
          mode: "keep" | "archive" | "prune";
          confirm: boolean;
        };
        if (payload.mode !== "keep" && !payload.confirm) {
          return json(
            {
              code: "policy",
              message:
                "Choose 1–3650 days and confirm removal of expired events.",
            },
            400,
          );
        }
        state.auditPolicy = { days: payload.days, mode: payload.mode };
        return route.fulfill({ status: 204 });
      }
      if (apiPath === "fleet/updates/check") {
        return json([
          {
            key: "edge-eu",
            name: "Edge EU",
            result: {
              current: "0.7.4",
              version: "0.8.0",
              sha256: "a".repeat(64),
              available: true,
              checkedAt: now,
            },
          },
        ]);
      }
      if (apiPath === "fleet/updates/apply") {
        return json({
          complete: true,
          updated: 1,
          failed: 0,
          paused: 0,
          results: [{ key: "edge-eu", name: "Edge EU", status: "updated" }],
        });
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
        paused: state.paused,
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
            probe: state.failedWorker ? "process" : "http",
            running: state.running,
            healthy: state.running,
            stopping: state.stopping,
            maintenance: false,
            scheduled: false,
            ...(state.version ? { version: state.version } : {}),
            retainArtifacts: state.retainArtifacts,
            waiting: false,
            pending: !!state.reloadable,
            parallel: !!state.reloadable,
            portReady: true,
            desiredState: state.running ? "running" : "stopped",
            observedState: state.failedWorker
              ? "failed"
              : state.running
                ? "running"
                : "stopped",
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
              logging: state.logging,
            },
          },
        ],
      });
    }
    if (apiPath === "shared-secrets") {
      return json(state.sharedSecrets);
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
    if (apiPath === "runtimes") {
      return json([]);
    }
    if (apiPath === "logging") {
      return json({
        level: "info",
        path: "/var/lib/neosco-launcher/logs/launcher.log",
        maxSizeMiB: 10,
        retain: 5,
      });
    }
    if (apiPath === "service") {
      return json({
        mode: "user",
        manager: "systemd",
        serviceName: "neosco-launcher",
        executable: "/usr/local/bin/neosco-launcher",
        dataDir: "/var/lib/neosco-launcher",
        desktopManaged: false,
        startup: { restore: 1, always: 0, manual: 0 },
        installCommand: "neosco-launcher service install",
        applicationCount: 1,
      });
    }
    if (apiPath === "updates") {
      return json({
        current: "0.7.4",
        url: "https://github.com/NEOSCO-ORG/neosco-launcher/releases/latest/download/update.json",
        intervalHours: 24,
        keyConfigured: true,
        desktopManaged: false,
        packageManaged: false,
        serviceManager: "systemd",
        check: {
          current: "0.7.4",
          version: "0.8.0",
          sha256: "a".repeat(64),
          notes: "Security and stability fixes.",
          available: true,
          checkedAt: now,
        },
      });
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
    if (apiPath === "environments/prod/apps/api/logs") {
      return json({ text: "2026-12-28T10:00:00Z api started" });
    }
    if (apiPath === "users") {
      return json(state.users);
    }
    if (apiPath === "audit") {
      return json([]);
    }
    if (apiPath === "audit/retention") {
      return json(state.auditPolicy);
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
  const stopTrigger = page.getByRole("button", {
    name: "Stop for api",
    exact: true,
  });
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
  await page
    .getByRole("button", { name: "Start for api", exact: true })
    .click();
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
  await cancelDialog
    .getByRole("button", { name: "Remove downtime for" })
    .click();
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
  const grantsDialog = page.getByRole("dialog", { name: "prod / api" });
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
              const [formKey, setFormKey] = useState("v1");
              return (
                <main>
                  <button type="button" onClick={() => setOpen(true)}>Open dialog</button>
                  <p data-testid="confirmed">{confirmed}</p>
                  <ConfirmDialog
                    open={open}
                    title="Delete shared secret?"
                    impact={
                      <>
                        <p>All process grants for this secret will be revoked.</p>
                        <button type="button" onClick={() => setFormKey((k) => k + "-next")}>
                          Change formKey
                        </button>
                      </>
                    }
                    formKey={formKey}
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

    // Changing formKey while open resets checkbox state without unmounting
    await checkbox.check();
    await expect(confirmBtn).toBeEnabled();
    await dialog.getByRole("button", { name: "Change formKey" }).click();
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

test("EnvironmentControls shows distinct impact copy, active app context, and danger styling for stop and restart", async ({
  page,
}) => {
  const { state, baseOrigin } = await mountConsole(page);
  await page.goto(`${baseOrigin}/neosco-launcher/environments/prod`);

  await expect(
    page.getByRole("button", { name: "Reload pending changes · 0" }),
  ).toBeDisabled();
  state.reloadable = true;
  await page.reload();
  // 1. Stop environment: distinct downtime copy, active app context, checkbox gating, danger-action
  const stopBtn = page.getByRole("button", {
    name: "Stop environment · 1",
    exact: true,
  });
  await stopBtn.click();

  const stopDialog = page.getByRole("dialog", { name: "Stop Production" });
  await expect(stopDialog).toBeVisible();
  await expect(stopDialog).toContainText("1 running application: api");
  await expect(stopDialog).toContainText(
    "Running applications in Production will stop",
  );
  await expect(stopDialog).not.toContainText(
    "Only applications that were running will resume",
  );

  const confirmStop = stopDialog.getByRole("button", { name: "Confirm stop" });
  await expect(confirmStop).toHaveClass(/danger-action/);
  await expect(confirmStop).toBeDisabled();

  // Cancel performs zero API calls and restores focus
  await stopDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(stopDialog).toBeHidden();
  expect(state.posts).toHaveLength(0);
  await expect(stopBtn).toBeFocused();

  // Escape performs zero API calls
  await stopBtn.click();
  await expect(stopDialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(stopDialog).toBeHidden();
  expect(state.posts).toHaveLength(0);

  // Restart environment: distinct restart impact copy, checkbox gating, danger-action
  const restartBtn = page.getByRole("button", {
    name: "Restart environment · 1",
    exact: true,
  });
  await restartBtn.click();
  const restartDialog = page.getByRole("dialog", {
    name: "Restart Production",
  });
  await expect(restartDialog).toBeVisible();
  await expect(restartDialog).toContainText("1 running application: api");
  await expect(restartDialog).toContainText(
    "Running applications in Production will restart",
  );
  await expect(restartDialog).not.toContainText(
    "Only applications that were running will resume",
  );
  const confirmRestart = restartDialog.getByRole("button", {
    name: "Confirm restart",
  });
  await expect(confirmRestart).toHaveClass(/danger-action/);
  await expect(confirmRestart).toBeDisabled();

  await restartDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(restartDialog).toBeHidden();
  expect(state.posts).toHaveLength(0);
  await expect(restartBtn).toBeFocused();

  // Reload pending changes: non-destructive primary button, no checkbox
  await page.getByRole("button", { name: "Reload pending changes" }).click();
  const reloadDialog = page.getByRole("dialog", {
    name: "Reload pending changes in Production",
  });
  await expect(reloadDialog).toBeVisible();
  await expect(reloadDialog).toContainText(
    "Reload changed local applications one at a time",
  );
  const confirmReload = reloadDialog.getByRole("button", {
    name: "Confirm reload",
  });
  await expect(confirmReload).toHaveClass(/primary/);
  await expect(confirmReload).toBeEnabled();
  await reloadDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(reloadDialog).toBeHidden();

  // Pending stop blocks Escape, then confirms and enables Start environment
  const stopDeferred = defer();
  state.pending["environments/prod/lifecycle"] = stopDeferred;
  await stopBtn.click();
  await stopDialog.getByLabel("I accept the environment interruption").check();
  await expect(confirmStop).toBeEnabled();
  await confirmStop.click();
  await expect(confirmStop).toBeDisabled();
  await page.keyboard.press("Escape");
  await expect(stopDialog).toBeVisible();

  stopDeferred.resolve();
  await expect(stopDialog).toBeHidden();
  expect(state.posts.at(-1)).toEqual({
    path: "environments/prod/lifecycle",
    body: { action: "stop", downtime: true },
  });

  // Start environment: shows resume copy and primary confirm button
  const startBtn = page.getByRole("button", {
    name: "Start environment",
    exact: true,
  });
  await expect(startBtn).toBeVisible();
  await startBtn.click();
  const startDialog = page.getByRole("dialog", { name: "Start Production" });
  await expect(startDialog).toBeVisible();
  await expect(startDialog).toContainText(
    "Only applications that were running will resume",
  );
  const confirmStart = startDialog.getByRole("button", {
    name: "Confirm start",
  });
  await expect(confirmStart).toHaveClass(/primary/);
  await expect(confirmStart).toBeEnabled();
  await confirmStart.click();
  await expect(startDialog).toBeHidden();
  expect(state.posts.at(-1)).toEqual({
    path: "environments/prod/lifecycle",
    body: { action: "start", downtime: false },
  });
});

test("Lowering version retention requires confirmation while increases remain single-step", async ({
  page,
}) => {
  const { state, baseOrigin } = await mountConsole(page, {
    version: "1.0.0",
    retainArtifacts: 3,
  });
  await page.goto(`${baseOrigin}/neosco-launcher/environments/prod`);

  await page.getByText("Version retention · 3 versions").click();
  const retentionInput = page.getByLabel("Installed versions to retain");
  const saveBtn = page.getByRole("button", { name: "Save version retention" });

  // Increasing retention stays single-step without modal
  await retentionInput.fill("4");
  await saveBtn.click();
  await expect
    .poll(() => state.posts.at(-1))
    .toEqual({
      path: "environments/prod/apps/api/retention",
      body: { retain: 4 },
    });
  await expect(page.getByText("Version retention · 4 versions")).toBeVisible();

  // Lowering retention opens ConfirmActionDialog
  const postsBeforeLower = state.posts.length;
  await retentionInput.fill("2");
  await saveBtn.click();

  const dialog = page.getByRole("dialog", {
    name: "Reduce version retention for api?",
  });
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText("4 → 2 versions");
  await expect(dialog).toContainText("prunes older versions");
  await expect(dialog).toContainText("rollback");
  const confirmBtn = dialog.getByRole("button", { name: "Reduce retention" });
  await expect(confirmBtn).toHaveClass(/danger-action/);
  expect(state.posts).toHaveLength(postsBeforeLower);

  // Cancel performs zero API calls and restores focus
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toBeHidden();
  expect(state.posts).toHaveLength(postsBeforeLower);
  await expect(saveBtn).toBeFocused();

  // Escape performs zero API calls
  await saveBtn.click();
  await expect(dialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  expect(state.posts).toHaveLength(postsBeforeLower);

  // Pending state blocks Escape and mutates on confirmation
  const retentionDeferred = defer();
  state.pending["environments/prod/apps/api/retention"] = retentionDeferred;
  await saveBtn.click();
  await confirmBtn.click();
  await expect(confirmBtn).toBeDisabled();
  await page.keyboard.press("Escape");
  await expect(dialog).toBeVisible();

  retentionDeferred.resolve();
  await expect(dialog).toBeHidden();
  expect(state.posts.at(-1)).toEqual({
    path: "environments/prod/apps/api/retention",
    body: { retain: 2 },
  });
  await expect(page.getByText("Version retention · 2 versions")).toBeVisible();
});

test("Databases SQL writes use danger-action and require modal confirmation while read-only queries stay single-step", async ({
  page,
}) => {
  const { state, baseOrigin } = await mountConsole(page);
  await page.goto(`${baseOrigin}/neosco-launcher/environments/prod/databases`);

  // Read-only query stays single-step with primary styling
  const runReadBtn = page.getByRole("button", { name: "Run query" });
  await expect(runReadBtn).toHaveClass(/primary/);
  await runReadBtn.click();
  await expect
    .poll(() => state.posts.at(-1))
    .toEqual({
      path: "environments/prod/databases/main/query",
      body: { sql: "SELECT 1", write: false, limit: 500, timeout: 30 },
    });
  await expect(page.getByText("1 row")).toBeVisible();

  // Enabling writes switches button to danger-action and gates execution behind ConfirmActionDialog
  const sqlInput = page.getByLabel("SQL statement");
  await sqlInput.fill("DELETE FROM items WHERE id = 1");
  await expect(sqlInput).toHaveValue("DELETE FROM items WHERE id = 1");
  await page.getByLabel("Enable writes for one statement").check();

  const runWriteBtn = page.getByRole("button", { name: "Run and commit" });
  await expect(runWriteBtn).toHaveClass(/danger-action/);

  const postsBeforeWrite = state.posts.length;
  await runWriteBtn.click();

  const writeDialog = page.getByRole("dialog", {
    name: "Run write query on main?",
  });
  await expect(writeDialog).toBeVisible();
  await expect(writeDialog).toContainText("Database: main");
  await expect(writeDialog).toContainText("commit changes immediately");
  const confirmWrite = writeDialog.getByRole("button", {
    name: "Run and commit",
  });
  await expect(confirmWrite).toHaveClass(/danger-action/);
  expect(state.posts).toHaveLength(postsBeforeWrite);

  // Cancel performs zero API calls and restores focus
  await writeDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(writeDialog).toBeHidden();
  expect(state.posts).toHaveLength(postsBeforeWrite);
  await expect(runWriteBtn).toBeFocused();

  // Escape performs zero API calls
  await runWriteBtn.click();
  await expect(writeDialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(writeDialog).toBeHidden();
  expect(state.posts).toHaveLength(postsBeforeWrite);

  // Pending write blocks Escape and executes only on confirm
  const writeDeferred = defer();
  state.pending["environments/prod/databases/main/query"] = writeDeferred;
  await runWriteBtn.click();
  await confirmWrite.click();
  await expect(confirmWrite).toBeDisabled();
  await page.keyboard.press("Escape");
  await expect(writeDialog).toBeVisible();

  writeDeferred.resolve();
  await expect(writeDialog).toBeHidden();
  expect(state.posts.at(-1)).toEqual({
    path: "environments/prod/databases/main/query",
    body: {
      sql: "DELETE FROM items WHERE id = 1",
      write: true,
      limit: 500,
      timeout: 30,
    },
  });
  await expect(page.getByText("1 row affected")).toBeVisible();
});

test("SharedSecrets deletion switches submit button class from primary to danger-action", async ({
  page,
}) => {
  const { state, baseOrigin } = await mountConsole(page);
  await page.goto(`${baseOrigin}/neosco-launcher/shared-secrets`);

  await page.getByRole("button", { name: "Manage" }).click();
  const dialog = page.getByRole("dialog", { name: "GLOBAL_TOKEN" });
  await expect(dialog).toBeVisible();

  const saveBtn = dialog.getByRole("button", { name: "Save shared secret" });
  await expect(saveBtn).toHaveClass(/primary/);
  await expect(saveBtn).not.toHaveClass(/danger-action/);

  const deleteCheckbox = dialog.getByLabel(
    "Delete this secret and revoke all grants",
  );
  await deleteCheckbox.check();

  const deleteBtn = dialog.getByRole("button", { name: "Confirm deletion" });
  await expect(deleteBtn).toHaveClass(/danger-action/);
  await expect(deleteBtn).not.toHaveClass(/primary/);

  // Unchecking reverts back to primary Save shared secret
  await deleteCheckbox.uncheck();
  await expect(
    dialog.getByRole("button", { name: "Save shared secret" }),
  ).toHaveClass(/primary/);

  // Checking again and submitting revokes and deletes the secret
  await deleteCheckbox.check();
  await deleteBtn.click();
  await expect(dialog).toBeHidden();
  expect(state.posts.at(-1)).toMatchObject({
    path: "shared-secrets",
    body: { name: "GLOBAL_TOKEN", clear: true },
  });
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
  const removeSpokeTrigger = page.getByRole("button", { name: "Remove" });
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

  const rotateTrigger = page.getByRole("button", { name: "Rotate" });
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

  const revokeTrigger = page.getByRole("button", { name: "Revoke" });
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

test("Audit retention archive and prune require ConfirmDialog while keep remains single-step", async ({
  page,
}) => {
  const { state, baseOrigin } = await mountConsole(page, {
    auditPolicy: { days: 90, mode: "keep" },
  });
  await page.goto(`${baseOrigin}/neosco-launcher/audit-log`);

  await page.getByText("Audit retention settings").click();
  const daysInput = page.getByLabel("Retention days");
  const modeSelect = page.getByLabel("Expired-event handling");
  const saveBtn = page.getByRole("button", { name: "Save audit retention" });

  await expect(daysInput).toHaveValue("90");
  await expect(page.getByText("90 days · keep")).toBeVisible();

  // Keep mode stays single-step without modal and sends confirm: false
  await daysInput.fill("120");
  await saveBtn.click();
  await expect
    .poll(() => state.posts.at(-1))
    .toEqual({
      path: "audit/retention",
      body: { days: 120, mode: "keep", confirm: false },
    });
  await expect(page.getByText("120 days · keep")).toBeVisible();
  await expect(page.getByRole("dialog")).toHaveCount(0);

  // Archive mode opens ConfirmDialog without calling the API
  const postsBeforeArchive = state.posts.length;
  await daysInput.fill("30");
  await modeSelect.selectOption("archive");
  await saveBtn.click();

  const archiveDialog = page.getByRole("dialog", {
    name: "Archive and remove expired audit events?",
  });
  await expect(archiveDialog).toBeVisible();
  await expect(archiveDialog).toContainText("Target: Local launcher");
  await expect(archiveDialog).toContainText(
    "120 days · keep → 30 days · archive",
  );
  await expect(archiveDialog).toContainText("next minute tick");
  await expect(archiveDialog).toContainText("permanently deleted");
  expect(state.posts).toHaveLength(postsBeforeArchive);

  const archiveConfirmBtn = archiveDialog.getByRole("button", {
    name: "Save and archive events",
  });
  await expect(archiveConfirmBtn).toHaveClass(/danger-action/);
  await expect(archiveConfirmBtn).toBeDisabled();

  // Checking the modal checkbox enables the danger-action button
  const archiveCheckbox = archiveDialog.getByLabel(
    "I understand that expired events will be archived or removed",
  );
  await archiveCheckbox.check();
  await expect(archiveConfirmBtn).toBeEnabled();

  // Cancel performs zero API calls and restores focus
  await archiveDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(archiveDialog).toBeHidden();
  expect(state.posts).toHaveLength(postsBeforeArchive);
  await expect(saveBtn).toBeFocused();

  // Escape performs zero API calls and restores focus
  await saveBtn.click();
  await expect(archiveDialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(archiveDialog).toBeHidden();
  expect(state.posts).toHaveLength(postsBeforeArchive);
  await expect(saveBtn).toBeFocused();

  // Server error stays inside the dialog without duplicate inline error
  state.failures["audit/retention"] = "Audit retention update failed.";
  await saveBtn.click();
  await archiveCheckbox.check();
  await archiveConfirmBtn.click();
  await expect(archiveDialog).toBeVisible();
  await expect(
    archiveDialog
      .getByRole("alert")
      .filter({ hasText: "Audit retention update failed." }),
  ).toBeVisible();
  await expect(
    page
      .locator("section.site form")
      .getByRole("alert")
      .filter({ hasText: "Audit retention update failed." }),
  ).toHaveCount(0);

  // Pending state disables buttons, blocks Escape, and mutates on resolution
  const archiveDeferred = defer();
  state.pending["audit/retention"] = archiveDeferred;
  await archiveConfirmBtn.click();
  await expect(archiveConfirmBtn).toBeDisabled();
  await page.keyboard.press("Escape");
  await expect(archiveDialog).toBeVisible();

  archiveDeferred.resolve();
  await expect(archiveDialog).toBeHidden();
  expect(state.posts.at(-1)).toEqual({
    path: "audit/retention",
    body: { days: 30, mode: "archive", confirm: true },
  });
  await expect(page.getByText("30 days · archive")).toBeVisible();

  // Prune mode also opens ConfirmDialog and submits confirm: true
  await daysInput.fill("14");
  await modeSelect.selectOption("prune");
  await saveBtn.click();

  const pruneDialog = page.getByRole("dialog", {
    name: "Remove expired audit events?",
  });
  await expect(pruneDialog).toBeVisible();
  await expect(pruneDialog).toContainText("Target: Local launcher");
  await expect(pruneDialog).toContainText(
    "30 days · archive → 14 days · prune",
  );
  await expect(pruneDialog).toContainText("without archiving");

  const pruneConfirmBtn = pruneDialog.getByRole("button", {
    name: "Save and remove events",
  });
  await expect(pruneConfirmBtn).toHaveClass(/danger-action/);
  await expect(pruneConfirmBtn).toBeDisabled();
  await pruneDialog
    .getByLabel("I understand that expired events will be archived or removed")
    .check();
  await expect(pruneConfirmBtn).toBeEnabled();
  await pruneConfirmBtn.click();
  await expect(pruneDialog).toBeHidden();
  expect(state.posts.at(-1)).toEqual({
    path: "audit/retention",
    body: { days: 14, mode: "prune", confirm: true },
  });
  await expect(page.getByText("14 days · prune")).toBeVisible();
});

test("Updates and Fleet bulk update dialogs gate confirm on checkboxLabel and render valid DOM", async ({
  page,
}) => {
  const { state, baseOrigin } = await mountConsole(page);

  // 1. Updates: Apply launcher update renders zero nested <p> elements and gates submit
  await page.goto(`${baseOrigin}/neosco-launcher/environments/prod`);
  await page.getByRole("button", { name: "Installation", exact: true }).click();
  const applyTrigger = page.getByRole("button", {
    name: "Apply update",
    exact: true,
  });
  await applyTrigger.click();
  const updateDialog = page.getByRole("dialog", {
    name: "Apply launcher update",
  });
  const updateConfirm = updateDialog.getByRole("button", {
    name: "Confirm update",
  });
  const updateCheckbox = updateDialog.getByRole("checkbox", {
    name: "I understand that the launcher will restart to install this update",
  });
  await expect(updateDialog).toBeVisible();
  await expect(updateDialog.locator("p p")).toHaveCount(0);
  await expect(updateCheckbox).not.toBeChecked();
  await expect(updateConfirm).toBeDisabled();
  await updateCheckbox.check();
  await expect(updateConfirm).toBeEnabled();
  await updateDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(updateDialog).toBeHidden();

  await applyTrigger.click();
  await expect(updateCheckbox).not.toBeChecked();
  await expect(updateConfirm).toBeDisabled();
  await updateCheckbox.check();
  await updateConfirm.click();
  await expect(updateDialog).toBeHidden();
  expect(state.posts.at(-1)).toEqual({
    path: "updates/apply",
    body: { version: "0.8.0", sha256: "a".repeat(64), confirm: true },
  });

  // 2. Fleet: Bulk launcher update gates confirm on checkboxLabel and resets on close
  await page.goto(`${baseOrigin}/neosco-launcher/fleet`);
  await page.getByLabel("Edge EU (edge-eu)").check();
  await page.getByRole("button", { name: "Check update metadata" }).click();
  await page.getByLabel("Target version").selectOption("0.8.0");
  const reviewBtn = page.getByRole("button", { name: "Review bulk update" });
  await expect(reviewBtn).toBeEnabled();
  await reviewBtn.click();

  const bulkDialog = page.getByRole("dialog", {
    name: "Bulk launcher update",
  });
  const bulkConfirm = bulkDialog.getByRole("button", {
    name: "Confirm bulk update",
  });
  const bulkCheckbox = bulkDialog.getByRole("checkbox", {
    name: "I confirm the explicit bulk launcher update",
  });
  await expect(bulkDialog).toBeVisible();
  await expect(bulkCheckbox).not.toBeChecked();
  await expect(bulkConfirm).toBeDisabled();
  await bulkCheckbox.check();
  await expect(bulkConfirm).toBeEnabled();
  await bulkDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(bulkDialog).toBeHidden();

  await reviewBtn.click();
  await expect(bulkCheckbox).not.toBeChecked();
  await expect(bulkConfirm).toBeDisabled();
  await bulkCheckbox.check();
  await bulkConfirm.click();
  await expect(bulkDialog).toBeHidden();
  expect(state.posts.at(-1)).toEqual({
    path: "fleet/updates/apply",
    body: {
      keys: ["edge-eu"],
      version: "0.8.0",
      sha256ByKey: { "edge-eu": "a".repeat(64) },
      confirm: true,
    },
  });
});

test("Applications Pause Traffic dialog closes on 10-second polling eligibility loss and stays closed when eligibility returns", async ({
  page,
}) => {
  await page.clock.install();
  const { state, baseOrigin } = await mountConsole(page);
  await page.goto(`${baseOrigin}/neosco-launcher/environments/prod`);

  const pauseTrigger = page.getByRole("button", {
    name: "Pause public traffic now for api",
    exact: true,
  });
  await expect(pauseTrigger).toBeVisible();
  await pauseTrigger.click();

  const pauseDialog = page.getByRole("dialog", {
    name: "Pause public traffic",
  });
  await expect(pauseDialog).toBeVisible();

  // Simulate background 10-second poll observing the app stopped (ineligible to pause)
  state.running = false;
  await page.clock.runFor(10_500);
  await expect(pauseDialog).toBeHidden();

  // Simulate another 10-second poll observing the app running again (eligible to pause)
  state.running = true;
  await page.clock.runFor(10_500);
  await expect(pauseTrigger).toBeVisible();
  await expect(pauseDialog).toBeHidden();
});

test("Destructive safeguard contract: Retry stop, LogSettings reduction, and UserEditor disable gate mutations via useDestructiveConfirm", async ({
  page,
}) => {
  // 1. Applications -> Retry stop requires confirmation + interruption checkbox
  const { state, baseOrigin } = await mountConsole(page, {
    running: true,
    stopping: true,
    logging: { sizeMiB: 50, retain: 5, compress: true },
  });
  await page.goto(`${baseOrigin}/neosco-launcher/environments/prod`);

  const retryStopTrigger = page.getByRole("button", {
    name: "Retry stop for api",
    exact: true,
  });
  await expect(retryStopTrigger).toBeVisible();
  await retryStopTrigger.click();

  const retryStopDialog = page.getByRole("dialog", {
    name: "Retry stop for Production / api?",
  });
  await expect(retryStopDialog).toBeVisible();
  await expect(retryStopDialog).toContainText("Stop interrupted");
  await expect(retryStopDialog).toContainText("another shutdown signal");
  const retryConfirmBtn = retryStopDialog.getByRole("button", {
    name: "Confirm retry stop",
  });
  const retryCheckbox = retryStopDialog.getByRole("checkbox", {
    name: "I accept the application interruption",
  });
  await expect(retryConfirmBtn).toHaveClass(/danger-action/);
  await expect(retryCheckbox).not.toBeChecked();
  await expect(retryConfirmBtn).toBeDisabled();
  expect(state.posts).toHaveLength(0);

  // Cancel performs zero API calls and restores focus
  await retryStopDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(retryStopDialog).toBeHidden();
  expect(state.posts).toHaveLength(0);
  await expect(retryStopTrigger).toBeFocused();

  // Escape performs zero API calls and restores focus
  await retryStopTrigger.click();
  await expect(retryStopDialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(retryStopDialog).toBeHidden();
  expect(state.posts).toHaveLength(0);
  await expect(retryStopTrigger).toBeFocused();

  // Server error stays inline in dialog and resets after Cancel + reopen
  state.failures["environments/prod/apps/api/stop"] =
    "Process still holding lock.";
  await retryStopTrigger.click();
  await retryCheckbox.check();
  await expect(retryConfirmBtn).toBeEnabled();
  await retryConfirmBtn.click();
  await expect(retryStopDialog).toBeVisible();
  await expect(retryStopDialog.getByRole("alert")).toContainText(
    "Process still holding lock.",
  );
  await retryStopDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(retryStopDialog).toBeHidden();

  // Reopen starts clean (no stale error, unchecked checkbox) and blocks Escape while pending
  const retryDeferred = defer();
  state.pending["environments/prod/apps/api/stop"] = retryDeferred;
  await retryStopTrigger.click();
  await expect(retryStopDialog.getByRole("alert")).toHaveText("");
  await expect(retryCheckbox).not.toBeChecked();
  await expect(retryConfirmBtn).toBeDisabled();
  await retryCheckbox.check();
  await retryConfirmBtn.click();
  await expect(retryConfirmBtn).toBeDisabled();
  await page.keyboard.press("Escape");
  await expect(retryStopDialog).toBeVisible();

  retryDeferred.resolve();
  await expect(retryStopDialog).toBeHidden();
  expect(state.posts.at(-1)).toEqual({
    path: "environments/prod/apps/api/stop",
    body: {},
  });

  // 2. Applications -> LogSettings gates retain < policy.retain while non-destructive saves submit immediately
  await page.getByRole("button", { name: "View logs" }).click();
  await page.getByText("Log rotation · 50 MiB · 5 archives").click();
  const archivesInput = page.getByLabel("Archives to keep");
  const saveLogBtn = page.getByRole("button", { name: "Save log settings" });

  // Increasing retention submits immediately with zero dialog
  await archivesInput.fill("8");
  await saveLogBtn.click();
  await expect
    .poll(() => state.posts.at(-1))
    .toEqual({
      path: "environments/prod/apps/api/logging",
      body: { sizeMiB: 50, retain: 8, compress: true },
    });
  await expect(
    page.getByText("Log rotation · 50 MiB · 8 archives"),
  ).toBeVisible();
  await expect(page.getByRole("dialog")).toHaveCount(0);

  // Lowering retention opens ConfirmDialog without calling API
  const postsBeforeLogReduce = state.posts.length;
  await archivesInput.fill("2");
  await saveLogBtn.click();

  const logDialog = page.getByRole("dialog", {
    name: "Reduce log archive retention for api?",
  });
  await expect(logDialog).toBeVisible();
  await expect(logDialog).toContainText("8 → 2 archives");
  await expect(logDialog).toContainText("removes older log archives");
  const logConfirmBtn = logDialog.getByRole("button", {
    name: "Reduce log retention",
  });
  await expect(logConfirmBtn).toHaveClass(/danger-action/);
  expect(state.posts).toHaveLength(postsBeforeLogReduce);

  // Cancel and Escape restore focus to Save log settings with zero API calls
  await logDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(logDialog).toBeHidden();
  expect(state.posts).toHaveLength(postsBeforeLogReduce);
  await expect(saveLogBtn).toBeFocused();

  await saveLogBtn.click();
  await expect(logDialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(logDialog).toBeHidden();
  expect(state.posts).toHaveLength(postsBeforeLogReduce);
  await expect(saveLogBtn).toBeFocused();

  // Error stays inside dialog and resets on cancel + reopen
  state.failures["environments/prod/apps/api/logging"] =
    "Unable to update log rotation policy.";
  await saveLogBtn.click();
  await logConfirmBtn.click();
  await expect(logDialog).toBeVisible();
  await expect(logDialog.getByRole("alert")).toContainText(
    "Unable to update log rotation policy.",
  );
  await logDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(logDialog).toBeHidden();

  await saveLogBtn.click();
  await expect(logDialog.getByRole("alert")).toHaveText("");
  await logConfirmBtn.click();
  await expect(logDialog).toBeHidden();
  expect(state.posts.at(-1)).toEqual({
    path: "environments/prod/apps/api/logging",
    body: { sizeMiB: 50, retain: 2, compress: true },
  });
  await expect(
    page.getByText("Log rotation · 50 MiB · 2 archives"),
  ).toBeVisible();

  // 3. Access -> UserEditor disabling an enabled account opens ConfirmDialog outside the edit form
  await page.getByRole("button", { name: "Users", exact: true }).click();
  await expect(page.getByRole("heading", { name: "jordan" })).toBeVisible();

  // Non-destructive role change submits immediately without ConfirmDialog
  await page.getByRole("button", { name: "Manage for jordan" }).click();
  const userDialog = page.getByRole("dialog", { name: "jordan", exact: true });
  await expect(userDialog).toBeVisible();
  await userDialog.getByLabel("Production").selectOption("admin");
  await userDialog.getByRole("button", { name: "Save access" }).click();
  await expect(userDialog).toBeHidden();
  expect(state.posts.at(-1)).toMatchObject({
    path: "users",
    body: {
      username: "jordan",
      disabled: false,
      roles: { prod: "admin" },
    },
  });

  // Checking Disable this account on an enabled user opens stacked ConfirmDialog
  await page.getByRole("button", { name: "Manage for jordan" }).click();
  await expect(userDialog).toBeVisible();
  const disableAccountCheckbox = userDialog.getByLabel("Disable this account");
  const saveAccessBtn = userDialog.getByRole("button", { name: "Save access" });
  await disableAccountCheckbox.check();
  const postsBeforeDisable = state.posts.length;
  await saveAccessBtn.click();

  const disableDialog = page.getByRole("dialog", { name: "Disable jordan?" });
  await expect(disableDialog).toBeVisible();
  await expect(disableDialog).toContainText("revokes all active sessions");
  const disableConfirmBtn = disableDialog.getByRole("button", {
    name: "Disable account",
  });
  const disableAckCheckbox = disableDialog.getByRole("checkbox", {
    name: "I understand this user will be signed out of all active sessions",
  });
  await expect(disableConfirmBtn).toHaveClass(/danger-action/);
  await expect(disableAckCheckbox).not.toBeChecked();
  await expect(disableConfirmBtn).toBeDisabled();
  expect(state.posts).toHaveLength(postsBeforeDisable);

  // Cancel closes only ConfirmDialog, preserves UserEditor intact, and restores focus to Save access
  await disableDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(disableDialog).toBeHidden();
  await expect(userDialog).toBeVisible();
  await expect(disableAccountCheckbox).toBeChecked();
  await expect(saveAccessBtn).toBeFocused();
  expect(state.posts).toHaveLength(postsBeforeDisable);

  // Escape also closes only ConfirmDialog and preserves UserEditor intact
  await saveAccessBtn.click();
  await expect(disableDialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(disableDialog).toBeHidden();
  await expect(userDialog).toBeVisible();
  await expect(disableAccountCheckbox).toBeChecked();
  expect(state.posts).toHaveLength(postsBeforeDisable);

  // Server error stays inside ConfirmDialog (not duplicated in UserEditor) and resets on cancel + reopen
  state.failures["users"] = "Cannot disable account right now.";
  await saveAccessBtn.click();
  await disableAckCheckbox.check();
  await expect(disableConfirmBtn).toBeEnabled();
  await disableConfirmBtn.click();
  await expect(disableDialog).toBeVisible();
  await expect(disableDialog.getByRole("alert")).toContainText(
    "Cannot disable account right now.",
  );
  await expect(userDialog.getByRole("alert")).toHaveText("");
  await disableDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(disableDialog).toBeHidden();

  // Reopen starts clean, checkbox gates confirmation, and confirming closes both dialogs
  await saveAccessBtn.click();
  await expect(disableDialog.getByRole("alert")).toHaveText("");
  await expect(disableAckCheckbox).not.toBeChecked();
  await expect(disableConfirmBtn).toBeDisabled();
  await disableAckCheckbox.check();
  await disableConfirmBtn.click();
  await expect(disableDialog).toBeHidden();
  await expect(userDialog).toBeHidden();
  expect(state.posts.at(-1)).toMatchObject({
    path: "users",
    body: {
      username: "jordan",
      disabled: true,
    },
  });
});

test("Worker recovery keeps routing, holds and unavailable reload actions out of the way", async ({
  page,
}) => {
  const { state, baseOrigin } = await mountConsole(page, {
    failedWorker: true,
    reloadable: true,
    windows: [],
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(baseOrigin + "/neosco-launcher/environments/prod");
  const worker = page
    .locator("article.site")
    .filter({ hasText: "Background worker" });
  await expect(worker.getByText(/Logs can include output/)).toBeVisible();
  await expect(
    worker.getByRole("button", {
      name: /^(Route |Pause public traffic|Reload )/,
    }),
  ).toHaveCount(0);
  const stop = worker.getByRole("button", { name: /^Stop for/ });
  await expect(stop).toBeVisible();
  expect((await stop.boundingBox())!.height).toBeGreaterThanOrEqual(44);
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(390);
  state.running = false;
  state.failedWorker = false;
  state.reloadable = false;
  await page.reload();
  await expect(
    page.getByRole("button", { name: "Stop environment · 0" }),
  ).toBeDisabled();
  await expect(
    page.getByRole("button", { name: "Restart environment · 0" }),
  ).toBeDisabled();
  state.paused = true;
  await page.reload();
  await expect(
    page.getByRole("button", { name: "Start environment" }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: /Retry environment stop/ }),
  ).toHaveCount(0);
});

test("Offline dialog explains saving and preserves the operator's input", async ({
  page,
}) => {
  const { baseOrigin, state } = await mountConsole(page);
  await page.goto(baseOrigin + "/neosco-launcher/environments/prod");
  await page.getByRole("button", { name: "New application" }).click();
  const dialog = page.getByRole("dialog", { name: "New application" });
  await dialog.getByLabel("Application key").fill("draft");
  await page.context().setOffline(true);
  await expect(dialog.locator(".dialog-offline")).toContainText(
    "Changes cannot be saved",
  );
  await expect(dialog.getByLabel("Application key")).toHaveValue("draft");
  await page.keyboard.press("Escape");
  await expect(
    page.getByRole("button", { name: "New application" }),
  ).toBeDisabled();
  await expect(
    page.getByRole("button", { name: "Reconnect", exact: true }),
  ).toHaveCount(1);
  expect(state.posts).toHaveLength(0);
  await page.getByRole("button", { name: "Stop for api", exact: true }).click();
  const stopDialog = page.getByRole("dialog", {
    name: "Stop Production / api?",
  });
  await expect(stopDialog.locator(".dialog-offline")).toContainText(
    "Changes cannot be saved",
  );
  await expect(
    stopDialog.getByRole("button", { name: "Stop application" }),
  ).toBeDisabled();
  await stopDialog.getByRole("button", { name: "Cancel" }).click();
  expect(state.posts).toHaveLength(0);
});
