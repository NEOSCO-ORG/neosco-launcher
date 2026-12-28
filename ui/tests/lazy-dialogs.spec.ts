import { expect, test } from "@playwright/test";
import {
  createServer,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import { readFile } from "node:fs/promises";
import { extname, resolve } from "node:path";

const dist = resolve("dist");

const mime: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2",
  ".txt": "text/plain; charset=utf-8",
};

const session = {
  totp: true,
  username: "operator",
  global: true,
  roles: {},
  csrf: "csrf-token-1",
  setupRequired: false,
  version: "0.7.4+test",
};

const runtimesFixture = [
  {
    name: "node",
    version: "24.11.1",
    path: "/usr/bin/node",
  },
  {
    name: "java",
    version: "21.0.5",
    path: "/usr/bin/java",
    provider: "java",
  },
];

function makeRelease(
  version: string,
  component = "api",
  variant = "linux-amd64",
) {
  return {
    source: "builds",
    repository: "app",
    channel: "stable",
    component,
    variant,
    version,
    sha256: `sha256-${component}-${version}`.padEnd(64, "0").slice(0, 64),
    commit: `commit-${version}`,
  };
}

function makeProcessApp(
  index: number,
  options?: { historyCount?: number; pending?: boolean; running?: boolean },
) {
  const key = `svc-${index}`;
  const currentRelease = makeRelease("1.2.3");
  const historyCount = options?.historyCount ?? 0;
  const history =
    historyCount > 0
      ? Array.from({ length: historyCount }, (_, i) => ({
          id: index * 100 + (historyCount - i),
          actor: "operator",
          installed: `2026-12-0${historyCount - i} 12:00:00`,
          release: makeRelease(`1.${historyCount - i}.0`),
        }))
      : undefined;
  const running = options?.running ?? true;
  return {
    key,
    displayName: `Service ${index}`,
    prefix: `/prod/${key}/`,
    kind: "process",
    probe: "http",
    activeApiVersion: "v1",
    stopSignals: true,
    version: "1.2.3",
    activeRelease: historyCount > 0 ? currentRelease : undefined,
    desiredState: running ? "running" : "stopped",
    observedState: running ? "running" : "stopped",
    portReady: running,
    parallel: false,
    running,
    stopping: false,
    maintenance: false,
    scheduled: false,
    waiting: false,
    healthy: running,
    pending: options?.pending ?? false,
    installedUnchanged: false,
    history,
    secrets: ["APP_SECRET"],
    fileVariables: [],
    supervision: {
      startup: "restore",
      stopSignal: "TERM",
      stopSeconds: 3,
      startSeconds: 8,
      drainSeconds: 3,
      memoryMiB: 256,
      memorySeconds: 60,
      memoryRestart: false,
      crash: true,
      unhealthy: true,
      failures: 3,
      backoff: 10,
      limit: 5,
    },
    route: {
      port: 0,
      environment: "prod",
      app: key,
      alias: key,
      domain: "",
      canonical: "off",
      default: false,
    },
    desired: {
      kind: "process",
      path: "/usr/bin/node",
      workingDir: "/srv/app",
      dataDir: "/var/lib/app",
      args: ["server.js"],
      probe: "http",
      health: "/healthz",
      parallel: false,
      release:
        historyCount > 0 || options?.pending || options?.running === false
          ? currentRelease
          : undefined,
      variables: { NODE_ENV: "production" },
    },
  };
}

function sendJson(res: ServerResponse, status: number, body: unknown) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}

async function readJsonBody(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  if (chunks.length === 0) return {};
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

async function startFixtureServer(
  appCount: number,
  options?: {
    historyCount?: number;
    includePendingAndStopped?: boolean;
    holdInspect?: boolean;
  },
) {
  const openStreams = new Set<ServerResponse>();
  const apps = Array.from({ length: appCount }, (_, i) =>
    makeProcessApp(i + 1, {
      historyCount: options?.historyCount,
      pending: options?.includePendingAndStopped && i === 0,
      running: options?.includePendingAndStopped && i === 1 ? false : true,
    }),
  );
  const sourcesFixture = [
    {
      name: "builds",
      url: "https://artifacts.example.test",
      preferred: true,
    },
  ];
  const catalogFixture = [{ repository: "app", channels: ["stable"] }];
  const liveRelease = makeRelease("1.2.3");
  const channelIndexFixture = {
    channel: "stable",
    sequence: 42,
    artifacts: [
      {
        kind: "process",
        compatibility: { api: "v1", standalone: true, parallel: true },
        component: liveRelease.component,
        variant: liveRelease.variant,
        version: liveRelease.version,
        os: "linux",
        arch: "amd64",
        sha256: liveRelease.sha256,
        size: 1048576,
        source: { ref: "refs/tags/v1.2.3", commit: liveRelease.commit },
      },
      {
        kind: "static",
        compatibility: { api: "v1", standalone: true },
        component: "web",
        variant: "bundle",
        version: "2.0.0",
        os: "any",
        arch: "any",
        sha256: "b".repeat(64),
        size: 524288,
        source: { ref: "refs/tags/web-2.0.0", commit: "commit-web-2.0.0" },
      },
      {
        kind: "static",
        compatibility: { standalone: true },
        component: "docs",
        variant: "bundle",
        version: "2.1.0",
        os: "any",
        arch: "any",
        sha256: "c".repeat(64),
        size: 262144,
        source: { ref: "refs/tags/docs-2.1.0", commit: "commit-docs-2.1.0" },
      },
      {
        kind: "process",
        compatibility: { standalone: true },
        component: "worker",
        variant: "linux-amd64",
        version: "1.3.0",
        os: "linux",
        arch: "amd64",
        sha256: "d".repeat(64),
        size: 786432,
        source: { ref: "refs/tags/v1.3.0", commit: "commit-1.3.0" },
      },
    ],
  };

  let releaseInspect: (() => void) | null = null;
  let inspectPending = false;
  let holdInspect = options?.holdInspect ?? false;
  const overview = {
    address: "127.0.0.1:20004",
    publicAddress: "127.0.0.1:8080",
    schema: 1,
    firstPort: 20000,
    lastPort: 29999,
    blockSize: 16,
    environments: [
      {
        key: "prod",
        name: "Production",
        port: 20016,
        stableOnly: false,
        apps: apps.map((a) => ({
          key: a.key,
          displayName: a.displayName,
          status: "running",
        })),
      },
    ],
  };

  let runtimesRequests = 0;
  let appsRequests = 0;
  const posts: { path: string; body: unknown }[] = [];

  const server = createServer(async (req, res) => {
    const url = new URL(req.url || "/", "http://127.0.0.1");
    if (url.pathname.startsWith("/neosco-launcher/api/v1/")) {
      const apiPath = url.pathname.slice("/neosco-launcher/api/v1/".length);
      if (req.method === "POST") {
        const body = (await readJsonBody(req)) as Record<string, unknown>;
        posts.push({ path: apiPath, body });
        if (apiPath === "environments/prod/deploy" && body.inspectDefaults) {
          if (holdInspect) {
            inspectPending = true;
            await new Promise<void>((resolveInspect) => {
              releaseInspect = () => {
                inspectPending = false;
                resolveInspect();
              };
            });
          }
          return sendJson(res, 200, {
            defaults: {
              path: "/usr/bin/node",
              args: ["{release}/server.js"],
              workingDir: "",
              probe: "http",
              health: "/healthz",
              compatibility: { parallel: true },
            },
          });
        }
        return sendJson(res, 200, {});
      }
      if (apiPath === "session") return sendJson(res, 200, session);
      if (apiPath === "overview") return sendJson(res, 200, overview);
      if (apiPath === "fleet/spokes") return sendJson(res, 200, []);
      if (apiPath === "rum") return sendJson(res, 200, { enabled: false });
      if (apiPath === "environments/prod/sources") {
        return sendJson(res, 200, sourcesFixture);
      }
      if (apiPath === "environments/prod/sources/builds") {
        return sendJson(res, 200, catalogFixture);
      }
      if (apiPath === "environments/prod/sources/builds/app/stable") {
        return sendJson(res, 200, channelIndexFixture);
      }
      if (apiPath === "runtimes") {
        runtimesRequests += 1;
        return sendJson(res, 200, runtimesFixture);
      }
      if (apiPath === "environments/prod/apps") {
        appsRequests += 1;
        return sendJson(res, 200, {
          address: "127.0.0.1:8080",
          tls: null,
          paused: false,
          route: {
            port: 0,
            environment: "prod",
            app: "",
            alias: "prod",
            domain: "",
            canonical: "off",
            default: false,
          },
          windows: [],
          apps,
        });
      }
      if (apiPath === "events") {
        res.writeHead(200, {
          "Content-Type": "text/event-stream",
          "Cache-Control": "no-cache",
          Connection: "keep-alive",
        });
        res.write("id: 1\nevent: ready\ndata: {}\n\n");
        openStreams.add(res);
        req.on("close", () => openStreams.delete(res));
        return;
      }
      return sendJson(res, 200, {});
    }

    const rel = url.pathname.replace(/^\/neosco-launcher\/?/, "");
    const file = resolve(dist, rel || "index.html");
    try {
      const data = await readFile(file);
      res.writeHead(200, {
        "Content-Type": mime[extname(file)] || "application/octet-stream",
      });
      res.end(data);
    } catch {
      const html = await readFile(resolve(dist, "index.html"));
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(html);
    }
  });

  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;

  return {
    url: `http://127.0.0.1:${port}/neosco-launcher/environments/prod`,
    sourcesUrl: `http://127.0.0.1:${port}/neosco-launcher/environments/prod/sources`,
    getRuntimesRequests: () => runtimesRequests,
    getAppsRequests: () => appsRequests,
    isInspectPending: () => inspectPending,
    setHoldInspect: (hold: boolean) => {
      holdInspect = hold;
    },
    releaseInspect: () => {
      releaseInspect?.();
      releaseInspect = null;
    },
    posts,
    emitChange: (id: number) => {
      for (const stream of openStreams) {
        stream.write(`id: ${id}\ndata: {"type":"change"}\n\n`);
      }
    },
    waitForStream: () =>
      expect.poll(() => openStreams.size, { timeout: 5000 }).toBeGreaterThan(0),
    close: async () => {
      for (const stream of openStreams) stream.end();
      await new Promise<void>((r) => server.close(() => r()));
    },
  };
}

test("closed application-card dialogs mount zero forms and send zero GET /api/v1/runtimes on load and SSE change", async ({
  page,
}) => {
  const fixture = await startFixtureServer(10);
  try {
    await page.goto(fixture.url);
    await expect(
      page.getByRole("heading", { name: "Production", exact: true }),
    ).toBeVisible();
    await expect(page.locator("article.site")).toHaveCount(10);
    await fixture.waitForStream();

    // Measure closed-card DOM node counts and form counts inside dialogs.
    const metrics = await page.evaluate(() => {
      const cards = Array.from(document.querySelectorAll("article.site"));
      const totalNodes = cards.reduce(
        (sum, card) => sum + card.querySelectorAll("*").length,
        0,
      );
      const dialogForms = cards.reduce(
        (sum, card) => sum + card.querySelectorAll("dialog form").length,
        0,
      );
      return {
        cardCount: cards.length,
        totalNodes,
        perCardNodes: Math.round(totalNodes / cards.length),
        dialogForms,
      };
    });

    if (process.env.LOG_METRICS) {
      console.log("LAZY_DIALOG_METRICS_INITIAL", {
        ...metrics,
        runtimesRequests: fixture.getRuntimesRequests(),
      });
    }

    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({ path: "/tmp/applications-closed-dialogs.png" });
    }

    expect(metrics.dialogForms).toBe(0);
    expect(fixture.getRuntimesRequests()).toBe(0);

    // Emit an unrelated SSE change event while all dialogs are closed.
    const appsBeforeSse = fixture.getAppsRequests();
    fixture.emitChange(2);
    await expect
      .poll(() => fixture.getAppsRequests())
      .toBeGreaterThan(appsBeforeSse);
    expect(fixture.getRuntimesRequests()).toBe(0);

    // Open Runtime dialog on the first card -> triggers one GET /api/v1/runtimes.
    const firstCard = page.locator("article.site").first();
    await firstCard.getByRole("button", { name: "Runtime" }).click();
    const runtimeDialog = page.getByRole("dialog", { name: /^Runtime for / });
    await expect(runtimeDialog).toBeVisible();
    await expect.poll(() => fixture.getRuntimesRequests()).toBe(1);
    await expect(runtimeDialog.getByLabel("Installed runtime")).toBeVisible();
    await expect(
      runtimeDialog.getByLabel("Executable", { exact: true }),
    ).toHaveValue("/usr/bin/node");

    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({ path: "/tmp/runtime-dialog-open.png" });
    }

    // Close Runtime dialog via Escape -> unmounts form and stops SSE runtimes refetches.
    await page.keyboard.press("Escape");
    await expect(runtimeDialog).toBeHidden();
    await expect(firstCard.locator("dialog form")).toHaveCount(0);

    const appsBeforeSecondSse = fixture.getAppsRequests();
    fixture.emitChange(3);
    await expect
      .poll(() => fixture.getAppsRequests())
      .toBeGreaterThan(appsBeforeSecondSse);
    expect(fixture.getRuntimesRequests()).toBe(1);
  } finally {
    await fixture.close();
  }
});

test("opening Settings on a fresh environment load triggers one GET /api/v1/runtimes and unmounts cleanly on close", async ({
  page,
}) => {
  const fixture = await startFixtureServer(2);
  try {
    await page.goto(fixture.url);
    await expect(page.locator("article.site")).toHaveCount(2);
    await fixture.waitForStream();
    expect(fixture.getRuntimesRequests()).toBe(0);

    const firstCard = page.locator("article.site").first();
    await firstCard.getByRole("button", { name: /^Settings for / }).click();
    const settingsDialog = page.getByRole("dialog", {
      name: "svc-1",
    });
    await expect(settingsDialog).toBeVisible();
    await expect.poll(() => fixture.getRuntimesRequests()).toBe(1);
    await expect(settingsDialog.getByLabel("Installed runtime")).toBeVisible();
    await expect(
      settingsDialog.getByLabel("Executable", { exact: true }),
    ).toHaveValue("/usr/bin/node");

    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({ path: "/tmp/settings-dialog-open.png" });
    }

    // Mutate an input, cancel with Escape, reopen -> fresh values with no stale input.
    await settingsDialog
      .getByLabel("Executable", { exact: true })
      .fill("/tmp/stale-binary");
    await page.keyboard.press("Escape");
    await expect(settingsDialog).toBeHidden();
    await expect(firstCard.locator("dialog form")).toHaveCount(0);

    const appsBeforeSse = fixture.getAppsRequests();
    fixture.emitChange(2);
    await expect
      .poll(() => fixture.getAppsRequests())
      .toBeGreaterThan(appsBeforeSse);
    expect(fixture.getRuntimesRequests()).toBe(1);

    await firstCard.getByRole("button", { name: /^Settings for / }).click();
    await expect(settingsDialog).toBeVisible();
    await expect(
      settingsDialog.getByLabel("Executable", { exact: true }),
    ).toHaveValue("/usr/bin/node");
    await settingsDialog.getByRole("button", { name: "Save settings" }).click();
    await expect(settingsDialog).toBeHidden();
    expect(fixture.posts.at(-1)?.path).toBe("environments/prod/apps");
  } finally {
    await fixture.close();
  }
});

test("all lazy-mounted application-card dialogs open, cancel via Escape, reopen fresh, and submit cleanly", async ({
  page,
}) => {
  const fixture = await startFixtureServer(1);
  try {
    await page.goto(fixture.url);
    const card = page.locator("article.site").first();
    await expect(card).toBeVisible();

    // 1. RouteEditor
    await card.getByRole("button", { name: "Route" }).click();
    const routeDialog = page.getByRole("dialog", { name: "Public route" });
    await expect(routeDialog).toBeVisible();
    await routeDialog.getByLabel("Public alias").fill("stale-alias");
    await page.keyboard.press("Escape");
    await expect(routeDialog).toBeHidden();

    await card.getByRole("button", { name: "Route" }).click();
    await expect(routeDialog.getByLabel("Public alias")).toHaveValue("svc-1");
    await routeDialog.getByRole("button", { name: "Save route" }).click();
    await expect(routeDialog).toBeHidden();
    expect(fixture.posts.at(-1)?.path).toBe("environments/prod/route");

    // 2. Secrets
    await card.getByRole("button", { name: "Secrets (1)" }).click();
    const secretsDialog = page.getByRole("dialog", { name: "Process secrets" });
    await expect(secretsDialog).toBeVisible();
    await secretsDialog.getByLabel("Variable name").fill("TEMP_KEY");
    await page.keyboard.press("Escape");
    await expect(secretsDialog).toBeHidden();

    await card.getByRole("button", { name: "Secrets (1)" }).click();
    await expect(secretsDialog.getByLabel("Variable name")).toHaveValue("");
    await secretsDialog.getByLabel("Variable name").fill("NEW_KEY");
    await secretsDialog.getByLabel("Secret value").fill("secret-value");
    await secretsDialog.getByRole("button", { name: "Assign secret" }).click();
    await expect(secretsDialog).toBeHidden();
    expect(fixture.posts.at(-1)?.path).toBe(
      "environments/prod/apps/svc-1/secrets",
    );

    // 3. Supervision
    await card.getByRole("button", { name: "Recovery settings" }).click();
    const supervisionDialog = page.getByRole("dialog", {
      name: /^Recovery for /,
    });
    await expect(supervisionDialog).toBeVisible();
    await supervisionDialog.getByLabel("Maximum attempts").fill("9");
    await page.keyboard.press("Escape");
    await expect(supervisionDialog).toBeHidden();

    await card.getByRole("button", { name: "Recovery settings" }).click();
    await expect(supervisionDialog.getByLabel("Maximum attempts")).toHaveValue(
      "5",
    );
    await supervisionDialog
      .getByRole("button", { name: "Save and reset attempts" })
      .click();
    await expect(supervisionDialog).toBeHidden();
    expect(fixture.posts.at(-1)?.path).toBe(
      "environments/prod/apps/svc-1/supervision",
    );

    // 4. RuntimeEditor
    await card.getByRole("button", { name: "Runtime" }).click();
    const runtimeDialog = page.getByRole("dialog", { name: /^Runtime for / });
    await expect(runtimeDialog).toBeVisible();
    await runtimeDialog
      .getByLabel("Executable", { exact: true })
      .fill("/tmp/wrong");
    await page.keyboard.press("Escape");
    await expect(runtimeDialog).toBeHidden();

    await card.getByRole("button", { name: "Runtime" }).click();
    await expect(
      runtimeDialog.getByLabel("Executable", { exact: true }),
    ).toHaveValue("/usr/bin/node");
    await runtimeDialog.getByRole("button", { name: "Save runtime" }).click();
    await expect(runtimeDialog).toBeHidden();
    expect(fixture.posts.at(-1)?.path).toBe(
      "environments/prod/apps/svc-1/runtime",
    );

    // 5. RestartProcess
    await card.getByRole("button", { name: "Restart" }).click();
    const restartDialog = page.getByRole("dialog", { name: /^Restart / });
    const restartConfirm = restartDialog.getByRole("button", {
      name: "Restart current version",
    });
    await expect(restartDialog).toBeVisible();
    await expect(restartConfirm).toBeDisabled();
    await restartDialog.getByLabel("I accept the service interruption").check();
    await expect(restartConfirm).toBeEnabled();
    await page.keyboard.press("Escape");
    await expect(restartDialog).toBeHidden();

    await card.getByRole("button", { name: "Restart" }).click();
    await expect(
      restartDialog.getByLabel("I accept the service interruption"),
    ).not.toBeChecked();
    await expect(restartConfirm).toBeDisabled();
    await restartDialog.getByLabel("I accept the service interruption").check();
    await expect(restartConfirm).toBeEnabled();
    await restartConfirm.click();
    await expect(restartDialog).toBeHidden();
    expect(fixture.posts.at(-1)?.path).toBe(
      "environments/prod/apps/svc-1/restart",
    );

    // 6. Inline pause dialog
    await card
      .getByRole("button", { name: "Pause public traffic now" })
      .click();
    const pauseDialog = page.getByRole("dialog", {
      name: "Pause public traffic",
    });
    await expect(pauseDialog).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(pauseDialog).toBeHidden();

    await card
      .getByRole("button", { name: "Pause public traffic now" })
      .click();
    await expect(pauseDialog).toBeVisible();
    await pauseDialog.getByRole("button", { name: "Pause traffic" }).click();
    await expect(pauseDialog).toBeHidden();
    expect(fixture.posts.at(-1)?.path).toBe(
      "environments/prod/apps/svc-1/hold",
    );

    // 7. DeleteApplication
    await card.getByRole("button", { name: "Delete" }).click();
    const deleteDialog = page.getByRole("dialog", {
      name: "Delete application",
    });
    const deleteConfirm = deleteDialog.getByRole("button", {
      name: "Confirm deletion",
    });
    await expect(deleteDialog).toBeVisible();
    await expect(deleteConfirm).toBeDisabled();
    await deleteDialog
      .getByLabel("I understand these launcher-managed records will be removed")
      .check();
    await expect(deleteConfirm).toBeEnabled();
    await page.keyboard.press("Escape");
    await expect(deleteDialog).toBeHidden();

    await card.getByRole("button", { name: "Delete" }).click();
    await expect(
      deleteDialog.getByLabel(
        "I understand these launcher-managed records will be removed",
      ),
    ).not.toBeChecked();
    await expect(deleteConfirm).toBeDisabled();
    await deleteDialog
      .getByLabel("I understand these launcher-managed records will be removed")
      .check();
    await expect(deleteConfirm).toBeEnabled();
    await deleteConfirm.click();
    await expect(deleteDialog).toBeHidden();
    expect(fixture.posts.at(-1)?.path).toBe(
      "environments/prod/apps/svc-1/delete",
    );

    // After all dialogs close, zero forms remain inside dialogs.
    await expect(card.locator("dialog form")).toHaveCount(0);
  } finally {
    await fixture.close();
  }
});

test("closed Deployment dialogs with multi-app history mount zero forms and support inspect, rollback, apply, and redeploy", async ({
  page,
}) => {
  const fixture = await startFixtureServer(10, {
    historyCount: 3,
    includePendingAndStopped: true,
    holdInspect: true,
  });
  try {
    await page.goto(fixture.url);
    await expect(
      page.getByRole("heading", { name: "Production", exact: true }),
    ).toBeVisible();
    await expect(page.locator("article.site")).toHaveCount(10);
    await fixture.waitForStream();

    const metrics = await page.evaluate(() => {
      const cards = Array.from(document.querySelectorAll("article.site"));
      const totalNodes = cards.reduce(
        (sum, card) => sum + card.querySelectorAll("*").length,
        0,
      );
      const dialogForms = cards.reduce(
        (sum, card) => sum + card.querySelectorAll("dialog form").length,
        0,
      );
      return {
        cardCount: cards.length,
        totalNodes,
        perCardNodes: Math.round(totalNodes / cards.length),
        dialogForms,
      };
    });

    if (process.env.LOG_METRICS) {
      console.log("DEPLOYMENT_LAZY_METRICS_APPLICATIONS", {
        ...metrics,
        appsRequests: fixture.getAppsRequests(),
      });
    }

    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({
        path: "/tmp/applications-history-closed-dialogs.png",
      });
    }

    expect(metrics.dialogForms).toBe(0);

    // Emit SSE change while all dialogs are closed; forms remain unmounted.
    const appsBeforeSse = fixture.getAppsRequests();
    fixture.emitChange(2);
    await expect
      .poll(() => fixture.getAppsRequests())
      .toBeGreaterThan(appsBeforeSse);
    expect(
      await page.evaluate(
        () => document.querySelectorAll("article.site dialog form").length,
      ),
    ).toBe(0);

    // 1. History rollback Deployment dialog on svc-1
    const firstCard = page.locator("article.site").first();
    await firstCard.getByText("Deployment history").click();
    await firstCard
      .getByRole("button", { name: /^Roll back/ })
      .first()
      .click();
    const rollbackDialog = page.getByRole("dialog", { name: "Roll back" });
    await expect(rollbackDialog).toBeVisible();
    await expect(rollbackDialog.getByText(/Before · /)).toBeVisible();
    await expect(rollbackDialog.getByText(/After · /)).toBeVisible();
    await expect(
      rollbackDialog.getByRole("button", { name: "Confirm rollback" }),
    ).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(rollbackDialog).toBeHidden();
    await expect(firstCard.locator("dialog form")).toHaveCount(0);

    // 2. Pending Apply changes Deployment dialog on svc-1 with pending inspection blocking Escape
    await firstCard.getByRole("button", { name: /^Apply changes/ }).click();
    const applyDialog = page.getByRole("dialog", { name: "Apply changes" });
    await expect(applyDialog).toBeVisible();
    await applyDialog
      .getByRole("button", { name: "Inspect package defaults" })
      .click();
    await expect.poll(() => fixture.isInspectPending()).toBe(true);
    await expect(
      applyDialog.getByRole("button", { name: "Verifying package…" }),
    ).toBeDisabled();

    // Escape must be blocked while package default verification is pending.
    await page.keyboard.press("Escape");
    await expect(applyDialog).toBeVisible();

    fixture.releaseInspect();
    await expect(
      applyDialog.getByText("Use selected package settings"),
    ).toBeVisible();

    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({ path: "/tmp/deployment-apply-inspect-open.png" });
    }

    // Close via Escape, reopen -> inspection state and form inputs are clean.
    await page.keyboard.press("Escape");
    await expect(applyDialog).toBeHidden();
    await expect(firstCard.locator("dialog form")).toHaveCount(0);

    fixture.setHoldInspect(false);
    await firstCard.getByRole("button", { name: /^Apply changes/ }).click();
    await expect(applyDialog).toBeVisible();
    await expect(
      applyDialog.getByText("Use selected package settings"),
    ).toHaveCount(0);
    await applyDialog
      .getByRole("button", { name: "Deploy process to svc-1" })
      .click();
    await expect(applyDialog).toBeHidden();
    await expect(firstCard.locator("dialog form")).toHaveCount(0);
    await expect(
      firstCard.getByText(/Installed 1\.2\.3 on svc-1/),
    ).toBeVisible();
    expect(fixture.posts.at(-1)?.path).toBe("environments/prod/deploy");

    // 3. Stopped Redeploy release Deployment dialog on svc-2
    const secondCard = page.locator("article.site").nth(1);
    await secondCard.getByRole("button", { name: /^Redeploy release/ }).click();
    const redeployDialog = page.getByRole("dialog", {
      name: "Redeploy release",
    });
    await expect(redeployDialog).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(redeployDialog).toBeHidden();
    await expect(secondCard.locator("dialog form")).toHaveCount(0);
  } finally {
    fixture.releaseInspect();
    await fixture.close();
  }
});

test("Sources channel artifacts mount zero closed Deployment forms, preserve Currently live status, and support Review deployment", async ({
  page,
}) => {
  const fixture = await startFixtureServer(4, { historyCount: 2 });
  try {
    await page.goto(fixture.sourcesUrl.replace(/\/sources$/, ""));
    await expect.poll(() => fixture.getAppsRequests()).toBeGreaterThan(0);
    await page.getByRole("button", { name: "Release sources" }).click();
    await expect(
      page.getByRole("heading", { name: "Release sources", exact: true }),
    ).toBeVisible();

    const appsRequestsBeforeBrowse = fixture.getAppsRequests();
    await page.getByRole("button", { name: /^Browse releases/ }).click();
    await page.getByRole("button", { name: "stable", exact: true }).click();
    await expect(page.getByText("app/stable · sequence 42")).toBeVisible();

    // Preserves "Currently live on ..." for the live artifact via shared lookup.
    await expect(
      page.getByText("Currently live on Service 1 (svc-1)"),
    ).toBeVisible();
    // Closed Deployment dialogs mount zero forms and trigger no extra apps fetches.
    expect(
      await page.evaluate(
        () => document.querySelectorAll(".release dialog form").length,
      ),
    ).toBe(0);
    expect(fixture.getAppsRequests()).toBe(appsRequestsBeforeBrowse);

    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({ path: "/tmp/sources-channel-live-status.png" });
    }

    // Open Review deployment on static artifact with API compatibility.
    await page
      .getByRole("button", { name: "Review deployment" })
      .nth(1)
      .click();
    const reviewDialog = page.getByRole("dialog", {
      name: "Review deployment",
    });
    await expect(reviewDialog).toBeVisible();
    await reviewDialog.getByLabel("Application key").fill("stale-site");
    await reviewDialog
      .getByLabel("API endpoint")
      .selectOption({ label: "External HTTPS endpoint" });
    await expect(reviewDialog.getByLabel("External API URL")).toBeVisible();

    // Cancel via Escape -> unmounts form and resets inputs on reopen.
    await page.keyboard.press("Escape");
    await expect(reviewDialog).toBeHidden();
    expect(
      await page.evaluate(
        () => document.querySelectorAll(".release dialog form").length,
      ),
    ).toBe(0);

    await page
      .getByRole("button", { name: "Review deployment" })
      .nth(1)
      .click();
    await expect(reviewDialog).toBeVisible();
    await expect(reviewDialog.getByLabel("Application key")).toHaveValue("");
    await expect(reviewDialog.getByLabel("API endpoint")).toHaveValue("");
    await reviewDialog.getByLabel("Application key").fill("portal");
    await reviewDialog.getByLabel("API endpoint").selectOption("svc-1");
    await reviewDialog.getByLabel("API path within the process").fill("/v1");
    await reviewDialog.getByRole("button", { name: "Deploy site" }).click();
    await expect(reviewDialog).toBeHidden();
    expect(
      await page.evaluate(
        () => document.querySelectorAll(".release dialog form").length,
      ),
    ).toBe(0);
    await expect(page.getByText(/Installed 2\.0\.0 on portal/)).toBeVisible();
    await expect(
      page.getByText("Currently live on Service 1 (svc-1)"),
    ).toBeVisible();
    expect(fixture.posts.at(-1)?.path).toBe("environments/prod/deploy");
  } finally {
    await fixture.close();
  }
});
