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
      stableOnly: true,
      apps: [
        { key: "api", displayName: "API Service", status: "running" },
        { key: "worker", displayName: "Queue Worker", status: "degraded" },
        { key: "legacy", displayName: "Legacy Job", status: "stopped" },
      ],
    },
  ],
};

function makeApp(overrides: Record<string, unknown>) {
  return {
    key: "api",
    displayName: "API Service",
    prefix: "/api",
    kind: "process",
    desiredState: "running",
    observedState: "running",
    portReady: true,
    parallel: false,
    running: true,
    maintenance: false,
    scheduled: false,
    waiting: false,
    healthy: true,
    pending: false,
    route: {
      port: 20016,
      environment: "prod",
      app: "api",
      alias: "",
      domain: "",
      default: false,
    },
    desired: {
      kind: "process",
      path: "/usr/bin/node",
    },
    ...overrides,
  };
}

type ApiHandler = (
  path: string,
  req: IncomingMessage,
  res: ServerResponse,
) => Promise<boolean> | boolean;

function sendJson(res: ServerResponse, status: number, body: unknown) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}

async function startFixtureServer(handler?: ApiHandler) {
  const openStreams = new Set<ServerResponse>();
  const server = createServer(async (req, res) => {
    const url = new URL(req.url || "/", "http://127.0.0.1");
    if (url.pathname.startsWith("/neosco-launcher/api/v1/")) {
      const apiPath = url.pathname.slice("/neosco-launcher/api/v1/".length);
      if (handler) {
        const handled = await handler(apiPath, req, res);
        if (handled) return;
      }
      if (apiPath === "session") return sendJson(res, 200, session);
      if (apiPath === "overview") return sendJson(res, 200, overview);
      if (apiPath === "fleet/spokes") return sendJson(res, 200, []);
      if (apiPath === "runtimes") return sendJson(res, 200, []);
      if (apiPath === "logs") return sendJson(res, 200, { lines: [] });
      if (apiPath === "updates") {
        return sendJson(res, 200, {
          current: "0.7.4+test",
          url: "",
          intervalHours: 24,
          keyConfigured: false,
          desktopManaged: false,
          packageManaged: false,
          serviceManager: "",
        });
      }
      if (apiPath === "logging") {
        return sendJson(res, 200, { level: "info", file: "launcher.log" });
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
      return sendJson(res, 500, { message: "Not mocked in test fixture." });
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
      if (!extname(rel)) {
        const index = await readFile(resolve(dist, "index.html"));
        res.writeHead(200, { "Content-Type": mime[".html"] });
        res.end(index);
        return;
      }
      res.writeHead(404);
      res.end("not found");
    }
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  return {
    url: `http://127.0.0.1:${port}/neosco-launcher/`,
    openStreams,
    close: async () => {
      for (const stream of openStreams) stream.end();
      await new Promise<void>((r) => server.close(() => r()));
    },
  };
}

test("workspace SSE banner hides when connected, warns on disconnect, alerts on 401, and reconnects manually", async ({
  page,
}) => {
  let eventMode: "fail" | "unauthorized" | "ok" = "fail";
  let eventCalls = 0;

  const fixture = await startFixtureServer((path, req, res) => {
    if (path !== "events") return false;
    eventCalls++;
    if (eventMode === "fail") {
      res.writeHead(502);
      res.end("upstream error");
      return true;
    }
    if (eventMode === "unauthorized") {
      res.writeHead(401);
      res.end("unauthorized");
      return true;
    }
    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache",
      Connection: "keep-alive",
    });
    res.write("id: 2\nevent: ready\ndata: {}\n\n");
    fixture.openStreams.add(res);
    req.on("close", () => fixture.openStreams.delete(res));
    return true;
  });

  try {
    await page.goto(fixture.url);
    await expect(
      page.getByRole("heading", { name: "Environments" }),
    ).toBeVisible();

    const banner = page.locator(".connection-banner");
    await expect(banner).toBeVisible();
    await expect(banner).toHaveClass(/warning/);
    await expect(banner).toContainText("Reconnecting");
    await expect(banner).toContainText("Live event stream interrupted");

    eventMode = "unauthorized";
    const beforeUnauthorized = eventCalls;
    await banner.getByRole("button", { name: "Reconnect" }).click();
    await expect.poll(() => eventCalls).toBeGreaterThan(beforeUnauthorized);
    await expect(banner).toHaveClass(/error/);
    await expect(banner).toContainText("Session expired");

    eventMode = "ok";
    await banner.getByRole("button", { name: "Reconnect" }).click();
    await expect(banner).toHaveCount(0);
  } finally {
    await fixture.close();
  }
});

test("HostService, Fleet, Telegram, Applications, and Logs show loading and error-with-retry without flashing fallbacks", async ({
  page,
}) => {
  let hostGate: Promise<void> | null = null;
  let hostFail = true;
  let fleetGate: Promise<void> | null = null;
  let fleetFail = true;
  let alertsFail = true;
  let appsGate: Promise<void> | null = null;
  let logsGate: Promise<void> | null = null;

  const fixture = await startFixtureServer(async (path, _req, res) => {
    if (path === "service") {
      if (hostGate) await hostGate;
      if (hostFail) {
        sendJson(res, 500, { message: "Host service probe failed." });
        return true;
      }
      sendJson(res, 200, {
        mode: "user",
        manager: "systemd",
        serviceName: "neosco-launcher.service",
        executable: "/usr/local/bin/neosco-launcher",
        dataDir: "/var/lib/neosco-launcher",
        desktopManaged: false,
        startup: { restore: 1, always: 0, manual: 0 },
        installCommand: "neosco-launcher service install",
        applicationCount: 1,
      });
      return true;
    }
    if (path === "fleet/spokes") {
      if (fleetGate) await fleetGate;
      if (fleetFail) {
        sendJson(res, 500, { message: "Spokes unavailable." });
        return true;
      }
      sendJson(res, 200, []);
      return true;
    }
    if (path === "fleet/links") {
      sendJson(res, 200, []);
      return true;
    }
    if (path === "fleet/overview") {
      sendJson(res, 200, []);
      return true;
    }
    if (path === "alerts/incidents") {
      sendJson(res, 200, []);
      return true;
    }
    if (path === "telegram") {
      sendJson(res, 200, { status: "off", webhook: false, paired: false });
      return true;
    }
    if (path === "alerts") {
      if (alertsFail) {
        sendJson(res, 500, { message: "Alert destinations unavailable." });
        return true;
      }
      sendJson(res, 200, [{ name: "ops-bot", kind: "telegram" }]);
      return true;
    }
    if (path === "environments/prod/apps") {
      if (appsGate) await appsGate;
      sendJson(res, 200, {
        paused: false,
        address: "127.0.0.1:20016",
        route: {
          port: 20016,
          environment: "prod",
          app: "",
          alias: "",
          domain: "",
          default: false,
        },
        windows: [],
        tls: null,
        apps: [makeApp({})],
      });
      return true;
    }
    if (path === "environments/prod/apps/api/logs") {
      if (logsGate) await logsGate;
      sendJson(res, 200, { text: "ready on :20017" });
      return true;
    }
    return false;
  });

  let releaseHost = () => {};
  let releaseFleet = () => {};
  let releaseApps = () => {};
  let releaseLogs = () => {};
  try {
    // 1. HostService loading -> error -> Retry -> recovery
    hostGate = new Promise<void>((r) => {
      releaseHost = r;
    });
    await page.goto(fixture.url);
    await page.getByRole("button", { name: "Installation" }).click();
    await expect(page.getByText("Loading host service…")).toBeVisible();
    await expect(page.getByText("User mode")).toHaveCount(0);
    releaseHost();
    await expect(page.getByText("Host service probe failed.")).toBeVisible();
    await expect(page.getByText("User mode")).toHaveCount(0);
    hostFail = false;
    await page
      .locator("section.site", { hasText: "Host service" })
      .getByRole("button", { name: "Retry" })
      .click();
    await expect(page.getByText("User mode", { exact: true })).toBeVisible();

    // 2. Fleet loading -> error -> Retry -> recovery (no Standalone flash)
    fleetGate = new Promise<void>((r) => {
      releaseFleet = r;
    });
    await page.getByRole("button", { name: "Fleet" }).click();
    await expect(page.getByText("Loading linked launchers…")).toBeVisible();
    await expect(page.getByText("Standalone", { exact: true })).toHaveCount(0);
    releaseFleet();
    await expect(page.getByText("Spokes unavailable.")).toBeVisible();
    await expect(page.getByText("Standalone", { exact: true })).toHaveCount(0);
    fleetFail = false;
    await page
      .locator(".query-error")
      .first()
      .getByRole("button", { name: "Retry" })
      .click();
    await expect(
      page.getByText("No linked launchers configured."),
    ).toBeVisible();

    // 3. Telegram alerts.error surfaced with Retry instead of false empty state
    await page.getByRole("button", { name: "Alerts" }).click();
    const telegramSection = page.locator("section.site", {
      hasText: "Telegram commands",
    });
    await expect(
      telegramSection.getByText("Alert destinations unavailable."),
    ).toBeVisible();
    await expect(
      telegramSection.getByText("Add a Telegram bot destination first."),
    ).toHaveCount(0);
    alertsFail = false;
    await telegramSection.getByRole("button", { name: "Retry" }).click();
    await expect(telegramSection.getByLabel("Bot destination")).toBeVisible();

    // 4. Applications & Logs loading without false listener/output flash
    appsGate = new Promise<void>((r) => {
      releaseApps = r;
    });
    await page.getByRole("button", { name: "Environments" }).click();
    await page.getByRole("button", { name: "Applications" }).click();
    await expect(page.getByText("Loading applications…")).toBeVisible();
    await expect(
      page.getByText("Application listener unavailable"),
    ).toHaveCount(0);
    releaseApps();
    await expect(
      page.getByText("Applications · Stable only · 127.0.0.1:20016"),
    ).toBeVisible();

    logsGate = new Promise<void>((r) => {
      releaseLogs = r;
    });
    await page.getByRole("button", { name: "View logs" }).click();
    await expect(page.getByText("Loading logs…")).toBeVisible();
    await expect(page.getByText("No output yet")).toHaveCount(0);
    releaseLogs();
    await expect(page.getByText("ready on :20017")).toBeVisible();
  } finally {
    releaseHost();
    releaseFleet();
    releaseApps();
    releaseLogs();
    await fixture.close();
  }
});

test("LiveTraffic distinguishes closed stream from empty filter and offers Reconnect", async ({
  page,
}) => {
  let streamCalls = 0;
  const fixture = await startFixtureServer((path, _req, res) => {
    if (path === "traffic/events") {
      streamCalls++;
      res.writeHead(500);
      res.end("stream closed");
      return true;
    }
    if (path === "traffic") {
      sendJson(res, 500, { message: "Policy store unavailable." });
      return true;
    }
    return false;
  });

  try {
    await page.goto(fixture.url);
    await page.getByRole("button", { name: "SecOps" }).click();
    await page.getByRole("button", { name: "Live traffic" }).click();
    await expect(
      page.getByText(
        "Live traffic stream closed. Reconnect to resume real-time admission events.",
      ),
    ).toBeVisible();
    await expect(page.getByText("No matching traffic requests.")).toHaveCount(
      0,
    );
    const before = streamCalls;
    await page
      .locator("section.site")
      .getByRole("button", { name: "Reconnect" })
      .click();
    await expect.poll(() => streamCalls).toBeGreaterThan(before);
  } finally {
    await fixture.close();
  }
});

test("Applications and Fleet apply semantic severity classes with distinct colors in light and dark themes", async ({
  page,
}) => {
  const fixture = await startFixtureServer((path, _req, res) => {
    if (path === "environments/prod/apps") {
      sendJson(res, 200, {
        paused: false,
        address: "127.0.0.1:20016",
        route: {
          port: 20016,
          environment: "prod",
          app: "",
          alias: "",
          domain: "",
          default: false,
        },
        windows: [],
        tls: null,
        apps: [
          makeApp({
            key: "api",
            displayName: "API Service",
            observedState: "running",
            running: true,
            healthy: true,
          }),
          makeApp({
            key: "worker",
            displayName: "Queue Worker",
            observedState: "running",
            running: true,
            healthy: false,
            route: {
              port: 20016,
              environment: "prod",
              app: "worker",
              alias: "",
              domain: "",
              default: false,
            },
          }),
          makeApp({
            key: "legacy",
            displayName: "Legacy Job",
            desiredState: "running",
            observedState: "crash-loop",
            running: false,
            healthy: false,
            route: {
              port: 20016,
              environment: "prod",
              app: "legacy",
              alias: "",
              domain: "",
              default: false,
            },
          }),
        ],
      });
      return true;
    }
    if (path === "fleet/spokes") {
      sendJson(res, 200, [
        {
          key: "eu-west",
          name: "EU West",
          url: "https://eu-west.example.test",
          fingerprint: "sha256:aaa",
          enabled: true,
        },
        {
          key: "us-east",
          name: "US East",
          url: "https://us-east.example.test",
          fingerprint: "sha256:bbb",
          enabled: true,
        },
        {
          key: "ap-south",
          name: "AP South",
          url: "https://ap-south.example.test",
          fingerprint: "sha256:ccc",
          enabled: true,
        },
      ]);
      return true;
    }
    if (path === "fleet/links") {
      sendJson(res, 200, []);
      return true;
    }
    if (path === "fleet/overview") {
      sendJson(res, 200, [
        {
          key: "eu-west",
          name: "EU West",
          url: "https://eu-west.example.test",
          online: true,
          checkedAt: 1700000000,
          status: {
            health: "ready",
            version: "0.7.4",
            schema: 1,
            environments: 1,
            pausedEnvironments: 0,
            applications: 3,
            running: 3,
            unhealthy: 0,
            maintenance: 0,
            incidents: 0,
            checkedAt: 1700000000,
          },
        },
        {
          key: "us-east",
          name: "US East",
          url: "https://us-east.example.test",
          online: true,
          checkedAt: 1700000000,
          status: {
            health: "degraded",
            version: "0.7.4",
            schema: 1,
            environments: 1,
            pausedEnvironments: 0,
            applications: 3,
            running: 2,
            unhealthy: 1,
            maintenance: 0,
            incidents: 1,
            checkedAt: 1700000000,
          },
        },
        {
          key: "ap-south",
          name: "AP South",
          url: "https://ap-south.example.test",
          online: false,
          checkedAt: 1700000000,
          error: "connection refused",
        },
      ]);
      return true;
    }
    return false;
  });

  try {
    await page.goto(fixture.url);
    await page.getByRole("button", { name: "Applications" }).click();

    const healthy = page.locator("article strong.healthy").first();
    const warning = page.locator("article strong.warning").first();
    const error = page.locator("article strong.error").first();
    await expect(healthy).toBeVisible();
    await expect(warning).toBeVisible();
    await expect(error).toBeVisible();

    for (const theme of ["light", "dark"] as const) {
      await page.evaluate((t) => {
        document.documentElement.dataset.theme = t;
      }, theme);
      const colors = await page.evaluate(() => {
        const get = (sel: string) =>
          getComputedStyle(document.querySelector(sel)!).color;
        return {
          healthy: get("article strong.healthy"),
          warning: get("article strong.warning"),
          error: get("article strong.error"),
        };
      });
      expect(colors.healthy).not.toBe(colors.warning);
      expect(colors.warning).not.toBe(colors.error);
      expect(colors.healthy).not.toBe(colors.error);
    }

    await page.getByRole("button", { name: "Fleet" }).click();
    await expect(page.locator("section.site span.healthy")).toBeVisible();
    await expect(page.locator("section.site span.warning")).toBeVisible();
    await expect(page.locator("section.site span.error")).toBeVisible();
  } finally {
    await fixture.close();
  }
});

test("background session refetch failure preserves Workspace, SessionDrafts, and retries without reload", async ({
  page,
}) => {
  let sessionFail = false;

  const fixture = await startFixtureServer((path, _req, res) => {
    if (path === "session" && sessionFail) {
      sendJson(res, 403, {
        code: "address",
        message: "Loopback admin access required.",
      });
      return true;
    }
    if (path === "environments/prod/apps") {
      sendJson(res, 200, {
        paused: false,
        address: "127.0.0.1:20016",
        route: {
          port: 20016,
          environment: "prod",
          app: "",
          alias: "",
          domain: "",
          default: false,
        },
        windows: [],
        tls: null,
        apps: [makeApp({})],
      });
      return true;
    }
    if (path === "environments/prod/databases") {
      sendJson(res, 200, [
        {
          key: "primary",
          engine: "sqlite",
          database: "app.db",
        },
      ]);
      return true;
    }
    return false;
  });

  try {
    await page.goto(fixture.url);
    await expect(
      page.getByRole("heading", { name: "Environments" }),
    ).toBeVisible();

    // Mark window instance so we can assert Retry calls refetch() rather than location.reload().
    await page.evaluate(() => {
      (window as unknown as { __sessionMounted?: boolean }).__sessionMounted =
        true;
    });

    // Navigate to Databases and type a SQL draft backed by SessionDrafts.
    await page.getByRole("button", { name: "Applications" }).click();
    await page.getByRole("button", { name: "Databases" }).click();
    const sqlInput = page.getByLabel("SQL statement");
    await expect(sqlInput).toBeVisible();
    await sqlInput.fill("SELECT 42 AS keep_me;");

    // Fail the next background ["session"] refetch via SSE change invalidation.
    sessionFail = true;
    for (const stream of fixture.openStreams) {
      stream.write('id: 2\ndata: {"type":"change"}\n\n');
    }

    const sessionBanner = page.locator("#root > .query-error[role='alert']");
    await expect(sessionBanner).toBeVisible();
    await expect(sessionBanner).toContainText(
      "Loopback admin access required.",
    );
    await expect(sessionBanner).toContainText(
      "neosco-launcher reset-admin-allowlist",
    );
    await expect(page).not.toHaveTitle("Connection error - Neosco Launcher");
    // Workspace and SQL input remain mounted with unsaved draft intact.
    await expect(sqlInput).toHaveValue("SELECT 42 AS keep_me;");

    // Recover via inline Retry button without reloading the page.
    sessionFail = false;
    await sessionBanner.getByRole("button", { name: "Retry" }).click();
    await expect(sessionBanner).toHaveCount(0);
    await expect(sqlInput).toHaveValue("SELECT 42 AS keep_me;");
    const stillMounted = await page.evaluate(
      () =>
        (window as unknown as { __sessionMounted?: boolean })
          .__sessionMounted === true,
    );
    expect(stillMounted).toBe(true);

    // Navigate away and back to confirm SessionDrafts store was never unmounted.
    await page.getByRole("button", { name: "Applications" }).click();
    await page.getByRole("button", { name: "Databases" }).click();
    await expect(page.getByLabel("SQL statement")).toHaveValue(
      "SELECT 42 AS keep_me;",
    );
  } finally {
    await fixture.close();
  }
});

test("background overview refetch failure keeps workspace mounted and unresolved remote SSE banner uses launcherLabel", async ({
  page,
}) => {
  let overviewFail = false;

  const fixture = await startFixtureServer((path, _req, res) => {
    if (path === "overview" && overviewFail) {
      sendJson(res, 502, { message: "Overview backend temporarily offline." });
      return true;
    }
    if (path === "fleet/proxy/ghost-node/events") {
      res.writeHead(502);
      res.end("remote offline");
      return true;
    }
    if (path === "fleet/proxy/ghost-node/overview") {
      sendJson(res, 502, { message: "Remote launcher unreachable." });
      return true;
    }
    return false;
  });

  try {
    await page.goto(fixture.url);
    await expect(
      page.getByRole("heading", { name: "Environments" }),
    ).toBeVisible();
    await expect(page).toHaveTitle("Environments - Neosco Launcher");

    // Fail background overview refetch via SSE change event.
    overviewFail = true;
    for (const stream of fixture.openStreams) {
      stream.write('id: 2\ndata: {"type":"change"}\n\n');
    }

    const overviewBanner = page.locator(
      "#main-content .query-error[role='alert']",
    );
    await expect(overviewBanner).toBeVisible();
    await expect(overviewBanner).toContainText("Local launcher unavailable");
    await expect(overviewBanner).toContainText(
      "Overview backend temporarily offline.",
    );
    await expect(overviewBanner).toContainText(/Last connected/);
    // Active view stays mounted and document title stays on the active route.
    await expect(
      page.getByRole("heading", { name: "Environments" }),
    ).toBeVisible();
    await expect(
      page.getByRole("heading", { name: "Production" }),
    ).toBeVisible();
    await expect(page).toHaveTitle("Environments - Neosco Launcher");

    // Retry connection clears the stale-overview banner.
    overviewFail = false;
    await overviewBanner
      .getByRole("button", { name: "Retry connection" })
      .click();
    await expect(overviewBanner).toHaveCount(0);

    // Unresolved remote launcher SSE connection banner shows launcherLabel, not Local launcher.
    await page.goto(`${fixture.url}environments?launcher=ghost-node`);
    const sseBanner = page.locator(".connection-banner");
    await expect(sseBanner).toBeVisible();
    await expect(sseBanner).toContainText("ghost-node ·");
    await expect(sseBanner).not.toContainText("Local launcher");
    // Initial load failure on unreachable remote launcher still shows full-panel error + title.
    await expect(
      page.getByRole("heading", { name: "ghost-node unavailable" }),
    ).toBeVisible();
    await expect(page).toHaveTitle(
      "Remote launcher unavailable - Neosco Launcher",
    );
  } finally {
    await fixture.close();
  }
});

test("background apps refetch failures preserve environment and focused application views while initial failure shows retry", async ({
  page,
}) => {
  let appsFail: string | null = "Initial apps load failed.";

  const fixture = await startFixtureServer((path, _req, res) => {
    if (path === "environments/prod/apps") {
      if (appsFail) {
        sendJson(res, 502, { message: appsFail });
        return true;
      }
      sendJson(res, 200, {
        paused: false,
        address: "127.0.0.1:20016",
        route: {
          port: 20016,
          environment: "prod",
          app: "",
          alias: "",
          domain: "",
          default: false,
        },
        windows: [],
        tls: null,
        apps: [makeApp({})],
      });
      return true;
    }
    if (path === "environments/prod/apps/api/logs") {
      sendJson(res, 200, { text: "ready on :20017" });
      return true;
    }
    return false;
  });

  try {
    // 1. Initial load failure on focused application view keeps back button and shows retryable error.
    await page.goto(`${fixture.url}environments/prod/apps/api`);
    await expect(
      page.getByRole("button", { name: "All apps in Production" }),
    ).toBeVisible();
    const appsBanner = page.locator("#main-content .query-error[role='alert']");
    await expect(appsBanner).toBeVisible();
    await expect(appsBanner).toContainText("Initial apps load failed.");

    // Recover initial load via Retry.
    appsFail = null;
    await appsBanner.getByRole("button", { name: "Retry" }).click();
    await expect(appsBanner).toHaveCount(0);
    await expect(
      page.getByRole("heading", { name: "API Service" }),
    ).toBeVisible();

    // Open logs on focused view, then fail background apps refetch.
    await page.getByRole("button", { name: "View logs" }).click();
    await expect(page.getByText("ready on :20017")).toBeVisible();

    appsFail = "Focused apps poll failed.";
    for (const stream of fixture.openStreams) {
      stream.write('id: 2\ndata: {"type":"change"}\n\n');
    }
    await expect(appsBanner).toBeVisible();
    await expect(appsBanner).toContainText("Focused apps poll failed.");
    // Focused app controls, open log viewer, and back navigation stay mounted.
    await expect(page.getByText("ready on :20017")).toBeVisible();
    await expect(
      page.getByRole("button", { name: "All apps in Production" }),
    ).toBeVisible();

    appsFail = null;
    await appsBanner.getByRole("button", { name: "Retry" }).click();
    await expect(appsBanner).toHaveCount(0);
    await expect(page.getByText("ready on :20017")).toBeVisible();

    // 2. Navigate to environment list view, open logs, then fail background apps refetch.
    await page.getByRole("button", { name: "All apps in Production" }).click();
    await expect(
      page.getByText("Applications · Stable only · 127.0.0.1:20016"),
    ).toBeVisible();
    await page.getByRole("button", { name: "View logs" }).click();
    await expect(page.getByText("ready on :20017")).toBeVisible();

    appsFail = "Environment apps poll failed.";
    for (const stream of fixture.openStreams) {
      stream.write('id: 3\ndata: {"type":"change"}\n\n');
    }
    await expect(appsBanner).toBeVisible();
    await expect(appsBanner).toContainText("Environment apps poll failed.");
    await expect(
      page.getByText("Applications · Stable only · 127.0.0.1:20016"),
    ).toBeVisible();
    await expect(page.getByText("ready on :20017")).toBeVisible();
    await expect(
      page.getByRole("button", { name: "All environments" }),
    ).toBeVisible();

    appsFail = null;
    await appsBanner.getByRole("button", { name: "Retry" }).click();
    await expect(appsBanner).toHaveCount(0);
    await expect(page.getByText("ready on :20017")).toBeVisible();
  } finally {
    await fixture.close();
  }
});
