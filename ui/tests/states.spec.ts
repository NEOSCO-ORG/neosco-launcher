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

test("LiveTraffic retains rows across disconnects, handles rollover and 401, and offers Clear filter", async ({
  page,
}) => {
  let mode: "fail" | "rollover" | "open" | "unauthorized" | "reset" = "fail";
  let streamCalls = 0;
  let sessionCalls = 0;
  const receivedCursors: string[] = [];
  const activeTrafficStreams = new Set<ServerResponse>();

  const sampleBatch = {
    reset: true,
    counts: { allowed: 2 },
    events: [
      {
        id: 1,
        at: Date.now() - 2000,
        environment: "prod",
        app: "api",
        action: "allowed",
        reason: "allowed",
        address: "127.0.0.1",
      },
      {
        id: 2,
        at: Date.now() - 1000,
        environment: "prod",
        app: "api",
        action: "allowed",
        reason: "allowed",
        address: "127.0.0.1",
      },
    ],
  };

  const resetBatch = {
    reset: true,
    counts: { allowed: 1 },
    events: [
      {
        id: 3,
        at: Date.now(),
        environment: "prod",
        app: "api",
        action: "allowed",
        reason: "allowed",
        address: "127.0.0.2",
      },
    ],
  };

  const fixture = await startFixtureServer((path, req, res) => {
    if (path === "session") {
      sessionCalls++;
      return false;
    }
    if (path === "traffic/events") {
      streamCalls++;
      const cursor = String(req.headers["last-event-id"] ?? "");
      receivedCursors.push(cursor);
      if (mode === "fail") {
        res.writeHead(500);
        res.end("stream error");
        return true;
      }
      if (mode === "unauthorized") {
        res.writeHead(401);
        res.end("unauthorized");
        return true;
      }
      res.writeHead(200, {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache",
        Connection: "keep-alive",
      });
      if (mode === "rollover") {
        mode = "open";
        res.write(
          `id: 10\nretry: 1000\ndata: ${JSON.stringify(sampleBatch)}\n\n`,
        );
        res.end();
        return true;
      }
      if (mode === "reset") {
        mode = "open";
        res.write(
          `id: 11\nretry: 1000\ndata: ${JSON.stringify(resetBatch)}\n\n`,
        );
      } else {
        res.write(": connected\n\n");
      }
      activeTrafficStreams.add(res);
      fixture.openStreams.add(res);
      req.on("close", () => {
        fixture.openStreams.delete(res);
        activeTrafficStreams.delete(res);
      });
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
    await page.getByRole("link", { name: "Live traffic" }).click();

    const section = page.locator("section.site");
    const banner = section.locator(".connection-banner");

    // 1. Initial 500 shows reconnecting warning banner without false empty state.
    await expect(banner).toBeVisible();
    await expect(banner).toHaveClass(/warning/);
    await expect(banner).toContainText("Reconnecting");
    await expect(banner).toContainText("Displayed events may be stale.");
    await expect(
      section.getByText("No admission events recorded yet."),
    ).toHaveCount(0);

    // 2. Reconnect into rollover: sends 2 rows, ends cleanly, reconnects silently with Last-Event-ID.
    mode = "rollover";
    await banner.getByRole("button", { name: "Reconnect" }).click();
    await expect(section.locator("article.release")).toHaveCount(2);
    await expect(
      section.getByRole("button", { name: "All · 2" }),
    ).toBeVisible();
    await expect.poll(() => receivedCursors).toContain("10");
    await expect(banner).toHaveCount(0);

    // 3. Stream drops mid-connection and returns 500: retains rows/counts and shows degraded banner.
    mode = "fail";
    for (const stream of activeTrafficStreams) stream.destroy();
    await expect(banner).toBeVisible();
    await expect(banner).toHaveClass(/warning/);
    await expect(banner).toContainText("Reconnecting");
    await expect(banner).toContainText("Last live update");
    await expect(section.locator("article.release")).toHaveCount(2);
    await expect(
      section.getByRole("button", { name: "All · 2" }),
    ).toBeVisible();
    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({ path: "/tmp/live-traffic-degraded.png" });
    }

    // 4. HTTP 401 shows Session expired banner, invalidates session query, and retains rows.
    mode = "unauthorized";
    const sessionsBefore401 = sessionCalls;
    const callsBefore401 = streamCalls;
    await banner.getByRole("button", { name: "Reconnect" }).click();
    await expect.poll(() => streamCalls).toBeGreaterThan(callsBefore401);
    await expect(banner).toHaveClass(/error/);
    await expect(banner).toContainText("Session expired");
    await expect.poll(() => sessionCalls).toBeGreaterThan(sessionsBefore401);
    await expect(section.locator("article.release")).toHaveCount(2);

    // 5. Reconnect with fresh batch.reset replaces rows and clears banner.
    mode = "reset";
    await banner.getByRole("button", { name: "Reconnect" }).click();
    await expect(banner).toHaveCount(0);
    await expect(section.locator("article.release")).toHaveCount(1);
    await expect(
      section.getByRole("button", { name: "All · 1" }),
    ).toBeVisible();

    // 6. Action filter hiding all rows shows filtered-empty state with Clear filter.
    await section.getByRole("button", { name: "blocked · 0" }).click();
    await expect(section.locator("article.release")).toHaveCount(0);
    await expect(
      section.getByText(/No blocked events in the current window\./),
    ).toBeVisible();
    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({ path: "/tmp/live-traffic-filtered-empty.png" });
    }
    await section.getByRole("button", { name: "Clear filter" }).click();
    await expect(section.locator("article.release")).toHaveCount(1);
    await expect(
      section.getByRole("button", { name: "All · 1" }),
    ).toHaveAttribute("aria-pressed", "true");
  } finally {
    await fixture.close();
  }
});

test("Audit log distinguishes empty log from filtered-empty state and resets filters via Clear filters", async ({
  page,
}) => {
  let auditEvents: {
    time: string;
    actor: string;
    action: string;
    target: string;
    outcome: string;
    source?: string;
  }[] = [];

  const fixture = await startFixtureServer((path, _req, res) => {
    if (path === "audit") {
      sendJson(res, 200, auditEvents);
      return true;
    }
    if (path === "audit/retention") {
      sendJson(res, 200, { days: 30, count: auditEvents.length });
      return true;
    }
    return false;
  });

  try {
    await page.goto(fixture.url);
    await page.getByRole("button", { name: "Audit" }).click();
    await expect(
      page.getByRole("heading", { name: "Audit log" }),
    ).toBeVisible();

    // 1. Empty audit log shows empty-data message with no Clear filters button.
    await expect(
      page.getByText("No audit activity recorded yet."),
    ).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Clear filters" }),
    ).toHaveCount(0);

    // 2. Populated audit log filtered to zero shows filtered-empty state with Clear filters.
    auditEvents = [
      {
        time: "2026-12-26T10:00:00Z",
        actor: "operator",
        action: "login",
        target: "operator",
        outcome: "success",
      },
      {
        time: "2026-12-26T10:05:00Z",
        actor: "operator",
        action: "user.create",
        target: "alice",
        outcome: "success",
      },
    ];
    await page.goto(fixture.url);
    await page.getByRole("button", { name: "Audit" }).click();
    await expect(page.locator(".rows .env")).toHaveCount(2);

    const search = page.getByLabel("Search activity");
    const failuresOnly = page.getByLabel("Failures only");
    await search.fill("does-not-match");
    await failuresOnly.check();

    await expect(
      page.getByText("No audit events match the active filters."),
    ).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Clear filters" }),
    ).toBeVisible();
    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({ path: "/tmp/audit-filtered-empty.png" });
    }

    await page.getByRole("button", { name: "Clear filters" }).click();
    await expect(search).toHaveValue("");
    await expect(failuresOnly).not.toBeChecked();
    await expect(page.locator(".rows .env")).toHaveCount(2);
    await expect(
      page.locator('[role="status"].sr-only', {
        hasText: "2 matching audit events.",
      }),
    ).toHaveCount(1);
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

test("scoped SSE frames isolate environments and untyped or reset frames trigger full invalidation", async ({
  page,
}) => {
  const counts: Record<string, number> = {
    session: 0,
    rum: 0,
    "fleet/spokes": 0,
    overview: 0,
    "environments/prod/apps": 0,
  };
  let recording = false;

  const fixture = await startFixtureServer((path, req, res) => {
    if (recording && req.method === "GET" && path in counts) {
      counts[path]++;
    }
    if (path === "rum") {
      sendJson(res, 200, { enabled: false });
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
    return false;
  });

  const broadcast = (frame: string) => {
    for (const stream of fixture.openStreams) {
      stream.write(frame);
    }
  };

  try {
    await page.goto(fixture.url);
    await page.getByRole("button", { name: "Applications" }).click();
    await expect(page.locator("article strong.healthy").first()).toBeVisible();
    await expect.poll(() => fixture.openStreams.size).toBeGreaterThan(0);
    await page.waitForTimeout(200);

    recording = true;

    // Scoped frame for a different environment must not invalidate prod apps or shell queries.
    broadcast(
      'id: 2\ndata: {"type":"change","scopes":["apps"],"env":"other"}\n\n',
    );
    await page.waitForTimeout(250);
    expect(counts).toEqual({
      session: 0,
      rum: 0,
      "fleet/spokes": 0,
      overview: 0,
      "environments/prod/apps": 0,
    });

    // Scoped frame for prod invalidates only prod apps, not unrelated persistent queries.
    broadcast(
      'id: 3\ndata: {"type":"change","scopes":["apps"],"env":"prod"}\n\n',
    );
    await expect
      .poll(() => counts["environments/prod/apps"])
      .toBeGreaterThanOrEqual(1);
    await page.waitForTimeout(150);
    expect(counts.session).toBe(0);
    expect(counts.rum).toBe(0);
    expect(counts["fleet/spokes"]).toBe(0);
    expect(counts.overview).toBe(0);

    // Untyped legacy frame (e.g. older fleet spoke) falls back to full invalidation.
    const beforeUntyped = { ...counts };
    broadcast('id: 4\ndata: {"type":"change"}\n\n');
    await expect
      .poll(() => ({
        session: counts.session > beforeUntyped.session,
        rum: counts.rum > beforeUntyped.rum,
        spokes: counts["fleet/spokes"] > beforeUntyped["fleet/spokes"],
        overview: counts.overview > beforeUntyped.overview,
        apps:
          counts["environments/prod/apps"] >
          beforeUntyped["environments/prod/apps"],
      }))
      .toEqual({
        session: true,
        rum: true,
        spokes: true,
        overview: true,
        apps: true,
      });

    // Explicit reset frame also falls back to full invalidation.
    const beforeReset = { ...counts };
    broadcast('id: 5\ndata: {"type":"change","reset":true}\n\n');
    await expect
      .poll(() => ({
        session: counts.session > beforeReset.session,
        rum: counts.rum > beforeReset.rum,
        spokes: counts["fleet/spokes"] > beforeReset["fleet/spokes"],
        overview: counts.overview > beforeReset.overview,
        apps:
          counts["environments/prod/apps"] >
          beforeReset["environments/prod/apps"],
      }))
      .toEqual({
        session: true,
        rum: true,
        spokes: true,
        overview: true,
        apps: true,
      });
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
    await expect(appsBanner).not.toContainText("Displayed data may be stale.");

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
    await expect(appsBanner).toContainText("Refresh failed");
    await expect(appsBanner).toContainText("Focused apps poll failed.");
    await expect(appsBanner).toContainText("Displayed data may be stale.");
    await expect(appsBanner).toContainText("Last updated ");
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
    await expect(appsBanner).toContainText("Refresh failed");
    await expect(appsBanner).toContainText("Environment apps poll failed.");
    await expect(appsBanner).toContainText("Displayed data may be stale.");
    await expect(appsBanner).toContainText("Last updated ");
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

test("Updates panel shows Update desktop app inside desktop shell and routes to the native updater", async ({
  page,
}) => {
  await page.addInitScript(() => {
    (window as unknown as { __NEOSCO_DESKTOP__?: boolean }).__NEOSCO_DESKTOP__ =
      true;
  });
  let hitDesktopUpdate = false;
  await page.route("**/neosco-launcher/desktop/update", async (route) => {
    hitDesktopUpdate = true;
    await route.abort();
  });

  const fixture = await startFixtureServer((path, _req, res) => {
    if (path === "updates") {
      sendJson(res, 200, {
        current: "0.7.5",
        url: "https://github.com/NEOSCO-ORG/neosco-launcher/releases/latest/download/update.json",
        intervalHours: 24,
        keyConfigured: true,
        desktopManaged: true,
        packageManaged: false,
        serviceManager: "",
        check: {
          current: "0.7.5",
          version: "0.7.6",
          commit: "c".repeat(40),
          sha256: "d".repeat(64),
          available: true,
          checkedAt: 1700000000,
          nextCheck: 1700086400,
        },
      });
      return true;
    }
    return false;
  });

  try {
    await page.goto(`${fixture.url}installation`);
    const updateBtn = page.getByRole("button", { name: "Update desktop app" });
    await expect(updateBtn).toBeVisible();
    await expect(
      page.getByRole("link", { name: /Get desktop installer for 0\.7\.6/ }),
    ).toBeVisible();
    await updateBtn.click();
    await expect.poll(() => hitDesktopUpdate).toBe(true);
  } finally {
    await fixture.close();
  }
});

test("Updates panel uses capability bridge to hide one-click button on Linux and report handoff failures on supported desktops", async ({
  page,
}) => {
  const fixture = await startFixtureServer((path, _req, res) => {
    if (path === "updates") {
      sendJson(res, 200, {
        current: "0.7.5",
        url: "https://github.com/NEOSCO-ORG/neosco-launcher/releases/latest/download/update.json",
        intervalHours: 24,
        keyConfigured: true,
        desktopManaged: true,
        packageManaged: false,
        serviceManager: "launchd",
        check: {
          current: "0.7.5",
          version: "0.7.6",
          commit: "c".repeat(40),
          sha256: "d".repeat(64),
          available: true,
          checkedAt: 1700000000,
          nextCheck: 1700086400,
        },
      });
      return true;
    }
    return false;
  });

  try {
    // Linux desktop: desktopUpdateSupported === false hides Update desktop app and keeps manual service-stop guidance
    await page.addInitScript(() => {
      (
        window as unknown as {
          __NEOSCO_DESKTOP__?: boolean;
          __NEOSCO_DESKTOP_BRIDGE__?: unknown;
        }
      ).__NEOSCO_DESKTOP__ = true;
      (
        window as unknown as {
          __NEOSCO_DESKTOP_BRIDGE__?: unknown;
        }
      ).__NEOSCO_DESKTOP_BRIDGE__ = {
        desktopUpdateSupported: false,
        serviceManager: "systemd",
        openDesktopUpdater: async () => ({
          ok: false,
          error: "Unsupported platform",
        }),
      };
    });
    await page.goto(`${fixture.url}installation`);
    await expect(
      page.getByRole("button", { name: "Update desktop app" }),
    ).toHaveCount(0);
    await expect(
      page.getByText(
        /One-click desktop updates are only available on Windows and macOS/,
      ),
    ).toBeVisible();
    await expect(
      page.getByText(/Stop the host service before replacing the app/),
    ).toBeVisible();
    await expect(
      page.getByRole("link", { name: /Get desktop installer for 0\.7\.6/ }),
    ).toBeVisible();

    // Supported desktop (macOS/Windows): shows Update desktop app, omits contradictory manual service-stop hint, and surfaces handoff error
    await page.addInitScript(() => {
      (
        window as unknown as {
          __NEOSCO_DESKTOP_BRIDGE__?: unknown;
        }
      ).__NEOSCO_DESKTOP_BRIDGE__ = {
        desktopUpdateSupported: true,
        serviceManager: "launchd",
        openDesktopUpdater: async () => ({
          ok: false,
          error:
            "Could not open the desktop status window: display unavailable",
        }),
      };
    });
    await page.goto(`${fixture.url}installation`);
    const updateBtn = page.getByRole("button", { name: "Update desktop app" });
    await expect(updateBtn).toBeVisible();
    await expect(
      page.getByText(/Stop the host service before replacing the app/),
    ).toHaveCount(0);
    await expect(
      page.getByText(
        /coordinates restarting the host service and exits the desktop app/,
      ),
    ).toBeVisible();

    await updateBtn.click();
    await expect(
      page
        .getByRole("alert")
        .filter({ hasText: "Could not open the desktop status window" }),
    ).toBeVisible();
  } finally {
    await fixture.close();
  }
});

test("initial environment load failure keeps back navigation, heading, and retryable error", async ({
  page,
}) => {
  let appsFail: string | null = "Initial environment apps load failed.";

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
    return false;
  });

  try {
    await page.goto(`${fixture.url}environments/prod`);
    await expect(
      page.getByRole("button", { name: "All environments" }),
    ).toBeVisible();
    await expect(
      page.getByRole("heading", { level: 1, name: "Production" }),
    ).toBeVisible();
    const appsBanner = page.locator("#main-content .query-error[role='alert']");
    await expect(appsBanner).toBeVisible();
    await expect(appsBanner).toContainText(
      "Initial environment apps load failed.",
    );
    await expect(appsBanner).not.toContainText("Displayed data may be stale.");

    appsFail = null;
    await appsBanner.getByRole("button", { name: "Retry" }).click();
    await expect(appsBanner).toHaveCount(0);
    await expect(
      page.getByText("Applications · Stable only · 127.0.0.1:20016"),
    ).toBeVisible();
  } finally {
    await fixture.close();
  }
});

test("Logs LiveUpdateControl pauses polling, supports manual refresh, and avoids live-region pre", async ({
  page,
}) => {
  let logText = "ready on :20017";
  let logRequests = 0;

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
        apps: [makeApp({})],
      });
      return true;
    }
    if (path === "environments/prod/apps/api/logs") {
      logRequests += 1;
      sendJson(res, 200, { text: logText });
      return true;
    }
    return false;
  });

  try {
    await page.goto(`${fixture.url}environments/prod`);
    await page.getByRole("button", { name: "View logs" }).click();

    const logOutput = page.locator("pre.output");
    await expect(logOutput).toHaveText("ready on :20017");
    await expect(logOutput).toHaveAttribute("role", "region");
    await expect(logOutput).not.toHaveAttribute("aria-live");

    const liveControl = page.locator(".live-updates");
    const pauseButton = liveControl.getByRole("button", {
      name: "Pause updates",
    });
    const refreshButton = liveControl.getByRole("button", { name: "Refresh" });
    await expect(pauseButton).toHaveAttribute("aria-pressed", "false");
    await expect(liveControl.locator(".live-status")).toContainText("Live");
    await expect(liveControl.locator(".live-status")).toContainText("Updated ");

    await pauseButton.click();
    await expect(pauseButton).toHaveAttribute("aria-pressed", "true");
    await expect(liveControl.locator(".live-status")).toContainText("Paused");

    const countWhenPaused = logRequests;
    await page.waitForTimeout(3500);
    expect(logRequests).toBe(countWhenPaused);

    logText = "ready on :20017\naccepted request /health";
    await refreshButton.click();
    await expect(logOutput).toContainText("accepted request /health");
    expect(logRequests).toBeGreaterThan(countWhenPaused);

    await pauseButton.click();
    await expect(pauseButton).toHaveAttribute("aria-pressed", "false");
    await expect(liveControl.locator(".live-status")).toContainText("Live");
  } finally {
    await fixture.close();
  }
});

test("Fleet spoke cards show Checking status while overview fetches and Status unavailable on failure", async ({
  page,
}) => {
  let overviewMode: "fail" | "ok" = "fail";
  let releaseOverview = () => {};
  let overviewGate = new Promise<void>((r) => {
    releaseOverview = r;
  });

  const fixture = await startFixtureServer(async (path, _req, res) => {
    if (path === "fleet/spokes") {
      sendJson(res, 200, [
        {
          key: "edge-1",
          name: "Edge One",
          url: "https://edge-1.example.test:20000",
          allowHttp: false,
          hasCredential: true,
          caPem: "",
        },
      ]);
      return true;
    }
    if (path === "fleet/links") {
      sendJson(res, 200, []);
      return true;
    }
    if (path === "fleet/overview") {
      await overviewGate;
      if (overviewMode === "fail") {
        sendJson(res, 502, { message: "Overview check failed." });
        return true;
      }
      sendJson(res, 200, [
        {
          key: "edge-1",
          name: "Edge One",
          url: "https://edge-1.example.test:20000",
          online: true,
          status: {
            version: "0.7.4",
            health: "ready",
            applications: 2,
            running: 2,
            unhealthy: 0,
            environments: 1,
            incidents: 0,
          },
        },
      ]);
      return true;
    }
    return false;
  });

  try {
    await page.goto(`${fixture.url}fleet`);
    const spokeCard = page.locator("div.release", { hasText: "Edge One" });
    await expect(spokeCard).toBeVisible();
    await expect(spokeCard.getByText("Checking status…")).toBeVisible();
    await expect(spokeCard.getByText("Status not checked yet")).toHaveCount(0);

    releaseOverview();
    const unavailable = spokeCard.locator("span.error", {
      hasText: "Status unavailable",
    });
    await expect(unavailable).toBeVisible();

    overviewMode = "ok";
    overviewGate = new Promise<void>((r) => {
      releaseOverview = r;
    });
    await page.getByRole("button", { name: "Refresh status" }).click();
    await expect(spokeCard.getByText("Checking status…")).toBeVisible();

    releaseOverview();
    await expect(
      spokeCard.locator("span.healthy", {
        hasText:
          "Online · version 0.7.4 · ready · 2 apps (2 running, 0 unhealthy) · 1 environments · 0 open incidents",
      }),
    ).toBeVisible();
  } finally {
    releaseOverview();
    await fixture.close();
  }
});

test("Fleet overview initial failure shows section QueryErrorBanner with Retry alongside Status unavailable", async ({
  page,
}) => {
  let overviewFail: string | null = "Initial overview failed.";

  const fixture = await startFixtureServer(async (path, _req, res) => {
    if (path === "fleet/spokes") {
      sendJson(res, 200, [
        {
          key: "edge-1",
          name: "Edge One",
          url: "https://edge-1.example.test:20000",
          allowHttp: false,
          hasCredential: true,
          caPem: "",
        },
      ]);
      return true;
    }
    if (path === "fleet/links") {
      sendJson(res, 200, []);
      return true;
    }
    if (path === "fleet/overview") {
      if (overviewFail) {
        sendJson(res, 502, { message: overviewFail });
        return true;
      }
      sendJson(res, 200, [
        {
          key: "edge-1",
          name: "Edge One",
          url: "https://edge-1.example.test:20000",
          online: true,
          status: {
            version: "0.7.4",
            health: "ready",
            applications: 2,
            running: 2,
            unhealthy: 0,
            environments: 1,
            incidents: 0,
          },
        },
      ]);
      return true;
    }
    return false;
  });

  try {
    await page.goto(`${fixture.url}fleet`);
    const linkedSection = page
      .locator("section.site")
      .filter({ has: page.getByRole("heading", { name: "Linked launchers" }) });
    const overviewBanner = linkedSection.locator(
      ".error.query-error[role='alert']",
    );
    const spokeCard = linkedSection.locator("div.release", {
      hasText: "Edge One",
    });

    await expect(spokeCard.locator("span.error")).toHaveText(
      "Status unavailable",
    );
    await expect(overviewBanner).toBeVisible();
    await expect(overviewBanner).toContainText("Initial overview failed.");
    await expect(overviewBanner).not.toContainText(
      "Displayed data may be stale.",
    );

    overviewFail = null;
    await overviewBanner.getByRole("button", { name: "Retry" }).click();
    await expect(overviewBanner).toHaveCount(0);
    await expect(
      spokeCard.locator("span.healthy", {
        hasText:
          "Online · version 0.7.4 · ready · 2 apps (2 running, 0 unhealthy) · 1 environments · 0 open incidents",
      }),
    ).toBeVisible();
  } finally {
    await fixture.close();
  }
});

test("Fleet overview poll failure shows stale QueryErrorBanner, downgrades spoke cards to warning, and preserves mutation Feedback", async ({
  page,
}) => {
  let overviewFail: string | null = null;
  let releaseOverviewRetry = () => {};
  let overviewRetryGate: Promise<void> | null = null;

  const fixture = await startFixtureServer(async (path, req, res) => {
    if (path === "fleet/spokes") {
      sendJson(res, 200, [
        {
          key: "edge-1",
          name: "Edge One",
          url: "https://edge-1.example.test:20000",
          allowHttp: false,
          hasCredential: true,
          caPem: "",
        },
      ]);
      return true;
    }
    if (path === "fleet/links") {
      sendJson(res, 200, []);
      return true;
    }
    if (path === "fleet/overview") {
      if (overviewRetryGate) {
        await overviewRetryGate;
      }
      if (overviewFail) {
        sendJson(res, 502, { message: overviewFail });
        return true;
      }
      sendJson(res, 200, [
        {
          key: "edge-1",
          name: "Edge One",
          url: "https://edge-1.example.test:20000",
          online: true,
          status: {
            version: "0.7.4",
            health: "ready",
            applications: 2,
            running: 2,
            unhealthy: 0,
            environments: 1,
            incidents: 0,
          },
        },
      ]);
      return true;
    }
    if (path === "fleet/spokes/remove" && req.method === "POST") {
      sendJson(res, 502, { message: "Spoke removal failed." });
      return true;
    }
    return false;
  });

  try {
    await page.goto(`${fixture.url}fleet`);
    const linkedSection = page
      .locator("section.site")
      .filter({ has: page.getByRole("heading", { name: "Linked launchers" }) });
    const overviewBanner = linkedSection.locator(
      ".error.query-error[role='alert']",
    );
    const spokeCard = linkedSection.locator("div.release", {
      hasText: "Edge One",
    });

    // 1. Initial healthy load.
    await expect(
      spokeCard.locator("span.healthy", {
        hasText:
          "Online · version 0.7.4 · ready · 2 apps (2 running, 0 unhealthy) · 1 environments · 0 open incidents",
      }),
    ).toBeVisible();
    await expect(overviewBanner).toHaveCount(0);

    // 2. Subsequent poll failure renders stale QueryErrorBanner and downgrades healthy card to warning.
    overviewFail = "Overview poll timed out.";
    await linkedSection.getByRole("button", { name: "Refresh status" }).click();

    await expect(overviewBanner).toBeVisible();
    await expect(overviewBanner).toContainText("Refresh failed");
    await expect(overviewBanner).toContainText("Overview poll timed out.");
    await expect(overviewBanner).toContainText("Displayed data may be stale.");
    await expect(overviewBanner).toContainText("Last updated ");

    await expect(spokeCard.locator("span.healthy")).toHaveCount(0);
    await expect(
      spokeCard.locator("span.warning", {
        hasText:
          "Stale · Online · version 0.7.4 · ready · 2 apps (2 running, 0 unhealthy) · 1 environments · 0 open incidents",
      }),
    ).toBeVisible();

    // 3. Mutation error stays visible in page-level Feedback alongside the overview poll banner.
    await spokeCard.getByRole("button", { name: /^Remove/ }).click();
    const dialog = page.getByRole("dialog", { name: "Remove linked launcher" });
    await expect(dialog).toBeVisible();
    await dialog.getByRole("button", { name: "Remove launcher" }).click();

    const pageFeedback = page.locator(
      "#main-content p.error[role='alert']:not(dialog p)",
    );
    await expect(pageFeedback).toBeVisible();
    await expect(pageFeedback).toHaveText("Spoke removal failed.");
    // Both alerts are active at the same time (overview.error does not mask remove.error).
    await expect(overviewBanner).toBeVisible();
    await expect(overviewBanner).toContainText("Overview poll timed out.");

    await dialog.getByRole("button", { name: "Cancel" }).click();
    await expect(dialog).toBeHidden();

    // 4. Retry button disables while in flight and restores healthy spoke card on success.
    overviewFail = null;
    overviewRetryGate = new Promise<void>((resolve) => {
      releaseOverviewRetry = resolve;
    });
    const retryButton = overviewBanner.getByRole("button", { name: "Retry" });
    await retryButton.click();
    await expect(
      overviewBanner.getByRole("button", { name: "Retrying…" }),
    ).toBeDisabled();

    releaseOverviewRetry();
    overviewRetryGate = null;
    await expect(overviewBanner).toHaveCount(0);
    await expect(spokeCard.locator("span.warning")).toHaveCount(0);
    await expect(
      spokeCard.locator("span.healthy", {
        hasText:
          "Online · version 0.7.4 · ready · 2 apps (2 running, 0 unhealthy) · 1 environments · 0 open incidents",
      }),
    ).toBeVisible();
  } finally {
    releaseOverviewRetry();
    await fixture.close();
  }
});
