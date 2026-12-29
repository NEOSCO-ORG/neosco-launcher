import { expect, test } from "@playwright/test";
import { createServer, type ServerResponse } from "node:http";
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

const sampleApp = {
  key: "svc-1",
  displayName: "Service 1",
  prefix: "/prod/svc-1/",
  kind: "process",
  probe: "http",
  stopSignals: true,
  version: "1.2.3",
  desiredState: "running",
  observedState: "running",
  portReady: true,
  parallel: false,
  running: true,
  stopping: false,
  maintenance: false,
  scheduled: false,
  waiting: false,
  healthy: true,
  pending: false,
  secrets: [],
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
    app: "svc-1",
    alias: "svc-1",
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
    variables: { NODE_ENV: "production" },
  },
};

function sendJson(res: ServerResponse, status: number, body: unknown) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}

async function startFixtureServer() {
  const openStreams = new Set<ServerResponse>();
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
        apps: [
          {
            key: sampleApp.key,
            displayName: sampleApp.displayName,
            status: "running",
          },
        ],
      },
    ],
  };

  const server = createServer(async (req, res) => {
    const url = new URL(req.url || "/", "http://127.0.0.1");
    if (url.pathname.startsWith("/neosco-launcher/api/v1/")) {
      const apiPath = url.pathname.slice("/neosco-launcher/api/v1/".length);
      if (apiPath === "session") return sendJson(res, 200, session);
      if (apiPath === "overview") return sendJson(res, 200, overview);
      if (apiPath === "fleet/spokes") return sendJson(res, 200, []);
      if (apiPath === "rum") return sendJson(res, 200, { enabled: false });
      if (apiPath === "environments/prod/apps") {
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
          apps: [sampleApp],
        });
      }
      if (apiPath === "environments/prod/databases") {
        return sendJson(res, 200, []);
      }
      if (apiPath === "environments/prod/sources") {
        return sendJson(res, 200, [
          {
            name: "primary",
            url: "https://releases.example.invalid",
            preferred: true,
          },
        ]);
      }
      if (apiPath === "environments/prod/sources/primary") {
        return sendJson(res, 200, [
          {
            repository: "sample",
            channels: ["stable"],
          },
        ]);
      }
      if (apiPath === "environments/prod/sources/primary/sample/stable") {
        return sendJson(res, 200, {
          schemaVersion: 1,
          channel: "stable",
          sequence: 1,
          generatedAt: "2026-01-01T00:00:00Z",
          artifacts: [
            {
              kind: "static",
              component: "portal",
              variant: "",
              version: "1.0.0",
              path: "objects/1.0.0.tar.gz",
              size: 1024,
              sha256: "a".repeat(64),
              os: "*",
              arch: "*",
              source: {
                id: "portal",
                ref: "refs/heads/main",
                commit: "b".repeat(40),
              },
              compatibility: { standalone: true, api: "v1" },
            },
          ],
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
    baseUrl: `http://127.0.0.1:${port}/neosco-launcher`,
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

test("appsQuery stops polling on Databases and Sources, ignores SSE invalidation while inactive, supports on-demand Deployment fetch, and resumes on return", async ({
  page,
}) => {
  test.slow();
  const fixture = await startFixtureServer();
  let appsRequests = 0;
  page.on("request", (req) => {
    if (
      req.method() === "GET" &&
      req.url().endsWith("/neosco-launcher/api/v1/environments/prod/apps")
    ) {
      appsRequests += 1;
    }
  });

  try {
    await page.goto(`${fixture.baseUrl}/environments/prod`);
    await expect(
      page.getByRole("heading", { name: "Production", exact: true }),
    ).toBeVisible();
    await expect(page.locator("article.site")).toHaveCount(1);
    await fixture.waitForStream();
    expect(appsRequests).toBeGreaterThanOrEqual(1);

    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({ path: "/tmp/apps-polling-applications.png" });
    }

    // 1. Navigate to Databases: SSE invalidation and >10s interval trigger zero apps fetches.
    await page.getByRole("button", { name: "Databases", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "Databases", exact: true }),
    ).toBeVisible();
    await expect(page.getByText("No databases connected")).toBeVisible();

    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({ path: "/tmp/apps-polling-databases.png" });
    }

    const appsOnDatabases = appsRequests;
    fixture.emitChange(2);
    await page.waitForTimeout(11000);
    expect(appsRequests).toBe(appsOnDatabases);

    // 2. Return to Applications: immediately refetches stale data and resumes 10s polling.
    await page
      .getByRole("button", { name: "Applications", exact: true })
      .click();
    await expect(
      page.getByRole("heading", { name: "Production", exact: true }),
    ).toBeVisible();
    await expect.poll(() => appsRequests).toBe(appsOnDatabases + 1);
    const appsAfterDatabasesReturn = appsRequests;
    await expect
      .poll(() => appsRequests, { timeout: 13000 })
      .toBeGreaterThan(appsAfterDatabasesReturn);

    // 3. Navigate to Release sources: SSE invalidation and >10s interval trigger zero apps fetches.
    await page
      .getByRole("button", { name: "Release sources", exact: true })
      .click();
    await expect(
      page.getByRole("heading", { name: "Release sources", exact: true }),
    ).toBeVisible();

    const appsOnSources = appsRequests;
    fixture.emitChange(3);
    await page.waitForTimeout(11000);
    expect(appsRequests).toBe(appsOnSources);

    // 4. Open Deployment dialog inside Sources: fetches apps once on demand without starting polling.
    await page.getByRole("button", { name: /Browse releases/ }).click();
    await page.getByRole("button", { name: "stable", exact: true }).click();
    const deployButton = page.getByRole("button", {
      name: "Review deployment for portal · 1.0.0 · * · *",
      exact: true,
    });
    await expect(deployButton).toBeVisible();
    expect(appsRequests).toBe(appsOnSources);

    await deployButton.click();
    const deployDialog = page.getByRole("dialog", {
      name: "Review deployment",
    });
    await expect(deployDialog).toBeVisible();
    await expect.poll(() => appsRequests).toBe(appsOnSources + 1);

    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({
        path: "/tmp/apps-polling-sources-deployment.png",
      });
    }

    const appsWithDeploymentOpen = appsRequests;
    await page.waitForTimeout(11000);
    expect(appsRequests).toBe(appsWithDeploymentOpen);

    await page.keyboard.press("Escape");
    await expect(deployDialog).toBeHidden();

    // 5. Return to Applications: immediately refetches stale data and resumes 10s polling.
    await page
      .getByRole("button", { name: "Applications", exact: true })
      .click();
    await expect(
      page.getByRole("heading", { name: "Production", exact: true }),
    ).toBeVisible();
    await expect.poll(() => appsRequests).toBe(appsWithDeploymentOpen + 1);
    const appsAfterSourcesReturn = appsRequests;
    await expect
      .poll(() => appsRequests, { timeout: 13000 })
      .toBeGreaterThan(appsAfterSourcesReturn);
  } finally {
    await fixture.close();
  }
});

test("appsQuery remains enabled and polling on single-application detail view", async ({
  page,
}) => {
  const fixture = await startFixtureServer();
  let appsRequests = 0;
  page.on("request", (req) => {
    if (
      req.method() === "GET" &&
      req.url().endsWith("/neosco-launcher/api/v1/environments/prod/apps")
    ) {
      appsRequests += 1;
    }
  });

  try {
    await page.goto(`${fixture.baseUrl}/environments/prod/apps/svc-1`);
    await expect(
      page.getByRole("heading", { name: "Service 1", exact: true }),
    ).toBeVisible();
    await expect.poll(() => appsRequests).toBeGreaterThanOrEqual(1);
    const appsOnDetail = appsRequests;
    await expect
      .poll(() => appsRequests, { timeout: 13000 })
      .toBeGreaterThan(appsOnDetail);
  } finally {
    await fixture.close();
  }
});
