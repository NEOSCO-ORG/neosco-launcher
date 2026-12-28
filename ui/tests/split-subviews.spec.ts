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
  username: "admin",
  global: true,
  roles: {},
  csrf: "csrf-token-1",
  setupRequired: false,
  version: "0.7.4+test",
};

const releaseApproval = {
  source: "primary",
  repository: "example/app",
  channel: "stable",
  component: "server",
  variant: "linux-amd64",
  version: "2.0.0",
  sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  commit: "0123456789abcdef",
};

const previousReleaseApproval = {
  ...releaseApproval,
  version: "1.9.0",
  sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  commit: "fedcba9876543210",
};

const sampleApps = [
  {
    key: "api-service",
    displayName: "API Service",
    prefix: "/prod/api-service/",
    kind: "process",
    probe: "http",
    stopSignals: true,
    version: "1.9.0",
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
    pending: true,
    secrets: [],
    fileVariables: [],
    route: {
      port: 0,
      environment: "prod",
      app: "api-service",
      alias: "api-service",
      domain: "",
      canonical: "off",
      default: false,
    },
    desired: {
      kind: "process",
      path: "/usr/bin/node",
      args: ["server.js"],
      probe: "http",
      release: releaseApproval,
    },
    history: [
      {
        id: 2,
        actor: "admin",
        installed: "2026-01-02 10:00:00",
        release: releaseApproval,
      },
      {
        id: 1,
        actor: "admin",
        installed: "2026-01-01 10:00:00",
        release: previousReleaseApproval,
      },
    ],
  },
];

function sendJson(res: ServerResponse, status: number, body: unknown) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}

async function startFixtureServer(options?: {
  databases?: Array<{ key: string; engine: string; database?: string }>;
}) {
  const openStreams = new Set<ServerResponse>();
  const databases = options?.databases ?? [];
  const requestedAssets: string[] = [];
  let appsRequests = 0;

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
            key: "api-service",
            displayName: "API Service",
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
          apps: sampleApps,
        });
      }
      if (apiPath === "environments/prod/databases") {
        return sendJson(res, 200, databases);
      }
      if (apiPath.endsWith("/backups")) {
        return sendJson(res, 200, []);
      }
      if (apiPath.startsWith("environments/prod/databases/")) {
        return sendJson(res, 200, {
          enabled: false,
          intervalHours: 24,
          retention: 7,
        });
      }
      if (apiPath === "environments/prod/sources") {
        return sendJson(res, 200, []);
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
    if (rel.startsWith("assets/") && rel.endsWith(".js")) {
      requestedAssets.push(rel.slice("assets/".length));
    }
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
    getRequestedAssets: () => [...requestedAssets],
    getAppsRequests: () => appsRequests,
    close: async () => {
      for (const stream of openStreams) stream.end();
      await new Promise<void>((r) => server.close(() => r()));
    },
  };
}

test("opening /environments/prod loads zero Databases, Sources, Backups, or Deployment chunks until Deployment is clicked", async ({
  page,
}) => {
  const fixture = await startFixtureServer();
  try {
    await page.goto(`${fixture.baseUrl}/environments/prod`);
    await expect(
      page.getByRole("heading", { name: "Production", exact: true }),
    ).toBeVisible();
    await expect(page.locator("article.site")).toHaveCount(1);

    const initialAssets = fixture.getRequestedAssets();
    expect(initialAssets.some((f) => f.startsWith("Applications-"))).toBe(true);
    expect(initialAssets.some((f) => f.startsWith("Databases-"))).toBe(false);
    expect(initialAssets.some((f) => f.startsWith("Sources-"))).toBe(false);
    expect(initialAssets.some((f) => f.startsWith("Backups-"))).toBe(false);
    expect(initialAssets.some((f) => f.startsWith("Deployment-"))).toBe(false);

    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({
        path: "/tmp/split-subviews-applications.png",
        fullPage: true,
      });
    }

    // Trigger lazy Deployment dialog from the card action button.
    const applyButton = page.getByRole("button", {
      name: /^Apply changes/,
    });
    await expect(applyButton).toBeVisible();
    await applyButton.click();

    const deployDialog = page.getByRole("dialog", { name: "Apply changes" });
    await expect(deployDialog).toBeVisible();
    expect(
      fixture.getRequestedAssets().some((f) => f.startsWith("Deployment-")),
    ).toBe(true);

    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({
        path: "/tmp/split-subviews-deployment-dialog.png",
        fullPage: true,
      });
    }

    // Closing the dialog restores focus to the trigger button.
    await page.keyboard.press("Escape");
    await expect(deployDialog).toBeHidden();
    await expect(applyButton).toBeFocused();
  } finally {
    await fixture.close();
  }
});

test("opening /environments/prod/databases sends zero apps requests and lazy-loads Backups only when profiles exist", async ({
  page,
}) => {
  const emptyFixture = await startFixtureServer({ databases: [] });
  try {
    await page.goto(`${emptyFixture.baseUrl}/environments/prod/databases`);
    await expect(
      page.getByRole("heading", { name: "Databases", exact: true }),
    ).toBeVisible();
    await expect(
      page.getByRole("heading", { name: "No databases connected" }),
    ).toBeVisible();

    expect(emptyFixture.getAppsRequests()).toBe(0);
    const assets = emptyFixture.getRequestedAssets();
    expect(assets.some((f) => f.startsWith("Databases-"))).toBe(true);
    expect(assets.some((f) => f.startsWith("Applications-"))).toBe(false);
    expect(assets.some((f) => f.startsWith("Backups-"))).toBe(false);
    expect(assets.some((f) => f.startsWith("Sources-"))).toBe(false);
  } finally {
    await emptyFixture.close();
  }

  const populatedFixture = await startFixtureServer({
    databases: [{ key: "main-db", engine: "sqlite", database: "/srv/main.db" }],
  });
  try {
    await page.goto(`${populatedFixture.baseUrl}/environments/prod/databases`);
    await expect(
      page.getByRole("heading", { name: "Databases", exact: true }),
    ).toBeVisible();
    await expect(
      page.getByRole("heading", { name: "Backups", exact: true }),
    ).toBeVisible();

    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({
        path: "/tmp/split-subviews-databases.png",
        fullPage: true,
      });
    }

    expect(populatedFixture.getAppsRequests()).toBe(0);
    const assets = populatedFixture.getRequestedAssets();
    expect(assets.some((f) => f.startsWith("Databases-"))).toBe(true);
    expect(assets.some((f) => f.startsWith("Backups-"))).toBe(true);
    expect(assets.some((f) => f.startsWith("Applications-"))).toBe(false);
  } finally {
    await populatedFixture.close();
  }
});

test("opening /environments/prod/sources sends zero apps requests and loads Sources chunk", async ({
  page,
}) => {
  const fixture = await startFixtureServer();
  try {
    await page.goto(`${fixture.baseUrl}/environments/prod/sources`);
    await expect(
      page.getByRole("heading", { name: "Release sources", exact: true }),
    ).toBeVisible();

    expect(fixture.getAppsRequests()).toBe(0);
    const assets = fixture.getRequestedAssets();
    expect(assets.some((f) => f.startsWith("Sources-"))).toBe(true);
    expect(assets.some((f) => f.startsWith("Applications-"))).toBe(false);
    expect(assets.some((f) => f.startsWith("Databases-"))).toBe(false);
  } finally {
    await fixture.close();
  }
});
