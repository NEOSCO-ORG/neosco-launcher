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

function makeProcessApp(index: number) {
  const key = `svc-${index}`;
  return {
    key,
    displayName: `Service ${index}`,
    prefix: `/prod/${key}/`,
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

async function startFixtureServer(appCount: number) {
  const openStreams = new Set<ServerResponse>();
  const apps = Array.from({ length: appCount }, (_, i) =>
    makeProcessApp(i + 1),
  );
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
        const body = await readJsonBody(req);
        posts.push({ path: apiPath, body });
        return sendJson(res, 200, {});
      }
      if (apiPath === "session") return sendJson(res, 200, session);
      if (apiPath === "overview") return sendJson(res, 200, overview);
      if (apiPath === "fleet/spokes") return sendJson(res, 200, []);
      if (apiPath === "rum") return sendJson(res, 200, { enabled: false });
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
    getRuntimesRequests: () => runtimesRequests,
    getAppsRequests: () => appsRequests,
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
