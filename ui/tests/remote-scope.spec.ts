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
  totp: false,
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
  environments: [],
};

type ApiHandler = (
  path: string,
  req: IncomingMessage,
  res: ServerResponse,
) => Promise<boolean> | boolean;

function sendJson(res: ServerResponse, status: number, body: unknown) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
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
      if (apiPath === "overview" || apiPath.endsWith("/overview")) {
        return sendJson(res, 200, overview);
      }
      if (apiPath === "fleet/spokes") return sendJson(res, 200, []);
      if (apiPath === "fleet/links") return sendJson(res, 200, []);
      if (apiPath === "fleet/overview") return sendJson(res, 200, []);
      if (apiPath === "events" || apiPath.endsWith("/events")) {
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
      return sendJson(res, 502, { message: "Not mocked in test fixture." });
    }
    const rel = url.pathname.replace(/^\/neosco-launcher\/?/, "");
    const file =
      rel.startsWith("assets/") || rel === "favicon.png"
        ? resolve(dist, rel)
        : resolve(dist, "index.html");
    try {
      const data = await readFile(file);
      res.writeHead(200, {
        "Content-Type": mime[extname(file)] || "application/octet-stream",
      });
      res.end(data);
    } catch {
      res.writeHead(404);
      res.end("not found");
    }
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  return {
    baseUrl: `http://127.0.0.1:${port}/neosco-launcher`,
    openStreams,
    close: async () => {
      for (const stream of openStreams) stream.end();
      await new Promise<void>((r) => server.close(() => r()));
    },
  };
}

test("unresolved remote launcher names missing-spoke in connection banner, warns in remote banner, and keeps switcher usable", async ({
  page,
}) => {
  let eventMode: "fail" | "unauthorized" = "fail";
  let eventCalls = 0;

  const fixture = await startFixtureServer((path, _req, res) => {
    if (path === "fleet/spokes") {
      sendJson(res, 200, []);
      return true;
    }
    if (path === "fleet/proxy/missing-spoke/events") {
      eventCalls++;
      if (eventMode === "fail") {
        res.writeHead(502);
        res.end("upstream unavailable");
        return true;
      }
      res.writeHead(401);
      res.end("unauthorized");
      return true;
    }
    return false;
  });

  try {
    await page.goto(`${fixture.baseUrl}/environments?launcher=missing-spoke`);

    const remoteBanner = page.locator(".remote-banner");
    await expect(remoteBanner).toBeVisible();
    await expect(remoteBanner).toContainText("Unlinked remote launcher");
    await expect(remoteBanner).toContainText("missing-spoke");
    await expect(remoteBanner).toContainText("not linked to this hub");

    const switcher = page.getByLabel("Active launcher");
    await expect(switcher).toBeVisible();
    await expect(switcher).toHaveValue("missing-spoke");
    const fallbackOption = switcher.locator('option[value="missing-spoke"]');
    await expect(fallbackOption).toBeDisabled();
    await expect(fallbackOption).toHaveText("missing-spoke (unlinked)");
    await expect(switcher.locator('option[value=""]')).toHaveText(
      "Local launcher",
    );

    const connectionBanner = page.locator(".connection-banner");
    await expect(connectionBanner).toBeVisible();
    await expect(connectionBanner).toContainText("Reconnecting");
    await expect(connectionBanner).toContainText("missing-spoke");
    await expect(connectionBanner).not.toContainText("Local launcher");

    // Offline state should also name missing-spoke instead of Local launcher.
    await page.evaluate(() => window.dispatchEvent(new Event("offline")));
    await expect(connectionBanner).toContainText("Offline");
    await expect(connectionBanner).toContainText("missing-spoke");
    await expect(connectionBanner).not.toContainText("Local launcher");

    // Unauthorized state should also name missing-spoke instead of Local launcher.
    eventMode = "unauthorized";
    const beforeUnauthorized = eventCalls;
    await connectionBanner.getByRole("button", { name: "Reconnect" }).click();
    await expect.poll(() => eventCalls).toBeGreaterThan(beforeUnauthorized);
    await expect(connectionBanner).toContainText("Session expired");
    await expect(connectionBanner).toContainText("missing-spoke");
    await expect(connectionBanner).not.toContainText("Local launcher");

    // Switching back to Local launcher via the header switcher works cleanly.
    await switcher.selectOption("");
    await expect(page).toHaveURL(/\/neosco-launcher\/environments$/);
    await expect(remoteBanner).toHaveCount(0);
    await expect(page.getByLabel("Active launcher")).toHaveCount(0);
  } finally {
    await fixture.close();
  }
});

test("removing the active spoke in Fleet warns in dialog, clears ?launcher=, and keeps switcher consistent when no spokes remain", async ({
  page,
}) => {
  let spokes = [
    {
      key: "edge-eu-1",
      name: "edge-eu-1",
      url: "https://edge-eu-1.example.test:9443",
      allowHttp: false,
      hasCredential: true,
      created: 1700000000,
      updated: 1700000000,
    },
  ];

  const fixture = await startFixtureServer(async (path, req, res) => {
    if (path === "fleet/spokes") {
      sendJson(res, 200, spokes);
      return true;
    }
    if (path === "fleet/overview") {
      sendJson(
        res,
        200,
        spokes.map((s) => ({
          key: s.key,
          name: s.name,
          url: s.url,
          online: true,
          checkedAt: 1700000100,
        })),
      );
      return true;
    }
    if (path === "fleet/spokes/remove" && req.method === "POST") {
      const parsed = JSON.parse(await readBody(req)) as { key: string };
      spokes = spokes.filter((s) => s.key !== parsed.key);
      sendJson(res, 200, {});
      return true;
    }
    return false;
  });

  try {
    await page.goto(`${fixture.baseUrl}/fleet?launcher=edge-eu-1`);

    await expect(page.locator(".remote-banner")).toContainText(
      "Managing edge-eu-1",
    );
    await expect(page.getByLabel("Active launcher")).toHaveValue("edge-eu-1");

    await page.getByRole("button", { name: "Remove" }).click();
    const dialog = page.getByRole("dialog", { name: "Remove linked launcher" });
    await expect(dialog).toBeVisible();
    await expect(dialog).toContainText("return to Local launcher");

    await dialog.getByRole("button", { name: "Remove launcher" }).click();

    await expect(page).toHaveURL(/\/neosco-launcher\/fleet$/);
    await expect(page.locator(".remote-banner")).toHaveCount(0);
    await expect(page.getByLabel("Active launcher")).toHaveCount(0);
    await expect(page.locator(".breadcrumbs")).toContainText("Local launcher");
    await expect(
      page.getByText("No linked launchers configured."),
    ).toBeVisible();
  } finally {
    await fixture.close();
  }
});

test("Security shows local and remote TargetNodeBadge, hub-only banner, and remote lockout recovery copy", async ({
  page,
}) => {
  const spokes = [
    {
      key: "edge-eu-1",
      name: "edge-eu-1",
      url: "https://edge-eu-1.example.test:9443",
      allowHttp: false,
      hasCredential: true,
      created: 1700000000,
      updated: 1700000000,
    },
  ];

  const fixture = await startFixtureServer(async (path, req, res) => {
    if (path === "fleet/spokes") {
      sendJson(res, 200, spokes);
      return true;
    }
    if (path === "fleet/proxy/edge-eu-1/access/allowlist") {
      if (req.method === "POST") {
        sendJson(res, 409, {
          code: "lockout",
          message:
            "This allowlist would block the hub address currently relaying requests.",
        });
        return true;
      }
      sendJson(res, 200, {
        addresses: ["10.24.0.12/32", "192.168.10.0/24", "172.16.4.0/24"],
        currentAddress: "10.24.0.12",
      });
      return true;
    }
    return false;
  });

  try {
    await page.setViewportSize({ width: 1280, height: 1024 });
    await page.goto(`${fixture.baseUrl}/security?launcher=edge-eu-1`);

    await expect(
      page.getByRole("heading", { name: "Two-step sign-in" }),
    ).toBeVisible();

    const hubBanner = page.locator(".hub-only-banner");
    await expect(hubBanner).toBeVisible();
    await expect(hubBanner).toContainText("Mixed target scope");
    await expect(hubBanner).toContainText("edge-eu-1");

    const main = page.locator("#main-content");
    const localBadge = main.locator(
      '.target-node-badge.local-hub[data-target-scope="local"]',
    );
    await expect(localBadge).toBeVisible();
    await expect(localBadge).toContainText("Target: Local hub");

    const remoteBadge = main.locator(
      '.target-node-badge.remote[data-target-scope="remote"]',
    );
    await expect(remoteBadge).toBeVisible();
    await expect(remoteBadge).toContainText("Target: edge-eu-1");

    const allowlistSection = page.locator("section.site");
    await expect(allowlistSection).toContainText(
      "The hub address seen by edge-eu-1 is 10.24.0.12.",
    );
    await expect(allowlistSection).toContainText(
      "neosco-launcher reset-admin-allowlist",
    );
    await expect(allowlistSection).toContainText("directly on edge-eu-1");
    await expect(allowlistSection).not.toContainText("desktop error view");

    // Trigger HTTP 409 lockout confirmation and verify remote-node recovery instructions.
    await allowlistSection
      .getByLabel("Allowed admin addresses")
      .fill("192.168.10.0/24");
    await allowlistSection
      .getByRole("button", { name: "Save allowlist" })
      .click();

    await expect(
      allowlistSection.getByRole("button", { name: "Add hub address" }),
    ).toBeVisible();
    const confirmToggle = allowlistSection.locator("label.toggle");
    await expect(confirmToggle).toBeVisible();
    await expect(confirmToggle).toContainText("edge-eu-1");
    await expect(confirmToggle).toContainText(
      "neosco-launcher reset-admin-allowlist",
    );
    await expect(confirmToggle).toContainText("local recovery on edge-eu-1");
    await expect(confirmToggle).not.toContainText("disconnect my console");
  } finally {
    await fixture.close();
  }
});
