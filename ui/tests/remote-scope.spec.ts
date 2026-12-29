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
      server.closeAllConnections();
      await new Promise<void>((r) => server.close(() => r()));
    },
  };
}

test("SecOps live and blocklist filters follow route scope changes", async ({
  page,
}) => {
  const scopedOverview = {
    ...overview,
    environments: [
      {
        key: "alpha",
        name: "Alpha",
        port: 20016,
        paused: false,
        stableOnly: false,
        apps: [{ key: "one", status: "Running" }],
      },
      {
        key: "beta",
        name: "Beta",
        port: 20032,
        paused: false,
        stableOnly: false,
        apps: [{ key: "two", status: "Running" }],
      },
    ],
  };
  const fixture = await startFixtureServer((path, _req, res) => {
    if (path === "overview") {
      sendJson(res, 200, scopedOverview);
      return true;
    }
    if (path === "traffic/acknowledgments" || path === "traffic/bans") {
      sendJson(res, 200, []);
      return true;
    }
    return false;
  });
  try {
    await page.goto(`${fixture.baseUrl}/secops/live?scope=alpha/one`);
    const live = page.locator(".security-stream");
    await expect(live.getByLabel("Environment")).toHaveValue("alpha");
    await expect(live.getByLabel("Application")).toHaveValue("one");
    await page.evaluate(() => {
      history.pushState(
        null,
        "",
        "/neosco-launcher/secops/live?scope=beta/two",
      );
      dispatchEvent(new PopStateEvent("popstate"));
    });
    await expect(live.getByLabel("Environment")).toHaveValue("beta");
    await expect(live.getByLabel("Application")).toHaveValue("two");

    await page.goto(`${fixture.baseUrl}/secops/bans?scope=alpha/one`);
    await expect(page.getByLabel("Filter environment")).toHaveValue("alpha");
    await expect(page.getByLabel("Filter application")).toHaveValue("one");
    await page.evaluate(() => {
      history.pushState(
        null,
        "",
        "/neosco-launcher/secops/bans?scope=beta/two",
      );
      dispatchEvent(new PopStateEvent("popstate"));
    });
    await expect(page.getByLabel("Filter environment")).toHaveValue("beta");
    await expect(page.getByLabel("Filter application")).toHaveValue("two");
  } finally {
    await fixture.close();
  }
});

test("network list clears validation after a modal form reset", async ({
  page,
}) => {
  const fixture = await startFixtureServer();
  try {
    await page.goto(`${fixture.baseUrl}/fleet`);
    const trigger = page.getByRole("button", { name: "New link credential" });
    await trigger.click();
    const dialog = page.getByRole("dialog", { name: "New link credential" });
    const addresses = dialog.getByLabel(/Allowed hub addresses/);
    await addresses.fill("not-an-ip");
    await expect(dialog.getByText("Check entry 1.")).toBeVisible();
    await expect(addresses).toHaveAttribute("aria-invalid", "true");
    await dialog.getByRole("button", { name: "Close" }).click();
    await expect(dialog).toBeHidden();
    await trigger.click();
    await expect(dialog).toBeVisible();
    await expect(addresses).toHaveValue("");
    await expect(dialog.getByText("Check entry 1.")).toHaveCount(0);
    await expect(addresses).not.toHaveAttribute("aria-invalid");
    await expect(dialog.locator("textarea:invalid")).toHaveCount(0);
  } finally {
    await fixture.close();
  }
});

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

    await expect(page.locator(".remote-banner")).toHaveCount(0);
    await expect(page.locator(".hub-only-banner")).toContainText("edge-eu-1");
    await expect(page.getByLabel("Active launcher")).toHaveValue("edge-eu-1");

    await page.getByRole("button", { name: "Remove" }).click();
    const dialog = page.getByRole("dialog", { name: "Remove linked launcher" });
    await expect(dialog).toBeVisible();
    await expect(dialog).toContainText("return to Local launcher");

    await dialog.getByRole("button", { name: "Remove launcher" }).click();

    await expect(page).toHaveURL(/\/neosco-launcher\/fleet$/);
    await expect(page.locator(".remote-banner")).toHaveCount(0);
    await expect(page.getByLabel("Active launcher")).toHaveCount(0);
    await expect(page.locator(".breadcrumbs")).toContainText("Local hub");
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

test("remote Users allows managing a spoke user matching local session.username while local Users preserves You guard", async ({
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
  const remoteUsers = [
    { username: "operator", global: true, roles: {}, disabled: false },
    { username: "alice", global: false, roles: {}, disabled: false },
  ];
  const localUsers = [
    { username: "operator", global: true, roles: {}, disabled: false },
    { username: "bob", global: false, roles: {}, disabled: false },
  ];
  let savedPayload: Record<string, unknown> | null = null;

  const fixture = await startFixtureServer(async (path, req, res) => {
    if (path === "fleet/spokes") {
      sendJson(res, 200, spokes);
      return true;
    }
    if (path === "fleet/proxy/edge-eu-1/users") {
      if (req.method === "POST") {
        savedPayload = JSON.parse(await readBody(req)) as Record<
          string,
          unknown
        >;
        sendJson(res, 200, {});
        return true;
      }
      sendJson(res, 200, remoteUsers);
      return true;
    }
    if (path === "users") {
      sendJson(res, 200, localUsers);
      return true;
    }
    return false;
  });

  try {
    await page.goto(`${fixture.baseUrl}/users?launcher=edge-eu-1`);

    const remoteOperatorRow = page
      .locator(".rows .env")
      .filter({ has: page.getByRole("heading", { name: "operator" }) });
    await expect(remoteOperatorRow).toBeVisible();
    await expect(remoteOperatorRow.locator(".ml-auto")).not.toHaveText("You");

    const manageButton = remoteOperatorRow.getByRole("button", {
      name: /^Manage/,
    });
    await expect(manageButton).toBeVisible();
    await manageButton.click();

    const dialog = page.getByRole("dialog", { name: "operator", exact: true });
    await expect(dialog).toBeVisible();
    await expect(dialog).toContainText("Target: edge-eu-1");
    await dialog.getByLabel("Disable this account").check();
    await dialog.getByRole("button", { name: "Save access" }).click();
    const confirmDisable = page.getByRole("dialog", {
      name: "Disable operator?",
    });
    await expect(confirmDisable).toBeVisible();
    await expect(confirmDisable).toContainText("Target: edge-eu-1");
    await confirmDisable
      .getByRole("checkbox", {
        name: "I understand this user will be signed out of all active sessions",
      })
      .check();
    await confirmDisable
      .getByRole("button", { name: "Disable account" })
      .click();
    await expect(confirmDisable).toBeHidden();
    await expect(dialog).toBeHidden();

    expect(savedPayload).toMatchObject({
      username: "operator",
      create: false,
      disabled: true,
    });

    // Switch back to Local launcher and confirm local self-edit guard remains active.
    await page.getByLabel("Active launcher").selectOption("");
    await page.getByRole("button", { name: "Users" }).click();

    const localOperatorRow = page
      .locator(".rows .env")
      .filter({ has: page.getByRole("heading", { name: "operator" }) });
    await expect(localOperatorRow).toBeVisible();
    await expect(localOperatorRow.locator(".ml-auto")).toHaveText("You");
    await expect(
      localOperatorRow.getByRole("button", { name: /^Manage/ }),
    ).toHaveCount(0);

    const localBobRow = page
      .locator(".rows .env")
      .filter({ has: page.getByRole("heading", { name: "bob" }) });
    await expect(
      localBobRow.getByRole("button", { name: /^Manage/ }),
    ).toBeVisible();
  } finally {
    await fixture.close();
  }
});

test("remote Updates header suppresses local session.version while pending or failed and shows spoke version once loaded", async ({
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
  let releasePendingUpdates: () => void = () => {};
  let pendingUpdatesStarted = false;
  const pendingLocalResolvers: Array<() => void> = [];
  let closing = false;
  let remoteUpdatesCalls = 0;

  const fixture = await startFixtureServer(async (path, _req, res) => {
    if (path === "fleet/spokes") {
      sendJson(res, 200, spokes);
      return true;
    }
    if (path === "fleet/proxy/edge-eu-1/overview") {
      sendJson(res, 200, { ...overview, version: "0.9.1+spoke" });
      return true;
    }
    if (path === "fleet/proxy/edge-eu-1/updates") {
      remoteUpdatesCalls++;
      if (remoteUpdatesCalls === 1) {
        await new Promise<void>((resolve) => {
          releasePendingUpdates = resolve;
          pendingUpdatesStarted = true;
        });
        sendJson(res, 502, { message: "Remote updates unavailable." });
        return true;
      }
      sendJson(res, 200, {
        current: "0.9.1+spoke",
        url: "https://github.com/NEOSCO-ORG/neosco-launcher/releases/latest/download/update.json",
        intervalHours: 24,
        keyConfigured: false,
        desktopManaged: false,
        packageManaged: false,
        serviceManager: "",
      });
      return true;
    }
    if (path === "updates") {
      if (!closing) {
        await new Promise<void>((resolve) => {
          pendingLocalResolvers.push(resolve);
        });
      }
      sendJson(res, 502, { message: "Cancelled." });
      return true;
    }
    return false;
  });

  try {
    await page.goto(`${fixture.baseUrl}/installation?launcher=edge-eu-1`);

    const updatesSection = page
      .locator("section.site")
      .filter({ has: page.locator("#launcher-updates") });
    const headerVersion = updatesSection.locator(".titlebar strong");

    await expect(headerVersion).toHaveText("Loading version…");
    await expect(headerVersion).not.toContainText(session.version);

    // Let the first proxied updates request fail and verify unavailable state.
    await expect.poll(() => pendingUpdatesStarted).toBe(true);
    releasePendingUpdates();

    await expect(headerVersion).toHaveText("Version unavailable");
    await expect(headerVersion).not.toContainText(session.version);

    // Retry and verify the remote spoke version renders once loaded.
    await updatesSection.getByRole("button", { name: "Retry" }).click();
    await expect(headerVersion).toHaveText("Version 0.9.1+spoke");

    // Local launcher still falls back to session.version while pending.
    await page.getByLabel("Active launcher").selectOption("");
    await expect(headerVersion).toHaveText(`Version ${session.version}`);
  } finally {
    closing = true;
    releasePendingUpdates();
    for (const resolve of pendingLocalResolvers) resolve();
    await fixture.close();
  }
});

test("header switcher shows retryable degraded state when fleet/spokes fails on local and remote launchers", async ({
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
  let failSpokes = true;
  let spokeCalls = 0;

  const fixture = await startFixtureServer((path, _req, res) => {
    if (path === "fleet/spokes") {
      spokeCalls++;
      if (failSpokes) {
        sendJson(res, 502, { message: "Fleet directory unavailable." });
        return true;
      }
      sendJson(res, 200, spokes);
      return true;
    }
    return false;
  });

  try {
    // 1. Local launcher: fleet/spokes fails -> degraded indicator with Retry restores dropdown.
    await page.goto(`${fixture.baseUrl}/environments`);

    const degraded = page.locator(".launcher-switch-error");
    await expect(degraded).toBeVisible();
    await expect(degraded).toHaveAttribute("role", "status");
    await expect(degraded).toContainText("Launchers unavailable");
    await expect(page.getByLabel("Active launcher")).toHaveCount(0);

    failSpokes = false;
    const callsBeforeRetry = spokeCalls;
    await degraded.getByRole("button", { name: "Retry" }).click();
    await expect.poll(() => spokeCalls).toBeGreaterThan(callsBeforeRetry);

    await expect(degraded).toHaveCount(0);
    const switcher = page.getByLabel("Active launcher");
    await expect(switcher).toBeVisible();
    await expect(switcher.locator('option[value="edge-eu-1"]')).toHaveText(
      "edge-eu-1",
    );

    // 2. Remote launcher: fleet/spokes fails -> Active launcher remains usable alongside Retry.
    failSpokes = true;
    await page.goto(`${fixture.baseUrl}/environments?launcher=edge-eu-1`);

    await expect(switcher).toBeVisible();
    await expect(switcher).toHaveValue("edge-eu-1");
    await expect(switcher.locator('option[value=""]')).toHaveText(
      "Local launcher",
    );
    await expect(degraded).toBeVisible();
    await expect(degraded).toContainText("Spoke list unavailable");
    await expect(degraded.getByRole("button", { name: "Retry" })).toBeVisible();

    await switcher.selectOption("");
    await expect(page).toHaveURL(/\/neosco-launcher\/environments$/);
    await expect(page.locator(".remote-banner")).toHaveCount(0);
  } finally {
    await fixture.close();
  }
});

test("remote HostService and desktop-managed Updates scope hints to spoke label while local mode preserves existing copy", async ({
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
  let remoteMode: "user" | "service" = "user";

  const makeService = (mode: "user" | "service") => ({
    mode,
    manager: mode === "service" ? "systemd" : "",
    serviceName: "neosco-launcher",
    executable: "/usr/local/bin/neosco-launcher",
    dataDir: "/var/lib/neosco-launcher",
    desktopManaged: true,
    startup: { restore: 1, always: 0, manual: 0 },
    installCommand: "sudo neosco-launcher service install",
    applicationCount: 0,
  });

  const makeUpdates = (current: string) => ({
    current,
    url: "https://github.com/NEOSCO-ORG/neosco-launcher/releases/latest/download/update.json",
    intervalHours: 24,
    keyConfigured: true,
    desktopManaged: true,
    packageManaged: false,
    serviceManager: "systemd",
  });

  const fixture = await startFixtureServer((path, _req, res) => {
    if (path === "fleet/spokes") {
      sendJson(res, 200, spokes);
      return true;
    }
    if (path === "fleet/proxy/edge-eu-1/service") {
      sendJson(res, 200, makeService(remoteMode));
      return true;
    }
    if (path === "service") {
      sendJson(res, 200, makeService("user"));
      return true;
    }
    if (path === "fleet/proxy/edge-eu-1/updates") {
      sendJson(res, 200, makeUpdates("0.9.1+spoke"));
      return true;
    }
    if (path === "updates") {
      sendJson(res, 200, makeUpdates(session.version));
      return true;
    }
    return false;
  });

  try {
    await page.goto(`${fixture.baseUrl}/installation?launcher=edge-eu-1`);

    const hostSection = page
      .locator("section.site")
      .filter({ has: page.locator("#service") });
    const updatesSection = page
      .locator("section.site")
      .filter({ has: page.locator("#launcher-updates") });

    // Remote user-mode desktopManaged hint names edge-eu-1 and does not point to local desktop status window.
    await expect(hostSection).toContainText(
      "Install or manage the desktop host service directly on edge-eu-1.",
    );
    await expect(hostSection).not.toContainText("desktop status window");

    // Remote desktopManaged Updates hint names edge-eu-1 for both desktop app and service manager restart.
    await expect(updatesSection).toContainText(
      "The engine on edge-eu-1 is part of that host's desktop app. Install the complete desktop package on edge-eu-1 to update both together. Stop the host service on edge-eu-1 before replacing the app and start it again before reopening.",
    );

    // Remote service-mode desktopManaged hint also scopes to edge-eu-1.
    remoteMode = "service";
    await page.reload();
    await expect(hostSection).toContainText(
      "Closing the desktop app on edge-eu-1 or stopping applications leaves its host service and ports running.",
    );

    // Switch back to Local launcher and confirm local copy is unchanged.
    await page.getByLabel("Active launcher").selectOption("");
    await expect(hostSection).toContainText(
      "You can install the host service from the desktop status window.",
    );
    await expect(updatesSection).toContainText(
      "This engine is part of the desktop app. Install the complete desktop package to update both together. Stop the host service before replacing the app and start it again before reopening.",
    );
  } finally {
    await fixture.close();
  }
});

test("remote LiveTraffic scopes intro copy and degraded connection banners to spoke label while local mode keeps existing copy", async ({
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
  let trafficStreamMode: "fail" | "unauthorized" = "fail";
  let remoteTrafficStreamCalls = 0;

  const fixture = await startFixtureServer((path, _req, res) => {
    if (path === "fleet/spokes") {
      sendJson(res, 200, spokes);
      return true;
    }
    if (
      path === "traffic/acknowledgments" ||
      path === "fleet/proxy/edge-eu-1/traffic/acknowledgments"
    ) {
      sendJson(res, 200, []);
      return true;
    }
    if (path === "fleet/proxy/edge-eu-1/traffic/events") {
      remoteTrafficStreamCalls++;
      if (trafficStreamMode === "fail") {
        res.writeHead(502);
        res.end("upstream unavailable");
        return true;
      }
      res.writeHead(401);
      res.end("unauthorized");
      return true;
    }
    if (path === "traffic/events") {
      res.writeHead(502);
      res.end("local stream unavailable");
      return true;
    }
    return false;
  });

  try {
    await page.goto(`${fixture.baseUrl}/secops/live?launcher=edge-eu-1`);

    const liveSection = page.locator("section.site").filter({
      has: page.getByRole("heading", { name: "Live traffic" }),
    });
    await expect(liveSection).toContainText(
      "Admission decisions from the last 2,000 requests on edge-eu-1.",
    );
    await expect(liveSection).not.toContainText("on this launcher");

    const liveBanner = liveSection.locator(".connection-banner");
    await expect(liveBanner).toBeVisible();
    await expect(liveBanner).toContainText("Reconnecting");
    await expect(liveBanner).toContainText("edge-eu-1 · ");
    await expect(liveBanner).not.toContainText("Local launcher");

    // Offline state should also prefix with edge-eu-1.
    await page.evaluate(() => window.dispatchEvent(new Event("offline")));
    await expect(liveBanner).toContainText("Offline");
    await expect(liveBanner).toContainText(
      "edge-eu-1 · Live traffic stream is offline.",
    );
    await expect(liveBanner).not.toContainText("Local launcher");

    // Unauthorized state should also prefix with edge-eu-1.
    trafficStreamMode = "unauthorized";
    const beforeUnauthorized = remoteTrafficStreamCalls;
    await liveBanner.getByRole("button", { name: "Reconnect" }).click();
    await expect
      .poll(() => remoteTrafficStreamCalls)
      .toBeGreaterThan(beforeUnauthorized);
    await expect(liveBanner).toContainText("Session expired");
    await expect(liveBanner).toContainText(
      "edge-eu-1 · Sign in again or retry to restore live traffic updates.",
    );
    await expect(liveBanner).not.toContainText("Local launcher");

    // Switch back to Local launcher and confirm local intro copy and Local launcher banner prefix.
    await page.evaluate(() => window.dispatchEvent(new Event("online")));
    await page.getByLabel("Active launcher").selectOption("");
    await expect(liveSection).toContainText(
      "Admission decisions from the last 2,000 requests on this launcher.",
    );
    await expect(liveBanner).toBeVisible();
    await expect(liveBanner).toContainText("Local launcher · ");
  } finally {
    await fixture.close();
  }
});

test("offline remote launcher keeps Fleet and Security reachable while gating Environments behind overview", async ({
  page,
}) => {
  let spokes = [
    {
      key: "edge-eu-1",
      name: "Edge EU",
      url: "https://edge-eu-1.example.test:9443",
      allowHttp: false,
      hasCredential: true,
      created: 1700000000,
      updated: 1700000000,
    },
  ];
  let remoteOverviewCalls = 0;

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
          online: false,
          error: "dial tcp: connection refused",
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
    if (path === "fleet/proxy/edge-eu-1/overview") {
      remoteOverviewCalls++;
      sendJson(res, 502, { message: "Remote launcher is offline." });
      return true;
    }
    if (path === "fleet/proxy/edge-eu-1/access/allowlist") {
      sendJson(res, 502, { message: "Remote allowlist unavailable." });
      return true;
    }
    if (path === "fleet/proxy/edge-eu-1/events") {
      res.writeHead(502);
      res.end("upstream unavailable");
      return true;
    }
    return false;
  });

  try {
    // 1. Launcher-scoped Environments still shows the full-panel unavailable StateView.
    await page.goto(`${fixture.baseUrl}/environments?launcher=edge-eu-1`);
    await expect(
      page.getByRole("heading", { name: "Edge EU unavailable" }),
    ).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Retry connection" }),
    ).toBeVisible();
    await expect(
      page.locator("main").getByRole("button", {
        name: "Return to local launcher",
      }),
    ).toHaveCount(2);
    await expect(page).toHaveTitle("Edge EU unavailable - Neosco Launcher");
    const overviewCallsAfterEnvs = remoteOverviewCalls;
    expect(overviewCallsAfterEnvs).toBeGreaterThan(0);

    // 2. Clicking Fleet from the unavailable view renders Fleet immediately with hub actions.
    await page.getByRole("button", { name: "Fleet", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "Fleet and linked launchers" }),
    ).toBeVisible();
    await expect(page.locator(".hub-only-banner")).toContainText(
      "Local hub scope",
    );
    await expect(page.locator(".remote-banner")).toHaveCount(0);
    await expect(page.locator(".hub-only-banner")).toContainText("Edge EU");
    await expect(
      page.getByRole("heading", { name: "Edge EU unavailable" }),
    ).toHaveCount(0);
    await expect(page).toHaveTitle("Fleet - Edge EU - Neosco Launcher");
    await expect(page.locator(".route-announcer")).toHaveText(
      "Fleet - Edge EU",
    );
    expect(remoteOverviewCalls).toBe(overviewCallsAfterEnvs);

    // 3. Navigating directly to Security renders local two-step sign-in and isolates remote allowlist failure.
    await page.goto(`${fixture.baseUrl}/security?launcher=edge-eu-1`);
    await expect(
      page.getByRole("heading", { name: "Two-step sign-in" }),
    ).toBeVisible();
    await expect(page.locator(".hub-only-banner")).toContainText(
      "Mixed target scope",
    );
    await expect(page).toHaveTitle("Security - Edge EU - Neosco Launcher");
    await expect(page.getByLabel("Current password")).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Set up authenticator" }),
    ).toBeVisible();

    const allowlistSection = page.locator("section.site");
    await expect(allowlistSection).toContainText(
      "Remote allowlist unavailable.",
    );
    await expect(
      allowlistSection.getByRole("button", { name: "Retry" }),
    ).toBeVisible();
    expect(remoteOverviewCalls).toBe(overviewCallsAfterEnvs);

    // 4. Navigating directly to Fleet lets the operator remove the offline spoke and return to local.
    await page.goto(`${fixture.baseUrl}/fleet?launcher=edge-eu-1`);
    await expect(
      page.getByRole("heading", { name: "Fleet and linked launchers" }),
    ).toBeVisible();
    await page.getByRole("button", { name: "Remove" }).click();
    const dialog = page.getByRole("dialog", { name: "Remove linked launcher" });
    await expect(dialog).toBeVisible();
    await dialog.getByRole("button", { name: "Remove launcher" }).click();
    await expect(page).toHaveURL(/\/neosco-launcher\/fleet$/);
    await expect(page.locator(".remote-banner")).toHaveCount(0);
    await expect(
      page.getByText("No linked launchers configured."),
    ).toBeVisible();
  } finally {
    await fixture.close();
  }
});

test("unlinked remote launcher opens Fleet directly and preserves permission and invalid-launcher guards", async ({
  page,
}) => {
  let currentSession = { ...session };

  const fixture = await startFixtureServer((path, _req, res) => {
    if (path === "session") {
      sendJson(res, 200, currentSession);
      return true;
    }
    if (path === "fleet/spokes") {
      sendJson(res, 200, []);
      return true;
    }
    if (path === "fleet/proxy/missing-spoke/overview") {
      sendJson(res, 502, { message: "Unknown spoke." });
      return true;
    }
    if (path === "fleet/proxy/missing-spoke/events") {
      res.writeHead(502);
      res.end("upstream unavailable");
      return true;
    }
    return false;
  });

  try {
    // 1. Global admin opening Fleet on an unlinked spoke sees the unlinked selection inside the hub banner.
    await page.goto(`${fixture.baseUrl}/fleet?launcher=missing-spoke`);
    await expect(
      page.getByRole("heading", { name: "Fleet and linked launchers" }),
    ).toBeVisible();
    await expect(page.locator(".hub-only-banner")).toContainText(
      "Unlinked remote launcher",
    );
    await expect(page.locator(".hub-only-banner")).toContainText(
      "Local hub scope",
    );
    await expect(page).toHaveTitle("Fleet - missing-spoke - Neosco Launcher");

    // 2. Invalid launcher parameter on Fleet still shows Launcher link is invalid.
    await page.goto(`${fixture.baseUrl}/fleet?launcher=BAD!`);
    await expect(
      page.getByRole("heading", { name: "Launcher link is invalid" }),
    ).toBeVisible();
    await expect(page).toHaveTitle(
      "Launcher link is invalid - Neosco Launcher",
    );

    // 3. Non-global user opening Fleet on an offline/unlinked remote still sees Destination unavailable.
    currentSession = { ...session, global: false, roles: {} };
    await page.goto(`${fixture.baseUrl}/fleet?launcher=missing-spoke`);
    await expect(
      page.getByRole("heading", { name: "Destination unavailable" }),
    ).toBeVisible();
    await expect(page).toHaveTitle(
      "Destination unavailable - missing-spoke - Neosco Launcher",
    );
  } finally {
    await fixture.close();
  }
});
