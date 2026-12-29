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

const defaultSession = {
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
      apps: [{ key: "api", displayName: "API Service", status: "running" }],
    },
  ],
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
      if (apiPath === "session") return sendJson(res, 200, defaultSession);
      if (apiPath === "overview") return sendJson(res, 200, overview);
      if (apiPath === "fleet/spokes") return sendJson(res, 200, []);
      if (apiPath === "fleet/links") return sendJson(res, 200, []);
      if (apiPath === "fleet/overview") return sendJson(res, 200, []);
      if (apiPath === "runtimes") return sendJson(res, 200, []);
      if (apiPath === "logs") return sendJson(res, 200, { lines: [] });
      if (apiPath === "service") {
        return sendJson(res, 200, {
          mode: "user",
          manager: "",
          serviceName: "neosco-launcher",
          executable: "/usr/local/bin/neosco-launcher",
          dataDir: "/var/lib/neosco-launcher",
          desktopManaged: false,
          startup: { restore: 0, always: 0, manual: 0 },
          installCommand: "",
          applicationCount: 0,
        });
      }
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
      if (apiPath === "events") {
        res.writeHead(200, {
          "Content-Type": "text/event-stream",
          "Cache-Control": "no-cache",
          Connection: "keep-alive",
        });
        res.write(": connected\n\n");
        openStreams.add(res);
        req.on("close", () => openStreams.delete(res));
        return;
      }
      if (apiPath === "rum") return sendJson(res, 200, { enabled: false });
      return sendJson(res, 200, []);
    }

    const assetPath = url.pathname.startsWith("/neosco-launcher/assets/")
      ? url.pathname.slice("/neosco-launcher/".length)
      : "index.html";
    const full = resolve(dist, assetPath);
    try {
      const content = await readFile(full);
      res.writeHead(200, {
        "Content-Type": mime[extname(full)] || "application/octet-stream",
      });
      res.end(content);
    } catch {
      const html = await readFile(resolve(dist, "index.html"));
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(html);
    }
  });

  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const address = server.address();
  if (!address || typeof address === "string") {
    throw new Error("Expected TCP address");
  }
  return {
    url: `http://127.0.0.1:${address.port}/neosco-launcher/`,
    openStreams,
    async close() {
      for (const stream of openStreams) {
        stream.end();
      }
      await new Promise<void>((r) => server.close(() => r()));
    },
  };
}

test("LiveTraffic shows alert with Retry on acknowledgments load error and recovers on retry", async ({
  page,
}) => {
  let failAcks = true;
  let ackRequests = 0;

  const fixture = await startFixtureServer((path, req, res) => {
    if (path === "traffic/acknowledgments") {
      ackRequests += 1;
      if (failAcks) {
        sendJson(res, 503, { message: "Acknowledgments store unavailable." });
      } else {
        sendJson(res, 200, []);
      }
      return true;
    }
    if (path === "traffic/events") {
      res.writeHead(200, {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache",
        Connection: "keep-alive",
      });
      res.write(
        `event: snapshot\ndata: ${JSON.stringify({
          counts: { allowed: 1 },
          events: [
            {
              id: 1,
              time: "2026-12-28T10:00:00Z",
              environment: "prod",
              app: "api",
              action: "allowed",
              status: 200,
              method: "GET",
              path: "/health",
              stage: "waf",
            },
          ],
        })}\n\n`,
      );
      fixture.openStreams.add(res);
      req.on("close", () => fixture.openStreams.delete(res));
      return true;
    }
    return false;
  });

  try {
    await page.goto(`${fixture.url}secops/live`);
    const alert = page.locator(".query-error[role='alert']", {
      hasText: "Failed to load acknowledgments",
    });
    await expect(alert).toBeVisible();
    await expect(alert).toContainText("Acknowledgments store unavailable.");
    await expect(page.locator(".traffic-event")).toContainText("HTTP 200");
    await expect(page.locator(".traffic-event time")).toHaveCount(0);

    failAcks = false;
    await alert.getByRole("button", { name: "Retry" }).click();
    await expect(alert).toHaveCount(0);
    expect(ackRequests).toBeGreaterThanOrEqual(2);
  } finally {
    await fixture.close();
  }
});

test("LiveTraffic distinguishes viewer totals-only from empty stream", async ({
  page,
}) => {
  let snapshotCounts: Record<string, number> = { allowed: 12, blocked: 3 };

  const fixture = await startFixtureServer((path, req, res) => {
    if (path === "session") {
      sendJson(res, 200, {
        ...defaultSession,
        username: "viewer-user",
        global: false,
        roles: { prod: "viewer" },
      });
      return true;
    }
    if (path === "traffic/events") {
      res.writeHead(200, {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache",
        Connection: "keep-alive",
      });
      res.write(
        `event: snapshot\ndata: ${JSON.stringify({
          counts: snapshotCounts,
          events: [],
        })}\n\n`,
      );
      fixture.openStreams.add(res);
      req.on("close", () => fixture.openStreams.delete(res));
      return true;
    }
    return false;
  });

  try {
    await page.goto(`${fixture.url}secops/live`);
    await expect(
      page.getByText(/Viewers see aggregate totals only \(15 admission events/),
    ).toBeVisible();
    await expect(
      page.getByText("No admission events recorded yet."),
    ).toHaveCount(0);

    await expect(
      page.getByRole("button", { name: "allowed · 12" }),
    ).toHaveCount(0);
    await expect(page.getByText("allowed · 12", { exact: true })).toBeVisible();
    // When counts are genuinely zero, viewers should still see the empty stream message.
    snapshotCounts = {};
    await page.reload();
    await expect(
      page.getByText("No admission events recorded yet."),
    ).toBeVisible();
  } finally {
    await fixture.close();
  }
});

test("HostService renders OperationOutcome alert with per-application failure rows when stop-all partially fails", async ({
  page,
}) => {
  let stopResponse = {
    stopped: 1,
    failed: 1,
    results: [
      { environment: "prod", app: "api", status: "stopped" },
      { environment: "prod", app: "worker", status: "stop failed" },
    ],
  };

  const fixture = await startFixtureServer((path, req, res) => {
    if (path === "service") {
      sendJson(res, 200, {
        mode: "service",
        manager: "systemd",
        serviceName: "neosco-launcher",
        executable: "/usr/local/bin/neosco-launcher",
        dataDir: "/var/lib/neosco-launcher",
        desktopManaged: false,
        startup: { restore: 1, always: 1, manual: 0 },
        installCommand: "",
        applicationCount: 2,
      });
      return true;
    }
    if (path === "stop-all" && req.method === "POST") {
      sendJson(res, 200, stopResponse);
      return true;
    }
    return false;
  });

  try {
    await page.goto(`${fixture.url}installation`);
    await page.getByRole("button", { name: "Stop all applications" }).click();
    const dialog = page.getByRole("dialog", { name: "Stop all applications" });
    await dialog.getByRole("checkbox").check();
    await dialog.getByRole("button", { name: "Stop all applications" }).click();

    const alert = page.locator(".outcome-summary.error[role='alert']");
    await expect(alert).toBeVisible();
    await expect(alert).toContainText("Stopped 1 application · 1 failed");
    await expect(alert).toContainText("prod/worker");
    await expect(alert).toContainText("stop failed");
    await expect(alert).not.toContainText("prod/api");

    // Full success renders as role="status" without error class.
    stopResponse = {
      stopped: 2,
      failed: 0,
      results: [
        { environment: "prod", app: "api", status: "stopped" },
        { environment: "prod", app: "worker", status: "stopped" },
      ],
    };
    await page.getByRole("button", { name: "Stop all applications" }).click();
    const dialog2 = page.getByRole("dialog", { name: "Stop all applications" });
    await dialog2.getByRole("checkbox").check();
    await dialog2
      .getByRole("button", { name: "Stop all applications" })
      .click();

    const status = page.locator(".outcome-summary[role='status']");
    await expect(status).toBeVisible();
    await expect(status).not.toHaveClass(/\berror\b/);
    await expect(status).toContainText("Stopped 2 applications");
  } finally {
    await fixture.close();
  }
});

test("Updates renders failed and rolled-back statuses with role=alert and error styling", async ({
  page,
}) => {
  let updateState: "failed" | "rolled-back" | "succeeded" = "failed";

  const fixture = await startFixtureServer((path, _req, res) => {
    if (path === "updates") {
      sendJson(res, 200, {
        current: "0.7.4+test",
        url: "https://updates.example.test/releases.json",
        intervalHours: 24,
        keyConfigured: true,
        desktopManaged: false,
        packageManaged: false,
        serviceManager: "",
        status: {
          state: updateState,
          currentVersion: "0.7.4+test",
          targetVersion: "0.7.5",
          previousVersion: "0.7.4+test",
          message:
            updateState === "succeeded"
              ? "Updated successfully."
              : "Self-check failed after restart.",
          updatedAt: 1735380000,
        },
      });
      return true;
    }
    return false;
  });

  try {
    await page.goto(`${fixture.url}installation`);
    const alert = page.locator(".outcome-summary.error[role='alert']", {
      hasText: "Update status · Failed",
    });
    await expect(alert).toBeVisible();
    await expect(alert).toContainText("Self-check failed after restart.");

    updateState = "rolled-back";
    await page.reload();
    const rolledBack = page.locator(".outcome-summary.error[role='alert']", {
      hasText: "Update status · Rolled back",
    });
    await expect(rolledBack).toBeVisible();

    updateState = "succeeded";
    await page.reload();
    const succeeded = page.locator(".outcome-summary[role='status']", {
      hasText: "Update status · Succeeded",
    });
    await expect(succeeded).toBeVisible();
    await expect(succeeded).not.toHaveClass(/\berror\b/);
  } finally {
    await fixture.close();
  }
});

test("Fleet renders per-spoke check errors and bulk-update failures with alert semantics and error styling", async ({
  page,
}) => {
  const fixture = await startFixtureServer((path, req, res) => {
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
        {
          key: "edge-2",
          name: "Edge Two",
          url: "https://edge-2.example.test:20000",
          allowHttp: false,
          hasCredential: true,
          caPem: "",
        },
      ]);
      return true;
    }
    if (path === "fleet/updates/check" && req.method === "POST") {
      sendJson(res, 200, [
        {
          key: "edge-1",
          name: "Edge One",
          result: {
            current: "0.7.4",
            version: "0.7.5",
            sha256: "a".repeat(64),
            available: true,
          },
        },
        {
          key: "edge-2",
          name: "Edge Two",
          result: {
            available: false,
            error: "Relay timeout while contacting spoke",
          },
        },
      ]);
      return true;
    }
    if (path === "fleet/updates/apply" && req.method === "POST") {
      sendJson(res, 200, {
        version: "0.7.5",
        updated: 0,
        failed: 1,
        paused: 0,
        complete: false,
        results: [
          {
            key: "edge-1",
            name: "Edge One",
            status: "failed",
            message: "Checksum verification failed",
          },
        ],
      });
      return true;
    }
    return false;
  });

  try {
    await page.goto(`${fixture.url}fleet`);
    await page.getByRole("button", { name: "Check update metadata" }).click();

    const checkAlert = page.locator(".outcome-summary.error[role='alert']", {
      hasText: "Checked 2 launchers · 1 update available · 1 error",
    });
    await expect(checkAlert).toBeVisible();
    await expect(checkAlert).toContainText("Edge Two");
    await expect(checkAlert).toContainText(
      "Relay timeout while contacting spoke",
    );

    // Deselect edge-2 so only edge-1 (which has 0.7.5) is targeted for bulk update.
    await page.getByRole("checkbox", { name: "Edge Two (edge-2)" }).uncheck();
    await page.getByRole("button", { name: "Review bulk update" }).click();
    const dialog = page.getByRole("dialog", { name: "Bulk launcher update" });
    await dialog.getByRole("checkbox").check();
    await dialog.getByRole("button", { name: "Confirm bulk update" }).click();

    const applyAlert = page.locator(".outcome-summary.error[role='alert']", {
      hasText: "Bulk update paused · updated 0, failed 1, paused 0",
    });
    await expect(applyAlert).toBeVisible();
    await expect(applyAlert).toContainText("Edge One");
    await expect(applyAlert).toContainText("Checksum verification failed");
  } finally {
    await fixture.close();
  }
});

test("Blocklist renders LiveUpdateControl, stale QueryState timestamp, and FilteredEmptyState with Clear filters", async ({
  page,
}) => {
  let banRequests = 0;
  let failBans = false;

  const fixture = await startFixtureServer((path, _req, res) => {
    if (path === "traffic/bans") {
      banRequests += 1;
      if (failBans) {
        sendJson(res, 502, { message: "Temporary bans endpoint failed." });
        return true;
      }
      sendJson(res, 200, [
        {
          id: "ban-1",
          environment: "prod",
          app: "api",
          address: "198.51.100.42",
          expires: Math.floor(Date.now() / 1000) + 1800,
          level: 1,
          source: "auto",
          ruleId: "script-element",
        },
      ]);
      return true;
    }
    return false;
  });

  try {
    await page.goto(`${fixture.url}secops/bans`);
    const banCard = page.locator("article.release", {
      hasText: "198.51.100.42",
    });
    await expect(banCard).toBeVisible();

    const liveControl = page.locator(".live-updates");
    const pauseBtn = liveControl.getByRole("button", {
      name: /^(Pause|Resume) updates$/,
    });
    const refreshBtn = liveControl.getByRole("button", { name: "Refresh" });
    await expect(pauseBtn).toHaveAttribute("aria-pressed", "false");
    await pauseBtn.click();
    await expect(pauseBtn).toHaveAttribute("aria-pressed", "true");
    await expect(liveControl.locator(".live-status")).toContainText("Paused");

    // Manual refresh works even while paused and surfaces stale Last updated timestamp on error.
    const beforeRefresh = banRequests;
    failBans = true;
    await refreshBtn.click();
    const staleError = page.locator(".query-error[role='alert']");
    await expect(staleError).toBeVisible();
    await expect(staleError).toContainText("Last updated");
    expect(banRequests).toBeGreaterThan(beforeRefresh);

    // Recover and test FilteredEmptyState with Clear filters.
    failBans = false;
    await staleError.getByRole("button", { name: "Retry" }).click();
    await expect(staleError).toHaveCount(0);

    await page.getByLabel("Filter rule ID").fill("nonexistent-rule");
    const emptyFiltered = page.locator(".filtered-empty");
    await expect(emptyFiltered).toBeVisible();
    await expect(emptyFiltered).toContainText(
      "No bans match the current filters.",
    );
    await emptyFiltered.getByRole("button", { name: "Clear filters" }).click();
    await expect(banCard).toBeVisible();
  } finally {
    await fixture.close();
  }
});

test("Access audit view renders LiveUpdateControl with pause, resume, manual refresh, and stale timestamp", async ({
  page,
}) => {
  let auditRequests = 0;
  let failAudit = false;

  const fixture = await startFixtureServer((path, _req, res) => {
    if (path === "audit") {
      auditRequests += 1;
      if (failAudit) {
        sendJson(res, 503, { message: "Audit store temporarily unavailable." });
        return true;
      }
      sendJson(res, 200, [
        {
          time: "2026-12-28T10:00:00Z",
          actor: "operator",
          action: "session.login",
          target: "operator",
          outcome: "success",
          source: "127.0.0.1",
        },
      ]);
      return true;
    }
    if (path === "audit/retention") {
      sendJson(res, 200, { retentionDays: 90, maxEntries: 50000 });
      return true;
    }
    return false;
  });

  try {
    await page.goto(`${fixture.url}audit-log`);
    await expect(page.getByText("session.login")).toBeVisible();

    const liveControl = page.locator(".live-updates");
    const pauseBtn = liveControl.getByRole("button", {
      name: /^(Pause|Resume) updates$/,
    });
    const refreshBtn = liveControl.getByRole("button", { name: "Refresh" });
    await expect(pauseBtn).toHaveAttribute("aria-pressed", "false");
    await pauseBtn.click();
    await expect(pauseBtn).toHaveAttribute("aria-pressed", "true");

    const beforeRefresh = auditRequests;
    failAudit = true;
    await refreshBtn.click();
    const staleBanner = page.locator(".query-error[role='alert']");
    await expect(staleBanner).toBeVisible();
    await expect(staleBanner).toContainText("Last updated");
    expect(auditRequests).toBeGreaterThan(beforeRefresh);
  } finally {
    await fixture.close();
  }
});

test("Databases empty state displays administrator guidance under No databases connected", async ({
  page,
}) => {
  const fixture = await startFixtureServer((path, _req, res) => {
    if (path === "environments/prod/databases") {
      sendJson(res, 200, []);
      return true;
    }
    return false;
  });

  try {
    await page.goto(`${fixture.url}environments/prod/databases`);
    const empty = page.locator(".empty");
    await expect(
      empty.getByRole("heading", { name: "No databases connected" }),
    ).toBeVisible();
    await expect(empty).toContainText(/Add database/i);
  } finally {
    await fixture.close();
  }
});

test("Empty public status requires explicit confirmation, including for hidden selections", async ({
  page,
}) => {
  let posts = 0;
  const fixture = await startFixtureServer((path, req, res) => {
    if (path !== "status") return false;
    if (req.method === "POST") posts++;
    sendJson(res, 200, {
      enabled: false,
      title: "Availability",
      environments: [
        {
          key: "prod",
          name: "Production",
          visible: false,
          apps: [{ key: "api", kind: "process", visible: true }],
        },
      ],
    });
    return true;
  });
  try {
    await page.goto(fixture.url + "public-status");
    await page.getByLabel("Enable public status page").check();
    const save = page.getByRole("button", { name: "Save public status" });
    await save.click();
    const dialog = page.getByRole("dialog", {
      name: "Publish with no services?",
    });
    await expect(dialog).toContainText("Public preview · Availability");
    await dialog.getByRole("button", { name: "Choose services" }).click();
    expect(posts).toBe(0);
    await save.click();
    await dialog.getByRole("button", { name: "Publish empty page" }).click();
    await expect.poll(() => posts).toBe(1);
  } finally {
    await fixture.close();
  }
});
