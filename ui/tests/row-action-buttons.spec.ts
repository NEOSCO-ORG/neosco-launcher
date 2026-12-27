import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page, type Route } from "@playwright/test";
import { resolve } from "node:path";

async function mountMockConsole(page: Page) {
  const now = Math.floor(Date.now() / 1000);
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

    if (apiPath === "session") {
      return json({
        configured: true,
        username: "admin",
        global: true,
        roles: { prod: "admin", staging: "admin" },
        csrf: "csrf-token",
        mfa: true,
        local: true,
      });
    }

    if (apiPath === "overview") {
      return json({
        address: "http://127.0.0.1:20001",
        blockSize: 16,
        portStart: 20000,
        portEnd: 20100,
        environments: [
          {
            key: "prod",
            name: "Production",
            port: 20016,
            paused: false,
            stableOnly: false,
            apps: [],
          },
          {
            key: "staging",
            name: "Staging",
            port: 20032,
            paused: false,
            stableOnly: true,
            apps: [],
          },
        ],
      });
    }

    if (apiPath === "environments/prod/apps") {
      return json({
        address: "http://127.0.0.1:20001",
        paused: false,
        route: {
          port: 0,
          environment: "prod",
          app: "",
          alias: "prod",
          domain: "",
          default: false,
        },
        windows: [
          {
            id: "win-1",
            app: "billing-api",
            starts: now - 120,
            ends: now + 1800,
            waiting: false,
          },
          {
            id: "win-2",
            app: "web-portal",
            starts: now - 60,
            ends: now + 3600,
            waiting: false,
          },
        ],
        apps: [
          {
            key: "billing-api",
            displayName: "Billing API",
            prefix: "/prod/billing-api/",
            kind: "process",
            running: true,
            maintenance: false,
            scheduled: false,
            waiting: false,
            healthy: true,
            pending: false,
            parallel: false,
            portReady: true,
            desiredState: "running",
            observedState: "running",
            secrets: ["DB_PASS"],
            version: "1.2.0",
            route: {
              port: 0,
              environment: "prod",
              app: "billing-api",
              alias: "billing-api",
              domain: "",
              default: false,
            },
            supervision: {
              startup: "restore",
              stopSignal: "SIGTERM",
              stopSeconds: 10,
              memoryMiB: 512,
              memorySeconds: 60,
              memoryRestart: false,
              crash: true,
              unhealthy: true,
              failures: 3,
              backoff: 15,
              limit: 5,
            },
            desired: {
              kind: "process",
              path: "/usr/bin/node",
              probe: "http",
              health: "/health",
            },
          },
          {
            key: "web-portal",
            prefix: "/prod/web-portal/",
            kind: "static",
            running: false,
            maintenance: false,
            scheduled: false,
            waiting: false,
            healthy: false,
            pending: false,
            parallel: false,
            portReady: true,
            desiredState: "stopped",
            observedState: "stopped",
            route: {
              port: 0,
              environment: "prod",
              app: "web-portal",
              alias: "web-portal",
              domain: "",
              default: false,
            },
            desired: {
              kind: "static",
              path: "/srv/web-portal",
            },
          },
        ],
      });
    }

    if (apiPath === "users") {
      return json([
        { username: "admin", global: true, roles: {}, disabled: false },
        {
          username: "alice",
          global: false,
          roles: { prod: "operator" },
          disabled: false,
        },
        {
          username: "bob",
          global: false,
          roles: { staging: "viewer" },
          disabled: false,
        },
      ]);
    }

    if (apiPath === "shared-secrets") {
      return json([
        {
          name: "DB_TOKEN",
          file: false,
          environments: ["prod"],
          consumers: ["prod/billing-api"],
        },
        {
          name: "TLS_KEY",
          file: true,
          environments: ["staging"],
          consumers: [],
        },
      ]);
    }

    if (apiPath === "alerts") {
      return json([
        {
          name: "ops-telegram",
          kind: "telegram",
          environment: "prod",
          critical: true,
          status: "delivered",
          updated: now - 300,
        },
        {
          name: "oncall-mail",
          kind: "email",
          environment: "",
          critical: false,
          status: "delivered",
          updated: now - 120,
        },
      ]);
    }

    if (apiPath === "incidents") {
      return json([
        {
          id: 41,
          environment: "prod",
          app: "billing-api",
          reason: "Health check failed",
          critical: true,
          opened: now - 600,
          muted: 0,
        },
        {
          id: 42,
          environment: "",
          app: "",
          reason: "Disk space low",
          critical: false,
          opened: now - 300,
          muted: 0,
        },
      ]);
    }

    if (apiPath === "alerts/telegram") {
      return json({
        enabled: false,
        destination: "",
        chat: "",
        status: "",
        error: "",
        destinations: [],
      });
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
      return json([
        {
          id: "snap-1",
          scheduled: true,
          actor: "scheduler",
          created: "2026-01-15T10:00:00Z",
          size: 4096,
          digest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          encrypted: false,
        },
        {
          id: "snap-2",
          scheduled: false,
          actor: "admin",
          created: "2026-01-16T12:30:00Z",
          size: 8192,
          digest: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
          encrypted: true,
        },
      ]);
    }

    if (apiPath === "environments/prod/databases/main/schedule") {
      return json({
        hours: 24,
        keep: 7,
        next: now + 3600,
        outcome: "ok",
        encrypted: false,
      });
    }

    if (apiPath === "traffic/bans") {
      return json([
        {
          id: "ban-1",
          environment: "prod",
          app: "billing-api",
          address: "198.51.100.10",
          expires: now + 600,
          level: 1,
        },
        {
          id: "ban-2",
          environment: "staging",
          app: "web-portal",
          address: "203.0.113.22",
          expires: now + 900,
          level: 2,
        },
      ]);
    }

    if (apiPath === "fleet/settings") {
      return json({
        mode: "hub",
        relayListen: "127.0.0.1:20015",
        relayEnabled: true,
        relayRunning: true,
        relayTls: true,
        allowHttpRelay: false,
      });
    }

    if (apiPath === "fleet/spokes") {
      return json([
        {
          key: "eu-west",
          name: "EU West",
          url: "https://eu-west.example.test",
          allowHttp: false,
          hasCredential: true,
          created: now - 3600,
          updated: now - 600,
        },
        {
          key: "us-east",
          name: "US East",
          url: "https://us-east.example.test",
          allowHttp: false,
          hasCredential: true,
          created: now - 3600,
          updated: now - 600,
        },
      ]);
    }

    if (apiPath === "fleet/overview") {
      return json([]);
    }

    if (apiPath === "fleet/links") {
      return json([
        {
          id: "link-1",
          name: "hub-primary",
          role: "admin",
          ipAllow: [],
          lastUsed: 0,
        },
        {
          id: "link-2",
          name: "hub-readonly",
          role: "viewer",
          ipAllow: [],
          lastUsed: 0,
        },
      ]);
    }

    if (apiPath === "environments/prod/sources") {
      return json([
        {
          name: "primary-releases",
          url: "https://releases.example.test/primary",
          preferred: true,
        },
        {
          name: "mirror-releases",
          url: "https://releases.example.test/mirror",
          preferred: false,
        },
      ]);
    }

    if (apiPath === "runtimes") {
      return json([
        {
          name: "java",
          version: "21.0.5",
          path: "/opt/java-21/bin/java",
          provider: "java",
        },
        {
          name: "node",
          version: "22.11.0",
          path: "/opt/node-22/bin/node",
        },
      ]);
    }

    if (apiPath === "fleet/status") {
      return json({ mode: "hub", spokes: [] });
    }

    if (apiPath === "logging") {
      return json({ level: "info", file: "/var/log/neosco-launcher.log" });
    }

    if (apiPath === "service") {
      return json({
        mode: "user",
        manager: "systemd",
        serviceName: "neosco-launcher",
        executable: "/usr/bin/neosco-launcher",
        dataDir: "/var/lib/neosco-launcher",
        desktopManaged: false,
        startup: { restore: 1, always: 0, manual: 0 },
        installCommand: "",
        applicationCount: 2,
      });
    }

    if (apiPath === "updates") {
      return json({
        current: "1.0.0",
        url: "https://updates.example.test",
        intervalHours: 24,
        keyConfigured: true,
        desktopManaged: false,
        packageManaged: false,
        serviceManager: "systemd",
      });
    }

    if (apiPath === "status") {
      return json({
        version: "1.0.0",
        health: "ready",
        uptime: 100,
      });
    }

    return json({});
  });

  return { baseOrigin };
}

async function assertRowButtonsAccessible(page: Page) {
  const { violations } = await new AxeBuilder({ page })
    .withRules(["label-content-name-mismatch", "button-name"])
    .analyze();
  expect(violations).toEqual([]);

  // Every button that renders a RowActionButton .sr-only suffix must:
  // 1. Start its accessible name with its exact visible label (WCAG 2.5.3).
  // 2. Expose a unique accessible name across the current view (WCAG 2.4.6).
  const scopedButtons = await page.evaluate(() => {
    const buttons = Array.from(document.querySelectorAll("button"));
    return buttons
      .filter((btn) => btn.querySelector(".sr-only"))
      .map((btn) => {
        const clone = btn.cloneNode(true) as HTMLElement;
        for (const el of clone.querySelectorAll(".sr-only")) el.remove();
        const visible = (clone.textContent ?? "").replace(/\s+/g, " ").trim();
        const full = (btn.textContent ?? "").replace(/\s+/g, " ").trim();
        return { visible, full };
      });
  });

  expect(scopedButtons.length).toBeGreaterThan(0);
  const seen = new Set<string>();
  for (const { visible, full } of scopedButtons) {
    expect(visible.length).toBeGreaterThan(0);
    expect(full.startsWith(visible)).toBe(true);
    expect(full.length).toBeGreaterThan(visible.length);
    expect(seen.has(full)).toBe(false);
    seen.add(full);
  }
}

test("all 11 management views expose unique item-scoped accessible names on repeated row action buttons", async ({
  page,
}) => {
  const { baseOrigin } = await mountMockConsole(page);
  await page.setViewportSize({ width: 1280, height: 800 });

  // 1. Workspace (Environments)
  await page.goto(`${baseOrigin}/neosco-launcher/`);
  await expect(
    page.getByRole("button", {
      name: "Applications for Production",
      exact: true,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Applications for Staging", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Settings for Production", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Move block for Staging", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", {
      name: "Delete environment for Production",
      exact: true,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "New environment", exact: true }),
  ).toBeVisible();
  await assertRowButtonsAccessible(page);

  // 2. Applications + 3. Maintenance windows
  await page.goto(`${baseOrigin}/neosco-launcher/environments/prod`);
  await expect(
    page.getByRole("button", { name: "Stop for Billing API", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Restart for Billing API", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", {
      name: "Pause public traffic now for Billing API",
      exact: true,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", {
      name: "View logs for Billing API",
      exact: true,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Route for Billing API", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", {
      name: "Shared grants for Billing API",
      exact: true,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", {
      name: "Secrets (1) for Billing API",
      exact: true,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", {
      name: "Recovery settings for Billing API",
      exact: true,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Runtime for Billing API", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Settings for Billing API", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Delete for Billing API", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", {
      name: "Start site for web-portal",
      exact: true,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Route for web-portal", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Delete for web-portal", exact: true }),
  ).toBeVisible();
  // Maintenance windows
  await expect(
    page.getByRole("button", { name: /^Cancel window for billing-api \(/ }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: /^Cancel window for web-portal \(/ }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", {
      name: /^Override readiness for billing-api \(/,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: /^Override readiness for web-portal \(/ }),
  ).toBeVisible();
  // Standalone header buttons remain unscoped
  await expect(
    page.getByRole("button", { name: "Environment route", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "New application", exact: true }),
  ).toBeVisible();
  await assertRowButtonsAccessible(page);

  // 4. Release sources
  await page.goto(`${baseOrigin}/neosco-launcher/environments/prod/sources`);
  await expect(
    page.getByRole("button", {
      name: "Replace credential for primary-releases",
      exact: true,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", {
      name: "Browse releases for primary-releases",
      exact: true,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", {
      name: "Browse releases for mirror-releases",
      exact: true,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Add release source", exact: true }),
  ).toBeVisible();
  await assertRowButtonsAccessible(page);

  // 5. Backups (via Databases view)
  await page.goto(`${baseOrigin}/neosco-launcher/environments/prod/databases`);
  await expect(
    page.getByRole("button", {
      name: /^Restore database for .* \(aaaaaaaaaaaa\)$/,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", {
      name: /^Restore database for .* \(bbbbbbbbbbbb\)$/,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Create backup", exact: true }),
  ).toBeVisible();
  await assertRowButtonsAccessible(page);

  // 6. Access (Users)
  await page.goto(`${baseOrigin}/neosco-launcher/users`);
  await expect(
    page.getByRole("button", { name: "Manage for alice", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Manage for bob", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "New user", exact: true }),
  ).toBeVisible();
  await assertRowButtonsAccessible(page);

  // 7. Shared secrets
  await page.goto(`${baseOrigin}/neosco-launcher/shared-secrets`);
  await expect(
    page.getByRole("button", { name: "Manage for DB_TOKEN", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Manage for TLS_KEY", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "New shared secret", exact: true }),
  ).toBeVisible();
  await assertRowButtonsAccessible(page);

  // 8. Alerts (Destinations & Incidents)
  await page.goto(`${baseOrigin}/neosco-launcher/alerts`);
  await expect(
    page.getByRole("button", {
      name: "Send test for ops-telegram",
      exact: true,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Replace for ops-telegram", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Remove for ops-telegram", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Remove for oncall-mail", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", {
      name: "Acknowledge for incident #41 (prod/billing-api)",
      exact: true,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", {
      name: "Silence for 1 hour on incident #41 (prod/billing-api)",
      exact: true,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", {
      name: "Acknowledge for incident #42 (Launcher)",
      exact: true,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Add destination", exact: true }),
  ).toBeVisible();
  await assertRowButtonsAccessible(page);

  // 9. Blocklist (SecOps)
  await page.goto(`${baseOrigin}/neosco-launcher/secops/bans`);
  await expect(
    page.getByRole("button", {
      name: "Unban for 198.51.100.10 on prod/billing-api",
      exact: true,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", {
      name: "Unban for 203.0.113.22 on staging/web-portal",
      exact: true,
    }),
  ).toBeVisible();
  await assertRowButtonsAccessible(page);

  // 10. Fleet (Linked spokes & Inbound link credentials)
  await page.goto(`${baseOrigin}/neosco-launcher/fleet`);
  await expect(
    page.getByRole("button", { name: "Edit for EU West", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Remove for EU West", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Edit for US East", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Remove for US East", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Rotate for hub-primary", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Revoke for hub-primary", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Rotate for hub-readonly", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Revoke for hub-readonly", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Add linked launcher", exact: true }),
  ).toBeVisible();
  await assertRowButtonsAccessible(page);

  // 11. Runtimes (Installation)
  await page.goto(`${baseOrigin}/neosco-launcher/installation`);
  await expect(
    page.getByRole("button", {
      name: "Check for update for Java 21.0.5",
      exact: true,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", {
      name: "Check for update for Node.js 22.11.0",
      exact: true,
    }),
  ).toBeVisible();
  await assertRowButtonsAccessible(page);
});
