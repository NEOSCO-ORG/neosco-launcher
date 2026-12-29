import { expect, test, type Page, type Route } from "@playwright/test";
import { resolve } from "node:path";

type MockBan = {
  id: string;
  environment: string;
  app: string;
  address: string;
  expires: number;
  level: number;
  source: "auto" | "manual";
  ruleId?: string;
  score?: number;
  reason?: string;
  actor?: string;
};

async function mountTrafficMock(page: Page) {
  const now = Math.floor(Date.now() / 1000);
  const distDir = resolve("dist");
  const baseOrigin = "http://127.0.0.1:20000";

  let bans: MockBan[] = [
    {
      id: "ban-auto-1",
      environment: "prod",
      app: "billing-api",
      address: "198.51.100.10",
      expires: now + 600,
      level: 2,
      source: "auto",
      ruleId: "script-element",
      score: 8,
      reason: "WAF block",
    },
    {
      id: "ban-auto-2",
      environment: "prod",
      app: "web-portal",
      address: "198.51.100.11",
      expires: now + 900,
      level: 1,
      source: "auto",
      ruleId: "sql-union",
      score: 10,
      reason: "WAF block",
    },
    {
      id: "ban-manual-1",
      environment: "staging",
      app: "web-portal",
      address: "203.0.113.22",
      expires: now + 1800,
      level: 1,
      source: "manual",
      reason: "Active credential stuffing",
      actor: "admin",
    },
  ];

  const postedBans: Record<string, unknown>[] = [];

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
            apps: [
              { key: "billing-api", displayName: "Billing API" },
              { key: "web-portal", displayName: "Web Portal" },
            ],
          },
          {
            key: "staging",
            name: "Staging",
            port: 20032,
            paused: false,
            stableOnly: false,
            apps: [{ key: "web-portal", displayName: "Web Portal" }],
          },
        ],
      });
    }

    if (apiPath === "traffic/bans") {
      if (req.method() === "GET") {
        return json(bans);
      }
      const body = JSON.parse(req.postData() || "{}") as Record<
        string,
        unknown
      >;
      postedBans.push(body);
      if (body.action === "ban") {
        const created: MockBan = {
          id: `ban-manual-${Date.now()}`,
          environment: String(body.environment),
          app: String(body.app),
          address: String(body.address),
          expires: now + Number(body.minutes) * 60,
          level: 1,
          source: "manual",
          reason: String(body.reason),
          actor: "admin",
        };
        bans = [...bans, created];
        return json(created);
      }
      if (body.action === "bulk_unban") {
        const ids = new Set((body.ids as string[]) ?? []);
        const before = bans.length;
        bans = bans.filter((b) => !ids.has(b.id));
        return json({ removed: before - bans.length });
      }
      if (body.action === "flush") {
        const before = bans.length;
        bans = bans.filter((b) => {
          if (body.environment && b.environment !== body.environment)
            return true;
          if (body.app && b.app !== body.app) return true;
          if (body.ruleId && b.ruleId !== body.ruleId) return true;
          return false;
        });
        return json({ removed: before - bans.length });
      }
      bans = bans.filter((b) => b.id !== body.id);
      return route.fulfill({ status: 204 });
    }

    if (apiPath === "traffic") {
      const defaults = {
        stages: ["address", "method", "path", "country", "rate", "waf"],
        alwaysAllow: [],
        banExempt: [],
        allowedPaths: [],
        allowCountries: [],
        denyCountries: [],
        pathLimits: [],
        rateRules: [],
        maintenanceBypass: [],
        inFlight: 0,
        headerBytes: 32768,
        readSeconds: 120,
        browserHeaders: false,
        manageCors: false,
        origins: [],
        banAfter: 5,
        banMinutes: 5,
        waf: "block",
        threshold: 5,
        wafParanoia: 1,
        wafCategories: [],
        wafDisabledRules: [],
        disabledRules: [],
        rules: [],
        secLangRules: [],
        exclude: [],
        trusted: [],
        requireProxy: false,
        allow: [],
        deny: [],
        methods: [],
        paths: [],
        urlBytes: 8192,
        bodyBytes: 0,
        perMinute: 0,
      };
      return json({
        settings: {},
        inherited: defaults,
        effective: defaults,
        revision: "rev-1",
        invalid: false,
        warning: "",
        decision: "",
        countryOptions: ["US", "DE"],
        country: { networks: 100, failed: false },
        routes: [
          {
            environment: "prod",
            app: "billing-api",
            alias: "billing",
            domain: "billing.example.test",
            port: 20017,
          },
          {
            environment: "prod",
            app: "web-portal",
            alias: "web",
            domain: "web.example.test",
            port: 20018,
          },
        ],
      });
    }

    return json([]);
  });

  return { baseOrigin, postedBans };
}

test("Blocklist displays attribution, filters, bulk/flush dialogs, and manual TTL ban form", async ({
  page,
}) => {
  const { baseOrigin, postedBans } = await mountTrafficMock(page);
  await page.goto(`${baseOrigin}/neosco-launcher/secops/bans`);

  // Attribution fields are visible for both automatic and manual bans.
  await expect(
    page.getByText("prod/billing-api · 198.51.100.10"),
  ).toBeVisible();
  await expect(
    page.getByText(/Source: auto · Rule: script-element · Score: 8 · Level 2/),
  ).toBeVisible();
  await expect(page.getByText("Reason: WAF block").first()).toBeVisible();
  await expect(
    page.getByText(/Source: manual · Actor: admin · Level 1/),
  ).toBeVisible();
  await expect(
    page.getByText("Reason: Active credential stuffing"),
  ).toBeVisible();

  if (process.env.CAPTURE_SCREENSHOTS === "1") {
    await page.screenshot({
      path: "/tmp/blocklist-ui.png",
      fullPage: true,
    });
  }

  // Filter by source = manual.
  await page.getByLabel("Filter source").selectOption("manual");
  await expect(
    page.getByText("staging/web-portal · 203.0.113.22"),
  ).toBeVisible();
  await expect(page.getByText("prod/billing-api · 198.51.100.10")).toBeHidden();

  await page.getByLabel("Filter rule ID").fill("nonexistent");
  await expect(
    page.getByRole("button", { name: "Flush matching scope/rule" }),
  ).toBeDisabled();
  // Reset source filter and filter by rule ID.
  await page.getByLabel("Filter source").selectOption("");
  await page.getByLabel("Filter rule ID").fill("script-element");
  await expect(
    page.getByText("prod/billing-api · 198.51.100.10"),
  ).toBeVisible();
  await expect(page.getByText("prod/web-portal · 198.51.100.11")).toBeHidden();

  // Flush matching rule with confirmation dialog.
  await page.getByRole("button", { name: "Flush matching scope/rule" }).click();
  const flushDialog = page.getByRole("dialog", {
    name: "Flush temporary bans",
  });
  await expect(flushDialog).toBeVisible();
  await flushDialog.getByRole("button", { name: "Flush bans" }).click();
  await expect(flushDialog).toBeHidden();
  expect(postedBans.at(-1)).toEqual({
    action: "flush",
    ruleId: "script-element",
  });

  // Clear rule filter and create a manual TTL ban via ConfirmDialog.
  await page.getByLabel("Filter rule ID").fill("");
  await page.getByText("Add manual temporary ban").click();
  await page.getByLabel("IP address").fill("192.0.2.99");
  await page.getByLabel("Duration (minutes)").fill("45");
  await page.getByLabel("Reason").fill("Targeted probe");
  await page.getByRole("button", { name: "Add manual ban" }).click();
  const manualDialog = page.getByRole("dialog", {
    name: "Confirm manual temporary ban",
  });
  await expect(manualDialog).toBeVisible();
  await expect(manualDialog).toContainText("192.0.2.99");
  await expect(manualDialog).toContainText("45 minutes");
  await expect(manualDialog).toContainText("Targeted probe");
  await manualDialog
    .getByRole("button", { name: "Confirm manual ban" })
    .click();
  await expect(manualDialog).toBeHidden();
  await expect(page.getByLabel("IP address")).toHaveValue("");
  await expect(page.locator("form input:user-invalid")).toHaveCount(0);
  await expect(page.locator("form").getByRole("status")).toContainText(
    "Manual ban added",
  );
  await expect(page.getByText("prod/billing-api · 192.0.2.99")).toBeVisible();
  expect(postedBans.at(-1)).toEqual({
    action: "ban",
    environment: "prod",
    app: "billing-api",
    address: "192.0.2.99",
    minutes: 45,
    reason: "Targeted probe",
  });

  // Select remaining visible bans and bulk unban via confirmation dialog.
  await page.getByRole("button", { name: "Select all visible" }).click();
  await page.getByRole("button", { name: /Unban selected/ }).click();
  const bulkDialog = page.getByRole("dialog", {
    name: "Bulk unban addresses",
  });
  await expect(bulkDialog).toBeVisible();
  await expect(bulkDialog).toContainText("prod/billing-api · 192.0.2.99");
  await expect(bulkDialog).toContainText("staging/web-portal · 203.0.113.22");
  await bulkDialog.getByRole("button", { name: "Unban selected" }).click();
  await expect(bulkDialog).toBeHidden();
  await expect(page.getByText("No active bans.")).toBeVisible();
});

test("Traffic settings exposes banExempt on environment scope while keeping alwaysAllow global-only", async ({
  page,
}) => {
  const { baseOrigin } = await mountTrafficMock(page);
  await page.goto(`${baseOrigin}/neosco-launcher/secops/rules`);

  // Global scope has both alwaysAllow and banExempt.
  await expect(page.getByText("Global address exceptions")).toBeVisible();
  await expect(page.getByText("Automatic ban exemptions")).toBeVisible();

  // Switch to Production environment scope: alwaysAllow is hidden, banExempt stays editable.
  await page.getByLabel("Policy scope").selectOption("prod");
  await expect(page.getByText("Global address exceptions")).toBeHidden();
  await expect(page.getByText("Automatic ban exemptions")).toBeVisible();

  await page.getByLabel("Automatic ban exemptions").check();
  await expect(
    page.getByLabel("Automatic ban exemptions override"),
  ).toBeVisible();

  if (process.env.CAPTURE_SCREENSHOTS === "1") {
    await page.screenshot({
      path: "/tmp/traffic-ban-exempt-ui.png",
      fullPage: false,
    });
  }
});
