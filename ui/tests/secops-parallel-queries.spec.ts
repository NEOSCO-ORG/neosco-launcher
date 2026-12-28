import { expect, test, type Page, type Route } from "@playwright/test";
import { resolve } from "node:path";

type TrafficSettings = Record<string, unknown>;

function deferred() {
  let resolvePromise: () => void = () => {};
  const promise = new Promise<void>((r) => {
    resolvePromise = r;
  });
  return { promise, release: resolvePromise };
}

const defaults: TrafficSettings = {
  stages: ["address", "method", "path", "country", "bot", "rate", "waf"],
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
  botMode: "detect",
  botThreshold: 50,
  verifiedBots: [],
  botExclude: [],
  botThrottlePerMinute: 30,
  botBanAfter: 0,
  botReverseDns: false,
  waf: "challenge",
  challengeFallback: "detect",
  challengeTTL: 30,
  challengeDifficulty: 16,
  bodyInspectBytes: 131072,
  bodyOverflow: "detect",
  threshold: 5,
  wafParanoia: 1,
  wafCategories: [],
  wafDisabledRules: [],
  ruleOverrides: {},
  wafExceptions: [],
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

async function mountSecOpsParallelMock(
  page: Page,
  options?: { holdEnvTraffic?: boolean },
) {
  const distDir = resolve("dist");
  const baseOrigin = "http://127.0.0.1:20000";
  const envTrafficGate = deferred();
  const requests: Array<{
    endpoint: string;
    environment: string;
    app: string;
    startedAt: number;
  }> = [];

  const validApps = new Set(["billing-api", "worker-api"]);
  const routes = [
    {
      environment: "prod",
      app: "billing-api",
      alias: "billing",
      domain: "billing.example.test",
      port: 20017,
    },
    {
      environment: "prod",
      app: "worker-api",
      alias: "worker",
      domain: "worker.example.test",
      port: 20018,
    },
  ];

  const makeView = (env: string, app: string) => ({
    settings: app ? { waf: "block" } : {},
    inherited: { ...defaults },
    effective: { ...defaults, ...(app ? { waf: "block" } : {}) },
    revision: `rev-${env}-${app || "env"}`,
    invalid: false,
    warning: "",
    decision: "allowed",
    countryOptions: ["US", "CA", "DE"],
    country: { networks: 100, failed: false },
    routes: app ? routes.filter((r) => r.app === app) : routes,
    curatedRules: [
      {
        id: "script-element",
        score: 5,
        description: "Blocks inline script tags",
        pattern: "<script",
      },
    ],
  });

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
        totp: false,
        username: "operator",
        global: true,
        roles: { prod: "admin" },
        csrf: "csrf-token",
        setupRequired: false,
        version: "0.7.4+test",
      });
    }

    if (apiPath === "overview") {
      return json({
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
            paused: false,
            stableOnly: false,
            apps: [
              { key: "billing-api", displayName: "Billing API" },
              { key: "worker-api", displayName: "Worker API" },
            ],
          },
        ],
      });
    }

    if (apiPath === "fleet/spokes") {
      return json([]);
    }

    if (apiPath === "traffic" && req.method() === "POST") {
      const body = JSON.parse(req.postData() || "{}") as {
        environment?: string;
        app?: string;
      };
      const env = body.environment ?? "";
      const app = body.app ?? "";
      requests.push({
        endpoint: "POST /traffic",
        environment: env,
        app,
        startedAt: Date.now(),
      });
      if (!app && options?.holdEnvTraffic) {
        await envTrafficGate.promise;
      }
      if (app && !validApps.has(app)) {
        return json(
          { code: "missing", message: "Application route not found." },
          404,
        );
      }
      return json(makeView(env, app));
    }

    if (apiPath === "traffic/revisions" && req.method() === "GET") {
      const env = url.searchParams.get("environment") ?? "";
      const app = url.searchParams.get("app") ?? "";
      requests.push({
        endpoint: "GET /traffic/revisions",
        environment: env,
        app,
        startedAt: Date.now(),
      });
      if (app && !validApps.has(app)) {
        return json(
          { code: "missing", message: "Application route not found." },
          404,
        );
      }
      return json({
        revision: `rev-${env}-${app || "env"}`,
        revisions: [
          {
            id: 1,
            version: 1,
            action: "save",
            actor: "operator",
            createdAt: "2026-01-01T00:00:00Z",
            diff: [
              {
                field: "waf",
                before: "challenge",
                after: "block",
                beforeInherited: true,
                afterInherited: false,
              },
            ],
          },
        ],
      });
    }

    if (apiPath === "error-pages" && req.method() === "POST") {
      const body = JSON.parse(req.postData() || "{}") as {
        environment?: string;
        app?: string;
      };
      const env = body.environment ?? "";
      const app = body.app ?? "";
      requests.push({
        endpoint: "POST /error-pages",
        environment: env,
        app,
        startedAt: Date.now(),
      });
      if (app && !validApps.has(app)) {
        return json(
          { code: "missing", message: "Application route not found." },
          404,
        );
      }
      return json({
        saved: { template: "<h1>Custom 404</h1>", intercept: true },
        builtin: "<h1>{{status}} {{title}}</h1>",
        source: app ? `${env}/${app}` : env || "Global",
        effective: "<h1>Custom 404</h1>",
        preview: "<h1>Custom 404</h1>",
        revision: `page-rev-${env}-${app || "env"}`,
      });
    }

    return json({});
  });

  return {
    baseUrl: `${baseOrigin}/neosco-launcher`,
    requests,
    releaseEnvTraffic: envTrafficGate.release,
  };
}

test("rules tab starts app POST /traffic and GET /traffic/revisions in parallel without waiting for environment POST /traffic", async ({
  page,
}) => {
  const mock = await mountSecOpsParallelMock(page, { holdEnvTraffic: true });

  await page.goto(`${mock.baseUrl}/secops/rules?scope=prod/billing-api`);

  // Both app policy editor and revision history render while environment POST /traffic is still held open.
  await expect(
    page.getByRole("button", { name: "Preview rules" }),
  ).toBeVisible();
  await expect(
    page.locator("#history").getByText("v1 · Saved · operator"),
  ).toBeVisible();

  // Application scope dropdown stays populated non-blockingly with the app label.
  const appSelect = page.getByLabel("Application scope");
  await expect(appSelect).toHaveValue("billing-api");
  await expect(appSelect.locator('option[value="billing-api"]')).toHaveText(
    "Billing API",
  );

  // Verify parallel initiation: app POST /traffic and GET /traffic/revisions fired once each.
  expect(
    mock.requests.filter(
      (r) => r.endpoint === "POST /traffic" && r.app === "billing-api",
    ),
  ).toHaveLength(1);
  expect(
    mock.requests.filter(
      (r) =>
        r.endpoint === "GET /traffic/revisions" &&
        r.environment === "prod" &&
        r.app === "billing-api",
    ),
  ).toHaveLength(1);

  if (process.env.CAPTURE_SCREENSHOTS) {
    await page.screenshot({ path: "/tmp/secops-parallel-rules.png" });
  }

  // Releasing environment POST /traffic populates all routes without re-fetching revisions.
  mock.releaseEnvTraffic();
  await expect(appSelect.locator('option[value="worker-api"]')).toHaveText(
    "Worker API",
  );
  expect(
    mock.requests.filter((r) => r.endpoint === "GET /traffic/revisions"),
  ).toHaveLength(1);
});

test("waf tab starts app POST /traffic without waiting for environment POST /traffic and does not fetch revisions", async ({
  page,
}) => {
  const mock = await mountSecOpsParallelMock(page, { holdEnvTraffic: true });

  await page.goto(`${mock.baseUrl}/secops/waf?scope=prod/billing-api`);

  // WAF editor renders while environment POST /traffic is still pending.
  await expect(
    page.getByRole("button", { name: "Preview WAF rules" }),
  ).toBeVisible();

  expect(
    mock.requests.filter(
      (r) => r.endpoint === "POST /traffic" && r.app === "billing-api",
    ),
  ).toHaveLength(1);
  expect(
    mock.requests.filter((r) => r.endpoint === "GET /traffic/revisions"),
  ).toHaveLength(0);

  if (process.env.CAPTURE_SCREENSHOTS) {
    await page.screenshot({ path: "/tmp/secops-parallel-waf.png" });
  }

  mock.releaseEnvTraffic();
  await expect(
    page.getByLabel("Application scope").locator('option[value="worker-api"]'),
  ).toHaveText("Worker API");
  expect(
    mock.requests.filter((r) => r.endpoint === "GET /traffic/revisions"),
  ).toHaveLength(0);
});

test("pages tab mounts ErrorPages and starts POST /error-pages without waiting for POST /traffic", async ({
  page,
}) => {
  const mock = await mountSecOpsParallelMock(page, { holdEnvTraffic: true });

  await page.goto(`${mock.baseUrl}/secops/pages?scope=prod/billing-api`);

  // ErrorPages editor renders while POST /traffic is still pending.
  await expect(page.getByLabel("HTML template")).toHaveValue(
    "<h1>Custom 404</h1>",
  );
  await expect(page.getByRole("button", { name: "Save page" })).toBeVisible();

  expect(
    mock.requests.filter(
      (r) => r.endpoint === "POST /error-pages" && r.app === "billing-api",
    ),
  ).toHaveLength(1);
  expect(
    mock.requests.filter((r) => r.endpoint === "GET /traffic/revisions"),
  ).toHaveLength(0);

  if (process.env.CAPTURE_SCREENSHOTS) {
    await page.screenshot({ path: "/tmp/secops-parallel-pages.png" });
  }

  mock.releaseEnvTraffic();
  await expect(
    page.getByLabel("Application scope").locator('option[value="worker-api"]'),
  ).toHaveText("Worker API");
});

test("missing app scope returning HTTP 404 code missing renders recovery alert and working fallback button on rules, waf, and pages", async ({
  page,
}) => {
  for (const tab of ["rules", "waf", "pages"] as const) {
    const mock = await mountSecOpsParallelMock(page, { holdEnvTraffic: true });
    await page.goto(`${mock.baseUrl}/secops/${tab}?scope=prod/deleted-app`);

    // Recovery alert appears immediately from 404 code="missing" even while env POST /traffic is pending.
    await expect(
      page.getByText(
        "This policy scope no longer exists or is outside your access.",
      ),
    ).toBeVisible();
    const fallbackButton = page.getByRole("button", {
      name: "View environment policy",
    });
    await expect(fallbackButton).toBeVisible();

    if (process.env.CAPTURE_SCREENSHOTS && tab === "pages") {
      await page.screenshot({ path: "/tmp/secops-missing-scope.png" });
    }

    mock.releaseEnvTraffic();
    await fallbackButton.click();
    await expect(page).toHaveURL(
      new RegExp(`/neosco-launcher/secops/${tab}\\?scope=prod$`),
    );
    await expect(
      page.getByText(
        "This policy scope no longer exists or is outside your access.",
      ),
    ).toHaveCount(0);
    await page.unrouteAll({ behavior: "ignoreErrors" });
  }
});
