import { expect, test, type Page } from "@playwright/test";
import { createServer, type Server } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, join, resolve } from "node:path";

const distDir = resolve("dist");

const mimeTypes: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2",
  ".txt": "text/plain; charset=utf-8",
};

const curatedRules28 = [
  {
    id: "script-element",
    score: 5,
    description: "Detects HTML script tags.",
    pattern: "<script",
  },
  {
    id: "sql-union",
    score: 5,
    description: "Detects SQL UNION SELECT patterns.",
    pattern: "union\\s+select",
  },
  {
    id: "parent-directory",
    score: 3,
    description: "Detects parent directory traversal.",
    pattern: "\\.\\./",
  },
  {
    id: "active-uri",
    score: 3,
    description: "Detects javascript: URI schemes.",
    pattern: "javascript:",
  },
  {
    id: "sqli-union-select",
    score: 5,
    description: "Detects OWASP SQL UNION SELECT injection payloads.",
    pattern: "union\\s+all\\s+select",
  },
  {
    id: "sqli-blind-time",
    score: 5,
    description: "Detects time-based blind SQL injection calls.",
    pattern: "sleep\\(",
  },
  {
    id: "rce-shell-injection",
    score: 5,
    description: "Detects shell metacharacter command injection.",
    pattern: ";\\s*(sh|bash)",
  },
  ...Array.from({ length: 21 }, (_, idx) => ({
    id: `owasp-rule-${String(idx + 8).padStart(2, "0")}`,
    score: 4,
    description: `Managed OWASP baseline signature ${idx + 8}.`,
    pattern: `pattern-${idx + 8}`,
  })),
];

const sampleRateRules = [
  {
    id: "login-burst",
    pathPrefix: "/api/login",
    methods: ["POST"],
    rate: 10,
    burst: 20,
    windowSeconds: 60,
    keyBy: "ip",
    action: "block",
  },
  {
    id: "checkout-limit",
    pathPrefix: "/api/checkout",
    methods: ["POST"],
    rate: 30,
    burst: 45,
    windowSeconds: 60,
    keyBy: "ip+method",
    action: "challenge",
  },
];

const baseEffective: Record<string, unknown> = {
  stages: ["address", "country", "method", "path", "rate", "bot", "waf"],
  alwaysAllow: [],
  banExempt: [],
  allowedPaths: [],
  allowCountries: [],
  denyCountries: [],
  pathLimits: [],
  rateRules: [],
  maintenanceBypass: [],
  inFlight: 0,
  headerBytes: 8192,
  readSeconds: 30,
  browserHeaders: true,
  manageCors: false,
  origins: [],
  banAfter: 0,
  banMinutes: 15,
  waf: "block",
  challengeTTL: 15,
  challengeDifficulty: 16,
  challengeFallback: "block",
  threshold: 5,
  bodyInspectBytes: 131072,
  bodyOverflow: "detect",
  wafParanoia: 2,
  wafCategories: ["sqli", "xss", "rce"],
  wafDisabledRules: [],
  disabledRules: [],
  rules: [],
  ruleOverrides: {},
  secLangRules: [],
  exclude: [],
  wafExceptions: [],
  botMode: "block",
  botThreshold: 50,
  botExclude: [],
  verifiedBots: [],
  botThrottlePerMinute: 60,
  botBanAfter: 0,
  botReverseDns: false,
  trusted: [],
  requireProxy: false,
  allow: [],
  deny: [],
  methods: [],
  paths: [],
  urlBytes: 4096,
  bodyBytes: 0,
  perMinute: 0,
};

async function startStaticDist(): Promise<{ server: Server; origin: string }> {
  const server = createServer(async (req, res) => {
    const rawPath = (req.url ?? "/").split("?")[0];
    const rel = rawPath.replace(/^\/neosco-launcher\/?/, "");
    const candidate =
      rel && !rel.startsWith("secops") && !rel.startsWith("api")
        ? join(distDir, rel)
        : join(distDir, "index.html");
    try {
      const data = await readFile(candidate);
      res.writeHead(200, {
        "Content-Type": mimeTypes[extname(candidate)] ?? "text/html",
      });
      res.end(data);
    } catch {
      const index = await readFile(join(distDir, "index.html"));
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(index);
    }
  });
  await new Promise<void>((resolveListen) =>
    server.listen(0, "127.0.0.1", () => resolveListen()),
  );
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("Failed to bind");
  return { server, origin: `http://127.0.0.1:${addr.port}` };
}

async function mountMock(
  page: Page,
  origin: string,
  options: {
    initialAppSettings?: Record<string, unknown>;
    liveEvents?: unknown[];
  } = {},
) {
  let appSettings: Record<string, unknown> = {
    ...options.initialAppSettings,
  };
  let revisionCounter = 1;
  const postedTraffic: {
    action: string;
    environment?: string;
    app?: string;
    settings?: Record<string, unknown>;
  }[] = [];

  const makeView = (
    env: string,
    app: string,
    settingsOverride?: Record<string, unknown>,
  ) => {
    const activeSettings =
      settingsOverride ??
      (env === "prod" && app === "checkout-api" ? appSettings : {});
    return {
      settings: activeSettings,
      inherited: { ...baseEffective },
      effective: { ...baseEffective, ...activeSettings },
      curatedRules: curatedRules28,
      wafCategories: [
        { id: "sqli", name: "SQL Injection", description: "SQLi signatures" },
        {
          id: "xss",
          name: "Cross-Site Scripting",
          description: "XSS signatures",
        },
        {
          id: "rce",
          name: "Remote Code Execution",
          description: "RCE signatures",
        },
      ],
      revision: `rev-${revisionCounter}`,
      invalid: false,
      warning: "",
      decision: "allowed",
      countryOptions: ["US", "GB"],
      country: { networks: 100, failed: false },
      botOptions: ["googlebot"],
      botFeed: { networks: 10, failed: false },
      routes: [
        {
          environment: "prod",
          app: "checkout-api",
          alias: "checkout-api",
          domain: "checkout.example",
          port: 20020,
        },
      ],
    };
  };

  await page.route(`${origin}/neosco-launcher/api/v1/**`, async (route) => {
    const url = new URL(route.request().url());
    const path = url.pathname.replace(/^\/neosco-launcher\/api\/v1\//, "");

    if (path === "session") {
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          username: "secadmin",
          global: true,
          roles: {},
          csrf: "csrf-token",
          totp: false,
          setupRequired: false,
          version: "1.0.0",
        }),
      });
    }
    if (path === "overview") {
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          address: origin,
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
              apps: [{ key: "checkout-api", displayName: "checkout-api" }],
            },
          ],
        }),
      });
    }
    if (path === "fleet/spokes") {
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify([]),
      });
    }
    if (path === "events") {
      return route.fulfill({
        status: 200,
        headers: { "Content-Type": "text/event-stream" },
        body: ": keepalive\n\n",
      });
    }
    if (path === "traffic/events") {
      const events = options.liveEvents ?? [];
      const payload = JSON.stringify({
        reset: true,
        events,
        counts: { blocked: events.length },
      });
      return route.fulfill({
        status: 200,
        headers: { "Content-Type": "text/event-stream" },
        body: `data: ${payload}\n\n`,
      });
    }
    if (path === "traffic/acknowledgments") {
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify([]),
      });
    }
    if (path.startsWith("traffic/revisions")) {
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          scope: "prod/checkout-api",
          revision: `rev-${revisionCounter}`,
          revisions: [],
        }),
      });
    }
    if (path === "traffic") {
      const body = route.request().postDataJSON() as {
        action: string;
        environment?: string;
        app?: string;
        settings?: Record<string, unknown>;
      };
      postedTraffic.push(body);
      if (body.action === "save" && body.settings) {
        if (body.environment === "prod" && body.app === "checkout-api") {
          appSettings = body.settings;
        }
        revisionCounter += 1;
        return route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify(
            makeView(body.environment ?? "", body.app ?? "", body.settings),
          ),
        });
      }
      if (body.action === "preview" && body.settings) {
        return route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify(
            makeView(body.environment ?? "", body.app ?? "", body.settings),
          ),
        });
      }
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(makeView(body.environment ?? "", body.app ?? "")),
      });
    }
    return route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({}),
    });
  });

  return { postedTraffic };
}

test("Security Rules preserves API-managed rateRules and displays read-only summary card", async ({
  page,
}) => {
  const { server, origin } = await startStaticDist();
  try {
    const { postedTraffic } = await mountMock(page, origin, {
      initialAppSettings: {
        rateRules: sampleRateRules,
      },
    });

    await page.goto(
      `${origin}/neosco-launcher/secops/rules?scope=prod%2Fcheckout-api`,
    );

    const summary = page.getByLabel("API-managed rate rules");
    await expect(summary).toBeVisible();
    await expect(summary).toContainText("API-managed rate rules (2)");
    await expect(summary).toContainText("/api/login");
    await expect(summary).toContainText("/api/checkout");
    await expect(summary).toContainText("challenge");

    // Edit an unrelated field (WAF threshold) and save
    await page.getByRole("checkbox", { name: "WAF threshold" }).check();
    await page.getByLabel("WAF threshold override").fill("8");

    if (process.env.CAPTURE_SCREENSHOTS) {
      await summary.scrollIntoViewIfNeeded();
      await page.screenshot({
        path: "/tmp/security-rules-rate-rules.png",
      });
    }

    await page.getByRole("button", { name: "Preview rules" }).click();
    await page.getByRole("button", { name: "Apply policy" }).click();
    await expect(page.getByText("Policy saved")).toBeVisible();

    const saveCall = postedTraffic.filter((p) => p.action === "save").at(-1);
    expect(saveCall?.settings?.threshold).toBe(8);
    expect(saveCall?.settings?.rateRules).toEqual(sampleRateRules);
  } finally {
    server.closeAllConnections();
    server.close();
  }
});

test("WAF tab exposes all 18 WAF fields, all 28 curated rules in RuleOverridesEditor, and preserves legacy disabledRules and rateRules", async ({
  page,
}) => {
  const { server, origin } = await startStaticDist();
  try {
    const { postedTraffic } = await mountMock(page, origin, {
      initialAppSettings: {
        rateRules: sampleRateRules,
        disabledRules: ["parent-directory"],
      },
    });

    await page.goto(
      `${origin}/neosco-launcher/secops/waf?scope=prod%2Fcheckout-api`,
    );

    await expect(
      page.getByRole("heading", { name: "Web application firewall (WAF)" }),
    ).toBeVisible();
    await expect(
      page.getByText("Curated rules (28) and per-rule overrides"),
    ).toBeVisible();

    // Verify modern WAF controls are present on the WAF tab
    for (const label of [
      "WAF mode",
      "WAF paranoia level",
      "Non-browser challenge fallback",
      "WAF threshold",
      "Challenge difficulty (bits)",
      "Challenge clearance minutes",
      "WAF body inspection limit",
      "WAF body overflow action",
      "Managed WAF rule categories",
      "Disabled curated rule IDs",
      "Per-rule WAF overrides",
      "Custom WAF rules",
      "SecLang WAF rules",
      "Scoped WAF exceptions",
      "WAF exclusions (legacy)",
      "Automatic ban threshold",
      "Initial ban minutes",
    ]) {
      await expect(page.getByRole("checkbox", { name: label })).toBeVisible();
    }

    // Legacy disabledRules are surfaced clearly
    await expect(
      page.getByText(/Legacy disabledRules active at this scope/),
    ).toContainText("parent-directory");

    // Enable Per-rule WAF overrides and verify all 28 curated rules are listed
    await page
      .getByRole("checkbox", { name: "Per-rule WAF overrides" })
      .check();
    await expect(
      page.locator(".summary-table").getByText("Showing 28 of 28 rules"),
    ).toBeVisible();
    await page
      .getByLabel("Override mode for sqli-blind-time")
      .selectOption("block");

    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({
        path: "/tmp/waf-tab-unified.png",
        fullPage: true,
      });
    }

    // Save and verify both rateRules and legacy disabledRules are preserved untouched
    await page.getByRole("button", { name: "Preview WAF rules" }).click();
    await page.getByRole("button", { name: "Apply policy" }).click();
    await expect(page.getByText("WAF policy saved")).toBeVisible();

    const firstSave = postedTraffic.filter((p) => p.action === "save").at(-1);
    expect(firstSave?.settings?.ruleOverrides).toEqual({
      "sqli-blind-time": "block",
    });
    expect(firstSave?.settings?.rateRules).toEqual(sampleRateRules);
    expect(firstSave?.settings?.disabledRules).toEqual(["parent-directory"]);

    // Explicitly migrate legacy disabledRules into wafDisabledRules
    await page
      .getByRole("button", {
        name: "Migrate legacy entries to wafDisabledRules",
      })
      .click();
    await page.getByRole("button", { name: "Preview WAF rules" }).click();
    await page.getByRole("button", { name: "Apply policy" }).click();
    await expect(page.getByText("WAF policy saved")).toBeVisible();

    const secondSave = postedTraffic.filter((p) => p.action === "save").at(-1);
    expect(secondSave?.settings?.wafDisabledRules).toEqual([
      "parent-directory",
    ]);
    expect(secondSave?.settings?.disabledRules).toBeUndefined();
    expect(secondSave?.settings?.rateRules).toEqual(sampleRateRules);
  } finally {
    server.closeAllConnections();
    server.close();
  }
});

test("Live Traffic supports bot stage filter, stage-aware WAF vs bot triage, and curated/bot descriptions", async ({
  page,
}) => {
  const { server, origin } = await startStaticDist();
  try {
    await mountMock(page, origin, {
      liveEvents: [
        {
          id: 101,
          at: Date.now() - 2000,
          environment: "prod",
          app: "checkout-api",
          action: "blocked",
          method: "POST",
          path: "/api/checkout",
          status: 403,
          stage: "waf",
          source: "prod/checkout-api",
          reason: "WAF block",
          address: "198.51.100.12",
          score: 5,
          threshold: 5,
          matches: [{ id: "sqli-union-select", score: 5 }],
        },
        {
          id: 102,
          at: Date.now() - 1000,
          environment: "prod",
          app: "checkout-api",
          action: "blocked",
          method: "GET",
          path: "/api/health",
          status: 403,
          stage: "bot",
          source: "prod/checkout-api",
          reason: "bot block",
          address: "203.0.113.42",
          score: 60,
          threshold: 50,
          matches: [{ id: "bot-headless-ua", score: 60 }],
        },
      ],
    });

    await page.goto(`${origin}/neosco-launcher/secops/live`);

    // Both events visible with dynamic curated rule + bot signal descriptions
    await expect(page.locator("article.release")).toHaveCount(2);
    await expect(
      page.getByText("Detects OWASP SQL UNION SELECT injection payloads."),
    ).toBeVisible();
    await expect(
      page.getByText(
        "User-Agent matched a known headless browser or automation framework.",
      ),
    ).toBeVisible();

    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({
        path: "/tmp/live-traffic-bot-waf.png",
        fullPage: true,
      });
    }

    // Filter by Stage = bot
    await page.getByLabel("Stage").selectOption("bot");
    await expect(page.locator("article.release")).toHaveCount(1);
    const botCard = page.locator("article.release").first();
    await expect(botCard).toContainText("/api/health");
    await expect(
      botCard.getByRole("button", { name: /Exclude .* on path/ }),
    ).toHaveCount(0);
    await expect(
      botCard.getByRole("button", { name: "Exclude path from bot mitigation" }),
    ).toBeVisible();

    // Stage bot exclusion -> navigates to Security rules with botExclude staged
    await botCard
      .getByRole("button", { name: "Exclude path from bot mitigation" })
      .click();
    await expect
      .poll(() => new URL(page.url()).pathname + new URL(page.url()).search)
      .toBe("/neosco-launcher/secops/rules?scope=prod%2Fcheckout-api");
    await expect(page.getByText(/Staged bot exclusion/)).toContainText(
      "/api/health",
    );
    await expect(page.getByLabel("Bot exclusions override")).toHaveValue(
      "/api/health",
    );

    // Go back to Live Traffic and stage WAF exception on the waf event
    await page.getByRole("link", { name: "Live traffic", exact: true }).click();
    await page.getByLabel("Stage").selectOption("waf");
    await expect(page.locator("article.release")).toHaveCount(1);
    const wafCard = page.locator("article.release").first();
    await expect(
      wafCard.getByRole("button", { name: "Exclude path from bot mitigation" }),
    ).toHaveCount(0);
    await wafCard.getByRole("button", { name: "Exclude rule on path" }).click();

    await expect
      .poll(() => new URL(page.url()).pathname + new URL(page.url()).search)
      .toBe("/neosco-launcher/secops/waf?scope=prod%2Fcheckout-api");
    await expect(page.getByText(/Staged WAF exception/)).toContainText(
      "sqli-union-select",
    );
    await expect(page.getByText(/Staged WAF exception/)).toContainText(
      "POST /api/checkout",
    );
    await expect(page.getByLabel("HTTP methods")).toHaveValue("POST");
    await expect(page.getByLabel("Path matchers")).toHaveValue("/api/checkout");
    await expect(page.getByLabel("Rule IDs", { exact: true })).toHaveValue(
      "sqli-union-select",
    );

    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({
        path: "/tmp/waf-tab-staged-exception.png",
        fullPage: true,
      });
    }
  } finally {
    server.closeAllConnections();
    server.close();
  }
});
