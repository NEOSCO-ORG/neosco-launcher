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

type TrafficSettings = Record<string, unknown>;

async function mountSecOpsMock(
  page: Page,
  options?: {
    initialGlobalSettings?: TrafficSettings;
    initialProdSettings?: TrafficSettings;
    rollbackEffective?: TrafficSettings;
  },
) {
  const now = Math.floor(Date.now() / 1000);
  const distDir = resolve("dist");
  const baseOrigin = "http://127.0.0.1:20000";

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

  let globalSettings: TrafficSettings = {
    waf: "challenge",
    ...options?.initialGlobalSettings,
  };
  let prodSettings: TrafficSettings = {
    ...options?.initialProdSettings,
  };
  let revisionCounter = 1;
  let revisionsFetchCount = 0;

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
      id: "ban-manual-prod-1",
      environment: "prod",
      app: "billing-api",
      address: "203.0.113.55",
      expires: now + 1800,
      level: 1,
      source: "manual",
      reason: "Incident containment",
      actor: "admin",
    },
    {
      id: "ban-manual-staging-1",
      environment: "staging",
      app: "web-portal",
      address: "203.0.113.99",
      expires: now + 1800,
      level: 1,
      source: "manual",
      reason: "Staging block",
      actor: "admin",
    },
  ];

  const postedTraffic: Record<string, unknown>[] = [];
  const postedRollbacks: Record<string, unknown>[] = [];
  const postedBans: Record<string, unknown>[] = [];

  const routes = [
    {
      environment: "prod",
      app: "billing-api",
      alias: "billing",
      domain: "billing.example.test",
      port: 20017,
    },
  ];

  const makeView = (
    env: string,
    overrideSettings?: TrafficSettings,
    warning = "",
  ) => {
    const inherited =
      env === "prod" ? { ...defaults, ...globalSettings } : { ...defaults };
    const settings =
      overrideSettings ?? (env === "prod" ? prodSettings : globalSettings);
    const effective = { ...inherited, ...settings };
    return {
      settings,
      inherited,
      effective,
      revision: `rev-${revisionCounter}`,
      invalid: false,
      warning,
      decision: "allowed",
      countryOptions: ["US", "CA", "DE"],
      country: { networks: 100, failed: false },
      routes,
      curatedRules: [
        {
          id: "script-element",
          score: 5,
          description: "Blocks inline script tags",
          pattern: "<script",
        },
      ],
    };
  };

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
            apps: [{ key: "billing-api", displayName: "Billing API" }],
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

    if (apiPath === "traffic") {
      const env = url.searchParams.get("environment") ?? "";
      if (req.method() === "GET") {
        return json(makeView(env));
      }
      const body = JSON.parse(req.postData() || "{}") as Record<
        string,
        unknown
      >;
      postedTraffic.push(body);
      const targetEnv = String(body.environment ?? "");
      const nextSettings = (body.settings as TrafficSettings) ?? {};
      if (body.action === "preview") {
        return json(makeView(targetEnv, nextSettings));
      }
      if (body.action === "save") {
        revisionCounter += 1;
        if (targetEnv === "prod") {
          prodSettings = nextSettings;
        } else {
          globalSettings = nextSettings;
        }
        return json(makeView(targetEnv));
      }
      return json(makeView(targetEnv));
    }

    if (apiPath === "traffic/revisions") {
      revisionsFetchCount += 1;
      return json({
        revision: `rev-${revisionCounter}`,
        revisions: [
          {
            id: 1,
            version: 1,
            action: "save",
            actor: "admin",
            createdAt: new Date((now - 300) * 1000).toISOString(),
            diff: [
              {
                field: "waf",
                before: "detect",
                after: "block",
                beforeInherited: false,
                afterInherited: false,
              },
            ],
          },
        ],
      });
    }

    if (apiPath === "traffic/rollback") {
      const body = JSON.parse(req.postData() || "{}") as Record<
        string,
        unknown
      >;
      postedRollbacks.push(body);
      const targetEnv = String(body.environment ?? "");
      const view = makeView(
        targetEnv,
        options?.rollbackEffective ?? { waf: "detect" },
        "This rollback may allow traffic that the current policy restricts.",
      );
      if (options?.rollbackEffective) {
        view.effective = { ...view.effective, ...options.rollbackEffective };
      }
      if (body.action === "apply") {
        revisionCounter += 1;
        view.revision = `rev-${revisionCounter}`;
      }
      return json({
        targetVersion: Number(body.version ?? 1),
        diff: [
          {
            field: "waf",
            before: "challenge",
            after: "detect",
            beforeInherited: false,
            afterInherited: false,
          },
        ],
        view,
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
      return route.fulfill({ status: 204 });
    }

    return json([]);
  });

  return {
    baseOrigin,
    postedTraffic,
    postedRollbacks,
    postedBans,
    getRevisionsFetchCount: () => revisionsFetchCount,
  };
}

test("PolicyHistory rollback ConfirmDialog shows TargetNodeBadge, unsaved-draft warning, and blocks until country-lockout checkbox is checked", async ({
  page,
}) => {
  const { baseOrigin, postedRollbacks } = await mountSecOpsMock(page, {
    rollbackEffective: {
      allowCountries: ["CA"],
      denyCountries: ["CA"],
    },
  });

  await page.goto(`${baseOrigin}/neosco-launcher/secops/rules`);
  await expect(
    page.getByRole("heading", { name: "Security rules" }),
  ).toBeVisible();

  // Make local form dirty before previewing rollback.
  await page
    .getByRole("button", { name: "Traffic limits", exact: true })
    .click();
  await page.getByRole("checkbox", { name: "Requests per minute" }).check();
  await page.getByLabel("Requests per minute override").fill("50");

  const history = page.locator("#history");
  await history.getByRole("button", { name: "Preview rollback to v1" }).click();
  const preview = history.getByRole("region", { name: "Rollback preview" });
  await expect(preview).toBeVisible();

  await preview.getByRole("button", { name: "Rollback to v1" }).click();
  const dialog = page.getByRole("dialog", { name: "Confirm policy rollback" });
  await expect(dialog).toBeVisible();

  // TargetNodeBadge, unsaved-draft warning, changed fields, and affected routes are displayed.
  await expect(dialog.locator(".target-node-badge")).toBeVisible();
  await expect(dialog).toContainText("You have unsaved local edits");
  await expect(dialog).toContainText("WAF mode · challenge → detect");
  await expect(dialog).toContainText("prod/billing-api");
  await expect(dialog).toContainText("Denied countries take priority");

  // Confirm button is disabled until the country-lockout checkbox is checked.
  const confirmButton = dialog.getByRole("button", {
    name: "Confirm rollback to v1",
  });
  await expect(confirmButton).toBeDisabled();

  if (process.env.CAPTURE_SCREENSHOTS === "1") {
    await page.screenshot({ path: "/tmp/rollback-confirm-dialog.png" });
  }

  await dialog.getByLabel(/every allowed country will be blocked/).check();
  await expect(confirmButton).toBeEnabled();
  await confirmButton.click();

  await expect(dialog).toBeHidden();
  expect(postedRollbacks.at(-1)).toMatchObject({
    action: "apply",
    version: 1,
  });
});

test("Traffic.tsx gates protection downgrades on non-Global scope behind ConfirmDialog while allowing non-downgrade edits directly", async ({
  page,
}) => {
  const { baseOrigin, postedTraffic } = await mountSecOpsMock(page, {
    initialProdSettings: { disabledRules: ["sample-rule"], rateRules: [] },
  });
  await page.goto(`${baseOrigin}/neosco-launcher/secops/rules`);

  // Switch to Production (non-Global) scope.
  await page.getByLabel("Policy scope").selectOption("prod");
  await expect(
    page.getByRole("heading", { name: "Security rules" }),
  ).toBeVisible();

  // Non-Global, non-downgrade edit applies directly without ConfirmDialog.
  await page
    .getByRole("button", { name: "Traffic limits", exact: true })
    .click();
  await page.getByRole("checkbox", { name: "Requests per minute" }).check();
  await page.getByLabel("Requests per minute override").fill("90");
  await page.getByRole("button", { name: "Preview rules" }).click();
  await page.getByRole("button", { name: "Apply policy" }).click();
  await expect(page.getByText("Policy saved")).toBeVisible();
  expect(postedTraffic.filter((p) => p.action === "save")).toHaveLength(1);

  expect(
    postedTraffic.find((p) => p.action === "save")?.settings,
  ).toMatchObject({ disabledRules: ["sample-rule"], rateRules: [] });
  // Turning off bot protection on Production requires ConfirmDialog.
  await page
    .getByRole("button", { name: "Bot mitigation", exact: true })
    .click();
  await page.getByRole("checkbox", { name: "Bot mitigation mode" }).check();
  await page.getByLabel("Bot mitigation mode override").selectOption("off");
  await page.getByRole("button", { name: "Preview rules" }).click();
  await page.getByRole("button", { name: "Apply policy" }).click();

  const dialog = page.getByRole("dialog", { name: "Confirm policy apply" });
  await expect(dialog).toBeVisible();
  await expect(dialog.locator(".target-node-badge")).toBeVisible();
  await expect(dialog).toContainText("turns bot mitigation off");

  if (process.env.CAPTURE_SCREENSHOTS === "1") {
    await page.screenshot({ path: "/tmp/traffic-downgrade-dialog.png" });
  }

  await dialog.getByRole("button", { name: "Apply policy" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByText("Policy saved")).toBeVisible();
  expect(postedTraffic.filter((p) => p.action === "save")).toHaveLength(2);
});

test("WafEditor preserves challenge mode, invalidates traffic-revisions on save, and gates Global/WAF-off saves with ConfirmDialog", async ({
  page,
}) => {
  const { baseOrigin, postedTraffic, getRevisionsFetchCount } =
    await mountSecOpsMock(page, {
      initialGlobalSettings: { waf: "challenge" },
    });

  // Load Security rules first so traffic-revisions query is populated in cache.
  await page.goto(`${baseOrigin}/neosco-launcher/secops/rules`);
  await expect(page.locator("#history")).toContainText("v1 · Saved · admin");
  const initialRevisionFetches = getRevisionsFetchCount();

  // Navigate to WAF tab; challenge mode must be selected.
  await page.getByRole("link", { name: "WAF", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Web application firewall (WAF)" }),
  ).toBeVisible();
  const wafModeSelect = page.getByLabel("WAF mode override");
  await expect(wafModeSelect).toHaveValue("challenge");

  // Edit threshold without changing WAF mode; challenge must be preserved and Global ConfirmDialog shown.
  await page.getByRole("checkbox", { name: "WAF threshold" }).check();
  await page.getByLabel("WAF threshold override").fill("7");
  await page.getByRole("button", { name: "Preview WAF rules" }).click();
  await page.getByRole("button", { name: "Apply policy" }).click();

  const dialog = page.getByRole("dialog", { name: "Confirm WAF policy apply" });
  await expect(dialog).toBeVisible();
  await expect(dialog.locator(".target-node-badge")).toBeVisible();
  await expect(dialog).toContainText("Global scope changes apply");
  await dialog.getByRole("button", { name: "Apply policy" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByText("WAF policy saved")).toBeVisible();

  const lastSave = postedTraffic.filter((p) => p.action === "save").at(-1);
  expect(lastSave?.settings).toMatchObject({ waf: "challenge", threshold: 7 });

  // Return to Security rules and verify traffic-revisions was invalidated and refetched.
  await page.getByRole("link", { name: "Security rules", exact: true }).click();
  await expect
    .poll(() => getRevisionsFetchCount())
    .toBeGreaterThan(initialRevisionFetches);
});

test("Blocklist flush dialog reports exact counts and requires acknowledgement checkbox when sourceFilter hides manual bans", async ({
  page,
}) => {
  const { baseOrigin, postedBans } = await mountSecOpsMock(page);
  await page.goto(`${baseOrigin}/neosco-launcher/secops/bans`);

  // Filter to prod + automatic bans only (hides 1 manual ban in prod).
  await page.getByLabel("Filter environment").selectOption("prod");
  await page.getByLabel("Filter source").selectOption("auto");
  await expect(
    page.getByText("prod/billing-api · 198.51.100.10"),
  ).toBeVisible();
  await expect(page.getByText("prod/billing-api · 203.0.113.55")).toBeHidden();

  await page.getByRole("button", { name: "Flush matching scope/rule" }).click();
  const flushDialog = page.getByRole("dialog", {
    name: "Flush temporary bans",
  });
  await expect(flushDialog).toBeVisible();
  await expect(flushDialog.locator(".target-node-badge")).toBeVisible();
  await expect(flushDialog).toContainText("Showing 1 matching ban");
  await expect(flushDialog).toContainText("2 total matching bans");
  await expect(flushDialog).toContainText("hides 1 manual ban");

  const confirmFlush = flushDialog.getByRole("button", { name: "Flush bans" });
  await expect(confirmFlush).toBeDisabled();

  if (process.env.CAPTURE_SCREENSHOTS === "1") {
    await page.screenshot({ path: "/tmp/blocklist-flush-warning-dialog.png" });
  }

  await flushDialog.getByLabel(/delete 1 hidden manual ban/).check();
  await expect(confirmFlush).toBeEnabled();
  await confirmFlush.click();
  await expect(flushDialog).toBeHidden();
  expect(postedBans.at(-1)).toEqual({
    action: "flush",
    environment: "prod",
  });

  // Verify manual ban form opens ConfirmDialog with TargetNodeBadge and cancels cleanly without mutating.
  await page.getByText("Add manual temporary ban").click();
  await page.getByLabel("IP address").fill("192.0.2.77");
  await page.getByLabel("Duration (minutes)").fill("20");
  await page.getByLabel("Reason").fill("Credential stuffing");
  await page.getByRole("button", { name: "Add manual ban" }).click();

  const manualDialog = page.getByRole("dialog", {
    name: "Confirm manual temporary ban",
  });
  await expect(manualDialog).toBeVisible();
  await expect(manualDialog.locator(".target-node-badge")).toBeVisible();
  await expect(manualDialog).toContainText("192.0.2.77");
  await expect(manualDialog).toContainText("20 minutes");
  await expect(manualDialog).toContainText("Credential stuffing");

  if (process.env.CAPTURE_SCREENSHOTS === "1") {
    await page.screenshot({ path: "/tmp/blocklist-manual-ban-dialog.png" });
  }

  const countBeforeCancel = postedBans.length;
  await manualDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(manualDialog).toBeHidden();
  expect(postedBans).toHaveLength(countBeforeCancel);
});
