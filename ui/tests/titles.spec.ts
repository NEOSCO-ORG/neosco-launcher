import { expect, test } from "@playwright/test";
import { execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  getSectionMeta,
  resolveRouteTitle,
  routeRequiresOverview,
  sectionMeta,
  type LauncherRoute,
} from "../src/navigation";

const baseRoute: LauncherRoute = {
  section: "Environments",
  environment: "",
  application: "",
  view: "",
  sub: "",
  scopeEnv: "",
  scopeApp: "",
  launcher: "",
};

test("resolveRouteTitle formats all sections, nested views, remote context, and fallbacks", () => {
  const sections = [
    "Environments",
    "Users",
    "Shared secrets",
    "Audit log",
    "Public status",
    "Fleet",
    "Alerts",
    "SecOps",
    "Metrics",
    "Security",
    "Installation",
  ];
  for (const section of sections) {
    expect(resolveRouteTitle({ ...baseRoute, section })).toBe(
      `${section} - Neosco Launcher`,
    );
  }

  expect(
    resolveRouteTitle(
      { ...baseRoute, section: "Environments", environment: "prod" },
      { environmentName: "Production" },
    ),
  ).toBe("Applications - Production - Neosco Launcher");
  expect(
    resolveRouteTitle(
      {
        ...baseRoute,
        section: "Environments",
        environment: "prod",
        view: "databases",
      },
      { environmentName: "Production" },
    ),
  ).toBe("Databases - Production - Neosco Launcher");
  expect(
    resolveRouteTitle(
      {
        ...baseRoute,
        section: "Environments",
        environment: "prod",
        view: "sources",
      },
      { environmentName: "Production" },
    ),
  ).toBe("Release sources - Production - Neosco Launcher");
  expect(
    resolveRouteTitle(
      {
        ...baseRoute,
        section: "Environments",
        environment: "prod",
        application: "billing-api",
      },
      { environmentName: "Production", launcherName: "Edge EU" },
    ),
  ).toBe("billing-api - Production - Edge EU - Neosco Launcher");

  for (const [sub, label] of [
    ["rules", "Security rules"],
    ["waf", "WAF"],
    ["pages", "Error pages"],
    ["analytics", "Analytics"],
    ["live", "Live traffic"],
    ["bans", "Blocklist"],
  ] as const) {
    expect(resolveRouteTitle({ ...baseRoute, section: "SecOps", sub })).toBe(
      `${label} - SecOps - Neosco Launcher`,
    );
  }

  expect(
    resolveRouteTitle(
      { ...baseRoute, section: "Alerts", launcher: "edge-eu" },
      { launcherName: "Edge EU" },
    ),
  ).toBe("Alerts - Edge EU - Neosco Launcher");

  expect(
    resolveRouteTitle(
      { ...baseRoute, launcher: "edge-eu" },
      { launcherName: "Edge EU", switchingLauncher: true },
    ),
  ).toBe("Switching launcher - Edge EU - Neosco Launcher");
  expect(resolveRouteTitle(baseRoute, { connectionError: true })).toBe(
    "Local launcher unavailable - Neosco Launcher",
  );
  expect(
    resolveRouteTitle(
      { ...baseRoute, launcher: "edge-eu" },
      { launcherName: "Edge EU", connectionError: true },
    ),
  ).toBe("Edge EU unavailable - Neosco Launcher");
  expect(resolveRouteTitle({ ...baseRoute, unavailable: true })).toBe(
    "Destination unavailable - Neosco Launcher",
  );
  expect(
    resolveRouteTitle({
      ...baseRoute,
      unavailable: true,
      invalidScope: true,
    }),
  ).toBe("Policy link is invalid - Neosco Launcher");
  expect(
    resolveRouteTitle({
      ...baseRoute,
      unavailable: true,
      invalidLauncher: true,
    }),
  ).toBe("Launcher link is invalid - Neosco Launcher");
  expect(
    resolveRouteTitle({
      ...baseRoute,
      unavailable: true,
      invalidScope: true,
      invalidLauncher: true,
    }),
  ).toBe("Link is invalid - Neosco Launcher");
});

test("sectionMeta and resolveRouteTitle exempt hub and mixed sections from overview connectionError", () => {
  expect(sectionMeta.Fleet).toEqual({
    scope: "hub",
    requiresOverview: false,
  });
  expect(sectionMeta.Security).toEqual({
    scope: "mixed",
    requiresOverview: false,
  });
  for (const section of [
    "Environments",
    "Users",
    "Shared secrets",
    "Audit log",
    "Public status",
    "Alerts",
    "SecOps",
    "Metrics",
    "Installation",
  ] as const) {
    expect(sectionMeta[section]).toEqual({
      scope: "launcher",
      requiresOverview: true,
    });
    expect(routeRequiresOverview({ ...baseRoute, section })).toBe(true);
  }
  expect(getSectionMeta("Unknown")).toEqual({
    scope: "launcher",
    requiresOverview: true,
  });
  expect(routeRequiresOverview({ ...baseRoute, section: "Fleet" })).toBe(false);
  expect(routeRequiresOverview({ ...baseRoute, section: "Security" })).toBe(
    false,
  );
  expect(
    routeRequiresOverview({
      ...baseRoute,
      section: "Fleet",
      environment: "prod",
    }),
  ).toBe(true);

  expect(
    resolveRouteTitle(
      { ...baseRoute, section: "Fleet", launcher: "edge-eu" },
      { launcherName: "Edge EU", connectionError: true },
    ),
  ).toBe("Fleet - Edge EU - Neosco Launcher");
  expect(
    resolveRouteTitle(
      { ...baseRoute, section: "Security", launcher: "edge-eu" },
      { launcherName: "Edge EU", connectionError: true },
    ),
  ).toBe("Security - Edge EU - Neosco Launcher");
  expect(
    resolveRouteTitle(
      {
        ...baseRoute,
        section: "Fleet",
        launcher: "edge-eu",
        unavailable: true,
      },
      { launcherName: "Edge EU", connectionError: true },
    ),
  ).toBe("Destination unavailable - Edge EU - Neosco Launcher");
  expect(
    resolveRouteTitle(
      {
        ...baseRoute,
        section: "Fleet",
        unavailable: true,
        invalidLauncher: true,
      },
      { connectionError: true },
    ),
  ).toBe("Launcher link is invalid - Neosco Launcher");
  expect(
    resolveRouteTitle(
      { ...baseRoute, section: "Installation", launcher: "edge-eu" },
      { launcherName: "Edge EU", connectionError: true },
    ),
  ).toBe("Edge EU unavailable - Neosco Launcher");
  expect(
    resolveRouteTitle(
      {
        ...baseRoute,
        section: "Environments",
        environment: "prod",
        launcher: "edge-eu",
      },
      {
        environmentName: "Production",
        launcherName: "Edge EU",
        connectionError: true,
      },
    ),
  ).toBe("Edge EU unavailable - Neosco Launcher");
});

test("web console updates document.title across auth, sections, subviews, and fallback states", async ({
  page,
}) => {
  test.slow();
  const binary = resolve("../bin/neosco-launcher");
  const dir = await mkdtemp(join(tmpdir(), "neosco-titles-"));
  const env = {
    ...process.env,
    NEOSCO_DATA_DIR: join(dir, "data"),
    NEOSCO_PUBLIC_PORT: "0",
    NEOSCO_ADMIN_PORT: "20005",
    NEOSCO_PORT_START: "20000",
    NEOSCO_PORT_END: "29999",
    NEOSCO_BLOCK_SIZE: "16",
    NEOSCO_COUNTRY_DATA_URLS: "off",
  };
  const password = randomUUID();
  const engine = spawn(binary, ["serve"], {
    env,
    stdio: ["ignore", "pipe", "inherit"],
  });
  const closed = once(engine, "close");

  try {
    const line = await Promise.race([
      once(engine.stdout, "data").then(([data]) => String(data)),
      closed.then(() => {
        throw Error("Launcher stopped before startup");
      }),
    ]);
    const url = line.trim().split(" ").at(-1)!;

    // Connecting state while session query is held
    let releaseSession!: () => void;
    const heldSession = new Promise<void>((done) => {
      releaseSession = done;
    });
    await page.route(
      "**/api/v1/session",
      async (route) => {
        await heldSession;
        await route.continue();
      },
      { times: 1 },
    );
    await page.goto(url);
    await expect(page).toHaveTitle("Connecting - Neosco Launcher");
    expect(await page.locator("head title").count()).toBe(1);
    releaseSession();

    // First-run setup view
    await expect(
      page.getByRole("heading", { name: "Set up your launcher" }),
    ).toBeVisible();
    await expect(page).toHaveTitle("Set up your launcher - Neosco Launcher");
    expect(await page.locator("head title").count()).toBe(1);

    const code = execFileSync(binary, ["setup-code"], {
      env,
      encoding: "utf8",
    }).trim();
    await page.getByLabel("Setup code").fill(code);
    await page.getByLabel("Username").fill("alex");
    await page.getByLabel("Password", { exact: true }).fill(password);
    await page.getByRole("button", { name: "Create administrator" }).click();

    await expect(
      page.getByRole("heading", { name: "Environments", exact: true }),
    ).toBeVisible();
    await expect(page).toHaveTitle("Environments - Neosco Launcher");

    // Create an environment to test nested environment views
    await page
      .getByRole("button", { name: "Create your first environment" })
      .click();
    await page
      .getByRole("dialog")
      .getByLabel("Display name")
      .fill("Production");
    await page
      .getByRole("dialog")
      .getByRole("button", { name: "Create environment" })
      .click();
    await expect(
      page.getByRole("heading", { name: "Production" }),
    ).toBeVisible();

    // Verify all 11 top-level sections
    for (const section of [
      "Users",
      "Shared secrets",
      "Audit log",
      "Public status",
      "Fleet",
      "Alerts",
      "SecOps",
      "Metrics",
      "Security",
      "Installation",
      "Environments",
    ]) {
      await page.getByRole("button", { name: section, exact: true }).click();
      await expect(page).toHaveTitle(`${section} - Neosco Launcher`);
    }

    // Verify all 6 SecOps sub-tabs
    await page.getByRole("button", { name: "SecOps", exact: true }).click();
    await expect(page).toHaveTitle("SecOps - Neosco Launcher");
    for (const label of [
      "Security rules",
      "WAF",
      "Error pages",
      "Analytics",
      "Live traffic",
      "Blocklist",
    ]) {
      await page.getByRole("link", { name: label, exact: true }).click();
      await expect(page).toHaveTitle(`${label} - SecOps - Neosco Launcher`);
    }

    // Verify nested environment views (Applications, Databases, Release sources, app detail)
    await page.goto(`${url}environments/production`);
    await expect(page).toHaveTitle(
      "Applications - Production - Neosco Launcher",
    );
    await page.goto(`${url}environments/production/databases`);
    await expect(page).toHaveTitle("Databases - Production - Neosco Launcher");
    await page.goto(`${url}environments/production/sources`);
    await expect(page).toHaveTitle(
      "Release sources - Production - Neosco Launcher",
    );
    await page.goto(`${url}environments/production/apps/web-app`);
    await expect(page).toHaveTitle("web-app - Production - Neosco Launcher");

    // Verify unavailable and invalid link states
    await page.goto(`${url}nonexistent-section`);
    await expect(page).toHaveTitle("Destination unavailable - Neosco Launcher");
    await page.goto(`${url}secops/rules?scope=INVALID!`);
    await expect(page).toHaveTitle("Policy link is invalid - Neosco Launcher");
    await page.goto(`${url}environments?launcher=INVALID!`);
    await expect(page).toHaveTitle(
      "Launcher link is invalid - Neosco Launcher",
    );
    await page.goto(`${url}secops/rules?scope=INVALID!&launcher=INVALID!`);
    await expect(page).toHaveTitle("Link is invalid - Neosco Launcher");

    // Sign out and verify Sign in title
    await page.goto(`${url}environments`);
    await expect(page).toHaveTitle("Environments - Neosco Launcher");
    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(
      page.getByRole("heading", { name: "Welcome back" }),
    ).toBeVisible();
    await expect(page).toHaveTitle("Sign in - Neosco Launcher");

    // Session error state
    await page.route(
      "**/api/v1/session",
      (route) =>
        route.fulfill({
          status: 503,
          contentType: "application/json",
          body: JSON.stringify({ error: "Launcher temporarily unavailable" }),
        }),
      { times: 1 },
    );
    await page.reload();
    await expect(page.getByRole("alert")).toBeVisible();
    await expect(page).toHaveTitle("Connection error - Neosco Launcher");
    expect(await page.locator("head title").count()).toBe(1);

    await page.goto("about:blank");
  } finally {
    engine.kill("SIGTERM");
    await closed;
    await rm(dir, { recursive: true, force: true });
  }
});
