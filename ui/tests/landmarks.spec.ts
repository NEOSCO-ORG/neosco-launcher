import { expect, test, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

async function expectNoStructuralAxeViolations(page: Page) {
  const results = await new AxeBuilder({ page })
    .withRules([
      "landmark-one-main",
      "landmark-banner-is-top-level",
      "landmark-no-duplicate-banner",
      "landmark-no-duplicate-main",
      "landmark-unique",
      "page-has-heading-one",
      "heading-order",
      "aria-allowed-role",
      "aria-valid-attr-value",
      "list",
      "listitem",
      "region",
    ])
    .analyze();
  expect(results.violations).toEqual([]);
}

test("semantic shell landmarks, breadcrumbs, SecOps navigation, headings, and fieldset legend meet WCAG 2.2", async ({
  page,
}) => {
  test.slow();
  const binary = resolve("../bin/neosco-launcher");
  const dir = await mkdtemp(join(tmpdir(), "neosco-landmarks-"));
  const env = {
    ...process.env,
    NEOSCO_DATA_DIR: join(dir, "data"),
    NEOSCO_PUBLIC_PORT: "0",
    NEOSCO_ADMIN_PORT: "20007",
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
    await page.setViewportSize({ width: 1280, height: 800 });

    // 1. Bootstrap connecting state: native <main> without role="status", single <h1>, StatusRegion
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
    await expect(
      page.getByRole("heading", {
        level: 1,
        name: "Connecting to the local launcher",
      }),
    ).toBeVisible();
    await expect(page.locator("main")).toHaveCount(1);
    await expect(page.locator("main")).not.toHaveAttribute("role");
    await expect(page.locator('main [role="status"]')).toContainText(
      "Connecting to the local launcher…",
    );
    await expectNoStructuralAxeViolations(page);
    releaseSession();

    // Complete first-run setup
    await expect(
      page.getByRole("heading", { name: "Set up your launcher" }),
    ).toBeVisible();
    const setupCode = execFileSync(binary, ["setup-code"], {
      env,
      encoding: "utf8",
    }).trim();
    await page.getByLabel("Setup code").fill(setupCode);
    await page.getByLabel("Username").fill("admin");
    await page.getByLabel("Password", { exact: true }).fill(password);
    await page.getByRole("button", { name: "Create administrator" }).click();

    // 2. Workspace shell landmarks & breadcrumbs (Environments)
    await expect(
      page.getByRole("heading", { level: 1, name: "Environments" }),
    ).toBeVisible();
    await expect(page.getByRole("banner")).toHaveCount(1);
    await expect(page.getByRole("main")).toHaveCount(1);
    await expect(page.locator("main header")).toHaveCount(0);
    await expect(page.locator("main#main-content")).toHaveAttribute(
      "tabindex",
      "-1",
    );
    const breadcrumbNav = page.getByRole("navigation", { name: "Breadcrumb" });
    await expect(breadcrumbNav).toBeVisible();
    await expect(breadcrumbNav.locator("ol > li")).toHaveCount(2);
    await expect(breadcrumbNav.locator('[aria-current="page"]')).toHaveText(
      "Environments",
    );
    await expectNoStructuralAxeViolations(page);

    // 3. Ungrouped environment heading is <h2>, grouped environments render <h2> group -> <h3> row
    await page
      .getByRole("button", { name: "Create your first environment" })
      .click();
    await page.getByRole("dialog").getByLabel("Display name").fill("Alpha");
    await page
      .getByRole("dialog")
      .getByRole("button", { name: "Create environment" })
      .click();
    await expect(
      page.locator("h2.row-title", { hasText: "Alpha" }),
    ).toBeVisible();
    await expectNoStructuralAxeViolations(page);

    await page.getByRole("button", { name: "New environment" }).click();
    await page.getByRole("dialog").getByLabel("Display name").fill("Beta");
    await page.getByRole("dialog").getByLabel("Group").fill("Production");
    await page
      .getByRole("dialog")
      .getByRole("button", { name: "Create environment" })
      .click();
    await expect(
      page.locator("h2.group-title", { hasText: "Production" }),
    ).toBeVisible();
    await expect(
      page.locator("h3.row-title", { hasText: "Beta" }),
    ).toBeVisible();
    await expect(
      page.locator("h2.row-title", { hasText: "Alpha" }),
    ).toBeVisible();
    await expectNoStructuralAxeViolations(page);

    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({
        path: "/tmp/workspace-environments-desktop.png",
      });
    }

    // 4. Nested environment breadcrumbs (Applications view + Applications error view <h1>)
    await page
      .locator(".environment-row", { hasText: "Beta" })
      .getByRole("button", { name: "Applications" })
      .click();
    await expect(breadcrumbNav.locator("ol > li")).toHaveCount(3);
    await expect(breadcrumbNav.locator('[aria-current="page"]')).toHaveText(
      "Beta",
    );
    await expect(
      page.getByRole("heading", { level: 1, name: /Beta/ }),
    ).toBeVisible();
    await expectNoStructuralAxeViolations(page);

    await page.route(
      "**/api/v1/environments/beta/apps",
      (route) =>
        route.fulfill({
          status: 502,
          contentType: "application/json",
          body: JSON.stringify({ error: "Apps backend unreachable" }),
        }),
      { times: 1 },
    );
    await page.reload();
    await expect(
      page.getByRole("button", { name: "All environments" }),
    ).toBeVisible();
    await expect(
      page.getByRole("heading", { level: 1, name: /Beta/ }),
    ).toBeVisible();
    const appsError = page.locator('#main-content .query-error[role="alert"]');
    await expect(appsError).toBeVisible();
    await expect(
      appsError.getByRole("button", { name: "Retry" }),
    ).toBeVisible();
    await expectNoStructuralAxeViolations(page);

    // 5. SecOps sub-navigation links & Try a request fieldset legend
    await page
      .getByRole("navigation", { name: "Main menu" })
      .getByRole("button", { name: "SecOps" })
      .click();
    const secopsNav = page.getByRole("navigation", { name: "SecOps sections" });
    await expect(secopsNav).toBeVisible();
    await expect(secopsNav.locator("[aria-pressed]")).toHaveCount(0);

    const expectedLinks = [
      ["Overview", "/neosco-launcher/secops"],
      ["Security rules", "/neosco-launcher/secops/rules"],
      ["Error pages", "/neosco-launcher/secops/pages"],
      ["Analytics", "/neosco-launcher/secops/analytics"],
      ["Live traffic", "/neosco-launcher/secops/live"],
      ["Blocklist", "/neosco-launcher/secops/bans"],
    ] as const;
    for (const [name, href] of expectedLinks) {
      const link = secopsNav.getByRole("link", { name });
      await expect(link).toHaveAttribute("href", href);
    }
    await expect(
      secopsNav.getByRole("link", { name: "Overview", exact: true }),
    ).toHaveAttribute("aria-current", "page");
    await expectNoStructuralAxeViolations(page);
    await secopsNav.getByRole("link", { name: "Security rules" }).click();
    await expect(
      secopsNav.getByRole("link", { name: "Security rules" }),
    ).toHaveAttribute("aria-current", "page");

    // Try a request fieldset has an accessible legend
    const sampleGroup = page.getByRole("group", { name: "Sample request" });
    await expect(sampleGroup).toBeVisible();
    await expect(sampleGroup.locator("legend")).toHaveText("Sample request");
    await expectNoStructuralAxeViolations(page);

    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({ path: "/tmp/secops-desktop.png" });
      await page.setViewportSize({ width: 390, height: 844 });
      await page.screenshot({ path: "/tmp/secops-narrow.png" });
      await page.setViewportSize({ width: 1280, height: 800 });
    }

    // SPA left-click updates active aria-current="page" and URL
    await secopsNav.getByRole("link", { name: "Error pages" }).click();
    await expect(page).toHaveURL(/\/neosco-launcher\/secops\/pages$/);
    await expect(
      secopsNav.getByRole("link", { name: "Error pages" }),
    ).toHaveAttribute("aria-current", "page");
    await expect(
      secopsNav.getByRole("link", { name: "Security rules" }),
    ).not.toHaveAttribute("aria-current");
    await expectNoStructuralAxeViolations(page);

    // 6. Workspace connection error renders <h1> inside alert section
    await page.route(
      "**/api/v1/overview",
      (route) =>
        route.fulfill({
          status: 502,
          contentType: "application/json",
          body: JSON.stringify({ error: "Overview temporarily unavailable" }),
        }),
      { times: 1 },
    );
    await page.reload();
    await expect(
      page
        .locator('section.error[role="alert"]')
        .getByRole("heading", { level: 1, name: "Local launcher unavailable" }),
    ).toBeVisible();
    await expectNoStructuralAxeViolations(page);

    // 7. Bootstrap session error state renders native <main>, single <h1>, role="alert"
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
    await expect(page.locator("main")).toHaveCount(1);
    await expect(page.locator("main")).not.toHaveAttribute("role");
    await expect(
      page.getByRole("heading", { level: 1, name: "Connection error" }),
    ).toBeVisible();
    await expect(page.getByRole("alert")).toBeVisible();
    await expectNoStructuralAxeViolations(page);

    await page.goto("about:blank");
  } finally {
    engine.kill("SIGTERM");
    await closed;
    await rm(dir, { recursive: true, force: true });
  }
});
