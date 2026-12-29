import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

async function expectAccessibleDataTables(
  page: Page,
  expectedCaptions: string[],
) {
  const { violations } = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
    .analyze();
  expect(violations).toEqual([]);

  const tableStats = await page.evaluate(() => {
    const tables = Array.from(document.querySelectorAll("table"));
    const regions = Array.from(
      document.querySelectorAll('.results[tabindex="0"]'),
    );
    return {
      tables: tables.map((table) => {
        const caption = table.querySelector(":scope > caption");
        const colHeaders = Array.from(table.querySelectorAll("thead th"));
        const rowHeaders = Array.from(table.querySelectorAll("tbody th"));
        const cells = Array.from(table.querySelectorAll("tbody td"));
        return {
          captionText: caption?.textContent?.trim() ?? "",
          captionSrOnly: caption?.classList.contains("sr-only") ?? false,
          colHeaderCount: colHeaders.length,
          colScopes: colHeaders.map((th) => th.getAttribute("scope")),
          rowHeaderCount: rowHeaders.length,
          rowScopes: rowHeaders.map((th) => th.getAttribute("scope")),
          cellDataLabels: cells.map((td) => td.getAttribute("data-label")),
        };
      }),
      regions: regions.map((region) => ({
        role: region.getAttribute("role"),
        ariaLabel: region.getAttribute("aria-label")?.trim() ?? "",
      })),
    };
  });

  expect(tableStats.tables).toHaveLength(expectedCaptions.length);
  expect(tableStats.regions).toHaveLength(expectedCaptions.length);

  const seenRegionLabels = new Set<string>();
  for (let i = 0; i < expectedCaptions.length; i++) {
    const table = tableStats.tables[i]!;
    const region = tableStats.regions[i]!;
    expect(table.captionText).toBe(expectedCaptions[i]);
    expect(table.captionSrOnly).toBe(true);
    expect(table.colHeaderCount).toBeGreaterThan(0);
    expect(table.colScopes.every((scope) => scope === "col")).toBe(true);
    expect(region.role).toBe("region");
    expect(region.ariaLabel).toBe(expectedCaptions[i]);
    expect(seenRegionLabels.has(region.ariaLabel)).toBe(false);
    seenRegionLabels.add(region.ariaLabel);
  }

  return tableStats.tables;
}

test("DataTable renders accessible captions, header scopes, and named scroll regions across Databases, Analytics, and Metrics", async ({
  page,
}) => {
  test.slow();
  const binary = resolve("../bin/neosco-launcher");
  const dir = await mkdtemp(join(tmpdir(), "neosco-data-table-"));
  const site = join(dir, "site");
  await mkdir(site);
  await writeFile(join(site, "index.html"), "data table fixture");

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
    const password = randomUUID();
    const code = execFileSync(binary, ["setup-code"], {
      env,
      encoding: "utf8",
    }).trim();

    await page.setViewportSize({ width: 1280, height: 800 });
    await page.goto(url);
    await page.getByLabel("Setup code").fill(code);
    await page.getByLabel("Username").fill("admin");
    await page.getByLabel("Password", { exact: true }).fill(password);
    await page.getByRole("button", { name: "Create administrator" }).click();
    await expect(page.getByText("No environments yet")).toBeVisible();

    // Create an environment and a static application to populate Analytics & Metrics.
    await page
      .getByRole("button", { name: "Create your first environment" })
      .click();
    await page.getByRole("dialog").getByLabel("Display name").fill("Table Lab");
    await page
      .getByRole("dialog")
      .getByRole("button", { name: "Create environment" })
      .click();
    await expect(
      page.getByRole("heading", { name: "Table Lab" }),
    ).toBeVisible();

    await page.getByRole("button", { name: "Applications" }).click();
    await page.getByRole("button", { name: "New application" }).click();
    await page.getByLabel("Application key").fill("portal");
    await page.getByLabel("Site directory").fill(site);
    await page.getByRole("button", { name: "Create application" }).click();
    await expect(page.getByText("Stopped", { exact: true })).toBeVisible();
    await page.getByRole("button", { name: "Start site" }).click();
    const publicLink = page.getByRole("link", { name: "Open site" });
    await expect(publicLink).toBeVisible();
    const appUrl = (await publicLink.getAttribute("href"))!;
    expect((await page.request.get(appUrl)).status()).toBe(200);

    // Connect a SQLite database and run a SELECT query including a NULL value.
    await page.getByRole("button", { name: "Databases", exact: true }).click();
    await page.getByRole("button", { name: "Add database" }).click();
    await page.getByLabel("Database key").fill("store");
    await page.getByRole("button", { name: "Create database" }).click();
    const statement = page.getByLabel("SQL statement");
    await statement.fill(
      "SELECT 1 AS id, 'alpha' AS label, NULL AS note UNION ALL SELECT 2, 'beta', 'ok'",
    );
    await page.getByRole("button", { name: "Run query" }).click();

    const sqlRegion = page.getByRole("region", {
      name: "SQL query results for store",
    });
    await expect(sqlRegion).toBeVisible();
    await expect(
      page.getByRole("table", { name: "SQL query results for store" }),
    ).toBeVisible();
    await expect(sqlRegion.locator("em")).toHaveText("NULL");

    // Keyboard focus lands on the named SQL scroll region.
    await sqlRegion.focus();
    await expect(sqlRegion).toBeFocused();

    // 1. Databases view (desktop & narrow)
    for (const [label, viewport] of [
      ["desktop", { width: 1280, height: 800 }],
      ["narrow", { width: 390, height: 844 }],
    ] as const) {
      await page.setViewportSize(viewport);
      const tables = await expectAccessibleDataTables(page, [
        "SQL query results for store",
      ]);
      // SQL results must not force row headers on column zero.
      expect(tables[0]!.rowHeaderCount).toBe(0);
      if (process.env.CAPTURE_SCREENSHOTS) {
        await page.screenshot({
          path: `/tmp/datatable-databases-${label}.png`,
          fullPage: true,
        });
      }
    }

    // 2. Analytics view (desktop & narrow)
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.getByRole("button", { name: "SecOps", exact: true }).click();
    await page.getByRole("link", { name: "Analytics", exact: true }).click();
    await expect(
      page.getByRole("table", { name: "Application counts" }),
    ).toBeVisible();
    await page.locator("summary", { hasText: "Minute counts" }).click();
    await expect(
      page.getByRole("table", { name: "Minute counts" }),
    ).toBeVisible();

    for (const [label, viewport] of [
      ["desktop", { width: 1280, height: 800 }],
      ["narrow", { width: 390, height: 844 }],
    ] as const) {
      await page.setViewportSize(viewport);
      const tables = await expectAccessibleDataTables(page, [
        "Minute counts",
        "Application counts",
      ]);
      for (const table of tables) {
        expect(table.rowHeaderCount).toBeGreaterThan(0);
        expect(table.rowScopes.every((scope) => scope === "row")).toBe(true);
        expect(table.cellDataLabels.every((val) => Boolean(val))).toBe(true);
      }
      if (process.env.CAPTURE_SCREENSHOTS) {
        await page.screenshot({
          path: `/tmp/datatable-analytics-${label}.png`,
          fullPage: true,
        });
      }
    }

    // 3. Metrics view (desktop & narrow)
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.getByRole("button", { name: "Metrics", exact: true }).click();
    const metricsTable = page.getByRole("table", {
      name: "Application metrics",
    });
    await expect(metricsTable).toBeVisible();
    await expect(
      metricsTable.locator('tbody th[scope="row"] button.app-link'),
    ).toHaveCount(1);

    for (const [label, viewport] of [
      ["desktop", { width: 1280, height: 800 }],
      ["narrow", { width: 390, height: 844 }],
    ] as const) {
      await page.setViewportSize(viewport);
      const tables = await expectAccessibleDataTables(page, [
        "Application metrics",
      ]);
      expect(tables[0]!.rowHeaderCount).toBe(1);
      expect(tables[0]!.rowScopes).toEqual(["row"]);
      expect(tables[0]!.cellDataLabels).toEqual([
        "State",
        "In flight",
        "Requests",
        "4xx",
        "5xx",
        "Mean time",
        "Upstream reuse",
        "First byte",
      ]);
      await expect(
        metricsTable.locator('td[data-label="Upstream reuse"]'),
      ).toHaveText("—");
      await expect(
        metricsTable.locator('td[data-label="First byte"]'),
      ).toHaveText("—");
      if (process.env.CAPTURE_SCREENSHOTS) {
        await page.screenshot({
          path: `/tmp/datatable-metrics-${label}.png`,
          fullPage: true,
        });
      }
    }

    // First-byte samples can include streams still in flight.
    await page.route("**/api/v1/metrics", async (route) => {
      const response = await route.fetch();
      const data = await response.json();
      Object.assign(data.apps[0], {
        upstreamNew: 1,
        upstreamReused: 3,
        upstreamFirstBytes: 4,
        upstreamFirstByteSeconds: 0.05,
      });
      await route.fulfill({ response, json: data });
    });
    await page
      .locator(".live-updates")
      .getByRole("button", { name: "Refresh", exact: true })
      .click();
    await expect(
      metricsTable.locator('td[data-label="Upstream reuse"]'),
    ).toHaveText("75.0%");
    await expect(
      metricsTable.locator('td[data-label="First byte"]'),
    ).toHaveText("12.5 ms");

    await page.goto("about:blank");
  } finally {
    engine.kill("SIGTERM");
    await closed;
    await rm(dir, { recursive: true, force: true });
  }
});
