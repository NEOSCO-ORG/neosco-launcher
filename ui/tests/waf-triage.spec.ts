import { expect, test } from "@playwright/test";
import { execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

test("WAF tab, rule-scoped exclusions, incident acknowledgment, and Analytics drill-downs", async ({
  page,
}) => {
  test.slow();
  const binary = resolve("../bin/neosco-launcher");
  const dir = await mkdtemp(join(tmpdir(), "neosco-waf-triage-"));
  const site = join(dir, "site");
  await mkdir(join(site, "editor"), { recursive: true });
  await writeFile(join(site, "index.html"), "root fixture");
  await writeFile(join(site, "editor", "preview"), "editor preview fixture");

  const env = {
    ...process.env,
    NEOSCO_DATA_DIR: join(dir, "data"),
    NEOSCO_PUBLIC_PORT: "0",
    NEOSCO_ADMIN_PORT: "20008",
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

    await page.goto(url);
    await page.getByLabel("Setup code").fill(code);
    await page.getByLabel("Username").fill("secadmin");
    await page.getByLabel("Password", { exact: true }).fill(password);
    await page.getByRole("button", { name: "Create administrator" }).click();
    await expect(page.getByText("No environments yet")).toBeVisible();

    await page
      .getByRole("button", { name: "Create your first environment" })
      .click();
    await page.getByRole("dialog").getByLabel("Display name").fill("WAF Lab");
    await page
      .getByRole("dialog")
      .getByRole("button", { name: "Create environment" })
      .click();
    await expect(page.getByRole("heading", { name: "WAF Lab" })).toBeVisible();

    await page.getByRole("button", { name: "Applications" }).click();
    await page.getByRole("button", { name: "New application" }).click();
    await page.getByLabel("Application key").fill("editor");
    await page.getByLabel("Site directory").fill(site);
    await page.getByRole("button", { name: "Create application" }).click();
    await expect(page.getByText("Stopped", { exact: true })).toBeVisible();
    await page.getByRole("button", { name: /^Start site/ }).click();
    const publicLink = page.getByRole("link", { name: "Open site" });
    await expect(publicLink).toBeVisible();
    const appBase = (await publicLink.getAttribute("href"))!.replace(/\/$/, "");

    // Set WAF threshold to 3 on waf-lab/editor via the dedicated WAF tab
    await page.getByRole("button", { name: "SecOps", exact: true }).click();
    await page.getByRole("link", { name: "WAF", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "Web application firewall (WAF)" }),
    ).toBeVisible();
    await expect(page.getByLabel("Rule set override")).toHaveValue("crs");
    await expect(page.locator(".policy-summary")).toContainText(
      "OWASP CRS v4.",
    );
    await page.getByLabel("Find a managed rule").fill("911100");
    await expect(page.locator(".curated-rule-row:visible")).toHaveCount(1);
    await expect(page.getByText(/Unsaved WAF rules/)).toHaveCount(0);
    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.setViewportSize({ width: 1280, height: 1440 });
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.screenshot({
        path: "/tmp/neosco-managed-rules.png",
        fullPage: true,
      });
      await page.setViewportSize({ width: 390, height: 844 });
      expect(
        await page.evaluate(() => document.documentElement.scrollWidth),
      ).toBeLessThanOrEqual(390);
      await page.setViewportSize({ width: 1280, height: 800 });
    }
    await page
      .getByRole("button", { name: "Test request", exact: true })
      .click();
    await expect(page.getByLabel("Find a managed rule")).toBeHidden();
    await page.getByRole("button", { name: "Search rules" }).click();
    await expect(page.getByLabel("Find a managed rule")).toHaveValue("911100");
    await page.getByLabel("Request method").fill("TRACE");
    await expect(page.getByText(/Unsaved WAF rules/)).toHaveCount(0);
    await page.getByRole("button", { name: "Preview WAF rules" }).click();
    await expect(
      page.getByText(/Matched rules · Score 5 of 5 · crs-911100/),
    ).toBeVisible();
    await page.getByLabel("Request method").fill("GET");
    await expect(page.getByText(/Matched rules · Score 5 of 5/)).toHaveCount(
      0,
    );
    await page.getByLabel("Request method").fill("TRACE");
    await page.getByLabel("Override disabled signature IDs").check();
    await page.getByRole("button", { name: "Disable crs-911100" }).click();
    await page.getByRole("button", { name: "Preview WAF rules" }).click();
    await expect(
      page.getByText("Sample decision · allowed", { exact: true }),
    ).toBeVisible();
    await page.getByLabel("Policy scope").selectOption("waf-lab");
    await page.getByLabel("Application scope").selectOption("editor");
    await page.getByLabel("Override rule set").check();
    await page.getByLabel("Rule set override").selectOption("curated");
    await expect(page.getByText("active-uri", { exact: true })).toBeVisible();
    await page.getByLabel("Find a curated rule").fill("active-uri");
    await expect(page.locator(".curated-rule-row:visible")).toHaveCount(1);
    await page.getByRole("checkbox", { name: "WAF threshold" }).check();
    await page.getByLabel("WAF threshold override").fill("3");
    await page.getByRole("button", { name: "Preview WAF rules" }).click();
    await page.getByRole("button", { name: "Apply policy" }).click();
    const confirm = page.getByRole("dialog", {
      name: "Confirm WAF policy apply",
    });
    await expect(confirm).toContainText("replaces the current baseline");
    await confirm.getByRole("button", { name: "Apply policy" }).click();
    await expect(page.getByText("WAF policy saved")).toBeVisible();

    // Generate WAF detections on /editor/preview (active-uri and script-element)
    const secretMarker = "secret-query-" + randomUUID();
    const res1 = await page.request.head(
      `${appBase}/editor/preview?url=javascript:alert(1)&token=${secretMarker}`,
    );
    expect(res1.status()).toBe(200);
    const res2 = await page.request.get(
      `${appBase}/editor/preview?html=%3Cscript%3Ealert(1)%3C/script%3E`,
    );
    expect(res2.status()).toBe(200);

    await page.getByRole("link", { name: "Overview", exact: true }).click();
    await expect(page.locator(".review-group")).toHaveCount(2);
    await expect(page.locator(".review-list")).not.toContainText(secretMarker);
    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({
        path: "/tmp/secops-overview.png",
        fullPage: true,
      });
      await page.setViewportSize({ width: 390, height: 844 });
      await page.screenshot({ path: "/tmp/secops-small.png", fullPage: true });
      expect(
        await page.evaluate(() => document.documentElement.scrollWidth),
      ).toBeLessThanOrEqual(390);
      await page.setViewportSize({ width: 1280, height: 800 });
    }
    await page
      .getByRole("button", { name: "Inspect detected requests" })
      .click();
    await expect(page.locator("article.release")).toHaveCount(2);
    await expect(
      page.getByRole("button", { name: /^detected ·/ }),
    ).toHaveAttribute("aria-pressed", "true");
    await page.getByRole("link", { name: "Overview", exact: true }).click();
    await page
      .locator(".review-group")
      .filter({ hasText: "active-uri" })
      .click();
    await expect(page.locator("article.release")).toHaveCount(1);
    await expect(page.getByText(/active-uri \+5/)).toBeVisible();
    await expect(
      page.getByRole("combobox", { name: "Acknowledgment", exact: true }),
    ).toHaveValue("review");
    await page
      .getByRole("button", { name: "Clear filters", exact: true })
      .click();
    await page.getByLabel("Request path").fill("/editor/preview");
    await expect(page.locator("article.release")).toHaveCount(2);
    await page.getByLabel("Request path").clear();
    // Inspect Live traffic: multi-field filters, no query leaks, operator acknowledgment persistence
    await expect(page.getByText(/active-uri \+5/)).toBeVisible();
    await expect(page.getByText(/script-element \+5/)).toBeVisible();
    await expect(page.getByText(secretMarker, { exact: false })).toHaveCount(0);

    // Filter by rule ID
    await page.getByLabel("Rule ID").fill("active-uri");
    await expect(page.locator("article.release")).toHaveCount(1);
    await expect(page.locator("article.release")).toContainText(
      "/editor/preview",
    );

    // Acknowledge the active-uri incident and verify badge persists across reload
    await page
      .locator("article.release")
      .getByRole("button", { name: "Acknowledge" })
      .click();
    await expect(page.locator(".ack-badge")).toContainText(
      "Acknowledged by secadmin",
    );

    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({
        path: "/tmp/live-traffic-triage.png",
        fullPage: true,
      });
    }

    // Filter by Unacknowledged hides it
    await page
      .getByRole("combobox", { name: "Acknowledgment", exact: true })
      .selectOption("unacknowledged");
    await expect(page.locator("article.release")).toHaveCount(0);
    await page
      .getByRole("combobox", { name: "Acknowledgment", exact: true })
      .selectOption("");
    await expect(page.locator("article.release")).toHaveCount(1);

    await page.getByRole("link", { name: "Overview", exact: true }).click();
    await expect(page.locator(".review-group")).toHaveCount(1);
    await expect(page.locator(".review-list")).not.toContainText("active-uri");
    await page.getByRole("link", { name: "Live traffic", exact: true }).click();
    // Reload page and confirm acknowledgment persists
    await page.reload();
    await page.getByLabel("Rule ID").fill("active-uri");
    await expect(page.locator(".ack-badge")).toContainText(
      "Acknowledged by secadmin",
    );

    await page
      .locator("article.release")
      .getByRole("button", { name: "Test request" })
      .click();
    await expect(page.getByText(/Sample from Live traffic/)).toBeVisible();
    await expect(page.getByLabel("Application path")).toHaveValue(
      "/editor/preview",
    );
    await expect(page.getByLabel("Peer IP")).toHaveValue("192.0.2.10");
    await expect(page.getByLabel("Query string")).toHaveValue("");
    await expect(page.getByLabel("Application scope")).toHaveValue("editor");
    expect(page.url()).not.toContain("preview");
    await page.getByRole("link", { name: "Live traffic", exact: true }).click();
    await page.getByLabel("Rule ID").fill("active-uri");
    await page.getByText(/Saved acknowledgments/).click();
    await page.getByLabel("Find an acknowledgment").fill("active-uri");
    await page.getByRole("button", { name: "Return to review" }).click();
    await expect(page.locator(".ack-badge")).toHaveCount(0);
    await expect(page.getByText(/Acknowledgment cleared/)).toBeVisible();
    // One-click Exclude rule on path -> opens secops/waf?scope=waf-lab/editor with staged exclusion
    await page
      .locator("article.release")
      .getByRole("button", { name: "Exclude rule on path" })
      .click();
    await expect
      .poll(() => new URL(page.url()).pathname + new URL(page.url()).search)
      .toBe("/neosco-launcher/secops/waf?scope=waf-lab%2Feditor");
    await expect(page.getByText(/Staged exclusion/)).toContainText(
      "active-uri:/editor/preview",
    );
    await expect(page.getByLabel("Request method")).toHaveValue("HEAD");
    await expect(page.getByLabel("Sample query string")).toHaveValue("");
    await expect(page.getByLabel("Exclusion rule 1")).toHaveValue("active-uri");
    await expect(page.getByLabel("Exclusion path 1")).toHaveValue(
      "/editor/preview",
    );

    // Test sample request and preview (should show weakening warning and allow active-uri on /editor/preview)
    await page.getByLabel("Sample query string").fill("url=javascript:1");
    await page.getByRole("button", { name: "Preview WAF rules" }).click();
    await expect(
      page.getByText(/Current decision · .*Proposed decision · allowed/),
    ).toBeVisible();
    await expect(page.getByText("Sample decision · allowed")).toBeVisible();
    await expect(
      page.getByRole("alert").filter({ hasText: "may allow traffic" }),
    ).toBeVisible();

    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({ path: "/tmp/waf-editor.png", fullPage: true });
    }

    await page.getByRole("button", { name: "Apply policy" }).click();
    await expect(page.getByText("WAF policy saved")).toBeVisible();

    // Verify Analytics drill-downs
    await page.getByRole("link", { name: "Analytics", exact: true }).click();
    await expect(page.getByText("Top rule matches")).toBeVisible();
    await page.getByRole("button", { name: "Top rules", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "Top rule matches" }),
    ).toBeFocused();

    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({
        path: "/tmp/analytics-drilldown.png",
        fullPage: true,
      });
    }

    // Drill down from Top rule matches to filtered Live traffic
    await page
      .getByRole("button", { name: "script-element", exact: true })
      .click();
    await expect(
      page.getByRole("heading", { name: "Live traffic" }),
    ).toBeVisible();
    await expect(page.getByLabel("Rule ID")).toHaveValue("script-element");

    // Drill down from By application to scoped WAF view
    await page.getByRole("link", { name: "Analytics", exact: true }).click();
    await page
      .getByRole("button", { name: "WAF rules for waf-lab/editor" })
      .click();
    await expect
      .poll(() => new URL(page.url()).pathname + new URL(page.url()).search)
      .toBe("/neosco-launcher/secops/waf?scope=waf-lab%2Feditor");
  } finally {
    engine.kill("SIGTERM");
    await closed;
    await rm(dir, { recursive: true, force: true });
  }
});
