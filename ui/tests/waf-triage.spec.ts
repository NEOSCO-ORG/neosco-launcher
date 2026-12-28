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
    await expect(
      page.getByText("script-element", { exact: true }),
    ).toBeVisible();
    await expect(page.getByText("active-uri", { exact: true })).toBeVisible();
    await page.getByLabel("Policy scope").selectOption("waf-lab");
    await page.getByLabel("Application scope").selectOption("editor");
    await page.getByRole("checkbox", { name: "WAF threshold" }).check();
    await page.getByLabel("WAF threshold override").fill("3");
    await page.getByRole("button", { name: "Preview WAF rules" }).click();
    await page.getByRole("button", { name: "Apply policy" }).click();
    await expect(page.getByText("WAF policy saved")).toBeVisible();

    // Generate WAF detections on /editor/preview (active-uri and script-element)
    const secretMarker = "secret-query-" + randomUUID();
    const res1 = await page.request.get(
      `${appBase}/editor/preview?url=javascript:alert(1)&token=${secretMarker}`,
    );
    expect(res1.status()).toBe(200);
    const res2 = await page.request.get(
      `${appBase}/editor/preview?html=%3Cscript%3Ealert(1)%3C/script%3E`,
    );
    expect(res2.status()).toBe(200);

    // Inspect Live traffic: multi-field filters, no query leaks, operator acknowledgment persistence
    await page.getByRole("link", { name: "Live traffic", exact: true }).click();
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
    await page.getByLabel("Acknowledgment").selectOption("unacknowledged");
    await expect(page.locator("article.release")).toHaveCount(0);
    await page.getByLabel("Acknowledgment").selectOption("");
    await expect(page.locator("article.release")).toHaveCount(1);

    // Reload page and confirm acknowledgment persists
    await page.reload();
    await page.getByLabel("Rule ID").fill("active-uri");
    await expect(page.locator(".ack-badge")).toContainText(
      "Acknowledged by secadmin",
    );

    // One-click Exclude rule on path -> opens secops/waf?scope=waf-lab/editor with staged structured wafExceptions entry
    await page
      .locator("article.release")
      .getByRole("button", { name: "Exclude rule on path" })
      .click();
    await expect
      .poll(() => new URL(page.url()).pathname + new URL(page.url()).search)
      .toBe("/neosco-launcher/secops/waf?scope=waf-lab%2Feditor");
    await expect(page.getByText(/Staged WAF exception/)).toContainText(
      "active-uri",
    );
    await expect(page.getByText(/Staged WAF exception/)).toContainText(
      "GET /editor/preview",
    );
    await expect(page.getByLabel("HTTP methods")).toHaveValue("GET");
    await expect(page.getByLabel("Path matchers")).toHaveValue(
      "/editor/preview",
    );
    await expect(page.getByLabel("Rule IDs", { exact: true })).toHaveValue(
      "active-uri",
    );

    // Test sample request and preview (should show weakening warning and allow active-uri on /editor/preview)
    await page.getByLabel("Sample query string").fill("url=javascript:1");
    await page.getByRole("button", { name: "Preview WAF rules" }).click();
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
    await expect(page.getByText("Top WAF matches")).toBeVisible();

    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({
        path: "/tmp/analytics-drilldown.png",
        fullPage: true,
      });
    }

    // Drill down from Top WAF matches to filtered Live traffic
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
