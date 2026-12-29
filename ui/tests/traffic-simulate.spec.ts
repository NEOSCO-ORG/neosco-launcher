import { expect, test } from "@playwright/test";
import { execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

test("Try a request simulates L7 payloads via POST /traffic/simulate with full stage trace", async ({
  page,
}) => {
  test.slow();
  const binary = resolve("../bin/neosco-launcher");
  const dir = await mkdtemp(join(tmpdir(), "neosco-sim-"));
  const env = {
    ...process.env,
    NEOSCO_DATA_DIR: join(dir, "data"),
    NEOSCO_PUBLIC_PORT: "0",
    NEOSCO_ADMIN_PORT: "20006",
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
    await page.getByLabel("Username").fill("operator");
    await page.getByLabel("Password", { exact: true }).fill(password);
    await page.getByRole("button", { name: "Create administrator" }).click();
    await expect(page.getByText("No environments yet")).toBeVisible();

    await page.getByRole("button", { name: "SecOps" }).click();
    await page.getByRole("link", { name: "Security rules" }).click();
    await page
      .getByRole("button", { name: "All settings", exact: true })
      .click();
    await expect(
      page.getByRole("heading", { name: "Security rules" }),
    ).toBeVisible();

    // Configure draft WAF block mode and rate limit without saving.
    await page.getByRole("checkbox", { name: "WAF mode" }).check();
    await page.getByLabel("WAF mode override").selectOption("block");
    await page.getByRole("checkbox", { name: "Requests per minute" }).check();
    await page.getByLabel("Requests per minute override").fill("25");

    // Fill Try a request with query, content-type, headers, cookies, and body.
    await page.getByLabel("Request method").fill("POST");
    await page.getByLabel("Application path").fill("/api/submit");
    await page.getByLabel("Query string").fill("q=union+select+1");
    await page.getByLabel("Content-Type").fill("application/json");
    await page.getByLabel("Request headers").fill("X-Trace-Check: synthetic");
    await page.getByLabel("Cookies").fill("sid=ephemeral-cookie-value");
    await page
      .getByLabel("Request body")
      .fill('{"comment":"<script>alert(1)</script>"}');

    let simulateCalls = 0;
    page.on("request", (req) => {
      if (
        req.method() === "POST" &&
        req.url().endsWith("/api/v1/traffic/simulate")
      ) {
        simulateCalls++;
      }
    });

    await page.getByRole("button", { name: "Simulate request" }).click();

    const report = page.getByRole("region", { name: "Simulation result" });
    await expect(report).toBeVisible();
    await expect(
      report.getByText("Simulation decision · WAF block"),
    ).toBeVisible();
    await expect(
      report.getByText(/WAF score · [1-9][0-9]* \/ 5/),
    ).toBeVisible();
    await expect(report.getByText("crs-941100", { exact: true })).toBeVisible();
    await expect(
      report
        .locator("code")
        .filter({ hasText: /^crs-942/ })
        .first(),
    ).toBeVisible();
    await expect(report.getByText(/Quota 25 \/ 25/)).toBeVisible();
    expect(simulateCalls).toBe(1);

    // Ensure sensitive sample inputs are never stored in browser storage.
    const stored = await page.evaluate(() => ({
      local: JSON.stringify(window.localStorage),
      session: JSON.stringify(window.sessionStorage),
    }));
    expect(stored.local).not.toContain("ephemeral-cookie-value");
    expect(stored.session).not.toContain("ephemeral-cookie-value");
    expect(stored.local).not.toContain("X-Trace-Check");
    expect(stored.session).not.toContain("X-Trace-Check");
    expect(stored.local).not.toContain("<script>alert(1)</script>");
    expect(stored.session).not.toContain("<script>alert(1)</script>");

    // Capture screenshot of the Try a request simulator and stage trace.
    await report.scrollIntoViewIfNeeded();
    await page.screenshot({ path: "/tmp/traffic-simulate-trace.png" });
    await page.getByLabel("User-Agent").fill("synthetic-client");
    await expect(report).toHaveCount(0);
    const sent = page.waitForRequest((req) =>
      req.url().endsWith("/traffic/simulate"),
    );
    await page.getByRole("button", { name: "Simulate request" }).click();
    expect((await sent).postDataJSON().sample.userAgent).toBe(
      "synthetic-client",
    );
    await expect(report).toBeVisible();
    await page.getByLabel("Find a setting").fill("requests per minute");
    await expect(page.getByLabel("Requests per minute override")).toHaveValue(
      "25",
    );
    await page.getByLabel("Requests per minute override").fill("31");
    await expect(report).toHaveCount(0);
    await page
      .getByRole("button", { name: "Traffic limits", exact: true })
      .click();
    await page.getByRole("button", { name: "Simulate request" }).click();
    await expect(report.getByText(/Quota 31 \/ 31/)).toBeVisible();
    await expect(
      report.getByText("Simulation decision · WAF block"),
    ).toBeVisible();
  } finally {
    engine.kill("SIGTERM");
    await closed.catch(() => undefined);
    await rm(dir, { recursive: true, force: true });
  }
});
