import { expect, test } from "@playwright/test";
import { execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

test("SecLang WAF editor validates directives, previews headers/body, and warns on weaker overrides", async ({
  page,
}) => {
  test.slow();
  const binary = resolve("../bin/neosco-launcher");
  const dir = await mkdtemp(join(tmpdir(), "neosco-seclang-"));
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

    await page.goto(url);
    await page.getByLabel("Setup code").fill(code);
    await page.getByLabel("Username").fill("operator");
    await page.getByLabel("Password", { exact: true }).fill(password);
    await page.getByRole("button", { name: "Create administrator" }).click();
    await expect(page.getByText("No environments yet")).toBeVisible();

    await page.getByRole("button", { name: "SecOps", exact: true }).click();
    await page.getByRole("link", { name: "Security rules" }).click();
    await page
      .getByRole("button", { name: "All settings", exact: true })
      .click();
    await expect(page.getByRole("heading", { name: "SecOps" })).toBeVisible();

    // Enable WAF block mode and SecLang WAF rules.
    await page.getByRole("checkbox", { name: "WAF mode" }).check();
    await page.getByLabel("WAF mode override").selectOption("block");
    await page.getByRole("checkbox", { name: "SecLang WAF rules" }).check();
    const secLangInput = page.getByLabel("SecLang WAF rules override");

    // 1. Forbidden directive shows immediate validation alert and server-side compile rejection.
    await secLangInput.fill("Include /etc/passwd");
    await expect(
      page.getByText('Directive "Include" is not allowed'),
    ).toBeVisible();
    await page.getByRole("button", { name: "Preview rules" }).click();
    await expect(
      page.getByText(/SecLang directive "Include" is not allowed/),
    ).toBeVisible();

    // 2. Valid JSON body rule + chained header rule previews with extended Sample inputs.
    await secLangInput.fill(
      [
        'SecRule REQUEST_HEADERS:User-Agent "@contains exploitbot" "id:10010,phase:1,deny,status:403,t:none,t:lowercase,chain"',
        'SecRule REQUEST_HEADERS:X-Forwarded-Host "@streq evil.example" "t:none,t:lowercase"',
        'SecRule ARGS:json.note "@contains bad-note" "id:941100,phase:2,deny,status:403,t:none"',
      ].join("\n"),
    );
    await page.getByLabel("Request method").fill("POST");
    await page.getByLabel("Application path").fill("/api/notes");
    await page
      .getByLabel("Request headers")
      .fill("Content-Type: application/json");
    await page.getByLabel("Request body").fill('{"note":"bad-note"}');
    await page.getByRole("button", { name: "Preview rules" }).click();

    await expect(page.getByText("Sample decision · WAF block")).toBeVisible();
    await expect(page.getByText(/WAF matches.*941100 \(deny\)/)).toBeVisible();

    if (process.env.SECLANG_SCREENSHOT) {
      await page.screenshot({
        path: process.env.SECLANG_SCREENSHOT,
        fullPage: true,
      });
    }

    await page.getByRole("button", { name: "Apply policy" }).click();
    const applyDialog = page.getByRole("dialog", {
      name: "Confirm policy apply",
    });
    await expect(applyDialog).toBeVisible();
    await applyDialog.getByRole("button", { name: "Apply policy" }).click();
    await expect(page.getByText("Policy saved")).toBeVisible();

    // 3. Tune false positive with ctl:ruleRemoveById=941100 and verify preview becomes allowed + weaker warning.
    await secLangInput.fill(
      [
        'SecRule REQUEST_URI "@beginsWith /api/notes" "id:10001,phase:1,pass,nolog,ctl:ruleRemoveById=941100"',
        'SecRule ARGS:json.note "@contains bad-note" "id:941100,phase:2,deny,status:403,t:none"',
      ].join("\n"),
    );
    await page.getByRole("button", { name: "Preview rules" }).click();
    await expect(page.getByText("Sample decision · allowed")).toBeVisible();
    await expect(
      page.getByText(
        "This edit may allow traffic that the current policy restricts.",
      ),
    ).toBeVisible();
  } finally {
    engine.kill("SIGTERM");
    await closed.catch(() => undefined);
    await rm(dir, { recursive: true, force: true });
  }
});
