import { expect, test } from "@playwright/test";
import { execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

test("SecOps policy revision history shows field diffs and supports one-click rollback with preview warning", async ({
  page,
}) => {
  test.slow();
  const binary = resolve("../bin/neosco-launcher");
  const dir = await mkdtemp(join(tmpdir(), "neosco-policy-revisions-"));
  const env = {
    ...process.env,
    NEOSCO_DATA_DIR: join(dir, "data"),
    NEOSCO_PUBLIC_PORT: "0",
    NEOSCO_ADMIN_PORT: "20009",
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

    const history = page.locator("#history");
    await expect(
      history.getByText("No saved revisions for this scope yet."),
    ).toBeVisible();

    // Save v1: WAF detect + Requests per minute = 120.
    await page.getByRole("checkbox", { name: "WAF mode" }).check();
    await page.getByLabel("WAF mode override").selectOption("detect");
    await page.getByRole("checkbox", { name: "Requests per minute" }).check();
    await page.getByLabel("Requests per minute override").fill("120");
    await page.getByRole("button", { name: "Preview rules" }).click();
    await page.getByRole("button", { name: "Apply policy" }).click();
    await page
      .getByRole("dialog", { name: "Confirm policy apply" })
      .getByRole("button", { name: "Apply policy" })
      .click();
    await expect(page.getByText("Policy saved")).toBeVisible();

    await expect(history.getByText("v1 · Saved · operator")).toBeVisible();
    await expect(
      history.getByText("Requests per minute · Inherited → 120"),
    ).toBeVisible();

    // Save v2: stricter WAF block + Requests per minute = 20.
    await page.getByLabel("WAF mode override").selectOption("block");
    await page.getByLabel("Requests per minute override").fill("20");
    await page.getByRole("button", { name: "Preview rules" }).click();
    await page.getByRole("button", { name: "Apply policy" }).click();
    await page
      .getByRole("dialog", { name: "Confirm policy apply" })
      .getByRole("button", { name: "Apply policy" })
      .click();
    await expect(page.getByText("Policy saved")).toBeVisible();

    await expect(history.getByText("v2 · Saved · operator")).toBeVisible();
    await expect(history.getByText("WAF mode · detect → block")).toBeVisible();
    await expect(
      history.getByText("Requests per minute · 120 → 20"),
    ).toBeVisible();

    await expect(history.getByText(/v2 .*Active revision/)).toBeVisible();
    await history
      .getByRole("button", { name: "Preview rollback to v2" })
      .click();
    await expect(
      history.getByRole("button", { name: "Rollback to v2", exact: true }),
    ).toBeDisabled();
    await history
      .getByRole("region", { name: "Rollback preview" })
      .getByRole("button", { name: "Cancel" })
      .click();
    // Click 1: Preview rollback to v1 (weaker protection warning + diff).
    await history
      .getByRole("button", { name: "Preview rollback to v1" })
      .click();
    const preview = history.getByRole("region", { name: "Rollback preview" });
    await expect(
      preview.getByText("Rollback preview · Restore v1"),
    ).toBeVisible();
    await expect(
      preview.getByText(
        "This rollback may allow traffic that the current policy restricts.",
      ),
    ).toBeVisible();
    await expect(preview.getByText("WAF mode · block → detect")).toBeVisible();
    await expect(
      preview.getByText("Requests per minute · 20 → 120"),
    ).toBeVisible();

    if (process.env.POLICY_ROLLBACK_PREVIEW_SHOT) {
      await history.scrollIntoViewIfNeeded();
      await page.screenshot({
        path: process.env.POLICY_ROLLBACK_PREVIEW_SHOT,
      });
    }

    // Click 2: Open rollback ConfirmDialog and confirm rollback to v1.
    await preview.getByRole("button", { name: "Rollback to v1" }).click();
    const rollbackDialog = page.getByRole("dialog", {
      name: "Confirm policy rollback",
    });
    await expect(rollbackDialog).toBeVisible();
    await expect(rollbackDialog).toContainText("Restore policy revision v1");
    await rollbackDialog
      .getByRole("button", { name: "Confirm rollback to v1" })
      .click();
    await expect(rollbackDialog).toBeHidden();
    await expect(history.getByText("Policy rolled back to v1")).toBeVisible();
    await expect(
      history.getByText("v3 · Rolled back from v1 · operator"),
    ).toBeVisible();

    // Active form inputs reflect rolled-back policy.
    await expect(page.getByLabel("WAF mode override")).toHaveValue("detect");
    await expect(page.getByLabel("Requests per minute override")).toHaveValue(
      "120",
    );

    if (process.env.POLICY_ROLLBACK_APPLIED_SHOT) {
      await history.scrollIntoViewIfNeeded();
      await page.screenshot({
        path: process.env.POLICY_ROLLBACK_APPLIED_SHOT,
      });
    }
    await page.getByLabel("Requests per minute override").fill("90");
    await page.getByRole("button", { name: "Preview rules" }).click();
    await page.getByRole("button", { name: "Apply policy" }).click();
    await page
      .getByRole("dialog", { name: "Confirm policy apply" })
      .getByRole("button", { name: "Apply policy" })
      .click();
    await expect(history.getByText(/v4 .*Active revision/)).toBeVisible();
    await expect(history.getByText("Policy rolled back to v1")).toHaveCount(0);
  } finally {
    engine.kill("SIGTERM");
    await Promise.race([
      closed,
      new Promise((resolveWait) => setTimeout(resolveWait, 5000)),
    ]);
    await rm(dir, { recursive: true, force: true });
  }
});
