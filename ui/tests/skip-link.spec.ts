import { test, expect, type Page } from "@playwright/test";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { tmpdir } from "node:os";
import { resolve, join } from "node:path";

async function expectSkipLinkFlow(page: Page) {
  const skipLink = page.locator("a.skip-link");
  await expect(skipLink).toHaveCount(1);
  await expect(skipLink).toHaveAttribute("href", "#main-content");
  await expect(skipLink).toHaveText("Skip to main content");

  // Off-screen before focus so visual layout is unaffected.
  const hiddenBox = await skipLink.boundingBox();
  expect(hiddenBox).not.toBeNull();
  expect(hiddenBox!.y + hiddenBox!.height).toBeLessThanOrEqual(0);

  // Press Tab once on initial load to reveal the skip link.
  await page.keyboard.press("Tab");

  await expect(skipLink).toBeFocused();
  const visibleBox = await skipLink.boundingBox();
  expect(visibleBox).not.toBeNull();
  expect(visibleBox!.x).toBeGreaterThanOrEqual(0);
  expect(visibleBox!.y).toBeGreaterThanOrEqual(0);
  expect(visibleBox!.x).toBeLessThan(40);
  expect(visibleBox!.y).toBeLessThan(40);

  // Ensure the focused skip link is not obscured by the sidebar or header.
  const topElementIsSkipLink = await page.evaluate(() => {
    const link = document.querySelector("a.skip-link");
    if (!link) return false;
    const rect = link.getBoundingClientRect();
    const hit = document.elementFromPoint(
      rect.left + rect.width / 2,
      rect.top + rect.height / 2,
    );
    return hit === link || link.contains(hit);
  });
  expect(topElementIsSkipLink).toBe(true);

  // Activate with Enter: focus moves to #main-content without mutating hash.
  await page.keyboard.press("Enter");
  const target = page.locator("#main-content");
  await expect(target).toBeFocused();
  expect(await page.evaluate(() => window.location.hash)).toBe("");

  // Next Tab lands inside #main-content, bypassing sidebar and header.
  await page.keyboard.press("Tab");
  const focusInsideMain = await page.evaluate(() => {
    const main = document.getElementById("main-content");
    return Boolean(
      main &&
      document.activeElement &&
      document.activeElement !== main &&
      main.contains(document.activeElement),
    );
  });
  expect(focusInsideMain).toBe(true);
}

test("skip-to-main link works on sign-in and authenticated workspace views", async ({
  page,
}) => {
  const binary = resolve("../bin/neosco-launcher");
  const dir = await mkdtemp(join(tmpdir(), "neosco-skip-link-"));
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
    await page.goto(url);

    // 1. Setup / Sign-in view
    await expect(
      page.getByRole("heading", { name: "Set up your launcher" }),
    ).toBeVisible();
    await expectSkipLinkFlow(page);

    // Complete initial setup to enter the authenticated workspace.
    const setupCode = execFileSync(binary, ["setup-code"], {
      env,
      encoding: "utf8",
    }).trim();
    await page.getByLabel("Setup code").fill(setupCode);
    await page.getByLabel("Username").fill("admin");
    await page.getByLabel("Password", { exact: true }).fill(password);
    await page.getByRole("button", { name: "Create administrator" }).click();

    // 2. Authenticated workspace: Environments view (desktop)
    await expect(
      page.getByRole("navigation", { name: "Main menu" }),
    ).toBeVisible();
    await page.reload();
    await expect(
      page.getByRole("heading", { name: "Environments", exact: true }),
    ).toBeVisible();
    await expectSkipLinkFlow(page);

    // 3. Authenticated workspace: SecOps view (desktop)
    await page
      .getByRole("navigation", { name: "Main menu" })
      .getByRole("button", { name: "SecOps" })
      .click();
    await expect(page).toHaveURL(/\/secops/);
    await page.reload();
    await expect(page.getByRole("heading", { name: "SecOps" })).toBeVisible();
    await expectSkipLinkFlow(page);

    // 4. Authenticated workspace: compact mobile viewport
    await page.setViewportSize({ width: 390, height: 844 });
    await page.reload();
    await expect(page.getByRole("heading", { name: "SecOps" })).toBeVisible();
    await expectSkipLinkFlow(page);

    await page.goto("about:blank");
  } finally {
    engine.kill("SIGTERM");
    await closed;
    await rm(dir, { recursive: true, force: true });
  }
});
