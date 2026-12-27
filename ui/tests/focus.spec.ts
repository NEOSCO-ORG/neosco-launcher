import { test, expect, type Locator } from "@playwright/test";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { tmpdir } from "node:os";
import { resolve, join } from "node:path";

async function tabTo(locator: Locator) {
  await locator.evaluate((el) => {
    const htmlEl = el as HTMLElement;
    htmlEl.focus();
  });
  // Trigger keyboard modality so :focus-visible matches as it does for keyboard users.
  await locator.page().keyboard.press("Shift+Tab");
  await locator.page().keyboard.press("Tab");
  await expect(locator).toBeFocused();
}

async function readFocusStyles(locator: Locator) {
  return locator.evaluate((el) => {
    const styles = getComputedStyle(el);
    return {
      outlineStyle: styles.outlineStyle,
      outlineWidth: styles.outlineWidth,
      outlineOffset: styles.outlineOffset,
      outlineColor: styles.outlineColor,
      borderTopColor: styles.borderTopColor,
      boxShadow: styles.boxShadow,
    };
  });
}

test("inputs, checkboxes, and invalid fields share high-contrast :focus-visible outline", async ({
  page,
}) => {
  const binary = resolve("../bin/neosco-launcher");
  const dir = await mkdtemp(join(tmpdir(), "neosco-focus-test-"));
  const env = {
    ...process.env,
    NEOSCO_DATA_DIR: join(dir, "data"),
    NEOSCO_PUBLIC_PORT: "0",
    NEOSCO_ADMIN_PORT: "20004",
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
    await page.goto(url);
    await expect(
      page.getByRole("heading", { name: "Set up your launcher" }),
    ).toBeVisible();

    const themes = [
      {
        scheme: "light" as const,
        focusColor: "rgb(36, 86, 216)",
        invalidBorder: "rgb(187, 38, 64)",
      },
      {
        scheme: "dark" as const,
        focusColor: "rgb(155, 186, 255)",
        invalidBorder: "rgb(255, 155, 173)",
      },
    ];

    for (const theme of themes) {
      await page.emulateMedia({
        colorScheme: theme.scheme,
        forcedColors: "none",
      });
      for (const control of [
        page.getByLabel("Setup code"),
        page.getByLabel("Password", { exact: true }),
      ]) {
        await tabTo(control);
        const styles = await readFocusStyles(control);
        expect(styles.outlineStyle).toBe("solid");
        expect(styles.outlineWidth).toBe("3px");
        expect(styles.outlineOffset).toBe("3px");
        expect(styles.outlineColor).toBe(theme.focusColor);
        expect(styles.borderTopColor).toBe(theme.focusColor);
        expect(styles.boxShadow).not.toContain("rgb(225, 234, 255)");
        expect(styles.boxShadow).not.toContain("rgb(38, 62, 104)");
      }
    }

    const code = execFileSync(binary, ["setup-code"], {
      env,
      encoding: "utf8",
    }).trim();
    await page.getByLabel("Setup code").fill(code);
    await page.getByLabel("Username").fill("alex");
    await page.getByLabel("Password", { exact: true }).fill(randomUUID());
    await page.getByRole("button", { name: "Create administrator" }).click();
    await expect(page.getByText("No environments yet")).toBeVisible();

    await page.getByRole("button", { name: "Alerts", exact: true }).click();
    await page.getByRole("button", { name: "Add destination" }).click();
    const dialog = page.getByRole("dialog");
    const destinationKey = dialog.getByLabel("Destination key");
    const criticalCheckbox = dialog.getByLabel("Critical only");

    await destinationKey.fill("Bad Key");
    await destinationKey.blur();

    for (const theme of themes) {
      await page.emulateMedia({
        colorScheme: theme.scheme,
        forcedColors: "none",
      });

      await tabTo(destinationKey);
      const invalidStyles = await readFocusStyles(destinationKey);
      expect(invalidStyles.outlineStyle).toBe("solid");
      expect(invalidStyles.outlineWidth).toBe("3px");
      expect(invalidStyles.outlineOffset).toBe("3px");
      expect(invalidStyles.outlineColor).toBe(theme.focusColor);
      expect(invalidStyles.borderTopColor).toBe(theme.invalidBorder);

      await tabTo(criticalCheckbox);
      const checkboxStyles = await readFocusStyles(criticalCheckbox);
      expect(checkboxStyles.outlineStyle).toBe("solid");
      expect(checkboxStyles.outlineWidth).toBe("3px");
      expect(checkboxStyles.outlineOffset).toBe("3px");
      expect(checkboxStyles.outlineColor).toBe(theme.focusColor);
    }

    await page.emulateMedia({ colorScheme: "light", forcedColors: "active" });
    for (const control of [destinationKey, criticalCheckbox]) {
      await tabTo(control);
      const forcedStyles = await readFocusStyles(control);
      expect(forcedStyles.outlineStyle).toBe("solid");
      expect(forcedStyles.outlineWidth).toBe("3px");
      expect(forcedStyles.outlineOffset).toBe("3px");
    }

    await page.goto("about:blank");
  } finally {
    if (!engine.killed) engine.kill("SIGTERM");
    await closed;
    await rm(dir, { recursive: true, force: true });
  }
});

test("workspace route transitions manage focus on #main-content and announce destinations politely", async ({
  page,
}) => {
  test.slow();
  const binary = resolve("../bin/neosco-launcher");
  const dir = await mkdtemp(join(tmpdir(), "neosco-route-focus-"));
  const siteDir = join(dir, "site");
  await mkdir(siteDir, { recursive: true });
  await writeFile(join(siteDir, "index.html"), "<h1>Static app</h1>");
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
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.goto(url);
    await expect(
      page.getByRole("heading", { name: "Set up your launcher" }),
    ).toBeVisible();

    const code = execFileSync(binary, ["setup-code"], {
      env,
      encoding: "utf8",
    }).trim();
    await page.getByLabel("Setup code").fill(code);
    await page.getByLabel("Username").fill("alex");
    await page.getByLabel("Password", { exact: true }).fill(randomUUID());
    await page.getByRole("button", { name: "Create administrator" }).click();
    await expect(
      page.getByRole("heading", { name: "Environments", exact: true }),
    ).toBeVisible();

    // Create an environment and static site so AppDirectory, Applications, and Metrics routes are populated.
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

    await page
      .locator(".environment-row")
      .getByRole("button", { name: "Applications", exact: true })
      .click();
    await expect(
      page.getByRole("button", { name: "All environments" }),
    ).toBeVisible();
    await page.getByRole("button", { name: "New application" }).click();
    const appDialog = page.locator("dialog[open]");
    await appDialog.getByLabel("Application key").fill("web-app");
    await appDialog.getByLabel("Site directory").fill(siteDir);
    await appDialog.getByRole("button", { name: "Create application" }).click();
    await expect(page.getByRole("heading", { name: "web-app" })).toBeVisible();

    const mainContent = page.locator("#main-content");
    const announcer = page.locator(".route-announcer");

    // 1. Initial page load keeps focus at document root, keeps route announcer empty, and leaves SkipLink first.
    await page.goto(`${url}environments`);
    await expect(
      page.getByRole("heading", { name: "Environments", exact: true }),
    ).toBeVisible();
    await expect(announcer).toHaveAttribute("role", "status");
    await expect(announcer).toHaveAttribute("aria-live", "polite");
    await expect(announcer).toHaveAttribute("aria-atomic", "true");
    await expect(announcer).toHaveClass(/sr-only/);
    await expect(announcer).toHaveText("");
    expect(await page.evaluate(() => document.activeElement?.tagName)).toBe(
      "BODY",
    );
    await page.keyboard.press("Tab");
    await expect(page.locator("a.skip-link")).toBeFocused();

    // 2. Unmounting Applications button in Workspace.tsx moves focus to #main-content and next Tab hits Back button.
    const appsButton = page
      .locator(".environment-row")
      .getByRole("button", { name: "Applications", exact: true });
    await appsButton.focus();
    await page.keyboard.press("Enter");
    await expect(
      page.getByRole("button", { name: "All environments" }),
    ).toBeVisible();
    await expect(mainContent).toBeFocused();
    await expect(announcer).toHaveText("Applications - Production");
    await page.keyboard.press("Tab");
    await expect(
      page.getByRole("button", { name: "All environments" }),
    ).toBeFocused();

    // 3. Unmounting Databases and Release sources buttons in Applications.tsx move focus to #main-content.
    await page.getByRole("button", { name: "Databases", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "Databases", exact: true }),
    ).toBeVisible();
    await expect(mainContent).toBeFocused();
    await expect(announcer).toHaveText("Databases - Production");

    await page
      .getByRole("button", { name: "Applications", exact: true })
      .click();
    await expect(mainContent).toBeFocused();
    await expect(announcer).toHaveText("Applications - Production");

    await page
      .getByRole("button", { name: "Release sources", exact: true })
      .click();
    await expect(
      page.getByRole("heading", { name: "Release sources", exact: true }),
    ).toBeVisible();
    await expect(mainContent).toBeFocused();
    await expect(announcer).toHaveText("Release sources - Production");

    await page
      .getByRole("button", { name: "Applications", exact: true })
      .click();
    await expect(mainContent).toBeFocused();
    await expect(announcer).toHaveText("Applications - Production");

    // 4. Back button in Applications.tsx returns to Environments and focuses #main-content.
    await page.getByRole("button", { name: "All environments" }).click();
    await expect(
      page.getByRole("heading", { name: "Environments", exact: true }),
    ).toBeVisible();
    await expect(mainContent).toBeFocused();
    await expect(announcer).toHaveText("Environments");

    // 5. Unmounting app link in AppDirectory.tsx moves focus to #main-content and next Tab hits Back button.
    const appLink = page
      .locator(".app-directory")
      .getByRole("link", { name: /web-app/ });
    await appLink.focus();
    await page.keyboard.press("Enter");
    await expect(
      page.getByRole("button", { name: "All apps in Production" }),
    ).toBeVisible();
    await expect(mainContent).toBeFocused();
    await expect(announcer).toHaveText("web-app - Production");
    await page.keyboard.press("Tab");
    await expect(
      page.getByRole("button", { name: "All apps in Production" }),
    ).toBeFocused();

    // 6. Back button in single-app view returns to Applications and focuses #main-content.
    await page.keyboard.press("Enter");
    await expect(
      page.getByRole("button", { name: "All environments" }),
    ).toBeVisible();
    await expect(mainContent).toBeFocused();
    await expect(announcer).toHaveText("Applications - Production");

    // 7. Unmounting row button in Metrics.tsx moves focus to #main-content and next Tab hits Back button.
    await page.getByRole("button", { name: "Metrics", exact: true }).click();
    await expect(mainContent).toBeFocused();
    await expect(announcer).toHaveText("Metrics");
    const metricRowButton = page
      .getByRole("region", { name: "Application metrics" })
      .getByRole("button", { name: "production/web-app" });
    await expect(metricRowButton).toBeVisible();
    await metricRowButton.focus();
    await page.keyboard.press("Enter");
    await expect(
      page.getByRole("button", { name: "All apps in Production" }),
    ).toBeVisible();
    await expect(mainContent).toBeFocused();
    await expect(announcer).toHaveText("web-app - Production");
    await page.keyboard.press("Tab");
    await expect(
      page.getByRole("button", { name: "All apps in Production" }),
    ).toBeFocused();

    // 8. Lazy-loaded route waits for Suspense resolution before moving focus and updating StatusRegion.
    let releaseAlertsChunk!: () => void;
    const heldAlertsChunk = new Promise<void>((done) => {
      releaseAlertsChunk = done;
    });
    let interceptedChunk = false;
    await page.route("**/assets/Alerts-*.js", async (route) => {
      interceptedChunk = true;
      await heldAlertsChunk;
      await route.continue();
    });
    await page.getByRole("button", { name: "Alerts", exact: true }).click();
    await expect.poll(() => interceptedChunk, { timeout: 5000 }).toBe(true);
    await expect(page.getByText("Loading section…")).toBeVisible();
    await expect(announcer).toHaveText("");
    await expect(mainContent).not.toBeFocused();
    releaseAlertsChunk();
    await expect(page.getByRole("heading", { name: "Alerts" })).toBeVisible();
    await expect(mainContent).toBeFocused();
    await expect(announcer).toHaveText("Alerts");

    // 9. Rapid navigation cancels stale lazy-route announcements before the previous chunk resolves.
    let releaseFleetChunk!: () => void;
    const heldFleetChunk = new Promise<void>((done) => {
      releaseFleetChunk = done;
    });
    let interceptedFleet = false;
    await page.route("**/assets/Fleet-*.js", async (route) => {
      interceptedFleet = true;
      await heldFleetChunk;
      await route.continue();
    });
    await page.getByRole("button", { name: "Fleet", exact: true }).click();
    await expect.poll(() => interceptedFleet, { timeout: 5000 }).toBe(true);
    await expect(page.getByText("Loading section…")).toBeVisible();
    await page
      .getByRole("button", { name: "Public status", exact: true })
      .click();
    await expect(
      page.getByRole("heading", { name: "Public status", exact: true }),
    ).toBeVisible();
    await expect(mainContent).toBeFocused();
    await expect(announcer).toHaveText("Public status");
    releaseFleetChunk();
    await page.waitForTimeout(100);
    await expect(announcer).toHaveText("Public status");

    // 10. Repeated route navigation (Alerts -> Security -> Alerts) still updates the live region.
    await page.getByRole("button", { name: "Security", exact: true }).click();
    await expect(mainContent).toBeFocused();
    await expect(announcer).toHaveText("Security");
    await page.getByRole("button", { name: "Alerts", exact: true }).click();
    await expect(mainContent).toBeFocused();
    await expect(announcer).toHaveText("Alerts");

    // 10. Unavailable route via client-side popstate moves focus to #main-content and announces it.
    await page.evaluate(() => {
      window.history.pushState(
        null,
        "",
        "/neosco-launcher/nonexistent-section",
      );
      window.dispatchEvent(new PopStateEvent("popstate"));
    });
    await expect(
      page.getByRole("heading", { name: "Destination unavailable" }),
    ).toBeVisible();
    await expect(mainContent).toBeFocused();
    await expect(announcer).toHaveText("Destination unavailable");

    // 11. Pointer-triggered route transitions do not show an unexpected focus ring on #main-content
    // in light, dark, or forced-colors modes.
    for (const media of [
      { colorScheme: "light" as const, forcedColors: "none" as const },
      { colorScheme: "dark" as const, forcedColors: "none" as const },
      { colorScheme: "light" as const, forcedColors: "active" as const },
    ]) {
      await page.emulateMedia(media);
      await page
        .getByRole("button", { name: "Environments", exact: true })
        .click();
      await expect(mainContent).toBeFocused();
      const styles = await readFocusStyles(mainContent);
      expect(styles.outlineStyle).toBe("none");

      await page.getByRole("button", { name: "Alerts", exact: true }).click();
      await expect(mainContent).toBeFocused();
      const alertsStyles = await readFocusStyles(mainContent);
      expect(alertsStyles.outlineStyle).toBe("none");
    }

    await page.goto("about:blank");
  } finally {
    if (!engine.killed) engine.kill("SIGTERM");
    await closed;
    await rm(dir, { recursive: true, force: true });
  }
});
