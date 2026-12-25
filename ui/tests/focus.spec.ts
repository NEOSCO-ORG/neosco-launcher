import { test, expect, type Locator } from "@playwright/test";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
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
