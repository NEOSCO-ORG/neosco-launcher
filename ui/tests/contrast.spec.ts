import { expect, test } from "@playwright/test";
import { readdir, readFile } from "node:fs/promises";
import { resolve } from "node:path";

function parseRgb(color: string): [number, number, number] {
  const match = color.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)/);
  if (!match) {
    throw new Error(`Unexpected CSS color format: ${color}`);
  }
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}

function relativeLuminance([r, g, b]: [number, number, number]): number {
  const linear = [r, g, b].map((channel) => {
    const s = channel / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * linear[0]! + 0.7152 * linear[1]! + 0.0722 * linear[2]!;
}

function contrastRatio(foreground: string, background: string): number {
  const l1 = relativeLuminance(parseRgb(foreground));
  const l2 = relativeLuminance(parseRgb(background));
  const [bright, dark] = l1 >= l2 ? [l1, l2] : [l2, l1];
  return (bright + 0.05) / (dark + 0.05);
}

test("web console control borders and placeholders meet WCAG AA contrast in light and dark themes", async ({
  page,
}) => {
  const assetsDir = resolve("dist/assets");
  const cssFile = (await readdir(assetsDir)).find((name) =>
    name.endsWith(".css"),
  );
  expect(cssFile).toBeTruthy();
  const css = await readFile(resolve(assetsDir, cssFile!), "utf8");

  await page.setContent(`<!doctype html>
<html data-theme="light">
  <head><style>${css}</style></head>
  <body>
    <div class="workspace">
      <aside class="side"></aside>
      <main>
        <header>
          <button class="workspace-search" type="button">
            <span>Search</span><kbd>Ctrl K</kbd>
          </button>
          <label class="launcher-switch">
            <select><option>Local</option></select>
          </label>
        </header>
        <section class="site">
          <input id="field" placeholder="At least 12 characters" />
          <input id="invalid-field" type="email" value="not-an-email" placeholder="Email" />
          <span class="field-tip">Enter a valid email</span>
          <select id="select"><option>Option</option></select>
          <textarea id="area" placeholder="One entry per line"></textarea>
          <button id="secondary" type="button">Cancel</button>
          <div class="results"><table><tbody><tr><td>Row</td></tr></tbody></table></div>
        </section>
      </main>
    </div>
  </body>
</html>`);

  for (const theme of ["light", "dark"] as const) {
    await page.evaluate((nextTheme) => {
      document.documentElement.dataset.theme = nextTheme;
    }, theme);

    const styles = await page.evaluate(() => {
      const read = (selector: string, pseudo?: string) => {
        const el = document.querySelector(selector);
        if (!el) throw new Error(`Missing element: ${selector}`);
        const computed = getComputedStyle(el, pseudo);
        return {
          borderColor: computed.borderTopColor,
          backgroundColor: computed.backgroundColor,
          color: computed.color,
          opacity: computed.opacity,
        };
      };
      const field = document.querySelector("#field") as HTMLInputElement;
      const beforeFocus = read("#field");
      field.focus();
      const focused = read("#field");
      field.blur();
      return {
        bodyBg: getComputedStyle(document.documentElement).backgroundColor,
        siteBg: read(".site").backgroundColor,
        siteBorder: read(".site").borderColor,
        sideBorder: getComputedStyle(document.querySelector(".side")!)
          .borderRightColor,
        resultsBorder: read(".results").borderColor,
        input: beforeFocus,
        inputFocused: focused,
        inputInvalid: read("#invalid-field"),
        select: read("#select"),
        textarea: read("#area"),
        siteButton: read("#secondary"),
        launcherSelect: read(".launcher-switch select"),
        workspaceSearch: read(".workspace-search"),
        workspaceSearchKbd: read(".workspace-search kbd"),
        inputPlaceholder: read("#field", "::placeholder"),
        textareaPlaceholder: read("#area", "::placeholder"),
      };
    });

    // Interactive control borders must achieve >= 3.0:1 contrast against adjacent backgrounds.
    expect(
      contrastRatio(styles.input.borderColor, styles.input.backgroundColor),
    ).toBeGreaterThanOrEqual(3);
    expect(
      contrastRatio(styles.input.borderColor, styles.bodyBg),
    ).toBeGreaterThanOrEqual(3);
    expect(
      contrastRatio(styles.select.borderColor, styles.select.backgroundColor),
    ).toBeGreaterThanOrEqual(3);
    expect(
      contrastRatio(
        styles.textarea.borderColor,
        styles.textarea.backgroundColor,
      ),
    ).toBeGreaterThanOrEqual(3);
    expect(
      contrastRatio(styles.siteButton.borderColor, styles.siteBg),
    ).toBeGreaterThanOrEqual(3);
    expect(
      contrastRatio(
        styles.launcherSelect.borderColor,
        styles.launcherSelect.backgroundColor,
      ),
    ).toBeGreaterThanOrEqual(3);
    expect(
      contrastRatio(
        styles.workspaceSearch.borderColor,
        styles.workspaceSearch.backgroundColor,
      ),
    ).toBeGreaterThanOrEqual(3);
    expect(
      contrastRatio(
        styles.workspaceSearchKbd.borderColor,
        styles.workspaceSearch.backgroundColor,
      ),
    ).toBeGreaterThanOrEqual(3);

    // Placeholders must achieve >= 4.5:1 contrast with opacity: 1.
    expect(styles.inputPlaceholder.opacity).toBe("1");
    expect(styles.textareaPlaceholder.opacity).toBe("1");
    expect(
      contrastRatio(
        styles.inputPlaceholder.color,
        styles.input.backgroundColor,
      ),
    ).toBeGreaterThanOrEqual(4.5);
    expect(
      contrastRatio(
        styles.textareaPlaceholder.color,
        styles.textarea.backgroundColor,
      ),
    ).toBeGreaterThanOrEqual(4.5);

    // Decorative containers continue using --line unchanged.
    const expectedLine =
      theme === "light" ? "rgb(223, 229, 239)" : "rgb(57, 73, 99)";
    expect(styles.siteBorder).toBe(expectedLine);
    expect(styles.sideBorder).toBe(expectedLine);
    expect(styles.resultsBorder).toBe(expectedLine);

    // Focus border uses unified --focus-ring token; invalid border remains distinct.
    expect(styles.inputFocused.borderColor).toBe(
      theme === "light" ? "rgb(36, 86, 216)" : "rgb(155, 186, 255)",
    );
    expect(styles.inputInvalid.borderColor).toBe(
      theme === "light" ? "rgb(187, 38, 64)" : "rgb(255, 155, 173)",
    );
  }
});

test("desktop shell control borders and placeholders meet WCAG AA contrast in light and dark themes", async ({
  page,
}) => {
  const tokens = await readFile(
    resolve("../desktop/src-tauri/ui/tokens.css"),
    "utf8",
  );
  const css = await readFile(
    resolve("../desktop/src-tauri/ui/style.css"),
    "utf8",
  );

  await page.setContent(`<!doctype html>
<html data-theme="light">
  <head><style>${tokens}\n${css}</style></head>
  <body>
    <div id="app">
      <div class="card">
        <input id="desktop-input" placeholder="127.0.0.1" />
        <div class="actions">
          <button id="default-btn" type="button">Check status</button>
          <button id="danger-btn" class="danger" type="button">Stop service</button>
        </div>
      </div>
    </div>
  </body>
</html>`);

  const readStyles = () =>
    page.evaluate(() => {
      const read = (selector: string, pseudo?: string) => {
        const el = document.querySelector(selector);
        if (!el) throw new Error(`Missing element: ${selector}`);
        const computed = getComputedStyle(el, pseudo);
        return {
          borderColor: computed.borderTopColor,
          backgroundColor: computed.backgroundColor,
          color: computed.color,
          opacity: computed.opacity,
        };
      };
      return {
        card: read(".card"),
        button: read("#default-btn"),
        danger: read("#danger-btn"),
        input: read("#desktop-input"),
        placeholder: read("#desktop-input", "::placeholder"),
      };
    });

  for (const theme of ["light", "dark"] as const) {
    await page.mouse.move(0, 0);
    await page.evaluate((nextTheme) => {
      document.documentElement.dataset.theme = nextTheme;
    }, theme);

    const beforeHover = await readStyles();
    expect(
      contrastRatio(
        beforeHover.button.borderColor,
        beforeHover.button.backgroundColor,
      ),
    ).toBeGreaterThanOrEqual(3);
    expect(
      contrastRatio(
        beforeHover.danger.borderColor,
        beforeHover.danger.backgroundColor,
      ),
    ).toBeGreaterThanOrEqual(3);
    expect(
      contrastRatio(
        beforeHover.input.borderColor,
        beforeHover.input.backgroundColor,
      ),
    ).toBeGreaterThanOrEqual(3);
    expect(beforeHover.placeholder.opacity).toBe("1");
    expect(
      contrastRatio(
        beforeHover.placeholder.color,
        beforeHover.input.backgroundColor,
      ),
    ).toBeGreaterThanOrEqual(4.5);
    expect(beforeHover.card.borderColor).toBe(
      theme === "light" ? "rgb(223, 229, 239)" : "rgb(57, 73, 99)",
    );

    await page.locator("#default-btn").hover();
    const hoveredButton = await page.evaluate(() => {
      const computed = getComputedStyle(
        document.querySelector("#default-btn")!,
      );
      return {
        borderColor: computed.borderTopColor,
        backgroundColor: computed.backgroundColor,
      };
    });
    expect(hoveredButton.backgroundColor).toBe(
      theme === "light" ? "rgb(234, 240, 250)" : "rgb(35, 54, 87)",
    );
    expect(
      contrastRatio(hoveredButton.borderColor, hoveredButton.backgroundColor),
    ).toBeGreaterThanOrEqual(3);
  }
});
