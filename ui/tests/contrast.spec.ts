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
          <span class="launcher-switch-error" role="status">
            <span>Launchers unavailable</span>
            <button id="launcher-retry" type="button">Retry</button>
          </span>
        </header>
        <section class="site">
          <input id="field" placeholder="At least 12 characters" />
          <input id="invalid-field" type="email" value="not-an-email" placeholder="Email" />
          <span class="field-tip">Enter a valid email</span>
          <select id="select"><option>Option</option></select>
          <textarea id="area" placeholder="One entry per line"></textarea>
          <button id="secondary" type="button">Cancel</button>
          <div class="results"><table><tbody><tr><td>Row</td></tr></tbody></table></div>
          <ol class="sim-trace">
            <li>
              <span class="sim-stage-name">WAF</span>
              <span class="sim-outcome sim-outcome-detected">detected</span>
            </li>
          </ol>
        </section>
        <div class="filtered-empty">
          <p>No audit events match the active filters.</p>
          <button id="clear-filters" type="button">Clear filters</button>
        </div>
        <div class="actions live-updates">
          <button id="live-pause" type="button" aria-pressed="true">
            Pause updates
          </button>
          <button id="live-refresh" type="button">Refresh</button>
        </div>
      </main>
    </div>
    <dialog open>
      <div class="actions">
        <button id="dialog-cancel" type="button">Cancel</button>
      </div>
    </dialog>
  </body>
</html>`);

  for (const theme of ["light", "dark"] as const) {
    await page.mouse.move(0, 0);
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
          borderStyle: computed.borderTopStyle,
          borderWidth: computed.borderTopWidth,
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
        filteredEmptyButton: read("#clear-filters"),
        dialog: read("dialog"),
        dialogCancelButton: read("#dialog-cancel"),
        liveRefreshButton: read("#live-refresh"),
        livePauseButton: read("#live-pause"),
        launcherSwitchError: read(".launcher-switch-error"),
        launcherRetryButton: read("#launcher-retry"),
        launcherSelect: read(".launcher-switch select"),
        workspaceSearch: read(".workspace-search"),
        workspaceSearchKbd: read(".workspace-search kbd"),
        inputPlaceholder: read("#field", "::placeholder"),
        textareaPlaceholder: read("#area", "::placeholder"),
        simTraceItem: read(".sim-trace li"),
        simOutcomeDetected: read(".sim-trace li .sim-outcome-detected"),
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
    expect(styles.filteredEmptyButton.borderStyle).toBe("solid");
    expect(styles.filteredEmptyButton.borderWidth).toBe("1px");
    expect(
      contrastRatio(styles.filteredEmptyButton.borderColor, styles.bodyBg),
    ).toBeGreaterThanOrEqual(3);
    expect(styles.dialogCancelButton.borderStyle).toBe("solid");
    expect(styles.dialogCancelButton.borderWidth).toBe("1px");
    expect(
      contrastRatio(
        styles.dialogCancelButton.borderColor,
        styles.dialog.backgroundColor,
      ),
    ).toBeGreaterThanOrEqual(3);
    expect(styles.liveRefreshButton.borderStyle).toBe("solid");
    expect(styles.liveRefreshButton.borderWidth).toBe("1px");
    expect(
      contrastRatio(styles.liveRefreshButton.borderColor, styles.bodyBg),
    ).toBeGreaterThanOrEqual(3);
    expect(
      contrastRatio(
        styles.livePauseButton.borderColor,
        styles.livePauseButton.backgroundColor,
      ),
    ).toBeGreaterThanOrEqual(3);
    expect(
      contrastRatio(styles.livePauseButton.borderColor, styles.bodyBg),
    ).toBeGreaterThanOrEqual(3);
    expect(styles.launcherRetryButton.borderStyle).toBe("solid");
    expect(styles.launcherRetryButton.borderWidth).toBe("1px");
    expect(
      contrastRatio(
        styles.launcherRetryButton.borderColor,
        styles.launcherRetryButton.backgroundColor,
      ),
    ).toBeGreaterThanOrEqual(3);
    expect(
      contrastRatio(
        styles.launcherRetryButton.borderColor,
        styles.launcherSwitchError.backgroundColor,
      ),
    ).toBeGreaterThanOrEqual(3);
    await page.locator("#launcher-retry").hover();
    const hoveredLauncherRetry = await page.evaluate(() => {
      const computed = getComputedStyle(
        document.querySelector("#launcher-retry")!,
      );
      return {
        borderColor: computed.borderTopColor,
        backgroundColor: computed.backgroundColor,
      };
    });
    expect(hoveredLauncherRetry.backgroundColor).toBe(
      theme === "light" ? "rgb(234, 240, 250)" : "rgb(35, 54, 87)",
    );
    expect(
      contrastRatio(
        hoveredLauncherRetry.borderColor,
        hoveredLauncherRetry.backgroundColor,
      ),
    ).toBeGreaterThanOrEqual(3);
    expect(
      contrastRatio(
        hoveredLauncherRetry.borderColor,
        styles.launcherSwitchError.backgroundColor,
      ),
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

    // Simulator outcome badge text must achieve >= 4.5:1 contrast against its card row.
    expect(
      contrastRatio(
        styles.simOutcomeDetected.color,
        styles.simTraceItem.backgroundColor,
      ),
    ).toBeGreaterThanOrEqual(4.5);

    // Decorative containers continue using --line and --status-warn-border unchanged.
    const expectedLine =
      theme === "light" ? "rgb(223, 229, 239)" : "rgb(57, 73, 99)";
    expect(styles.siteBorder).toBe(expectedLine);
    expect(styles.sideBorder).toBe(expectedLine);
    expect(styles.resultsBorder).toBe(expectedLine);
    expect(styles.dialog.borderColor).toBe(expectedLine);
    expect(styles.launcherSwitchError.borderColor).toBe(
      theme === "light" ? "rgb(242, 212, 163)" : "rgb(122, 85, 32)",
    );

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

test("sign-in diagram SVG resolves distinct colors in light and dark themes", async ({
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
    <aside class="visual">
      <div class="diagram" aria-hidden="true">
        <svg viewBox="0 0 440 330">
          <defs>
            <linearGradient id="face" x2="0" y2="1">
              <stop class="diagram-face-start" />
              <stop offset="1" class="diagram-face-end" />
            </linearGradient>
            <linearGradient id="top" x2="1" y2="1">
              <stop class="diagram-top-start" />
              <stop offset="1" class="diagram-top-end" />
            </linearGradient>
          </defs>
          <g class="diagram-grid" fill="none" stroke-width="1.5">
            <path d="M0 67L440 287" />
          </g>
          <path class="diagram-shadow" d="M220 119L402 210L220 301L38 210Z" opacity=".09" />
          <path class="diagram-side" d="M0 67V91L120 33Q130 28 130 22V0Z" />
          <path class="diagram-cap diagram-cap-layer" d="M-124 -6L-10 -63" stroke-width="1.4" />
          <circle class="diagram-status" cx="-106" cy="24" r="3.5" />
          <path class="diagram-bar" d="M-93 30l18 9" stroke-width="4" />
          <path class="diagram-vent" d="M90 30v8" stroke-width="2.5" />
          <path class="diagram-accent" d="M169 117l36 -18 30 34 36 -18" fill="none" stroke-width="12" />
        </svg>
      </div>
    </aside>
  </body>
</html>`);

  const readSvgPalette = () =>
    page.evaluate(() => {
      const prop = (selector: string, key: "stopColor" | "fill" | "stroke") => {
        const el = document.querySelector(selector);
        if (!el) throw new Error(`Missing element: ${selector}`);
        return getComputedStyle(el)[key];
      };
      return {
        faceStart: prop(".diagram svg .diagram-face-start", "stopColor"),
        faceEnd: prop(".diagram svg .diagram-face-end", "stopColor"),
        topStart: prop(".diagram svg .diagram-top-start", "stopColor"),
        topEnd: prop(".diagram svg .diagram-top-end", "stopColor"),
        grid: prop(".diagram svg .diagram-grid", "stroke"),
        shadow: prop(".diagram svg .diagram-shadow", "fill"),
        side: prop(".diagram svg .diagram-side", "fill"),
        layer: prop(".diagram svg .diagram-cap-layer", "fill"),
        bevel: prop(".diagram svg .diagram-cap", "stroke"),
        status: prop(".diagram svg .diagram-status", "fill"),
        bar: prop(".diagram svg .diagram-bar", "stroke"),
        vent: prop(".diagram svg .diagram-vent", "stroke"),
        accent: prop(".diagram svg .diagram-accent", "stroke"),
      };
    });

  const lightPalette = await readSvgPalette();
  await page.evaluate(() => {
    document.documentElement.dataset.theme = "dark";
  });
  const darkPalette = await readSvgPalette();

  for (const key of Object.keys(lightPalette) as Array<
    keyof typeof lightPalette
  >) {
    expect(lightPalette[key]).toMatch(/^rgb\(/);
    expect(darkPalette[key]).toMatch(/^rgb\(/);
    expect(darkPalette[key]).not.toBe(lightPalette[key]);
  }
});
