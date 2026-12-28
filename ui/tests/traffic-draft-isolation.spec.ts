import { expect, test } from "@playwright/test";
import { execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

test("Traffic.tsx and WafEditor.tsx contain no dependency-less useLayoutEffect", async () => {
  for (const rel of ["src/Traffic.tsx", "src/WafEditor.tsx"]) {
    const source = await readFile(resolve(rel), "utf8");
    const layoutEffects = [...source.matchAll(/useLayoutEffect\s*\(/g)];
    for (const match of layoutEffects) {
      const start = match.index ?? 0;
      const snippet = source.slice(start, start + 600);
      // Every useLayoutEffect must pass an explicit dependency array (no unscoped pre-paint loop).
      expect(snippet).toMatch(/,\s*\[[^\]]*\]\s*,?\s*\)/);
      expect(snippet).not.toContain("new FormData");
    }
  }
});

test("Draft sync is scoped to edit ticks, simulator typing isolates policy editors, and Preview/Simulate payloads match", async ({
  page,
}) => {
  test.slow();

  // Instrument FormData and JSON.parse to verify zero serialization work on unrelated renders.
  await page.addInitScript(() => {
    const counts = { formData: 0, jsonParse: 0 };
    const OriginalFormData = window.FormData;
    window.FormData = new Proxy(OriginalFormData, {
      construct(target, args, newTarget) {
        counts.formData++;
        return Reflect.construct(target, args, newTarget);
      },
    });
    const originalParse = JSON.parse;
    JSON.parse = function (...args: Parameters<typeof JSON.parse>) {
      counts.jsonParse++;
      return originalParse.apply(this, args);
    };
    (
      window as unknown as {
        __perfCounts: typeof counts;
      }
    ).__perfCounts = counts;
  });

  const binary = resolve("../bin/neosco-launcher");
  const dir = await mkdtemp(join(tmpdir(), "neosco-draft-iso-"));
  const env = {
    ...process.env,
    NEOSCO_DATA_DIR: join(dir, "data"),
    NEOSCO_PUBLIC_PORT: "0",
    NEOSCO_ADMIN_PORT: "20010",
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
    await expect(
      page.getByRole("heading", { name: "Security rules" }),
    ).toBeVisible();

    // Edit policy fields and mount all heavy child editors (Countries, RuleOverridesEditor, WAFExceptionsEditor, SecLangEditor).
    await page.getByRole("checkbox", { name: "WAF mode" }).check();
    await page.getByLabel("WAF mode override").selectOption("block");
    await page.getByRole("checkbox", { name: "Requests per minute" }).check();
    await page.getByLabel("Requests per minute override").fill("25");
    await page.getByRole("checkbox", { name: "Allowed countries" }).check();
    await page
      .getByRole("checkbox", { name: "Per-rule WAF overrides" })
      .check();
    await page.getByRole("checkbox", { name: "Scoped WAF exceptions" }).check();
    await page.getByRole("checkbox", { name: "SecLang WAF rules" }).check();

    await expect(page.locator(".country-picker").first()).toBeVisible();
    await expect(page.locator(".seclang-editor")).toBeVisible();
    await expect(page.locator('input[name="wafExceptions"]')).toBeAttached();
    await expect(page.locator('input[name="ruleOverrides"]')).toBeAttached();
    await expect(page.locator("#history")).toBeVisible();

    // Let post-paint draft sync effect settle.
    await page.waitForTimeout(100);

    // Snapshot React fiber references for each memoized child and PolicyHistory, and reset counters.
    await page.evaluate(() => {
      const getFiber = (el: Element | null) => {
        if (!el) return null;
        const key = Object.keys(el).find((k) => k.startsWith("__reactFiber$"));
        return key ? (el as unknown as Record<string, unknown>)[key] : null;
      };
      (
        window as unknown as {
          __fiberSnapshot: Record<string, unknown>;
          __perfCounts: { formData: number; jsonParse: number };
        }
      ).__fiberSnapshot = {
        countries: getFiber(document.querySelector(".country-picker")),
        ruleOverrides: getFiber(
          document.querySelector('input[name="ruleOverrides"]'),
        ),
        wafExceptions: getFiber(
          document.querySelector('input[name="wafExceptions"]'),
        ),
        secLang: getFiber(document.querySelector(".seclang-editor")),
        history: getFiber(document.querySelector("#history")),
      };
      (
        window as unknown as {
          __perfCounts: { formData: number; jsonParse: number };
        }
      ).__perfCounts = { formData: 0, jsonParse: 0 };
    });

    // Type in every [data-simulate-only] input including a 128 KiB request body and measure timing.
    const largeBody = JSON.stringify({
      comment: "<script>alert(1)</script>",
      padding: "x".repeat(120 * 1024),
    });
    const simFieldset = page.locator("fieldset[data-simulate-only]");
    await simFieldset.getByLabel("User-Agent").fill("SyntheticProbe/1.0");
    await simFieldset.getByLabel("Query string").fill("q=union+select+1");
    await simFieldset.getByLabel("Content-Type").fill("application/json");
    await simFieldset
      .getByLabel("Request headers")
      .fill("X-Trace-Check: synthetic");
    await simFieldset.getByLabel("Cookies").fill("sid=ephemeral-cookie-value");

    const bodyInput = simFieldset.getByLabel("Request body");
    await bodyInput.fill(largeBody);
    await bodyInput.focus();
    const typingStart = await page.evaluate(() => performance.now());
    await page.keyboard.type("!");
    const typingElapsedMs = await page.evaluate(
      (start) => performance.now() - start,
      typingStart,
    );
    expect(typingElapsedMs).toBeLessThan(250);

    await simFieldset
      .getByRole("checkbox", {
        name: "Continue tracing remaining stages after a block",
      })
      .check();

    // Verify zero FormData reads, zero JSON.parse calls, and zero re-renders of policy editors or PolicyHistory.
    const afterSimTyping = await page.evaluate(() => {
      const getFiber = (el: Element | null) => {
        if (!el) return null;
        const key = Object.keys(el).find((k) => k.startsWith("__reactFiber$"));
        return key ? (el as unknown as Record<string, unknown>)[key] : null;
      };
      const snap = (
        window as unknown as {
          __fiberSnapshot: Record<string, unknown>;
          __perfCounts: { formData: number; jsonParse: number };
        }
      ).__fiberSnapshot;
      const counts = (
        window as unknown as {
          __perfCounts: { formData: number; jsonParse: number };
        }
      ).__perfCounts;
      return {
        counts: { ...counts },
        unchanged: {
          countries:
            getFiber(document.querySelector(".country-picker")) ===
            snap.countries,
          ruleOverrides:
            getFiber(document.querySelector('input[name="ruleOverrides"]')) ===
            snap.ruleOverrides,
          wafExceptions:
            getFiber(document.querySelector('input[name="wafExceptions"]')) ===
            snap.wafExceptions,
          secLang:
            getFiber(document.querySelector(".seclang-editor")) ===
            snap.secLang,
          history:
            getFiber(document.querySelector("#history")) === snap.history,
        },
      };
    });

    expect(afterSimTyping.counts.formData).toBe(0);
    expect(afterSimTyping.counts.jsonParse).toBe(0);
    expect(afterSimTyping.unchanged).toEqual({
      countries: true,
      ruleOverrides: true,
      wafExceptions: true,
      secLang: true,
      history: true,
    });

    // Toggle Discard draft dialog open and cancel -> zero FormData / JSON.parse and zero child editor re-renders.
    await page.getByRole("button", { name: "Discard draft" }).click();
    const discardDialog = page.getByRole("dialog", {
      name: "Discard unsaved rules",
    });
    await expect(discardDialog).toBeVisible();
    await discardDialog.getByRole("button", { name: "Cancel" }).click();
    await expect(discardDialog).toBeHidden();

    const afterDialogToggle = await page.evaluate(() => {
      const getFiber = (el: Element | null) => {
        if (!el) return null;
        const key = Object.keys(el).find((k) => k.startsWith("__reactFiber$"));
        return key ? (el as unknown as Record<string, unknown>)[key] : null;
      };
      const snap = (
        window as unknown as {
          __fiberSnapshot: Record<string, unknown>;
          __perfCounts: { formData: number; jsonParse: number };
        }
      ).__fiberSnapshot;
      const counts = (
        window as unknown as {
          __perfCounts: { formData: number; jsonParse: number };
        }
      ).__perfCounts;
      return {
        counts: { ...counts },
        unchanged: {
          countries:
            getFiber(document.querySelector(".country-picker")) ===
            snap.countries,
          ruleOverrides:
            getFiber(document.querySelector('input[name="ruleOverrides"]')) ===
            snap.ruleOverrides,
          wafExceptions:
            getFiber(document.querySelector('input[name="wafExceptions"]')) ===
            snap.wafExceptions,
          secLang:
            getFiber(document.querySelector(".seclang-editor")) ===
            snap.secLang,
          history:
            getFiber(document.querySelector("#history")) === snap.history,
        },
      };
    });

    expect(afterDialogToggle.counts.formData).toBe(0);
    expect(afterDialogToggle.counts.jsonParse).toBe(0);
    expect(afterDialogToggle.unchanged).toEqual({
      countries: true,
      ruleOverrides: true,
      wafExceptions: true,
      secLang: true,
      history: true,
    });

    // Navigate away immediately after an edit (switch to WAF tab) and back to verify draft restore.
    await page.getByLabel("Requests per minute override").fill("42");
    await page.getByRole("link", { name: "WAF", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "Web application firewall (WAF)" }),
    ).toBeVisible();

    // Also verify WafEditor draft sync does not serialize on dialog toggles and restores drafts across tabs.
    await page.getByRole("checkbox", { name: "WAF mode" }).check();
    await page.getByLabel("WAF mode override").selectOption("block");
    await page.waitForTimeout(100);
    await page.evaluate(() => {
      (
        window as unknown as {
          __perfCounts: { formData: number; jsonParse: number };
        }
      ).__perfCounts = { formData: 0, jsonParse: 0 };
    });
    await page.getByRole("button", { name: "Discard draft" }).click();
    const wafDiscardDialog = page.getByRole("dialog", {
      name: "Discard unsaved WAF rules",
    });
    await expect(wafDiscardDialog).toBeVisible();
    await wafDiscardDialog.getByRole("button", { name: "Cancel" }).click();
    await expect(wafDiscardDialog).toBeHidden();
    const wafDialogCounts = await page.evaluate(
      () =>
        (
          window as unknown as {
            __perfCounts: { formData: number; jsonParse: number };
          }
        ).__perfCounts,
    );
    expect(wafDialogCounts.formData).toBe(0);
    expect(wafDialogCounts.jsonParse).toBe(0);

    await page.screenshot({ path: "/tmp/waf-editor-dirty.png" });

    // Return to Security rules and verify unsaved draft was restored (including the immediate "42" edit)
    // while sensitive simulator inputs were NOT persisted.
    await page
      .getByRole("link", { name: "Security rules", exact: true })
      .click();
    await expect(
      page.getByRole("heading", { name: "Security rules" }),
    ).toBeVisible();
    await expect(page.getByLabel("WAF mode override")).toHaveValue("block");
    await expect(page.getByLabel("Requests per minute override")).toHaveValue(
      "42",
    );
    await expect(
      page.locator("fieldset[data-simulate-only]").getByLabel("Query string"),
    ).toHaveValue("");
    await expect(
      page.locator("fieldset[data-simulate-only]").getByLabel("Request body"),
    ).toHaveValue("");

    // Fill simulator inputs and capture both Preview rules and Simulate request payloads.
    await page.getByLabel("Request method").fill("POST");
    await page.getByLabel("Application path").fill("/api/submit");
    const restoredSim = page.locator("fieldset[data-simulate-only]");
    await restoredSim.getByLabel("Query string").fill("q=union+select+1");
    await restoredSim.getByLabel("Content-Type").fill("application/json");
    await restoredSim
      .getByLabel("Request headers")
      .fill("X-Trace-Check: synthetic");
    await restoredSim.getByLabel("Cookies").fill("sid=ephemeral-cookie-value");
    await restoredSim
      .getByLabel("Request body")
      .fill('{"comment":"<script>alert(1)</script>"}');

    let previewPayload: Record<string, unknown> | null = null;
    let simulatePayload: Record<string, unknown> | null = null;
    page.on("request", (req) => {
      if (req.method() !== "POST") return;
      if (req.url().endsWith("/api/v1/traffic")) {
        const body = req.postDataJSON() as Record<string, unknown>;
        if (body.action === "preview") previewPayload = body;
      } else if (req.url().endsWith("/api/v1/traffic/simulate")) {
        simulatePayload = req.postDataJSON() as Record<string, unknown>;
      }
    });

    await page.getByRole("button", { name: "Preview rules" }).click();
    await expect(page.getByText(/Sample decision · WAF block/)).toBeVisible();

    await page.getByRole("button", { name: "Simulate request" }).click();
    const report = page.getByRole("region", { name: "Simulation result" });
    await expect(report).toBeVisible();
    await expect(
      report.getByText("Simulation decision · WAF block"),
    ).toBeVisible();

    expect(previewPayload).not.toBeNull();
    expect(simulatePayload).not.toBeNull();
    expect(
      (previewPayload as unknown as { settings: Record<string, unknown> })
        .settings,
    ).toEqual(
      (simulatePayload as unknown as { settings: Record<string, unknown> })
        .settings,
    );
    expect(
      (previewPayload as unknown as { settings: Record<string, unknown> })
        .settings.waf,
    ).toBe("block");
    expect(
      (previewPayload as unknown as { settings: Record<string, unknown> })
        .settings.perMinute,
    ).toBe(42);
    expect(
      (previewPayload as unknown as { sample: Record<string, unknown> }).sample
        .query,
    ).toBe("q=union+select+1");
    expect(
      (simulatePayload as unknown as { sample: Record<string, unknown> }).sample
        .query,
    ).toBe("q=union+select+1");
    expect(
      (previewPayload as unknown as { sample: Record<string, unknown> }).sample
        .body,
    ).toBe('{"comment":"<script>alert(1)</script>"}');
    expect(
      (simulatePayload as unknown as { sample: Record<string, unknown> }).sample
        .body,
    ).toBe('{"comment":"<script>alert(1)</script>"}');

    await report.scrollIntoViewIfNeeded();
    await page.screenshot({ path: "/tmp/traffic-simulator-isolated.png" });
  } finally {
    engine.kill("SIGTERM");
    await closed.catch(() => undefined);
    await rm(dir, { recursive: true, force: true });
  }
});
