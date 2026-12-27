import AxeBuilder from "@axe-core/playwright";
import {
  expect,
  test,
  type Locator,
  type Page,
  type Route,
} from "@playwright/test";
import { resolve } from "node:path";
import { createServer } from "vite";

type MockState = {
  running: boolean;
  secrets: string[];
  windows: {
    id: string;
    app: string;
    starts: number;
    ends: number;
    waiting: boolean;
  }[];
  scheduleHours: number;
  telemetryPaused: boolean;
};

async function mountConsole(page: Page) {
  const now = Math.floor(Date.now() / 1000);
  const state: MockState = {
    running: true,
    secrets: ["APP_SECRET"],
    windows: [
      {
        id: "win-1",
        app: "api",
        starts: now - 60,
        ends: now + 1800,
        waiting: false,
      },
    ],
    scheduleHours: 12,
    telemetryPaused: false,
  };

  const distDir = resolve("dist");
  const baseOrigin = "http://127.0.0.1:20000";

  await page.route(`${baseOrigin}/neosco-launcher/**`, async (route: Route) => {
    const req = route.request();
    const url = new URL(req.url());
    const pathname = url.pathname;

    if (!pathname.startsWith("/neosco-launcher/api/v1/")) {
      const rel = pathname.replace(/^\/neosco-launcher\/?/, "");
      if (rel.startsWith("assets/") || rel === "favicon.png") {
        return route.fulfill({ path: resolve(distDir, rel) });
      }
      return route.fulfill({
        path: resolve(distDir, "index.html"),
        contentType: "text/html",
      });
    }

    const apiPath = pathname.slice("/neosco-launcher/api/v1/".length);
    const json = (data: unknown, status = 200) =>
      route.fulfill({
        status,
        contentType: "application/json",
        body: JSON.stringify(data),
      });

    if (apiPath === "events") {
      return route.fulfill({
        status: 200,
        contentType: "text/event-stream",
        body: ": connected\n\n",
      });
    }

    if (req.method() === "POST") {
      const body = req.postDataJSON();
      if (apiPath === "environments/prod/apps/api/stop") {
        state.running = false;
        return json({});
      }
      if (apiPath === "environments/prod/apps/api/secrets") {
        const payload = body as { name: string; clear?: boolean };
        if (payload.clear) {
          state.secrets = state.secrets.filter((s) => s !== payload.name);
        }
        return json({});
      }
      if (apiPath === "environments/prod/maintenance") {
        const payload = body as { action: string; id: string };
        if (payload.action === "cancel") {
          state.windows = state.windows.filter((w) => w.id !== payload.id);
        }
        return json({});
      }
      if (apiPath === "environments/prod/databases/main/schedule") {
        const payload = body as { hours: number };
        state.scheduleHours = payload.hours;
        return json({});
      }
      if (apiPath === "telemetry") {
        const payload = body as { action: string };
        if (payload.action === "pause") state.telemetryPaused = true;
        return json({
          enabled: !state.telemetryPaused,
          paused: state.telemetryPaused,
          host: "collector.example.test",
          authenticated: true,
          state: state.telemetryPaused ? "paused" : "accepted",
          auth: "bearer",
          sample: 10,
          level: "error",
          trustParent: false,
          injectApps: false,
          rum: false,
          lastAttempt: now,
          dropped: 0,
        });
      }
      return json({});
    }

    if (apiPath === "session") {
      return json({
        totp: false,
        username: "alex",
        global: true,
        roles: { prod: "admin" },
        csrf: "test-csrf",
        setupRequired: false,
        version: "0.7.4",
      });
    }
    if (apiPath === "overview") {
      return json({
        address: "http://127.0.0.1:20000",
        publicAddress: "http://127.0.0.1:8080",
        schema: 32,
        firstPort: 20000,
        lastPort: 29999,
        blockSize: 16,
        environments: [
          {
            key: "prod",
            name: "Production",
            port: 20016,
            stableOnly: false,
            apps: [
              { key: "api", status: state.running ? "running" : "stopped" },
            ],
          },
        ],
      });
    }
    if (apiPath === "fleet/spokes") return json([]);
    if (apiPath === "rum") return json({ enabled: false });
    if (apiPath === "environments/prod/apps") {
      return json({
        address: "127.0.0.1:8080",
        tls: null,
        paused: false,
        route: {
          port: 0,
          environment: "prod",
          app: "",
          alias: "",
          domain: "",
          default: false,
        },
        windows: state.windows,
        apps: [
          {
            key: "api",
            kind: "process",
            probe: "http",
            running: state.running,
            healthy: state.running,
            stopping: false,
            maintenance: false,
            scheduled: false,
            waiting: false,
            pending: false,
            parallel: false,
            portReady: true,
            desiredState: state.running ? "running" : "stopped",
            observedState: state.running ? "running" : "stopped",
            prefix: "/prod/api/",
            secrets: state.secrets,
            fileVariables: [],
            route: {
              port: 0,
              environment: "prod",
              app: "api",
              alias: "",
              domain: "",
              default: false,
            },
            desired: {
              kind: "process",
              path: "/usr/bin/node",
              args: ["server.js"],
            },
          },
        ],
      });
    }
    if (apiPath === "environments/prod/databases") {
      return json([
        {
          key: "main",
          engine: "sqlite",
          host: "",
          port: 0,
          name: "main",
          user: "",
          tls: "none",
        },
      ]);
    }
    if (apiPath === "environments/prod/databases/main/backups") return json([]);
    if (apiPath === "environments/prod/databases/main/schedule") {
      return json({
        hours: state.scheduleHours,
        keep: 7,
        encrypted: false,
        next: now + 3600,
        outcome: "ok",
      });
    }
    if (apiPath === "metrics") {
      return json({
        apps: [],
        launcher: {
          uptimeSeconds: 100,
          heapBytes: 1048576,
          goroutines: 10,
          scrape: false,
        },
      });
    }
    if (apiPath === "telemetry") {
      return json({
        enabled: !state.telemetryPaused,
        paused: state.telemetryPaused,
        host: "collector.example.test",
        authenticated: true,
        state: state.telemetryPaused ? "paused" : "accepted",
        auth: "bearer",
        sample: 10,
        level: "error",
        trustParent: false,
        injectApps: false,
        rum: false,
        lastAttempt: now,
        dropped: 0,
      });
    }
    return json({});
  });

  return { state, baseOrigin };
}

async function expectDialogAria(
  dialog: Locator,
  expectedTitle: string,
  expectedDescriptionSnippet?: string,
) {
  await expect(dialog).not.toHaveAttribute("aria-label");
  const labelledBy = await dialog.getAttribute("aria-labelledby");
  expect(labelledBy).toBeTruthy();
  await expect(dialog.locator(`[id="${labelledBy}"]`)).toHaveText(
    expectedTitle,
  );

  if (expectedDescriptionSnippet) {
    const describedBy = await dialog.getAttribute("aria-describedby");
    expect(describedBy).toBeTruthy();
    await expect(dialog.locator(`[id="${describedBy}"]`)).toContainText(
      expectedDescriptionSnippet,
    );
  }
}

async function expectNoDialogAxeViolations(page: Page) {
  const results = await new AxeBuilder({ page })
    .withRules([
      "aria-dialog-name",
      "aria-valid-attr",
      "aria-valid-attr-value",
      "aria-required-attr",
      "duplicate-id-aria",
    ])
    .analyze();
  expect(results.violations).toEqual([]);
}

test("ModalDialog enforces ARIA bindings, keyboard Escape/Tab trapping, axe compliance, and post-delete focus restoration", async ({
  page,
}) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  const { baseOrigin } = await mountConsole(page);
  await page.goto(`${baseOrigin}/neosco-launcher/environments/prod`);

  // 1. WorkspaceTools command palette (no visible heading -> aria-label only)
  const searchBtn = page.getByRole("button", { name: /Search/ });
  await expect(searchBtn).toBeVisible();
  await searchBtn.click();

  const palette = page.getByRole("dialog", { name: "Search workspace" });
  await expect(palette).toBeVisible();
  await expect(palette).toHaveAttribute("aria-label", "Search workspace");
  await expect(palette).not.toHaveAttribute("aria-labelledby");
  await expectNoDialogAxeViolations(page);

  // Tab stays trapped in the top-layer dialog and never reaches background controls
  const paletteFocusedTags: string[] = [];
  for (let i = 0; i < 4; i++) {
    await page.keyboard.press("Tab");
    const info = await palette.evaluate((el) => ({
      inside: el.contains(document.activeElement),
      isBody: document.activeElement === document.body,
      tag: document.activeElement?.tagName ?? "",
    }));
    expect(info.inside || info.isBody).toBe(true);
    if (info.inside) paletteFocusedTags.push(info.tag);
  }
  expect(paletteFocusedTags.length).toBeGreaterThan(0);

  // Escape closes command palette and restores focus to Search trigger
  await page.keyboard.press("Escape");
  await expect(palette).toBeHidden();
  await expect(searchBtn).toBeFocused();

  // 2. Applications -> Stop application (destructive: trigger replaced by Start)
  const stopBtn = page.getByRole("button", { name: "Stop", exact: true });
  await stopBtn.click();

  const stopDialog = page.getByRole("dialog", {
    name: "Stop Production / api?",
  });
  await expect(stopDialog).toBeVisible();
  await expectDialogAria(
    stopDialog,
    "Stop Production / api?",
    "terminate the running process",
  );
  await expectNoDialogAxeViolations(page);

  // Tab stays trapped in the top-layer dialog and never reaches background controls
  const stopFocusedTags: string[] = [];
  for (let i = 0; i < 4; i++) {
    await page.keyboard.press("Tab");
    const info = await stopDialog.evaluate((el) => ({
      inside: el.contains(document.activeElement),
      isBody: document.activeElement === document.body,
      tag: document.activeElement?.tagName ?? "",
    }));
    expect(info.inside || info.isBody).toBe(true);
    if (info.inside) stopFocusedTags.push(info.tag);
  }
  expect(stopFocusedTags.length).toBeGreaterThan(0);

  // Escape restores focus to Stop button
  await page.keyboard.press("Escape");
  await expect(stopDialog).toBeHidden();
  await expect(stopBtn).toBeFocused();

  // Confirming Stop replaces Stop button; focus moves to contextual app heading fallback (not document.body)
  await stopBtn.click();
  await stopDialog.getByRole("button", { name: "Stop application" }).click();
  await expect(stopDialog).toBeHidden();
  await expect(
    page.getByRole("button", { name: "Start", exact: true }),
  ).toBeVisible();
  await expect
    .poll(() =>
      page.evaluate(() => ({
        tag: document.activeElement?.tagName,
        text: document.activeElement?.textContent?.trim(),
      })),
    )
    .toMatchObject({ tag: "H2" });

  // 3. Applications -> Process secrets inline dialog + nested Revoke secret
  const secretsBtn = page.getByRole("button", { name: "Secrets (1)" });
  await secretsBtn.click();
  const secretsDialog = page.getByRole("dialog", { name: "Process secrets" });
  await expect(secretsDialog).toBeVisible();
  await expectDialogAria(
    secretsDialog,
    "Process secrets",
    "Only prod/api receives these variables.",
  );
  await expectNoDialogAxeViolations(page);

  await secretsDialog.getByRole("button", { name: "APP_SECRET" }).click();
  const revokeTrigger = secretsDialog.getByRole("button", {
    name: "Revoke secret",
  });
  await revokeTrigger.click();
  const revokeDialog = page.getByRole("dialog", {
    name: "Revoke secret APP_SECRET?",
  });
  await expect(revokeDialog).toBeVisible();
  await expectDialogAria(revokeDialog, "Revoke secret APP_SECRET?", "prod/api");

  // Confirming revokes secret and closes both dialogs; focus returns to Secrets trigger
  await revokeDialog.getByRole("button", { name: "Revoke secret" }).click();
  await expect(revokeDialog).toBeHidden();
  await expect(secretsDialog).toBeHidden();
  await expect(page.getByRole("button", { name: "Secrets (0)" })).toBeFocused();

  // 4. Maintenance -> Schedule downtime & Cancel window (destructive: row unmounts)
  const scheduleBtn = page.getByRole("button", { name: "Schedule downtime" });
  await scheduleBtn.click();
  const scheduleDialog = page.getByRole("dialog", {
    name: "Schedule downtime",
  });
  await expect(scheduleDialog).toBeVisible();
  await expectDialogAria(scheduleDialog, "Schedule downtime");
  await page.keyboard.press("Escape");
  await expect(scheduleDialog).toBeHidden();
  await expect(scheduleBtn).toBeFocused();

  const cancelWindowBtn = page.getByRole("button", { name: "Cancel window" });
  await cancelWindowBtn.click();
  const cancelWindowDialog = page.getByRole("dialog", {
    name: "Cancel maintenance window?",
  });
  await expect(cancelWindowDialog).toBeVisible();
  await expectDialogAria(
    cancelWindowDialog,
    "Cancel maintenance window?",
    "api · prod",
  );
  await expectNoDialogAxeViolations(page);

  await cancelWindowDialog
    .getByRole("button", { name: "Cancel window" })
    .click();
  await expect(cancelWindowDialog).toBeHidden();
  await expect(cancelWindowBtn).toHaveCount(0);
  await expect(scheduleBtn).toBeFocused();

  // 5. Backups -> Disable schedule (destructive: button unmounts and form remounts)
  await page.goto(`${baseOrigin}/neosco-launcher/environments/prod/databases`);
  const backupSummary = page.getByText("Backup schedule", { exact: true });
  await backupSummary.click();
  const disableScheduleBtn = page.getByRole("button", {
    name: "Disable schedule",
  });
  await disableScheduleBtn.click();

  const disableScheduleDialog = page.getByRole("dialog", {
    name: "Disable backup schedule?",
  });
  await expect(disableScheduleDialog).toBeVisible();
  await expectDialogAria(
    disableScheduleDialog,
    "Disable backup schedule?",
    "stay intact",
  );
  await expectNoDialogAxeViolations(page);

  await disableScheduleDialog
    .getByRole("button", { name: "Disable schedule" })
    .click();
  await expect(disableScheduleDialog).toBeHidden();
  await expect(disableScheduleBtn).toHaveCount(0);
  await expect(backupSummary).toBeFocused();

  // 6. Telemetry -> Pause export (destructive: trigger replaced)
  await page.getByRole("button", { name: "Metrics", exact: true }).click();
  const pauseExportBtn = page.getByRole("button", { name: "Pause export" });
  await pauseExportBtn.click();
  const pauseExportDialog = page.getByRole("dialog", {
    name: "Pause OpenTelemetry export?",
  });
  await expect(pauseExportDialog).toBeVisible();
  await expectDialogAria(
    pauseExportDialog,
    "Pause OpenTelemetry export?",
    "discards all pending queued events",
  );
  await pauseExportDialog.getByRole("button", { name: "Pause export" }).click();
  await expect(pauseExportDialog).toBeHidden();
  await expect
    .poll(() => page.evaluate(() => document.activeElement?.tagName))
    .not.toBe("BODY");
});

test("ModalDialog deterministic fallback focus chain handles fallbackFocusRef, section heading, main landmark, and disabled triggers", async ({
  page,
}) => {
  const harnessModule = "/__modal-dialog-harness.tsx";
  const server = await createServer({
    root: resolve("."),
    base: "/",
    server: { host: "127.0.0.1", port: 0, strictPort: false },
    logLevel: "silent",
    plugins: [
      {
        name: "modal-dialog-harness",
        resolveId(id) {
          if (id === harnessModule) return id;
        },
        load(id) {
          if (id !== harnessModule) return;
          return `
            import { useRef, useState } from "react";
            import { createRoot } from "react-dom/client";
            import { ModalDialog } from "/src/ModalDialog.tsx";
            import "/src/style.css";

            function Harness() {
              const fallbackRef = useRef<HTMLButtonElement>(null);
              const [mode, setMode] = useState<"ref" | "section" | "main" | "disabled" | null>(null);
              const [removed, setRemoved] = useState<Record<string, boolean>>({});
              const [disabledTrigger, setDisabledTrigger] = useState(false);

              return (
                <main id="harness-main" tabIndex={-1}>
                  <section>
                    <h2 id="section-heading">Section fallback</h2>
                    <button type="button" ref={fallbackRef} id="explicit-fallback">
                      Explicit fallback
                    </button>
                    {!removed.ref && (
                      <button type="button" onClick={() => setMode("ref")}>
                        Open ref fallback
                      </button>
                    )}
                    {!removed.section && (
                      <button type="button" onClick={() => setMode("section")}>
                        Open section fallback
                      </button>
                    )}
                    <button
                      type="button"
                      disabled={disabledTrigger}
                      onClick={() => setMode("disabled")}
                    >
                      Open disabled fallback
                    </button>

                    <ModalDialog
                      open={mode === "ref"}
                      described
                      fallbackFocusRef={fallbackRef}
                      onClose={() => setMode(null)}
                    >
                      {({ titleId, descriptionId }) => (
                        <div>
                          <h2 id={titleId}>Ref dialog</h2>
                          <p id={descriptionId}>Removes trigger on confirm.</p>
                          <button
                            type="button"
                            onClick={() => {
                              setRemoved((r) => ({ ...r, ref: true }));
                              setMode(null);
                            }}
                          >
                            Confirm ref
                          </button>
                        </div>
                      )}
                    </ModalDialog>

                    <ModalDialog
                      open={mode === "section"}
                      described
                      onClose={() => setMode(null)}
                    >
                      {({ titleId, descriptionId }) => (
                        <div>
                          <h2 id={titleId}>Section dialog</h2>
                          <p id={descriptionId}>Falls back to section heading.</p>
                          <button
                            type="button"
                            onClick={() => {
                              setRemoved((r) => ({ ...r, section: true }));
                              setMode(null);
                            }}
                          >
                            Confirm section
                          </button>
                        </div>
                      )}
                    </ModalDialog>

                    <ModalDialog
                      open={mode === "disabled"}
                      described
                      fallbackFocusRef={fallbackRef}
                      onClose={() => setMode(null)}
                    >
                      {({ titleId, descriptionId }) => (
                        <div>
                          <h2 id={titleId}>Disabled dialog</h2>
                          <p id={descriptionId}>Disables trigger on confirm.</p>
                          <button
                            type="button"
                            onClick={() => {
                              setDisabledTrigger(true);
                              setMode(null);
                            }}
                          >
                            Confirm disabled
                          </button>
                        </div>
                      )}
                    </ModalDialog>
                  </section>

                  <div>
                    {!removed.main && (
                      <button type="button" onClick={() => setMode("main")}>
                        Open main fallback
                      </button>
                    )}
                    <ModalDialog
                      open={mode === "main"}
                      described
                      onClose={() => setMode(null)}
                    >
                      {({ titleId, descriptionId }) => (
                        <div>
                          <h2 id={titleId}>Main dialog</h2>
                          <p id={descriptionId}>Falls back to main landmark.</p>
                          <button
                            type="button"
                            onClick={() => {
                              setRemoved((r) => ({ ...r, main: true }));
                              setMode(null);
                            }}
                          >
                            Confirm main
                          </button>
                        </div>
                      )}
                    </ModalDialog>
                  </div>
                </main>
              );
            }
            createRoot(document.getElementById("root")!).render(<Harness />);
          `;
        },
        configureServer(vite) {
          vite.middlewares.use("/__modal-harness", async (req, res) => {
            const raw = `<!doctype html><html><body><div id="root"></div><script type="module" src="${harnessModule}"></script></body></html>`;
            const html = await vite.transformIndexHtml(
              req.url || "/__modal-harness",
              raw,
            );
            res.setHeader("Content-Type", "text/html");
            res.end(html);
          });
        },
      },
    ],
  });

  await server.listen();
  try {
    const address = server.httpServer?.address();
    const port = typeof address === "object" && address ? address.port : 5173;
    await page.goto(`http://127.0.0.1:${port}/__modal-harness`);

    // Tier 1: fallbackFocusRef
    await page.getByRole("button", { name: "Open ref fallback" }).click();
    await page.getByRole("button", { name: "Confirm ref" }).click();
    await expect(page.locator("#explicit-fallback")).toBeFocused();

    // Tier 2: nearest section heading with tabIndex=-1
    await page.getByRole("button", { name: "Open section fallback" }).click();
    await page.getByRole("button", { name: "Confirm section" }).click();
    await expect(page.locator("#section-heading")).toBeFocused();
    await expect(page.locator("#section-heading")).toHaveAttribute(
      "tabindex",
      "-1",
    );

    // Tier 3: <main> landmark
    await page.getByRole("button", { name: "Open main fallback" }).click();
    await page.getByRole("button", { name: "Confirm main" }).click();
    await expect(page.locator("#harness-main")).toBeFocused();

    // Disabled trigger falls back instead of focusing disabled button
    await page.getByRole("button", { name: "Open disabled fallback" }).click();
    await page.getByRole("button", { name: "Confirm disabled" }).click();
    await expect(page.locator("#explicit-fallback")).toBeFocused();
  } finally {
    await server.close();
  }
});
