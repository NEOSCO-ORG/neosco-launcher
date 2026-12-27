import { expect, test } from "@playwright/test";
import {
  createServer,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import { readFile } from "node:fs/promises";
import { extname, resolve } from "node:path";

const dist = resolve("dist");

const mime: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2",
  ".txt": "text/plain; charset=utf-8",
};

const session = {
  totp: true,
  username: "operator",
  global: true,
  roles: {},
  csrf: "csrf-token-1",
  setupRequired: false,
  version: "0.7.4+test",
};

const overview = {
  address: "127.0.0.1:20004",
  publicAddress: "127.0.0.1:8080",
  schema: 1,
  firstPort: 20000,
  lastPort: 29999,
  blockSize: 16,
  environments: [
    {
      key: "prod",
      name: "Production",
      port: 20016,
      stableOnly: true,
      apps: [{ key: "api", displayName: "API Service", status: "running" }],
    },
  ],
};

function sendJson(res: ServerResponse, status: number, body: unknown) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}

async function readJson(
  req: IncomingMessage,
): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(Buffer.from(chunk));
  if (!chunks.length) return {};
  return JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<
    string,
    unknown
  >;
}

type ApiHandler = (
  path: string,
  req: IncomingMessage,
  res: ServerResponse,
) => Promise<boolean> | boolean;

async function startFixtureServer(handler?: ApiHandler) {
  const openStreams = new Set<ServerResponse>();
  const server = createServer(async (req, res) => {
    const url = new URL(req.url || "/", "http://127.0.0.1");
    if (url.pathname.startsWith("/neosco-launcher/api/v1/")) {
      const apiPath = url.pathname.slice("/neosco-launcher/api/v1/".length);
      if (handler) {
        const handled = await handler(apiPath, req, res);
        if (handled) return;
      }
      if (apiPath === "session") return sendJson(res, 200, session);
      if (apiPath === "overview") return sendJson(res, 200, overview);
      if (apiPath === "fleet/spokes") return sendJson(res, 200, []);
      if (apiPath === "runtimes") return sendJson(res, 200, []);
      if (apiPath === "logging") {
        if (req.method === "POST") {
          const body = await readJson(req);
          return sendJson(res, 200, {
            level: String(body.level ?? "info"),
            file: "launcher.log",
          });
        }
        return sendJson(res, 200, { level: "info", file: "launcher.log" });
      }
      if (apiPath === "diagnostics") {
        return sendJson(res, 200, [
          { name: "Storage", status: "passed", detail: "Writable" },
        ]);
      }
      if (apiPath === "events") {
        res.writeHead(200, {
          "Content-Type": "text/event-stream",
          "Cache-Control": "no-cache",
          Connection: "keep-alive",
        });
        res.write("id: 1\nevent: ready\ndata: {}\n\n");
        openStreams.add(res);
        req.on("close", () => openStreams.delete(res));
        return;
      }
      return sendJson(res, 500, { message: "Not mocked in test fixture." });
    }
    const rel = url.pathname.replace(/^\/neosco-launcher\/?/, "");
    const file = resolve(dist, extname(rel) ? rel : "index.html");
    try {
      const data = await readFile(file);
      res.writeHead(200, {
        "Content-Type": mime[extname(file)] || "application/octet-stream",
      });
      res.end(data);
    } catch {
      res.writeHead(404);
      res.end("not found");
    }
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  return {
    url: `http://127.0.0.1:${port}/neosco-launcher/`,
    close: async () => {
      for (const stream of openStreams) stream.end();
      await new Promise<void>((r) => server.close(() => r()));
    },
  };
}

test("Feedback and StatusRegion stay persistently mounted in Diagnostics and WorkspaceTools", async ({
  page,
}) => {
  let failDiagnostics = true;
  const fixture = await startFixtureServer(async (path, req, res) => {
    if (path === "diagnostics" && req.method === "POST") {
      if (failDiagnostics) {
        sendJson(res, 500, { message: "Diagnostic probe failed." });
        return true;
      }
      sendJson(res, 200, [
        { name: "Storage", status: "passed", detail: "Writable" },
      ]);
      return true;
    }
    return false;
  });

  try {
    await page.goto(fixture.url);
    await page.getByRole("button", { name: "Installation" }).click();

    const diagSection = page
      .locator("section.site")
      .filter({ has: page.getByRole("heading", { name: "Diagnostics" }) });
    const diagFeedback = diagSection.locator('> p[role="alert"]');
    const diagStatus = diagSection.locator(
      'p[role="status"][aria-live="polite"][aria-atomic="true"]',
    );

    // Persistent empty containers exist before running checks
    await expect(diagFeedback).toHaveCount(1);
    await expect(diagFeedback).toHaveClass("sr-only");
    await expect(diagFeedback).toHaveText("");
    await expect(diagStatus).toHaveCount(1);
    await expect(diagStatus).toHaveClass("sr-only");
    await expect(diagStatus).toHaveText("");

    // Stamp DOM nodes to prove they update in place without remounting
    await diagFeedback.evaluate((el) => {
      (el as HTMLElement).dataset.persistentFeedback = "1";
    });
    await diagStatus.evaluate((el) => {
      (el as HTMLElement).dataset.persistentStatus = "1";
    });

    await diagSection.getByRole("button", { name: "Run local checks" }).click();
    await expect(diagFeedback).toHaveClass("error");
    await expect(diagFeedback).toHaveText("Diagnostic probe failed.");
    await expect(diagFeedback).toHaveAttribute("data-persistent-feedback", "1");

    failDiagnostics = false;
    await diagSection.getByRole("button", { name: "Run local checks" }).click();
    await expect(diagFeedback).toHaveClass("sr-only");
    await expect(diagFeedback).toHaveText("");
    await expect(diagStatus).not.toHaveClass(/sr-only/);
    await expect(diagStatus).toContainText("Local checks complete.");
    await expect(diagStatus).toHaveAttribute("data-persistent-status", "1");

    // Inline StatusRegion as="small" in Launcher logs
    const logsSection = page
      .locator("section.site")
      .filter({ has: page.getByRole("heading", { name: "Launcher logs" }) });
    const logStatus = logsSection.locator(
      'small[role="status"][aria-live="polite"][aria-atomic="true"]',
    );
    await expect(logStatus).toHaveCount(1);
    await expect(logStatus).toHaveClass("sr-only");
    await logStatus.evaluate((el) => {
      (el as HTMLElement).dataset.persistentLogStatus = "1";
    });
    await logsSection.getByLabel("Log level").selectOption("debug");
    await logsSection.getByRole("button", { name: "Save log level" }).click();
    await expect(logStatus).not.toHaveClass(/sr-only/);
    await expect(logStatus).toHaveText("Log level saved");
    await expect(logStatus).toHaveAttribute("data-persistent-log-status", "1");

    // Persistent StatusRegion in WorkspaceTools command palette
    await page.locator("button.workspace-search").click();
    const palette = page.getByRole("dialog", { name: "Search workspace" });
    const paletteStatus = palette.locator(
      'p[role="status"][aria-live="polite"][aria-atomic="true"]',
    );
    await expect(paletteStatus).toHaveCount(1);
    await expect(paletteStatus).toHaveClass("sr-only");
    await paletteStatus.evaluate((el) => {
      (el as HTMLElement).dataset.persistentPalette = "1";
    });
    await palette.getByRole("combobox").fill("zzzz-no-such-route");
    await expect(paletteStatus).not.toHaveClass(/sr-only/);
    await expect(paletteStatus).toHaveText("No matching destinations");
    await expect(paletteStatus).toHaveAttribute("data-persistent-palette", "1");
  } finally {
    await fixture.close();
  }
});

test("GuidedInput keeps .field-tip mounted with sr-only without role=alert or display:none", async ({
  page,
}) => {
  const fixture = await startFixtureServer((path, _req, res) => {
    if (path === "environments/prod/apps") {
      sendJson(res, 200, {
        paused: false,
        address: "127.0.0.1:20016",
        route: {
          port: 20016,
          environment: "prod",
          app: "",
          alias: "",
          domain: "",
          default: false,
        },
        windows: [],
        tls: null,
        apps: [],
      });
      return true;
    }
    return false;
  });

  try {
    await page.goto(fixture.url);
    await page.getByRole("button", { name: "Applications" }).click();
    await page.getByRole("button", { name: "New application" }).click();

    const dialog = page.locator("dialog[open]");
    const tips = dialog.locator(".field-tip");
    const tipCount = await tips.count();
    expect(tipCount).toBeGreaterThanOrEqual(2);

    // No .field-tip has role="alert" or display: none while valid
    for (let i = 0; i < tipCount; i++) {
      const tip = tips.nth(i);
      await expect(tip).not.toHaveAttribute("role", "alert");
      await expect(tip).toHaveClass(/sr-only/);
      const display = await tip.evaluate((el) => getComputedStyle(el).display);
      expect(display).not.toBe("none");
    }

    // Fill multiple invalid fields and submit
    const keyInput = dialog.getByLabel("Application key");
    const apiInput = dialog.getByLabel("Public API URL");
    await keyInput.fill("Bad Key");
    await apiInput.fill("//invalid.example");
    await dialog.getByRole("button", { name: "Create application" }).click();

    // Focus moves to first invalid field; both fields expose aria-invalid & aria-describedby without role="alert"
    await expect(keyInput).toBeFocused();
    await expect(keyInput).toHaveAttribute("aria-invalid", "true");
    await expect(apiInput).toHaveAttribute("aria-invalid", "true");

    const keyTip = dialog.locator("input[name=key] + .field-tip");
    const apiTip = dialog.locator("input[name=api] + .field-tip");
    await expect(keyTip).not.toHaveClass(/sr-only/);
    await expect(apiTip).not.toHaveClass(/sr-only/);
    await expect(keyTip).not.toHaveAttribute("role", "alert");
    await expect(apiTip).not.toHaveAttribute("role", "alert");
    const keyTipId = await keyTip.getAttribute("id");
    const apiTipId = await apiTip.getAttribute("id");
    await expect(keyInput).toHaveAttribute("aria-describedby", keyTipId!);
    await expect(apiInput).toHaveAttribute("aria-describedby", apiTipId!);
  } finally {
    await fixture.close();
  }
});

test("ErrorPages links template textarea to syntax hint and persistent size-limit error via aria-describedby", async ({
  page,
}) => {
  const savedView = {
    saved: { template: "", intercept: false },
    builtin: "<h1>{{status}} {{title}}</h1>",
    source: "Built-in",
    effective: "<h1>{{status}} {{title}}</h1>",
    preview: "<h1>404 Not found</h1>",
    revision: "rev-1",
  };

  const fixture = await startFixtureServer(async (path, req, res) => {
    if (path === "traffic") {
      sendJson(res, 200, {
        settings: {},
        inherited: {},
        effective: {},
        revision: "rev-0",
        invalid: false,
        warning: "",
        decision: "allow",
        country: { networks: 0, failed: false },
        routes: [],
      });
      return true;
    }
    if (path === "error-pages" && req.method === "POST") {
      const body = await readJson(req);
      if (body.action === "save") {
        const settings = body.settings as {
          template: string;
          intercept: boolean;
        };
        sendJson(res, 200, {
          ...savedView,
          saved: settings,
          source: "Custom",
          effective: settings.template,
          preview: settings.template,
          revision: "rev-2",
        });
        return true;
      }
      sendJson(res, 200, savedView);
      return true;
    }
    return false;
  });

  try {
    await page.goto(`${fixture.url}secops/pages`);

    const section = page
      .locator("section.site")
      .filter({ has: page.getByRole("heading", { name: "Error pages" }) });
    const textarea = section.getByLabel("HTML template");
    await expect(textarea).toBeVisible();

    const describedBy = (await textarea.getAttribute("aria-describedby")) ?? "";
    const ids = describedBy.trim().split(/\s+/).filter(Boolean);
    expect(ids).toHaveLength(2);

    const hint = page.locator(`#${ids[0]}`);
    const sizeError = page.locator(`#${ids[1]}`);
    await expect(hint).toContainText("8192 UTF-8 bytes");
    await expect(sizeError).toHaveAttribute("role", "alert");
    await expect(sizeError).toHaveClass("sr-only");
    await expect(sizeError).toHaveText("");
    await expect(textarea).toHaveAttribute("aria-invalid", "false");

    await sizeError.evaluate((el) => {
      (el as HTMLElement).dataset.persistentSizeError = "1";
    });

    // Exceed 8192 UTF-8 bytes
    await textarea.fill("a".repeat(8200));
    await expect(textarea).toHaveAttribute("aria-invalid", "true");
    await expect(sizeError).not.toHaveClass(/sr-only/);
    await expect(sizeError).toHaveText(
      "Shorten the template by at least 8 bytes.",
    );
    await expect(sizeError).toHaveAttribute("data-persistent-size-error", "1");

    // Fix size and save to verify persistent StatusRegion
    const saveStatus = section.locator(
      'p[role="status"][aria-live="polite"][aria-atomic="true"]',
    );
    await expect(saveStatus).toHaveCount(1);
    await expect(saveStatus).toHaveClass("sr-only");
    await saveStatus.evaluate((el) => {
      (el as HTMLElement).dataset.persistentSave = "1";
    });

    await textarea.fill("<h1>{{status}}</h1>");
    await expect(textarea).toHaveAttribute("aria-invalid", "false");
    await expect(sizeError).toHaveClass("sr-only");
    await expect(sizeError).toHaveText("");

    await section.getByRole("button", { name: "Save page" }).click();
    await expect(saveStatus).not.toHaveClass(/sr-only/);
    await expect(saveStatus).toHaveText("Error page saved");
    await expect(saveStatus).toHaveAttribute("data-persistent-save", "1");
  } finally {
    await fixture.close();
  }
});
