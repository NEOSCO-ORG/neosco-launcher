import { expect, test } from "@playwright/test";
import { createServer, type ServerResponse } from "node:http";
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
  csrf: "csrf-palette-1",
  setupRequired: false,
  version: "0.7.4+test",
};

function makeSeededEnvironments(envCount: number, appsPerEnv: number) {
  return Array.from({ length: envCount }, (_, eIdx) => {
    const key = `env-${String(eIdx + 1).padStart(2, "0")}`;
    return {
      key,
      name: `Environment ${eIdx + 1}`,
      group: eIdx < envCount / 2 ? "Production" : "Staging",
      port: 20016 + eIdx * 16,
      stableOnly: eIdx < envCount / 2,
      paused: false,
      apps: Array.from({ length: appsPerEnv }, (_, aIdx) => ({
        key: `app-${String(aIdx + 1).padStart(2, "0")}`,
        displayName: `Service ${eIdx + 1}-${aIdx + 1}`,
        status: "running",
      })),
    };
  });
}

function sendJson(res: ServerResponse, status: number, body: unknown) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}

async function startPaletteFixture(envCount = 20, appsPerEnv = 10) {
  const environments = makeSeededEnvironments(envCount, appsPerEnv);
  const overview = {
    address: "127.0.0.1:20000",
    publicAddress: "127.0.0.1:8080",
    version: "0.7.4+test",
    schema: 1,
    firstPort: 20000,
    lastPort: 20511,
    blockSize: 16,
    environments,
  };

  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const apiPrefix = "/neosco-launcher/api/v1/";
    if (url.pathname.startsWith(apiPrefix)) {
      const route = url.pathname.slice(apiPrefix.length);
      if (route === "events") {
        res.writeHead(200, {
          "Content-Type": "text/event-stream",
          "Cache-Control": "no-cache",
        });
        res.write(": connected\n\n");
        return;
      }
      if (route === "session") return sendJson(res, 200, session);
      if (route === "overview") return sendJson(res, 200, overview);
      if (route === "fleet/spokes") return sendJson(res, 200, []);
      if (route === "rum") return sendJson(res, 200, { enabled: false });
      if (route === "users") return sendJson(res, 200, []);
      if (route === "totp") return sendJson(res, 200, { enabled: true });
      if (route.startsWith("environments/") && route.endsWith("/apps")) {
        const envKey = route.split("/")[1] ?? "env-01";
        return sendJson(res, 200, {
          paused: false,
          address: "127.0.0.1:20016",
          route: {
            port: 20016,
            environment: envKey,
            app: "",
            alias: "",
            domain: "",
            default: false,
          },
          windows: [],
          tls: null,
          apps: [],
        });
      }
      return sendJson(res, 200, {});
    }

    let rel = url.pathname.replace(/^\/neosco-launcher\/?/, "");
    if (!rel || !rel.includes(".")) rel = "index.html";
    try {
      const data = await readFile(resolve(dist, rel));
      res.writeHead(200, {
        "Content-Type": mime[extname(rel)] ?? "application/octet-stream",
      });
      res.end(data);
    } catch {
      const data = await readFile(resolve(dist, "index.html"));
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(data);
    }
  });

  await new Promise<void>((resolveListen) => {
    server.listen(0, "127.0.0.1", resolveListen);
  });
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : 0;
  return {
    baseUrl: `http://127.0.0.1:${port}/neosco-launcher/`,
    close: () =>
      new Promise<void>((resolveClose) => {
        server.closeAllConnections();
        server.close(() => resolveClose());
      }),
  };
}

test("WorkspaceTools mounts zero option buttons while closed and preserves full palette behavior when open", async ({
  page,
}) => {
  const fixture = await startPaletteFixture(20, 10);
  try {
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.goto(fixture.baseUrl, { waitUntil: "domcontentloaded" });
    await expect(page.locator(".environment-row").first()).toBeVisible();

    const dialog = page.locator("dialog.palette");
    const combobox = page.locator('dialog.palette [role="combobox"]');
    const listbox = page.locator("dialog.palette #choices");
    const options = page.locator(
      'dialog.palette #choices button[role="option"]',
    );
    const status = page.locator(
      'dialog.palette p[role="status"][aria-live="polite"][aria-atomic="true"]',
    );

    // Closed on initial load: shell landmarks stay mounted, zero option nodes rendered
    await expect(dialog).toHaveCount(1);
    await expect(dialog).not.toBeVisible();
    await expect(combobox).toHaveCount(1);
    await expect(combobox).toHaveAttribute("aria-expanded", "false");
    await expect(listbox).toHaveCount(1);
    await expect(listbox).toBeHidden();
    await expect(options).toHaveCount(0);
    await expect(status).toHaveCount(1);
    await expect(status).toHaveClass("sr-only");
    await expect(status).toHaveText("");

    // Mark the persistent StatusRegion node to confirm it is never remounted
    await status.evaluate((el) => {
      (el as HTMLElement).dataset.persistentStatus = "1";
    });

    // Unrelated route transitions keep closed option count at 0
    await page
      .locator("aside.side nav button", { hasText: "Security" })
      .click();
    await expect(options).toHaveCount(0);
    await page
      .locator("aside.side nav button", { hasText: "Environments" })
      .click();
    await expect(page.locator(".environment-row").first()).toBeVisible();
    await expect(options).toHaveCount(0);

    // Open via Ctrl+K: mounts all 284 destinations (11 sections + 5 Installation + 8 SecOps + 20 * 13)
    await page.keyboard.press("Control+k");
    await expect(dialog).toBeVisible();
    await expect(combobox).toBeFocused();
    await expect(combobox).toHaveAttribute("aria-expanded", "true");
    await expect(listbox).toBeVisible();
    await expect(options).toHaveCount(284);
    await expect(status).toHaveClass("sr-only");
    await expect(status).toHaveText("");

    await combobox.fill("owasp");
    await expect(options).toHaveCount(1);
    await expect(options.first()).toContainText("WAF");
    // Verify expected destination types are present and filterable
    await combobox.fill("Service 12-7");
    await expect(options).toHaveCount(1);
    await expect(options.first()).toContainText("Service 12-7");
    await expect(options.first()).toContainText("app-07");
    await expect(options.first()).toContainText("Environment 12 · env-12");

    // Non-matching query announces empty state via persistent StatusRegion
    await combobox.fill("no-matching-destination-xyz");
    await expect(combobox).toHaveAttribute("aria-expanded", "false");
    await expect(listbox).toBeHidden();
    await expect(options).toHaveCount(0);
    await expect(status).not.toHaveClass(/sr-only/);
    await expect(status).toHaveText("No matching destinations");
    await expect(status).toHaveAttribute("data-persistent-status", "1");

    // Closing via Escape clears StatusRegion and unmounts options
    await page.keyboard.press("Escape");
    await expect(dialog).not.toBeVisible();
    await expect(combobox).toHaveAttribute("aria-expanded", "false");
    await expect(listbox).toBeHidden();
    await expect(options).toHaveCount(0);
    await expect(status).toHaveClass("sr-only");
    await expect(status).toHaveText("");
    await expect(status).toHaveAttribute("data-persistent-status", "1");

    // Open via Search button and close via Close button
    await page.locator("button.workspace-search").click();
    await expect(dialog).toBeVisible();
    await expect(options).toHaveCount(284);
    await dialog.getByRole("button", { name: "Close" }).click();
    await expect(dialog).not.toBeVisible();
    await expect(combobox).toHaveAttribute("aria-expanded", "false");
    await expect(listbox).toBeHidden();
    await expect(options).toHaveCount(0);

    // Open via Ctrl+K, filter to env-03, select with Enter, and verify options unmount on close
    await page.keyboard.press("Control+k");
    await combobox.fill("env-03");
    await expect(options.first()).toContainText("Environment 3");
    await page.keyboard.press("Enter");
    await expect(dialog).not.toBeVisible();
    await expect(combobox).toHaveAttribute("aria-expanded", "false");
    await expect(listbox).toBeHidden();
    await expect(options).toHaveCount(0);
    await expect(status).toHaveClass("sr-only");
    await expect(status).toHaveText("");
  } finally {
    await fixture.close();
  }
});
