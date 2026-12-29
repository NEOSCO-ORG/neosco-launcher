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
      apps: [{ key: "web", displayName: "Web App", status: "running" }],
    },
  ],
};

function sendJson(res: ServerResponse, status: number, body: unknown) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}

async function startAnalyticsFixture(getReport: () => unknown) {
  const openStreams = new Set<ServerResponse>();
  const server = createServer(
    async (req: IncomingMessage, res: ServerResponse) => {
      const url = new URL(req.url || "/", "http://127.0.0.1");
      if (url.pathname.startsWith("/neosco-launcher/api/v1/")) {
        const apiPath = url.pathname.slice("/neosco-launcher/api/v1/".length);
        if (apiPath === "session") return sendJson(res, 200, session);
        if (apiPath === "overview") return sendJson(res, 200, overview);
        if (apiPath === "fleet/spokes") return sendJson(res, 200, []);
        if (apiPath === "runtimes") return sendJson(res, 200, []);
        if (apiPath === "logs") return sendJson(res, 200, { lines: [] });
        if (apiPath === "traffic/analytics") {
          return sendJson(res, 200, getReport());
        }
        if (apiPath === "updates") {
          return sendJson(res, 200, {
            current: "0.7.4+test",
            url: "",
            intervalHours: 24,
            keyConfigured: false,
            desktopManaged: false,
            packageManaged: false,
            serviceManager: "",
          });
        }
        if (apiPath === "logging") {
          return sendJson(res, 200, { level: "info", file: "launcher.log" });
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
      const file = resolve(dist, rel || "index.html");
      try {
        const data = await readFile(file);
        res.writeHead(200, {
          "Content-Type": mime[extname(file)] || "application/octet-stream",
        });
        res.end(data);
      } catch {
        if (!extname(rel)) {
          const index = await readFile(resolve(dist, "index.html"));
          res.writeHead(200, { "Content-Type": mime[".html"] });
          res.end(index);
          return;
        }
        res.writeHead(404);
        res.end("not found");
      }
    },
  );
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

test("Analytics renders challenged counts in totals, bars, tooltips, tables, and treats challenged-only intervals as non-empty", async ({
  page,
}) => {
  type Counts = {
    allowed: number;
    detected: number;
    challenged?: number;
    blocked: number;
  };
  type Report = {
    start: number;
    total: Counts;
    minutes: Counts[];
    apps: Record<string, Counts>;
    matches: Record<string, number>;
    reasons: Record<string, number>;
  };

  const start = 1700000040;
  const zero: Counts = { allowed: 0, detected: 0, blocked: 0 };
  let report: Report = {
    start,
    total: { allowed: 42, detected: 6, challenged: 14, blocked: 8 },
    minutes: Array.from({ length: 15 }, (_, i) => {
      if (i === 12)
        return { allowed: 12, detected: 2, challenged: 5, blocked: 3 };
      if (i === 13)
        return { allowed: 18, detected: 3, challenged: 6, blocked: 2 };
      if (i === 14)
        return { allowed: 12, detected: 1, challenged: 3, blocked: 3 };
      return zero;
    }),
    apps: {
      "prod/web": { allowed: 42, detected: 6, challenged: 14, blocked: 8 },
    },
    matches: { "script-element": 6 },
    reasons: { "WAF block": 8 },
  };

  const fixture = await startAnalyticsFixture(() => report);
  try {
    await page.goto(`${fixture.url}secops/analytics`);
    await expect(
      page.getByRole("heading", { name: "Recent decisions" }),
    ).toBeVisible();

    // 1. Summary legend shows challenged total.
    const totals = page.locator(".traffic-totals");
    await expect(totals).toContainText("allowed 42");
    await expect(totals).toContainText("detected 6");
    await expect(totals).toContainText("challenged 14");
    await expect(totals).toContainText("blocked 8");

    // 2. Stacked chart contains challenged bars with --chart-challenged fill and tooltip text.
    const challengedBars = page.locator(
      'svg.traffic-bars rect[fill="var(--chart-challenged)"]',
    );
    await expect(challengedBars).toHaveCount(15);
    const barHeights = await challengedBars.evaluateAll((els) =>
      els.map((el) => Number(el.getAttribute("height") || "0")),
    );
    expect(barHeights[12]).toBeGreaterThan(0);
    expect(barHeights[13]).toBeGreaterThan(0);
    expect(barHeights[14]).toBeGreaterThan(0);
    const tooltips = await page
      .locator("svg.traffic-bars g title")
      .allTextContents();
    expect(tooltips[13]).toContain("6 challenged");

    // 3. Minute breakdown table and By application table include Challenged column and values.
    await page.locator("details summary", { hasText: "Minute counts" }).click();
    const minuteTable = page.getByRole("region", { name: "Minute counts" });
    await expect(
      minuteTable.getByRole("columnheader", { name: "Challenged" }),
    ).toBeVisible();
    await expect(minuteTable).toContainText("6");

    const appTable = page.getByRole("region", { name: "Application counts" });
    await expect(
      appTable.getByRole("columnheader", { name: "Challenged" }),
    ).toBeVisible();
    await expect(appTable.locator("tbody tr").first()).toContainText("14");
    await expect(appTable.locator("tbody tr").first()).toContainText("70");

    if (process.env.CAPTURE_ANALYTICS_SCREENSHOTS === "1") {
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.evaluate(() => {
        document.documentElement.dataset.theme = "light";
      });
      await page.screenshot({
        path: "/tmp/analytics-challenged-light.png",
        fullPage: false,
      });
      await page.evaluate(() => {
        document.documentElement.dataset.theme = "dark";
      });
      await page.screenshot({
        path: "/tmp/analytics-challenged-dark.png",
        fullPage: false,
      });
    }

    // 4. Challenged-only interval must NOT render empty state.
    report = {
      start,
      total: { allowed: 0, detected: 0, challenged: 7, blocked: 0 },
      minutes: Array.from({ length: 15 }, (_, i) =>
        i === 14
          ? { allowed: 0, detected: 0, challenged: 7, blocked: 0 }
          : zero,
      ),
      apps: {
        "prod/web": { allowed: 0, detected: 0, challenged: 7, blocked: 0 },
      },
      matches: {},
      reasons: {},
    };
    await page.getByRole("button", { name: "Refresh" }).click();
    await expect(totals).toContainText("challenged 7");
    await expect(page.getByText("No traffic in this interval.")).toHaveCount(0);
  } finally {
    await fixture.close();
  }
});

test("SecOps viewers see aggregate decisions without investigation or editing controls", async ({
  page,
}) => {
  const zero = { allowed: 0, blocked: 0, detected: 0, challenged: 0 };
  const total = { ...zero, blocked: 1 };
  const fixture = await startAnalyticsFixture(() => ({
    start: Math.floor(Date.now() / 60000) * 60 - 14 * 60,
    total,
    minutes: Array.from({ length: 15 }, (_, i) => (i === 14 ? total : zero)),
    apps: { "prod/web": total },
    matches: {},
    reasons: {},
  }));
  try {
    await page.route("**/api/v1/session", (route) =>
      route.fulfill({
        json: {
          ...session,
          username: "reader",
          global: false,
          roles: { prod: "viewer" },
        },
      }),
    );
    await page.goto(fixture.url + "secops");
    await expect(page.locator(".decision-counts")).toContainText("blocked 1");
    await expect(
      page.getByText(/Viewer access includes aggregate/),
    ).toBeVisible();
    await expect(
      page.getByRole("heading", { name: "Needs review" }),
    ).toHaveCount(0);
    await expect(
      page.getByRole("button", { name: "Inspect blocked requests" }),
    ).toHaveCount(0);
    const nav = page.getByRole("navigation", { name: "SecOps sections" });
    await expect(nav.getByRole("link")).toHaveCount(3);
    await nav.getByRole("link", { name: "Analytics" }).click();
    await expect(
      page.getByRole("table", { name: "Application counts" }),
    ).toContainText("prod/web");
    await expect(
      page.getByRole("button", { name: /WAF rules for|Live traffic for/ }),
    ).toHaveCount(0);
  } finally {
    await fixture.close();
  }
});
