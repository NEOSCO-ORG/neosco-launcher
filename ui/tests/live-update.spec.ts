import { expect, test } from "@playwright/test";
import { execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

test("LiveUpdateControl pauses, buffers, and refreshes LiveTraffic, Analytics, and Metrics", async ({
  page,
}) => {
  test.slow();
  const binary = resolve("../bin/neosco-launcher");
  const dir = await mkdtemp(join(tmpdir(), "neosco-live-update-"));
  const site = join(dir, "site");
  await mkdir(site);
  await writeFile(join(site, "index.html"), "live update fixture");

  const env = {
    ...process.env,
    NEOSCO_DATA_DIR: join(dir, "data"),
    NEOSCO_PUBLIC_PORT: "0",
    NEOSCO_ADMIN_PORT: "20005",
    NEOSCO_PORT_START: "20000",
    NEOSCO_PORT_END: "29999",
    NEOSCO_BLOCK_SIZE: "16",
    NEOSCO_COUNTRY_DATA_URLS: "off",
  };

  let trafficStreamRequests = 0;
  page.on("request", (req) => {
    if (req.url().includes("/api/v1/traffic/events")) {
      trafficStreamRequests += 1;
    }
  });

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

    // Create an environment and a static application to generate real traffic.
    await page
      .getByRole("button", { name: "Create your first environment" })
      .click();
    await page
      .getByRole("dialog")
      .getByLabel("Display name")
      .fill("Observability Lab");
    await page
      .getByRole("dialog")
      .getByRole("button", { name: "Create environment" })
      .click();
    await expect(
      page.getByRole("heading", { name: "Observability Lab" }),
    ).toBeVisible();

    await page.getByRole("button", { name: "Applications" }).click();
    await page.getByRole("button", { name: "New application" }).click();
    await page.getByLabel("Application key").fill("portal");
    await page.getByLabel("Site directory").fill(site);
    await page.getByRole("button", { name: "Create application" }).click();
    await expect(page.getByText("Stopped", { exact: true })).toBeVisible();
    await page
      .getByRole("button", { name: "Start site for portal", exact: true })
      .click();
    const publicLink = page.getByRole("link", { name: "Open site" });
    await expect(publicLink).toBeVisible();
    const appUrl = (await publicLink.getAttribute("href"))!;

    // Trigger one initial request so traffic and metrics have data.
    expect((await page.request.get(appUrl)).status()).toBe(200);

    // 1. LiveTraffic: pause, buffer incoming SSE events, Refresh, Resume, keyboard & focus.
    await page.getByRole("button", { name: "SecOps", exact: true }).click();
    await page.getByRole("link", { name: "Live traffic" }).click();

    const liveControl = page.locator(".live-updates");
    const livePause = liveControl.getByRole("button", {
      name: /^(Pause|Resume) updates$/,
    });
    const liveRefresh = liveControl.getByRole("button", { name: "Refresh" });
    const liveStatus = liveControl.getByRole("status");

    await expect(livePause).toHaveAttribute("aria-pressed", "false");
    await expect(liveRefresh).toBeDisabled();
    await expect(page.locator("article.release")).toHaveCount(1);
    expect(trafficStreamRequests).toBe(1);

    // Activate Pause via keyboard (Space) and verify focus stays on button.
    await livePause.focus();
    await page.keyboard.press("Space");
    await expect(livePause).toHaveAttribute("aria-pressed", "true");
    await expect(livePause).toBeFocused();
    await expect(liveStatus).toHaveText("Updates paused.");
    await expect(liveControl.locator(".live-status")).toContainText("Paused");

    // Snapshot the frozen event card and spy on toLocaleString before paused SSE batches arrive.
    await page.evaluate(() => {
      const card = document.querySelector("article.release");
      if (!card) throw new Error("Expected a visible event card");
      const propsKey = Object.keys(card).find((k) =>
        k.startsWith("__reactProps$"),
      );
      const win = window as unknown as Record<string, unknown>;
      win.__frozenCard = card;
      win.__frozenPropsKey = propsKey ?? null;
      win.__frozenProps = propsKey
        ? (card as unknown as Record<string, unknown>)[propsKey]
        : null;
      win.__pausedLocaleCalls = 0;
      const orig = Date.prototype.toLocaleString;
      win.__origToLocaleString = orig;
      Date.prototype.toLocaleString = function (...args: unknown[]) {
        win.__pausedLocaleCalls = (win.__pausedLocaleCalls as number) + 1;
        return orig.apply(this, args as Parameters<Date["toLocaleString"]>);
      };
    });

    // Send 2 new requests while paused; visible DOM rows must not change.
    expect((await page.request.get(appUrl)).status()).toBe(200);
    expect((await page.request.get(appUrl)).status()).toBe(200);

    await expect(liveControl.locator(".live-status")).toContainText(
      "2 new events",
    );
    await expect(page.locator("article.release")).toHaveCount(1);

    // Verify the frozen event card was not re-rendered during paused pending updates.
    const pausedRenderCheck = await page.evaluate(() => {
      const win = window as unknown as Record<string, unknown>;
      if (typeof win.__origToLocaleString === "function") {
        Date.prototype.toLocaleString =
          win.__origToLocaleString as Date["toLocaleString"];
      }
      const card = document.querySelector("article.release");
      const propsKey = win.__frozenPropsKey as string | null;
      const currentProps =
        card && propsKey
          ? (card as unknown as Record<string, unknown>)[propsKey]
          : null;
      return {
        sameNode: card === win.__frozenCard,
        hasReactProps: propsKey !== null,
        sameReactProps: currentProps === win.__frozenProps,
        localeCalls: win.__pausedLocaleCalls as number,
      };
    });
    expect(pausedRenderCheck.sameNode).toBe(true);
    expect(pausedRenderCheck.hasReactProps).toBe(true);
    expect(pausedRenderCheck.sameReactProps).toBe(true);
    expect(pausedRenderCheck.localeCalls).toBe(0);
    // Live region must not chatter on incoming buffered events.
    await expect(liveStatus).toHaveText("Updates paused.");
    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({ path: "/tmp/live-traffic-paused.png" });
    }

    // Activate Refresh via keyboard (Tab + Enter) while paused; buffered events flush, stay paused.
    await page.keyboard.press("Tab");
    await expect(liveRefresh).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(liveRefresh).toBeFocused();
    await expect(livePause).toHaveAttribute("aria-pressed", "true");
    await expect(page.locator("article.release")).toHaveCount(3);
    await expect(liveStatus).toContainText("Refreshed. 2 buffered events");

    // Pressing Refresh again while paused with zero buffered events must not announce a false refresh.
    await page.keyboard.press("Enter");
    await expect(liveRefresh).toBeFocused();
    await expect(liveStatus).toHaveText("No buffered events to show.");

    // Send 1 more request while still paused, then Resume via Pause button.
    expect((await page.request.get(appUrl)).status()).toBe(200);
    await expect(liveControl.locator(".live-status")).toContainText(
      "1 new event",
    );
    await expect(page.locator("article.release")).toHaveCount(3);

    await livePause.click();
    await expect(livePause).toHaveAttribute("aria-pressed", "false");
    await expect(livePause).toBeFocused();
    await expect(liveRefresh).toBeDisabled();
    await expect(page.locator("article.release")).toHaveCount(4);
    await expect(liveStatus).toContainText("Updates resumed. 1 buffered event");

    // Verify fetch SSE stream was never recreated across pause/refresh/resume.
    expect(trafficStreamRequests).toBe(1);

    // Filtering to blocked hides allowed rows and offers Clear filter.
    await page.getByRole("button", { name: /^blocked ·/ }).click();
    await expect(page.locator("article.release")).toHaveCount(0);
    await expect(
      page.getByText(/No blocked events in the current window\./),
    ).toBeVisible();
    await page.getByRole("button", { name: "Clear filter" }).click();
    await expect(page.getByRole("button", { name: /^All ·/ })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    await expect(page.locator("article.release")).toHaveCount(4);

    // 2. Analytics: pause stops 5s polling, Refresh triggers one fetch.
    let analyticsRequests = 0;
    let eventsRequests = 0;
    page.on("request", (req) => {
      if (req.url().includes("/api/v1/traffic/analytics")) {
        analyticsRequests += 1;
      } else if (req.url().endsWith("/api/v1/events")) {
        eventsRequests += 1;
      }
    });

    await page.getByRole("link", { name: "Analytics" }).click();
    await expect(
      page.getByRole("img", { name: "Admission decisions per minute" }),
    ).toBeVisible();

    const analyticsControl = page.locator(".live-updates");
    const analyticsPause = analyticsControl.getByRole("button", {
      name: /^(Pause|Resume) updates$/,
    });
    const analyticsRefresh = analyticsControl.getByRole("button", {
      name: "Refresh",
    });
    const analyticsStatus = analyticsControl.getByRole("status");

    await analyticsPause.click();
    await expect(analyticsPause).toHaveAttribute("aria-pressed", "true");
    await expect(analyticsStatus).toHaveText("Updates paused.");
    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({ path: "/tmp/analytics-paused.png" });
    }

    const countWhenPaused = analyticsRequests;
    const analyticsEventsWhenPaused = eventsRequests;
    await page.waitForTimeout(5500);
    expect(analyticsRequests - countWhenPaused).toBeLessThanOrEqual(
      eventsRequests - analyticsEventsWhenPaused,
    );

    const analyticsBeforeRefresh = analyticsRequests;
    await analyticsRefresh.click();
    await expect.poll(() => analyticsRequests).toBe(analyticsBeforeRefresh + 1);
    await expect(analyticsStatus).toContainText("Updates refreshed");

    // 3. Metrics: pause stops 5s polling, updates intro copy, Refresh triggers one fetch.
    let metricsRequests = 0;
    page.on("request", (req) => {
      if (req.url().endsWith("/api/v1/metrics")) {
        metricsRequests += 1;
      }
    });

    await page.getByRole("button", { name: "Metrics", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "Application traffic" }),
    ).toBeVisible();
    await expect(
      page.getByText("This view refreshes every five seconds."),
    ).toBeVisible();

    const metricsControl = page.locator(".live-updates");
    const metricsPause = metricsControl.getByRole("button", {
      name: /^(Pause|Resume) updates$/,
    });
    const metricsRefresh = metricsControl.getByRole("button", {
      name: "Refresh",
    });
    const metricsStatus = metricsControl.getByRole("status");

    await metricsPause.click();
    await expect(metricsPause).toHaveAttribute("aria-pressed", "true");
    await expect(metricsStatus).toHaveText("Updates paused.");
    await expect(page.getByText("Automatic refresh is paused.")).toBeVisible();
    if (process.env.CAPTURE_SCREENSHOTS) {
      await page.screenshot({ path: "/tmp/metrics-paused.png" });
    }

    const metricsCountWhenPaused = metricsRequests;
    const eventsCountWhenPaused = eventsRequests;
    await page.waitForTimeout(5500);
    // Global mutation invalidation stream reconnects are intentionally not paused;
    // any metrics fetch beyond an events reconnect would indicate polling did not stop.
    expect(metricsRequests - metricsCountWhenPaused).toBeLessThanOrEqual(
      eventsRequests - eventsCountWhenPaused,
    );

    const metricsBeforeRefresh = metricsRequests;
    await metricsRefresh.click();
    await expect.poll(() => metricsRequests).toBe(metricsBeforeRefresh + 1);
    await expect(metricsStatus).toContainText("Updates refreshed");

    await page.goto("about:blank");
  } finally {
    engine.kill("SIGTERM");
    await closed;
    await rm(dir, { recursive: true, force: true });
  }
});
