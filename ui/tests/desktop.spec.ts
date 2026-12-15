import { expect, test } from "@playwright/test";
import { resolve } from "node:path";

test("Mac service quit choices and a stopped service require explicit actions", async ({
  page,
}) => {
  const calls: { command: string; args: Record<string, unknown> }[] = [];
  await page.exposeFunction(
    "desktopInvoke",
    (command: string, args: Record<string, unknown>) => {
      calls.push({ command, args });
      if (command === "desktop_state")
        return {
          serviceMode: true,
          serviceManager: "launchd",
          desktopManaged: true,
          engineOwned: false,
          engineUrl: "http://127.0.0.1:20000/neosco-launcher/",
        };
      if (command === "desktop_prepare")
        return {
          phase: "service-stopped",
          serviceMode: true,
          serviceManager: "launchd",
        };
      return null;
    },
  );
  await page.addInitScript(() => {
    const host = window as unknown as {
      __TAURI__: unknown;
      desktopInvoke: unknown;
    };
    host.__TAURI__ = { core: { invoke: host.desktopInvoke } };
  });
  await page.route("https://desktop.test/**", (route) => {
    const file = new URL(route.request().url()).pathname.slice(1);
    if (!["index.html", "main.js", "style.css", "logo.png"].includes(file))
      return route.abort();
    return route.fulfill({ path: resolve("../desktop/src-tauri/ui", file) });
  });
  await page.setViewportSize({ width: 560, height: 530 });
  for (const [label, choice] of [
    ["Quit desktop only", "leave-running"],
    ["Stop applications and quit", "stop-apps"],
    ["Stop everything and quit", "stop-service"],
  ] as const) {
    await page.goto("https://desktop.test/index.html?mode=quit");
    await expect(page.getByText(/20000.*will still respond/)).toBeVisible();
    await page.getByRole("button", { name: label }).click();
    await expect
      .poll(() => calls.at(-1))
      .toEqual({ command: "desktop_quit", args: { choice } });
  }
  await page.goto("https://desktop.test/index.html");
  const start = page.getByRole("button", { name: "Start service" });
  await expect(start).toBeVisible();
  expect(calls.at(-1)).toEqual({
    command: "desktop_prepare",
    args: { startService: false },
  });
  await start.click();
  await expect
    .poll(() => calls.at(-1))
    .toEqual({ command: "desktop_prepare", args: { startService: true } });
});
