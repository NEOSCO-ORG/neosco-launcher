import { test, expect } from "@playwright/test";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, rm, mkdir, writeFile } from "node:fs/promises";
import { randomUUID, createHmac } from "node:crypto";
import { tmpdir } from "node:os";
import { resolve, join } from "node:path";

function authenticator(seed: string) {
  const bits = Array.from(seed, (c) =>
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0"),
  ).join("");
  const key = Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)));
  const step = Buffer.alloc(8);
  step.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const digest = createHmac("sha1", key).update(step).digest();
  return String(
    (digest.readUInt32BE(digest[19]! & 15) & 0x7fffffff) % 1000000,
  ).padStart(6, "0");
}

test("embedded console runs offline, protects setup and persists the environment", async ({
  page,
}) => {
  const binary = resolve("../bin/neosco-launcher");
  const dir = await mkdtemp(join(tmpdir(), "neosco-test-"));
  const env = {
    ...process.env,
    NEOSCO_DATA_DIR: join(dir, "data"),
    NEOSCO_PUBLIC_PORT: "0",
    NEOSCO_ADMIN_PORT: "20004",
  };
  const site = join(dir, "site");
  await mkdir(site);
  await writeFile(join(site, "index.html"), "local fixture");
  let pid = "";
  let spare = "";
  const fixture = join(dir, "fixture.cjs");
  await writeFile(
    fixture,
    `
    const http=require("node:http");
    console.log("fixture is ready",process.env.APP_SECRET);
    http.createServer((_req,res)=>res.end(String(process.pid))).listen(Number(process.env.PORT),process.env.HOST);
    setTimeout(()=>process.exit(),90000).unref();
    setInterval(()=>{if(!require("node:fs").existsSync(__filename))process.exit()},200).unref();
  `,
  );
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (e) => {
    if (e.type() === "error" && !e.text().includes("status of 409"))
      errors.push(e.text());
  });
  const password = randomUUID();
  let origin = "";
  await page.route("**/*", (route) => {
    const dest = new URL(route.request().url());
    if (dest.origin === origin) return route.continue();
    errors.push("external request");
    return route.abort();
  });
  async function run(check: (url: string) => Promise<void>) {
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
      origin = new URL(url).origin;
      await page.goto(url);
      await check(url);
    } finally {
      engine.kill("SIGTERM");
      await closed;
    }
  }
  try {
    await run(async (url) => {
      await expect(
        page.getByRole("heading", { name: "Set up your launcher" }),
      ).toBeVisible();
      const code = execFileSync(binary, ["setup-code"], {
        env,
        encoding: "utf8",
      }).trim();
      await page.getByLabel("Setup code").fill(code);
      await page.getByLabel("Username").fill("alex");
      await page.getByLabel("Password", { exact: true }).fill(password);
      await page.getByRole("button", { name: "Create administrator" }).click();
      await expect(page.getByText("No environments yet")).toBeVisible();
      await page.getByRole("button", { name: "New environment" }).click();
      await page
        .getByRole("dialog")
        .getByLabel("Display name")
        .fill("Integration Lab");
      await expect(page.getByLabel("Environment key")).toHaveValue(
        "integration-lab",
      );
      await page.getByRole("button", { name: "Create environment" }).click();
      await expect(page.getByText("Ports 20016–20031")).toBeVisible();
      await page.getByRole("button", { name: "New environment" }).click();
      await page
        .getByRole("dialog")
        .getByLabel("Display name")
        .fill("Integration Lab");
      await page.getByRole("button", { name: "Create environment" }).click();
      await expect(page.getByRole("alert")).toContainText("already in use");
      await page.keyboard.press("Escape");
      await page.getByRole("button", { name: "Applications" }).click();
      await page.getByRole("button", { name: "New application" }).click();
      await page.getByLabel("Application key").fill("site");
      await page.getByLabel("Site directory").fill(site);
      await page.getByRole("button", { name: "Create application" }).click();
      await expect(page.getByText("Stopped", { exact: true })).toBeVisible();
      await page.getByRole("button", { name: "Start", exact: true }).click();
      const link = page.getByRole("link", { name: "Open site" });
      await expect(link).toBeVisible();
      const target = (await link.getAttribute("href"))!;
      expect(await (await page.request.get(target)).text()).toEqual(
        "local fixture",
      );
      await page.getByRole("button", { name: "Maintenance" }).click();
      await expect(page.getByRole("button", { name: "Resume" })).toBeVisible();
      expect((await page.request.get(target)).status()).toBe(503);
      await page.getByRole("button", { name: "Resume" }).click();
      await expect(page.getByText("Healthy")).toBeVisible();
      await page.getByRole("button", { name: "New application" }).click();
      const editor = page.getByRole("dialog");
      await editor.getByLabel("Application key").fill("service");
      await editor.getByLabel("Application type").selectOption("process");
      await editor.getByLabel("Executable").fill(process.execPath);
      await editor.getByLabel("Arguments").fill(fixture);
      await editor.getByRole("button", { name: "Create application" }).click();
      const service = page
        .getByRole("article")
        .filter({ has: page.getByRole("heading", { name: "service" }) });
      await service.getByRole("button", { name: "Secrets (0)" }).click();
      const secret = randomUUID();
      await page.getByLabel("Variable name").fill("APP_SECRET");
      await page.getByLabel("Secret value").fill(secret);
      await page.getByRole("button", { name: "Assign secret" }).click();
      await expect(
        service.getByRole("button", { name: "Secrets (1)" }),
      ).toBeVisible();
      await service.getByRole("button", { name: "Start", exact: true }).click();
      await expect(service.getByText("Healthy")).toBeVisible();
      const processURL = await service.getByRole("link").getAttribute("href");
      pid = await (await page.request.get(processURL!)).text();
      expect(pid).toMatch(/^\d+$/);
      await service.getByRole("button", { name: "View logs" }).click();
      await expect(
        service.getByText("fixture is ready [redacted]"),
      ).toBeVisible();
      await expect(page.locator("body")).not.toContainText(secret);
      await service.getByRole("button", { name: "Secrets (1)" }).click();
      await page.getByRole("button", { name: "APP_SECRET" }).click();
      await expect(page.getByLabel("Secret value")).toHaveValue("");
      await page.getByRole("button", { name: "Revoke secret" }).click();
      await expect(service.getByText("Pending restart")).toBeVisible();
      await page.getByRole("button", { name: "Release sources" }).click();
      await expect(page.getByText("No sources connected")).toBeVisible();
      await page.getByRole("button", { name: "Add release source" }).click();
      await expect(page.getByLabel("Base URL")).toHaveValue("");
      await page
        .getByRole("combobox", { name: "Credential" })
        .selectOption("login");
      await expect(
        page.getByRole("textbox", { name: "Username" }),
      ).toBeVisible();
      await page.keyboard.press("Escape");
      await page.getByRole("button", { name: "Users" }).click();
      await page.getByRole("button", { name: "New user" }).click();
      const form = page.getByRole("dialog");
      await form.getByLabel("Username").fill("reader");
      await form.getByLabel("Password").fill(password);
      await form.getByLabel("Integration Lab").selectOption("viewer");
      await form.getByRole("button", { name: "Create user" }).click();
      await expect(page.getByText("integration-lab · viewer")).toBeVisible();
      await page.getByRole("button", { name: "Audit log" }).click();
      await expect(page.getByText("user.create")).toBeVisible();
      await page.getByRole("button", { name: "Installation" }).click();
      await expect(page.getByText(/SQLite · schema \d+/)).toBeVisible();
      await page.getByRole("button", { name: "Security" }).click();
      await page.getByLabel("Current password").fill(password);
      await page.getByRole("button", { name: "Set up authenticator" }).click();
      await expect(
        page.getByRole("img", { name: "Authenticator setup QR code" }),
      ).toBeVisible();
      const seed = await page.locator(".security code").innerText();
      await page.getByLabel("Authenticator code").fill(authenticator(seed));
      await page.getByRole("button", { name: "Confirm code" }).click();
      await expect(page.locator(".recovery code")).toHaveCount(10);
      spare = await page.locator(".recovery code").nth(1).innerText();
      const oneTime = await page.locator(".recovery code").first().innerText();
      await page.getByRole("button", { name: "I saved my codes" }).click();
      await page.getByRole("button", { name: "Sign out" }).click();
      await page.getByLabel("Username").fill("alex");
      await page.getByLabel("Password", { exact: true }).fill(password);
      await page.getByLabel("Authenticator or recovery code").fill(oneTime);
      await page.getByRole("button", { name: "Sign in" }).click();
      await expect(page.getByText("Ports 20016–20031")).toBeVisible();
      await page.getByRole("button", { name: "Sign out" }).click();
      await expect(
        page.getByRole("heading", { name: "Welcome back" }),
      ).toBeVisible();
      expect((await page.request.get(url + "api/v1/overview")).status()).toBe(
        401,
      );
    });
    await page.setViewportSize({ width: 360, height: 800 });
    await run(async () => {
      await page.getByLabel("Username").fill("reader");
      await page.getByLabel("Password", { exact: true }).fill(password);
      await page.getByRole("button", { name: "Sign in" }).click();
      await expect(
        page.getByRole("heading", { name: "Integration Lab" }),
      ).toBeVisible();
      for (const name of ["Users", "Audit log", "Rename", "New environment"])
        await expect(page.getByRole("button", { name })).toHaveCount(0);
      await page.getByRole("button", { name: "Applications" }).click();
      await expect(page.getByText("Healthy")).toHaveCount(2);
      await expect(page.getByRole("button", { name: "Stop" })).toHaveCount(0);
      await expect(page.getByRole("button", { name: "View logs" })).toHaveCount(
        0,
      );
      const continued = await page
        .getByRole("link", { name: "Open application" })
        .getAttribute("href");
      expect(await (await page.request.get(continued!)).text()).toBe(pid);
      expect(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth,
        ),
      ).toBe(true);
      await page.getByRole("button", { name: "Sign out" }).click();
      await page.getByLabel("Username").fill("alex");
      await page.getByLabel("Password", { exact: true }).fill(password);
      await page.getByLabel("Authenticator or recovery code").fill(spare);
      await page.getByRole("button", { name: "Sign in" }).click();
      await page.getByRole("button", { name: "Applications" }).click();
      const service = page
        .getByRole("article")
        .filter({ has: page.getByRole("heading", { name: "service" }) });
      await service.getByRole("button", { name: "Stop", exact: true }).click();
      await expect(service.getByText("Stopped", { exact: true })).toBeVisible();
      expect((await page.request.get(continued!)).status()).toBe(404);
    });
    expect(errors).toEqual([]);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
