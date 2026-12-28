import AxeBuilder from "@axe-core/playwright";
import { createServer } from "node:net";
import { sourceFixture } from "./source";
import { test, expect, type Page } from "@playwright/test";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, rm, mkdir, writeFile, readFile } from "node:fs/promises";
import { randomUUID, createHmac } from "node:crypto";
import { tmpdir } from "node:os";
import { resolve, join } from "node:path";

async function expectAlignedAccessibleNames(page: Page) {
  const { violations } = await new AxeBuilder({ page })
    .withRules(["label-content-name-mismatch"])
    .analyze();
  expect(violations).toEqual([]);
}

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
  // This scenario covers setup, process lifecycle and a second engine boot.
  // Give it a larger total budget without extending individual assertions.
  test.slow();
  const binary = resolve("../bin/neosco-launcher");
  const dir = await mkdtemp(join(tmpdir(), "neosco-test-"));
  const source = await sourceFixture(dir);
  const env = {
    ...process.env,
    SSL_CERT_FILE: source.cert,
    NEOSCO_RELEASE_ALLOWED_HOSTS: "127.0.0.1",
    NEOSCO_DATA_DIR: join(dir, "data"),
    NEOSCO_PUBLIC_PORT: "0",
    NEOSCO_ADMIN_PORT: "20004",
    NEOSCO_PORT_START: "20000",
    NEOSCO_PORT_END: "29999",
    NEOSCO_BLOCK_SIZE: "16",
    NEOSCO_COUNTRY_DATA_URLS: "off",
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
    if(process.cwd()!==process.argv[2] || !process.argv[3].endsWith("/service/"))throw Error("Unexpected launch arguments");
    const fromFile=require("node:fs").readFileSync(process.env.APP_SHARED,"utf8");
    console.log("shared file",fromFile);
    console.log("fixture is ready",process.env.APP_SECRET);
    http.createServer((_req,res)=>res.end(String(process.pid))).listen(Number(process.env.PORT),process.env.HOST);
    setTimeout(()=>process.exit(),90000).unref();
    setInterval(()=>{if(!require("node:fs").existsSync(__filename))process.exit()},200).unref();
  `,
  );
  const errors: string[] = [];
  await page.exposeFunction("__recordCspViolation", (violation: string) => {
    errors.push(violation);
  });
  await page.addInitScript(() => {
    window.addEventListener(
      "securitypolicyviolation",
      (event) => {
        const record = (
          window as unknown as {
            __recordCspViolation?: (violation: string) => void;
          }
        ).__recordCspViolation;
        record?.(
          `CSP violation: ${event.violatedDirective} (${event.blockedURI || "inline"})`,
        );
      },
      true,
    );
  });
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (e) => {
    if (
      e.text().includes("status of 422") &&
      (e.location().url.endsWith("/runtimes") ||
        e.location().url.endsWith("/telemetry") ||
        e.location().url.endsWith("/updates/check"))
    )
      return;
    if (
      e.type() === "error" &&
      !e.text().includes("status of 409") &&
      !e.text().includes("status of 502")
    )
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
      // Detach the live stream before intentionally shutting down this instance.
      await page.goto("about:blank");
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
      const logo = page.locator(".brand img").first();
      await expect(logo).toBeVisible();
      await expect(logo).toHaveAttribute("alt", "");
      expect(
        await logo.evaluate(
          (image) => (image as HTMLImageElement).naturalWidth,
        ),
      ).toBeGreaterThan(0);
      await expect(page.locator('link[rel="icon"]')).toHaveAttribute(
        "href",
        "/neosco-launcher/favicon.png",
      );
      const favicon = await page.request.get(url + "favicon.png");
      expect(favicon.status()).toBe(200);
      expect((await favicon.body()).subarray(0, 4).toString("hex")).toBe(
        "89504e47",
      );
      const code = execFileSync(binary, ["setup-code"], {
        env,
        encoding: "utf8",
      }).trim();
      await page.getByLabel("Setup code").fill(code);
      await page.getByLabel("Username").fill("alex");
      await page.getByLabel("Password", { exact: true }).fill(password);
      await page.getByRole("button", { name: "Create administrator" }).click();
      await expect(page.getByText("No environments yet")).toBeVisible();
      await page.getByRole("button", { name: "Alerts", exact: true }).click();
      await page.getByRole("button", { name: "Add destination" }).click();
      await page.getByLabel("Destination key").fill("notify");
      await page.getByLabel("Telegram bot token").fill("123:" + randomUUID());
      await expect(page.getByText(/Create a bot with/)).toBeVisible();
      await page.getByLabel("Numeric chat ID").fill("-1001");
      await page.getByRole("button", { name: "Save destination" }).click();
      await expect(page.getByText("notify · Telegram bot")).toBeVisible();
      await expect(
        page.getByRole("button", { name: "Enable polling" }),
      ).toBeVisible();
      await expect(
        page.getByRole("combobox", { name: "Bot destination" }),
      ).toHaveValue("notify");
      const fields = page.getByLabel("Telegram bot token");
      await expect(fields).toHaveCount(2);
      for (const field of await fields.all())
        await expect(field).toHaveValue("");
      await page
        .getByRole("button", { name: "Remove for notify", exact: true })
        .click();
      const removeNotify = page.getByRole("dialog", {
        name: "Remove alert destination",
      });
      await expect(removeNotify).toBeVisible();
      await removeNotify
        .getByRole("button", { name: "Remove destination" })
        .click();
      await expect(
        page.getByText("No destinations configured.", { exact: false }),
      ).toBeVisible();
      await page.getByRole("button", { name: "Add destination" }).click();
      const mail = page.getByRole("dialog", { name: "New destination" });
      await mail.getByLabel("Destination key").fill("mail");
      await mail
        .getByRole("combobox", { name: "Delivery method" })
        .selectOption("email");
      await mail.getByLabel("SMTP host").fill("smtp.example.test");
      await mail
        .getByRole("combobox", { name: "Connection" })
        .selectOption("tls");
      await expect(mail.getByLabel("SMTP port")).toHaveValue("465");
      await mail.getByLabel("SMTP username").fill("operator");
      await mail.getByLabel("SMTP password").fill(randomUUID());
      await mail.getByLabel("Sender address").fill("sender@example.test");
      await mail.getByLabel("Recipient address").fill("reader@example.test");
      await mail.getByRole("button", { name: "Save destination" }).click();
      await expect(page.getByText("mail · Email (SMTP)")).toBeVisible();
      await page
        .getByRole("button", { name: "Remove for mail", exact: true })
        .click();
      const removeMail = page.getByRole("dialog", {
        name: "Remove alert destination",
      });
      await expect(removeMail).toBeVisible();
      await removeMail
        .getByRole("button", { name: "Remove destination" })
        .click();
      await expect(
        page.getByText("No destinations configured.", { exact: false }),
      ).toBeVisible();
      await page
        .getByRole("button", { name: "Environments", exact: true })
        .click();
      await page.getByLabel("Theme", { exact: true }).selectOption("dark");
      await expect(page.locator("html")).toHaveCSS("color-scheme", "dark");
      await page.reload();
      await expect(page.getByLabel("Theme", { exact: true })).toHaveValue(
        "dark",
      );
      await page.getByLabel("Theme", { exact: true }).selectOption("system");
      let releaseSettings!: () => void;
      const heldSettings = new Promise<void>((resolve) => {
        releaseSettings = resolve;
      });
      await page.route(
        "**/api/v1/updates",
        async (route) => {
          await heldSettings;
          await route.continue();
        },
        { times: 1 },
      );
      for (const [term, anchor] of [
        ["runtime", "runtimes"],
        ["update", "launcher-updates"],
        ["country", "rules-allowCountries"],
      ]) {
        await page.keyboard.press("Control+k");
        await page
          .getByRole("combobox", {
            name: "Find a section, environment or application",
          })
          .fill(term);
        await page.keyboard.press("Enter");
        await expect(page.locator("#" + anchor)).toBeInViewport();
        if (term === "runtime") {
          releaseSettings();
          await expect(page.getByLabel("Check interval hours")).toBeVisible();
          await expect(page.locator("#runtimes")).toBeInViewport();
        }
      }
      await page.keyboard.press("Control+k");
      const searchDialog = page.getByRole("dialog", {
        name: "Search workspace",
      });
      const searchCombobox = page.locator('dialog.palette [role="combobox"]');
      const searchListbox = page.locator("dialog.palette #choices");
      await expect(searchDialog).toBeVisible();
      await expect(searchCombobox).toHaveAttribute("aria-expanded", "true");
      await expect(searchListbox).toBeVisible();
      await searchCombobox.fill("no-matching-destination-xyz");
      await expect(searchCombobox).toHaveAttribute("aria-expanded", "false");
      await expect(searchListbox).toBeHidden();
      await expect(searchDialog.getByRole("status")).toHaveText(
        "No matching destinations",
      );
      await page.keyboard.press("Escape");
      await expect(searchDialog).not.toBeVisible();
      await expect(searchCombobox).toHaveAttribute("aria-expanded", "false");
      await expect(searchListbox).toBeHidden();
      await page.keyboard.press("Control+k");
      await expect(searchCombobox).toHaveAttribute("aria-expanded", "true");
      await searchDialog.getByRole("button", { name: "Close" }).click();
      await expect(searchDialog).not.toBeVisible();
      await expect(searchCombobox).toHaveAttribute("aria-expanded", "false");
      await expect(searchListbox).toBeHidden();
      await page.keyboard.press("Control+k");
      await page
        .getByRole("combobox", {
          name: "Find a section, environment or application",
        })
        .fill("environ");
      await page.keyboard.press("Enter");
      await expect(
        page.getByRole("dialog", { name: "Search workspace" }),
      ).not.toBeVisible();
      await expect(searchCombobox).toHaveAttribute("aria-expanded", "false");
      await page
        .getByRole("button", { name: "Create your first environment" })
        .click();
      await page
        .getByRole("dialog")
        .getByLabel("Display name")
        .fill("Integration Lab");
      await page.getByLabel("Group (optional)").fill("Example group");
      await page.getByLabel("Stable releases only").check();
      await expect(page.getByLabel("Environment key")).toHaveValue(
        "integration-lab",
      );
      await page.getByRole("button", { name: "Create environment" }).click();
      await expect(
        page.getByText("Stable only", { exact: false }),
      ).toBeVisible();
      await expect(page.getByText("Ports 20016–20031")).toBeVisible();
      await expect(
        page.getByRole("heading", { name: "Example group" }),
      ).toBeVisible();
      // Keep a common row on one line at desktop width, with no clipped
      // actions when the same global administrator uses a narrow window.
      const row = page.locator(".environment-row").first();
      const initialSize = page.viewportSize()!;
      await page.setViewportSize({ width: 1280, height: 720 });
      await expect(row).toBeVisible();
      await expect
        .poll(() => row.evaluate((e) => e.getBoundingClientRect().height))
        .toBeLessThanOrEqual(62);
      await page.setViewportSize({ width: 360, height: 800 });
      await expect(row.getByRole("button", { name: "Settings" })).toBeVisible();
      expect(
        await row.evaluate((e) =>
          Array.from(e.querySelectorAll(".env-actions > button")).every(
            (button) => {
              const rect = button.getBoundingClientRect();
              return (
                rect.left >= 0 &&
                rect.right <= document.documentElement.clientWidth
              );
            },
          ),
        ),
      ).toBe(true);
      await page.setViewportSize(initialSize);
      await page.getByRole("button", { name: "SecOps" }).click();
      const countryData = page.locator(".release").filter({
        has: page.getByText("Local country data", { exact: true }),
      });
      await expect(countryData.getByText(/No networks loaded/)).toBeVisible();
      await writeFile(
        join(env.NEOSCO_DATA_DIR, "geoip.csv"),
        "192.0.2.0/24,CA\n",
      );
      await page.getByRole("button", { name: "Refresh country data" }).click();
      await expect(countryData.getByText(/1 network loaded/)).toBeVisible();
      await page.getByLabel("Policy scope").selectOption("integration-lab");
      await page.getByRole("link", { name: "Error pages" }).click();
      await page.getByLabel("HTML template").fill("é".repeat(4097));
      await expect(
        page.getByRole("button", { name: "Save page" }),
      ).toBeDisabled();
      await expect(
        page.getByText("Shorten the template by at least 2 bytes."),
      ).toBeVisible();
      await page
        .getByLabel("HTML template")
        .fill("<h1>Missing {{status}}</h1>");
      await page.getByRole("button", { name: "Preview page" }).click();
      await expect(
        page
          .frameLocator('iframe[title="Error page preview"]')
          .getByRole("heading"),
      ).toHaveText("Missing 404");
      await page.getByRole("button", { name: "Save page" }).click();
      await expect(page.getByText("Error page saved")).toBeVisible();
      const savedHeading = page
        .frameLocator('iframe[title="Error page preview"]')
        .getByRole("heading");
      await expect(savedHeading).toHaveText("Missing 404");
      for (const label of ["Try later", "Missing {{status}}"]) {
        await page.getByLabel("HTML template").fill("<h1>" + label + "</h1>");
        await page.getByRole("button", { name: "Save page" }).click();
        await expect(savedHeading).toHaveText(
          label.replace("{{status}}", "404"),
        );
      }
      await expect
        .poll(() => new URL(page.url()).pathname + new URL(page.url()).search)
        .toBe("/neosco-launcher/secops/pages?scope=integration-lab");
      await page.reload();
      await expect(
        page.getByRole("link", { name: "Error pages" }),
      ).toHaveAttribute("aria-current", "page");
      await expect(page.getByLabel("Policy scope")).toHaveValue(
        "integration-lab",
      );
      await expect(page.getByLabel("HTML template")).toHaveValue(
        "<h1>Missing {{status}}</h1>",
      );
      await page.getByLabel("HTTP status").selectOption("503");
      await expect(page.getByLabel("HTML template")).toHaveValue("");
      await page.getByLabel("HTTP status").selectOption("404");
      await expect(page.getByLabel("HTML template")).toHaveValue(
        "<h1>Missing {{status}}</h1>",
      );
      await page.getByRole("button", { name: "Restore inheritance" }).click();
      await page.getByRole("button", { name: "Save page" }).click();
      await expect(page.getByText("Error page saved")).toBeVisible();
      await expect(savedHeading).not.toHaveText("Missing 404");
      await page.getByLabel("Policy scope").selectOption("");
      await expect(page.getByLabel("HTML template")).toHaveValue("");
      await page.getByLabel("Policy scope").selectOption("integration-lab");
      await expect(page.getByLabel("HTML template")).toHaveValue("");
      await page.getByRole("link", { name: "Security rules" }).click();
      await page.getByRole("checkbox", { name: "Evaluation order" }).check();
      await page.getByRole("button", { name: "Move method up" }).click();
      await expect(page.getByText("1. method", { exact: true })).toBeVisible();
      await page.getByRole("checkbox", { name: "Path rate limits" }).check();
      await page.getByRole("button", { name: "Add path limit" }).click();
      const limit = page.locator(".rule-row").filter({
        has: page.getByLabel("Requests per minute", { exact: true }),
      });
      await limit.getByLabel("Requests per minute", { exact: true }).fill("10");
      await limit.getByLabel("Path", { exact: true }).fill("/login");
      await page.getByLabel("Application path").fill("/login/test");
      await page.getByRole("checkbox", { name: "Denied addresses" }).check();
      await page.getByLabel("Denied addresses override").fill("192.0.2.0/24");
      await page.getByRole("button", { name: "Preview rules" }).click();
      await expect(
        page.getByText("Sample decision · address restriction"),
      ).toBeVisible();
      await expect(
        page.getByText(/Path limit · \/login · 10 requests/),
      ).toBeVisible();
      await page.getByRole("button", { name: "Apply policy" }).click();
      await expect(page.getByText("Policy saved")).toBeVisible();
      await page.getByRole("checkbox", { name: "Denied addresses" }).uncheck();
      await page.getByRole("checkbox", { name: "Allowed countries" }).check();
      const searchCountries = page.getByRole("searchbox", {
        name: "Find a country for allowed countries",
      });
      await searchCountries.fill("Germany");
      const countryList = page.getByRole("group", {
        name: "Allowed countries selection",
      });
      await expect(countryList.getByRole("checkbox")).toHaveCount(1);
      await expect(
        countryList.getByRole("checkbox", { name: /Germany.*DE/ }),
      ).toBeVisible();
      await searchCountries.fill("Curacao");
      await expect(
        countryList.getByRole("checkbox", { name: /Curaçao.*CW/ }),
      ).toBeVisible();
      await searchCountries.fill("Canada");
      await page.getByRole("checkbox", { name: /Canada.*CA/ }).check();
      await page.getByRole("checkbox", { name: "Denied countries" }).check();
      await expectAlignedAccessibleNames(page);
      await page
        .getByRole("searchbox", { name: "Find a country for denied countries" })
        .fill("KR");
      await page.getByRole("checkbox", { name: /Korea.*KR/ }).check();
      await page
        .getByRole("button", {
          name: /Remove South Korea from Denied countries/,
        })
        .click();
      await page
        .getByRole("searchbox", { name: "Find a country for denied countries" })
        .fill("Canada");
      await page
        .getByRole("group", { name: "Denied countries selection" })
        .getByRole("checkbox", { name: /Canada.*CA/ })
        .check();
      await page.getByRole("button", { name: "Preview rules" }).click();
      await expect(page.getByText(/both lists.*Canada/)).toBeVisible();
      const apply = page.getByRole("button", { name: "Apply policy" });
      await expect(apply).toBeDisabled();
      await page.getByLabel(/every allowed country/).check();
      await expect(apply).toBeEnabled();
      await page.getByRole("link", { name: "Error pages" }).click();
      await page.getByRole("link", { name: "Security rules" }).click();
      await expect(page.getByText(/Unsaved rules/)).toBeVisible();
      await expect(
        page.getByRole("button", { name: /Remove Canada from/ }),
      ).toHaveCount(2);
      await page.getByRole("button", { name: "Preview rules" }).click();
      await expect(apply).toBeDisabled();
      await page.getByRole("checkbox", { name: "Denied countries" }).uncheck();
      await expect(
        page.getByRole("button", { name: "Apply policy" }),
      ).toHaveCount(0);
      await page.getByRole("button", { name: "Preview rules" }).click();
      await expect(page.getByText("Sample decision · allowed")).toBeVisible();
      await expect(page.getByText("Local country match · CA")).toBeVisible();
      await page.getByRole("checkbox", { name: "Allowed countries" }).uncheck();
      await page.getByRole("button", { name: "Preview rules" }).click();
      await page.getByRole("button", { name: "Apply policy" }).click();
      await expect(page.getByText("Policy saved")).toBeVisible();
      await page.goto(url + "secops/rules?scope=unused");
      await expect(
        page.getByText(/policy scope no longer exists/),
      ).toBeVisible();
      await expect(
        page.getByRole("button", { name: "Preview rules" }),
      ).toHaveCount(0);
      await page
        .getByRole("button", { name: "Return to available policies" })
        .click();
      await expect(page.getByLabel("Policy scope")).toHaveValue("");
      await page.goto(url + "secops/rules?scope=Integration-Lab%2Fservice");
      await expect(
        page.getByRole("heading", { name: "Policy link is invalid" }),
      ).toBeVisible();
      await expect(page.getByLabel("Policy scope")).toHaveCount(0);
      expect(new URL(page.url()).searchParams.get("scope")).toBe(
        "Integration-Lab/service",
      );
      await page.getByRole("button", { name: "Open Global policy" }).click();
      await expect(page.getByLabel("Policy scope")).toHaveValue("");
      expect(new URL(page.url()).search).toBe("");
      await page.goto(url + "secops/rules?scope=integration-lab%2FBad-Key");
      await expect(
        page.getByRole("heading", { name: "Policy link is invalid" }),
      ).toBeVisible();
      await expect(page.getByLabel("Policy scope")).toHaveCount(0);
      expect(new URL(page.url()).searchParams.get("scope")).toBe(
        "integration-lab/Bad-Key",
      );
      await page
        .getByRole("button", { name: "Open Integration Lab policy" })
        .click();
      await expect(page.getByLabel("Policy scope")).toHaveValue(
        "integration-lab",
      );
      await expect(page.getByLabel("Application scope")).toHaveValue("");
      await page.goto(url + "installation?launcher=Bad-Key");
      await expect(
        page.getByRole("heading", { name: "Launcher link is invalid" }),
      ).toBeVisible();
      await expect(
        page.getByRole("heading", { name: "Installation" }),
      ).toHaveCount(0);
      expect(new URL(page.url()).searchParams.get("launcher")).toBe("Bad-Key");
      await page
        .getByRole("button", { name: "Continue with local launcher" })
        .click();
      await expect(
        page.getByRole("heading", { name: "Installation" }),
      ).toBeVisible();
      expect(new URL(page.url()).search).toBe("");
      await page
        .getByRole("button", { name: "Environments", exact: true })
        .click();
      await expect(
        page.getByRole("heading", { name: "Integration Lab", level: 3 }),
      ).toBeVisible();
      await page.getByRole("button", { name: "New environment" }).click();
      await page
        .getByRole("dialog")
        .getByLabel("Display name")
        .fill("Integration Lab");
      await page.getByRole("button", { name: "Create environment" }).click();
      await expect(page.getByRole("dialog").getByRole("alert")).toContainText(
        "already in use",
      );
      await page.keyboard.press("Escape");
      await page
        .getByRole("button", { name: "Shared secrets", exact: true })
        .click();
      await page.getByRole("button", { name: "New shared secret" }).click();
      const shared = randomUUID();
      await page.getByLabel("Variable name").fill("APP_SHARED");
      await page.getByLabel("Secret value").fill(shared);
      await page.getByLabel("Integration Lab").check();
      await page.getByLabel("Pass a protected file path").check();
      await page.getByRole("button", { name: "Save shared secret" }).click();
      await expect(
        page.getByRole("heading", { name: "APP_SHARED" }),
      ).toBeVisible();
      await expect(page.locator("body")).not.toContainText(shared);
      await page
        .getByRole("button", { name: "Environments", exact: true })
        .click();
      await page.getByRole("button", { name: "Applications" }).click();
      await expect
        .poll(() => new URL(page.url()).pathname)
        .toBe("/neosco-launcher/environments/integration-lab");
      await page.reload();
      await expect(
        page.getByRole("heading", { name: "Integration Lab", exact: true }),
      ).toBeVisible();
      await page.keyboard.press("Control+k");
      await page
        .getByRole("combobox", {
          name: "Find a section, environment or application",
        })
        .fill("database integration");
      await page.keyboard.press("Enter");
      await expect(page).toHaveURL(/integration-lab\/databases$/);
      await page.getByRole("button", { name: "Add database" }).click();
      await page.getByLabel("Database key").fill("store");
      await page.getByRole("button", { name: "Create database" }).click();
      await page.getByRole("button", { name: "Test connection" }).click();
      await expect(page.getByText("Connection verified")).toBeVisible();
      const statement = page.getByLabel("SQL statement");
      const writes = page.getByLabel("Enable writes");
      await statement.fill("CREATE TABLE example (label TEXT)");
      await writes.check();
      await page
        .getByRole("button", { name: "Applications", exact: true })
        .click();
      await page
        .getByRole("button", { name: "Databases", exact: true })
        .click();
      await expect(statement).toHaveValue("CREATE TABLE example (label TEXT)");
      await expect(writes).not.toBeChecked();
      await writes.check();
      await page.getByRole("button", { name: "Run and commit" }).click();
      await page
        .getByRole("dialog", { name: "Run write query on store?" })
        .getByRole("button", { name: "Run and commit" })
        .click();
      await expect(writes).not.toBeChecked();
      await page.getByRole("button", { name: "Browse schema" }).click();
      await expect(
        page.getByRole("cell", { name: "label", exact: true }),
      ).toBeVisible();
      await page.getByText("Backup schedule", { exact: true }).click();
      await expect(page.getByText("Schedule disabled")).toBeVisible();
      await page.getByLabel("Interval in hours").fill("12");
      await page.getByLabel("Encrypt scheduled backups").check();
      const scheduleKey = randomUUID();
      await page.getByLabel("Schedule passphrase").fill(scheduleKey);
      await page.getByLabel("Confirm passphrase").fill(scheduleKey);
      await page.getByRole("button", { name: "Save schedule" }).click();
      await expect(page.getByText(/Every 12 h.*Encrypted/)).toBeVisible();
      await page.getByRole("button", { name: "Disable schedule" }).click();
      await page
        .getByRole("dialog", { name: "Disable backup schedule?" })
        .getByRole("button", { name: "Disable schedule" })
        .click();
      await expect(page.getByText("Schedule disabled")).toBeVisible();
      await page.getByText("Backup schedule", { exact: true }).click();
      await page.getByRole("button", { name: "Create backup" }).click();
      const backupKey = randomUUID();
      await page.getByLabel("Encrypt backup").check();
      await page
        .getByRole("dialog")
        .getByLabel("Backup passphrase")
        .fill(backupKey);
      const confirmKey = page
        .getByRole("dialog")
        .getByLabel("Confirm passphrase");
      await confirmKey.fill(randomUUID());
      await expect(
        page.locator("dialog[open] input[data-repeat]:invalid"),
      ).toHaveCount(1);
      await confirmKey.fill(backupKey);
      await page.getByRole("button", { name: "Save backup" }).click();
      await page.getByRole("button", { name: "Restore database" }).click();
      await page
        .getByLabel("Type integration-lab/store to confirm")
        .fill("integration-lab/store");
      await page
        .getByRole("dialog")
        .getByLabel("Backup passphrase")
        .fill(backupKey);
      await page.getByRole("button", { name: "Confirm replacement" }).click();
      await expect(page.getByText("Database restored")).toBeVisible();
      await statement.fill("SELECT '=1+1' AS label UNION ALL SELECT 'another'");
      await page.getByLabel("Row limit").fill("1");
      await page.getByRole("button", { name: "Run query" }).click();
      const selectStatus = page
        .getByRole("status")
        .filter({ hasText: "limit reached" });
      await expect(selectStatus).toBeVisible();
      await expect(selectStatus).toHaveAttribute("aria-live", "polite");
      await expect(selectStatus).toHaveAttribute("aria-atomic", "true");
      await expect(selectStatus).toContainText("1 rows · limit reached");
      const csv = page.waitForEvent("download");
      await page.getByRole("button", { name: "Export CSV" }).click();
      expect(await readFile(await (await csv).path(), "utf8")).toContain(
        "'=1+1",
      );
      await statement.fill(
        "WITH RECURSIVE count(n) AS (SELECT 0 UNION ALL SELECT n+1 FROM count) SELECT sum(n) FROM count",
      );
      await page.getByRole("button", { name: "Run query" }).click();
      await page.getByRole("button", { name: "Cancel request" }).click();
      await expect(
        page.getByText("Request cancelled.", { exact: false }),
      ).toBeVisible();
      await page.getByRole("button", { name: "Add database" }).click();
      await page.getByLabel("Database key").fill("disposable-db");
      await page.getByRole("button", { name: "Create database" }).click();
      await expect(
        page.getByRole("heading", { name: "disposable-db" }),
      ).toBeVisible();
      await page.getByRole("button", { name: "Delete database" }).click();
      const deleteDatabase = page.getByRole("dialog", {
        name: "Delete database",
      });
      const confirmDeleteDatabase = deleteDatabase.getByRole("button", {
        name: "Confirm deletion",
      });
      await expect(deleteDatabase).toContainText("SQLite database file");
      await expect(confirmDeleteDatabase).toBeDisabled();
      await deleteDatabase
        .getByLabel(
          "I understand the profile, history and launcher-managed files will be removed",
        )
        .check();
      await expect(confirmDeleteDatabase).toBeEnabled();
      await confirmDeleteDatabase.click();
      await expect(
        page.getByRole("heading", { name: "disposable-db" }),
      ).toHaveCount(0);
      await expect(
        page.getByRole("option", { name: /disposable-db/ }),
      ).toHaveCount(0);
      await expect(page.getByRole("heading", { name: "store" })).toBeVisible();
      await page.getByRole("button", { name: "Add database" }).click();
      const network = page.getByRole("dialog", { name: "Add database" });
      await network.getByLabel("Engine").selectOption("sqlserver");
      await expect(network.getByLabel("Port")).toHaveValue("1433");
      await expect(network.getByLabel("Database name")).toBeVisible();
      await network.getByLabel("Engine").selectOption("oracle");
      await expect(network.getByLabel("Port")).toHaveValue("1521");
      await expect(network.getByLabel("Service name")).toBeVisible();
      await network.getByRole("button", { name: "Close" }).click();
      await page
        .getByRole("button", { name: "Applications", exact: true })
        .click();
      await page.getByRole("button", { name: "New application" }).click();
      const appDialog = page.locator("dialog[open]");
      const appKeyInput = appDialog.getByLabel("Application key");
      const appKeyTip = appDialog.locator("input[name=key] + .field-tip");
      await expect(appKeyTip).not.toHaveAttribute("role", "alert");
      await expect(appKeyTip).toHaveClass(/sr-only/);
      await expect(appKeyTip).toHaveText("");
      await expect(appKeyInput).not.toHaveAttribute("aria-invalid");
      await expect(appKeyInput).not.toHaveAttribute("aria-describedby");
      await appDialog
        .getByRole("button", { name: "Create application" })
        .click();
      await expect(appKeyInput).toBeFocused();
      await expect(appKeyInput).toHaveAttribute("aria-invalid", "true");
      const appKeyTipId = await appKeyTip.getAttribute("id");
      expect(appKeyTipId).toBeTruthy();
      await expect(appKeyInput).toHaveAttribute(
        "aria-describedby",
        appKeyTipId!,
      );
      await expect(appKeyTip).not.toHaveClass(/sr-only/);
      await expect(appKeyTip).toBeVisible();
      await expect(appKeyTip).toContainText(/Start with a lowercase letter/);
      await appDialog.locator("form").evaluate((el) => {
        (el as HTMLFormElement).reset();
      });
      await expect(appKeyInput).not.toHaveAttribute("aria-invalid");
      await expect(appKeyInput).not.toHaveAttribute("aria-describedby");
      await expect(appKeyTip).toHaveClass(/sr-only/);
      await expect(appKeyTip).toHaveText("");
      await page.getByLabel("Application key").fill("Bad Name");
      await expect(appKeyInput).toHaveAttribute("aria-invalid", "true");
      await expect(
        page
          .getByText(/Start with a lowercase letter/)
          .filter({ visible: true }),
      ).toBeVisible();
      await page.getByLabel("Public API URL").fill("//bad.test");
      await expect(
        page.locator("dialog[open] input[name=api]:invalid"),
      ).toHaveCount(1);
      await page.getByLabel("Public API URL").fill("");
      await page.getByLabel("Application key").fill("site");
      await expect(appKeyInput).not.toHaveAttribute("aria-invalid");
      await expect(appKeyInput).not.toHaveAttribute("aria-describedby");
      await expect(appKeyTip).toHaveClass(/sr-only/);
      await expect(appKeyTip).toHaveText("");
      await page.getByLabel("Site directory").fill("relative");
      const siteDirInput = appDialog.getByLabel("Site directory");
      const siteDirError = appDialog.locator("p.error[role=alert]");
      await expect(siteDirError).toBeVisible();
      await expect(page.getByText(/Use the full folder path/)).toBeVisible();
      const siteDirErrorId = await siteDirError.getAttribute("id");
      expect(siteDirErrorId).toBeTruthy();
      await expect(siteDirInput).toHaveAttribute("aria-invalid", "true");
      await expect(siteDirInput).toHaveAttribute(
        "aria-describedby",
        siteDirErrorId!,
      );
      await page.getByLabel("Site directory").fill(site);
      await expect(siteDirInput).not.toHaveAttribute("aria-invalid");
      await expect(siteDirInput).not.toHaveAttribute("aria-describedby");
      await page.getByRole("button", { name: "Create application" }).click();
      await expect(page.getByText("Stopped", { exact: true })).toBeVisible();
      await expect(page.getByText(/Version retention/)).toHaveCount(0);
      await page
        .getByRole("button", { name: "Start site for site", exact: true })
        .click();
      const link = page.getByRole("link", { name: "Open site" });
      await expect(link).toBeVisible();
      const target = (await link.getAttribute("href"))!;
      expect(await (await page.request.get(target)).text()).toEqual(
        "local fixture",
      );
      await page.getByRole("button", { name: "Schedule downtime" }).click();
      const scheduleDialog = page.getByRole("dialog", {
        name: "Schedule downtime",
      });
      await expect(
        scheduleDialog.getByRole("group", { name: "When to start" }),
      ).toBeVisible();
      await expect(
        scheduleDialog.getByRole("group", { name: "Applications affected" }),
      ).toBeVisible();
      const schedule = page.getByRole("button", { name: "Schedule window" });
      await page.getByLabel("Entire environment").uncheck();
      await expect(schedule).toBeDisabled();
      await page.getByLabel("Entire environment").check();
      const endTime = await page.getByLabel("Window ends").inputValue();
      await page
        .getByLabel("Window ends")
        .fill(await page.getByLabel("Window starts").inputValue());
      await expect(schedule).toBeDisabled();
      await page.getByLabel("Window ends").fill(endTime);
      await expect(schedule).toBeEnabled();
      await page.getByLabel("Start now").check();
      await page.getByRole("button", { name: /Start downtime now/ }).click();
      await expect(
        page.getByText("Entire environment · Active now"),
      ).toBeVisible();
      expect((await page.request.get(target)).status()).toBe(503);
      await page.getByRole("button", { name: "Cancel window" }).click();
      await page
        .getByRole("dialog", { name: "Cancel maintenance window?" })
        .getByRole("button", { name: "Cancel window" })
        .click();
      await expect(
        page.getByText("Entire environment · Active now"),
      ).toHaveCount(0);
      expect((await page.request.get(target)).status()).toBe(200);
      await page.getByRole("button", { name: "site", exact: true }).click();
      await page.getByRole("button", { name: "Schedule downtime" }).click();
      await expect(page.getByLabel("Entire environment")).toHaveCount(0);
      const scheduleRequest = page.waitForRequest(
        (r) => r.url().endsWith("/maintenance") && r.method() === "POST",
      );
      await page.getByLabel("Start now").check();
      await page.getByRole("button", { name: /Start downtime now/ }).click();
      expect((await scheduleRequest).postDataJSON()).toMatchObject({
        all: false,
        apps: ["site"],
      });
      await expect(page.getByText("site · Active now")).toBeVisible();
      await page.getByRole("button", { name: "Override readiness" }).click();
      await expect(page.getByRole("dialog")).toContainText("site");
      await page.getByRole("button", { name: "Resume traffic anyway" }).click();
      await expect(page.getByText("site · Active now")).toHaveCount(0);
      await page
        .getByRole("button", { name: "All apps in Integration Lab" })
        .click();
      const envControls = page.getByRole("region", {
        name: "Environment controls",
      });
      const envStatus = envControls.locator(
        '> [role="status"][aria-live="polite"][aria-atomic="true"]',
      );
      await expect(envStatus).toHaveAttribute("aria-live", "polite");
      await expect(envStatus).toHaveAttribute("aria-atomic", "true");
      await page
        .getByRole("button", { name: "Stop environment", exact: true })
        .click();
      await page.getByLabel("I accept the environment interruption").check();
      await page.getByRole("button", { name: "Confirm stop" }).click();
      await expect(envStatus).toContainText("Stop finished for 1 application.");
      await expect(
        envStatus.getByRole("list", { name: "Application results" }),
      ).toHaveCount(0);
      await expect(page.getByText("Awaiting environment start")).toBeVisible();
      await expect(
        page.getByText(/Desired running · Observed stopped/),
      ).toBeVisible();
      expect((await page.request.get(target)).status()).toBe(503);
      await page
        .getByRole("button", { name: "Start environment", exact: true })
        .click();
      await page.getByRole("button", { name: "Confirm start" }).click();
      await expect(envStatus).toContainText(
        "Start finished for 1 application.",
      );
      await expect(page.getByText("Awaiting environment start")).toHaveCount(0);
      expect((await page.request.get(target)).status()).toBe(200);
      await page
        .getByRole("button", { name: "Pause public traffic now" })
        .click();
      await expect(page.getByRole("dialog")).toContainText(target);
      expect((await page.request.get(target)).status()).toBe(200);
      await page.getByRole("button", { name: "Pause traffic" }).click();
      await expect(page.getByRole("button", { name: "Resume" })).toBeVisible();
      expect((await page.request.get(target)).status()).toBe(503);
      await page.getByRole("button", { name: "Resume" }).click();
      await expect(page.getByText("Healthy", { exact: true })).toBeVisible();
      await page.getByRole("button", { name: "New application" }).click();
      const editor = page.getByRole("dialog");
      await editor.getByLabel("Application key").fill("service");
      await editor.getByLabel("Application type").selectOption("process");
      await editor
        .getByLabel("Installed runtime")
        .selectOption(process.execPath);
      await expect(
        editor.getByLabel("Executable", { exact: true }),
      ).toHaveValue(process.execPath);
      await expect(editor.getByLabel("Installed runtime")).toHaveValue(
        process.execPath,
      );
      await editor
        .getByLabel("Executable", { exact: true })
        .fill("/custom/runtime");
      await expect(editor.getByLabel("Installed runtime")).toHaveValue("");
      await editor
        .getByLabel("Installed runtime")
        .selectOption(process.execPath);
      await editor.getByLabel("Health path").fill("//invalid");
      await expect(editor.locator("input[name=health]:invalid")).toHaveCount(1);
      await editor.getByLabel("Health path").fill("/health");
      await editor.getByRole("button", { name: "Add variable" }).click();
      await editor.getByLabel("Variable name 1").fill("app_mode");
      await editor.getByLabel("Variable value 1").fill("mode=check");
      await editor.getByRole("button", { name: "Add variable" }).click();
      await editor.getByLabel("Variable name 2").fill("APP_MODE");
      await expect(editor.locator("input[name=variable]:invalid")).toHaveCount(
        2,
      );
      await editor.getByRole("button", { name: "Remove variable 2" }).click();
      await editor.getByLabel("Safe to run two instances at once").check();
      await editor.getByLabel("Health check").selectOption("process");
      await expect(editor.getByText(/Workers do not serve/)).toBeVisible();
      await editor.getByLabel("Health check").selectOption("tcp");
      await expect(editor.getByLabel("Health path")).toHaveCount(0);
      await editor.getByLabel("Working directory").fill(site);
      await editor.getByLabel("Data directory").fill(site);
      await editor
        .getByLabel("Arguments")
        .fill(fixture + "\n{data}\n{basePath}");
      await editor.getByRole("button", { name: "Create application" }).click();
      const service = page
        .getByRole("article")
        .filter({ has: page.getByRole("heading", { name: "service" }) });
      await service
        .getByRole("button", { name: "Settings for service", exact: true })
        .click();
      await expect(editor.getByLabel("Variable name 1")).toHaveValue(
        "APP_MODE",
      );
      await expect(editor.getByLabel("Variable value 1")).toHaveValue(
        "mode=check",
      );
      await editor.getByRole("button", { name: "Close", exact: true }).click();
      await service.getByRole("button", { name: "Recovery settings" }).click();
      await editor.getByLabel("Startup behavior").selectOption("always");
      await expect(
        editor.getByLabel("Restart after a confirmed exit"),
      ).not.toBeChecked();
      await editor.getByLabel("Restart after a confirmed exit").check();
      await editor.getByLabel("Maximum attempts").fill("4");
      await editor.getByLabel("Stop signal").selectOption("INT");
      await editor.getByLabel("Graceful stop timeout").fill("5");
      await editor.getByLabel("Startup readiness timeout").fill("65");
      await editor.getByLabel("Request drain timeout").fill("9");
      await editor.getByLabel("Monitor resident memory").check();
      await expect(
        editor.getByLabel("Restart on sustained high memory"),
      ).not.toBeChecked();
      await editor.getByLabel("Memory threshold (MiB)").fill("768");
      await editor
        .getByRole("button", { name: "Save and reset attempts" })
        .click();
      await expect(service.getByText(/0 of 4 attempts used/)).toBeVisible();
      await service.getByRole("button", { name: "Recovery settings" }).click();
      await expect(editor.getByLabel("Startup readiness timeout")).toHaveValue(
        "65",
      );
      await expect(editor.getByLabel("Request drain timeout")).toHaveValue("9");
      await page.keyboard.press("Escape");
      await service.getByRole("button", { name: "Shared grants" }).click();
      await page.getByRole("button", { name: "Grant APP_SHARED" }).click();
      await expect(
        page.getByRole("button", { name: "Revoke APP_SHARED" }),
      ).toBeVisible();
      await page.keyboard.press("Escape");
      await service.getByRole("button", { name: "Secrets (0)" }).click();
      const secret = randomUUID();
      await editor.getByLabel("Variable name").fill("APP_SECRET");
      await page.getByLabel("Secret value").fill(secret);
      await page.getByRole("button", { name: "Assign secret" }).click();
      await expect(
        service.getByRole("button", { name: "Secrets (1)" }),
      ).toBeVisible();
      await service
        .getByRole("button", { name: "Start for service", exact: true })
        .click();
      await expect(service.getByText("Healthy", { exact: true })).toBeVisible();
      await expect(
        service.getByText(/MiB resident · Alert above 768 MiB/),
      ).toBeVisible();
      await expect(
        service.getByText(/Desired running · Observed running/),
      ).toHaveCount(0);
      const processURL = await service.getByRole("link").getAttribute("href");
      pid = await (await page.request.get(processURL!)).text();
      expect(pid).toMatch(/^\d+$/);
      await service
        .getByRole("button", { name: "Restart for service", exact: true })
        .click();
      await editor
        .getByRole("button", { name: "Restart current version" })
        .click();
      await expect(editor).toHaveCount(0);
      const restarted = await (await page.request.get(processURL!)).text();
      expect(restarted).toMatch(/^\d+$/);
      expect(restarted).not.toBe(pid);
      pid = restarted;
      const viewLogs = service.getByRole("button", { name: "View logs" });
      await expect(viewLogs).toHaveAttribute("aria-expanded", "false");
      await expect(viewLogs).toHaveAttribute(
        "aria-controls",
        "logs-integration-lab-service",
      );
      await expect(
        service.locator("#logs-integration-lab-service"),
      ).toHaveAttribute("hidden", "");
      await viewLogs.click();
      await expect(
        service.getByRole("button", { name: "Hide logs" }),
      ).toHaveAttribute("aria-expanded", "true");
      await expect(
        service.locator("#logs-integration-lab-service"),
      ).toBeVisible();
      const logOutput = service.getByRole("region", { name: "service logs" });
      await expect(logOutput).toBeVisible();
      await expect(logOutput).not.toHaveAttribute("aria-live");
      await service.getByText(/Log rotation · 50 MiB/).click();
      await service.getByLabel("Archives to keep").fill("3");
      await service.getByRole("button", { name: "Save log settings" }).click();
      await page
        .getByRole("dialog", {
          name: "Reduce log archive retention for service?",
        })
        .getByRole("button", { name: "Reduce log retention" })
        .click();
      await expect(
        service.getByText(/Log rotation · 50 MiB · 3 archives/),
      ).toBeVisible();
      await service.getByText(/Log rotation · 50 MiB/).click();
      await expect(
        service.getByText("fixture is ready [redacted]"),
      ).toBeVisible();
      await expect(page.locator("body")).not.toContainText(secret);
      await expect(service.getByText("shared file [redacted]")).toBeVisible();
      await expect(page.locator("body")).not.toContainText(shared);
      await service.getByRole("button", { name: "Secrets (1)" }).click();
      await page.getByRole("button", { name: "APP_SECRET" }).click();
      await expect(page.getByLabel("Secret value")).toHaveValue("");
      await page.getByRole("button", { name: "Revoke secret" }).click();
      await page
        .getByRole("dialog", { name: "Revoke secret APP_SECRET?" })
        .getByRole("button", { name: "Revoke secret" })
        .click();
      await expect(service.getByText("Pending reload")).toBeVisible();
      await expect(
        service.getByRole("button", {
          name: "Restart for service",
          exact: true,
        }),
      ).toHaveCount(0);
      await service
        .getByRole("button", { name: "Reload for service", exact: true })
        .click();
      await expect(service.getByText("Pending reload")).toHaveCount(0);
      const nextPid = await (await page.request.get(processURL!)).text();
      expect(nextPid).toMatch(/^\d+$/);
      expect(nextPid).not.toBe(pid);
      pid = nextPid;
      await expect(
        service.getByText("fixture is ready undefined"),
      ).toBeVisible();

      await page.getByRole("button", { name: "New application" }).click();
      await editor.getByLabel("Application key").fill("managed");
      await editor.getByLabel("Application type").selectOption("process");
      await editor
        .getByLabel("Executable", { exact: true })
        .fill(process.execPath);
      await editor.getByLabel("Arguments").fill("{release}/server.cjs");
      await editor.getByRole("button", { name: "Create application" }).click();
      await expect(
        page.getByText("Deploy from Release sources", { exact: true }),
      ).toBeVisible();
      await page.getByRole("button", { name: "Release sources" }).click();
      await expect(page.getByText("No sources connected")).toBeVisible();
      await page.getByRole("button", { name: "Add release source" }).click();
      await expect(page.getByLabel("Base URL")).toHaveValue("");
      await page.getByLabel("Source type").selectOption("direct");
      await expect(page.getByLabel("Repository key")).toBeVisible();
      await expect(page.getByText(/Enter the catalog root/)).toBeVisible();
      await page.getByLabel("Source type").selectOption("keeper");
      await page
        .getByRole("combobox", { name: "Credential" })
        .selectOption("login");
      await expect(
        page.getByRole("textbox", { name: "Username" }),
      ).toBeVisible();
      await page.getByLabel("Source key").fill("builds");
      await page.getByLabel("Base URL").fill(source.url);
      await page.getByRole("textbox", { name: "Username" }).fill("reader");
      await page.getByLabel("Password", { exact: true }).fill(randomUUID());
      await page.getByRole("button", { name: "Test and save" }).click();
      const browseReleases = page.getByRole("button", {
        name: "Browse releases",
      });
      await expect(browseReleases).toHaveAttribute("aria-expanded", "false");
      await expect(browseReleases).toHaveAttribute(
        "aria-controls",
        "source-catalog-builds",
      );
      await expect(page.locator("#source-catalog-builds")).toHaveAttribute(
        "hidden",
        "",
      );
      await browseReleases.click();
      await expect(
        page.getByRole("button", { name: "Close catalogs" }),
      ).toHaveAttribute("aria-expanded", "true");
      const catalogPanel = page.locator("#source-catalog-builds");
      await expect(catalogPanel).toBeVisible();
      const catalogStatus = catalogPanel.locator(
        'div[role="status"][aria-live="polite"][aria-atomic="true"]',
      );
      await expect(catalogStatus).toHaveCount(1);
      await page.getByRole("button", { name: "stable", exact: true }).click();
      await expect(catalogStatus).toHaveText(
        /\/stable: \d+ artifacts? loaded\./,
      );
      const deployed =
        origin.replace(new URL(origin).host, new URL(target).host) +
        "/integration-lab/package/";
      expect((await page.request.get(deployed)).status()).toBe(404);
      await page
        .getByRole("button", { name: "Review deployment" })
        .nth(2)
        .click();
      await editor.getByLabel("Destination").selectOption("managed");
      await editor.getByLabel("Current database schema version").fill("3");
      await editor.getByLabel("I verified the connection").check();
      await editor.getByRole("button", { name: "Deploy process" }).click();
      await expect(page.getByText(/Installed 2.0.0 on managed/)).toBeVisible();
      expect(
        await (
          await page.request.get(deployed.replace("/package/", "/managed/"))
        ).text(),
      ).toBe("package ready");
      for (const [i, version] of ["1.0.0", "1.1.0"].entries()) {
        await page
          .getByRole("button", { name: "Review deployment" })
          .nth(i)
          .click();
        const dialog = page.getByRole("dialog");
        if (!i) {
          await dialog.getByLabel("Application key").fill("package");
          await dialog
            .getByLabel("API endpoint")
            .selectOption({ label: "External HTTPS endpoint" });
          await dialog
            .getByLabel("External API URL")
            .fill("https://example.test/v1");
          await dialog.getByLabel("I verified this endpoint").check();
        } else {
          await dialog
            .getByRole("combobox", { name: "Destination" })
            .selectOption("package");
          await expect(dialog.getByLabel("API endpoint")).toHaveValue("#keep");
          await dialog.getByLabel("API endpoint").selectOption("managed");
          await dialog.getByLabel("API path within the process").fill("/v1");
        }
        if (i)
          await expect(dialog.getByText(/Before · /)).toContainText("1.0.0");
        await dialog
          .getByRole("button", {
            name: i ? "Replace site package" : "Deploy site",
          })
          .click();
        await expect(
          page.getByText("Installed " + version + " on package"),
        ).toBeVisible();
        await expect(page.getByText("Currently live on package")).toHaveCount(
          1,
        );
        await expect(
          page.getByRole("link", { name: deployed, exact: true }),
        ).toBeVisible();
        expect(await (await page.request.get(deployed)).text()).toBe(
          "verified " + version,
        );
        expect(
          await (
            await page.request.get(deployed + "runtime-config.json")
          ).json(),
        ).toMatchObject({
          api: i ? "/integration-lab/managed/v1" : "https://example.test/v1",
        });
      }
      await page
        .getByRole("button", { name: "Applications", exact: true })
        .click();
      const managed = page
        .getByRole("article")
        .filter({ has: page.getByRole("heading", { name: /managed/ }) });
      await managed
        .getByRole("button", { name: "Stop for managed", exact: true })
        .click();
      await page
        .getByRole("dialog", { name: /Stop .* \/ managed\?/ })
        .getByRole("button", { name: "Stop application" })
        .click();
      await expect(managed.getByText("Stopped", { exact: true })).toBeVisible();
      expect((await page.request.get(deployed)).status()).toBe(503);
      await page
        .getByRole("article")
        .filter({ has: page.getByRole("heading", { name: /package/ }) })
        .getByText("Deployment history")
        .click();
      await page.getByRole("button", { name: "Roll back" }).click();
      await page.getByRole("button", { name: "Confirm rollback" }).click();
      await expect(
        page.getByRole("heading", { name: /package.*1.0.0/ }),
      ).toBeVisible();
      expect(await (await page.request.get(deployed)).text()).toBe(
        "verified 1.0.0",
      );
      expect(
        await (await page.request.get(deployed + "runtime-config.json")).json(),
      ).toMatchObject({
        api: "https://example.test/v1",
      });
      const packageCard = page
        .getByRole("article")
        .filter({ has: page.getByRole("heading", { name: /package/ }) });
      await packageCard.getByText("Version retention · 3 versions").click();
      await packageCard.getByLabel("Installed versions to retain").fill("4");
      await packageCard
        .getByRole("button", { name: "Save version retention" })
        .click();
      await expect(
        packageCard.getByText("Version retention · 4 versions"),
      ).toBeVisible();
      await page.getByRole("button", { name: "New application" }).click();
      const addDialog = page.getByRole("dialog");
      await addDialog.getByLabel("Application key").fill("disposable");
      await addDialog.getByLabel("Site directory").fill(site);
      await addDialog
        .getByRole("button", { name: "Create application" })
        .click();
      const disposable = page.getByRole("article").filter({
        has: page.getByRole("heading", { name: "disposable", exact: true }),
      });
      await disposable.getByText(/Display name · Not set/).click();
      await disposable
        .getByLabel("Display name (never used in routes)")
        .fill("Disposable service");
      await disposable
        .getByRole("button", { name: "Save display name" })
        .click();
      await expect(
        disposable.getByText("Disposable service", { exact: true }),
      ).toBeVisible();
      await disposable
        .getByRole("button", {
          name: "Start site for Disposable service",
          exact: true,
        })
        .click();
      await expect(
        disposable.getByText("Healthy", { exact: true }),
      ).toBeVisible();
      const disposableURL = target.replace("/site/", "/disposable/");
      expect(await (await page.request.get(disposableURL)).text()).toBe(
        "local fixture",
      );
      await disposable
        .getByRole("button", {
          name: "Route for Disposable service",
          exact: true,
        })
        .click();
      const routeDialog = page.getByRole("dialog", { name: "Public route" });
      await routeDialog
        .getByLabel("Path-alias requests")
        .selectOption("redirect");
      await expect(
        routeDialog.locator("input[name=domain]:invalid"),
      ).toHaveCount(1);
      await routeDialog.getByLabel("Path-alias requests").selectOption("off");
      await routeDialog
        .getByLabel("Hostname (optional)")
        .fill("disposable.test");
      await routeDialog
        .getByLabel("Path-alias requests")
        .selectOption("redirect");
      await routeDialog.getByRole("button", { name: "Save route" }).click();
      await expect(routeDialog).toBeHidden();
      await expect(
        disposable.getByText("disposable.test", { exact: true }),
      ).toBeVisible();
      const canonical = await page.request.get(disposableURL, {
        maxRedirects: 0,
      });
      expect(canonical.status()).toBe(308);
      expect(canonical.headers().location).toMatch(
        /^http:\/\/disposable\.test:\d+\/$/,
      );
      await disposable.getByRole("button", { name: "Delete" }).click();
      const deleteDialog = page.getByRole("dialog", {
        name: "Delete application",
      });
      const confirmDeleteApp = deleteDialog.getByRole("button", {
        name: "Confirm deletion",
      });
      await expect(deleteDialog).toContainText(
        "launcher-managed release packages",
      );
      await expect(deleteDialog).toContainText("data directories");
      await expect(confirmDeleteApp).toBeDisabled();
      await deleteDialog
        .getByLabel(
          "I understand these launcher-managed records will be removed",
        )
        .check();
      await expect(confirmDeleteApp).toBeEnabled();
      await confirmDeleteApp.click();
      await expect(
        page.getByRole("heading", { name: "disposable", exact: true }),
      ).toHaveCount(0);
      expect((await page.request.get(disposableURL)).status()).toBe(404);
      const siteCard = page.getByRole("article").filter({
        has: page.getByRole("heading", { name: "site", exact: true }),
      });
      await siteCard
        .getByRole("button", { name: "Route for site", exact: true })
        .click();
      const local = createServer().listen(0, "127.0.0.1");
      await once(local, "listening");
      const slot = local.address();
      if (!slot || typeof slot === "string") throw Error("Missing port");
      await new Promise<void>((resolve) => local.close(() => resolve()));
      await page
        .getByRole("dialog")
        .getByLabel("Dedicated port")
        .fill(String(slot.port));
      await page.getByRole("dialog").getByLabel("Public alias").fill("portal");
      await page.getByRole("button", { name: "Save route" }).click();
      await expect(
        siteCard.getByText("/integration-lab/portal/", { exact: true }),
      ).toBeVisible();
      const dedicated = await siteCard
        .getByRole("link", { name: "Port " + slot.port })
        .getAttribute("href");
      expect(await (await page.request.get(dedicated!)).text()).toBe(
        "local fixture",
      );
      expect((await page.request.get(target)).status()).toBe(404);
      expect(
        await (
          await page.request.get(target.replace("/site/", "/portal/"))
        ).text(),
      ).toBe("local fixture");
      const trafficMarker = randomUUID();
      const res = await page.request.get(dedicated!, {
        params: { note: "<script>", hidden: trafficMarker },
      });
      expect(res.status()).toBe(200);
      await page.getByRole("button", { name: "SecOps" }).click();
      await page.getByRole("link", { name: "Live traffic" }).click();
      await expect(page.getByText(/script-element \+5/)).toBeVisible();
      await expect(page.getByText(trafficMarker, { exact: false })).toHaveCount(
        0,
      );
      await page.getByRole("link", { name: "Analytics" }).click();
      await page
        .getByRole("combobox", { name: "Analytics scope" })
        .selectOption("integration-lab");
      const chart = page.getByRole("img", {
        name: "Admission decisions per minute",
      });
      await expect(chart).toBeVisible();
      await expect(
        page.getByText("script-element", { exact: true }),
      ).toBeVisible();
      await expect(page.getByText(trafficMarker, { exact: false })).toHaveCount(
        0,
      );
      const verifyChartContrast = async (
        theme: "dark" | "light",
        expectedBg: string,
        expectedFills: [string, string, string, string],
      ) => {
        await page.getByLabel("Theme", { exact: true }).selectOption(theme);
        await expect(page.locator("html")).toHaveCSS("color-scheme", theme);
        const site = page.locator("section.site", { has: chart });
        const result = await site.evaluate((section) => {
          const parseRgb = (value: string) => {
            const match = value.match(/\d+/g);
            if (!match || match.length < 3) {
              throw new Error(`Unexpected color: ${value}`);
            }
            return match.slice(0, 3).map(Number);
          };
          const luminance = ([r, g, b]: number[]) => {
            const toLinear = (c: number) => {
              const s = c / 255;
              return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
            };
            return (
              0.2126 * toLinear(r) + 0.7152 * toLinear(g) + 0.0722 * toLinear(b)
            );
          };
          const contrast = (a: string, b: string) => {
            const l1 = luminance(parseRgb(a));
            const l2 = luminance(parseRgb(b));
            return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
          };
          const bg = getComputedStyle(section).backgroundColor;
          const legendFills = Array.from(
            section.querySelectorAll(".traffic-totals circle"),
            (el) => getComputedStyle(el).fill,
          );
          const barFills = Array.from(
            section.querySelectorAll(".traffic-bars g:first-of-type rect"),
            (el) => getComputedStyle(el).fill,
          );
          return {
            bg,
            legendFills,
            barFills,
            legendContrasts: legendFills.map((fill) => contrast(fill, bg)),
            barContrasts: barFills.map((fill) => contrast(fill, bg)),
          };
        });
        expect(result.bg).toBe(expectedBg);
        expect(result.legendFills).toEqual(expectedFills);
        expect(result.barFills).toEqual(expectedFills);
        for (const ratio of [
          ...result.legendContrasts,
          ...result.barContrasts,
        ]) {
          expect(ratio).toBeGreaterThanOrEqual(3);
        }
      };
      await verifyChartContrast("dark", "rgb(23, 34, 55)", [
        "rgb(101, 223, 177)",
        "rgb(255, 209, 152)",
        "rgb(180, 167, 255)",
        "rgb(255, 173, 185)",
      ]);
      await verifyChartContrast("light", "rgb(255, 255, 255)", [
        "rgb(8, 119, 85)",
        "rgb(186, 99, 0)",
        "rgb(91, 70, 198)",
        "rgb(188, 50, 77)",
      ]);
      await page.getByLabel("Theme", { exact: true }).selectOption("system");
      await page.getByRole("link", { name: "Blocklist" }).click();
      await expect(page.getByText("No active bans.")).toBeVisible();
      await page.getByRole("button", { name: "Users" }).click();
      await page.getByRole("button", { name: "New user" }).click();
      const form = page.getByRole("dialog");
      const envRolesGroup = form.getByRole("group", {
        name: "Environment roles",
      });
      await expect(envRolesGroup).toBeVisible();
      const rolesHintId = await envRolesGroup.getAttribute("aria-describedby");
      expect(rolesHintId).toBeTruthy();
      await expect(form.locator(`[id="${rolesHintId}"]`)).toContainText(
        "Viewers can check status",
      );
      await form.getByLabel("Username").fill("reader");
      await form.getByLabel("Password").fill(password);
      await form.getByLabel("Integration Lab").selectOption("viewer");
      const globalCheckbox = form.getByLabel("Global administrator");
      await globalCheckbox.check();
      const globalHintId =
        await globalCheckbox.getAttribute("aria-describedby");
      expect(globalHintId).toBeTruthy();
      await expect(form.locator(`[id="${globalHintId}"]`)).toContainText(
        "Full control of this launcher and all environments.",
      );
      await globalCheckbox.uncheck();
      await expect(form.getByLabel("Integration Lab")).toHaveValue("viewer");
      await form.getByRole("button", { name: "Create user" }).click();
      await expect(page.getByText("integration-lab · viewer")).toBeVisible();
      await page
        .locator(".rows > div", { hasText: "reader" })
        .getByRole("button", { name: "Manage" })
        .click();
      const manageDialog = page.getByRole("dialog", { name: "reader" });
      const disableCheckbox = manageDialog.getByLabel("Disable this account");
      const disableHintId =
        await disableCheckbox.getAttribute("aria-describedby");
      expect(disableHintId).toBeTruthy();
      await expect(
        manageDialog.locator(`[id="${disableHintId}"]`),
      ).toContainText("Saving signs this user out of all sessions.");
      await manageDialog.getByRole("button", { name: "Close" }).click();
      await page.getByRole("button", { name: "Audit log" }).click();
      await expect(page.getByText("user.create")).toBeVisible();
      await expect(
        page.locator(".rows").getByText("success", { exact: true }).first(),
      ).toBeVisible();
      const auditStatus = page
        .locator("#main-content .panel")
        .locator(
          'div[role="status"][aria-live="polite"][aria-atomic="true"].sr-only',
        );
      await expect(auditStatus).toHaveCount(1);
      await page.getByLabel("Search activity").fill("user created");
      await expect(
        page.getByText("User created", { exact: true }),
      ).toBeVisible();
      await expect(auditStatus).toHaveText(/\d+ matching audit events?\./);
      await page.getByLabel("Failures only").check();
      await expect(page.getByText("user.create", { exact: true })).toHaveCount(
        0,
      );
      await expect(auditStatus).toHaveText("No matching audit activity.");
      await page.getByLabel("Failures only").uncheck();
      await expect(auditStatus).toHaveText(/\d+ matching audit events?\./);
      await page.getByLabel("Search activity").clear();
      await page.getByText("Audit retention settings").click();
      await expect(page.getByLabel("Retention days")).toHaveValue("90");
      await page.getByLabel("Retention days").fill("30");
      await page.getByLabel("Expired-event handling").selectOption("archive");
      await page.getByRole("button", { name: "Save audit retention" }).click();
      const retentionDialog = page.getByRole("dialog", {
        name: "Archive and remove expired audit events?",
      });
      await expect(retentionDialog).toBeVisible();
      await retentionDialog
        .getByLabel(
          "I understand that expired events will be archived or removed",
        )
        .check();
      await retentionDialog
        .getByRole("button", { name: "Save and archive events" })
        .click();
      await expect(retentionDialog).toBeHidden();
      await expect(page.locator("details").getByRole("status")).toContainText(
        "Retention policy saved",
      );
      await expect(page.getByText("30 days · archive")).toBeVisible();
      await expect(page.getByText("audit.retention")).toBeVisible();
      await page.getByRole("button", { name: "Public status" }).click();
      await expect(page.getByLabel("Public title")).toHaveValue(
        "Service status",
      );
      const publicOrigin = new URL(target).origin;
      const statusURL = publicOrigin + "/neosco-launcher/status";
      expect((await page.request.get(statusURL)).status()).toBe(404);
      expect(
        (
          await page.request.get(publicOrigin + "/neosco-launcher/livez")
        ).status(),
      ).toBe(204);
      expect(
        (
          await page.request.get(publicOrigin + "/neosco-launcher/readyz")
        ).status(),
      ).toBe(200);
      await page.getByLabel("Public title").fill("Service availability");
      await page
        .getByLabel("Show Integration Lab on the public status page")
        .check();
      await page.getByLabel("Show site (static)").check();
      const showLab = page.getByLabel(
        "Show Integration Lab on the public status page",
      );
      await showLab.uncheck();
      await expect(page.getByLabel("Show site (static)")).toBeDisabled();
      await showLab.check();
      await expect(page.getByLabel("Show site (static)")).toBeChecked();
      await page.getByLabel("Public name for site").fill("Public portal");
      await expect(page.getByText(/Visitors will see/)).toContainText(
        "Public portal",
      );
      await page.getByLabel("Enable public status page").check();
      await page.getByRole("button", { name: "Save public status" }).click();
      await expect(
        page.locator("#main-content").getByRole("status"),
      ).toContainText("Public status saved");
      await expect(
        page.getByText("Published · 1 visible application"),
      ).toBeVisible();
      await expect(page.getByRole("link", { name: statusURL })).toBeVisible();
      await expect(page.getByText(/Local only. This listener/)).toBeVisible();
      const statusResponse = await page.request.get(statusURL);
      expect(statusResponse.status()).toBe(200);
      const statusPage = await statusResponse.text();
      expect(statusPage).toContain("Service availability");
      expect(statusPage).toContain("Integration Lab");
      expect(statusPage).toContain("Operational");
      expect(statusPage).toContain("Public portal");
      expect(statusPage).not.toContain("store");
      expect(statusPage).not.toContain(site);
      await page.getByRole("button", { name: "Metrics", exact: true }).click();
      await expect(page).toHaveURL(/\/neosco-launcher\/monitoring$/);
      await page.reload();
      await expect(
        page.getByRole("heading", { name: "Metrics", exact: true }),
      ).toBeVisible();
      await page
        .getByLabel("Collector base URL")
        .fill("http://collector.example.test");
      await expect(page.locator("input[name=endpoint]:invalid")).toHaveCount(1);
      await page.getByLabel("Collector base URL").fill(source.url);
      await page
        .getByLabel("Collector token or credential (optional)")
        .fill(randomUUID());
      await page
        .getByLabel("Inject OpenTelemetry variables into processes")
        .check();
      await expect(
        page.getByLabel("Collect launcher browser RUM"),
      ).toBeChecked();
      await page.getByRole("button", { name: "Enable export" }).click();
      await expect(
        page.getByRole("button", { name: "Replace collector" }),
      ).toBeVisible();
      await expect(page.getByText(/Process injection on/)).toBeVisible();
      await expect(page.getByText(/Saved collector ·/)).toContainText(
        new URL(source.url).host,
      );
      await page.getByRole("button", { name: "Test saved collector" }).click();
      await expect(page.getByText(/Collector test failed/)).toContainText(
        "401",
      );
      await page.getByRole("button", { name: "Pause export" }).click();
      await page
        .getByRole("dialog", { name: "Pause OpenTelemetry export?" })
        .getByRole("button", { name: "Pause export" })
        .click();
      await expect(page.getByText(/Settings remain saved/)).toBeVisible();
      await page.getByRole("button", { name: "Resume export" }).click();
      await expect(
        page.getByRole("button", { name: "Pause export" }),
      ).toBeVisible();
      await expect(page.getByText(/Launcher browser RUM on/)).toBeVisible();
      await expect(
        page.getByLabel("Collector token or credential (optional)"),
      ).toHaveValue("");
      await page.getByRole("button", { name: "Disable export" }).click();
      const disableExport = page.getByRole("dialog", {
        name: "Disable export and erase settings",
      });
      await expect(disableExport).toBeVisible();
      await disableExport
        .getByRole("button", { name: "Disable and erase" })
        .click();
      await expect(
        page.getByRole("button", { name: "Enable export" }),
      ).toBeVisible();
      const scrapeToken = randomUUID();
      await page.getByLabel("New scrape token").fill(scrapeToken);
      await page.getByRole("button", { name: "Enable scraping" }).click();
      await expect(page.getByLabel("New scrape token")).toHaveValue("");
      const scrape = await page.request.get(url + "metrics", {
        headers: { Authorization: "Bearer " + scrapeToken },
      });
      expect(scrape.status()).toBe(200);
      expect(await scrape.text()).toContain(
        "neosco_application_http_requests_total",
      );
      await page.getByRole("button", { name: "Disable scraping" }).click();
      const disableScraping = page.getByRole("dialog", {
        name: "Disable Prometheus scraping",
      });
      await expect(disableScraping).toBeVisible();
      await disableScraping
        .getByRole("button", { name: "Disable scraping" })
        .click();
      await expect(
        page.getByRole("button", { name: "Enable scraping" }),
      ).toBeVisible();
      await page.getByRole("button", { name: "Fleet", exact: true }).click();
      await expect(
        page.getByRole("heading", { name: "Fleet and linked launchers" }),
      ).toBeVisible();
      await expect(page.getByText("Standalone", { exact: true })).toBeVisible();
      await page.getByRole("button", { name: "New link credential" }).click();
      const linkDialog = page.getByRole("dialog", {
        name: "New link credential",
      });
      await linkDialog.getByLabel("Credential name").fill("browser hub");
      await expect(linkDialog.getByLabel("Maximum relay role")).toHaveValue(
        "viewer",
      );
      await linkDialog.getByLabel("Maximum relay role").selectOption("admin");
      await expect(linkDialog.getByLabel(/Allow administration/)).toBeVisible();
      await linkDialog
        .getByRole("button", { name: "Create credential" })
        .click();
      await expect(linkDialog).toBeVisible();
      await linkDialog
        .getByLabel("Allowed hub addresses (optional, one per line)")
        .fill("127.0.0.1/32");
      await linkDialog
        .getByRole("button", { name: "Create credential" })
        .click();
      const fleetToken = await page.locator(".fleet-token").innerText();
      expect(fleetToken).toMatch(/^nsl\./);
      await page
        .getByRole("button", { name: "I saved this credential" })
        .click();
      await expect(page.locator(".fleet-token")).toHaveCount(0);
      await expect(page.locator("body")).not.toContainText(fleetToken);
      await page.getByRole("button", { name: "Add linked launcher" }).click();
      const spokeDialog = page.getByRole("dialog", {
        name: "Add linked launcher",
      });
      await spokeDialog.getByLabel("Launcher key").fill("remote-lab");
      await spokeDialog.getByLabel("Display name").fill("Remote lab");
      await spokeDialog.getByLabel("Spoke URL").fill("https://127.0.0.1:1");
      const storedToken = randomUUID();
      await spokeDialog.getByLabel("Link credential").fill(storedToken);
      await spokeDialog
        .getByRole("button", { name: "Save linked launcher" })
        .click();
      await expect(
        page.locator(".release strong", { hasText: "Remote lab" }).first(),
      ).toBeVisible();
      await expect(page.locator("body")).not.toContainText(storedToken);
      await expect(
        page.getByText("Hub and spoke", { exact: true }),
      ).toBeVisible();
      const reviewBatch = page.getByRole("button", {
        name: "Review bulk update",
      });
      await expect(reviewBatch).toBeDisabled();
      const fleetCheck = "**/api/v1/fleet/updates/check";
      const fleetApply = "**/api/v1/fleet/updates/apply";
      const buildHash = "c".repeat(64);
      await page.route(fleetCheck, (route) =>
        route.fulfill({
          json: [
            {
              key: "remote-lab",
              name: "Remote lab",
              result: { version: "1.2.3", available: true, sha256: buildHash },
            },
          ],
        }),
      );
      await page.route(fleetApply, (route) =>
        route.fulfill({
          json: {
            complete: true,
            updated: 1,
            failed: 0,
            paused: 0,
            results: [],
          },
        }),
      );
      await page.getByRole("button", { name: "Check update metadata" }).click();
      await expect(reviewBatch).toBeEnabled();
      const fleetCheckStatus = page
        .locator('[role="status"][aria-live="polite"][aria-atomic="true"]')
        .filter({ hasText: "Checked 1 launcher" });
      await expect(fleetCheckStatus).toBeVisible();
      await expect(fleetCheckStatus).toContainText(
        "Checked 1 launcher · 1 update available · 0 errors",
      );
      await expect(fleetCheckStatus.locator(".rows")).toHaveCount(0);
      const targetVersion = page.getByLabel("Target version");
      await expect(
        targetVersion.getByRole("option", { name: "1.2.4" }),
      ).toHaveCount(0);
      await targetVersion.selectOption("");
      await expect(reviewBatch).toBeDisabled();
      await targetVersion.selectOption("1.2.3");
      await reviewBatch.click();
      const batchDialog = page.getByRole("dialog", {
        name: "Bulk launcher update",
      });
      await expect(batchDialog).toContainText(buildHash);
      const batchDigest = batchDialog.locator("code", { hasText: buildHash });
      await expect(batchDigest).toHaveCount(1);
      await expect(batchDigest).not.toHaveAttribute("style");
      const dialogBox = await batchDialog.boundingBox();
      const batchDigestBox = await batchDigest.boundingBox();
      expect(dialogBox).not.toBeNull();
      expect(batchDigestBox).not.toBeNull();
      expect(batchDigestBox!.x).toBeGreaterThanOrEqual(dialogBox!.x);
      expect(batchDigestBox!.x + batchDigestBox!.width).toBeLessThanOrEqual(
        dialogBox!.x + dialogBox!.width,
      );
      expect(
        await batchDialog.evaluate((el) => el.scrollWidth <= el.clientWidth),
      ).toBe(true);
      await batchDialog.getByRole("checkbox").check();
      await batchDialog.getByRole("button", { name: "Close" }).click();
      await reviewBatch.click();
      await expect(batchDialog.getByRole("checkbox")).not.toBeChecked();
      await batchDialog.getByRole("checkbox").check();
      const sentBatch = page.waitForRequest(fleetApply);
      await batchDialog
        .getByRole("button", { name: "Confirm bulk update" })
        .click();
      expect((await sentBatch).postDataJSON()).toEqual({
        keys: ["remote-lab"],
        version: "1.2.3",
        sha256ByKey: { "remote-lab": buildHash },
        confirm: true,
      });
      await expect(batchDialog).not.toBeVisible();
      await expect(reviewBatch).toBeDisabled();
      await page.unroute(fleetApply);
      await page.unroute(fleetCheck);
      await page.getByLabel("Active launcher").selectOption("remote-lab");
      // Hub-scoped Fleet stays reachable even when the selected remote launcher is offline.
      await expect(
        page.getByRole("heading", { name: "Fleet and linked launchers" }),
      ).toBeVisible();
      await expect(page.locator(".hub-only-banner")).toContainText(
        "Local hub scope",
      );
      await expect(page.locator(".hub-only-banner")).toContainText(
        "Remote lab",
      );
      // Fleet dialogs explicitly mark that they target the local hub.
      await page.getByRole("button", { name: "New link credential" }).click();
      const fleetLinkDialog = page.getByRole("dialog", {
        name: "New link credential",
      });
      await expect(fleetLinkDialog).toContainText("Target: Local hub");
      await fleetLinkDialog.getByRole("button", { name: "Close" }).click();
      // Command palette shows the active remote target badge and labels Fleet as Local hub.
      await page.keyboard.press("Control+k");
      const remotePalette = page.getByRole("dialog", {
        name: "Search workspace",
      });
      await expect(remotePalette).toContainText("Target: Remote lab");
      await expect(
        remotePalette.getByRole("option", { name: /Fleet/ }),
      ).toContainText("Local hub");
      await remotePalette.getByRole("button", { name: "Close" }).click();
      // Switching to a launcher-scoped tab surfaces the remote unavailable state.
      await page.getByRole("button", { name: "Environments" }).click();
      await expect(
        page.getByRole("heading", { name: "Remote lab unavailable" }),
      ).toBeVisible();
      await expect(
        page.getByRole("button", { name: "Retry connection" }),
      ).toBeVisible();
      // Persistent remote context stays visible during overview fetch errors.
      await expect(page.locator(".breadcrumbs")).toContainText(
        "Linked launcher · Remote lab",
      );
      await expect(page.locator(".remote-pill")).toContainText(
        "Remote · Remote lab",
      );
      await expect(page.locator(".remote-banner")).toContainText(
        "Managing Remote lab",
      );
      // Non-JSON failure on a proxied route emits a remote-aware fallback message.
      const proxiedOverview = "**/api/v1/fleet/proxy/remote-lab/overview";
      await page.route(proxiedOverview, (route) =>
        route.fulfill({
          status: 502,
          contentType: "text/plain",
          body: "Bad Gateway",
        }),
      );
      await page.getByRole("button", { name: "Retry connection" }).click();
      await expect(
        page.getByText("Request failed. Check the remote launcher."),
      ).toBeVisible();
      // Mock a healthy remote overview + host service to verify recovery,
      // remote Environments/Installation, and destructive dialog target badges.
      await page.unroute(proxiedOverview);
      await page.route(proxiedOverview, (route) =>
        route.fulfill({
          json: {
            address: "127.0.0.1:21000",
            publicAddress: "127.0.0.1:8180",
            version: "9.9.9-remote",
            schema: 1,
            firstPort: 20000,
            lastPort: 29999,
            blockSize: 16,
            environments: [
              {
                key: "remote-env",
                name: "Remote Env",
                port: 20016,
                stableOnly: false,
                apps: [],
              },
            ],
          },
        }),
      );
      const proxiedService = "**/api/v1/fleet/proxy/remote-lab/service";
      await page.route(proxiedService, (route) =>
        route.fulfill({
          json: {
            mode: "user",
            manager: "",
            serviceName: "",
            executable: "/usr/bin/neosco-launcher",
            dataDir: "/tmp/remote",
            desktopManaged: false,
            startup: { restore: 1, always: 0, manual: 0 },
            installCommand: "",
            applicationCount: 1,
          },
        }),
      );
      await page.getByRole("button", { name: "Retry connection" }).click();
      // Remote Environments DeleteEnvironment dialog shows Target: Remote lab.
      await page.getByRole("button", { name: "Delete environment" }).click();
      const remoteDeleteEnv = page.getByRole("dialog", {
        name: "Delete environment",
      });
      await expect(remoteDeleteEnv).toContainText("Target: Remote lab");
      await remoteDeleteEnv.getByRole("button", { name: "Close" }).click();
      // Remote Installation shows remote /overview version and separates hub account/version.
      await page.getByRole("button", { name: "Installation" }).click();
      await expect(page.getByText("9.9.9-remote")).toBeVisible();
      await expect(page.getByText("Local hub account")).toBeVisible();
      await expect(page.getByText("Local hub version")).toBeVisible();
      await page.getByRole("button", { name: "Stop all applications" }).click();
      const remoteStopAll = page.getByRole("dialog", {
        name: "Stop all applications",
      });
      await expect(remoteStopAll).toContainText("Target: Remote lab");
      await remoteStopAll.getByRole("button", { name: "Close" }).click();
      await page.unroute(proxiedService);
      await page.unroute(proxiedOverview);
      // Unresolved ?launcher= route while fleet/spokes fails still shows remote key.
      const spokesRoute = "**/api/v1/fleet/spokes";
      const unresolvedProxy = "**/api/v1/fleet/proxy/unresolved-spoke/**";
      await page.route(spokesRoute, (route) =>
        route.fulfill({ status: 502, body: "spokes error" }),
      );
      await page.route(unresolvedProxy, (route) =>
        route.fulfill({ status: 502, body: "remote unavailable" }),
      );
      await page.goto(
        new URL("/neosco-launcher/fleet?launcher=unresolved-spoke", page.url())
          .href,
      );
      await expect(page.locator(".breadcrumbs")).toContainText(
        "Linked launcher · unresolved-spoke",
      );
      await expect(page.locator(".remote-pill")).toContainText(
        "Remote · unresolved-spoke",
      );
      await expect(page.locator(".remote-banner")).toContainText(
        "Managing unresolved-spoke",
      );
      await page.unroute(unresolvedProxy);
      await page.unroute(spokesRoute);
      await page
        .locator(".remote-banner")
        .getByRole("button", { name: "Return to local launcher" })
        .click();
      await expect(
        page.getByRole("button", { name: "Return to local launcher" }),
      ).toHaveCount(0);
      await expect(
        page.getByRole("heading", { name: "Fleet and linked launchers" }),
      ).toBeVisible();
      await page.getByRole("button", { name: "Remove" }).click();
      const removeSpoke = page.getByRole("dialog", {
        name: "Remove linked launcher",
      });
      await expect(removeSpoke).toBeVisible();
      await removeSpoke
        .getByRole("button", { name: "Remove launcher" })
        .click();
      await expect(
        page.getByText("No linked launchers configured."),
      ).toBeVisible();
      await page.getByRole("button", { name: "Installation" }).click();
      await expect(page.getByText(/SQLite · schema \d+/)).toBeVisible();
      await page
        .getByRole("navigation", { name: "On this page" })
        .getByRole("button", { name: "Host service" })
        .click();
      await expect(
        page.getByRole("heading", { name: "Host service" }),
      ).toBeFocused();
      await expect(
        page.getByRole("heading", { name: "Host service" }),
      ).toBeVisible();
      await expect(page.getByText("User mode", { exact: true })).toBeVisible();
      await expect(
        page.getByText(/Application management capabilities are the same/),
      ).toBeVisible();
      await expect(
        page.getByText(/1 restore previous state · 1 always start · 0 manual/),
      ).toBeVisible();
      await page.getByRole("button", { name: "Stop all applications" }).click();
      const stopAll = page.getByRole("dialog", {
        name: "Stop all applications",
      });
      const confirmStopAll = stopAll.getByRole("button", {
        name: "Stop all applications",
        exact: true,
      });
      await expect(stopAll).toBeVisible();
      await expect(confirmStopAll).toBeVisible();
      await expect(confirmStopAll).toBeDisabled();
      await stopAll
        .getByLabel(
          "I understand that all managed applications will be stopped",
        )
        .check();
      await expect(confirmStopAll).toBeEnabled();
      await expectAlignedAccessibleNames(page);
      await stopAll.getByRole("button", { name: "Close" }).click();
      await page.getByRole("button", { name: "Run local checks" }).click();
      await expect(page.getByText(/SQLite quick check passed/)).toBeVisible();
      await expect(
        page.getByText("Local TCP listener accepts connections."),
      ).toBeVisible();
      await page.getByLabel("Log level").selectOption("debug");
      await page.getByRole("button", { name: "Save log level" }).click();
      await expect(page.getByText("Log level saved")).toBeVisible();
      await expect(page.getByText(/logs\/launcher\.log/)).toBeVisible();
      const launcherLog = await readFile(
        join(env.NEOSCO_DATA_DIR, "logs", "launcher.log"),
        "utf8",
      );
      expect(launcherLog).toContain('"msg":"launcher.ready"');
      await expect(
        page.getByText(/Update signing key is not configured/),
      ).toBeVisible();
      await expect(page.getByLabel("Update metadata URL")).toHaveCount(0);
      await expect(
        page.getByRole("link", { name: "GitHub Releases" }),
      ).toHaveAttribute(
        "href",
        "https://github.com/NEOSCO-ORG/neosco-launcher/releases",
      );
      await page.getByLabel("Check interval hours").fill("12");
      await page.getByRole("button", { name: "Save update settings" }).click();
      await expect(page.getByText("Update settings saved")).toBeVisible();
      await expect(
        page.getByRole("button", { name: "Check for updates" }),
      ).toBeDisabled();
      await expect(
        page.getByRole("link", { name: /complete desktop package/ }),
      ).toHaveAttribute("href", /releases\/latest$/);
      await page.getByLabel("Check interval hours").fill("0");
      await page.getByRole("button", { name: "Save update settings" }).click();
      await expect(page.getByText("Update settings saved")).toBeVisible();
      // An open confirmation must never carry over to a different digest.
      const updatesRoute = "**/api/v1/updates";
      let digest = "a".repeat(64);
      let packageOwned = false;
      let desktopOwned = false;
      let updateError = "";
      let updateURL = "https://updates.example.test/latest.json";
      await page.route(updatesRoute, (route) =>
        route.fulfill({
          json: {
            current: "0.1.0",
            url: updateURL,
            intervalHours: 0,
            keyConfigured: true,
            desktopManaged: desktopOwned,
            packageManaged: packageOwned,
            serviceManager: "",
            check: {
              available: true,
              version: "0.2.0",
              error: updateError,
              sha256: digest,
              checkedAt: 1,
            },
          },
        }),
      );
      const refreshUpdates = async () => {
        const response = page.waitForResponse((res) =>
          res.url().endsWith("/api/v1/updates"),
        );
        await page.evaluate(() =>
          document.dispatchEvent(
            new Event("visibilitychange", { bubbles: true }),
          ),
        );
        await response;
      };
      await refreshUpdates();
      const review = page.getByRole("button", {
        name: "Apply update",
        exact: true,
      });
      await review.click();
      const confirmUpdate = page.getByRole("dialog", {
        name: "Apply launcher update",
      });
      const confirmUpdateBtn = confirmUpdate.getByRole("button", {
        name: "Confirm update",
      });
      await expect(confirmUpdate.locator("p p")).toHaveCount(0);
      await expect(confirmUpdateBtn).toBeDisabled();
      await confirmUpdate.getByRole("checkbox").check();
      await expect(confirmUpdateBtn).toBeEnabled();
      digest = "b".repeat(64);
      await refreshUpdates();
      await expect(confirmUpdate).toBeHidden();
      await review.click();
      await expect(confirmUpdate.getByRole("checkbox")).not.toBeChecked();
      await expect(confirmUpdateBtn).toBeDisabled();
      await expect(confirmUpdate).toContainText(digest);
      await confirmUpdate.getByRole("button", { name: "Close" }).click();
      packageOwned = true;
      await refreshUpdates();
      await expect(
        page.getByText(/Update through the package manager/),
      ).toBeVisible();
      await expect(review).toHaveCount(0);
      packageOwned = false;
      desktopOwned = true;
      await refreshUpdates();
      const installer = page.getByRole("link", {
        name: /Get desktop installer/,
      });
      await expect(page.getByText(/part of the desktop app/)).toBeVisible();
      await expect(installer).toHaveCount(0);
      await expect(review).toHaveCount(0);
      updateURL =
        "https://github.com/NEOSCO-ORG/neosco-launcher/releases/latest/download/update.json";
      await refreshUpdates();
      await expect(installer).toHaveAttribute(
        "href",
        "https://github.com/NEOSCO-ORG/neosco-launcher/releases/tag/v0.2.0",
      );
      await expect(page.getByText(digest, { exact: false })).toHaveCount(0);
      await page.route("**/api/v1/updates/check", (route) => {
        updateError = "update source is unreachable (HTTP 503)";
        return route.fulfill({
          status: 422,
          json: { code: "update", message: updateError },
        });
      });
      await page.getByRole("button", { name: "Check for updates" }).click();
      await expect(page.getByText(/HTTP 503/)).toHaveCount(1);
      await expect(installer).toHaveCount(0);
      updateError = "";
      await refreshUpdates();
      await expect(installer).toBeVisible();
      await expect(page.getByText(/HTTP 503/)).toHaveCount(0);
      await page.unroute("**/api/v1/updates/check");
      await page.unroute(updatesRoute);
      await refreshUpdates();
      await expectAlignedAccessibleNames(page);
      const sourceProbe = page
        .getByRole("button", { name: /Test connection Release source/ })
        .first();
      await sourceProbe.click();
      await expect(page.getByText(/readable catalogs/)).toBeVisible();
      await page.getByText("Install a runtime", { exact: true }).click();
      await page
        .getByRole("combobox", { name: "Distribution", exact: true })
        .selectOption("node");
      await page.getByLabel("Exact Node.js version").fill("invalid");
      const rejected = page.waitForResponse(
        (res) =>
          res.url().endsWith("/runtimes") && res.request().method() === "POST",
      );
      await page.getByRole("button", { name: "Inspect distribution" }).click();
      expect((await rejected).status()).toBe(422);
      await expect(
        page.getByRole("alert").filter({ hasText: "selected distribution" }),
      ).toBeVisible();
      const runtimesURL = "**/api/v1/runtimes";
      const runtimeItems = [
        {
          name: "java",
          provider: "java",
          version: "25.0.4.1",
          path: "/system/old/bin/java",
        },
        {
          name: "java",
          provider: "java",
          version: "25.0.5.1",
          path: "/managed/current/bin/java",
        },
        { name: "java", path: "/usr/bin/java" },
        { name: "node", version: "24.9.1", path: "/system/bin/node" },
      ];
      const runtimeRequests: unknown[] = [];
      const runtimeDigest = "d".repeat(64);
      await page.route(runtimesURL, (route) => {
        if (route.request().method() === "GET")
          return route.fulfill({ json: runtimeItems });
        const request = route.request().postDataJSON();
        runtimeRequests.push(request);
        if (request.action === "install") {
          const installed = {
            name: "node",
            version: "24.10.0",
            path: "/managed/new/bin/node",
          };
          runtimeItems.push(installed);
          return route.fulfill({ status: 201, json: installed });
        }
        const isNode = request.name === "node";
        return route.fulfill({
          json: {
            name: isNode ? "node" : "java",
            version: isNode ? "24.10.0" : "25.0.5.1+2-LTS",
            url: "https://example.test/archive.zip",
            digest: runtimeDigest,
          },
        });
      });
      await page.getByRole("button", { name: "Rescan", exact: true }).click();
      const oldJava = page.getByRole("group", { name: "Java 25.0.4.1" });
      await oldJava.getByRole("button", { name: "Check for update" }).click();
      await expect(oldJava.getByText(/already installed/)).toBeVisible();
      await expect(
        oldJava.getByText("/managed/current/bin/java"),
      ).toBeVisible();
      await expect(
        oldJava.getByRole("button", { name: "Approve and install" }),
      ).toHaveCount(0);
      const currentJava = page.getByRole("group", { name: "Java 25.0.5.1" });
      await currentJava
        .getByRole("button", { name: "Check for update" })
        .click();
      await expect(currentJava.getByText(/No newer release/)).toBeVisible();
      await expect(
        page
          .getByRole("group", { name: /version unknown/ })
          .getByRole("button"),
      ).toHaveCount(0);
      await expect(
        oldJava.getByText("Compare with", { exact: true }),
      ).toBeVisible();
      await oldJava.getByRole("combobox").selectOption("corretto");
      await expect(oldJava.getByText(/already installed/)).toHaveCount(0);
      await oldJava.getByRole("button", { name: "Check for update" }).click();
      await expect(oldJava.getByText(/Amazon Corretto JDK 25/)).toBeVisible();
      await oldJava.getByRole("combobox").selectOption("java");
      await expect(
        oldJava.getByRole("button", { name: "Approve and install" }),
      ).toHaveCount(0);
      const node = page.getByRole("group", { name: "Node.js 24.9.1" });
      await node.getByRole("button", { name: "Check for update" }).click();
      await expect(node.getByText("SHA-256 " + runtimeDigest)).toBeVisible();
      expect(runtimeRequests).toEqual([
        { action: "inspect", name: "java", version: "25" },
        { action: "inspect", name: "java", version: "25" },
        { action: "inspect", name: "corretto", version: "25" },
        { action: "inspect", name: "node", version: "24" },
      ]);
      await node.getByRole("button", { name: "Approve and install" }).click();
      await expect(node.getByText("Installed Node.js 24.10.0")).toBeVisible();
      expect(runtimeRequests.at(-1)).toEqual({
        action: "install",
        name: "node",
        version: "24.10.0",
        digest: runtimeDigest,
      });
      await page.unroute(runtimesURL);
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
      await expect(page.getByLabel("Allowed admin addresses")).toHaveValue(
        /127\.0\.0\.1\/32/,
      );
      const adminAddresses = page.getByLabel("Allowed admin addresses");
      await adminAddresses.fill("192.0.2.50/33");
      await expect(adminAddresses).toHaveJSProperty("willValidate", true);
      await expect(page.locator("textarea:invalid")).toHaveCount(1);
      await adminAddresses.fill("192.0.2.50/32");
      await page.getByRole("button", { name: "Save allowlist" }).click();
      await page
        .getByRole("button", { name: "Add my current address" })
        .click();
      await expect(adminAddresses).toHaveValue(/127\.0\.0\.1/);
      await page
        .getByLabel("Allowed admin addresses")
        .fill("127.0.0.1/32\n::1/128\n192.0.2.50/32");
      await page.getByRole("button", { name: "Save allowlist" }).click();
      await expect(page.getByText("Allowlist saved")).toBeVisible();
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
      for (const path of [
        "users",
        "unknown-place",
        "environments/integration-lab/databases",
      ]) {
        await page.goto(origin + "/neosco-launcher/" + path);
        await expect(page.getByText("Destination unavailable")).toBeVisible();
        await page
          .getByRole("button", { name: "Return to environments" })
          .click();
      }
      for (const name of [
        "Users",
        "Audit log",
        "Public status",
        "Rename",
        "New environment",
      ])
        await expect(page.getByRole("button", { name })).toHaveCount(0);
      await expectAlignedAccessibleNames(page);
      const serviceLink = page.getByRole("link", { name: /^service\b/ });
      await expect(serviceLink).toHaveAccessibleDescription(
        "in Integration Lab",
      );
      await serviceLink.click();
      await expect(page).toHaveURL(
        /environments\/integration-lab\/apps\/service$/,
      );
      await page.reload();
      await expect(page.getByRole("article")).toHaveCount(1);
      await expect(
        page.getByText("View only in Integration Lab"),
      ).toBeVisible();
      await expect(
        page.getByRole("button", { name: /^Stop for / }),
      ).toHaveCount(0);
      await expect(
        page
          .getByRole("combobox", { name: "Go to section" })
          .getByRole("option", { name: "Users" }),
      ).toHaveCount(0);
      await page.getByRole("button", { name: /^Search/ }).click();
      await page
        .getByRole("combobox", {
          name: "Find a section, environment or application",
        })
        .fill("integration-lab/site");
      await page.keyboard.press("Enter");
      await expect(page).toHaveURL(
        /environments\/integration-lab\/apps\/site$/,
      );
      await expect(page.getByRole("article")).toHaveCount(1);
      await expect(
        page.getByRole("button", { name: "Schedule downtime" }),
      ).toHaveCount(0);
      await page.goBack();
      await expect(
        page.getByRole("heading", { name: "service", exact: true }),
      ).toBeVisible();
      await expect(page.getByRole("article")).toHaveCount(1);
      await page.goBack();
      await expect(page.getByRole("article")).toHaveCount(0);
      await page.getByRole("button", { name: "Applications" }).click();
      await expect(page.getByText("Healthy", { exact: true })).toHaveCount(3);
      await expect(page.getByRole("button", { name: "Stop" })).toHaveCount(0);
      await expect(page.getByRole("button", { name: "View logs" })).toHaveCount(
        0,
      );
      const continued = await page
        .getByRole("link", { name: "Open application" })
        .getAttribute("href");
      expect(await (await page.request.get(continued!)).text()).toBe(pid);
      await page
        .getByRole("combobox", { name: "Go to section" })
        .selectOption("Metrics");
      await expect(
        page.getByRole("region", { name: "Application metrics" }),
      ).toBeVisible();
      await expect(page.getByLabel("New scrape token")).toHaveCount(0);
      await page
        .getByRole("button", { name: "integration-lab/site", exact: true })
        .click();
      await expect(page).toHaveURL(
        /environments\/integration-lab\/apps\/site$/,
      );
      await page.goBack();
      await expect(
        page.getByRole("heading", { name: "Metrics", exact: true }),
      ).toBeVisible();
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
      await service
        .getByRole("button", { name: "Stop for service", exact: true })
        .click();
      await page
        .getByRole("dialog", { name: /Stop .* \/ service\?/ })
        .getByRole("button", { name: "Stop application" })
        .click();
      await expect(service.getByText("Stopped", { exact: true })).toBeVisible();
      expect((await page.request.get(continued!)).status()).toBe(404);
      await page.getByRole("button", { name: "All environments" }).click();
      await page.getByRole("button", { name: "Clone or transfer" }).click();
      await page.getByLabel("Copy from").selectOption("integration-lab");
      await expect(page.getByLabel("New environment key")).toHaveValue(
        "integration-lab-copy",
      );
      const file = page.waitForEvent("download");
      await page.getByRole("button", { name: "Export JSON" }).click();
      const exportPath = await (await file).path();
      await page.getByRole("button", { name: "Create clone" }).click();
      await expect(page.getByText("Ports 20032–20047")).toBeVisible();
      await page.getByRole("button", { name: "Clone or transfer" }).click();
      await page.getByLabel("Environment file").setInputFiles(exportPath);
      await page.getByLabel("New environment key").fill("imported");
      await page.getByLabel("New display name").fill("Imported");
      await page.getByRole("button", { name: "Import environment" }).click();
      await expect(page.getByText("Ports 20048–20063")).toBeVisible();
      await page
        .locator(".env")
        .filter({ has: page.getByRole("heading", { name: "Imported" }) })
        .getByRole("button", { name: "Applications" })
        .click();
      await expect(page.getByText("Stopped", { exact: true })).toHaveCount(4);
      await expect(page.getByText("APP_SHARED", { exact: true })).toBeVisible();
      await expect(page.getByText("builds", { exact: true })).toBeVisible();
      await expect(page.getByText("Configure database store")).toBeVisible();
      await expect(
        page.getByRole("button", { name: /^Start for / }),
      ).toHaveCount(0);
      expect(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth,
        ),
      ).toBe(true);
      await page.getByRole("button", { name: "All environments" }).click();
      const importedRow = page
        .locator(".env")
        .filter({ has: page.getByRole("heading", { name: "Imported" }) });
      const moveBlockOptions = importedRow.locator(
        'dialog select[name="port"] option',
      );
      await expect(moveBlockOptions).toHaveCount(0);
      await importedRow.getByRole("button", { name: "Move block" }).click();
      const moveBlock = page.getByRole("dialog", { name: "Move Imported" });
      await expect(moveBlock.locator('option[value="20064"]')).toHaveCount(1);
      await moveBlock.getByLabel("New port block").selectOption("20064");
      await moveBlock.getByRole("button", { name: "Move environment" }).click();
      await expect(importedRow.getByText("Ports 20064–20079")).toBeVisible();
      await expect(moveBlockOptions).toHaveCount(0);
      await importedRow
        .getByRole("button", { name: "Delete environment" })
        .click();
      const deleteEnvironment = page.getByRole("dialog", {
        name: "Delete environment",
      });
      const confirmDeleteEnv = deleteEnvironment.getByRole("button", {
        name: "Confirm deletion",
      });
      await expect(deleteEnvironment).toContainText(
        "Operator-owned site directories",
      );
      await expect(confirmDeleteEnv).toBeDisabled();
      await deleteEnvironment
        .getByLabel(
          "I understand the environment and its launcher-managed records will be removed",
        )
        .check();
      await expect(confirmDeleteEnv).toBeEnabled();
      await confirmDeleteEnv.click();
      await expect(page.getByRole("heading", { name: "Imported" })).toHaveCount(
        0,
      );
      // A change made through the API in another context reaches this page
      // over the launcher SSE stream without a reload.
      const session = await (
        await page.request.get(origin + "/neosco-launcher/api/v1/session")
      ).json();
      const headers = {
        Origin: origin,
        "Content-Type": "application/json",
        "X-CSRF-Token": session.csrf,
      };
      const created = await page.request.post(
        origin + "/neosco-launcher/api/v1/environments",
        { headers, data: { name: "SSE sync", key: "sse-sync" } },
      );
      expect(created.status()).toBe(201);
      await expect(
        page.getByRole("heading", { name: "SSE sync" }),
      ).toBeVisible();
      const removed = await page.request.post(
        origin + "/neosco-launcher/api/v1/environments/sse-sync/delete",
        { headers, data: { confirm: true } },
      );
      expect(removed.status()).toBe(204);
      await expect(page.getByRole("heading", { name: "SSE sync" })).toHaveCount(
        0,
      );
    });
    expect(errors).toEqual([]);
  } finally {
    source.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("a local editor accepts the desktop folder choice and removes controls when the engine exits", async ({
  page,
}) => {
  const binary = resolve("../bin/neosco-launcher");
  const dir = await mkdtemp(join(tmpdir(), "neosco-interruption-"));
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
  const site = join(dir, "public");
  await mkdir(site);
  await writeFile(join(site, "index.html"), "sample");
  const engine = spawn(binary, ["serve"], {
    env,
    stdio: ["ignore", "pipe", "inherit"],
  });
  const closed = once(engine, "close");
  try {
    const url = await Promise.race([
      once(engine.stdout, "data").then(([data]) =>
        String(data).trim().split(" ").at(-1)!,
      ),
      closed.then(() => {
        throw Error("Temporary launcher stopped");
      }),
    ]);
    await page.addInitScript(() =>
      Object.assign(window, { __NEOSCO_DESKTOP__: true }),
    );
    await page.goto(url);
    await page
      .getByLabel("Setup code")
      .fill(
        execFileSync(binary, ["setup-code"], { env, encoding: "utf8" }).trim(),
      );
    await page.getByLabel("Username").fill("operator");
    await page.getByLabel("Password", { exact: true }).fill(randomUUID());
    await page.getByRole("button", { name: "Create administrator" }).click();
    await page
      .getByRole("button", { name: "Create your first environment" })
      .click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Display name").fill("Training");
    await page.getByLabel("Environment key").fill("Bad Key");
    await page.getByRole("button", { name: "Create environment" }).click();
    await expect(page.getByLabel("Environment key")).toBeFocused();
    await expect(
      page.getByLabel("Environment key"),
    ).toHaveAccessibleDescription(/lowercase/);
    await page.getByLabel("Environment key").fill("training");
    await page.getByRole("button", { name: "Create environment" }).click();
    await page.getByRole("button", { name: "Applications" }).click();
    await expect(
      page.getByRole("button", { name: "Schedule downtime" }),
    ).toHaveCount(0);
    await page.getByRole("button", { name: "New application" }).click();
    await page.getByLabel("Application key").fill("portal");
    await expect(
      dialog.getByRole("button", { name: /Choose folder/ }),
    ).toBeVisible();
    await page.evaluate(
      (folder) =>
        window.dispatchEvent(
          new CustomEvent("neosco-site-folder", { detail: folder }),
        ),
      site,
    );
    await expect(page.getByLabel("Site directory")).toHaveValue(site);
    await page.getByRole("button", { name: "Create application" }).click();
    await page.getByRole("button", { name: "Start site" }).click();
    await expect(page.getByText("Healthy", { exact: true })).toBeVisible();
    await page.getByRole("button", { name: "All environments" }).click();
    await expectAlignedAccessibleNames(page);
    const portal = page.getByRole("link", {
      name: /^portal\b/,
    });
    await expect(portal).toHaveAccessibleDescription("in Training");
    await expect(portal).toContainText("Running");
    await portal.click();
    await expect(
      page.getByRole("button", { name: "Pause public traffic now" }),
    ).toBeVisible();
    engine.kill("SIGTERM");
    await closed;
    await expect(page.getByText("Local launcher unavailable")).toBeVisible();
    await expect(page.getByText(/Last connected/)).toBeVisible();
    await expect(page.getByText("Healthy", { exact: true })).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Pause public traffic now" }),
    ).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Retry connection" }),
    ).toHaveCount(1);
  } finally {
    if (!engine.killed) engine.kill("SIGTERM");
    await closed;
    await rm(dir, { recursive: true, force: true });
  }
});

test("idle console session rolls over SSE without refetching queries and still syncs mutations", async ({
  page,
}) => {
  test.slow();
  const binary = resolve("../bin/neosco-launcher");
  const dir = await mkdtemp(join(tmpdir(), "neosco-rollover-"));
  const env = {
    ...process.env,
    NEOSCO_DATA_DIR: join(dir, "data"),
    NEOSCO_PUBLIC_PORT: "0",
    NEOSCO_ADMIN_PORT: "20006",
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
    const url = await Promise.race([
      once(engine.stdout, "data").then(([data]) =>
        String(data).trim().split(" ").at(-1)!,
      ),
      closed.then(() => {
        throw Error("Temporary launcher stopped");
      }),
    ]);
    const origin = new URL(url).origin;
    await page.goto(url);
    await page
      .getByLabel("Setup code")
      .fill(
        execFileSync(binary, ["setup-code"], { env, encoding: "utf8" }).trim(),
      );
    await page.getByLabel("Username").fill("operator");
    await page.getByLabel("Password", { exact: true }).fill(randomUUID());
    await page.getByRole("button", { name: "Create administrator" }).click();
    await expect(page.getByText("No environments yet")).toBeVisible();
    await page
      .getByRole("button", { name: "Installation", exact: true })
      .click();
    await expect(
      page.getByRole("heading", { name: "Installation" }),
    ).toBeVisible();
    await expect(
      page.getByRole("heading", { name: "Installed runtimes" }),
    ).toBeVisible();
    // Wait for initial tab queries to settle before measuring idle rollovers.
    await page.waitForTimeout(1500);

    const idleCounts = {
      session: 0,
      overview: 0,
      runtimes: 0,
      rum: 0,
    };
    const eventCursors: (string | undefined)[] = [];
    const onRequest = (req: import("@playwright/test").Request) => {
      const pathname = new URL(req.url()).pathname;
      if (!pathname.startsWith("/neosco-launcher/api/v1/")) return;
      const endpoint = pathname.slice("/neosco-launcher/api/v1/".length);
      if (endpoint === "events") {
        eventCursors.push(req.headers()["last-event-id"]);
      } else if (endpoint in idleCounts) {
        idleCounts[endpoint as keyof typeof idleCounts]++;
      }
    };
    page.on("request", onRequest);
    // Hold the session idle across at least two 12-second SSE rollover cycles.
    await page.waitForTimeout(30500);
    page.off("request", onRequest);

    expect(eventCursors.length).toBeGreaterThanOrEqual(2);
    for (const cursor of eventCursors) {
      expect(cursor).toBeTruthy();
    }
    expect(idleCounts).toEqual({
      session: 0,
      overview: 0,
      runtimes: 0,
      rum: 0,
    });

    // Verify a real backend mutation still triggers live UI refresh via SSE.
    await page
      .getByRole("button", { name: "Environments", exact: true })
      .click();
    await expect(page.getByText("No environments yet")).toBeVisible();
    const session = await (
      await page.request.get(origin + "/neosco-launcher/api/v1/session")
    ).json();
    const created = await page.request.post(
      origin + "/neosco-launcher/api/v1/environments",
      {
        headers: {
          Origin: origin,
          "Content-Type": "application/json",
          "X-CSRF-Token": session.csrf,
        },
        data: { name: "Rollover Sync", key: "rollover-sync" },
      },
    );
    expect(created.status()).toBe(201);
    await expect(
      page.getByRole("heading", { name: "Rollover Sync" }),
    ).toBeVisible();
    await page.goto("about:blank");
  } finally {
    if (!engine.killed) engine.kill("SIGTERM");
    await closed;
    await rm(dir, { recursive: true, force: true });
  }
});

test("console theme syncs to desktop and meets WCAG contrast in light and dark modes", async ({
  page,
}) => {
  const binary = resolve("../bin/neosco-launcher");
  const dir = await mkdtemp(join(tmpdir(), "neosco-theme-test-"));
  const env = {
    ...process.env,
    NEOSCO_DATA_DIR: join(dir, "data"),
    NEOSCO_PUBLIC_PORT: "0",
    NEOSCO_ADMIN_PORT: "20006",
    NEOSCO_PORT_START: "20000",
    NEOSCO_PORT_END: "29999",
    NEOSCO_BLOCK_SIZE: "16",
    NEOSCO_COUNTRY_DATA_URLS: "off",
  };
  const synced: string[] = [];
  await page.exposeFunction("recordDesktopThemeSync", (theme: string) => {
    synced.push(theme);
  });
  await page.addInitScript(() => {
    const host = window as unknown as {
      __NEOSCO_DESKTOP__: boolean;
      __NEOSCO_DESKTOP_SYNC_THEME__: (theme: string) => void;
      recordDesktopThemeSync: (theme: string) => void;
    };
    host.__NEOSCO_DESKTOP__ = true;
    host.__NEOSCO_DESKTOP_SYNC_THEME__ = (theme: string) => {
      host.recordDesktopThemeSync(theme);
    };
  });
  const engine = spawn(binary, ["serve"], {
    env,
    stdio: ["ignore", "pipe", "inherit"],
  });
  const closed = once(engine, "close");
  try {
    const url = await Promise.race([
      once(engine.stdout, "data").then(([data]) =>
        String(data).trim().split(" ").at(-1)!,
      ),
      closed.then(() => {
        throw Error("Temporary launcher stopped");
      }),
    ]);
    await page.setViewportSize({ width: 1100, height: 760 });
    await page.goto(url);
    await expect(
      page.getByRole("heading", { name: "Set up your launcher" }),
    ).toBeVisible();

    const checkVisualAndTokens = async (mode: "light" | "dark") => {
      await page.emulateMedia({ colorScheme: mode });
      return page.evaluate(() => {
        const parseRgb = (css: string) => {
          const match = css.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)/);
          if (!match) throw new Error("Unexpected color: " + css);
          return [Number(match[1]), Number(match[2]), Number(match[3])] as [
            number,
            number,
            number,
          ];
        };
        const lum = ([r, g, b]: [number, number, number]) => {
          const [rl, gl, bl] = [r, g, b].map((v) => {
            const s = v / 255;
            return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
          });
          return 0.2126 * rl + 0.7152 * gl + 0.0722 * bl;
        };
        const contrast = (a: string, b: string) => {
          const [l1, l2] = [lum(parseRgb(a)), lum(parseRgb(b))].sort(
            (x, y) => y - x,
          );
          return (l1 + 0.05) / (l2 + 0.05);
        };
        const resolveColor = (value: string) => {
          const probe = document.createElement("span");
          probe.style.color = value;
          document.body.append(probe);
          const color = getComputedStyle(probe).color;
          probe.remove();
          return color;
        };
        const cardBg = resolveColor("var(--surface-card)");
        const placeholderColor = resolveColor("var(--text-placeholder)");
        const chartAllowed = resolveColor("var(--chart-allowed)");
        const chartDetected = resolveColor("var(--chart-detected)");
        const chartChallenged = resolveColor("var(--chart-challenged)");
        const chartBlocked = resolveColor("var(--chart-blocked)");
        const visual = document.querySelector(".visual");
        const dotImage = visual
          ? getComputedStyle(visual, "::before").backgroundImage
          : "";
        return {
          cardBg,
          dotImage,
          placeholderContrast: contrast(placeholderColor, cardBg),
          chartContrast: {
            allowed: contrast(chartAllowed, cardBg),
            detected: contrast(chartDetected, cardBg),
            challenged: contrast(chartChallenged, cardBg),
            blocked: contrast(chartBlocked, cardBg),
          },
        };
      });
    };

    const light = await checkVisualAndTokens("light");
    const dark = await checkVisualAndTokens("dark");
    expect(light.cardBg).toBe("rgb(255, 255, 255)");
    expect(dark.cardBg).toBe("rgb(23, 34, 55)");
    expect(light.dotImage).not.toBe(dark.dotImage);
    expect(light.placeholderContrast).toBeGreaterThanOrEqual(4.5);
    expect(dark.placeholderContrast).toBeGreaterThanOrEqual(4.5);
    for (const metrics of [light, dark]) {
      expect(metrics.chartContrast.allowed).toBeGreaterThanOrEqual(3.0);
      expect(metrics.chartContrast.detected).toBeGreaterThanOrEqual(3.0);
      expect(metrics.chartContrast.challenged).toBeGreaterThanOrEqual(3.0);
      expect(metrics.chartContrast.blocked).toBeGreaterThanOrEqual(3.0);
    }

    await page
      .getByLabel("Setup code")
      .fill(
        execFileSync(binary, ["setup-code"], { env, encoding: "utf8" }).trim(),
      );
    await page.getByLabel("Username").fill("operator");
    await page.getByLabel("Password", { exact: true }).fill(randomUUID());
    await page.getByRole("button", { name: "Create administrator" }).click();
    const switcher = page.getByLabel("Theme", { exact: true });
    await expect(switcher).toBeVisible();
    await switcher.selectOption("dark");
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await switcher.selectOption("light");
    await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
    await switcher.selectOption("system");
    await expect(page.locator("html")).toHaveAttribute("data-theme", "system");
    expect(synced.slice(-3)).toEqual(["dark", "light", "system"]);
  } finally {
    if (!engine.killed) engine.kill("SIGTERM");
    await closed;
    await rm(dir, { recursive: true, force: true });
  }
});

test("defers workspace and section chunks until needed and recovers from stale chunks", async ({
  page,
}) => {
  const binary = resolve("../bin/neosco-launcher");
  const dir = await mkdtemp(join(tmpdir(), "neosco-chunks-"));
  const env = {
    ...process.env,
    NEOSCO_DATA_DIR: join(dir, "data"),
    NEOSCO_PUBLIC_PORT: "0",
    NEOSCO_ADMIN_PORT: "20006",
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
  const jsRequests: string[] = [];
  page.on("request", (req) => {
    const pathname = new URL(req.url()).pathname;
    if (
      pathname.startsWith("/neosco-launcher/assets/") &&
      pathname.endsWith(".js")
    ) {
      jsRequests.push(pathname.split("/").at(-1)!);
    }
  });
  try {
    const url = await Promise.race([
      once(engine.stdout, "data").then(([data]) =>
        String(data).trim().split(" ").at(-1)!,
      ),
      closed.then(() => {
        throw Error("Temporary launcher stopped");
      }),
    ]);
    await page.goto(url);
    await expect(
      page.getByRole("heading", { name: "Set up your launcher" }),
    ).toBeVisible();

    // Unauthenticated entry loads only entry + vendor (no Workspace or admin sections).
    expect(jsRequests.some((f) => f.startsWith("index-"))).toBe(true);
    expect(jsRequests.some((f) => f.startsWith("vendor-"))).toBe(true);
    for (const deferred of [
      "Workspace-",
      "Applications-",
      "Traffic-",
      "Metrics-",
      "Alerts-",
      "Fleet-",
      "Security-",
      "Access-",
      "Status-",
      "SharedSecrets-",
      "Transfer-",
      "Diagnostics-",
      "HostService-",
      "Updates-",
      "Runtimes-",
    ]) {
      expect(
        jsRequests.some((f) => f.startsWith(deferred)),
        `unexpected eager load of ${deferred}`,
      ).toBe(false);
    }

    // Sign in and verify Workspace loads on demand, while unvisited sections stay deferred.
    await page
      .getByLabel("Setup code")
      .fill(
        execFileSync(binary, ["setup-code"], { env, encoding: "utf8" }).trim(),
      );
    await page.getByLabel("Username").fill("admin");
    await page.getByLabel("Password", { exact: true }).fill(randomUUID());
    await page.getByRole("button", { name: "Create administrator" }).click();
    await expect(page.getByText("No environments yet")).toBeVisible();
    expect(jsRequests.some((f) => f.startsWith("Workspace-"))).toBe(true);
    expect(jsRequests.some((f) => f.startsWith("Metrics-"))).toBe(false);

    // Navigate to Metrics and verify its chunk loads on demand.
    await page.getByRole("button", { name: "Metrics", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Metrics" })).toBeVisible();
    expect(jsRequests.some((f) => f.startsWith("Metrics-"))).toBe(true);

    // Simulate a stale chunk 404 after a launcher upgrade: first failure triggers reload
    // while staying on the Fleet route, second failure within the guard window falls back
    // cleanly to ErrorBoundary instead of looping.
    let failCount = 0;
    await page.route("**/neosco-launcher/assets/Fleet-*.js", (route) => {
      failCount++;
      return route.fulfill({ status: 404, body: "Not found" });
    });
    const reloaded = page.waitForEvent("load");
    await page.getByRole("button", { name: "Fleet", exact: true }).click();
    await reloaded;
    await expect(
      page.getByRole("heading", { name: "Something went wrong" }),
    ).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Reload page" }),
    ).toBeVisible();
    expect(failCount).toBe(2);

    // Recover by navigating to another section after the chunk is available again.
    await page.unroute("**/neosco-launcher/assets/Fleet-*.js");
    await page
      .getByRole("button", { name: "Environments", exact: true })
      .click();
    await expect(
      page.getByRole("heading", { name: "Environments", exact: true }),
    ).toBeVisible();

    await page.goto("about:blank");
  } finally {
    if (!engine.killed) engine.kill("SIGTERM");
    await closed;
    await rm(dir, { recursive: true, force: true });
  }
});

test("scoped SSE change events avoid unrelated refetches while syncing open tabs", async ({
  browser,
}) => {
  const binary = resolve("../bin/neosco-launcher");
  const dir = await mkdtemp(join(tmpdir(), "neosco-scoped-sse-"));
  const env = {
    ...process.env,
    NEOSCO_DATA_DIR: join(dir, "data"),
    NEOSCO_PUBLIC_PORT: "0",
    NEOSCO_ADMIN_PORT: "20007",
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
  const context = await browser.newContext();
  try {
    const url = await Promise.race([
      once(engine.stdout, "data").then(([data]) =>
        String(data).trim().split(" ").at(-1)!,
      ),
      closed.then(() => {
        throw Error("Temporary launcher stopped");
      }),
    ]);
    const origin = new URL(url).origin;
    const installTab = await context.newPage();
    await installTab.goto(url);
    await installTab
      .getByLabel("Setup code")
      .fill(
        execFileSync(binary, ["setup-code"], { env, encoding: "utf8" }).trim(),
      );
    await installTab.getByLabel("Username").fill("operator");
    await installTab.getByLabel("Password", { exact: true }).fill(randomUUID());
    await installTab
      .getByRole("button", { name: "Create administrator" })
      .click();
    await expect(installTab.getByText("No environments yet")).toBeVisible();
    await installTab
      .getByRole("button", { name: "Installation", exact: true })
      .click();
    await expect(
      installTab.getByRole("heading", { name: "Installed runtimes" }),
    ).toBeVisible();

    // Open a second tab viewing Environments to verify live cross-tab sync.
    const envTab = await context.newPage();
    await envTab.goto(url);
    await expect(envTab.getByText("No environments yet")).toBeVisible();

    // Let initial queries settle before recording per-mutation GETs.
    await installTab.waitForTimeout(500);

    const counts: Record<string, number> = {
      session: 0,
      rum: 0,
      "fleet/spokes": 0,
      runtimes: 0,
      logging: 0,
      service: 0,
      updates: 0,
      overview: 0,
    };
    const onRequest = (req: import("@playwright/test").Request) => {
      if (req.method() !== "GET") return;
      const pathname = new URL(req.url()).pathname;
      if (!pathname.startsWith("/neosco-launcher/api/v1/")) return;
      const endpoint = pathname.slice("/neosco-launcher/api/v1/".length);
      if (endpoint in counts) counts[endpoint]++;
    };
    installTab.on("request", onRequest);

    const session = await (
      await installTab.request.get(origin + "/neosco-launcher/api/v1/session")
    ).json();
    const created = await installTab.request.post(
      origin + "/neosco-launcher/api/v1/environments",
      {
        headers: {
          Origin: origin,
          "Content-Type": "application/json",
          "X-CSRF-Token": session.csrf,
        },
        data: { name: "Scoped Sync", key: "scoped-sync" },
      },
    );
    expect(created.status()).toBe(201);

    // Second tab updates live via scoped SSE event.
    await expect(
      envTab.getByRole("heading", { name: "Scoped Sync" }),
    ).toBeVisible();

    // Give the Installation tab time for any debounced refetches to fire.
    await installTab.waitForTimeout(300);
    installTab.off("request", onRequest);

    expect(counts).toEqual({
      session: 0,
      rum: 0,
      "fleet/spokes": 0,
      runtimes: 0,
      logging: 0,
      service: 0,
      updates: 0,
      overview: 1,
    });

    await installTab.goto("about:blank");
    await envTab.goto("about:blank");
  } finally {
    await context.close();
    if (!engine.killed) engine.kill("SIGTERM");
    await closed;
    await rm(dir, { recursive: true, force: true });
  }
});

test("SecOps lazy-loads tab chunks on demand and keeps admin editors out of non-admin sessions", async ({
  browser,
}) => {
  const binary = resolve("../bin/neosco-launcher");
  const dir = await mkdtemp(join(tmpdir(), "neosco-secops-lazy-"));
  const env = {
    ...process.env,
    NEOSCO_DATA_DIR: join(dir, "data"),
    NEOSCO_PUBLIC_PORT: "0",
    NEOSCO_ADMIN_PORT: "20008",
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
  const adminContext = await browser.newContext();
  const viewerContext = await browser.newContext();
  const trackAssets = (p: import("@playwright/test").Page) => {
    const requested: string[] = [];
    p.on("request", (req) => {
      const pathname = new URL(req.url()).pathname;
      if (
        pathname.startsWith("/neosco-launcher/assets/") &&
        pathname.endsWith(".js")
      ) {
        requested.push(pathname.split("/").at(-1)!);
      }
    });
    return requested;
  };
  try {
    const url = await Promise.race([
      once(engine.stdout, "data").then(([data]) =>
        String(data).trim().split(" ").at(-1)!,
      ),
      closed.then(() => {
        throw Error("Temporary launcher stopped");
      }),
    ]);
    const origin = new URL(url).origin;

    // 1. Admin session: verify SecOps loads Traffic + SecurityRulesEditor only on initial open.
    const adminPage = await adminContext.newPage();
    const adminJs = trackAssets(adminPage);
    await adminPage.goto(url);
    await adminPage
      .getByLabel("Setup code")
      .fill(
        execFileSync(binary, ["setup-code"], { env, encoding: "utf8" }).trim(),
      );
    await adminPage.getByLabel("Username").fill("admin");
    await adminPage.getByLabel("Password", { exact: true }).fill(randomUUID());
    await adminPage
      .getByRole("button", { name: "Create administrator" })
      .click();
    await expect(adminPage.getByText("No environments yet")).toBeVisible();

    // Create an environment and a non-admin viewer account via API.
    const adminSession = await (
      await adminPage.request.get(origin + "/neosco-launcher/api/v1/session")
    ).json();
    const viewerPassword = randomUUID();
    const envCreated = await adminPage.request.post(
      origin + "/neosco-launcher/api/v1/environments",
      {
        headers: {
          Origin: origin,
          "Content-Type": "application/json",
          "X-CSRF-Token": adminSession.csrf,
        },
        data: { name: "SecOps Lab", key: "secops-lab" },
      },
    );
    expect(envCreated.status()).toBe(201);
    const viewerCreated = await adminPage.request.post(
      origin + "/neosco-launcher/api/v1/users",
      {
        headers: {
          Origin: origin,
          "Content-Type": "application/json",
          "X-CSRF-Token": adminSession.csrf,
        },
        data: {
          username: "viewer",
          create: true,
          password: viewerPassword,
          disabled: false,
          global: false,
          roles: { "secops-lab": "viewer" },
        },
      },
    );
    expect(viewerCreated.status()).toBe(204);

    // Open SecOps as admin: lands on Security rules tab.
    await adminPage
      .getByRole("button", { name: "SecOps", exact: true })
      .click();
    await expect(
      adminPage.getByRole("heading", { name: "SecOps", exact: true }),
    ).toBeVisible();
    await expect(adminPage.getByText(/No networks loaded/)).toBeVisible();
    expect(adminJs.some((f) => f.startsWith("Traffic-"))).toBe(true);
    expect(adminJs.some((f) => f.startsWith("SecurityRulesEditor-"))).toBe(
      true,
    );
    for (const unvisited of [
      "WafEditor-",
      "ErrorPages-",
      "Analytics-",
      "LiveTraffic-",
      "Blocklist-",
    ]) {
      expect(
        adminJs.some((f) => f.startsWith(unvisited)),
        `unexpected eager load of ${unvisited} on initial admin SecOps visit`,
      ).toBe(false);
    }

    // Switching tabs loads each admin subview chunk on demand.
    await adminPage.getByRole("link", { name: "WAF", exact: true }).click();
    await expect(adminPage.getByLabel("WAF mode")).toBeVisible();
    expect(adminJs.some((f) => f.startsWith("WafEditor-"))).toBe(true);
    expect(adminJs.some((f) => f.startsWith("ErrorPages-"))).toBe(false);
    expect(adminJs.some((f) => f.startsWith("Blocklist-"))).toBe(false);

    await adminPage
      .getByRole("link", { name: "Error pages", exact: true })
      .click();
    await expect(
      adminPage.getByText(/Customize the HTML shown to visitors/),
    ).toBeVisible();
    expect(adminJs.some((f) => f.startsWith("ErrorPages-"))).toBe(true);
    expect(adminJs.some((f) => f.startsWith("Blocklist-"))).toBe(false);

    await adminPage
      .getByRole("link", { name: "Blocklist", exact: true })
      .click();
    await expect(
      adminPage.getByRole("heading", { name: "Temporary bans" }),
    ).toBeVisible();
    expect(adminJs.some((f) => f.startsWith("Blocklist-"))).toBe(true);
    expect(adminJs.some((f) => f.startsWith("Analytics-"))).toBe(false);
    expect(adminJs.some((f) => f.startsWith("LiveTraffic-"))).toBe(false);

    // 2. Non-admin viewer session: lands on Live traffic and never downloads admin editors.
    const viewerPage = await viewerContext.newPage();
    const viewerJs = trackAssets(viewerPage);
    await viewerPage.goto(url);
    await viewerPage.getByLabel("Username").fill("viewer");
    await viewerPage
      .getByLabel("Password", { exact: true })
      .fill(viewerPassword);
    await viewerPage.getByRole("button", { name: "Sign in" }).click();
    await expect(
      viewerPage.getByRole("heading", { name: "SecOps Lab" }),
    ).toBeVisible();

    await viewerPage
      .getByRole("button", { name: "SecOps", exact: true })
      .click();
    await expect(
      viewerPage.getByRole("heading", { name: "SecOps", exact: true }),
    ).toBeVisible();
    await expect(
      viewerPage.getByRole("link", { name: "Live traffic", exact: true }),
    ).toHaveAttribute("aria-current", "page");
    await expect
      .poll(() => viewerJs.some((f) => f.startsWith("LiveTraffic-")))
      .toBe(true);
    expect(viewerJs.some((f) => f.startsWith("Traffic-"))).toBe(true);
    for (const forbidden of [
      "SecurityRulesEditor-",
      "WafEditor-",
      "ErrorPages-",
      "Blocklist-",
      "PolicyInputs-",
      "Analytics-",
    ]) {
      expect(
        viewerJs.some((f) => f.startsWith(forbidden)),
        `unexpected load of ${forbidden} for non-admin on Live traffic`,
      ).toBe(false);
    }

    // Switching to Analytics loads Analytics chunk while keeping all admin chunks unfetched.
    await viewerPage
      .getByRole("link", { name: "Analytics", exact: true })
      .click();
    await expect(
      viewerPage.getByRole("combobox", { name: "Analytics scope" }),
    ).toBeVisible();
    expect(viewerJs.some((f) => f.startsWith("Analytics-"))).toBe(true);
    for (const adminOnly of [
      "SecurityRulesEditor-",
      "WafEditor-",
      "ErrorPages-",
      "Blocklist-",
      "PolicyInputs-",
    ]) {
      expect(
        viewerJs.some((f) => f.startsWith(adminOnly)),
        `unexpected load of admin chunk ${adminOnly} in non-admin session`,
      ).toBe(false);
    }

    await adminPage.goto("about:blank");
    await viewerPage.goto("about:blank");
  } finally {
    await adminContext.close();
    await viewerContext.close();
    if (!engine.killed) engine.kill("SIGTERM");
    await closed;
    await rm(dir, { recursive: true, force: true });
  }
});
