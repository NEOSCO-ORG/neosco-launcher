import { readdir, readFile, stat } from "node:fs/promises";
import { join } from "node:path";

const distDir = "dist";
const assetsDir = join(distDir, "assets");
const maxEntryBytes = 100_000;
const maxApplicationsBytes = 60_000;
const maxTrafficBytes = 20_000;
const maxChunkBytes = 500_000;

const requiredLazyPrefixes = [
  "Workspace-",
  "Applications-",
  "Databases-",
  "Sources-",
  "Backups-",
  "Deployment-",
  "Traffic-",
  "SecurityRulesEditor-",
  "WafEditor-",
  "ErrorPages-",
  "Analytics-",
  "LiveTraffic-",
  "Blocklist-",
  "Fleet-",
  "Alerts-",
  "Metrics-",
  "Runtimes-",
  "Access-",
  "Updates-",
  "SharedSecrets-",
  "Status-",
  "Security-",
  "Transfer-",
  "HostService-",
  "Diagnostics-",
];

const indexHtml = await readFile(join(distDir, "index.html"), "utf8");
const entryMatch = indexHtml.match(
  /<script[^>]+src="\/neosco-launcher\/assets\/(index-[^"]+\.js)"/,
);
if (!entryMatch) {
  throw new Error(
    "dist/index.html does not reference an entry JS chunk under /neosco-launcher/assets/",
  );
}
const entryFile = entryMatch[1];

const files = await readdir(assetsDir);
const jsFiles = files.filter((f) => f.endsWith(".js"));

const entryStat = await stat(join(assetsDir, entryFile));
if (entryStat.size > maxEntryBytes) {
  throw new Error(
    `Entry chunk ${entryFile} is ${entryStat.size} bytes, exceeding the ${maxEntryBytes}-byte budget`,
  );
}

for (const file of jsFiles) {
  const { size } = await stat(join(assetsDir, file));
  if (size > maxChunkBytes) {
    throw new Error(
      `Chunk ${file} is ${size} bytes, exceeding the ${maxChunkBytes}-byte limit`,
    );
  }
  if (file.startsWith("Applications-") && size > maxApplicationsBytes) {
    throw new Error(
      `Applications chunk ${file} is ${size} bytes, exceeding the ${maxApplicationsBytes}-byte budget`,
    );
  }
  if (file.startsWith("Traffic-") && size > maxTrafficBytes) {
    throw new Error(
      `Traffic chunk ${file} is ${size} bytes, exceeding the ${maxTrafficBytes}-byte budget`,
    );
  }
}

if (!jsFiles.some((f) => f.startsWith("vendor-"))) {
  throw new Error("Expected a separate vendor-*.js chunk in dist/assets/");
}

for (const prefix of requiredLazyPrefixes) {
  if (!jsFiles.some((f) => f.startsWith(prefix))) {
    throw new Error(
      `Expected a lazy chunk starting with ${prefix} in dist/assets/`,
    );
  }
}

const licenses = await readFile(join(assetsDir, "licenses.txt"), "utf8");
if (!licenses.includes("## Neosco Launcher") || licenses.trim().length === 0) {
  throw new Error("dist/assets/licenses.txt is missing or incomplete");
}
