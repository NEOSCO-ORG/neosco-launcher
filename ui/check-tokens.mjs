import { readFile } from "node:fs/promises";
import { relative } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const tokensPath = fileURLToPath(
  new URL("../desktop/src-tauri/ui/tokens.css", import.meta.url),
);
const targetPaths = [
  fileURLToPath(new URL("../desktop/src-tauri/ui/style.css", import.meta.url)),
  fileURLToPath(new URL("./src/style.css", import.meta.url)),
];

function stripCommentsPreserveLines(css) {
  return css.replace(/\/\*[\s\S]*?\*\//g, (match) =>
    match.replace(/[^\n]/g, " "),
  );
}

function stripQuotedStringsPreserveLines(css) {
  return css.replace(/(["'])(?:\\.|(?!\1)[^\\\n])*\1/g, (match) =>
    " ".repeat(match.length),
  );
}

function extractTokenNames(css) {
  const cleaned = stripCommentsPreserveLines(css);
  const tokens = new Set();
  for (const match of cleaned.matchAll(/(--[a-zA-Z0-9_-]+)\s*:/g)) {
    tokens.add(match[1]);
  }
  return tokens;
}

const tokensCss = await readFile(tokensPath, "utf8");
const canonicalTokens = extractTokenNames(tokensCss);
if (canonicalTokens.size === 0) {
  throw new Error(
    `Expected CSS custom properties in ${relative(repoRoot, tokensPath)}`,
  );
}

const hexColorPattern =
  /#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})(?![0-9a-zA-Z_-])/g;
const lightDarkPattern = /\blight-dark\s*\(/i;
const customPropDeclPattern = /(?:^|[{;\s])(--[a-zA-Z0-9_-]+)\s*:/g;

const violations = [];

for (const filePath of targetPaths) {
  const raw = await readFile(filePath, "utf8");
  const displayPath = relative(repoRoot, filePath);
  const noComments = stripCommentsPreserveLines(raw);
  const cleaned = stripQuotedStringsPreserveLines(noComments);
  const lines = cleaned.split("\n");

  let inValue = false;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const lineNumber = i + 1;

    if (lightDarkPattern.test(line)) {
      violations.push(
        `${displayPath}:${lineNumber}: inline light-dark() declaration is forbidden outside tokens.css`,
      );
    }

    for (const propMatch of line.matchAll(customPropDeclPattern)) {
      if (canonicalTokens.has(propMatch[1])) {
        violations.push(
          `${displayPath}:${lineNumber}: re-declares tokens.css variable ${propMatch[1]}`,
        );
      }
    }

    // Extract portions of this line that belong to CSS property values so ID
    // selectors such as #app are not flagged as hex color literals.
    let valueFragment = "";
    let j = 0;
    while (j < line.length) {
      const ch = line[j];
      if (!inValue) {
        if (ch === ":" && line[j + 1] !== ":" && !line.slice(j).includes("{")) {
          inValue = true;
        }
      } else if (ch === ";" || ch === "}") {
        inValue = false;
      } else {
        valueFragment += ch;
      }
      j += 1;
    }

    for (const hexMatch of valueFragment.matchAll(hexColorPattern)) {
      violations.push(
        `${displayPath}:${lineNumber}: raw hex color literal ${hexMatch[0]} is forbidden outside tokens.css`,
      );
    }
  }
}

if (violations.length > 0) {
  console.error("CSS token check failed:");
  for (const violation of violations) {
    console.error(`  ${violation}`);
  }
  process.exit(1);
}
