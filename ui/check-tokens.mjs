import { readdir, readFile } from "node:fs/promises";
import { join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const tokensPath = fileURLToPath(
  new URL("../desktop/src-tauri/ui/tokens.css", import.meta.url),
);
const targetPaths = [
  fileURLToPath(new URL("../desktop/src-tauri/ui/style.css", import.meta.url)),
  fileURLToPath(new URL("./src/style.css", import.meta.url)),
];
const extraScriptPaths = [
  fileURLToPath(new URL("../desktop/src-tauri/ui/main.js", import.meta.url)),
];
const htmlTargetPaths = [
  fileURLToPath(new URL("../desktop/src-tauri/ui/index.html", import.meta.url)),
  fileURLToPath(new URL("./index.html", import.meta.url)),
];
const scriptRootDir = fileURLToPath(new URL("./src", import.meta.url));

function stripCommentsPreserveLines(css) {
  return css.replace(/\/\*[\s\S]*?\*\//g, (match) =>
    match.replace(/[^\n]/g, " "),
  );
}

function stripScriptCommentsPreserveLines(source) {
  return source.replace(/\/\*[\s\S]*?\*\/|(?<![:\\])\/\/[^\n]*/g, (match) =>
    match.replace(/[^\n]/g, " "),
  );
}

function stripHtmlCommentsPreserveLines(html) {
  return html.replace(/<!--[\s\S]*?-->/g, (match) =>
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

async function collectScriptFiles(dir) {
  const entries = await readdir(dir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const fullPath = join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await collectScriptFiles(fullPath)));
    } else if (
      entry.isFile() &&
      (entry.name.endsWith(".ts") || entry.name.endsWith(".tsx"))
    ) {
      files.push(fullPath);
    }
  }
  return files.sort();
}

const hexColorPattern =
  /#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})(?![0-9a-zA-Z_-])/g;
const colorFunctionPattern = /\b(rgba?|hsla?|oklch)\s*\(/gi;
const lightDarkPattern = /\blight-dark\s*\(/i;
const customPropDeclPattern = /(?:^|[{;\s])(--[a-zA-Z0-9_-]+)\s*:/g;
const varRefPattern = /\bvar\(\s*(--[a-zA-Z0-9_-]+)/g;
const svgUrlFragmentPattern = /\burl\(\s*#[^)]+\)/g;
const inlineStyleAttrPattern = /(?<![.\w-])style\s*=\s*(?:\{|["'])/i;
const jsStyleDeclPattern = /\b(?:const|let|var)\s+style\s*=/;
const domStyleAccessPattern = /(?:\?\.|\.)style(?:\.[a-zA-Z_$][\w$]*|\[)/;
const setAttributeStylePattern = /\bsetAttribute\s*\(\s*["'`]style["'`]/i;
const htmlInlineStyleAttrPattern = /(?<![.\w-])style\s*=/i;
const htmlStyleTagPattern = /<style\b/i;

export function checkCssSource(raw, displayPath, canonicalTokens) {
  const violations = [];
  const noComments = stripCommentsPreserveLines(raw);
  const cleaned = stripQuotedStringsPreserveLines(noComments);
  const localTokens = extractTokenNames(cleaned);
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

    for (const varMatch of valueFragment.matchAll(varRefPattern)) {
      const tokenName = varMatch[1];
      if (!canonicalTokens.has(tokenName) && !localTokens.has(tokenName)) {
        violations.push(
          `${displayPath}:${lineNumber}: undefined CSS variable ${tokenName}`,
        );
      }
    }

    for (const fnMatch of valueFragment.matchAll(colorFunctionPattern)) {
      violations.push(
        `${displayPath}:${lineNumber}: raw color function ${fnMatch[1]}() is forbidden outside tokens.css`,
      );
    }

    for (const hexMatch of valueFragment.matchAll(hexColorPattern)) {
      violations.push(
        `${displayPath}:${lineNumber}: raw hex color literal ${hexMatch[0]} is forbidden outside tokens.css`,
      );
    }
  }

  return violations;
}

export function checkScriptSource(raw, displayPath) {
  const violations = [];
  const noComments = stripScriptCommentsPreserveLines(raw);
  const lines = noComments.split("\n");

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const lineNumber = i + 1;

    const lineWithoutUrls = line.replace(svgUrlFragmentPattern, (match) =>
      " ".repeat(match.length),
    );
    for (const hexMatch of lineWithoutUrls.matchAll(hexColorPattern)) {
      violations.push(
        `${displayPath}:${lineNumber}: hardcoded hex color literal ${hexMatch[0]} is forbidden outside tokens.css`,
      );
    }

    for (const fnMatch of lineWithoutUrls.matchAll(colorFunctionPattern)) {
      violations.push(
        `${displayPath}:${lineNumber}: raw color function ${fnMatch[1]}() is forbidden outside tokens.css`,
      );
    }

    if (inlineStyleAttrPattern.test(line) && !jsStyleDeclPattern.test(line)) {
      violations.push(
        `${displayPath}:${lineNumber}: inline style attribute is forbidden under strict CSP`,
      );
    }

    if (domStyleAccessPattern.test(line)) {
      violations.push(
        `${displayPath}:${lineNumber}: DOM .style mutation is forbidden under strict CSP`,
      );
    }

    if (setAttributeStylePattern.test(line)) {
      violations.push(
        `${displayPath}:${lineNumber}: setAttribute("style", ...) is forbidden under strict CSP`,
      );
    }
  }

  return violations;
}

export function checkHtmlSource(raw, displayPath) {
  const violations = [];
  const noComments = stripHtmlCommentsPreserveLines(raw);
  const lines = noComments.split("\n");

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const lineNumber = i + 1;

    const lineWithoutUrls = line.replace(svgUrlFragmentPattern, (match) =>
      " ".repeat(match.length),
    );
    for (const hexMatch of lineWithoutUrls.matchAll(hexColorPattern)) {
      violations.push(
        `${displayPath}:${lineNumber}: hardcoded hex color literal ${hexMatch[0]} is forbidden in HTML`,
      );
    }

    for (const fnMatch of lineWithoutUrls.matchAll(colorFunctionPattern)) {
      violations.push(
        `${displayPath}:${lineNumber}: raw color function ${fnMatch[1]}() is forbidden in HTML`,
      );
    }

    if (htmlInlineStyleAttrPattern.test(line)) {
      violations.push(
        `${displayPath}:${lineNumber}: inline style attribute is forbidden under strict CSP`,
      );
    }

    if (htmlStyleTagPattern.test(line)) {
      violations.push(
        `${displayPath}:${lineNumber}: inline <style> block is forbidden under strict CSP`,
      );
    }
  }

  return violations;
}

async function main() {
  const tokensCss = await readFile(tokensPath, "utf8");
  const canonicalTokens = extractTokenNames(tokensCss);
  if (canonicalTokens.size === 0) {
    throw new Error(
      `Expected CSS custom properties in ${relative(repoRoot, tokensPath)}`,
    );
  }

  const violations = [];

  for (const filePath of targetPaths) {
    const raw = await readFile(filePath, "utf8");
    const displayPath = relative(repoRoot, filePath);
    violations.push(...checkCssSource(raw, displayPath, canonicalTokens));
  }

  const scriptFiles = [
    ...(await collectScriptFiles(scriptRootDir)),
    ...extraScriptPaths,
  ];
  for (const filePath of scriptFiles) {
    const raw = await readFile(filePath, "utf8");
    const displayPath = relative(repoRoot, filePath);
    violations.push(...checkScriptSource(raw, displayPath));
  }

  for (const filePath of htmlTargetPaths) {
    const raw = await readFile(filePath, "utf8");
    const displayPath = relative(repoRoot, filePath);
    violations.push(...checkHtmlSource(raw, displayPath));
  }

  if (violations.length > 0) {
    console.error("CSS token check failed:");
    for (const violation of violations) {
      console.error(`  ${violation}`);
    }
    process.exit(1);
  }
}

if (
  process.argv[1] &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  await main();
}
