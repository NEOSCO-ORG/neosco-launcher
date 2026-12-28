import assert from "node:assert/strict";
import test from "node:test";
import { checkHtmlSource, checkScriptSource } from "./check-tokens.mjs";

test("checkScriptSource rejects raw color functions, hex colors, and DOM style mutations", () => {
  const source = [
    'const colorA = "rgb(186, 99, 0)";',
    'const colorB = "rgba(0, 0, 0, 0.5)";',
    'const colorC = "hsl(210, 50%, 40%)";',
    'const colorD = "oklch(0.6 0.15 45)";',
    'const hex = "#ba6300";',
    'el.style.color = "var(--text-primary)";',
    'el?.style.setProperty("--x", "1");',
    'el.style["display"] = "none";',
    'el.setAttribute("style", "color: red");',
    '<div style="color: red" />',
  ].join("\n");

  const violations = checkScriptSource(source, "ui/src/example.tsx");

  assert.equal(violations.length, 10);
  assert.match(violations[0], /^ui\/src\/example\.tsx:1:.*rgb\(\)/);
  assert.match(violations[1], /^ui\/src\/example\.tsx:2:.*rgba\(\)/);
  assert.match(violations[2], /^ui\/src\/example\.tsx:3:.*hsl\(\)/);
  assert.match(violations[3], /^ui\/src\/example\.tsx:4:.*oklch\(\)/);
  assert.match(violations[4], /^ui\/src\/example\.tsx:5:.*#ba6300/);
  assert.match(violations[5], /^ui\/src\/example\.tsx:6:.*\.style/);
  assert.match(violations[6], /^ui\/src\/example\.tsx:7:.*\.style/);
  assert.match(violations[7], /^ui\/src\/example\.tsx:8:.*\.style/);
  assert.match(violations[8], /^ui\/src\/example\.tsx:9:.*setAttribute/);
  assert.match(violations[9], /^ui\/src\/example\.tsx:10:.*inline style/);
});

test("checkScriptSource preserves SVG url(#id), style variable declarations, and comment stripping", () => {
  const source = [
    'const fill = "url(#face)";',
    "const style = window.getComputedStyle(el);",
    "let style = getStyle();",
    "var style = fallbackStyle;",
    "// rgb(255, 0, 0) #ff0000 el.style.color = 'red'",
    "/*",
    '  el.setAttribute("style", "display:none");',
    "*/",
    'const ok = "var(--status-warning-text)";',
  ].join("\n");

  const violations = checkScriptSource(source, "ui/src/clean.ts");
  assert.deepEqual(violations, []);
});

test("checkHtmlSource rejects inline styles, <style> blocks, and raw colors while preserving comment line numbers", () => {
  const html = [
    "<!doctype html>",
    "<!--",
    '  <div style="color: #ff0000">commented out</div>',
    "  <style>body { color: rgb(0, 0, 0); }</style>",
    "-->",
    '<div style="display: none">hidden</div>',
    "<style>.x { color: red; }</style>",
    '<svg fill="#abcdef" stroke="rgba(1, 2, 3, 0.5)"></svg>',
  ].join("\n");

  const violations = checkHtmlSource(html, "ui/index.html");

  assert.equal(violations.length, 4);
  assert.match(violations[0], /^ui\/index\.html:6:.*inline style attribute/);
  assert.match(violations[1], /^ui\/index\.html:7:.*<style> block/);
  assert.match(violations[2], /^ui\/index\.html:8:.*#abcdef/);
  assert.match(violations[3], /^ui\/index\.html:8:.*rgba\(\)/);
});

test("checkHtmlSource allows clean HTML with data-style attributes and SVG url(#id)", () => {
  const html = [
    "<!doctype html>",
    '<div data-style="compact"><svg><path fill="url(#face)" /></svg></div>',
  ].join("\n");

  const violations = checkHtmlSource(html, "desktop/src-tauri/ui/index.html");
  assert.deepEqual(violations, []);
});
