import { readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, extname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { JSDOM } from 'jsdom';

const distDir = resolve(process.cwd(), 'dist');

function walk(dir) {
  const entries = readdirSync(dir);
  const files = [];
  for (const entry of entries) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) {
      files.push(...walk(full));
    } else {
      files.push(full);
    }
  }
  return files;
}

const forbiddenPatterns = [
  /fonts\.googleapis\.com/i,
  /fonts\.gstatic\.com/i,
  /https?:\/\/cdn\./i,
  /https?:\/\/unpkg\.com/i,
  /https?:\/\/cdn\.jsdelivr\.net/i,
  /https?:\/\/cdnjs\.cloudflare\.com/i,
  /@import\s+url\((['"]?)https?:\/\//i,
  /url\((['"]?)https?:\/\/[^)'"]*\.(woff2?|ttf|otf|eot)/i,
  /<link[^>]+href=(['"])https?:\/\//i,
];

const files = walk(distDir);
if (files.length === 0) {
  console.error('ERROR: dist directory is empty');
  process.exit(1);
}

const woff2Files = files.filter((f) => extname(f) === '.woff2');
if (woff2Files.length === 0) {
  console.error('ERROR: Expected bundled self-hosted .woff2 fonts in dist');
  process.exit(1);
}

const textExtensions = new Set(['.html', '.css', '.js']);
const violations = [];

for (const file of files) {
  if (!textExtensions.has(extname(file))) {
    continue;
  }
  const content = readFileSync(file, 'utf8');
  for (const pattern of forbiddenPatterns) {
    const match = content.match(pattern);
    if (match) {
      violations.push({ file, pattern: pattern.toString(), match: match[0] });
    }
  }
}

if (violations.length > 0) {
  console.error('ERROR: External CDN or font references found in dist:', violations);
  process.exit(1);
}

// 1. Check built ES chunks for circular static imports (causes TDZ / undefined React runtime errors)
const jsFiles = files.filter((f) => extname(f) === '.js');
const graph = new Map();
for (const file of jsFiles) {
  const code = readFileSync(file, 'utf8');
  const deps = [];
  const importRe = /\bfrom\s*["']\.\/([^"']+\.js)["']|\bimport\s*["']\.\/([^"']+\.js)["']/g;
  for (const m of code.matchAll(importRe)) {
    const dep = m[1] || m[2];
    if (dep) deps.push(dep);
  }
  graph.set(basename(file), deps);
}

const visited = new Set();
const onStack = new Set();
function detectCycle(node, stack) {
  if (onStack.has(node)) {
    const start = stack.indexOf(node);
    const cycle = [...stack.slice(start), node].join(' -> ');
    console.error(`ERROR: Circular ESM chunk import detected in built dist/: ${cycle}`);
    process.exit(1);
  }
  if (visited.has(node)) return;
  visited.add(node);
  onStack.add(node);
  for (const dep of graph.get(node) ?? []) {
    detectCycle(dep, [...stack, node]);
  }
  onStack.delete(node);
}
for (const chunk of graph.keys()) {
  detectCycle(chunk, []);
}

// 2. Execute the actual built entry chunk in jsdom to catch runtime/module-init crashes
const indexHtml = readFileSync(join(distDir, 'index.html'), 'utf8');
const entryMatch = indexHtml.match(/<script[^>]+type="module"[^>]+src="[^"]*\/(assets\/[^"]+\.js)"/);
if (!entryMatch?.[1]) {
  console.error('ERROR: Built dist/index.html is missing module entry script.');
  process.exit(1);
}

const dom = new JSDOM(
  '<!doctype html><html><head></head><body><div id="root"></div></body></html>',
  { url: 'http://127.0.0.1/neosco-launcher/' },
);
Object.assign(globalThis, {
  window: dom.window,
  document: dom.window.document,
  Element: dom.window.Element,
  HTMLElement: dom.window.HTMLElement,
  SVGElement: dom.window.SVGElement,
  Node: dom.window.Node,
  Document: dom.window.Document,
  ShadowRoot: dom.window.ShadowRoot,
  DocumentFragment: dom.window.DocumentFragment,
  Text: dom.window.Text,
  HTMLInputElement: dom.window.HTMLInputElement,
  HTMLTextAreaElement: dom.window.HTMLTextAreaElement,
  KeyboardEvent: dom.window.KeyboardEvent,
  MouseEvent: dom.window.MouseEvent,
  Event: dom.window.Event,
  CustomEvent: dom.window.CustomEvent,
  MessageEvent: dom.window.MessageEvent,
  Headers: Headers,
  MutationObserver: dom.window.MutationObserver,
  getComputedStyle: dom.window.getComputedStyle.bind(dom.window),
  requestAnimationFrame: (cb) => setTimeout(cb, 0),
  cancelAnimationFrame: (id) => clearTimeout(id),
});
if (!globalThis.navigator) {
  Object.defineProperty(globalThis, 'navigator', {
    value: dom.window.navigator,
    configurable: true,
  });
}
dom.window.matchMedia = (q) => ({
  matches: q.includes('min-width: 1280px'),
  media: q,
  onchange: null,
  addListener: () => {},
  removeListener: () => {},
  addEventListener: () => {},
  removeEventListener: () => {},
  dispatchEvent: () => false,
});
globalThis.matchMedia = dom.window.matchMedia;
globalThis.ResizeObserver = class {
  observe() {}
  unobserve() {}
  disconnect() {}
};
dom.window.Element.prototype.scrollIntoView = () => {};
globalThis.fetch = async (input) => {
  const url = String(input);
  const json = (obj) =>
    new Response(JSON.stringify(obj), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  if (url.includes('/auth/session')) {
    return json({
      authMode: 'password',
      setupRequired: false,
      authenticated: true,
      totpEnabled: false,
      launcherVersion: '0.1.0',
      tlsActive: false,
      publicAdminUi: false,
    });
  }
  return json([]);
};

const runtimeErrors = [];
dom.window.addEventListener('error', (ev) => {
  runtimeErrors.push(ev.error || ev.message);
});
dom.window.addEventListener('unhandledrejection', (ev) => {
  runtimeErrors.push(ev.reason);
});

await import(pathToFileURL(join(distDir, entryMatch[1])).href);
await new Promise((r) => setTimeout(r, 150));

if (runtimeErrors.length > 0) {
  console.error('ERROR: Built UI bundle threw runtime error on boot:', runtimeErrors);
  process.exit(1);
}
const renderedText = dom.window.document.getElementById('root')?.textContent ?? '';
if (!renderedText.includes('Neosco Launcher')) {
  console.error(`ERROR: Built UI bundle failed to mount Neosco Launcher (text="${renderedText}")`);
  process.exit(1);
}

console.log(
  `Zero-CDN & bundle boot check passed: ${files.length} files scanned, ${woff2Files.length} self-hosted .woff2 assets bundled, 0 external CDN/font references, 0 chunk cycles, production bundle mounted cleanly.`,
);

// The mounted app keeps polling (workspace refresh) and jsdom keeps the event
// loop alive; this is a one-shot validation, so terminate explicitly.
dom.window.close();
process.exit(0);
