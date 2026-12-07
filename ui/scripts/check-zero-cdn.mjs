import { readdirSync, readFileSync, statSync } from 'node:fs';
import { extname, join, resolve } from 'node:path';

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

console.log(
  `Zero-CDN check passed: ${files.length} files scanned, ${woff2Files.length} self-hosted .woff2 assets bundled, 0 external CDN/font references.`,
);
