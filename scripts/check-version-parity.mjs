import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const repoRoot = path.resolve(__dirname, '..');

const cargoTomlPath = path.join(repoRoot, 'Cargo.toml');
const tauriConfPath = path.join(repoRoot, 'desktop', 'src-tauri', 'tauri.conf.json');
const uiPkgPath = path.join(repoRoot, 'ui', 'package.json');

const cargoToml = fs.readFileSync(cargoTomlPath, 'utf8');
const cargoMatch = cargoToml.match(/^\s*version\s*=\s*"([^"]+)"/m);
if (!cargoMatch) {
  console.error(`Failed to parse workspace version from ${cargoTomlPath}`);
  process.exit(1);
}
const cargoVersion = cargoMatch[1].trim();

const tauriConf = JSON.parse(fs.readFileSync(tauriConfPath, 'utf8'));
const tauriVersion = String(tauriConf.version ?? '').trim();

const uiPkg = JSON.parse(fs.readFileSync(uiPkgPath, 'utf8'));
const uiVersion = String(uiPkg.version ?? '').trim();

const semverRegex = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
for (const [label, version] of [
  ['Cargo.toml', cargoVersion],
  ['desktop/src-tauri/tauri.conf.json', tauriVersion],
  ['ui/package.json', uiVersion],
]) {
  if (!semverRegex.test(version)) {
    console.error(`Invalid semver version '${version}' in ${label}`);
    process.exit(1);
  }
}

if (cargoVersion !== tauriVersion || cargoVersion !== uiVersion) {
  console.error(
    `Version mismatch across manifests: Cargo.toml=${cargoVersion}, tauri.conf.json=${tauriVersion}, ui/package.json=${uiVersion}`,
  );
  process.exit(1);
}

console.log(`Version parity check passed: ${cargoVersion}`);
