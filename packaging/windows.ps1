$ErrorActionPreference = "Stop"
$version = $env:VERSION
New-Item -ItemType Directory -Force bin | Out-Null
Copy-Item dist/neosco-launcher-windows-amd64.exe bin/neosco-launcher.exe
$expected = "neosco-launcher $version+" + $env:COMMIT.Substring(0,12)
if ((& bin/neosco-launcher.exe version) -ne $expected) { throw "Incorrect engine version" }
if ((& bin/owned/neosco-launcher-windows-amd64.exe version) -ne $expected) { throw "Incorrect owned engine version" }
$archive = "dist/neosco-launcher-$version-windows-amd64.zip"
Remove-Item -ErrorAction SilentlyContinue $archive
$stage = "bin/windows-zip"
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force $stage | Out-Null
Copy-Item dist/neosco-launcher-windows-amd64.exe "$stage/neosco-launcher.exe"
Copy-Item LICENSE "$stage/LICENSE"
Compress-Archive -Path "$stage/*" -DestinationPath $archive
$makensis = "${env:ProgramFiles(x86)}\NSIS\makensis.exe"
if (-not (Test-Path $makensis)) {
  choco install nsis --yes --no-progress
  if ($LASTEXITCODE) { throw "NSIS installation failed" }
}
$installer = "dist/neosco-launcher-$version-windows-amd64-setup.exe"
Remove-Item -ErrorAction SilentlyContinue $installer
Push-Location packaging
try {
  & $makensis "/DVERSION=$version" windows.nsi
  if ($LASTEXITCODE) { throw "Installer creation failed" }
} finally {
  Pop-Location
}
if (-not (Test-Path $installer)) { throw "Installer was not created" }
