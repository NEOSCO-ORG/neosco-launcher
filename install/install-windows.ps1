param(
    [string]$InstallDir = "$env:ProgramFiles\Neosco Launcher",
    [string]$NSSM = ""
)

$ErrorActionPreference = "Stop"
$service = "neosco-launcher"

if (-not (Test-Path "$PSScriptRoot\neosco-launcher.exe")) {
    throw "neosco-launcher.exe must sit next to this script"
}

if ([string]::IsNullOrWhiteSpace($NSSM)) {
    $candidate = Join-Path $PSScriptRoot "nssm.exe"
    if (Test-Path $candidate) {
        $NSSM = $candidate
    } else {
        choco install nssm -y --no-progress | Out-Null
        $NSSM = (Get-Command nssm).Source
    }
}
if (-not (Test-Path $NSSM)) {
    throw "nssm.exe not found: $NSSM"
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path "$env:ProgramData\Neosco\artifacts" | Out-Null
New-Item -ItemType Directory -Force -Path "$env:ProgramData\Neosco\logs" | Out-Null
Copy-Item "$PSScriptRoot\neosco-launcher.exe" "$InstallDir\neosco-launcher.exe" -Force

if (Get-Service $service -ErrorAction SilentlyContinue) {
    & $NSSM stop $service | Out-Null
    & $NSSM remove $service confirm | Out-Null
}

$arguments = "--auth password --listen 0.0.0.0:8080 " +
    "--state `"$env:ProgramData\Neosco\launcher.db`" " +
    "--artifacts `"$env:ProgramData\Neosco\artifacts`" " +
    "--logs `"$env:ProgramData\Neosco\logs`""

& $NSSM install $service "$InstallDir\neosco-launcher.exe" $arguments
& $NSSM set $service AppDirectory $InstallDir
# Keep the app child processes alive when only the launcher service restarts.
& $NSSM set $service AppKillProcessTree 0
# Do not send console/window/thread stop messages to the process tree.
& $NSSM set $service AppStopMethodSkip 7
& $NSSM set $service AppStdout "$env:ProgramData\Neosco\logs\launcher.out.log"
& $NSSM set $service AppStderr "$env:ProgramData\Neosco\logs\launcher.err.log"
& $NSSM set $service Start SERVICE_AUTO_START
& $NSSM start $service

Get-Service $service
