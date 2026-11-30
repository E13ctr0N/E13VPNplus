# Installs the pinned sing-box and Xray-core Windows x64 builds.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\get-engines.ps1
$ErrorActionPreference = "Stop"
Write-Host "=== sing-box ==="
& (Join-Path $PSScriptRoot "get-singbox.ps1")
Write-Host "=== Xray-core ==="
& (Join-Path $PSScriptRoot "get-xray.ps1")
Write-Host "Both pinned engines are installed in src-tauri/binaries/." -ForegroundColor Green
