# Installs the pinned official Xray-core Windows x64 build.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\get-xray.ps1
$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "install-pinned-engine.ps1")
$files = @(
    @{
        SourceName = "xray.exe"
        DestinationName = "xray-x86_64-pc-windows-msvc.exe"
        Sha256 = "1ca7a2cf61ba2c5d20b21a80d405b57933939751081cb289f07bd8ddf7cc3185"
    }
)
$options = @{
    Name = "xray"
    Version = "26.11.9"
    Url = "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-windows-64.zip"
    SourceUrl = "https://github.com/XTLS/Xray-core/tree/v26.11.9"
    ArchiveSha256 = "1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d"
    Files = $files
}
Install-PinnedEngine @options
