# Installs the pinned official sing-box Windows x64 build and its matching libcronet.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\get-singbox.ps1
$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "install-pinned-engine.ps1")
$files = @(
    @{
        SourceName = "sing-box.exe"
        DestinationName = "sing-box-x86_64-pc-windows-msvc.exe"
        Sha256 = "fc8ccbf26ea9d351ec3d7484e6420427513aca2b3d9520b5d68f23efa2f7d419"
    },
    @{
        SourceName = "libcronet.dll"
        DestinationName = "libcronet.dll"
        Sha256 = "605af9efeb8daeab3926f6c3f34e0f075edf31645e2952be2e2a5dca13a97fc2"
    }
)
$options = @{
    Name = "sing-box"
    Version = "1.14.6"
    Url = "https://github.com/SagerNet/sing-box/releases/download/v1.14.6/sing-box-1.14.6-windows-amd64.zip"
    SourceUrl = "https://github.com/SagerNet/sing-box/tree/v1.14.6"
    ArchiveSha256 = "c298c9c295d320ac838aa284a36121cd6f1450feb6768b56fa4ed59f0d24517b"
    Files = $files
}
Install-PinnedEngine @options
