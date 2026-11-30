# Shared implementation for the pinned Windows engine downloads.
function Install-PinnedEngine {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Version,
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][string]$SourceUrl,
        [Parameter(Mandatory = $true)][string]$ArchiveSha256,
        [Parameter(Mandatory = $true)][array]$Files
    )

    $outputDirectory = Join-Path $PSScriptRoot "..\src-tauri\binaries"
    $licenseDirectory = Join-Path $PSScriptRoot "..\licenses\engines\$Name"
    $temporaryRoot = (Get-Item -LiteralPath ([System.IO.Path]::GetTempPath())).FullName
    $temporaryDirectory = Join-Path $temporaryRoot ("e13vpn-engine-" + [guid]::NewGuid().ToString())
    $archivePath = Join-Path $temporaryDirectory "release.zip"
    $extractDirectory = Join-Path $temporaryDirectory "release"
    $backupDirectory = Join-Path $temporaryDirectory "backup"
    $preserveBackup = $false

    New-Item -ItemType Directory -Path $temporaryDirectory | Out-Null
    try {
        Write-Host "Downloading $Name $Version..."
        Invoke-WebRequest -Uri $Url -OutFile $archivePath -UseBasicParsing
        $actualArchiveHash = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash
        if ($actualArchiveHash -ne $ArchiveSha256) {
            throw "SHA-256 mismatch for the $Name release archive."
        }
        Expand-Archive -LiteralPath $archivePath -DestinationPath $extractDirectory
        $verifiedFiles = @()
        foreach ($file in $Files) {
            $matches = @(Get-ChildItem -LiteralPath $extractDirectory -Filter $file.SourceName -File -Recurse)
            if ($matches.Count -ne 1) {
                throw "Expected one $($file.SourceName) in the $Name archive, found $($matches.Count)."
            }
            $actualHash = (Get-FileHash -LiteralPath $matches[0].FullName -Algorithm SHA256).Hash
            if ($actualHash -ne $file.Sha256) {
                throw "SHA-256 mismatch for $($file.SourceName) in the $Name archive."
            }
            $verifiedFiles += @{
                Source = $matches[0].FullName
                Destination = Join-Path $outputDirectory $file.DestinationName
                Backup = Join-Path $backupDirectory $file.DestinationName
            }
        }
        # Keep upstream license and notice files in their original archive paths.
        $notices = @(Get-ChildItem -LiteralPath $extractDirectory -File -Recurse |
            Where-Object { $_.Name -match '^(LICENSE|NOTICE|COPYING)([._-]|$)' })
        New-Item -ItemType Directory -Force -Path $licenseDirectory | Out-Null
        @(
            "# $Name $Version"
            ""
            "Official release archive: $Url"
            "Archive SHA-256: $ArchiveSha256"
            "Upstream source: $SourceUrl"
        ) | Set-Content -LiteralPath (Join-Path $licenseDirectory "SOURCE.md") -Encoding UTF8
        foreach ($notice in $notices) {
            $relativePath = $notice.FullName.Substring($extractDirectory.Length).TrimStart('\', '/')
            $destination = Join-Path $licenseDirectory $relativePath
            New-Item -ItemType Directory -Force -Path (Split-Path -Parent $destination) | Out-Null
            Copy-Item -LiteralPath $notice.FullName -Destination $destination -Force
        }
        New-Item -ItemType Directory -Force -Path $outputDirectory, $backupDirectory | Out-Null
        foreach ($file in $verifiedFiles) {
            $file.Existed = Test-Path -LiteralPath $file.Destination -PathType Leaf
            if ($file.Existed) {
                Copy-Item -LiteralPath $file.Destination -Destination $file.Backup
            }
        }
        try {
            foreach ($file in $verifiedFiles) {
                Copy-Item -LiteralPath $file.Source -Destination $file.Destination -Force
            }
        } catch {
            $installError = $_
            foreach ($file in $verifiedFiles) {
                try {
                    if ($file.Existed) {
                        Copy-Item -LiteralPath $file.Backup -Destination $file.Destination -Force
                    } elseif (Test-Path -LiteralPath $file.Destination -PathType Leaf) {
                        Remove-Item -LiteralPath $file.Destination -Force
                    }
                } catch {
                    $preserveBackup = $true
                    Write-Warning "Could not restore $($file.Destination): $_"
                }
            }
            if ($preserveBackup) {
                Write-Warning "Original files remain in $backupDirectory."
            }
            throw $installError
        }
        Write-Host "Installed $Name $Version after SHA-256 verification." -ForegroundColor Green
    } finally {
        if (-not $preserveBackup) {
            $cleanupDirectory = Get-Item -LiteralPath $temporaryDirectory -Force -ErrorAction SilentlyContinue
            if ($cleanupDirectory -and $cleanupDirectory.PSIsContainer -and
                $cleanupDirectory.Name -match '^e13vpn-engine-[0-9a-f-]{36}$' -and
                $cleanupDirectory.Parent.FullName.TrimEnd([char[]]@('\', '/')) -eq $temporaryRoot.TrimEnd([char[]]@('\', '/')) -and
                -not ($cleanupDirectory.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
                Remove-Item -LiteralPath $cleanupDirectory.FullName -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }
}
