<#
.SYNOPSIS
  SealMux Windows PowerShell Installer
.DESCRIPTION
  Installs the SealMux binary into %LOCALAPPDATA%\SealMux\bin, verifies SHA-256
  checksums for release downloads (or builds cleanly from a local Cargo checkout),
  and updates User PATH.
#>
[CmdletBinding()]
param(
    [string]$Repo = $(if ($env:SEALMUX_REPO) { $env:SEALMUX_REPO } else { "sealmux/sealmux" }),
    [string]$Version = $(if ($env:SEALMUX_VERSION) { $env:SEALMUX_VERSION } else { "latest" }),
    [string]$InstallDir = $(if ($env:SEALMUX_INSTALL_DIR) { $env:SEALMUX_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "SealMux\bin" }),
    [switch]$SkipInit
)

$ErrorActionPreference = "Stop"

function Write-Log([string]$Message) {
    Write-Host "[sealmux-install] $Message" -ForegroundColor Cyan
}

$arch = if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq [System.Runtime.InteropServices.Architecture]::Arm64) {
    "aarch64"
} else {
    "x86_64"
}
$target = "$arch-pc-windows-msvc"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$destExe = Join-Path $InstallDir "sealmux.exe"

if ((Test-Path ".\Cargo.toml") -and (Test-Path ".\crates\sealmux-cli\Cargo.toml")) {
    Write-Log "Detected local SealMux checkout; building release binary..."
    if ((Test-Path ".\web-ui") -and -not (Test-Path ".\web-ui\dist\index.html") -and (Get-Command npm -ErrorAction SilentlyContinue)) {
        Push-Location ".\web-ui"
        try {
            npm ci
            npm run build
        } finally {
            Pop-Location
        }
    }
    cargo build --release -p sealmux-cli --bin sealmux
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
    Copy-Item ".\target\release\sealmux.exe" $destExe -Force
} else {
    $archiveName = "sealmux-$target.zip"
    $baseUrl = if ($Version -eq "latest") {
        "https://github.com/$Repo/releases/latest/download"
    } else {
        "https://github.com/$Repo/releases/download/$Version"
    }
    $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("sealmux-install-" + [System.Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
    try {
        $zipPath = Join-Path $tmpDir $archiveName
        $sumsPath = Join-Path $tmpDir "SHA256SUMS"
        Write-Log "Downloading $archiveName from $baseUrl..."
        Invoke-WebRequest -Uri "$baseUrl/$archiveName" -OutFile $zipPath -UseBasicParsing
        Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS" -OutFile $sumsPath -UseBasicParsing

        $line = Get-Content $sumsPath | Where-Object { $_ -match [regex]::Escape($archiveName) } | Select-Object -First 1
        if (-not $line) { throw "SHA256SUMS missing entry for $archiveName" }
        $expectedHash = ($line -split '\s+')[0].ToLowerInvariant()
        $actualHash = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $expectedHash) {
            throw "SHA-256 mismatch for $archiveName (expected $expectedHash, got $actualHash)"
        }

        Expand-Archive -Path $zipPath -DestinationPath $tmpDir -Force
        Copy-Item (Join-Path $tmpDir "sealmux.exe") $destExe -Force
    } finally {
        Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue
    }
}

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
$parts = @()
if ($userPath) { $parts = $userPath -split ';' }
if ($parts -notcontains $InstallDir) {
    $newPath = (($parts | Where-Object { $_ }) + $InstallDir) -join ';'
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    $env:Path = "$InstallDir;$env:Path"
    Write-Log "Added $InstallDir to User PATH."
}

$ver = & $destExe --version
Write-Log "Installed $ver at $destExe"

if (-not $SkipInit) {
    Write-Log "Run 'sealmux init' and 'sealmux connect --all' to configure your vault and AI tools."
}
