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
    [string]$Repo = $(if ($env:SEALMUX_REPO) { $env:SEALMUX_REPO } else { "brutalstein/sealmux" }),
    [string]$Version = $(if ($env:SEALMUX_VERSION) { $env:SEALMUX_VERSION } else { "latest" }),
    [string]$InstallDir = $(if ($env:SEALMUX_INSTALL_DIR) { $env:SEALMUX_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "SealMux\bin" }),
    [switch]$SkipInit
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.ServicePointManager]::SecurityProtocol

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

# Windows cannot overwrite a running executable, but it can rename it.
function Install-Binary([string]$Source) {
    Get-ChildItem -Path $InstallDir -Filter "sealmux.exe.old-*" -ErrorAction SilentlyContinue |
        Remove-Item -Force -ErrorAction SilentlyContinue
    if (Test-Path $destExe) {
        Move-Item $destExe "$destExe.old-$([System.Guid]::NewGuid().ToString('N'))" -Force
    }
    Copy-Item $Source $destExe -Force
}

if ((Test-Path ".\Cargo.toml") -and (Test-Path ".\crates\sealmux-cli\Cargo.toml")) {
    Write-Log "Detected local SealMux checkout; building release binary..."
    if ((Test-Path ".\web-ui") -and -not (Test-Path ".\web-ui\dist\index.html") -and (Get-Command npm -ErrorAction SilentlyContinue)) {
        Push-Location ".\web-ui"
        try {
            npm ci
            if ($LASTEXITCODE -ne 0) { throw "npm ci failed" }
            npm run build
            if ($LASTEXITCODE -ne 0) { throw "web-ui build failed" }
        } finally {
            Pop-Location
        }
    }
    cargo build --release --locked -p sealmux-cli --bin sealmux
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
    Install-Binary ".\target\release\sealmux.exe"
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
        $downloaded = $false
        Write-Log "Downloading $archiveName from $baseUrl..."
        try {
            Invoke-WebRequest -Uri "$baseUrl/$archiveName" -OutFile $zipPath -UseBasicParsing
            Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS" -OutFile $sumsPath -UseBasicParsing
            $downloaded = $true
        } catch {
            Write-Log "Release archive unavailable at $baseUrl ($($_.Exception.Message))."
        }

        if ($downloaded) {
            $pattern = "(^|\s)" + [regex]::Escape($archiveName) + "$"
            $line = Get-Content $sumsPath | Where-Object { $_ -match $pattern } | Select-Object -First 1
            if (-not $line) { throw "SHA256SUMS missing entry for $archiveName" }
            $expectedHash = ($line -split '\s+')[0].ToLowerInvariant()
            $actualHash = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actualHash -ne $expectedHash) {
                throw "SHA-256 mismatch for $archiveName (expected $expectedHash, got $actualHash)"
            }
            Write-Log "Verified SHA-256 checksum for $archiveName."

            Expand-Archive -Path $zipPath -DestinationPath $tmpDir -Force
            Install-Binary (Join-Path $tmpDir "sealmux.exe")
        } elseif ((Get-Command git -ErrorAction SilentlyContinue) -and (Get-Command cargo -ErrorAction SilentlyContinue)) {
            Write-Log "Cloning https://github.com/$Repo.git and building from source..."
            $srcDir = Join-Path $tmpDir "src"
            git clone --depth 1 "https://github.com/$Repo.git" $srcDir
            if ($LASTEXITCODE -ne 0) { throw "git clone failed" }
            $webUiDir = Join-Path $srcDir "web-ui"
            if ((Test-Path $webUiDir) -and -not (Test-Path (Join-Path $webUiDir "dist\index.html")) -and (Get-Command npm -ErrorAction SilentlyContinue)) {
                Push-Location $webUiDir
                try {
                    npm ci
                    if ($LASTEXITCODE -ne 0) { throw "npm ci failed" }
                    npm run build
                    if ($LASTEXITCODE -ne 0) { throw "web-ui build failed" }
                } finally {
                    Pop-Location
                }
            }
            Push-Location $srcDir
            try {
                cargo build --release --locked -p sealmux-cli --bin sealmux
                if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
            } finally {
                Pop-Location
            }
            Install-Binary (Join-Path $srcDir "target\release\sealmux.exe")
        } else {
            throw "Failed to download release archive from $baseUrl, and git/cargo are not available to build from source."
        }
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

# An update must also reach the background service that is already registered.
$task = Get-ScheduledTask -TaskName "SealMuxDaemon" -ErrorAction SilentlyContinue
if ($task) {
    Write-Log "Restarting the background service with the new version..."
    Stop-ScheduledTask -TaskName "SealMuxDaemon" -ErrorAction SilentlyContinue
    $oldArgs = [string]$task.Actions[0].Arguments
    $serviceArgs = @("service", "install")
    if ($oldArgs -match '--vault "([^"]+)"') { $serviceArgs += @("--vault", $Matches[1]) }
    if ($oldArgs -match '--port (\d+)') { $serviceArgs += @("--port", $Matches[1]) }
    if ($oldArgs -match '--proxy-port (\d+)') { $serviceArgs += @("--proxy-port", $Matches[1]) }
    & $destExe @serviceArgs
    if ($LASTEXITCODE -ne 0) { Write-Log "Could not restart it; run: sealmux service install" }
}

if (-not $SkipInit) {
    Write-Log "Next steps:"
    Write-Log "  1. sealmux init   (create vault & connect your AI tools)"
    Write-Log "  2. sealmux add    (paste an API key or run: sealmux login github)"
}
