#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $RepoRoot

# Configure toolchain PATH dynamically without hardcoded host usernames.
$CargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
$RustLldDir = Join-Path $env:USERPROFILE '.rustup\toolchains\stable-x86_64-pc-windows-msvc\lib\rustlib\x86_64-pc-windows-msvc\bin'
$GitCmd = 'C:\Program Files\Git\cmd'
$env:PATH = "$CargoBin;$GitCmd;$RustLldDir;$env:PATH"

# Build dynamic RUSTFLAGS with static CRT and full path remapping to prevent host path leaks.
$CargoHome = Join-Path $env:USERPROFILE '.cargo'
$RustupHome = Join-Path $env:USERPROFILE '.rustup'
$UserHome = $env:USERPROFILE

$RemapFlags = @(
    '-C target-feature=+crt-static',
    "--remap-path-prefix=$RepoRoot=/buildreap",
    "--remap-path-prefix=\\?\$RepoRoot=/buildreap",
    "--remap-path-prefix=$CargoHome=/cargo",
    "--remap-path-prefix=\\?\$CargoHome=/cargo",
    "--remap-path-prefix=$RustupHome=/rustup",
    "--remap-path-prefix=\\?\$RustupHome=/rustup",
    "--remap-path-prefix=$UserHome=/user",
    "--remap-path-prefix=\\?\$UserHome=/user"
)
$env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = ($RemapFlags -join ' ')

Write-Host "[build] Repo root: $RepoRoot"
Write-Host "[build] Static CRT + path remapping configured."

# 1. Format check
Write-Host "[build] Running cargo fmt --all -- --check..."
cargo fmt --all -- --check
if ($LASTEXITCODE -ne 0) {
    throw "cargo fmt check failed (exit $LASTEXITCODE)"
}

# 2. Clippy strict lint gate
Write-Host "[build] Running cargo clippy --workspace --all-targets --locked --offline -- -D warnings..."
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
if ($LASTEXITCODE -ne 0) {
    throw "cargo clippy failed (exit $LASTEXITCODE)"
}

# 3. Transitive license compliance gate (fail on strong/weak copyleft)
Write-Host "[build] Checking transitive crate licenses..."
$MetadataRaw = cargo metadata --format-version 1 --locked --offline
if ($LASTEXITCODE -ne 0) {
    throw "cargo metadata failed (exit $LASTEXITCODE)"
}
$Metadata = $MetadataRaw | ConvertFrom-Json
$ForbiddenPattern = '(?i)\b(AGPL|GPL|LGPL|SSPL|BUSL)(-\d+(\.\d+)*)?\b'
$Flagged = @()
$MplWarnings = @()
foreach ($pkg in $Metadata.packages) {
    $lic = if ($null -ne $pkg.license) { [string]$pkg.license } else { '' }
    if ($lic -match $ForbiddenPattern) {
        # Check if OR permissive expression (e.g. "MIT OR GPL-2.0")
        $hasPermissive = ($lic -match '(?i)\b(MIT|Apache-2\.0|BSD-2-Clause|BSD-3-Clause|ISC|Zlib|Unicode-3\.0|CC0-1\.0|Unlicense|BSL-1\.0)\b') -and ($lic -match '(?i)\bOR\b')
        if (-not $hasPermissive) {
            $Flagged += "$($pkg.name)@$($pkg.version): $lic"
        }
    }
    elseif ($lic -match '(?i)\bMPL-2\.0\b') {
        $MplWarnings += "$($pkg.name)@$($pkg.version): $lic"
    }
}
if ($MplWarnings.Count -gt 0) {
    Write-Warning "[build] Informational MPL-2.0 dependencies detected (review notices): $($MplWarnings -join '; ')"
}
if ($Flagged.Count -gt 0) {
    Write-Error "[build] Forbidden copyleft licenses detected:`n$($Flagged -join "`n")"
    exit 1
}
Write-Host "[build] License gate passed ($($Metadata.packages.Count) packages checked, 0 forbidden)."

# 4. Release binary build (timed)
Write-Host "[build] Building release binary (x86_64-pc-windows-msvc)..."
$ReleaseTimer = [System.Diagnostics.Stopwatch]::StartNew()
cargo build --release --target x86_64-pc-windows-msvc --locked --offline -j 10
$BuildExit = $LASTEXITCODE
$ReleaseTimer.Stop()
if ($BuildExit -ne 0) {
    throw "cargo build --release failed (exit $BuildExit)"
}
$ElapsedSec = [Math]::Round($ReleaseTimer.Elapsed.TotalSeconds, 2)
Write-Host "[build] Release build succeeded in ${ElapsedSec}s."

# 5. Compile test binaries ONLY (--no-run; NEVER execute on host!)
Write-Host "[build] Compiling workspace test binaries (--no-run; zero host execution)..."
$OutDir = Join-Path $RepoRoot 'target\release_meta'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$ManifestJsonPath = Join-Path $OutDir 'test_binaries_manifest.json'
$BuildInfoPath = Join-Path $OutDir 'build_timing.json'

$JsonLines = cargo test --workspace --target x86_64-pc-windows-msvc --no-run --locked --offline --message-format=json -j 10
if ($LASTEXITCODE -ne 0) {
    throw "cargo test --no-run failed (exit $LASTEXITCODE)"
}

$TestBinaries = @()
foreach ($line in $JsonLines) {
    if (-not $line.TrimStart().StartsWith('{')) { continue }
    $obj = $line | ConvertFrom-Json
    if ($obj.reason -eq 'compiler-artifact' -and $obj.profile.test -eq $true -and $null -ne $obj.executable) {
        $TestBinaries += [PSCustomObject]@{
            package_id = $obj.package_id
            target_name = $obj.target.name
            executable = $obj.executable
        }
    }
}

$TestBinaries | ConvertTo-Json -Depth 4 | Set-Content -Path $ManifestJsonPath -Encoding UTF8
[PSCustomObject]@{
    release_build_seconds = $ElapsedSec
    built_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    target = 'x86_64-pc-windows-msvc'
    static_crt = $true
    path_remapped = $true
    test_binary_count = $TestBinaries.Count
} | ConvertTo-Json -Depth 3 | Set-Content -Path $BuildInfoPath -Encoding UTF8

$ExePath = Join-Path $RepoRoot 'target\x86_64-pc-windows-msvc\release\buildreap.exe'
if (-not (Test-Path $ExePath)) {
    throw "Expected release binary missing: $ExePath"
}
$ExeSizeMb = [Math]::Round((Get-Item $ExePath).Length / 1MB, 2)
Write-Host "[build] Ready: $ExePath (${ExeSizeMb} MiB), $($TestBinaries.Count) test binaries saved to $ManifestJsonPath"
