#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $RepoRoot

$CargoTomlRaw = Get-Content (Join-Path $RepoRoot 'Cargo.toml') -Raw
$VerMatch = [regex]::Match($CargoTomlRaw, '(?m)^version\s*=\s*"([^"]+)"')
if (-not $VerMatch.Success) { throw "Could not read workspace version from Cargo.toml" }
$Version = $VerMatch.Groups[1].Value
$VerTag = ($Version -replace '\.', '')
$ReleaseDir = Join-Path $RepoRoot "release_publish_v$VerTag"
$PortableDir = Join-Path $ReleaseDir "BuildReap-v$Version-Portable"
$ZipPath = Join-Path $ReleaseDir "BuildReap-v$Version-win-x64-Portable.zip"
$ShaPath = "$ZipPath.sha256"
$ExeSource = Join-Path $RepoRoot 'target\x86_64-pc-windows-msvc\release\buildreap.exe'
$DefenderLog = Join-Path $ReleaseDir "defender_scan_v$VerTag.log"

if (-not (Test-Path $ExeSource)) {
    throw "Release binary not found at $ExeSource. Run scripts/build_release.ps1 first."
}

# Clean and recreate portable staging directory.
if (Test-Path $PortableDir) { Remove-Item -Recurse -Force $PortableDir }
New-Item -ItemType Directory -Force -Path $PortableDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $PortableDir 'data') | Out-Null

# Stage portable package files.
Copy-Item -Path $ExeSource -Destination (Join-Path $PortableDir 'buildreap.exe') -Force
foreach ($doc in @('README.md', 'LICENSE', 'SECURITY.md')) {
    $src = Join-Path $RepoRoot $doc
    if (-not (Test-Path $src)) { throw "Required file missing: $src" }
    Copy-Item -Path $src -Destination (Join-Path $PortableDir $doc) -Force
}
Set-Content -Path (Join-Path $PortableDir 'data\.gitkeep') -Value '' -Encoding ASCII

# Generate THIRD_PARTY_LICENSES.txt via cargo metadata.
$CargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
$env:PATH = "$CargoBin;$env:PATH"
$MetaRaw = cargo metadata --format-version 1 --offline
if ($LASTEXITCODE -ne 0) { throw "cargo metadata failed" }
$Meta = $MetaRaw | ConvertFrom-Json
$LicenseLines = @(
    "BuildReap v$Version - Third-Party Dependency License Summary",
    "Generated: $((Get-Date).ToUniversalTime().ToString('o'))",
    "================================================================",
    ""
)
foreach ($pkg in ($Meta.packages | Sort-Object name, version)) {
    $lic = if ($null -ne $pkg.license) { [string]$pkg.license } else { 'UNKNOWN (see crate repository)' }
    $repo = if ($null -ne $pkg.repository) { [string]$pkg.repository } else { '' }
    $LicenseLines += "- $($pkg.name) v$($pkg.version) | $lic | $repo"
}
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$LicenseText = ($LicenseLines -join "`n") + "`n"
[System.IO.File]::WriteAllText((Join-Path $PortableDir 'THIRD_PARTY_LICENSES.txt'), $LicenseText, $Utf8NoBom)

# Compute SHA-256 of buildreap.exe and write BUILD_MANIFEST.json.
$ExeSha256 = (Get-FileHash -Path (Join-Path $PortableDir 'buildreap.exe') -Algorithm SHA256).Hash.ToLowerInvariant()
$ExeBytes = (Get-Item (Join-Path $PortableDir 'buildreap.exe')).Length
$BuildTimingPath = Join-Path $RepoRoot 'target\release_meta\build_timing.json'
$BuildTiming = if (Test-Path $BuildTimingPath) { Get-Content $BuildTimingPath -Raw | ConvertFrom-Json } else { $null }
$DoneJsonPath = Join-Path $RepoRoot 'sandbox_results\DONE.json'
$TestedHead = $null
if (Test-Path $DoneJsonPath) {
    $DoneObj = Get-Content $DoneJsonPath -Raw | ConvertFrom-Json
    if ($DoneObj.PSObject.Properties.Name -contains 'tested_head' -and -not [string]::IsNullOrWhiteSpace($DoneObj.tested_head)) {
        $TestedHead = [string]$DoneObj.tested_head
    }
}
if ([string]::IsNullOrWhiteSpace($TestedHead)) {
    $TestedHead = (git -C $RepoRoot rev-parse HEAD 2>$null | Out-String).Trim()
}

$Manifest = [PSCustomObject]@{
    product = 'BuildReap'
    version = $Version
    target = 'x86_64-pc-windows-msvc'
    static_crt = $true
    built_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    tested_head = $TestedHead
    executable = 'buildreap.exe'
    executable_bytes = $ExeBytes
    executable_sha256 = $ExeSha256
    release_build_seconds = if ($null -ne $BuildTiming) { $BuildTiming.release_build_seconds } else { $null }
    telemetry = $false
    network_access = $false
}
[System.IO.File]::WriteAllText((Join-Path $PortableDir 'BUILD_MANIFEST.json'), ($Manifest | ConvertTo-Json -Depth 4), $Utf8NoBom)

# Zip portable package and emit .sha256 sidecar.
if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
Compress-Archive -Path $PortableDir -DestinationPath $ZipPath -CompressionLevel Optimal
$ZipSha256 = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
$ZipFileName = Split-Path -Leaf $ZipPath
"$ZipSha256  $ZipFileName" | Set-Content -Path $ShaPath -Encoding ASCII
Write-Host "[package] ZIP: $ZipPath"
Write-Host "[package] ZIP SHA-256: $ZipSha256"
Write-Host "[package] EXE SHA-256: $ExeSha256"

# Stamp version & SHA-256 into Scoop and Winget manifests (UTF-8 without BOM).
$ScoopPath = Join-Path $RepoRoot 'packaging\buildreap.json'
if (Test-Path $ScoopPath) {
    $Scoop = Get-Content $ScoopPath -Raw | ConvertFrom-Json
    $Scoop.version = $Version
    $Scoop.url = "https://github.com/byahmadammar/buildreap/releases/download/v$Version/BuildReap-v$Version-win-x64-Portable.zip"
    $Scoop.extract_dir = "BuildReap-v$Version-Portable"
    $Scoop.hash = $ZipSha256
    $ScoopJson = ($Scoop | ConvertTo-Json -Depth 8) + "`n"
    [System.IO.File]::WriteAllText($ScoopPath, $ScoopJson, $Utf8NoBom)
    Write-Host "[package] Updated Scoop manifest version & hash (UTF-8 no BOM)."
}

$WingetInstaller = Join-Path $RepoRoot 'packaging\winget\byahmadammar.BuildReap.installer.yaml'
if (Test-Path $WingetInstaller) {
    $WingetRaw = Get-Content $WingetInstaller -Raw
    $WingetUpdated = [regex]::Replace($WingetRaw, '(?m)^(PackageVersion:\s*).+$', "`${1}$Version")
    $WingetUpdated = [regex]::Replace($WingetUpdated, 'BuildReap-v[0-9]+\.[0-9]+\.[0-9]+-Portable', "BuildReap-v$Version-Portable")
    $WingetUpdated = [regex]::Replace($WingetUpdated, 'download/v[0-9]+\.[0-9]+\.[0-9]+/BuildReap-v[0-9]+\.[0-9]+\.[0-9]+-win-x64-Portable\.zip', "download/v$Version/BuildReap-v$Version-win-x64-Portable.zip")
    $WingetUpdated = [regex]::Replace($WingetUpdated, '(?m)^(    InstallerSha256:\s*)[0-9A-Fa-f]{64}\s*$', "`${1}$($ZipSha256.ToUpperInvariant())")
    [System.IO.File]::WriteAllText($WingetInstaller, $WingetUpdated, $Utf8NoBom)
    Write-Host "[package] Updated Winget installer manifest version & SHA-256 (UTF-8 no BOM)."
}

foreach ($wm in @('byahmadammar.BuildReap.yaml', 'byahmadammar.BuildReap.locale.en-US.yaml')) {
    $wmPath = Join-Path $RepoRoot "packaging\winget\$wm"
    if (Test-Path $wmPath) {
        $raw = Get-Content $wmPath -Raw
        $upd = [regex]::Replace($raw, '(?m)^(PackageVersion:\s*).+$', "`${1}$Version")
        $upd = [regex]::Replace($upd, 'releases/tag/v[0-9]+\.[0-9]+\.[0-9]+', "releases/tag/v$Version")
        [System.IO.File]::WriteAllText($wmPath, $upd, $Utf8NoBom)
    }
}

# ASCII + UTF-16LE PII byte scan across git working tree AND staged portable dir.
$Needles = @()
foreach ($val in @($env:USERNAME, $env:USERPROFILE, $env:COMPUTERNAME)) {
    if (-not [string]::IsNullOrWhiteSpace($val) -and $val.Length -ge 3) {
        $Needles += $val
        $Needles += $val.ToLowerInvariant()
        $Needles += $val.ToUpperInvariant()
    }
}
$Needles = $Needles | Sort-Object -Unique

function Find-Bytes {
    param([byte[]]$Haystack, [byte[]]$Needle)
    $hLen = $Haystack.Length
    $nLen = $Needle.Length
    if ($nLen -eq 0 -or $hLen -lt $nLen) { return $false }
    $first = $Needle[0]
    for ($i = 0; $i -le ($hLen - $nLen); $i++) {
        if ($Haystack[$i] -eq $first) {
            $match = $true
            for ($j = 1; $j -lt $nLen; $j++) {
                if ($Haystack[$i + $j] -ne $Needle[$j]) {
                    $match = $false
                    break
                }
            }
            if ($match) { return $true }
        }
    }
    return $false
}

$EncodedNeedles = @()
foreach ($n in $Needles) {
    $EncodedNeedles += [PSCustomObject]@{ Label = "ASCII"; TextLen = $n.Length; Bytes = [System.Text.Encoding]::ASCII.GetBytes($n) }
    $EncodedNeedles += [PSCustomObject]@{ Label = "UTF-16LE"; TextLen = $n.Length; Bytes = [System.Text.Encoding]::Unicode.GetBytes($n) }
}

$ExcludedDirs = @('.git', 'target', 'sandbox_staging', 'sandbox_results', 'release_publish_v100', "release_publish_v$VerTag")
$FilesToScan = @()
Get-ChildItem -Path $RepoRoot -Recurse -File -Force | ForEach-Object {
    $rel = $_.FullName.Substring($RepoRoot.Length).TrimStart('\', '/')
    $firstSeg = ($rel -split '[\\/]', 2)[0]
    if ($ExcludedDirs -notcontains $firstSeg) {
        $FilesToScan += $_.FullName
    }
}
Get-ChildItem -Path $PortableDir -Recurse -File -Force | ForEach-Object {
    $FilesToScan += $_.FullName
}
$FilesToScan = $FilesToScan | Sort-Object -Unique

Write-Host "[pii-scan] Scanning $($FilesToScan.Count) files for ASCII + UTF-16LE host identifiers..."
$PiiHits = 0
foreach ($file in $FilesToScan) {
    $bytes = [System.IO.File]::ReadAllBytes($file)
    if ($bytes.Length -eq 0) { continue }
    foreach ($enc in $EncodedNeedles) {
        if (Find-Bytes -Haystack $bytes -Needle $enc.Bytes) {
            Write-Error "[pii-scan] PII HIT ($($enc.Label), len=$($enc.TextLen)) in: $file"
            $PiiHits++
        }
    }
}
if ($PiiHits -gt 0) {
    throw "PII scan FAILED with $PiiHits hit(s). Aborting packaging."
}
Write-Host "[pii-scan] PASSED (0 ASCII/UTF-16LE hits across repo + portable package)."

# Microsoft Defender scan on buildreap.exe and sealed ZIP.
$MpCmdRun = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
if (-not (Test-Path $MpCmdRun)) {
    $MpAlt = Get-ChildItem -Path (Join-Path $env:ProgramData 'Microsoft\Windows Defender\Platform') -Filter 'MpCmdRun.exe' -Recurse -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1
    if ($null -ne $MpAlt) { $MpCmdRun = $MpAlt.FullName }
}
if (-not (Test-Path $MpCmdRun)) {
    throw "Windows Defender MpCmdRun.exe not found."
}

$DefenderOut = @("=== BuildReap v$Version Microsoft Defender Scan ===", "Timestamp: $((Get-Date).ToUniversalTime().ToString('o'))", "")
foreach ($scanTarget in @((Join-Path $PortableDir 'buildreap.exe'), $ZipPath)) {
    Write-Host "[defender] Scanning $scanTarget ..."
    $DefenderOut += "--- Scanning: $scanTarget ---"
    $res = & $MpCmdRun -Scan -ScanType 3 -File $scanTarget 2>&1
    $code = $LASTEXITCODE
    $DefenderOut += $res
    $DefenderOut += "ExitCode: $code"
    $DefenderOut += ""
    if ($code -ne 0) {
        $DefenderOut | Set-Content -Path $DefenderLog -Encoding UTF8
        throw "Microsoft Defender scan FAILED for $scanTarget (exit $code). See $DefenderLog"
    }
}
$DefenderOut | Set-Content -Path $DefenderLog -Encoding UTF8
Write-Host "[defender] PASSED. Log written to $DefenderLog"
