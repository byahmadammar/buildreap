#Requires -Version 5.1
param(
    [switch]$ConfirmOwnerApproval
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $ConfirmOwnerApproval) {
    Write-Error 'ABORTED: Refusing to publish to GitHub without explicit -ConfirmOwnerApproval switch.'
    exit 1
}

$RepoRoot = (Resolve-Path $PSScriptRoot).Path
Set-Location $RepoRoot

$Owner = 'byahmadammar'
$RepoName = 'buildreap'
$FullRepo = "$Owner/$RepoName"
$Version = '1.0.0'
$Tag = "v$Version"
$ZipPath = Join-Path $RepoRoot "release_publish_v100\BuildReap-v$Version-win-x64-Portable.zip"
$ShaPath = "$ZipPath.sha256"
$PortableDir = Join-Path $RepoRoot "release_publish_v100\BuildReap-v$Version-Portable"
$ManifestPath = Join-Path $PortableDir 'BUILD_MANIFEST.json'
$DefenderLog = Join-Path $RepoRoot 'release_publish_v100\defender_scan_v100.log'
$DonePath = Join-Path $RepoRoot 'sandbox_results\DONE.json'
$ScoopPath = Join-Path $RepoRoot 'packaging\buildreap.json'
$WingetInstaller = Join-Path $RepoRoot 'packaging\winget\byahmadammar.BuildReap.installer.yaml'

foreach ($req in @($ZipPath, $ShaPath, $ManifestPath, $DefenderLog, $DonePath, $ScoopPath, $WingetInstaller)) {
    if (-not (Test-Path $req)) {
        throw "Required pre-publish artifact missing: $req"
    }
}

# Preflight 1: clean git working tree (ignore only gitignored build/staging dirs).
$Dirty = (git status --porcelain | Out-String).Trim()
if (-not [string]::IsNullOrWhiteSpace($Dirty)) {
    throw "ABORTED: Git working tree is not clean:`n$Dirty"
}

# Preflight 2: Sandbox DONE.json passed and code matches tested_head.
$Done = Get-Content $DonePath -Raw | ConvertFrom-Json
if ($Done.all_passed -ne $true) {
    throw "ABORTED: sandbox_results\DONE.json does not report all_passed=true."
}
$CurrentHead = (git rev-parse HEAD | Out-String).Trim()
$TestedHead = if ($Done.PSObject.Properties.Name -contains 'tested_head') { [string]$Done.tested_head } else { '' }
if ([string]::IsNullOrWhiteSpace($TestedHead)) {
    throw "ABORTED: sandbox_results\DONE.json is missing tested_head."
}
if ($TestedHead -ne $CurrentHead) {
    git cat-file -e "$TestedHead^{commit}" 2>$null
    if ($LASTEXITCODE -ne 0) {
        throw "ABORTED: tested_head ($TestedHead) is not a valid commit in this repository."
    }
    $ChangedFiles = @(git diff --name-only "$TestedHead..$CurrentHead" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $CodeDrift = @($ChangedFiles | Where-Object { $_ -match '^(crates/|tests/|Cargo\.toml$|Cargo\.lock$|\.cargo/)' })
    if ($CodeDrift.Count -gt 0) {
        throw "ABORTED: Source/test files changed since tested_head ($TestedHead): $($CodeDrift -join ', ')"
    }
    Write-Host "[preflight] HEAD ($CurrentHead) differs from tested_head ($TestedHead) only in docs/packaging/metadata ($($ChangedFiles.Count) files)."
}
else {
    Write-Host "[preflight] HEAD matches tested_head ($CurrentHead)."
}

# Preflight 3: SHA-256 parity across ZIP, sidecar, Scoop, Winget, EXE, and BUILD_MANIFEST.json.
$ActualZipSha = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
$SidecarSha = (((Get-Content $ShaPath -Raw).Trim() -split '\s+')[0]).ToLowerInvariant()
$ScoopSha = ([string]((Get-Content $ScoopPath -Raw | ConvertFrom-Json).hash)).ToLowerInvariant()
$WingetRaw = Get-Content $WingetInstaller -Raw
$WingetMatch = [regex]::Match($WingetRaw, '(?m)^\s*InstallerSha256:\s*([0-9A-Fa-f]{64})\s*$')
if (-not $WingetMatch.Success) {
    throw "ABORTED: Could not parse InstallerSha256 in $WingetInstaller"
}
$WingetSha = $WingetMatch.Groups[1].Value.ToLowerInvariant()
if ($ActualZipSha -ne $SidecarSha -or $ActualZipSha -ne $ScoopSha -or $ActualZipSha -ne $WingetSha) {
    throw "ABORTED: ZIP SHA-256 parity mismatch! actual=$ActualZipSha sidecar=$SidecarSha scoop=$ScoopSha winget=$WingetSha"
}
$ManifestObj = Get-Content $ManifestPath -Raw | ConvertFrom-Json
$ActualExeSha = (Get-FileHash -Path (Join-Path $PortableDir 'buildreap.exe') -Algorithm SHA256).Hash.ToLowerInvariant()
if ($ActualExeSha -ne ([string]$ManifestObj.executable_sha256).ToLowerInvariant()) {
    throw "ABORTED: EXE SHA-256 mismatch vs BUILD_MANIFEST.json! actual=$ActualExeSha manifest=$($ManifestObj.executable_sha256)"
}
$ZipSha = $ActualZipSha
Write-Host "[preflight] SHA-256 parity verified across ZIP, .sha256, Scoop, Winget, and EXE."

# Preflight 4: Microsoft Defender log clean (2 scans, all ExitCode: 0).
$DefText = Get-Content $DefenderLog -Raw
$ExitCodes = @([regex]::Matches($DefText, 'ExitCode:\s*(\d+)') | ForEach-Object { [int]$_.Groups[1].Value })
if ($ExitCodes.Count -lt 2 -or ($ExitCodes | Where-Object { $_ -ne 0 }).Count -gt 0) {
    throw "ABORTED: Defender scan log does not confirm clean ExitCode: 0 for EXE and ZIP ($DefenderLog)."
}
Write-Host "[preflight] Defender scan log verified clean ($($ExitCodes.Count) scans, ExitCode: 0)."

# Verify gh CLI authentication.
gh auth status | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "GitHub CLI (gh) is not authenticated."
}

# 1. Create standalone public repository (fork: false).
$RepoCheck = gh api "repos/$FullRepo" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "[publish] Creating standalone repository $FullRepo..."
    gh api -X POST user/repos `
        -f name=$RepoName `
        -f description='Reclaim GBs of stale Rust target/, node_modules, .venv, .NET & local AI model bloat safely. Single portable Windows binary with GPU GUI, TUI, CLI & MCP server.' `
        -f homepage="https://github.com/$FullRepo" `
        -F private=false `
        -F has_issues=true `
        -F has_wiki=false `
        -F has_projects=false | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to create repo $FullRepo" }
}
else {
    Write-Host "[publish] Repository $FullRepo already exists; updating settings."
}

# 2. Set 20 GitHub SEO topics.
$Topics = @(
    'rust',
    'windows',
    'disk-cleanup',
    'developer-tools',
    'mcp',
    'mcp-server',
    'ai-agents',
    'claude-code',
    'cursor',
    'ollama',
    'huggingface',
    'lm-studio',
    'cargo',
    'node-modules',
    'pnpm',
    'python-venv',
    'ratatui',
    'egui',
    'security',
    'portable'
)
$TopicsJson = (@{ names = $Topics } | ConvertTo-Json -Compress)
$TopicsJson | gh api -X PUT "repos/$FullRepo/topics" --input - | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Failed to set GitHub SEO topics." }
Write-Host "[publish] Set $($Topics.Count) SEO topics on $FullRepo."

# 3. Disable GitHub Actions to keep repo minimal and zero-CI-noise.
gh api -X PUT "repos/$FullRepo/actions/permissions" -F enabled=false | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Warning "Could not disable GitHub Actions (verify permissions)." }

# 4. Push main branch + annotated tag v1.0.0.
$RemoteUrl = "https://github.com/$FullRepo.git"
$ExistingRemote = git remote get-url origin 2>$null
if ($LASTEXITCODE -ne 0) {
    git remote add origin $RemoteUrl
}
else {
    git remote set-url origin $RemoteUrl
}

git branch -M main
$TagExists = git tag -l $Tag
if ([string]::IsNullOrWhiteSpace($TagExists)) {
    git tag -a $Tag -m "BuildReap $Tag — First stable production release"
}

git push -u origin main
if ($LASTEXITCODE -ne 0) { throw "git push main failed" }
git push origin $Tag
if ($LASTEXITCODE -ne 0) { throw "git push $Tag failed" }

# 5. Publish Latest Stable Release with ZIP + .sha256 sidecar.
$ReleaseNotes = @'
## BuildReap v__VERSION__ — Portable Windows x64

Single zero-telemetry portable Rust binary combining a **native GPU desktop GUI**, **interactive `ratatui` TUI**, **scriptable CLI**, and **zero-config MCP server** for AI coding agents.

### Highlights
- **58+ Verified Artifact Rules** (anchor manifest + internal tool signature marker required)
- **2026 AI & Agent Bloat Detector** (HuggingFace, Ollama, LM Studio, PyTorch, `uv`, `pnpm`, `cargo`, `nuget`, `gradle`)
- **True Physical NTFS Hardlink Deduplication** (`GetCompressedFileSizeW` + Win32 file indices)
- **Active-Project Shield** (open Win32 locks, dirty Git detection, bare `.venv` review, portable `keep_list.json`)
- **Cryptographic SHA-256 Dry-Run Plans + TOCTOU File-ID Lock**
- **NTFS Junction Escape Immunity** for both **Fast Purge** and **Windows Recycle Bin**
- **Live English / العربية (Arabic RTL) UI Toggle**
- **MCP JSON-RPC 2.0 Server** (`scan_developer_bloat`, `preview_cleanup_plan`, `reclaim_approved_plan`)

### Checksum (`SHA-256`)
```
__ZIP_SHA__  BuildReap-v__VERSION__-win-x64-Portable.zip
```

### MCP 1-Line Setup
```bash
claude mcp add buildreap -- buildreap mcp
```
'@
$ReleaseNotes = $ReleaseNotes.Replace('__VERSION__', $Version).Replace('__ZIP_SHA__', $ZipSha)

$NotesFile = Join-Path $env:TEMP "buildreap_release_notes_$Tag.md"
Set-Content -Path $NotesFile -Value $ReleaseNotes -Encoding UTF8
try {
    gh release view $Tag --repo $FullRepo 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) {
        Write-Host "[publish] Release $Tag already exists; updating assets & notes idempotently..."
        gh release upload $Tag $ZipPath $ShaPath --repo $FullRepo --clobber
        if ($LASTEXITCODE -ne 0) { throw "gh release upload failed" }
        gh release edit $Tag --repo $FullRepo --title "BuildReap $Tag — Safe Developer & AI Bloat Reclaimer" --notes-file $NotesFile --latest
        if ($LASTEXITCODE -ne 0) { throw "gh release edit failed" }
    }
    else {
        gh release create $Tag $ZipPath $ShaPath `
            --repo $FullRepo `
            --title "BuildReap $Tag — Safe Developer & AI Bloat Reclaimer" `
            --notes-file $NotesFile `
            --latest
        if ($LASTEXITCODE -ne 0) { throw "gh release create failed" }
    }
}
finally {
    if (Test-Path $NotesFile) { Remove-Item -Force $NotesFile }
}

# 6. Update profile README on byahmadammar/byahmadammar (idempotent marker append).
$ProfileRepo = "$Owner/$Owner"
$ProfileReadmeRaw = gh api "repos/$ProfileRepo/contents/README.md" 2>$null
if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($ProfileReadmeRaw)) {
    $ProfileObj = $ProfileReadmeRaw | ConvertFrom-Json
    $DecodedBytes = [System.Convert]::FromBase64String(($ProfileObj.content -replace '\s', ''))
    $ProfileText = [System.Text.Encoding]::UTF8.GetString($DecodedBytes)
    $Snippet = '- **[BuildReap](https://github.com/' + $FullRepo + ')** (`v' + $Version + '`) — Safe portable Rust developer & AI model bloat reclaimer for Windows (GPU GUI, `ratatui` TUI, CLI & MCP server; SHA-256 dry-run plans, TOCTOU lock, junction escape immunity).'
    if ($ProfileText -notmatch [regex]::Escape("github.com/$FullRepo")) {
        $UpdatedText = $ProfileText.TrimEnd() + "`n`n## Featured Release`n$Snippet`n"
        $UpdatedB64 = [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($UpdatedText))
        $Payload = @{
            message = "docs: feature BuildReap v$Version release"
            content = $UpdatedB64
            sha = $ProfileObj.sha
        } | ConvertTo-Json -Compress
        $Payload | gh api -X PUT "repos/$ProfileRepo/contents/README.md" --input - | Out-Null
        Write-Host "[publish] Updated $ProfileRepo README.md."
    }
    else {
        Write-Host "[publish] $ProfileRepo README.md already links BuildReap."
    }
}

Write-Host "[publish] SUCCESS: https://github.com/$FullRepo/releases/tag/$Tag"
