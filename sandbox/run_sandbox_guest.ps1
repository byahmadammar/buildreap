if ($env:USERNAME -ne 'WDAGUtilityAccount') { Write-Error 'SECURITY ABORT: Windows Sandbox only'; exit 1 }

#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$KitDir = 'C:\SandboxKit'
$ResultsDir = 'C:\SandboxResults'
$ShotsDir = Join-Path $ResultsDir 'screenshots'
$LogsDir = Join-Path $ResultsDir 'logs'
$BuildReapExe = Join-Path $KitDir 'buildreap.exe'
$DataDir = 'C:\BuildReapSandboxData'
$Workspace = 'C:\DevWorkspace'

New-Item -ItemType Directory -Force -Path $ResultsDir, $ShotsDir, $LogsDir, $DataDir | Out-Null
$env:BUILDREAP_DATA_DIR = $DataDir

function Write-Heartbeat([string]$Message) {
    $line = "$(Get-Date -Format 'o') | $Message"
    Set-Content -Path (Join-Path $ResultsDir 'HEARTBEAT.txt') -Value $line -Encoding UTF8
}

function Set-BackdatedMtime([string]$Path, [int]$DaysAgo) {
    if (-not (Test-Path $Path)) { return }
    $dt = (Get-Date).AddDays(-$DaysAgo)
    $item = Get-Item -Force $Path
    $item.LastWriteTime = $dt
    $item.LastAccessTime = $dt
}

function New-DummyFile([string]$Path, [int]$SizeBytes, [int]$DaysAgo) {
    $parent = Split-Path -Parent $Path
    if (-not (Test-Path $parent)) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
    $buf = New-Object byte[] $SizeBytes
    $rng = New-Object System.Random ($Path.GetHashCode())
    $rng.NextBytes($buf)
    [System.IO.File]::WriteAllBytes($Path, $buf)
    Set-BackdatedMtime $Path $DaysAgo
}

$AllPassed = $true
$TestResults = @()
$Benchmark = $null
$McpCheck = $null
$ShotChecks = @()

try {
    # -----------------------------------------------------------------------
    # 1. Execute ALL compiled --no-run test binaries from C:\SandboxKit\tests\
    # -----------------------------------------------------------------------
    Write-Heartbeat 'Running compiled unit + adversarial test binaries'
    $TestFiles = Get-ChildItem -Path (Join-Path $KitDir 'tests') -Filter '*.exe' | Sort-Object Name
    foreach ($tExe in $TestFiles) {
        $logOut = Join-Path $LogsDir "$($tExe.BaseName).stdout.log"
        $logErr = Join-Path $LogsDir "$($tExe.BaseName).stderr.log"
        $proc = Start-Process -FilePath $tExe.FullName -ArgumentList '--test-threads=1' -Wait -PassThru -NoNewWindow -RedirectStandardOutput $logOut -RedirectStandardError $logErr
        $outText = if (Test-Path $logOut) { Get-Content $logOut -Raw } else { '' }
        $passedMatch = [regex]::Match($outText, '(\d+) passed;\s*(\d+) failed')
        $passedCount = if ($passedMatch.Success) { [int]$passedMatch.Groups[1].Value } else { 0 }
        $failedCount = if ($passedMatch.Success) { [int]$passedMatch.Groups[2].Value } else { 0 }
        $ok = ($proc.ExitCode -eq 0 -and $failedCount -eq 0)
        if (-not $ok) { $AllPassed = $false }
        $TestResults += [PSCustomObject]@{
            binary = $tExe.Name
            exit_code = $proc.ExitCode
            passed = $passedCount
            failed = $failedCount
            ok = $ok
        }
        Write-Heartbeat "Test $($tExe.Name): exit=$($proc.ExitCode) passed=$passedCount failed=$failedCount"
        if (-not $ok) {
            throw "Test binary $($tExe.Name) failed (exit=$($proc.ExitCode), failed=$failedCount). See $logOut / $logErr"
        }
    }

    $TotalTestsPassed = ($TestResults | Measure-Object -Property passed -Sum).Sum
    $TotalTestsFailed = ($TestResults | Measure-Object -Property failed -Sum).Sum
    [PSCustomObject]@{
        binaries_run = $TestResults.Count
        total_passed = $TotalTestsPassed
        total_failed = $TotalTestsFailed
        results = $TestResults
    } | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $ResultsDir 'TEST_SUMMARY.json') -Encoding UTF8

    # -----------------------------------------------------------------------
    # 2. Seed rich realistic C:\DevWorkspace
    # -----------------------------------------------------------------------
    Write-Heartbeat 'Seeding realistic C:\DevWorkspace'
    if (Test-Path $Workspace) { Remove-Item -Recurse -Force $Workspace }
    New-Item -ItemType Directory -Force -Path $Workspace | Out-Null

    # aurora-engine (stale Rust, 68d)
    $aurora = Join-Path $Workspace 'aurora-engine'
    New-Item -ItemType Directory -Force -Path "$aurora\src", "$aurora\target\release\deps", "$aurora\target\release\.fingerprint" | Out-Null
    Set-Content -Path "$aurora\Cargo.toml" -Value "[package]`nname = `"aurora-engine`"`nversion = `"2.4.0`"`nedition = `"2021`"`n" -Encoding UTF8
    Set-Content -Path "$aurora\src\main.rs" -Value "fn main() { println!(`"aurora`"); }`n" -Encoding UTF8
    Set-Content -Path "$aurora\target\CACHEDIR.TAG" -Value "Signature: 8a477f597d28d172789f06886806bc55`n" -Encoding ASCII
    Set-Content -Path "$aurora\target\.rustc_info.json" -Value '{"rustc_fingerprint":98765}' -Encoding ASCII
    New-DummyFile "$aurora\target\release\deps\libaurora_core.rlib" (12 * 1024 * 1024) 68
    New-DummyFile "$aurora\target\release\aurora-engine.exe" (8 * 1024 * 1024) 68
    New-DummyFile "$aurora\target\release\.fingerprint\aurora.hash" 4096 68
    foreach ($p in @("$aurora\Cargo.toml", "$aurora\src\main.rs", "$aurora\target\CACHEDIR.TAG", "$aurora\target\.rustc_info.json", "$aurora\target\release\.fingerprint", "$aurora\target\release\deps", "$aurora\target\release", "$aurora\target", $aurora)) { Set-BackdatedMtime $p 68 }

    # quantum-cli (ACTIVE Rust, 1d old + recent git edit)
    $quantum = Join-Path $Workspace 'quantum-cli'
    New-Item -ItemType Directory -Force -Path "$quantum\.git", "$quantum\src", "$quantum\target\debug\deps" | Out-Null
    Set-Content -Path "$quantum\Cargo.toml" -Value "[package]`nname = `"quantum-cli`"`nversion = `"0.9.1`"`nedition = `"2021`"`n" -Encoding UTF8
    Set-Content -Path "$quantum\.git\HEAD" -Value "ref: refs/heads/main`n" -Encoding ASCII
    Set-Content -Path "$quantum\src\main.rs" -Value "fn main() { /* active edit */ }`n" -Encoding UTF8
    Set-Content -Path "$quantum\target\CACHEDIR.TAG" -Value "Signature: 8a477f597d28d172789f06886806bc55`n" -Encoding ASCII
    Set-Content -Path "$quantum\target\.rustc_info.json" -Value '{"rustc_fingerprint":11111}' -Encoding ASCII
    New-DummyFile "$quantum\target\debug\deps\quantum.rlib" (6 * 1024 * 1024) 1
    Set-BackdatedMtime "$quantum\target" 1

    # nexus-web (stale Next.js + pnpm hardlink store, 45d)
    $pnpmStore = 'C:\DevPnpmStore'
    New-Item -ItemType Directory -Force -Path $pnpmStore | Out-Null
    $sharedBlob = Join-Path $pnpmStore 'next-swc.bin'
    New-DummyFile $sharedBlob (10 * 1024 * 1024) 45

    $nexus = Join-Path $Workspace 'nexus-web'
    New-Item -ItemType Directory -Force -Path "$nexus\node_modules\.pnpm", "$nexus\.next\cache", "$nexus\.turbo" | Out-Null
    Set-Content -Path "$nexus\package.json" -Value '{"name":"nexus-web","dependencies":{"next":"15.1.0"}}' -Encoding UTF8
    Set-Content -Path "$nexus\pnpm-lock.yaml" -Value "lockfileVersion: '9.0'`n" -Encoding UTF8
    Set-Content -Path "$nexus\node_modules\.modules.yaml" -Value "packageManager: pnpm@9.12.0`n" -Encoding UTF8
    cmd /c mklink /H "$nexus\node_modules\.pnpm\next-swc.bin" "$sharedBlob" | Out-Null
    New-DummyFile "$nexus\node_modules\.pnpm\react.js" (4 * 1024 * 1024) 45
    New-DummyFile "$nexus\.next\cache\webpack.pack" (9 * 1024 * 1024) 45
    New-DummyFile "$nexus\.turbo\cache.tar" (5 * 1024 * 1024) 45
    foreach ($p in @("$nexus\package.json", "$nexus\pnpm-lock.yaml", "$nexus\node_modules\.modules.yaml", "$nexus\node_modules\.pnpm", "$nexus\node_modules", "$nexus\.next\cache", "$nexus\.next", "$nexus\.turbo", $nexus)) { Set-BackdatedMtime $p 45 }

    # ml-pipeline (stale Python + uv.lock, 52d)
    $ml = Join-Path $Workspace 'ml-pipeline'
    New-Item -ItemType Directory -Force -Path "$ml\.venv\Lib\site-packages", "$ml\.venv\Scripts", "$ml\__pycache__", "$ml\.pytest_cache" | Out-Null
    Set-Content -Path "$ml\pyproject.toml" -Value "[project]`nname = `"ml-pipeline`"`nversion = `"1.0.0`"`n" -Encoding UTF8
    Set-Content -Path "$ml\uv.lock" -Value "version = 1`n" -Encoding UTF8
    Set-Content -Path "$ml\.venv\pyvenv.cfg" -Value "home = C:\Python312`nversion = 3.12.7`n" -Encoding ASCII
    Set-Content -Path "$ml\.pytest_cache\README.md" -Value "# pytest cache`n" -Encoding UTF8
    New-DummyFile "$ml\.venv\Lib\site-packages\torch_stub.pyd" (14 * 1024 * 1024) 52
    New-DummyFile "$ml\__pycache__\train.cpython-312.pyc" (256 * 1024) 52
    foreach ($p in @("$ml\pyproject.toml", "$ml\uv.lock", "$ml\.venv\pyvenv.cfg", "$ml\.venv\Lib\site-packages", "$ml\.venv", "$ml\__pycache__", "$ml\.pytest_cache", $ml)) { Set-BackdatedMtime $p 52 }

    # fintech-api (stale .NET, 92d)
    $fintech = Join-Path $Workspace 'fintech-api'
    New-Item -ItemType Directory -Force -Path "$fintech\bin\Release\net8.0", "$fintech\obj\Release\net8.0" | Out-Null
    Set-Content -Path "$fintech\FintechApi.csproj" -Value '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>' -Encoding UTF8
    New-DummyFile "$fintech\bin\Release\net8.0\FintechApi.dll" (6 * 1024 * 1024) 92
    New-DummyFile "$fintech\obj\Release\net8.0\FintechApi.assets.cache" (3 * 1024 * 1024) 92
    foreach ($p in @("$fintech\FintechApi.csproj", "$fintech\bin\Release\net8.0", "$fintech\bin\Release", "$fintech\bin", "$fintech\obj\Release\net8.0", "$fintech\obj\Release", "$fintech\obj", $fintech)) { Set-BackdatedMtime $p 92 }

    # AI model caches (HuggingFace, Ollama, LM Studio)
    $hfLlama = Join-Path $Workspace 'ai-models\huggingface\hub\models--meta-llama--Llama-3.3-70B-Instruct'
    New-DummyFile "$hfLlama\blobs\llama33_shard_0001.bin" (18 * 1024 * 1024) 74
    New-Item -ItemType Directory -Force -Path "$hfLlama\snapshots\main" | Out-Null
    Set-BackdatedMtime "$hfLlama\snapshots\main" 74; Set-BackdatedMtime "$hfLlama\snapshots" 74; Set-BackdatedMtime "$hfLlama\blobs" 74; Set-BackdatedMtime $hfLlama 74

    $hfQwen = Join-Path $Workspace 'ai-models\huggingface\hub\models--Qwen--Qwen2.5-Coder-32B-Instruct'
    New-DummyFile "$hfQwen\blobs\qwen25_coder_0001.bin" (15 * 1024 * 1024) 55
    New-Item -ItemType Directory -Force -Path "$hfQwen\snapshots\main" | Out-Null
    Set-BackdatedMtime "$hfQwen\snapshots\main" 55; Set-BackdatedMtime "$hfQwen\snapshots" 55; Set-BackdatedMtime "$hfQwen\blobs" 55; Set-BackdatedMtime $hfQwen 55

    $ollamaRoot = Join-Path $Workspace 'ai-models\ollama\models'
    $ollamaBlob1 = 'sha256-1111111111111111111111111111111111111111111111111111111111111111'
    $ollamaBlob2 = 'sha256-2222222222222222222222222222222222222222222222222222222222222222'
    New-DummyFile "$ollamaRoot\blobs\$ollamaBlob1" (11 * 1024 * 1024) 61
    New-DummyFile "$ollamaRoot\blobs\$ollamaBlob2" (7 * 1024 * 1024) 48
    $manifestDir1 = "$ollamaRoot\manifests\registry.ollama.ai\library\deepseek-r1"
    $manifestDir2 = "$ollamaRoot\manifests\registry.ollama.ai\library\qwen2.5-coder"
    New-Item -ItemType Directory -Force -Path $manifestDir1, $manifestDir2 | Out-Null
    Set-Content -Path "$manifestDir1\14b" -Value "{`"schemaVersion`":2,`"layers`":[{`"digest`":`"sha256:1111111111111111111111111111111111111111111111111111111111111111`",`"size`":$(11*1024*1024)}]}" -Encoding UTF8
    Set-Content -Path "$manifestDir2\7b" -Value "{`"schemaVersion`":2,`"layers`":[{`"digest`":`"sha256:2222222222222222222222222222222222222222222222222222222222222222`",`"size`":$(7*1024*1024)}]}" -Encoding UTF8
    Set-BackdatedMtime "$manifestDir1\14b" 61; Set-BackdatedMtime "$manifestDir2\7b" 48

    $lmStudio = Join-Path $Workspace 'ai-models\lm-studio\models\lmstudio-community\DeepSeek-R1-Distill-Qwen-14B-GGUF'
    New-DummyFile "$lmStudio\model.gguf" (13 * 1024 * 1024) 63
    Set-BackdatedMtime $lmStudio 63

    # Decoy generic non-artifact folder (must NOT match!)
    $decoy = Join-Path $Workspace 'marketing\target'
    New-Item -ItemType Directory -Force -Path $decoy | Out-Null
    Set-Content -Path "$decoy\q4_goals.xlsx" -Value 'DO NOT TOUCH: quarterly goals' -Encoding UTF8
    Set-BackdatedMtime "$decoy\q4_goals.xlsx" 90; Set-BackdatedMtime $decoy 90

    # -----------------------------------------------------------------------
    # 3. Scan, dry-run, and purge benchmark
    # -----------------------------------------------------------------------
    Write-Heartbeat 'Running CLI scan + dry-run + purge benchmarks'
    $ScanTimer = [System.Diagnostics.Stopwatch]::StartNew()
    $ScanJsonRaw = & $BuildReapExe scan $Workspace --older-than 14d --include-ai-caches --json
    $ScanExit = $LASTEXITCODE
    $ScanTimer.Stop()
    if ($ScanExit -ne 0) { throw "buildreap scan failed (exit $ScanExit)" }
    Set-Content -Path (Join-Path $ResultsDir 'SCAN_REPORT.json') -Value $ScanJsonRaw -Encoding UTF8
    $ScanReport = $ScanJsonRaw | ConvertFrom-Json

    # Verify decoy was NOT matched.
    $DecoyHit = $ScanReport.items | Where-Object { $_.path -like '*marketing*target*' }
    if ($null -ne $DecoyHit) {
        throw "SECURITY VIOLATION: decoy marketing\target matched scanner!"
    }

    # Dry-run plan generation
    $DryRunPlanPath = Join-Path $ResultsDir 'dryrun_plan.json'
    & $BuildReapExe clean $Workspace --older-than 14d --include-ai-caches --dry-run --out-plan $DryRunPlanPath | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $DryRunPlanPath)) {
        throw "buildreap clean --dry-run failed"
    }

    # Purge benchmark on disposable copy
    $BenchCopy = 'C:\DevWorkspaceBenchCopy'
    Copy-Item -Path $Workspace -Destination $BenchCopy -Recurse -Force
    $PurgeTimer = [System.Diagnostics.Stopwatch]::StartNew()
    & $BuildReapExe clean $BenchCopy --older-than 14d --include-ai-caches --purge --yes | Out-Null
    $PurgeExit = $LASTEXITCODE
    $PurgeTimer.Stop()
    if ($PurgeExit -ne 0) { throw "buildreap purge benchmark failed (exit $PurgeExit)" }
    if (-not (Test-Path "$BenchCopy\marketing\target\q4_goals.xlsx")) {
        throw "Decoy file deleted during purge benchmark!"
    }

    $Benchmark = [PSCustomObject]@{
        scan_ms = [Math]::Round($ScanTimer.Elapsed.TotalMilliseconds, 1)
        purge_bench_ms = [Math]::Round($PurgeTimer.Elapsed.TotalMilliseconds, 1)
        items_found = $ScanReport.items.Count
        total_reclaimable_bytes = $ScanReport.total_reclaimable_bytes
        safe_stale_reclaimable_bytes = $ScanReport.safe_stale_reclaimable_bytes
        decoy_survived = $true
    }
    $Benchmark | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $ResultsDir 'BENCHMARK_RESULTS.json') -Encoding UTF8

    # -----------------------------------------------------------------------
    # 4. Live MCP stdio JSON-RPC roundtrip
    # -----------------------------------------------------------------------
    Write-Heartbeat 'Verifying live MCP stdio JSON-RPC roundtrip'
    $McpScanReq = @{
        jsonrpc = '2.0'; id = 3; method = 'tools/call'
        params = @{
            name = 'scan_developer_bloat'
            arguments = @{ paths = @($Workspace); older_than = '14d'; include_ai_caches = $true }
        }
    } | ConvertTo-Json -Depth 6 -Compress
    $McpPreviewReq = @{
        jsonrpc = '2.0'; id = 4; method = 'tools/call'
        params = @{
            name = 'preview_cleanup_plan'
            arguments = @{ paths = @($Workspace); older_than = '14d'; include_ai_caches = $true; mode = 'fast_purge' }
        }
    } | ConvertTo-Json -Depth 6 -Compress
    $McpRequests = @(
        '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"sandbox","version":"1.0"}}}',
        '{"jsonrpc":"2.0","method":"notifications/initialized"}',
        '{"jsonrpc":"2.0","id":2,"method":"tools/list"}',
        $McpScanReq,
        $McpPreviewReq
    ) -join "`n"
    $McpPayload = "$McpRequests`n"
    $McpInputFile = Join-Path $LogsDir 'mcp_in.jsonl'
    $McpOutFile = Join-Path $LogsDir 'mcp_out.jsonl'
    $McpErrFile = Join-Path $LogsDir 'mcp_err.log'
    [System.IO.File]::WriteAllText($McpInputFile, $McpPayload, (New-Object System.Text.UTF8Encoding($false)))

    $McpProc = Start-Process -FilePath $BuildReapExe -ArgumentList 'mcp' -Wait -PassThru -NoNewWindow -RedirectStandardInput $McpInputFile -RedirectStandardOutput $McpOutFile -RedirectStandardError $McpErrFile
    if ($McpProc.ExitCode -ne 0) {
        throw "buildreap mcp exited with $($McpProc.ExitCode)"
    }
    $McpLines = @(Get-Content $McpOutFile | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($McpLines.Count -lt 4) {
        throw "Expected >= 4 MCP JSON-RPC responses, got $($McpLines.Count)"
    }
    $HasPlanSha = ($McpLines -join "`n") -match 'plan_sha256'
    if (-not $HasPlanSha) {
        throw "MCP preview_cleanup_plan response did not contain plan_sha256"
    }
    $McpCheck = [PSCustomObject]@{
        exit_code = $McpProc.ExitCode
        response_count = $McpLines.Count
        contains_plan_sha256 = $HasPlanSha
    }

    # -----------------------------------------------------------------------
    # 5. Native GPU GUI 4-shot screenshot tour
    # -----------------------------------------------------------------------
    Write-Heartbeat 'Capturing 4 GPU desktop GUI screenshots'
    $GuiProc = Start-Process -FilePath $BuildReapExe -ArgumentList @('gui', $Workspace, '--screenshot-tour', $ShotsDir) -PassThru -Wait
    if ($GuiProc.ExitCode -ne 0) {
        throw "buildreap gui --screenshot-tour exited with $($GuiProc.ExitCode)"
    }

    Add-Type -AssemblyName System.Drawing
    $GuiShots = @(
        'buildreap-gui-dashboard.png',
        'buildreap-gui-ai-models.png',
        'buildreap-gui-dryrun-modal.png',
        'buildreap-gui-arabic.png'
    )
    foreach ($s in $GuiShots) {
        $p = Join-Path $ShotsDir $s
        if (-not (Test-Path $p)) { throw "GUI screenshot missing: $p" }
        # Re-encode through System.Drawing.Bitmap for compact deflate PNG compression.
        $tmpPng = "$p.reenc.png"
        $bmp = [System.Drawing.Bitmap]::FromFile($p)
        try {
            $w = $bmp.Width; $h = $bmp.Height
            if ($w -lt 1024 -or $h -lt 600) {
                throw "GUI screenshot $s below 1024x600: ${w}x${h}"
            }
            $bmp.Save($tmpPng, [System.Drawing.Imaging.ImageFormat]::Png)
            $ShotChecks += [PSCustomObject]@{ file = $s; width = $w; height = $h }
        }
        finally {
            $bmp.Dispose()
        }
        Move-Item -Force $tmpPng $p
    }

    # -----------------------------------------------------------------------
    # 6. Interactive TUI screenshot + ANSI text snapshot
    # -----------------------------------------------------------------------
    Write-Heartbeat 'Capturing live TUI screenshot + ANSI snapshot'
    $AnsiSnap = Join-Path $ResultsDir 'buildreap-tui-ansi.txt'
    & $BuildReapExe tui $Workspace --older-than 14d --include-ai-caches --render-ansi-snapshot $AnsiSnap | Out-Null

    # Configure readable Consolas console geometry for TUI capture.
    $ConsoleReg = 'HKCU:\Console'
    if (-not (Test-Path $ConsoleReg)) { New-Item -Path $ConsoleReg -Force | Out-Null }
    Set-ItemProperty -Path $ConsoleReg -Name 'FaceName' -Value 'Consolas' -Type String
    Set-ItemProperty -Path $ConsoleReg -Name 'FontSize' -Value ([int](16 -shl 16)) -Type DWord
    Set-ItemProperty -Path $ConsoleReg -Name 'WindowSize' -Value ([int]((38 -shl 16) -bor 132)) -Type DWord
    Set-ItemProperty -Path $ConsoleReg -Name 'ScreenBufferSize' -Value ([int]((38 -shl 16) -bor 132)) -Type DWord

    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class WinCap {
    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int Left, Top, Right, Bottom; }
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
}
"@
    $TuiProc = Start-Process -FilePath $BuildReapExe -ArgumentList @('tui', $Workspace, '--older-than', '14d', '--include-ai-caches') -PassThru
    Start-Sleep -Seconds 5
    try {
        $TuiProc.Refresh()
        $hwnd = $TuiProc.MainWindowHandle
        if ($hwnd -ne [IntPtr]::Zero) {
            [WinCap]::ShowWindow($hwnd, 9) | Out-Null
            [WinCap]::SetForegroundWindow($hwnd) | Out-Null
            Start-Sleep -Milliseconds 1200
            $rect = New-Object WinCap+RECT
            [WinCap]::GetWindowRect($hwnd, [ref]$rect) | Out-Null
            $cw = [Math]::Max(800, $rect.Right - $rect.Left)
            $ch = [Math]::Max(480, $rect.Bottom - $rect.Top)
            $capBmp = New-Object System.Drawing.Bitmap($cw, $ch)
            $gfx = [System.Drawing.Graphics]::FromImage($capBmp)
            $gfx.CopyFromScreen($rect.Left, $rect.Top, 0, 0, $capBmp.Size)
            $tuiPng = Join-Path $ShotsDir 'buildreap-tui.png'
            $capBmp.Save($tuiPng, [System.Drawing.Imaging.ImageFormat]::Png)
            $gfx.Dispose()
            $capBmp.Dispose()
            $ShotChecks += [PSCustomObject]@{ file = 'buildreap-tui.png'; width = $cw; height = $ch }
        }
        else {
            throw "TUI process did not expose a MainWindowHandle for capture."
        }
    }
    finally {
        if (-not $TuiProc.HasExited) {
            Stop-Process -Id $TuiProc.Id -Force -ErrorAction SilentlyContinue
        }
    }

    Write-Heartbeat 'DONE: all checks passed'
    [PSCustomObject]@{
        all_passed = $AllPassed
        completed_at_utc = (Get-Date).ToUniversalTime().ToString('o')
        test_summary = [PSCustomObject]@{
            binaries_run = $TestResults.Count
            total_passed = $TotalTestsPassed
            total_failed = $TotalTestsFailed
        }
        benchmark = $Benchmark
        mcp_smoke_test = $McpCheck
        screenshots = $ShotChecks
    } | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $ResultsDir 'DONE.json') -Encoding UTF8
}
catch {
    $errMsg = $_.Exception.ToString()
    Write-Heartbeat "FAILED: $($_.Exception.Message)"
    Set-Content -Path (Join-Path $LogsDir 'guest_error.log') -Value $errMsg -Encoding UTF8
    [PSCustomObject]@{
        all_passed = $false
        completed_at_utc = (Get-Date).ToUniversalTime().ToString('o')
        error = $_.Exception.Message
        test_results = $TestResults
        benchmark = $Benchmark
        mcp_smoke_test = $McpCheck
    } | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $ResultsDir 'DONE.json') -Encoding UTF8
    exit 1
}
