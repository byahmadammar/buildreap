#Requires -Version 5.1
<#
.SYNOPSIS
    Registers, unregisters, or executes a strictly READ-ONLY weekly BuildReap scan task.

.DESCRIPTION
    Creates a least-privilege Windows Scheduled Task (`BuildReap-ReadOnly-WeeklyScan`)
    for the current user that runs `buildreap.exe scan --json` and saves timestamped
    JSON and HTML reports into `<data_dir>\reports\`.

    STRICT READ-ONLY GUARANTEE:
    - Invokes ONLY the read-only `scan` subcommand with `--json`.
    - Contains ZERO deletion flags (`clean`, `--purge`, `--recycle`, `--yes`, `--plan`).
    - Performs ZERO file or folder deletions anywhere on disk.
    - Supports `-WhatIf` for a full dry preview before registering, unregistering, or scanning.

.PARAMETER TaskName
    Scheduled Task name. Defaults to `BuildReap-ReadOnly-WeeklyScan`.

.PARAMETER BuildReapExe
    Path to `buildreap.exe`. Auto-discovered from the portable/release directory or `PATH` if omitted.

.PARAMETER DataDir
    Portable BuildReap data directory. Reports are written to `<DataDir>\reports\`.
    Defaults to `$env:BUILDREAP_DATA_DIR` if set, otherwise `<dir_of_buildreap.exe>\data`.

.PARAMETER ScanPaths
    Optional workspace directories to scan. If omitted, BuildReap scans its default detected roots.

.PARAMETER OlderThan
    Minimum age threshold passed to `buildreap scan --older-than` (e.g. `7d`, `14d`, `30d`, `24h`).

.PARAMETER NoAiCaches
    Passes `--no-ai-caches` to `buildreap scan`.

.PARAMETER NoGlobalCaches
    Passes `--no-global-caches` to `buildreap scan`.

.PARAMETER JsonOnly
    Write only the timestamped `.json` report and skip generating the companion `.html` summary.

.PARAMETER DayOfWeek
    Day of the week to run the read-only scan. Defaults to `Sunday`.

.PARAMETER AtTime
    24-hour local time (`HH:mm`) to trigger the weekly scan. Defaults to `09:00`.

.PARAMETER Unregister
    Removes the scheduled task instead of registering it. Supports `-WhatIf`.

.PARAMETER ExecuteScan
    Executes the strictly read-only `buildreap.exe scan --json` run immediately and writes
    timestamped JSON (and HTML unless `-JsonOnly`) reports into `<DataDir>\reports\`.
    This is the entrypoint invoked by the Scheduled Task. Supports `-WhatIf`.

.EXAMPLE
    .\scripts\register_readonly_weekly_scan.ps1 -WhatIf
    Previews the exact Scheduled Task definition, read-only command, and report folder without creating the task.

.EXAMPLE
    .\scripts\register_readonly_weekly_scan.ps1 -BuildReapExe 'C:\Tools\BuildReap\buildreap.exe' -ScanPaths 'C:\Projects' -DayOfWeek Sunday -AtTime '09:00'
    Registers the read-only weekly scan task for the current user.

.EXAMPLE
    .\scripts\register_readonly_weekly_scan.ps1 -ExecuteScan -BuildReapExe 'C:\Tools\BuildReap\buildreap.exe'
    Runs a single read-only scan immediately and saves timestamped JSON + HTML reports under `<data_dir>\reports\`.

.EXAMPLE
    .\scripts\register_readonly_weekly_scan.ps1 -Unregister
    Removes the `BuildReap-ReadOnly-WeeklyScan` Scheduled Task.
#>
[CmdletBinding(SupportsShouldProcess = $true, DefaultParameterSetName = 'Register')]
param(
    [Parameter(ParameterSetName = 'Register')]
    [Parameter(ParameterSetName = 'Unregister')]
    [ValidateNotNullOrEmpty()]
    [string]$TaskName = 'BuildReap-ReadOnly-WeeklyScan',

    [Parameter(ParameterSetName = 'Register')]
    [Parameter(ParameterSetName = 'ExecuteScan')]
    [string]$BuildReapExe,

    [Parameter(ParameterSetName = 'Register')]
    [Parameter(ParameterSetName = 'ExecuteScan')]
    [string]$DataDir,

    [Parameter(ParameterSetName = 'Register')]
    [Parameter(ParameterSetName = 'ExecuteScan')]
    [string[]]$ScanPaths = @(),

    [Parameter(ParameterSetName = 'Register')]
    [Parameter(ParameterSetName = 'ExecuteScan')]
    [ValidatePattern('^\d+[smhdw]$')]
    [string]$OlderThan = '14d',

    [Parameter(ParameterSetName = 'Register')]
    [Parameter(ParameterSetName = 'ExecuteScan')]
    [switch]$NoAiCaches,

    [Parameter(ParameterSetName = 'Register')]
    [Parameter(ParameterSetName = 'ExecuteScan')]
    [switch]$NoGlobalCaches,

    [Parameter(ParameterSetName = 'Register')]
    [Parameter(ParameterSetName = 'ExecuteScan')]
    [switch]$JsonOnly,

    [Parameter(ParameterSetName = 'Register')]
    [System.DayOfWeek]$DayOfWeek = [System.DayOfWeek]::Sunday,

    [Parameter(ParameterSetName = 'Register')]
    [ValidatePattern('^([01]\d|2[0-3]):[0-5]\d$')]
    [string]$AtTime = '09:00',

    [Parameter(Mandatory = $true, ParameterSetName = 'Unregister')]
    [switch]$Unregister,

    [Parameter(Mandatory = $true, ParameterSetName = 'ExecuteScan')]
    [switch]$ExecuteScan
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-SafeCliValue {
    param(
        [Parameter(Mandatory = $true)][string]$Value,
        [Parameter(Mandatory = $true)][string]$Label
    )
    if ($Value -match '[\r\n\0"]') {
        throw "Unsafe control character or double-quote in ${Label}: '$Value'"
    }
}

function Format-Win32Arg {
    param([Parameter(Mandatory = $true)][string]$Arg)
    if ($Arg.Length -gt 0 -and $Arg -notmatch '[\s"]') {
        return $Arg
    }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $backslashes = 0
    for ($i = 0; $i -lt $Arg.Length; $i++) {
        $ch = $Arg[$i]
        if ($ch -eq '\') {
            $backslashes++
        } elseif ($ch -eq '"') {
            [void]$sb.Append(('\' * ($backslashes * 2 + 1)))
            [void]$sb.Append('"')
            $backslashes = 0
        } else {
            if ($backslashes -gt 0) {
                [void]$sb.Append(('\' * $backslashes))
                $backslashes = 0
            }
            [void]$sb.Append($ch)
        }
    }
    if ($backslashes -gt 0) {
        [void]$sb.Append(('\' * ($backslashes * 2)))
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Resolve-BuildReapExecutable {
    param([string]$ExplicitPath)

    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        Assert-SafeCliValue -Value $ExplicitPath -Label 'BuildReapExe'
        if (-not (Test-Path -LiteralPath $ExplicitPath -PathType Leaf)) {
            throw "buildreap.exe not found at: $ExplicitPath"
        }
        return (Resolve-Path -LiteralPath $ExplicitPath).Path
    }

    $repoRoot = Split-Path -Parent $PSScriptRoot
    $candidates = @(
        (Join-Path $PSScriptRoot 'buildreap.exe'),
        (Join-Path $repoRoot 'buildreap.exe'),
        (Join-Path $repoRoot 'target\x86_64-pc-windows-msvc\release\buildreap.exe')
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return (Resolve-Path -LiteralPath $candidate).Path
        }
    }

    $cmd = Get-Command -Name 'buildreap.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $cmd -and -not [string]::IsNullOrWhiteSpace($cmd.Source)) {
        return $cmd.Source
    }

    throw "Could not locate buildreap.exe automatically. Pass -BuildReapExe '<path>\buildreap.exe'."
}

function Resolve-PortableDataDir {
    param(
        [string]$ExplicitDataDir,
        [Parameter(Mandatory = $true)][string]$ExePath
    )

    if (-not [string]::IsNullOrWhiteSpace($ExplicitDataDir)) {
        Assert-SafeCliValue -Value $ExplicitDataDir -Label 'DataDir'
        return $ExplicitDataDir
    }

    $envDir = [Environment]::GetEnvironmentVariable('BUILDREAP_DATA_DIR')
    if (-not [string]::IsNullOrWhiteSpace($envDir)) {
        Assert-SafeCliValue -Value $envDir -Label 'BUILDREAP_DATA_DIR'
        return $envDir
    }

    return (Join-Path (Split-Path -Parent $ExePath) 'data')
}

function Normalize-ScanPathList {
    param([string[]]$RawPaths)

    $result = New-Object System.Collections.Generic.List[string]
    foreach ($entry in @($RawPaths)) {
        if ([string]::IsNullOrWhiteSpace($entry)) { continue }
        foreach ($part in ($entry -split ';')) {
            $trimmed = $part.Trim()
            if ([string]::IsNullOrWhiteSpace($trimmed)) { continue }
            Assert-SafeCliValue -Value $trimmed -Label 'ScanPaths'
            $result.Add($trimmed)
        }
    }
    return @($result.ToArray())
}

function Build-ReadOnlyScanArguments {
    param(
        [string[]]$ResolvedScanPaths,
        [string]$MinAge,
        [bool]$DisableAiCaches,
        [bool]$DisableGlobalCaches
    )

    # HARD INVARIANT: Only the strictly read-only `scan` subcommand with `--json` is ever built.
    $argsList = New-Object System.Collections.Generic.List[string]
    $argsList.Add('scan')
    foreach ($p in @($ResolvedScanPaths)) {
        $argsList.Add($p)
    }
    $argsList.Add('--older-than')
    $argsList.Add($MinAge)
    if ($DisableAiCaches) {
        $argsList.Add('--no-ai-caches')
    } else {
        $argsList.Add('--include-ai-caches')
    }
    if ($DisableGlobalCaches) {
        $argsList.Add('--no-global-caches')
    }
    $argsList.Add('--json')

    # Defensive assertion: refuse any destructive token ever entering the argument list.
    $forbidden = @('clean', '--purge', '--recycle', '--yes', '--plan', '--allow-review', '--out-plan')
    foreach ($tok in $argsList) {
        if ($forbidden -contains $tok.ToLowerInvariant()) {
            throw "Safety invariant violated: forbidden non-read-only argument '$tok'."
        }
    }
    if ($argsList[0] -ne 'scan') {
        throw "Safety invariant violated: first argument must be 'scan'."
    }

    return @($argsList.ToArray())
}

function Format-HumanBytes {
    param([double]$Bytes)
    $units = @('B', 'KiB', 'MiB', 'GiB', 'TiB')
    $val = [Math]::Max(0.0, $Bytes)
    $idx = 0
    while ($val -ge 1024.0 -and $idx -lt ($units.Length - 1)) {
        $val = $val / 1024.0
        $idx++
    }
    if ($idx -eq 0) {
        return ('{0:N0} {1}' -f $val, $units[$idx])
    }
    return ('{0:N2} {1}' -f $val, $units[$idx])
}

function Convert-ScanReportToHtml {
    param(
        [Parameter(Mandatory = $true)]$Report,
        [Parameter(Mandatory = $true)][string]$JsonFileName
    )

    $enc = {
        param([object]$Text)
        if ($null -eq $Text) { return '' }
        return [System.Net.WebUtility]::HtmlEncode([string]$Text)
    }

    $items = if ($null -ne $Report.items) { @($Report.items) } else { @() }
    $sortedItems = @($items | Sort-Object -Property reclaimable_bytes -Descending)
    $warnings = if ($null -ne $Report.warnings) { @($Report.warnings) } else { @() }
    $roots = if ($null -ne $Report.scanned_roots) { @($Report.scanned_roots) } else { @() }

    $rowBuilder = New-Object System.Text.StringBuilder
    foreach ($item in $sortedItems) {
        $safetyText = [string]$item.safety
        $badgeClass = switch ($safetyText.ToLowerInvariant()) {
            'safe_stale'    { 'badge-safe' }
            'review_first'  { 'badge-review' }
            'pinned_keep'   { 'badge-pinned' }
            'locked_active' { 'badge-locked' }
            default         { 'badge-review' }
        }
        [void]$rowBuilder.AppendLine('<tr>')
        [void]$rowBuilder.AppendLine("  <td><span class=`"badge $badgeClass`">$(& $enc $safetyText)</span></td>")
        [void]$rowBuilder.AppendLine("  <td>$(& $enc $item.ecosystem)</td>")
        [void]$rowBuilder.AppendLine("  <td class=`"num`">$(& $enc $item.age_days)d</td>")
        [void]$rowBuilder.AppendLine("  <td class=`"num`">$(& $enc (Format-HumanBytes ([double]$item.physical_bytes)))</td>")
        [void]$rowBuilder.AppendLine("  <td class=`"num reclaim`">$(& $enc (Format-HumanBytes ([double]$item.reclaimable_bytes)))</td>")
        [void]$rowBuilder.AppendLine("  <td class=`"path`">$(& $enc $item.path)</td>")
        [void]$rowBuilder.AppendLine('</tr>')
    }
    if ($sortedItems.Count -eq 0) {
        [void]$rowBuilder.AppendLine('<tr><td colspan="6" class="empty">No matching developer artifacts found.</td></tr>')
    }

    $warningHtml = ''
    if ($warnings.Count -gt 0) {
        $wb = New-Object System.Text.StringBuilder
        [void]$wb.AppendLine('<section class="warnings"><h2>Warnings</h2><ul>')
        foreach ($w in $warnings) {
            [void]$wb.AppendLine("<li>$(& $enc $w)</li>")
        }
        [void]$wb.AppendLine('</ul></section>')
        $warningHtml = $wb.ToString()
    }

    $rootsDisplay = if ($roots.Count -gt 0) { ($roots -join ', ') } else { '(default detected roots)' }

    return @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BuildReap Read-Only Scan Report</title>
<style>
  :root { color-scheme: dark; }
  body { margin: 0; padding: 24px; background: #0b1120; color: #e2e8f0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; line-height: 1.45; }
  .wrap { max-width: 1200px; margin: 0 auto; }
  header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 12px; border-bottom: 1px solid #1e293b; padding-bottom: 14px; margin-bottom: 20px; }
  h1 { margin: 0; font-size: 1.45rem; color: #f8fafc; }
  .pill { display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 0.78rem; font-weight: 600; background: #064e3b; color: #6ee7b7; border: 1px solid #047857; }
  .meta { color: #94a3b8; font-size: 0.88rem; margin-bottom: 18px; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; margin-bottom: 22px; }
  .card { background: #111827; border: 1px solid #1f2937; border-radius: 10px; padding: 14px 16px; }
  .card .label { color: #94a3b8; font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; }
  .card .val { font-size: 1.35rem; font-weight: 700; color: #f8fafc; margin-top: 4px; }
  .card .val.accent { color: #34d399; }
  table { width: 100%; border-collapse: collapse; background: #111827; border: 1px solid #1f2937; border-radius: 10px; overflow: hidden; font-size: 0.88rem; }
  th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid #1f2937; }
  th { background: #0f172a; color: #94a3b8; font-weight: 600; font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; }
  td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
  td.reclaim { color: #34d399; font-weight: 600; }
  td.path { font-family: Consolas, "Cascadia Mono", monospace; font-size: 0.82rem; word-break: break-all; color: #cbd5e1; }
  td.empty { text-align: center; color: #94a3b8; padding: 24px; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 0.75rem; font-weight: 600; white-space: nowrap; }
  .badge-safe { background: #064e3b; color: #6ee7b7; }
  .badge-review { background: #78350f; color: #fde68a; }
  .badge-pinned { background: #1e3a8a; color: #93c5fd; }
  .badge-locked { background: #7f1d1d; color: #fca5a5; }
  .warnings { margin-top: 18px; background: #1c1917; border: 1px solid #78350f; border-radius: 8px; padding: 12px 16px; }
  .warnings h2 { margin: 0 0 8px 0; font-size: 0.95rem; color: #fde68a; }
  footer { margin-top: 18px; color: #64748b; font-size: 0.8rem; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>BuildReap Weekly Scan Report</h1>
    <span class="pill">READ-ONLY AUDIT &middot; NO FILES MODIFIED</span>
  </header>
  <div class="meta">
    Started (UTC): <strong>$(& $enc $Report.started_at_utc)</strong> &middot;
    Duration: <strong>$(& $enc $Report.duration_ms) ms</strong> &middot;
    Dirs visited: <strong>$(& $enc $Report.dirs_visited)</strong> &middot;
    Roots: <code>$(& $enc $rootsDisplay)</code>
  </div>
  <div class="cards">
    <div class="card"><div class="label">SafeStale Reclaimable</div><div class="val accent">$(& $enc (Format-HumanBytes ([double]$Report.safe_stale_reclaimable_bytes)))</div></div>
    <div class="card"><div class="label">Total Reclaimable</div><div class="val">$(& $enc (Format-HumanBytes ([double]$Report.total_reclaimable_bytes)))</div></div>
    <div class="card"><div class="label">Total Physical</div><div class="val">$(& $enc (Format-HumanBytes ([double]$Report.total_physical_bytes)))</div></div>
    <div class="card"><div class="label">Discovered Items</div><div class="val">$(& $enc $sortedItems.Count)</div></div>
  </div>
  <table>
    <thead>
      <tr>
        <th>Safety</th>
        <th>Ecosystem</th>
        <th class="num">Age</th>
        <th class="num">Physical</th>
        <th class="num">Reclaimable</th>
        <th>Path</th>
      </tr>
    </thead>
    <tbody>
$($rowBuilder.ToString().TrimEnd())
    </tbody>
  </table>
  $warningHtml
  <footer>Source JSON: <code>$(& $enc $JsonFileName)</code> &middot; Generated by <code>scripts/register_readonly_weekly_scan.ps1</code> (read-only mode).</footer>
</div>
</body>
</html>
"@
}

# ---------------------------------------------------------------------------
# Mode 1: Unregister Scheduled Task
# ---------------------------------------------------------------------------
if ($PSCmdlet.ParameterSetName -eq 'Unregister') {
    $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($null -eq $existing) {
        Write-Host "[readonly-scan] Scheduled task '$TaskName' does not exist (nothing to unregister)."
        return
    }

    if ($PSCmdlet.ShouldProcess($TaskName, 'Unregister read-only BuildReap Scheduled Task')) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "[readonly-scan] Unregistered scheduled task '$TaskName'."
    }
    return
}

# Resolve common paths and strictly read-only CLI arguments
$ResolvedExe = Resolve-BuildReapExecutable -ExplicitPath $BuildReapExe
$ResolvedDataDir = Resolve-PortableDataDir -ExplicitDataDir $DataDir -ExePath $ResolvedExe
$ReportsDir = Join-Path $ResolvedDataDir 'reports'
$ResolvedScanPaths = Normalize-ScanPathList -RawPaths $ScanPaths
$ScanArgArray = Build-ReadOnlyScanArguments `
    -ResolvedScanPaths $ResolvedScanPaths `
    -MinAge $OlderThan `
    -DisableAiCaches $NoAiCaches.IsPresent `
    -DisableGlobalCaches $NoGlobalCaches.IsPresent
$ScanArgLine = (@($ScanArgArray | ForEach-Object { Format-Win32Arg $_ }) -join ' ')

# ---------------------------------------------------------------------------
# Mode 2: Execute Strictly Read-Only Scan & Save Timestamped JSON / HTML Reports
# ---------------------------------------------------------------------------
if ($PSCmdlet.ParameterSetName -eq 'ExecuteScan') {
    $Stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss') + 'Z'
    $JsonPath = Join-Path $ReportsDir "buildreap-scan-$Stamp.json"
    $HtmlPath = Join-Path $ReportsDir "buildreap-scan-$Stamp.html"

    Write-Host "[readonly-scan] Mode:    READ-ONLY (no files will be moved or deleted)"
    Write-Host "[readonly-scan] Command: `"$ResolvedExe`" $ScanArgLine"
    Write-Host "[readonly-scan] Output:  $JsonPath"
    if (-not $JsonOnly.IsPresent) {
        Write-Host "[readonly-scan] HTML:    $HtmlPath"
    }

    if (-not $PSCmdlet.ShouldProcess($ReportsDir, "Run read-only BuildReap scan and save report '$JsonPath'")) {
        return
    }

    New-Item -ItemType Directory -Force -Path $ReportsDir | Out-Null

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $ResolvedExe
    $psi.Arguments = $ScanArgLine
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    $psi.EnvironmentVariables['BUILDREAP_DATA_DIR'] = $ResolvedDataDir

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    $stdoutText = $stdoutTask.GetAwaiter().GetResult()
    $stderrText = $stderrTask.GetAwaiter().GetResult()
    $exitCode = $proc.ExitCode
    $proc.Dispose()

    if ($exitCode -ne 0) {
        throw "Read-only scan failed (exit $exitCode): $($stderrText.Trim())"
    }

    # Validate JSON payload before writing
    $parsedReport = $stdoutText | ConvertFrom-Json
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($JsonPath, $stdoutText, $utf8NoBom)
    Write-Host "[readonly-scan] Saved JSON report: $JsonPath"

    if (-not $JsonOnly.IsPresent) {
        $htmlContent = Convert-ScanReportToHtml -Report $parsedReport -JsonFileName (Split-Path -Leaf $JsonPath)
        [System.IO.File]::WriteAllText($HtmlPath, $htmlContent, $utf8NoBom)
        Write-Host "[readonly-scan] Saved HTML report: $HtmlPath"
    }
    return
}

# ---------------------------------------------------------------------------
# Mode 3 (Default): Register Strictly Read-Only Weekly Scheduled Task
# ---------------------------------------------------------------------------
$ScriptSelfPath = (Resolve-Path -LiteralPath $PSCommandPath).Path
Assert-SafeCliValue -Value $ScriptSelfPath -Label 'ScriptPath'

$TaskArgTokens = New-Object System.Collections.Generic.List[string]
$TaskArgTokens.Add('-NoProfile')
$TaskArgTokens.Add('-NonInteractive')
$TaskArgTokens.Add('-WindowStyle')
$TaskArgTokens.Add('Hidden')
$TaskArgTokens.Add('-ExecutionPolicy')
$TaskArgTokens.Add('Bypass')
$TaskArgTokens.Add('-File')
$TaskArgTokens.Add($ScriptSelfPath)
$TaskArgTokens.Add('-ExecuteScan')
$TaskArgTokens.Add('-BuildReapExe')
$TaskArgTokens.Add($ResolvedExe)
$TaskArgTokens.Add('-DataDir')
$TaskArgTokens.Add($ResolvedDataDir)
$TaskArgTokens.Add('-OlderThan')
$TaskArgTokens.Add($OlderThan)
if ($ResolvedScanPaths.Count -gt 0) {
    $TaskArgTokens.Add('-ScanPaths')
    $TaskArgTokens.Add(($ResolvedScanPaths -join ';'))
}
if ($NoAiCaches.IsPresent) {
    $TaskArgTokens.Add('-NoAiCaches')
}
if ($NoGlobalCaches.IsPresent) {
    $TaskArgTokens.Add('-NoGlobalCaches')
}
if ($JsonOnly.IsPresent) {
    $TaskArgTokens.Add('-JsonOnly')
}

$TaskArgumentString = (@($TaskArgTokens | ForEach-Object { Format-Win32Arg $_ }) -join ' ')
$TriggerDateTime = [datetime]::ParseExact($AtTime, 'HH:mm', [System.Globalization.CultureInfo]::InvariantCulture)
$CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$TaskDescription = 'BuildReap strictly READ-ONLY weekly developer bloat scan (runs `buildreap.exe scan --json` only; zero deletion flags; writes timestamped JSON/HTML reports to <data_dir>\reports\).'

Write-Host '=== BuildReap Strictly Read-Only Weekly Scan Preview ==='
Write-Host "  Task Name:       $TaskName"
Write-Host "  User / Level:    $CurrentUser (Limited / non-elevated)"
Write-Host "  Schedule:        Weekly on $DayOfWeek at $AtTime (local time)"
Write-Host "  BuildReap Exe:   $ResolvedExe"
Write-Host "  Read-Only Cmd:   `"$ResolvedExe`" $ScanArgLine"
Write-Host "  Reports Folder:  $ReportsDir"
Write-Host "  Report Formats:  $(if ($JsonOnly.IsPresent) { 'JSON only' } else { 'JSON + HTML' })"
Write-Host '  Deletion Flags:  NONE (strictly read-only)'

if ($PSCmdlet.ShouldProcess($TaskName, "Register strictly read-only weekly Scheduled Task (Weekly $DayOfWeek at $AtTime -> $ReportsDir)")) {
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $TaskArgumentString
    $trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek $DayOfWeek -At $TriggerDateTime
    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -StartWhenAvailable `
        -ExecutionTimeLimit (New-TimeSpan -Hours 1) `
        -MultipleInstances IgnoreNew
    $principal = New-ScheduledTaskPrincipal -UserId $CurrentUser -LogonType Interactive -RunLevel Limited

    Register-ScheduledTask `
        -TaskName $TaskName `
        -Action $action `
        -Trigger $trigger `
        -Settings $settings `
        -Principal $principal `
        -Description $TaskDescription `
        -Force | Out-Null

    Write-Host "[readonly-scan] Registered read-only weekly task '$TaskName'."
    Write-Host "[readonly-scan] To remove later: .\scripts\register_readonly_weekly_scan.ps1 -Unregister"
}
