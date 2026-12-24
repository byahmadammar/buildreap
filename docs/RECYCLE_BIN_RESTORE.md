# Restoring Cleaned Artifacts from the Windows Recycle Bin

By default, BuildReap runs in **Recycle Bin mode** (`CleanupMode::RecycleBin` / `--recycle`), moving approved build artifacts and caches to the Windows Recycle Bin via Win32 `SHFileOperationW` (`FOF_ALLOWUNDO`) and writing an audit receipt for every run.

> **Important:** Items cleaned in **Fast Purge mode** (`CleanupMode::FastPurge` / `--purge`) bypass the Recycle Bin and cannot be restored from it. Because BuildReap never deletes source code, `.git`, or lockfiles, you can regenerate purged artifacts at any time using each project's `rebuild_command` (for example `cargo build`, `npm install`, or `dotnet restore`).

---

## 1. Inspect Your BuildReap Cleanup Receipts

Every cleanup run writes both a JSON and Markdown receipt inside the portable `data/receipts/` directory:

- Default portable location: `<buildreap_dir>\data\receipts\`
- Custom location (if set): `$env:BUILDREAP_DATA_DIR\receipts\`
- Filename pattern: `receipt-YYYYMMDDTHHMMSSZ-<8-char-plan-sha256>.json` and `.md`

List your most recent receipts and inspect which paths were sent to the Recycle Bin:

```powershell
# Adjust to your BuildReap portable folder (or $env:BUILDREAP_DATA_DIR)
$ReceiptsDir = 'C:\Tools\BuildReap\data\receipts'

# Show the 5 most recent JSON receipts
Get-ChildItem -LiteralPath $ReceiptsDir -Filter 'receipt-*.json' |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 5 Name, LastWriteTime

# Inspect the latest receipt's mode and every moved path
$Latest = Get-ChildItem -LiteralPath $ReceiptsDir -Filter 'receipt-*.json' |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1

$Receipt = Get-Content -LiteralPath $Latest.FullName -Raw | ConvertFrom-Json
Write-Host "Receipt ID:   $($Receipt.receipt_id)"
Write-Host "Executed UTC: $($Receipt.executed_at_utc)"
Write-Host "Mode:         $($Receipt.mode)"
Write-Host "Plan SHA-256: $($Receipt.plan_sha256)"

$Receipt.results | Select-Object succeeded, path, files_removed, message | Format-Table -AutoSize
```

Verify that `mode` is `recycle_bin` and note the exact `path` values you want to recover.

---

## 2. Restore via Windows File Explorer (Recommended)

1. Open the **Recycle Bin** from the Desktop, or press `Win + R`, type `shell:RecycleBinFolder`, and press Enter.
2. Switch to **Details** view and sort by **Date Deleted** (newest first).
3. Match **both** the folder name (such as `target`, `node_modules`, or `.venv`) **and** the **Original Location** column against the exact parent path recorded in your `receipt-*.json` or `receipt-*.md` file.
4. Right-click the matching item (or select multiple matching items) and click **Restore**.
5. Confirm the restored folder exists again at its original path.

---

## 3. Verify Recycle Bin Contents via PowerShell (`Shell.Application`)

If you have several identically named folders (such as multiple `target` or `node_modules` directories) in the Recycle Bin, you can cross-reference them directly against a BuildReap JSON receipt using the Windows Shell COM API (`Shell.Application`, `NameSpace(10)` = Recycle Bin):

### Read-Only Verification (No Changes Made)

```powershell
$ReceiptFile = 'C:\Tools\BuildReap\data\receipts\receipt-20261224T120000Z-a1b2c3d4.json'
$Receipt = Get-Content -LiteralPath $ReceiptFile -Raw | ConvertFrom-Json

$WantedPaths = @{}
foreach ($entry in $Receipt.results) {
    if ($entry.succeeded) {
        $WantedPaths[$entry.path.TrimEnd('\').ToLowerInvariant()] = $true
    }
}

$Shell = New-Object -ComObject Shell.Application
$RecycleBin = $Shell.NameSpace(10)

$Matches = foreach ($item in $RecycleBin.Items()) {
    $name        = $RecycleBin.GetDetailsOf($item, 0)
    $origDir     = $RecycleBin.GetDetailsOf($item, 1)
    $deletedDate = $RecycleBin.GetDetailsOf($item, 2)
    $fullOrig    = (Join-Path $origDir $name).TrimEnd('\')

    if ($WantedPaths.ContainsKey($fullOrig.ToLowerInvariant())) {
        [PSCustomObject]@{
            OriginalPath = $fullOrig
            DateDeleted  = $deletedDate
            ShellItem    = $item
        }
    }
}

$Matches | Select-Object OriginalPath, DateDeleted | Format-Table -AutoSize
```

### Restoring a Specific Verified Match from PowerShell

Once `$Matches` shows the exact item(s) you expect, you can either restore them in File Explorer (`shell:RecycleBinFolder`) or invoke the Shell item's native `Restore` verb for a single verified path:

```powershell
$TargetToRestore = 'C:\Projects\my-app\target'

$Item = $Matches |
    Where-Object { $_.OriginalPath.Equals($TargetToRestore, [System.StringComparison]::OrdinalIgnoreCase) } |
    Select-Object -First 1

if ($null -eq $Item) {
    Write-Warning "Not found in Recycle Bin: $TargetToRestore"
} else {
    $Item.ShellItem.InvokeVerb('Restore')
    Write-Host "Requested Windows Shell restore for: $TargetToRestore"
}
```

> **Note:** On non-English Windows locales, Shell verb strings can be localized (`InvokeVerb('Restore')` works on English Windows; on localized Windows installs, use `shell:RecycleBinFolder` in File Explorer to avoid locale-specific verb mismatches).

---

## 4. Note on Nested NTFS Junctions & Symlinks

Before calling `SHFileOperationW`, BuildReap safely unlinks any nested NTFS junction or symlink stubs inside a candidate directory without recursing into their external targets (logged as `unlinked N reparse stub(s)` in the receipt `message`).

- External files pointed to by those junctions were **never deleted or moved**.
- Restoring the directory recovers all regular build files inside it.
- If a restored folder relied on internal junctions (for example a `pnpm` `node_modules` tree or a symlinked `.venv`), run the project's rebuild command (e.g., `pnpm install`) after restoring to recreate internal links cleanly.

---

## 5. Protect the Restored Project with `keep_list.json`

To prevent BuildReap from flagging the project again on future scans, pin it in the portable keep-list:

```powershell
buildreap keep add C:\Projects\my-app --note "restored from Recycle Bin"
buildreap keep list
```

---

## دليل الاستعادة السريع (العربية)

يوضح هذا القسم خطوات استعادة المجلدات التي نقلها `BuildReap` إلى `Recycle Bin` (سلة المحذوفات) بالاعتماد على `Cleanup Receipt` (إيصال التنظيف).

> **ملاحظة:** الوضع الافتراضي `RecycleBin` (`--recycle`) ينقل الملفات إلى سلة المحذوفات ويمكن استعادتها. أما وضع `FastPurge` (`--purge`) فيحذف الملفات نهائياً، وعندها يمكنك إعادة بنائها بأمر المشروع مثل `cargo build` أو `npm install` لأن `BuildReap` لا يحذف ملفات المصدر أو `.git` أو `lockfiles` (ملفات تثبيت الاعتماديات).

### 1. فحص إيصالات التنظيف في `data/receipts/`

- يحفظ `BuildReap` كل عملية تنظيف في ملفين بصيغة `JSON` و `Markdown` داخل `<buildreap_dir>\data\receipts\` (أو `$env:BUILDREAP_DATA_DIR\receipts\`).
- يأخذ اسم الملف الشكل `receipt-YYYYMMDDTHHMMSSZ-<hash>.json`.
- لعرض آخر إيصال والتأكد من أن قيمة `mode` هي `recycle_bin` ومراجعة حقل `path` لكل مجلد:

```powershell
$Latest = Get-ChildItem -LiteralPath 'C:\Tools\BuildReap\data\receipts' -Filter 'receipt-*.json' |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1

$Receipt = Get-Content -LiteralPath $Latest.FullName -Raw | ConvertFrom-Json
$Receipt | Select-Object receipt_id, executed_at_utc, mode, plan_sha256
$Receipt.results | Select-Object succeeded, path, message | Format-Table -AutoSize
```

### 2. الاستعادة عبر `File Explorer` (مستكشف الملفات)

- افتح `Recycle Bin` من سطح المكتب، أو اضغط `Win + R` ثم اكتب `shell:RecycleBinFolder`.
- رتّب العناصر حسب تاريخ الحذف (`Date Deleted`).
- طابق اسم المجلد مع عمود الموقع الأصلي (`Original Location`) والتأكد من تطابقه مع `path` في ملف `receipt-*.json`.
- انقر بزر الفأرة الأيمن على المجلد المطلوب ثم اختر **استعادة** (`Restore`).

### 3. التحقق عبر `PowerShell` باستخدام `Shell.Application`

- لقراءة عناصر `Recycle Bin` عبر `NameSpace(10)` دون تعديل أي ملف ومقارنتها مع الإيصال:

```powershell
$Shell = New-Object -ComObject Shell.Application
$Bin = $Shell.NameSpace(10)
foreach ($item in $Bin.Items()) {
    [PSCustomObject]@{
        Name             = $Bin.GetDetailsOf($item, 0)
        OriginalLocation = $Bin.GetDetailsOf($item, 1)
        DateDeleted      = $Bin.GetDetailsOf($item, 2)
    }
}
```

### 4. حماية المشروع بعد الاستعادة في `keep_list.json`

- بعد استعادة المجلد، ثبّت مسار المشروع لمنع اقتراح تنظيفه مستقبلاً:

```powershell
buildreap keep add C:\Projects\my-app --note "restored from Recycle Bin"
```

- إذا احتوى الإيصال على رسالة تفيد بفك `NTFS Junction` (وصلة مجلد NTFS) داخلية دون المساس بالهدف الخارجي، شغّل أمر البناء الخاص بالمشروع (مثل `pnpm install`) بعد الاستعادة لإعادة إنشاء الوصلات الداخلية بشكل سليم.
