# BuildReap v1.1.0 — Authentic Launch Drafts

Every technical claim and measurement below matches verified runs in this repository (`v1.1.0`, 74 rules, 56/56 tests passing, static-CRT portable Windows binary). Attach the live demo GIF (`docs/screenshots/buildreap-demo.gif`) and refreshed screenshots from `docs/screenshots/`:
1. `docs/screenshots/buildreap-demo.gif` (13.5s live GUI tour captured from `v1.1.0`)
2. `docs/screenshots/buildreap-gui-dashboard.png`
3. `docs/screenshots/buildreap-gui-biggest-wins.png`
4. `docs/screenshots/buildreap-gui-ai-models.png`
5. `docs/screenshots/buildreap-gui-dryrun-modal.png`
6. `docs/screenshots/buildreap-gui-arabic.png`
7. `docs/screenshots/buildreap-tui.png`

---

## 1. `r/rust`

**Title:** BuildReap v1.1 — pure-Rust Windows dev-bloat & local AI model reclaimer with NTFS hardlink math, SHA-256 TOCTOU locks, junction immunity, egui GUI, ratatui TUI, and stdio MCP

**Body:**
I built **BuildReap** in pure Rust (`x86_64-pc-windows-msvc`, static CRT, zero telemetry, single portable `.exe`) because Windows SSDs fill up fast with stale `target/`, `node_modules`, `.venv`, and forgotten local LLM blobs — and most cleaners treat deletion like a blind recursive loop.

Engineering details `r/rust` might find interesting:

- **74 anchor + internal marker rules** (`59` project + `10` global package caches + `5` AI model caches): Never matches bare `target/`, `build/`, or `bin/` unless both a sibling manifest (`Cargo.toml`, `package.json`, `*.csproj`) and an internal tool marker (`CACHEDIR.TAG`, `.rustc_info.json`, `CMakeCache.txt`) exist. A folder like `marketing/target/q4_goals.xlsx` never matches.
- **Physical reclaim math on NTFS:** Uses `GetCompressedFileSizeW` + `GetFileInformationByHandle` (`vol_serial`, `file_index`, `nNumberOfLinks`) so intra-candidate hardlinks count once and externally linked `pnpm` store files contribute `0` to `reclaimable_bytes`.
- **SHA-256 dry-run plans + TOCTOU file-ID binding:** Dry-run emits a canonical sorted JSON plan sealed with `plan_sha256` plus Win32 file IDs and mtimes. A 1-character hash edit returns `InvalidPlanHash`; any file swap or mtime drift fails with `ToctouMismatch`.
- **Junction escape immunity across both Fast Purge and Recycle Bin:** Inspects `FILE_ATTRIBUTE_REPARSE_POINT` via `FILE_FLAG_OPEN_REPARSE_POINT` and unlinks nested stubs without recursing before invoking `SHFileOperationW` (avoiding the Windows Shell Recycle Bin junction traversal footgun).
- **Active-project shield:** Exclusive Win32 lockfile probe + Restart Manager fallback, dirty Git working-tree protection, and atomic `MoveFileExW` `keep_list.json`.
- **What's new in v1.1.0:** GitHub Actions CI (`windows-latest`), MCP protocol version negotiation (`2024-11-05` through `2025-11-25`), **Biggest Wins** physical-bytes ranking in GUI & CLI, self-contained redacted HTML reports (`buildreap scan --html report.html --redact-paths`), dark-mode `egui 0.38` theme lock + Arabic RTL drive-badge fix, and 56/56 passing unit + adversarial tests (including `mklink /J` canary tests).

Install via Scoop (or grab the portable ZIP from Releases):
```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install buildreap
```

Repo (MIT): https://github.com/byahmadammar/buildreap

Happy to discuss the Win32 handle checks, `egui` 0.38 dark-mode / RTL Arabic shaping quirks, or NTFS hardlink accounting.

---

## 2. `r/windows` / `r/Windows11`

**Title:** BuildReap v1.1 (open-source, portable): reclaim stale Rust/Node/Python build folders and huge HuggingFace/Ollama/LM Studio models safely on Windows

**Body:**
If you write code or run local LLMs on Windows 11, stale `target/`, `node_modules`, `.venv`, and old `.gguf` / HuggingFace caches quietly eat tens of gigabytes.

I open-sourced **BuildReap v1.1.0** (MIT, single portable `.exe`, no installer, no background service, zero telemetry):

- Double-click `buildreap.exe` for the native dark desktop dashboard, or run `buildreap tui` in Windows Terminal.
- **Recycle Bin is the default** (permanent Fast Purge requires explicit opt-in), preceded by a **SHA-256 Dry-Run Simulation** modal and receipt log so you can restore anything from Explorer.
- **Biggest Wins** view highlights the largest true physical space hogs (accounting for NTFS hardlinks so `pnpm` shared stores aren't double-counted).
- Hard-blocks Windows system folders, Desktop/Documents, `.git`, source files, active/dirty Git repos, and generic folders like `marketing\target\q4_goals.xlsx`.
- Live English / العربية (Arabic RTL) toggle built in.
- Export a redacted HTML disk-bloat summary (`buildreap scan --html report.html --redact-paths`) or schedule an optional read-only weekly scan.

Every release ships with a `.sha256` checksum and passes Microsoft Defender scan cleanly.

Scoop:
```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install buildreap
```

Repo & Portable ZIP: https://github.com/byahmadammar/buildreap

---

## 3. `r/LocalLLaMA`

**Title:** BuildReap v1.1 — safe open-source Windows tool + MCP server to find forgotten HuggingFace, Ollama & LM Studio `.gguf` caches alongside dev build bloat

**Body:**
Between pulling 14B–70B quants in LM Studio, testing Ollama tags, and downloading HuggingFace snapshots alongside Python `.venv` folders, Windows SSDs disappear quickly — and deleting the wrong folder inside a model directory or active repo hurts.

I wrote **BuildReap v1.1.0** (MIT, single portable Rust binary for Windows, zero telemetry):

- Detects **HuggingFace `hub` caches** (`models--org--repo`), **Ollama blobs/manifests**, **LM Studio `.gguf` models**, PyTorch/Whisper caches, and **74 total dev/cache rules**.
- Standalone `.gguf` directories outside LM Studio automatically downgrade to `ReviewFirst` instead of `SafeStale` so hand-curated weights don't get auto-selected.
- Shows **Biggest Wins** sorted by real physical NTFS bytes, defaults to **Windows Recycle Bin** with a **SHA-256 dry-run preview**, and protects dirty Git repos and pinned `keep_list.json` folders.
- Includes a stdio **MCP server** (`buildreap mcp`, supporting MCP `2024-11-05` through `2025-11-25`) so Claude Code, Cursor, or Antigravity can scan bloat and propose SHA-256-locked plans without ever being allowed to touch `ReviewFirst`, `LockedActive`, or blocked paths.

Repo & portable release: https://github.com/byahmadammar/buildreap

---

## 4. Hacker News (`Show HN`)

> **Launch Timing Note for Grok Bot:** Account `byahmedammar` previously hit HN's new-account `showlim` gate (`karma: 1` on Dec 21). Build a small amount of genuine technical comment karma on Rust/systems threads before submitting `Show HN`.

**Title:** Show HN: BuildReap – Portable Rust dev and local AI bloat reclaimer for Windows

**Body:**
BuildReap is a single portable Windows x64 binary written in Rust (static CRT, zero telemetry, MIT) that finds and reclaims stale build artifacts (74 rules across Rust, JS/TS, Python, .NET, JVM, C++, game engines) and local AI model caches (HuggingFace, Ollama, LM Studio).

Instead of walking directories and calling `remove_dir_all`, it enforces explicit filesystem invariants:

- Every project rule requires both a sibling manifest (`Cargo.toml`, `package.json`, `*.csproj`) and an internal tool marker (`CACHEDIR.TAG`, `.rustc_info.json`, `BUILD_ID`), so unrelated `target/` or `build/` folders never match.
- NTFS hardlink deduplication via `GetCompressedFileSizeW` and Win32 file index tuples (`vol_serial`, `file_index`, `nNumberOfLinks`) so externally linked `pnpm` store entries report 0 reclaimable bytes.
- Canonical SHA-256 dry-run plans pinned to Win32 file IDs and mtimes (`InvalidPlanHash` on hash tamper, `ToctouMismatch` on post-plan drift).
- Nested NTFS junction/reparse stubs are unlinked without recursing before both Fast Purge and `SHFileOperationW` Recycle Bin deletion.
- Built-in stdio JSON-RPC 2.0 MCP server (`buildreap mcp`, negotiating `2024-11-05`..`2025-11-25`) where `reclaim_approved_plan` is hard-restricted to `SafeStale` entries and verified hashes.

Ships with a native `egui`/`wgpu` desktop GUI (EN + Arabic RTL), `ratatui` TUI, CLI with redacted `--html` reports, and Scoop install (`scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket && scoop install buildreap`). All 56 tests (including 10 adversarial junction/TOCTOU/blocklist tests) run in GitHub Actions on `windows-latest`.

https://github.com/byahmadammar/buildreap

---

## 5. X / Twitter Thread

**1/5**
Windows dev machines quietly lose tens of GBs to old Rust `target/`, `node_modules`, `.venv`, and forgotten Ollama / HuggingFace / `.gguf` caches.

I shipped **BuildReap v1.1.0** — a single portable Rust binary with a native GPU GUI, `ratatui` TUI, CLI, and MCP server. Zero telemetry. MIT.

[attach `docs/screenshots/buildreap-demo.gif`]

**2/5**
Generic cleaners get Windows filesystems wrong:
- `pnpm` hardlinks inflate logical sizes
- NTFS junctions can escape even inside Windows Recycle Bin
- Bare `target/` or `build/` rules hit real user folders

BuildReap enforces 74 manifest+marker rules and computes real physical NTFS reclaim bytes via Win32 file indices.

[attach `docs/screenshots/buildreap-gui-biggest-wins.png`]

**3/5**
Before removing anything, BuildReap seals a canonical **SHA-256 dry-run plan** bound to Win32 file IDs + mtimes.

- 1-char hash tamper -> `InvalidPlanHash`
- File swapped after preview -> `ToctouMismatch`
- Nested junction trap -> canary survives byte-for-byte in BOTH Fast Purge and Recycle Bin.

[attach `docs/screenshots/buildreap-gui-dryrun-modal.png`]

**4/5**
New in `v1.1.0`:
- **Biggest Wins** physical-bytes ranking in GUI & CLI
- Redacted dark-mode HTML reports (`buildreap scan --html report.html --redact-paths`)
- MCP version negotiation (`2024-11-05` .. `2025-11-25`) for Claude Code, Cursor & Antigravity
- Live English / العربية RTL toggle + unclipped `ratatui` TUI

[attach `docs/screenshots/buildreap-gui-arabic.png` + `docs/screenshots/buildreap-tui.png`]

**5/5**
Install in 2 lines with Scoop or grab the Defender-scanned portable ZIP:

```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install buildreap
```

Source & release: https://github.com/byahmadammar/buildreap

---

## 6. LinkedIn Post

Developer machines on Windows accumulate massive amounts of stale disk bloat across Rust `target/`, `node_modules`, Python `.venv`, `.NET` builds, and local LLM caches (HuggingFace, Ollama, LM Studio).

I just released **BuildReap v1.1.0** (MIT) — a single portable Windows executable written in pure Rust, engineered around strict filesystem safety invariants:

- **74 verified artifact and AI cache rules** requiring both a project manifest and an internal tool marker (zero false positives on unrelated `target/` or `build/` folders)
- **True physical NTFS savings** using hardlink deduplication (`GetCompressedFileSizeW` + Win32 file index tuples)
- **Cryptographic dry-run plans** (`SHA-256`), Win32 TOCTOU file-ID locks, immutable system/Git/source blocklists, and NTFS junction escape immunity across both Fast Purge and Windows Recycle Bin
- **Biggest Wins ranking & shareable redacted HTML reports** (`buildreap scan --html report.html --redact-paths`)
- **Four surfaces in one binary:** native GPU desktop GUI (English & Arabic RTL), interactive `ratatui` TUI, CLI, and a guarded stdio MCP server for Claude Code, Cursor, and Antigravity
- **Zero telemetry, zero network calls**, with automated Windows CI and 56 passing unit + adversarial tests

Explore the repository and portable release: https://github.com/byahmadammar/buildreap

#Rust #OpenSource #Windows #DeveloperTools #MCP #LocalLLM #SystemsProgramming

---

## 7. Arabic Developer Community Post (منشور لمجتمعات المطورين العرب)

أطلقت اليوم الإصدار **`v1.1.0`** من أداة **BuildReap** — أداة مفتوحة المصدر (`MIT`) ومحمولة في ملف واحد لنظام Windows مكتوبة بالكامل بلغة `Rust` لتنظيف مخلفات البناء ونماذج الذكاء الاصطناعي المحلية بأمان.

**المشكلة:**
مع مشاريع `Rust` (`target/`) و`Node.js` (`node_modules`) و`Python` (`.venv`) وتجربة نماذج `Ollama` و`HuggingFace` و`LM Studio`، تضيع عشرات الجيجابايت على قرص Windows — ومعظم أدوات التنظيف التقليدية لا تفرّق بين المساحة المنطقية والروابط الصلبة (`pnpm hardlinks`) أو تغامر بتتبع `NTFS Junctions` وحذف ملفات حقيقية.

**كيف تحل BuildReap المشكلة:**
- **74 قاعدة فحص موثّقة:** لا تطابق أي مجلد إلا بوجود ملف المشروع (`Cargo.toml` أو `package.json`) مع علامة داخلية للأداة مثل `CACHEDIR.TAG`.
- **حساب المساحة الفيزيائية الفعلية على NTFS:** استبعاد الروابط الصلبة المشتركة (`hardlinks`) لمعرفة الجيجابايت الحقيقية التي ستعود للقرص.
- **حماية المشاريع النشطة:** حماية مستودعات `Git` غير المحفوظة (`dirty`) والملفات المقفلة والمسارات المثبتة في `keep_list.json`.
- **أمان قبل أي حذف:** معاينة جافة (`Dry-Run`) موقّعة بـ `SHA-256` مع ربط `TOCTOU`، والنقل الافتراضي إلى `Recycle Bin` مع دليل استرجاع واضح.
- **4 واجهات في ملف واحد:** واجهة رسومية بوضع عربي (`RTL`) وإنجليزي فوري، وواجهة `TUI` في الطرفية، وأوامر `CLI` مع تقرير `--html` قابل للمشاركة، وخادم `MCP` لوكلاء البرمجة (`Claude Code` و`Cursor` و`Antigravity`).
- **ميزة `Biggest Wins` (أكبر المكاسب):** ترتّب أكبر المجلدات استهلاكًا للمساحة الفعلية بضغطة واحدة.

التثبيت بسطرين عبر `Scoop` أو تحميل النسخة المحمولة مباشرة:
```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install buildreap
```

المشروع والكود المفتوح على GitHub:
https://github.com/byahmadammar/buildreap
