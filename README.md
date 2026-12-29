<div align="center">

<p>
  <img src="assets/banner.svg" alt="BuildReap - Safe Developer and AI Model Bloat Reclaimer for Windows" width="100%" />
</p>


# BuildReap

**Reclaim GBs of stale Rust, Node, Python, .NET, and local AI model bloat in seconds — without touching dirty Git repos.**

A single portable Windows x64 binary (`buildreap.exe`) combining an **Aegis Native** GPU desktop app (Windows 11 Fluent Light & Graphite Dark), calm Graphite `ratatui` TUI, Zero-JS strict-CSP HTML audit reports, scriptable CLI, and stdio **MCP server** for AI coding agents.

[![CI](https://github.com/byahmadammar/buildreap/actions/workflows/ci.yml/badge.svg)](https://github.com/byahmadammar/buildreap/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v1.2.0-10B981?style=for-the-badge)](https://github.com/byahmadammar/buildreap/releases/latest)
[![Platform](https://img.shields.io/badge/Windows-x64_Portable-0EA5E9?style=for-the-badge)](https://github.com/byahmadammar/buildreap/releases/latest)
[![Built with Rust](https://img.shields.io/badge/Rust-100%25_Native-DEA584?style=for-the-badge&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![MCP Ready](https://img.shields.io/badge/MCP-Claude_%7C_Cursor_%7C_Antigravity-6366F1?style=for-the-badge)](#mcp-server-setup)
[![Zero Telemetry](https://img.shields.io/badge/Telemetry-Zero-059669?style=for-the-badge)](SECURITY.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B?style=for-the-badge)](LICENSE)

[**Download v1.2.0 Portable**](https://github.com/byahmadammar/buildreap/releases/latest) · [**Quick Start**](#quick-start) · [**MCP Setup**](#mcp-server-setup) · [**Security Model**](SECURITY.md) · [**النسخة العربية**](#النظرة-السريعة-بالعربية)

<br>

![BuildReap Aegis Native Desktop GUI — Windows 11 Fluent Light Dashboard](docs/screenshots/buildreap-gui-dashboard.png)

</div>

---

## Why BuildReap Exists

Most disk cleaners count logical file sizes, ignore `pnpm` hardlinks, traverse NTFS junctions into personal folders, and miss local LLM caches completely. BuildReap enforces explicit filesystem invariants before deleting a single byte:

- **77 Verified Artifact & Cache Rules** (`59` project rules + `12` global package caches + `6` local AI model caches). Every project rule requires *both* a sibling manifest (`Cargo.toml`, `package.json`, `pyproject.toml`, `*.csproj`) *and* an internal tool marker (`CACHEDIR.TAG`, `.rustc_info.json`, `CMakeCache.txt`, `BUILD_ID`). Decoy folders like `marketing/target/q4_goals.xlsx` never match.
- **Aegis Native Fluent Light & Graphite Dark Desktop GUI (`v1.2.0`)** — Calm, WCAG AA/AAA verified Windows 11 Fluent Precision Light default (`buildreap gui`) and Graphite Dark theme (`buildreap gui --dark` or live toolbar switch), complete with a structured Row Inspector (*Why Safe? Verification Proof*, *NTFS Disk Accounting*, *Rebuild Command*, *Pin / Keep*) and live English / العربية (`--arabic`) RTL switching.
- **Calm Graphite TUI & Zero-JS Strict-CSP HTML Reports (`v1.2.0`)** — Inspect workspaces in an ergonomic `ratatui` Graphite terminal dashboard (`buildreap tui`), or export a self-contained offline HTML report (`buildreap scan --html report.html --redact-paths`) enforcing `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:;` with pure-CSS `Auto | Light | Dark` theme switching and Biggest Wins physical-reclaim bars.
- **Display, Terminal & Rebuild-Command Security Hardening (`v1.2.0`)** — Strips Unicode BiDi Trojan-Source overrides/isolates/marks (`CVE-2021-42574`), 7-bit & 8-bit C1 ANSI/CSI/OSC 52 escape sequences, and `\r` line overwrites across every output surface without altering raw `PathBuf` filesystem fidelity; strictly validates Ollama `model:tag` manifest references via `is_safe_ollama_model_ref` to prevent rebuild-hint command injection; and resolves canonical on-disk paths (`canonical_display_path`) in every dry-run and delete-confirmation prompt.
- **Active-Project Shield** — Real dirty-Git detection (including worktrees, submodules, and monorepo ancestors), deep working-tree source edit scanning, running process checks (`cargo`, `rustc`, `ollama`, `node`, `python`, etc.), active Win32 lockfile detection (`dwShareMode = 0` + Restart Manager lookup), lockless `.venv` protection (`ReviewFirst`), and fail-closed portable `data/keep_list.json` pins.
- **Local AI Model & Package Cache Inspector** — Detects HuggingFace `hub` models & Xet caches, Ollama manifests and orphaned `sha256-*` blobs, LM Studio `.gguf` directories, PyTorch/Whisper caches, and `uv`, `pip`, `npm`, `pnpm`, `yarn`, `cargo`, `nuget`, `gradle`, and `ms-playwright` caches. Downloaded AI model weights always default to `ReviewFirst`.
- **True Physical Reclaim Math (NTFS Hardlink-Aware)** — Uses Win32 `GetCompressedFileSizeW` and `GetFileInformationByHandle` (`vol_serial`, `file_index`, `nNumberOfLinks`) so intra-candidate hardlinks count once and externally shared `pnpm` store links contribute `0` to `reclaimable_bytes`.
- **Tamper-Evident SHA-256 Dry-Run Plans & TOCTOU Handle Locks** — Deterministic `plan_sha256` digests bind `schema_version`, `mode_hint` (blocking `RecycleBin` → `FastPurge` escalation), `created_at_utc` (24h TTL), Win32 file IDs, and modification timestamps. A 1-character hash edit returns `InvalidPlanHash`; any file swap or mtime drift returns `ToctouMismatch`.
- **NTFS Junction Escape Immunity & Hard-Safe MCP** — Handle-pinned execution unlinks nested reparse stubs via `FILE_FLAG_OPEN_REPARSE_POINT` without recursing across both Fast Purge and `SHFileOperationW` Recycle Bin moves (after UTF-16 `MAX_PATH` and volume Recycle Bin capacity pre-checks). `buildreap mcp` is strictly `recycle_bin`-only with a 24h `older_than` floor, 15m session plan registry, and `<data_dir>/plans/` confinement (compatible with Scoop `current\` / `data\` junctions).

---

## Aegis Native Interface Tour (`v1.2.0`)

### Desktop GUI — Aegis Graphite Dark (`buildreap gui --dark`)
![BuildReap Desktop GUI — Aegis Graphite Dark Theme](docs/screenshots/buildreap-gui-dark.png)

### AI Models & Global Caches Inspector (HuggingFace, Ollama, LM Studio)
![BuildReap AI Models and Caches Inspector](docs/screenshots/buildreap-gui-ai-models.png)

### Cryptographic SHA-256 Dry-Run Simulation Modal (Canonical Target Paths)
![BuildReap Cryptographic SHA-256 Dry-Run Simulation Modal](docs/screenshots/buildreap-gui-dryrun-modal.png)

### Live Arabic (العربية) RTL Interface (`buildreap gui --arabic`)
![BuildReap Live Arabic RTL Interface](docs/screenshots/buildreap-gui-arabic.png)

### Calm Graphite Interactive Terminal UI (`buildreap tui`)
![BuildReap Calm Graphite Terminal UI](docs/screenshots/buildreap-tui.png)

### Zero-JS Strict-CSP HTML Audit Report (`Auto | Light | Dark`)
![BuildReap Zero-JS HTML Audit Report — Light Mode](docs/screenshots/buildreap-html-report.png)

<details>
<summary><strong>View Zero-JS HTML Audit Report in Graphite Dark Mode</strong></summary>

<br>

![BuildReap Zero-JS HTML Audit Report — Dark Mode](docs/screenshots/buildreap-html-report-dark.png)

</details>

---

## Comparison

| Capability | BuildReap `v1.2.0` | `cargo-sweep` | `npkill` | `kondo` |
| --- | :---: | :---: | :---: | :---: |
| Multi-ecosystem rules | ✅ 77 rules | Rust only | JS/Node only | ✅ Multi-ecosystem |
| Local AI model caches (HuggingFace, Ollama, LM Studio) | ✅ | ❌ | ❌ | ❌ |
| NTFS hardlink & `pnpm` physical reclaim math | ✅ Verified | ❌ | ❌ | Not verified* |
| Active-project shield (Win32 locks, dirty Git, keep-list) | ✅ Verified | ❌ | ❌ | ❌ |
| SHA-256 dry-run plans, mode lock & TOCTOU file-ID lock | ✅ Verified | ❌ | ❌ | ❌ |
| NTFS junction immunity across Recycle Bin & Fast Purge | ✅ Verified | Not verified* | Not verified* | Not verified* |
| BiDi Trojan-Source, ANSI/OSC & canonical path hardening | ✅ Verified | Not verified* | Not verified* | Not verified* |
| Desktop GUI (Light/Dark + RTL) + TUI + Zero-JS HTML report | ✅ | CLI only | TUI only | CLI + GUI |
| Built-in stdio MCP server for AI coding agents | ✅ | ❌ | ❌ | ❌ |
| Head-to-head speed benchmark | Measured in-repo (`6–69 ms` on fixture) | Not measured* | Not measured* | Not measured* |

*\*Cells marked `Not verified` or `Not measured` were not benchmarked or audited live in this repository; capability summaries reflect each project's documented scope.*

---

## Quick Start

### Install on Windows (x64)

**Scoop** (recommended — automatic SHA-256 verification and persistent `data\`):
```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install byahmadammar/buildreap
```

**Portable ZIP** — Download `BuildReap-v1.2.0-win-x64-Portable.zip` from [Releases](https://github.com/byahmadammar/buildreap/releases/latest), verify the `.sha256` sidecar or `SHA256SUMS.txt`, unzip anywhere, and double-click `buildreap.exe`.

**WinGet** (local manifests included in [`packaging/winget/`](packaging/winget/); see [`SUBMISSION_CHECKLIST.md`](packaging/winget/SUBMISSION_CHECKLIST.md)):
```powershell
winget install --manifest .\packaging\winget\
```

### Common Commands

```powershell
# Launch the Aegis Native desktop app in Windows 11 Fluent Light (or double-click buildreap.exe)
buildreap gui

# Launch directly in Aegis Graphite Dark mode or Arabic RTL mode
buildreap gui --dark
buildreap gui --arabic

# Launch the calm Graphite interactive terminal UI
buildreap tui D:\Projects --older-than 14d

# Read-only scan with Biggest Wins summary + Zero-JS strict-CSP HTML report (Auto | Light | Dark)
buildreap scan D:\Projects --older-than 14d --html bloat-report.html --redact-paths

# Machine-readable JSON or RFC-4180 CSV scan report
buildreap scan D:\Projects --older-than 30d --json

# Preview a cryptographic SHA-256 dry-run plan with canonical paths (deletes 0 files)
buildreap clean D:\Projects --older-than 14d --dry-run --out-plan plan.json

# Execute an approved plan to the Windows Recycle Bin (default safe mode)
buildreap clean --plan plan.json --recycle

# Fast parallel permanent purge (explicit opt-in; plan must be signed for --purge)
buildreap clean D:\Projects --older-than 14d --purge --dry-run --out-plan purge-plan.json
buildreap clean --plan purge-plan.json --purge

# Protect a project forever in portable data/keep_list.json
buildreap keep add D:\Projects\mission-critical --note "active release"

# Print diagnostics, drives, rule count (77), AI cache roots, and MCP snippet
buildreap doctor --redact-paths
```

- **Recovering cleaned items:** Every `--recycle` run moves targets to the Windows Recycle Bin and writes a receipt in `data/receipts/`. Follow [`docs/RECYCLE_BIN_RESTORE.md`](docs/RECYCLE_BIN_RESTORE.md) to inspect receipts or restore folders.
- **Optional read-only weekly scan:** Register a least-privilege Windows Scheduled Task that only runs `buildreap scan --json` (zero deletion flags) using [`scripts/register_readonly_weekly_scan.ps1`](scripts/register_readonly_weekly_scan.ps1).

---

## MCP Server Setup

`buildreap mcp` runs a stdio JSON-RPC 2.0 MCP server (auto-detecting newline and `Content-Length` framing, 16 MiB cap, negotiating protocol versions `2024-11-05`, `2025-03-26`, `2025-06-18`, and `2025-11-25`) exposing three guarded tools:

1. `scan_developer_bloat` — Read-only scan returning hardlink-deduped physical reclaimable bytes and safety classes.
2. `preview_cleanup_plan` — Read-only dry-run returning a deterministic `plan_sha256` (`recycle_bin`-only, 24h minimum age floor, 15m session TTL, confined under `<data_dir>/plans/`) containing `SafeStale` items only.
3. `reclaim_approved_plan` — Verifies caller `plan_sha256` against the recomputed digest and session registry, rejecting `LockedActive`, `PinnedKeep`, `ReviewFirst`, mode escalation, reparse escapes, and blocked paths.

### Claude Code
```bash
claude mcp add buildreap -- buildreap mcp
```

### Antigravity / Cursor / Claude Desktop (`mcp.json`)
```json
{
  "mcpServers": {
    "buildreap": {
      "command": "buildreap",
      "args": ["mcp"]
    }
  }
}
```

---

## Security & Verification

Every release compiles with static CRT (`+crt-static`) and `--remap-path-prefix` (zero leaked build paths) via SHA-pinned GitHub Actions workflows ([`ci.yml`](.github/workflows/ci.yml) and [`release.yml`](.github/workflows/release.yml)), accompanied by a CycloneDX 1.5 SBOM and `SHA256SUMS.txt`. Automated workspace unit tests and adversarial suites ([`tests/adversarial_suite.rs`](tests/adversarial_suite.rs)) verify:

1. NTFS junction escape canaries survive both handle-pinned `FastPurge` and `RecycleBin` byte-for-byte
2. 1-character `plan_sha256` tampering (`InvalidPlanHash`), `RecycleBin` → `FastPurge` mode escalation, and post-plan mtime/file-ID swaps (`ToctouMismatch`) fail closed
3. Immutable blocklist rejects drive roots, OS folders, `%USERPROFILE%`, `.git`, source files, lockfiles, ADS `:`, and non-cache `AppData` paths across both lexical and canonical paths
4. Bare `target/`, `build/`, and `bin/` directories never match without sibling manifest + internal marker
5. NTFS hardlink deduplication excludes external `pnpm` store links from `reclaimable_bytes`
6. Active-project shield protects dirty Git repos (including worktrees & submodules), exclusive Win32 locks, lockless `.venv`, and fail-closed `keep_list.json` pins
7. BiDi Trojan-Source (`CVE-2021-42574`), 7-bit/8-bit C1 ANSI/OSC 52 escapes, `\r` overwrites, and malicious Ollama manifest names (`is_safe_ollama_model_ref`) are neutralized across CLI, TUI, GUI, CSV, Markdown, and Zero-JS strict-CSP HTML outputs
8. Live stdio MCP protocol negotiation, session plan confinement, and adversarial plan rejection

See [`SECURITY.md`](SECURITY.md), [`CHANGELOG.md`](CHANGELOG.md), and [`CONTRIBUTING.md`](CONTRIBUTING.md).

---

## Build From Source

Requires Rust stable (`x86_64-pc-windows-msvc`):

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
.\scripts\build_release.ps1
.\scripts\package_portable.ps1
```

---

## النظرة السريعة بالعربية

<div dir="rtl">

أداة **BuildReap** (`v1.2.0`) هي ملف تنفيذي واحد محمول لنظام Windows (`buildreap.exe`) مكتوب بلغة Rust بدون تثبيت وبدون Telemetry (تتبع)، لاسترداد المساحة من مخلفات البناء ونماذج الذكاء الاصطناعي المحلية بأمان صارم وتصميم **Aegis Native** نظيف وواضح.

### أبرز المزايا
- **77 قاعدة تحقق موثّقة:** لا يطابق أي مجلد `target/` أو `build/` عشوائي إلا بوجود ملف المشروع (`Cargo.toml` أو `package.json`) مع علامة داخلية مثل `CACHEDIR.TAG`، فتبقى مجلداتك الشخصية محمية تمامًا.
- **تصميم Aegis Native الفاتح والداكن + دعم العربية (`RTL`):** واجهة رسومية تدعم الوضع الفاتح (`Fluent Light`) والوضع الداكن (`Graphite Dark` عبر `--dark`) مع التبديل الفوري بين العربية والإنجليزية، وواجهة طرفية (`TUI`) هادئة وعالية التباين.
- **تقارير HTML آمنة بدون JavaScript (`Auto | Light | Dark`):** تصدير تقرير فحص مستقل بسياسة `Content-Security-Policy` صارمة بدون أي كود JS مع مفتاح تبديل المظهر (`Auto | Light | Dark`) وإخفاء المسارات الشخصية عبر `--redact-paths`.
- **حماية متقدمة ضد التلاعب والمحارف الخفية:** تنقية شاملة لمحارف التوجيه الثنائي (`BiDi`) وتسلسلات الطرفية (`ANSI/OSC`)، والتحقق الصارم من أسماء نماذج `Ollama` (`is_safe_ollama_model_ref`)، وعرض المسارات الحقيقية النهائية (`Canonical Paths`) قبل تأكيد أي حذف.
- **حساب المساحة الفعلي على NTFS وحماية المشاريع النشطة:** يحسب المساحة الفعلية عبر Win32 APIs مع استبعاد الروابط الصلبة (`hardlinks`) المشتركة مع `pnpm`، ويحمي المستودعات ذات التعديلات غير المحفوظة (`dirty Git`) والملفات المقفلة والمسارات المثبتة في `keep_list.json`.
- **أمان قبل الحذف:** الوضع الافتراضي ينقل الملفات إلى Windows Recycle Bin (سلة المحذوفات) بعد معاينة خطة موقّعة بـ `SHA-256` مع حماية ضد هروب NTFS Junctions. راجع [`docs/RECYCLE_BIN_RESTORE.md`](docs/RECYCLE_BIN_RESTORE.md) للاسترجاع السريع.

### التثبيت والتشغيل السريع

</div>

```powershell
# التثبيت عبر Scoop
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install byahmadammar/buildreap

# فتح الواجهة الرسومية باللغة العربية (أو الوضع الداكن --dark)
buildreap gui --arabic
buildreap gui --dark

# فحص آمن للقراءة فقط مع توليد تقرير HTML (Zero-JS / Auto | Light | Dark) خالٍ من مساراتك الشخصية
buildreap scan D:\Projects --older-than 14d --html report.html --redact-paths

# معاينة خطة التنظيف بـ SHA-256 بدون حذف أي ملف
buildreap clean D:\Projects --older-than 14d --dry-run --out-plan plan.json
```

---

## License

MIT © 2026 [Ahmed Ammar (@byahmadammar)](https://github.com/byahmadammar). See [`LICENSE`](LICENSE).
