<div align="center">

<p>
  <img src="assets/banner.svg" alt="BuildReap - Safe Developer and AI Model Bloat Reclaimer for Windows" width="100%" />
</p>


# BuildReap

**Reclaim GBs of stale Rust, Node, Python, .NET, and local AI model bloat in seconds — without touching dirty Git repos.**

A single portable Windows x64 binary (`buildreap.exe`) combining a native GPU desktop app, interactive `ratatui` TUI, scriptable CLI, and stdio **MCP server** for AI coding agents.

[![CI](https://github.com/byahmadammar/buildreap/actions/workflows/ci.yml/badge.svg)](https://github.com/byahmadammar/buildreap/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v1.1.0-10B981?style=for-the-badge)](https://github.com/byahmadammar/buildreap/releases/latest)
[![Platform](https://img.shields.io/badge/Windows-x64_Portable-0EA5E9?style=for-the-badge)](https://github.com/byahmadammar/buildreap/releases/latest)
[![Built with Rust](https://img.shields.io/badge/Rust-100%25_Native-DEA584?style=for-the-badge&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![MCP Ready](https://img.shields.io/badge/MCP-Claude_%7C_Cursor_%7C_Antigravity-6366F1?style=for-the-badge)](#mcp-server-setup)
[![Zero Telemetry](https://img.shields.io/badge/Telemetry-Zero-059669?style=for-the-badge)](SECURITY.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B?style=for-the-badge)](LICENSE)

[**Download v1.1.0 Portable**](https://github.com/byahmadammar/buildreap/releases/latest) · [**Quick Start**](#quick-start) · [**MCP Setup**](#mcp-server-setup) · [**Security Model**](SECURITY.md) · [**النسخة العربية**](#النظرة-السريعة-بالعربية)

<br>

![BuildReap v1.1.0 live demo showing Biggest Wins, AI models, Shielded projects, SHA-256 dry-run modal, and Arabic RTL](docs/screenshots/buildreap-demo.gif)

</div>

---

## Why BuildReap Exists

Most disk cleaners count logical file sizes, ignore `pnpm` hardlinks, traverse NTFS junctions into personal folders, and miss local LLM caches completely. BuildReap enforces explicit filesystem invariants before deleting a single byte:

- **77 Verified Artifact & Cache Rules** (`59` project rules + `12` global package caches + `6` local AI model caches). Every project rule requires *both* a sibling manifest (`Cargo.toml`, `package.json`, `pyproject.toml`, `*.csproj`) *and* an internal tool marker (`CACHEDIR.TAG`, `.rustc_info.json`, `CMakeCache.txt`, `BUILD_ID`). Decoy folders like `marketing/target/q4_goals.xlsx` never match.
- **Active-Project Shield**: Real dirty-Git detection (including worktrees, submodules, and monorepo ancestors), deep working-tree source edit scanning, running process checks (`cargo`, `rustc`, `ollama`, `node`, `python`, etc.), and active lockfile detection (`Cargo.lock`/`.cargo-lock`, Gradle locks, etc.) shield active work regardless of age.
- **Hard-Safe Cleanup Guarantees**: Downloaded AI model weights default to `ReviewFirst`; MCP is strictly `recycle_bin`-only with a 24h `older_than` floor, session-issued plan registry (15m TTL), no mode override, and `<data_dir>/plans/` confinement (compatible with Scoop `current\`/`data\` junctions); `RecycleBin` pre-checks UTF-16 `MAX_PATH` across the entire subtree and volume Recycle Bin capacity/policy before touching nested stubs.
- **Tamper-Evident Cleanup Plans**: Deterministic SHA-256 plan hashes bind `schema_version`, `mode_hint`, `created_at_utc` (24h TTL), and sorted entries. Plan mode escalation (`RecycleBin` → `FastPurge`) is strictly rejected.
- **Local AI Model & Package Cache Inspector** — Detects stale HuggingFace `hub` models, Ollama blobs and manifests, LM Studio `.gguf` directories, PyTorch/Whisper caches, and `uv`, `pip`, `npm`, `pnpm`, `yarn`, `cargo`, `nuget`, `gradle`, and `ms-playwright` caches. Standalone un-anchored `.gguf` folders default to `ReviewFirst`.
- **True Physical Reclaim Math (NTFS Hardlink-Aware)** — Uses Win32 `GetCompressedFileSizeW` and `GetFileInformationByHandle` (`vol_serial`, `file_index`, `nNumberOfLinks`) so intra-candidate hardlinks count once and externally shared `pnpm` store links contribute `0` to `reclaimable_bytes`.
- **Active-Project Shield** — Protects dirty or recently edited Git repositories, folders with open Win32 file locks (`dwShareMode = 0` + Restart Manager lookup), lockless `.venv` folders (`ReviewFirst`), and user-pinned paths in portable `data/keep_list.json`.
- **SHA-256 Dry-Run Plans & TOCTOU Locks** — Preview exact targets with a canonical `plan_sha256` digest pinned to Win32 file IDs and modification timestamps. A 1-character hash edit returns `InvalidPlanHash`; any file swap or mtime drift returns `ToctouMismatch`.
- **NTFS Junction Escape Immunity (Fast Purge & Recycle Bin)** — Unlinks nested reparse stubs via `FILE_FLAG_OPEN_REPARSE_POINT` without recursing before *both* Fast Purge and `SHFileOperationW` Recycle Bin moves.
- **Biggest Wins & Shareable HTML Reports (v1.1.0)** — Rank your largest physical space wins in the GUI or CLI, or export a self-contained dark-mode HTML report via `buildreap scan --html report.html --redact-paths`.
- **4 Surfaces + Live Arabic RTL** — Native `eframe`/`egui` GPU desktop GUI (live English / العربية toggle), `ratatui` TUI, `clap` CLI, and stdio JSON-RPC 2.0 MCP server (`2024-11-05` through `2025-11-25` protocol negotiation).

---

## Live Screenshots (Captured from Compiled `v1.1.0` Binary)

### Desktop GUI — Dark Slate Dashboard (`2.38 GiB` Safe Reclaimable)
![BuildReap Desktop GUI Dashboard](docs/screenshots/buildreap-gui-dashboard.png)

### Biggest Wins View (Physical Reclaim Ranking & Share `%`)
![BuildReap Biggest Wins Physical Bytes View](docs/screenshots/buildreap-gui-biggest-wins.png)

### AI Models & Global Caches (HuggingFace, Ollama, LM Studio)
![BuildReap AI Models and Caches](docs/screenshots/buildreap-gui-ai-models.png)

### Cryptographic SHA-256 Dry-Run Simulation Modal
![BuildReap Dry-Run Simulation Modal](docs/screenshots/buildreap-gui-dryrun-modal.png)

### Live Arabic (العربية) RTL Interface
![BuildReap Arabic RTL Interface](docs/screenshots/buildreap-gui-arabic.png)

### Interactive Terminal UI (`ratatui`)
![BuildReap Interactive Terminal UI](docs/screenshots/buildreap-tui.png)

---

## Comparison

| Capability | BuildReap `v1.1.0` | `cargo-sweep` | `npkill` | `kondo` |
| --- | :---: | :---: | :---: | :---: |
| Multi-ecosystem rules | ✅ 77 rules | Rust only | JS/Node only | ✅ Multi-ecosystem |
| Local AI model caches (HuggingFace, Ollama, LM Studio) | ✅ | ❌ | ❌ | ❌ |
| NTFS hardlink & `pnpm` physical reclaim math | ✅ Verified | ❌ | ❌ | Not verified* |
| Active-project shield (Win32 locks, dirty Git, keep-list) | ✅ Verified | ❌ | ❌ | ❌ |
| SHA-256 dry-run plans & TOCTOU file-ID lock | ✅ Verified | ❌ | ❌ | ❌ |
| NTFS junction immunity across Recycle Bin & Fast Purge | ✅ Verified | Not verified* | Not verified* | Not verified* |
| Desktop GUI + TUI + CLI + Shareable HTML report | ✅ + Arabic RTL | CLI only | TUI only | CLI + GUI |
| Built-in stdio MCP server for AI coding agents | ✅ | ❌ | ❌ | ❌ |
| Head-to-head speed benchmark | Measured in-repo (`28–69 ms` on fixture) | Not measured* | Not measured* | Not measured* |

*\*Cells marked `Not verified` or `Not measured` were not benchmarked or audited live in this repository; capability summaries reflect each project's documented scope.*

---

## Quick Start

### Install on Windows (x64)

**Scoop** (recommended — automatic SHA-256 verification and persistent `data\`):
```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install buildreap
```

**Portable ZIP** — Download `BuildReap-v1.1.0-win-x64-Portable.zip` from [Releases](https://github.com/byahmadammar/buildreap/releases/latest), verify the `.sha256` sidecar, unzip anywhere, and double-click `buildreap.exe`.

**WinGet** (local manifests included in [`packaging/winget/`](packaging/winget/); see [`SUBMISSION_CHECKLIST.md`](packaging/winget/SUBMISSION_CHECKLIST.md)):
```powershell
winget install --manifest .\packaging\winget\
```

### Common Commands

```powershell
# Launch the native GPU desktop app (or double-click buildreap.exe)
buildreap gui

# Launch the interactive terminal UI
buildreap tui D:\Projects --older-than 14d

# Read-only scan with Biggest Wins summary + shareable redacted HTML report
buildreap scan D:\Projects --older-than 14d --html bloat-report.html --redact-paths

# Machine-readable JSON or CSV scan report
buildreap scan D:\Projects --older-than 30d --json

# Preview a cryptographic SHA-256 dry-run plan (deletes 0 files)
buildreap clean D:\Projects --older-than 14d --dry-run --out-plan plan.json

# Execute an approved plan to the Windows Recycle Bin (default safe mode)
buildreap clean --plan plan.json --recycle

# Fast parallel permanent purge (explicit opt-in; plan must be signed for --purge)
buildreap clean D:\Projects --older-than 14d --purge --dry-run --out-plan purge-plan.json
buildreap clean --plan purge-plan.json --purge

# Protect a project forever in portable data/keep_list.json
buildreap keep add D:\Projects\mission-critical --note "active release"

# Print diagnostics, drives, rule count (77), AI cache roots, and MCP snippet
buildreap doctor
```

- **Recovering cleaned items:** Every `--recycle` run moves targets to the Windows Recycle Bin and writes a receipt in `data/receipts/`. Follow [`docs/RECYCLE_BIN_RESTORE.md`](docs/RECYCLE_BIN_RESTORE.md) to inspect receipts or restore folders.
- **Optional read-only weekly scan:** Register a least-privilege Windows Scheduled Task that only runs `buildreap scan --json` (zero deletion flags) using [`scripts/register_readonly_weekly_scan.ps1`](scripts/register_readonly_weekly_scan.ps1).

---

## MCP Server Setup

`buildreap mcp` runs a stdio JSON-RPC 2.0 MCP server (auto-detecting newline and `Content-Length` framing, 16 MiB cap, negotiating protocol versions `2024-11-05`, `2025-03-26`, `2025-06-18`, and `2025-11-25`) exposing three guarded tools:

1. `scan_developer_bloat` — Read-only scan returning hardlink-deduped physical reclaimable bytes and safety classes.
2. `preview_cleanup_plan` — Read-only dry-run returning a deterministic `plan_sha256` containing `SafeStale` items only.
3. `reclaim_approved_plan` — Verifies caller `plan_sha256` against the recomputed digest and rejects `LockedActive`, `PinnedKeep`, `ReviewFirst`, reparse escapes, and blocked paths.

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

Every build compiles offline-clean with static CRT (`+crt-static`) and `--remap-path-prefix` (zero leaked build paths), audited across `340` transitive crates with `0` copyleft licenses. Automated workspace and adversarial tests ([`tests/adversarial_suite.rs`](tests/adversarial_suite.rs); `51` Linux unit tests across `buildreap-core`, `buildreap-engine`, and `buildreap-mcp` plus Windows adversarial suites) verify:

1. NTFS junction escape canaries survive both `FastPurge` and `RecycleBin` byte-for-byte
2. 1-character `plan_sha256` tampering (`InvalidPlanHash`) and post-plan mtime swaps (`ToctouMismatch`) fail closed
3. Immutable blocklist rejects drive roots, OS folders, `%USERPROFILE%`, `.git`, source files, lockfiles, ADS `:`, and non-cache `AppData` paths
4. Bare `target/`, `build/`, and `bin/` directories never match without sibling manifest + internal marker
5. NTFS hardlink deduplication excludes external `pnpm` store links from `reclaimable_bytes`
6. Active-project shield protects dirty Git repos, exclusive Win32 locks, lockless `.venv`, and `keep_list.json` pins
7. Live stdio MCP protocol negotiation and adversarial plan rejection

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

أداة **BuildReap** هي ملف تنفيذي واحد محمول لنظام Windows (`buildreap.exe`) مكتوب بلغة Rust بدون تثبيت وبدون Telemetry (تتبع)، لاسترداد المساحة من مخلفات البناء ونماذج الذكاء الاصطناعي المحلية بأمان صارم.

### أبرز المزايا
- **77 قاعدة تحقق موثّقة:** لا يطابق أي مجلد `target/` أو `build/` عشوائي إلا بوجود ملف المشروع (`Cargo.toml` أو `package.json`) مع علامة داخلية مثل `CACHEDIR.TAG`، فتبقى مجلداتك الشخصية محمية تمامًا.
- **كشف مخلفات نماذج الذكاء الاصطناعي:** يفحص كاش `HuggingFace` و`Ollama` و`LM Studio` (`*.gguf`) إلى جانب `cargo` و`pnpm` و`uv` و`pip` و`gradle`.
- **حساب المساحة الفعلي على NTFS:** يحسب المساحة القابلة للاسترداد فعليًا عبر Win32 APIs مع استبعاد الروابط الصلبة (`hardlinks`) المشتركة مع `pnpm`.
- **حماية المشاريع النشطة والـ Git:** يمنع المساس بالمستودعات التي تحتوي تعديلات غير محفوظة (`dirty Git`) أو ملفات مقفلة أو مسارات مثبتة في `keep_list.json`.
- **أمان قبل الحذف:** الوضع الافتراضي ينقل الملفات إلى Windows Recycle Bin (سلة المحذوفات) بعد معاينة خطة موقّعة بـ `SHA-256` مع حماية ضد هروب NTFS Junctions. راجع [`docs/RECYCLE_BIN_RESTORE.md`](docs/RECYCLE_BIN_RESTORE.md) للاسترجاع السريع.
- **4 واجهات في ملف واحد:** واجهة رسومية تدعم العربية (`RTL`) والإنجليزية فورًا، وواجهة طرفية (`TUI`)، وأوامر `CLI` مع تقرير `--html`، وخادم `MCP` لوكلاء البرمجة.

### التثبيت والتشغيل السريع

</div>

```powershell
# التثبيت عبر Scoop
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install buildreap

# فتح الواجهة الرسومية مباشرة باللغة العربية
buildreap gui --arabic

# فحص آمن للقراءة فقط مع توليد تقرير HTML خالٍ من مساراتك الشخصية
buildreap scan D:\Projects --older-than 14d --html report.html --redact-paths

# معاينة خطة التنظيف بـ SHA-256 بدون حذف أي ملف
buildreap clean D:\Projects --older-than 14d --dry-run --out-plan plan.json
```

---

## License

MIT © 2026 [Ahmed Ammar (@byahmadammar)](https://github.com/byahmadammar). See [`LICENSE`](LICENSE).
