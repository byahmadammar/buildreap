# Changelog

All notable changes to **BuildReap** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.2.0] - 2026-12-29

### Added
- **Aegis Native Desktop GUI (`buildreap-gui`)**: redesigned the desktop dashboard around calm, WCAG AA/AAA verified **Windows 11 Fluent Light** (default) and **Aegis Graphite Dark** (`buildreap gui --dark` or live header toggle) palettes with crisp hairline borders, structured Row Inspector cards (*Why Safe? Verification Proof*, *NTFS Disk Accounting*, *Rebuild Command*, *Pin / Keep*), and live English / العربية (`--arabic`) RTL switching.
- **Aegis Graphite Terminal UI (`buildreap tui`)**: refined high-contrast Graphite TUI layout with side-by-side verification proof inspector, hardlink-deduplicated NTFS disk accounting breakdown, recovery progress bar, and keyboard-driven filtering.
- **Zero-JS Strict-CSP HTML Audit Reports (`buildreap scan --html`)**: self-contained HTML report enforcing `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:;` with pure-CSS `Auto | Light | Dark` theme switching (`prefers-color-scheme` + CSS `:checked` controls, zero JavaScript), Biggest Wins physical-reclaim bars, and ecosystem breakdown tables.
- **End-to-end BiDi Trojan-Source & ANSI/OSC display sanitization (`buildreap_core::sanitize`)**: added `sanitize_for_display`, `sanitize_path_for_display`, and `sanitize_rebuild_command` stripping Unicode BiDi overrides/isolates/marks (`CVE-2021-42574`), 7-bit & 8-bit C1 CSI/OSC sequences (including OSC 52 clipboard hijacks), carriage-return (`\r`) line overwrites, and C0/C1 control characters across GUI, TUI, CLI stdout/stderr, CSV, Markdown receipts, and HTML reports while preserving byte-exact `PathBuf` fidelity for filesystem and TOCTOU checks.
- **Canonical delete-confirmation paths (`canonical_display_path`)**: dry-run previews, CLI confirmation prompts, and GUI confirmation modals resolve ancestor junctions/symlinks to the real on-disk target path (without traversing a reparse-point leaf) before confirmation.
- **Shareable path redaction** across `buildreap scan --redact-paths` (HTML, JSON, CSV, and table output) and `buildreap doctor --redact-paths`.
- **Automated SHA-pinned GitHub Actions Release workflow** (`.github/workflows/release.yml`), **CycloneDX 1.5 SBOM** generation, `SHA256SUMS.txt`, and Dependabot workflow/Cargo dependency updates.

### Changed
- **Expanded verified rule catalog to 77 rules**: `59` project artifact rules + `12` global package cache rules + `6` local AI model cache rules, with downloaded AI model weights defaulting to `ReviewFirst` and orphaned Ollama `sha256-*` blobs emitted separately.
- **Tamper-evident plan mode & TTL locking**: dry-run `plan_sha256` binds `schema_version`, `mode_hint`, `created_at_utc` (24h TTL), and sorted entries so escalating a `RecycleBin` plan to `FastPurge` fails closed.
- **Hardened MCP confinement & Scoop compatibility**: restricted `buildreap mcp` strictly to `recycle_bin` mode with a 24h `older_than` floor, 15m session-issued plan registry, and `<data_dir>/plans/` path confinement compatible with Scoop `current\` / `data\` junctions.
- **Leaner dependency graph**: replaced unmaintained `humantime` with a checked in-tree duration parser (`parse_age_duration`) and updated `sha2`, `wgpu`, and `windows-sys`.

### Fixed
- **Ollama manifest command-injection hardening (`is_safe_ollama_model_ref`)**: strictly validates `model:tag` identifiers (`[A-Za-z0-9._:/-]`, leading ASCII alphanumeric, no `..`, max 128 bytes) before emitting `ollama pull <model>` rebuild hints, neutralizing crafted manifest paths containing shell metacharacters, flags, or control characters.
- **Handle-pinned canonical deletion & Recycle Bin pre-flight checks**: `FastPurge` and `RecycleBin` pin target root handles without `FILE_SHARE_DELETE`, resolve and validate the canonical root path against the immutable blocklist and Git-root shield, validate UTF-16 `MAX_PATH` across the full subtree, and verify volume Recycle Bin policy/capacity before unlinking nested reparse stubs.
- **Deep Active-Project Shield & fail-closed keep-list**: real dirty-Git detection across worktrees, submodules (`gitdir:`), and enclosing monorepo ancestors; execution-time re-verification of locks and post-plan source edits; corrupt `keep_list.json` files fail closed and block cleanup with prominent GUI/TUI warnings; atomic writes use exclusive temp files and `sync_all`.

## [1.1.0] - 2026-12-24

### Added
- **GitHub Actions Windows CI** (`.github/workflows/ci.yml`): automated `windows-latest` workflow running `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, workspace unit and adversarial tests, and `+crt-static` path-remapped release builds with binary size and SHA-256 verification.
- **Repository governance & contributor templates**: added `.github/ISSUE_TEMPLATE/bug_report.yml`, `.github/ISSUE_TEMPLATE/feature_request.yml`, `.github/PULL_REQUEST_TEMPLATE.md`, [`CONTRIBUTING.md`](CONTRIBUTING.md), and this `CHANGELOG.md`.
- **Shareable HTML bloat reports (`buildreap scan --html`)**: generate a standalone dark-mode HTML scan report suitable for offline archiving and sharing.
- **"Biggest Wins" physical-bytes view**: surfaces the largest hardlink-deduplicated physical reclaim opportunities up front.
- **MCP protocol version negotiation**: `buildreap-mcp` now negotiates MCP protocol versions across `2024-11-05` through `2025-11-25`.
- **Recycle Bin recovery guide** ([`docs/RECYCLE_BIN_RESTORE.md`](docs/RECYCLE_BIN_RESTORE.md)): bilingual English and Arabic instructions for inspecting `data/receipts/` and restoring moved artifacts via Windows Explorer or PowerShell `Shell.Application`.
- **Read-only weekly scan scheduler** ([`scripts/register_readonly_weekly_scan.ps1`](scripts/register_readonly_weekly_scan.ps1)): Windows PowerShell 5.1 script to register or unregister a strictly read-only Scheduled Task (`BuildReap-ReadOnly-WeeklyScan`) with `-WhatIf` preview support saving timestamped JSON and HTML reports to `<data_dir>\reports\`.
- **WinGet submission checklist** ([`packaging/winget/SUBMISSION_CHECKLIST.md`](packaging/winget/SUBMISSION_CHECKLIST.md)): end-to-end verification and PR runbook for submitting `byahmadammar.BuildReap` to `microsoft/winget-pkgs`.

### Changed
- **Leaner dependency tree**: removed unused `walkdir` and `ignore` dependencies from the workspace.
- **Refreshed live docs & visual assets**: updated documentation, animated demo GIF, and social preview graphics.

### Fixed
- **Dark-theme GUI `TextEdit` contrast**: fixed text input styling and legibility in dark mode (`buildreap-gui`).
- **Arabic RTL drive-bar BiDi ordering**: fixed mixed-direction rendering of `(C:\)` labels in the drive space bar under Arabic RTL mode (`buildreap-gui`).
- **TUI footer layout**: fixed footer layout alignment and wrapping in the interactive `ratatui` terminal UI (`buildreap-cli`).
- **Mixed-case `\\?\Unc\` MCP path guard**: tightened UNC prefix normalization in `buildreap-mcp` so mixed-case extended UNC paths are consistently validated.

## [1.0.0] - 2026-12-21

### Added
- **Initial portable Windows x64 release** (`buildreap.exe`): single static-CRT (`+crt-static`) binary compiled with `--remap-path-prefix`, zero telemetry, zero outbound network access, and strictly portable state under `<exe_dir>/data/` (or `BUILDREAP_DATA_DIR`).
- **74 verified detection rules**: 59 `ProjectArtifact` rules requiring both a sibling/parent ecosystem anchor manifest and an internal tool signature marker, 10 `GlobalPackageCache` rules (`uv`, `pip`, `npm`, `pnpm`, `yarn`, `cargo`, `nuget`, `gradle`, `ms-playwright`), and 5 `AiModelCache` rules (HuggingFace `hub`, Ollama manifests/blobs, LM Studio `.gguf`, PyTorch/Whisper/SentenceTransformers, stale AI agent caches).
- **NTFS hardlink-aware physical disk accounting**: computes true reclaimable bytes via Win32 `GetCompressedFileSizeW` and `GetFileInformationByHandle` (`vol_serial`, `idx_hi`, `idx_lo`, `nNumberOfLinks`), avoiding double-counting intra-candidate and `pnpm` store hardlinks.
- **Cryptographic dry-run plans & TOCTOU locks**: canonical `SHA-256` plan manifests (`plan_sha256`), Win32 file-ID and mtime verification (`InvalidPlanHash` / `ToctouMismatch`), and JSON + Markdown cleanup receipts in `data/receipts/`.
- **NTFS junction & symlink escape immunity**: opens handles with `FILE_FLAG_OPEN_REPARSE_POINT`, never recurses into reparse points, and safely unlinks nested reparse stubs before both **Fast Purge** and **Windows Recycle Bin** (`SHFileOperationW`) execution.
- **Active-Project Shield & immutable blocklist**: detects Win32 exclusive locks, running toolchains, recent Git/working-tree edits, and user-pinned `keep_list.json` entries (with atomic `MoveFileExW` writes and `.corrupt.bak` recovery); unconditionally blocks drive roots, OS directories, personal folders, `.git`, source files, and lockfiles.
- **Four user surfaces**: native GPU desktop GUI (`eframe` / `egui` / `wgpu`) with live English and Arabic (العربية) RTL switching, interactive `ratatui` TUI, scriptable `clap` CLI (`scan`, `clean`, `keep`, `doctor`, `gui`, `tui`, `mcp`), and zero-config stdio JSON-RPC 2.0 MCP server.

[Unreleased]: https://github.com/byahmadammar/buildreap/compare/v1.2.0...HEAD
[1.2.0]: https://github.com/byahmadammar/buildreap/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/byahmadammar/buildreap/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/byahmadammar/buildreap/releases/tag/v1.0.0
