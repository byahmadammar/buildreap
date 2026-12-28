# Changelog

All notable changes to **BuildReap** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Shareable path redaction** across `buildreap scan` JSON/CSV/table/HTML output and `buildreap doctor --redact-paths`.
- **CycloneDX SBOM**, Dependabot updates, and SHA-pinned GitHub Actions in CI.

### Changed
- Dry-run plan SHA-256 now binds `mode_hint`, so escalating Recycle Bin plans to Fast Purge without re-signing fails closed.
- Removed unmaintained `humantime` in favor of a checked in-tree duration parser.

### Fixed
- Keep-list mutations refuse to overwrite a corrupt or unreadable `keep_list.json`.
- Atomic writes use exclusive temp files, `sync_all`, and cleanup of orphan temps.
- Execution re-checks active-project locks and post-plan source edits before deletion.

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

[1.1.0]: https://github.com/byahmadammar/buildreap/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/byahmadammar/buildreap/releases/tag/v1.0.0
