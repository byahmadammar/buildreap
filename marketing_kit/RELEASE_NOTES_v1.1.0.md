# BuildReap v1.1.0

**Reclaim GBs of stale Rust, Node, Python, .NET, and local AI model bloat in seconds — without touching dirty Git repos.**

---

## Highlights

- **Biggest Wins Physical-Bytes View (GUI & CLI):** Toggle **Biggest Wins** (`أكبر المكاسب` in Arabic) in the desktop dashboard to rank your top 10 physical space hogs with `#1`–`#10` badges and share `%` of total reclaimable bytes, plus a top-5 Biggest Wins summary in `buildreap scan`.
- **Shareable Dark-Mode HTML Reports (`--html` + `--redact-paths`):** Run `buildreap scan D:\Projects --html bloat-report.html --redact-paths` to export a self-contained, zero-CDN, XSS-escaped HTML disk-bloat report with home-path redaction.
- **MCP Protocol Version Negotiation (`2024-11-05` .. `2025-11-25`):** `buildreap mcp` now negotiates `2024-11-05`, `2025-03-26`, `2025-06-18`, and `2025-11-25` during `initialize` (falling back cleanly to `2025-11-25`) and hardens mixed-case `\\?\Unc\` path handling in `validate_save_plan_path`.
- **GUI Dark-Theme & Arabic RTL Polish:** Locked `egui 0.38` to `ThemePreference::Dark` so `TextEdit` inputs and checkboxes stay dark even under Windows Light Mode, and isolated drive labels (`C:\`, `D:\`) in a pure-LTR monospace badge so Arabic RTL mode never flips punctuation.
- **TUI Footer Layout Fix:** Resized and structured the `ratatui` bottom status bar so toast messages and keybinding hints render unclipped at `100x28` and above.
- **Recycle Bin Restore Guide & Optional Read-Only Weekly Scan:** Added [`docs/RECYCLE_BIN_RESTORE.md`](../docs/RECYCLE_BIN_RESTORE.md), an automatic Recycle Bin recovery tip on `--recycle` receipts, and [`scripts/register_readonly_weekly_scan.ps1`](../scripts/register_readonly_weekly_scan.ps1) (strictly read-only `scan --json` task).
- **CI, Governance & Leaner Supply Chain:** Added read-only GitHub Actions CI (`.github/workflows/ci.yml` on `windows-latest`), `CHANGELOG.md`, `CONTRIBUTING.md`, issue/PR templates, WinGet submission checklist, and removed unused `walkdir`/`ignore` crates (`340` transitive crates, `0` copyleft).

---

## Install or Upgrade

### Scoop (Recommended)
```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install buildreap
# Or if already installed:
scoop update buildreap
```

### Portable ZIP
Download `BuildReap-v1.1.0-win-x64-Portable.zip` and verify its SHA-256 checksum below before extracting.

---

## Verified Checksums & Audit Summary

| Artifact | Size | SHA-256 |
| --- | ---: | --- |
| `BuildReap-v1.1.0-win-x64-Portable.zip` | `4,956,158` bytes (`4.73 MiB`) | `79cd3f2e51f46b3c528813375700cea206b290c7540034ee6e50bf0c74ef83bc` |
| `BuildReap-v1.1.0-Portable/buildreap.exe` | `10,975,232` bytes (`10.47 MiB`) | `3a0061766b78d7b43c0bb83ace6cc6d770a6b6446afddd761b5a145e51eae478` |

- **Tests:** `56 / 56` passed (`0` failed), including `10 / 10` adversarial safety tests (`tests/adversarial_suite.rs`).
- **Lint & Format:** `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets --locked -- -D warnings` passed with `0` warnings.
- **Security Scans:** `0` PII hits (ASCII + UTF-16LE across `73` files); Microsoft Defender `MpCmdRun.exe -Scan -ScanType 3` exit `0` (`0` threats) on both EXE and ZIP.
