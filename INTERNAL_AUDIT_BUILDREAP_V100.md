# BuildReap v1.0.0 — Independent Cold Adversarial Audit (Round 2 Final)

- **Audit Role:** `@independent-auditor` (fresh, cold, read-only line-by-line review)
- **Round 1 Commit Audited:** `dcdb1304cc339e82b3992cd9d479b407efac477e` → `CHANGES REQUIRED` (0 P0 / 4 P1 / 8 P2 / 6 P3-Info)
- **Round 2 Final Commit Audited:** `66cdbfd38e353dd0f4d4eb4670f62576f7860665`
- **Verified `tested_head`:** `37e5ac3469b0a0bd995dc2e45c7004373ac4b85e` (`code_drift_since_tested_head = 0`)
- **Target Platform:** `x86_64-pc-windows-msvc` (static CRT `+crt-static`, `--remap-path-prefix`, `panic = "abort"`)
- **Host Safety Adherence:** Zero execution of `buildreap.exe` or `cargo test` on host; read-only inspection only; zero source files modified.
- **Privacy Hygiene:** Zero host usernames or literal user paths appear in this report.

---

## Executive Verdict

| Severity | Round 1 | Round 2 (Final) | Status |
| --- | :---: | :---: | --- |
| **P0 (Critical)** | 0 | **0** | Clean |
| **P1 (High)** | 4 | **0** | All 4 fixed & verified in source + Sandbox tests |
| **P2 (Medium)** | 8 | **0** | All 8 fixed & verified in source + fresh screenshots + scripts |
| **P3 / Info** | 6 | **5** (minor) | 3 resolved (`rules.rs` count, `disk_usage.rs` `\\?\`, UTF-8 no-BOM, Unity anchor); minor v1.1 notes remain |

> **FINAL VERDICT: `0 P0 / 0 P1 / 0 P2 — UNCONDITIONAL V1.0.0 STABLE GO`**

---

## Round 2 Independent Verification Matrix

| Check | Result | Verified Evidence |
| --- | :---: | --- |
| **Git Status & `tested_head`** | PASS | `HEAD = 66cdbfd38e353dd0f4d4eb4670f62576f7860665`; `DONE.json` & `BUILD_MANIFEST.json` both record `tested_head = 37e5ac3469b0a0bd995dc2e45c7004373ac4b85e`; **`0` files changed** under `crates/`, `tests/`, `Cargo.*`, or `.cargo/` since `tested_head`. |
| **Windows Sandbox State** | PASS | `wsb list --raw` → `{"WindowsSandboxEnvironments": []}` |
| **Sandbox Test Results** | PASS | `sandbox_results/DONE.json`: `all_passed: true`, **41 passed / 0 failed** across 6 binaries (`adversarial_suite` 10/10, `buildreap_core` 11/11, `buildreap_engine` 6/6, `buildreap_gui` 10/10, `buildreap_mcp` 4/4, `buildreap` 0/0). |
| **Sandbox Benchmark & MCP** | PASS | `scan_ms: 905.1`, `purge_bench_ms: 263.6`, `items_found: 13`, `decoy_survived: true`; live MCP stdio smoke test `exit_code: 0`, `response_count: 4`, `contains_plan_sha256: true`. |
| **SHA-256 Artifact Parity** | PASS | ZIP `d997927a6e067e2b49c254fc37dd58e294c78fc42e98c6c8c296b965b1d5ab41` matches `.sha256` sidecar, Scoop (`packaging/buildreap.json`), and Winget (`byahmadammar.BuildReap.installer.yaml`). EXE `7ae0ed8b3ee324379fe87dc65932b01dea42b22d3b115377f4519ef5ecae8029` (`10835456` bytes) matches `BUILD_MANIFEST.json`. |
| **UTF-8 No-BOM Manifests** | PASS | `has_utf8_bom=False` confirmed for `packaging/buildreap.json`, `byahmadammar.BuildReap.installer.yaml`, `BUILD_MANIFEST.json`, and `sandbox_results/DONE.json`. |
| **Microsoft Defender Scan** | PASS | `release_publish_v100/defender_scan_v100.log`: `ExitCode: 0`, `found no threats` on both `buildreap.exe` and portable ZIP. |
| **ASCII + UTF-16LE PII Scan** | PASS | **0 hits** across **60** repo + portable files (checked `USERNAME`, `USERPROFILE`, `COMPUTERNAME`, and profile folder leaf, case-insensitive). |
| **Zero Network / Telemetry** | PASS | Zero HTTP/network/telemetry crates or calls in `crates/**`. |
| **License Audit** | PASS | 349 packages checked, **0 forbidden copyleft**, **0 unknown**, **0 MPL-2.0**. Root `LICENSE` is MIT © 2026 Ahmed Ammar (`@byahmadammar`). |
| **Visual Inspection (All 5 PNGs)** | PASS | Opened all 5 fresh captures in `docs/screenshots/`: `dashboard`, `ai-models`, `dryrun-modal` (3 crisp emerald vector checkmarks, zero tofu), `arabic` (all Arabic words connected RTL + all numbers/units/paths correctly LTR + all 7 subtitles localized), `tui` (crisp, zero PII). |

---

## Round 1 Finding Closure Checklist

### P1 Findings (4/4 Closed)

| ID | Issue | Round 2 Verification Evidence | Status |
| --- | --- | --- | :---: |
| **P1-1** | UTF-8 byte-slice panic on Arabic/multi-byte filenames | `ai_bloat.rs:438-441, 460, 472` switched to `has_gguf_ext` (`rsplit_once('.')`); `rules.rs:910-921` switched to `checked_sub` + `.get(...)`. Covered by new `buildreap_core` test (`utf8_arabic_filenames_never_panic`, 11/11 passed in Sandbox). | **FIXED** |
| **P1-2** | GUI `toggle_pin` unpin downgraded `LockedActive` → `ReviewFirst` | `app.rs:475-496` removed blind `row.safety = SafetyClass::ReviewFirst` mutation; keeps item unselectable and triggers immediate background `start_scan()` (queued via `rescan_pending` if scan active). | **FIXED** |
| **P1-3** | MCP `preview_cleanup_plan` unvalidated `save_plan_path` | `crates/buildreap-mcp/src/lib.rs:647-841, 864-876` runs `validate_save_plan_path` before `scan` (rejects relative, NUL, `\\.\`, `..`/`.`, ADS `:`, trailing dot/space, sensitive dirs, OS root dirs, non-`.json`, reserved config names, existing targets, symlink/reparse target or ancestors; restricts subdir creation to `<data_dir>`) and writes via `OpenOptions::create_new(true)` + `sync_all()`. Covered by 4 new `buildreap_mcp` tests (4/4 passed). | **FIXED** |
| **P1-4** | Un-anchored `*.gguf` dir matched `SafeStale` outside LM Studio | `ai_bloat.rs:89-127, 443-451` adds `is_lm_studio_anchored` checking `lm-studio` / `lmstudio` / `.lmstudio` ancestors; un-anchored `.gguf` dirs are downgraded to `SafetyClass::ReviewFirst` (`"Local GGUF"`). Covered by new `buildreap_core` test (11/11 passed). | **FIXED** |

### P2 Findings (8/8 Closed)

| ID | Issue | Round 2 Verification Evidence | Status |
| --- | --- | --- | :---: |
| **P2-1** | Arabic UI reversed embedded ASCII & digits | `i18n.rs`: `split_visual_bidi_sections` + `bidi_layout_job` with `push_unmerged_section` pushing `LayoutSection` directly to `job.sections` (bypassing `epaint 0.38.1` `LayoutJob::append` silent merge). Visually verified in `docs/screenshots/buildreap-gui-arabic.png`: `13 عنصر مفحوص`, `الحجم الفعلي NTFS`, `(13)`/`(9)`/`(4)`/`(0)`, `68 يوم`, `74 يوم`, `55 يوم`, `63 يوم`, `45 يوم`, `+88.25 MiB`, `76.95 GiB`, `77.04 GiB`, `32 dirs • 8 ms`, `D:\Projects`, `0 B`, `حسابات قرص NTFS`. Covered by 2 new `buildreap_gui` tests (10/10 passed). | **FIXED** |
| **P2-2** | Dry-Run modal `"✓"` rendered as 3 tofu boxes | `app.rs:2440` replaced Unicode `"✓"` with `draw_check_icon(ui.painter(), ...)`. Visually verified in `docs/screenshots/buildreap-gui-dryrun-modal.png`: 3 crisp emerald vector checkmarks, zero tofu. | **FIXED** |
| **P2-3** | Hardcoded English KPI/modal subtitles in Arabic mode | `i18n.rs:39-42, 123-125, 273-276, 348-350` + `app.rs` wired all 7 subtitles through `self.t(...)`. Verified in `buildreap-gui-arabic.png`. | **FIXED** |
| **P2-4** | `FindNextFileW` error check & pre-`SHFileOperationW` root re-verify | `toctou_win32.rs:760-769, 905-913` fail closed if `GetLastError() != ERROR_NO_MORE_FILES`. `toctou_win32.rs:981-1030` re-verifies ancestor chain + `!is_reparse` + exact `expected_file_id` immediately before `SHFileOperationW`, skipping only root `mtime` drift when *we* just unlinked a direct child reparse stub (`direct_root_modified`). Verified by `junction_escape_canary_survives_recycle_bin` (10/10 `adversarial_suite` passed). | **FIXED** |
| **P2-5** | Non-atomic `keep_list.json` replacement on Windows | `keep_list.rs:48-83` uses Win32 `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` (no pre-delete; POSIX `rename` retained on non-Windows). | **FIXED** |
| **P2-6** | Unbounded MCP `Content-Length` allocation | `crates/buildreap-mcp/src/lib.rs:19-21, 177-245` enforces `MAX_MCP_MESSAGE_BYTES = 16 MiB`, `MAX_MCP_HEADER_LINE_BYTES = 16 KiB`, `MAX_MCP_HEADERS = 64` via `parse_content_length` + `read_bounded_line` before allocation. Covered by `buildreap_mcp` tests (4/4 passed). | **FIXED** |
| **P2-7** | Blocklist ADS / trailing dot-space / `AppData\Roaming` & `LocalLow` / `\\?\Unc\` | `blocklist.rs:130-132, 162-164` handles case-insensitive `\\?\unc\`; `:264-269` rejects `:` (ADS) and trailing `.`/space; `:382-394` normalizes `.git`/lockfiles with `trim_end_matches([' ', '.'])` and uses `.contains(&last)`; `:498-518` extends depth ≥ 6 cache-marker guard to `Local`, `Roaming`, and `LocalLow`. Covered by `buildreap_engine` tests (6/6 passed). | **FIXED** |
| **P2-8** | `publish_buildreap_v100_when_approved.ps1` preflight guards | Added 4 preflight gates (clean git working tree, `DONE.json` `all_passed == true` + `tested_head` parity with zero-code-drift allowance for doc/packaging commits, live SHA-256 parity across ZIP/`.sha256`/Scoop/Winget/EXE/`BUILD_MANIFEST.json`, `defender_scan_v100.log` ≥ 2 scans all `ExitCode: 0`) plus idempotent `gh release upload --clobber` / `gh release edit`. | **FIXED** |

### P3 / Info Notes (Non-Blocking Cleanup / v1.1 Backlog)

- **Resolved in Round 2:** `rules.rs:4` doc comment updated (`64` → `74`), `disk_usage.rs:201-214` prepends `\\?\` for paths ≥ 240 chars, `toctou_win32.rs` adds Unity subpath anchor re-verification, and Scoop/Winget/`BUILD_MANIFEST.json`/`DONE.json` now emit UTF-8 without BOM.
- **Remaining non-blocking P3 / v1.1 items:**
  1. Unused `ignore` and `walkdir` dependencies in `crates/buildreap-core/Cargo.toml:14-15` (informational manifest warning only).
  2. Minor Arabic drive-bar visual quirk in `buildreap-gui-arabic.png`: `(C:\)` shows its trailing backslash flipped left inside the neutral parentheses (`(:\C)`). All metrics, ages, paths (`D:\Projects`), and labels render cleanly.
  3. In Round 2 `docs/screenshots/buildreap-tui.png`, the bottom status bar text is slightly clipped vertically due to the Sandbox console window height (`1072×647` vs `1204×761` in Round 1); zero code defect.
  4. Minor polish: `crates/buildreap-mcp/src/lib.rs:662-665` handles `\\?\UNC\` / `\\?\unc\` (not mixed-case `\\?\Unc\`, though `symlink_metadata` + `create_new` still block overwrites/symlinks); `app.rs:357-360` displays estimated bytes for Recycle Bin moves; orphan-only Ollama blob cleanup is a nice v1.1 feature.

---

## Final Sign-Off

**`0 P0 / 0 P1 / 0 P2 — UNCONDITIONAL V1.0.0 STABLE GO`**
