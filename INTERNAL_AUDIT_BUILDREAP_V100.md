# BuildReap v1.0.0 — Independent Cold Adversarial Audit

- **Audit Role:** `@independent-auditor` (fresh, cold, read-only line-by-line review)
- **Audited Commit:** `dcdb1304cc339e82b3992cd9d479b407efac477e` (`BuildReap v1.0.0: verified desktop GUI, TUI, MCP server, safety engine, and portable release`)
- **Target Platform:** `x86_64-pc-windows-msvc` (static CRT `+crt-static`, `--remap-path-prefix`, `panic = "abort"`)
- **Host Safety Adherence:** Zero execution of `buildreap.exe` or `cargo test` on host; read-only inspection only; zero source files modified.
- **Privacy Hygiene:** Zero host usernames or literal user paths appear in this report.

---

## Executive Verdict

| Severity | Count | Status |
| --- | :---: | --- |
| **P0 (Critical)** | **0** | Clean — no junction escape, TOCTOU bypass, PII leak, Defender fail, network call, or copyleft issue |
| **P1 (High)** | **4** | **Must fix before v1.0.0 publish** |
| **P2 (Medium)** | **8** | **Fix before v1.0.0 publish** |
| **P3 / Info** | **6** | Non-blocking cleanup / v1.1 enhancements |

> **Verdict: `CHANGES REQUIRED`** (0 P0 / 4 P1 / 8 P2 / 6 P3-Info)

---

## Independent Verification Matrix (Passed Baseline)

| Check | Result | Evidence |
| --- | :---: | --- |
| **Git Status** | PASS | Clean working tree at `dcdb130` |
| **Windows Sandbox State** | PASS | `wsb list --raw` → `"WindowsSandboxEnvironments": []` |
| **Sandbox Test Results** | PASS | `sandbox_results/DONE.json` `all_passed: true`, **33 passed / 0 failed** across 6 binaries (`adversarial_suite` 10/10, `buildreap_core` 9/9, `buildreap_engine` 6/6, `buildreap_gui` 8/8, `buildreap_mcp` 0/0, `buildreap` 0/0) |
| **Sandbox Benchmark & MCP** | PASS | `scan_ms: 895.2`, `purge_bench_ms: 285.4`, `items_found: 13`, `decoy_survived: true`; live MCP stdio smoke test `exit_code: 0`, `response_count: 4`, `contains_plan_sha256: true` |
| **SHA-256 Artifact Parity** | PASS | ZIP `ebc26e2e07e0501016a5bdefe7469a752f927f0dca93aeac5ecad5f9452d8609` matches `.sha256` sidecar, Scoop (`packaging/buildreap.json`), and Winget (`byahmadammar.BuildReap.installer.yaml`). EXE `a1963c10cc55d8bfc74c7c52c7542d27ed0a41ac0f2db789d5e7ab40249a6aee` (`10794496` bytes) matches `BUILD_MANIFEST.json`. |
| **Portable ZIP Layout** | PASS | 7 entries under `BuildReap-v1.0.0-Portable\` (`buildreap.exe`, `BUILD_MANIFEST.json`, `LICENSE`, `README.md`, `SECURITY.md`, `THIRD_PARTY_LICENSES.txt`, `data\.gitkeep`) — matches Scoop `extract_dir` and Winget `RelativeFilePath`. |
| **Microsoft Defender Scan** | PASS | `release_publish_v100/defender_scan_v100.log` — `ExitCode: 0`, `found no threats` on both `buildreap.exe` and portable ZIP. |
| **ASCII + UTF-16LE PII Scan** | PASS | **0 hits** across **59** repo + portable files (checked `USERNAME`, `USERPROFILE`, `COMPUTERNAME`, and profile folder leaf, case-insensitive). Positive canary verified against gitignored local `defender_scan_v100.log`. |
| **Zero Network / Telemetry** | PASS | Zero HTTP/network/telemetry crates or calls in `crates/**` (only string literal `"Drive telemetry pending"` at `app.rs:1416`). |
| **License Audit** | PASS | `THIRD_PARTY_LICENSES.txt` (353 lines): **0 forbidden copyleft**, **0 unknown**, **0 MPL-2.0**. Root `LICENSE` is MIT © 2026 Ahmed Ammar (`@byahmadammar`). |
| **Rule Inventory** | PASS | **74 unique rules** (`59` ProjectArtifact, `10` GlobalPackageCache, `5` AiModelCache); every ProjectArtifact rule requires non-empty `required_anchors` + `internal_markers`. |
| **Junction / Reparse Core Logic** | PASS | Both `FastPurge` and `RecycleBin` reject reparse roots, verify ancestor chains with `FILE_FLAG_OPEN_REPARSE_POINT`, unlink nested reparse stubs without recursion before deletion, double-NUL terminate `SHFileOperationW`, and verify `ret == 0`, `fAnyOperationsAborted == 0`, and non-existence post-op. |
| **NTFS Disk Accounting** | PASS | `disk_usage.rs` checks `INVALID_FILE_SIZE` + `GetLastError() != NO_ERROR`, opens handles with `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT`, skips reparse entries before mtime/size updates, and deduplicates `(vol_serial, idx_hi, idx_lo, n_links)` accurately. |
| **Visual Inspection (EN / TUI)** | PASS | `buildreap-gui-dashboard.png`, `buildreap-gui-ai-models.png`, and `buildreap-tui.png` are crisp, aligned, zero host PII. (`dryrun-modal.png` and `arabic.png` defects detailed below.) |

---

## P1 Findings (High — Fix Before Publish)

### P1-1: UTF-8 Byte-Slice Panic (Process Abort) on Multi-Byte / Arabic Filenames
- **Locations:**
  - `crates/buildreap-core/src/ai_bloat.rs:416` (`s[s.len() - 5..].eq_ignore_ascii_case(".gguf")`)
  - `crates/buildreap-core/src/ai_bloat.rs:428` (`s[s.len() - 5..].eq_ignore_ascii_case(".gguf")`)
  - `crates/buildreap-core/src/rules.rs:911` (`name[name.len() - suffix.len()..]`)
  - `crates/buildreap-core/src/rules.rs:913` (`name[..prefix.len()]`)
- **Impact:** `Cargo.toml:57` compiles release builds with `panic = "abort"`. Scanning **any** directory containing a multi-byte UTF-8 filename (e.g., Arabic/CJK/accented filenames such as a 3-letter Arabic name + `.txt`, length 10 bytes where `10 - 5 = 5` falls mid-codepoint) immediately **crashes the entire process** across GUI, TUI, CLI, and MCP server. `dir_contains_direct_gguf` runs on every non-skipped directory during scanning.
- **Concrete Fix:** Replace string slicing with ASCII byte-slice comparisons or `Path::extension()`:
  - In `ai_bloat.rs:416, 428`: `s.len() > 5 && s.as_bytes()[s.len() - 5..].eq_ignore_ascii_case(b".gguf")`.
  - In `rules.rs:909-917`: compare `name.as_bytes()` against `suffix.as_bytes()` / `prefix.as_bytes()` using `eq_ignore_ascii_case`.
  - Add a unit/adversarial test scanning directories containing Arabic and emoji filenames (including 3-char Arabic + `.txt` and `.gguf` files).
- **Owner:** Core scanner (`buildreap-core`)

### P1-2: Unpinning a `LockedActive` Item in GUI Downgrades It to `ReviewFirst` Without Rescanning
- **Location:** `crates/buildreap-gui/src/app.rs:468-484` (specifically line `478`: `row.safety = SafetyClass::ReviewFirst;`)
- **Impact:** If a user pins an actively locked (`LockedActive`) item in the GUI and then immediately unpins it without manually rescanning:
  1. `row.safety` is overwritten from `LockedActive` to `ReviewFirst`.
  2. The row checkbox becomes enabled (`app.rs:1753-1756`).
  3. Clicking **Reclaim Space** calls `open_dry_run_modal` with `allow_review = true` (`app.rs:413-416`).
  4. `build_dry_run_plan` trusts `CandidateItem.safety` (`crates/buildreap-engine/src/plan.rs:59-76`) without re-probing live Win32 locks.
  5. `start_execute_plan` sets `require_safe_stale_only = false` (`app.rs:435-438`), permitting execution on non-locked sibling files inside an actively locked project or Ollama store.
- **Concrete Fix:** Call `self.start_scan()` after pin/unpin mutations in `toggle_pin` (never downgrade `LockedActive` to `ReviewFirst` blindly). As defense-in-depth, consider re-running `probe_candidate_locks` inside `build_dry_run_plan` or `execute_cleanup_plan`.
- **Owner:** `desktop-gui` (plus optional defense-in-depth in `buildreap-engine`)

### P1-3: MCP `preview_cleanup_plan` Accepts Arbitrary Unvalidated `save_plan_path`
- **Locations:** `crates/buildreap-mcp/src/lib.rs:577-586, 611-619` and `crates/buildreap-engine/src/plan.rs:125-129`
- **Impact:** Although advertised as a read-only dry-run, `preview_cleanup_plan` writes the plan JSON directly to any caller-supplied `save_plan_path` via `atomic_write_file` with no blocklist check, extension check, or directory restriction. A prompt-injected AI agent could overwrite arbitrary files (e.g., source files, configs, or `keep_list.json`).
- **Concrete Fix:** In `tool_preview_cleanup_plan`, require `save_plan_path` to be a `.json` filename confined within `<data_dir>/plans/` (rejecting `..`, drive/UNC prefixes outside `<data_dir>/plans/`, and non-`.json` extensions), or at minimum validate with `validate_path_not_blocked`, reject existing non-plan targets, and enforce `.json` extension.
- **Owner:** MCP server (`buildreap-mcp`)

### P1-4: Un-Anchored `*.gguf` Directory Matching Risks Auto-Deleting Custom Local Models
- **Locations:** `crates/buildreap-core/src/ai_bloat.rs:71-99` (`dir_contains_direct_gguf`) and `crates/buildreap-core/src/rules.rs:872-880`
- **Impact:** `ai-lm-studio-gguf` has `target_dir_names: &["*"]`, `required_anchors: &[]`, and `ai_bloat.rs:72` does not verify any LM Studio ancestor path (`lm-studio`, `lmstudio`, `.lmstudio`). Any user project or research folder containing a custom fine-tuned `.gguf` file >= 14 days old is classified as `SafeStale`, auto-selected in the GUI, eligible for MCP `reclaim_approved_plan`, and labeled `"Re-download model in LM Studio"`.
- **Concrete Fix:** Require an ancestor directory segment matching `lm-studio`, `lmstudio`, or `.lmstudio` to classify as `SafeStale`; classify standalone `.gguf` directories elsewhere as `ReviewFirst` (never auto-selected or MCP-deletable) with a clear explanatory reason.
- **Owner:** Core scanner (`buildreap-core`)

---

## P2 Findings (Medium — Fix Before Publish)

### P2-1: Arabic UI Reverses Embedded ASCII Tokens and Digits (Displays Incorrect Numbers)
- **Locations:** `crates/buildreap-gui/src/i18n.rs:352-354` (`tr` pass-through) and `docs/screenshots/buildreap-gui-arabic.png`
- **Impact:** Because `epaint 0.38.1` / `harfrust 0.15.0` detects RTL base direction per paragraph without full Unicode BiDi (`unicode-bidi`) reordering of embedded LTR runs, every mixed Arabic + ASCII/digit string renders character- and digit-reversed:
  - `68 يوم` → **`86 يوم`**, `74 يوم` → **`47 يوم`**, `63 يوم` → **`36 يوم`**, `45 يوم` → **`54 يوم`** (wrong ages!)
  - `77.04 GiB` → **`40.77 BiG`**, `76.95 GiB` → **`59.67 BiG`** (wrong disk free projections!)
  - `(13)` → **`(31)`** (wrong tab count!)
  - `32 dirs • 9 ms` → **`23 srid • 9 sm`** (wrong scan summary!)
  - `NTFS` → **`SFTN`**, `D:\Projects` → **`stcejorP\:D`**, `0 B` → **`B 0`**
  Arabic words themselves shape cleanly with zero tofu, but reversed numeric values are a real user-facing correctness defect.
- **Concrete Fix:** Split mixed Arabic + LTR tokens into separate `egui::text::LayoutJob` sections (or separate `ui.horizontal` widgets for numeric/unit badges and technical tokens), or integrate `unicode-bidi` / per-run ordering, and re-verify `buildreap-gui-arabic.png` in Windows Sandbox.
- **Owner:** `desktop-gui`

### P2-2: Missing Checkmark Glyph (Tofu Boxes) in Dry-Run Simulation Modal
- **Locations:** `crates/buildreap-gui/src/app.rs:2444-2449` (`RichText::new("✓")`) and `docs/screenshots/buildreap-gui-dryrun-modal.png`
- **Impact:** The three checkmarks under **Active Safety Guarantees** render as hollow rectangle tofu boxes because `U+2713` is absent from the loaded font chain (`segoeui.ttf` / `tahoma.ttf` / `arial.ttf` in `theme.rs:230-235`).
- **Concrete Fix:** Draw vector emerald checkmarks with `ui.painter()` (matching `draw_lock_icon` at `app.rs:2570-2578`) or add `seguisym.ttf` fallback in `theme.rs`.
- **Owner:** `desktop-gui`

### P2-3: Hardcoded English Subtitles Remain in Arabic Mode
- **Locations:** `crates/buildreap-gui/src/app.rs:1095, 1102, 1109, 1116, 2356, 2363, 2370` (visible in `docs/screenshots/buildreap-gui-arabic.png`)
- **Impact:** KPI card subtitles (`"items scanned"`, `"NTFS physical size"`, `"selected"`, `"Pinned / locked protected"`) and Dry-Run modal KPI subtitles (`"verified entries"`, `"true physical bytes"`, `"re-verified before delete"`) stay in English when switched to Arabic.
- **Concrete Fix:** Add these strings to `i18n::Strings` with Arabic translations.
- **Owner:** `desktop-gui`

### P2-4: `FindNextFileW` Termination Error Not Checked (Fail-Open Risk on Mid-Scan I/O Error)
- **Locations:** `crates/buildreap-engine/src/toctou_win32.rs:732-736` (`unlink_reparse_stubs_recursive`) and `870-873` (`fast_purge_entry`)
- **Impact:** Both loops `break` when `FindNextFileW` returns `0` without verifying `GetLastError() == ERROR_NO_MORE_FILES`. A mid-directory Win32 enumeration error inside `unlink_reparse_stubs_recursive` could leave remaining child junctions unlinked before `SHFileOperationW` runs. Additionally, `recycle_bin_entry` (`toctou_win32.rs:957-978`) does not re-verify `verify_root_identity_matches(entry)?` right before `SHFileOperationW` (unlike `fast_purge_entry` at line `912`).
- **Concrete Fix:** After `FindNextFileW == 0`, check `GetLastError()` and return `EngineError::IoError` if it is not `ERROR_NO_MORE_FILES`. Re-verify root identity immediately before calling `SHFileOperationW`.
- **Owner:** Safety engine (`buildreap-engine`)

### P2-5: Non-Atomic `keep_list.json` Replacement on Windows
- **Location:** `crates/buildreap-engine/src/keep_list.rs:48-62` (`atomic_write_file`)
- **Impact:** On Windows, `atomic_write_file` deletes `dest` (`fs::remove_file(dest)`) *before* calling `fs::rename(&tmp_path, dest)`. A crash or power loss between those two calls silently destroys the user's `keep_list.json`, unpinning all protected projects.
- **Concrete Fix:** Use Win32 `MoveFileExW(tmp, dest, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` on Windows for truly atomic NTFS replacement.
- **Owner:** Safety engine (`buildreap-engine`)

### P2-6: Unbounded `Content-Length` Allocation in MCP Stdio Transport
- **Location:** `crates/buildreap-mcp/src/lib.rs:159-178`
- **Impact:** A malformed or adversarial `Content-Length:` header passes straight to `vec![0u8; content_len]` with no upper bound, risking OOM abort (`panic = "abort"`).
- **Concrete Fix:** Reject any `Content-Length` exceeding a sane cap (e.g., `const MAX_MCP_MESSAGE_BYTES: usize = 16 * 1024 * 1024;`) before allocating.
- **Owner:** MCP server (`buildreap-mcp`)

### P2-7: Blocklist Trailing Dot/Space, ADS, and `AppData\Roaming` Hardening Gaps
- **Locations:** `crates/buildreap-engine/src/blocklist.rs:258-269, 378-405, 493`
- **Impact:** `parse_windows_components` does not reject NTFS Alternate Data Streams (`:` inside non-root components) or strip trailing dots/spaces (`trim_end_matches([' ', '.'])`). While `FastPurge` uses `\\?\` (disabling Win32 trailing-dot/space stripping), `recycle_bin_entry` strips `\\?\` before `SHFileOperationW` (`toctou_win32.rs:964`), creating an aliasing discrepancy for paths like `C:\repo\.git.` or `C:\repo\Cargo.lock `. Also `blocklist.rs:493` enforces the depth >= 6 cache-marker check only for `AppData\Local`, leaving `AppData\Roaming\<app>\<sub...>` and `AppData\LocalLow\<app>\<sub...>` without the same marker check.
- **Concrete Fix:** Reject `:` inside non-root segments, normalize comparison checks (`.git`, lockfiles, source extensions) with `.trim_end_matches([' ', '.'])`, and consider extending the depth >= 6 marker guard to `Roaming`/`LocalLow`.
- **Owner:** Safety engine (`buildreap-engine`)

### P2-8: `publish_buildreap_v100_when_approved.ps1` Missing Preflight Parity Guards
- **Location:** `publish_buildreap_v100_when_approved.ps1:25-35, 139`
- **Impact:** With `-ConfirmOwnerApproval`, the script checks file existence and `gh auth status` but does **not** verify: (a) clean git working tree, (b) `sandbox_results/DONE.json` `all_passed: true` and `tested_head` parity with `git rev-parse HEAD` (preventing publishing stale/untested binaries after final commits), or (c) live ZIP SHA-256 parity against `.sha256`, `packaging/buildreap.json`, and `packaging/winget/byahmadammar.BuildReap.installer.yaml`. Also `gh release create` is non-idempotent if re-run after a partial failure.
- **Concrete Fix:** Add preflight assertions for clean git status, `DONE.json` `all_passed -eq $true`, `tested_head` parity (stamp `tested_head` in `sandbox/run_sandbox_host.ps1` / `run_sandbox_guest.ps1`), and ZIP SHA-256 parity across `.sha256`, Scoop, and Winget manifests before any push or release creation.
- **Owner:** Release / packaging (`verifier`)

---

## P3 / Info (Non-Blocking Cleanup & v1.1 Enhancements)

1. **Unused workspace dependencies (`crates/buildreap-core/Cargo.toml:14-15`):** Both `ignore` and `walkdir` are declared in `buildreap-core/Cargo.toml` but have zero references anywhere under `crates/**`. Remove them to eliminate the manifest warning and shrink `Cargo.lock`.
2. **Stale rule-count comment (`crates/buildreap-core/src/rules.rs:4`):** Doc comment reads `/// 64 verified ... rules`, whereas the actual array has **74 unique rules** (`59` project + `10` global + `5` AI). (`README.md`, `publish_buildreap_v100_when_approved.ps1`, and `marketing_kit/` say `58+`, which is accurate.)
3. **UTF-8 BOM in generated manifests:** `packaging/buildreap.json` and `packaging/winget/byahmadammar.BuildReap.installer.yaml` carry a UTF-8 BOM written by PowerShell 5.1 `Set-Content -Encoding UTF8` (`scripts/package_portable.ps1:89, 97`). Prefer UTF-8 without BOM for maximum cross-tool parser compatibility.
4. **Long-path (`\\?\`) support in `disk_usage.rs`:** `query_physical_size` (`disk_usage.rs:211-225`) and `query_file_id_and_links` (`disk_usage.rs:233-272`) do not prepend `\\?\`, so files under paths > 260 chars fall back to logical size and skip hardlink deduplication.
5. **Subpath anchor re-verification (`toctou_win32.rs:78`):** `extract_anchor_tokens` skips tokens containing `/` or `\`, so `ProjectSettings/ProjectVersion.txt` (Unity) and extensionless `Assets` are not re-verified during `verify_anchor_still_present`.
6. **Minor polish items:**
   - `app.rs:357-360`: `session_reclaimed_bytes` uses `delta_pos.max(estimated_reclaimed)`, so Recycle Bin moves display estimated bytes in the session reclaimed pill even when volume free space hasn't increased yet.
   - `blocklist.rs:164-167`: `normalize_for_comparison` handles `\\?\UNC\` and `\\?\unc\` but not mixed-case `\\?\Unc\`.
   - `ai_bloat.rs:459-521`: Ollama detector counts orphaned blobs in `anchor_proof` while still targeting the full `models/` directory; orphan-only cleanup is a good v1.1 enhancement.
   - `buildreap-mcp` and `buildreap` unit test binaries contain `0` unit tests (MCP is covered end-to-end by `adversarial_suite.rs` #8 and the live Sandbox stdio smoke test).

---

## Final Verdict

**`CHANGES REQUIRED`** — **`0 P0 / 4 P1 / 8 P2 / 6 P3-Info`**

Core Win32 TOCTOU/junction escape immunity, NTFS hardlink math, license hygiene, Defender cleanliness, zero-network guarantee, and zero-PII hygiene all passed independent verification cleanly. Resolve the 4 P1 items (`ai_bloat.rs`/`rules.rs` UTF-8 slice panics, GUI `toggle_pin` `LockedActive` downgrade, MCP `save_plan_path` containment, un-anchored `*.gguf` `SafeStale` risk) and the P2 items (notably Arabic BiDi digit/ASCII reversal, Dry-Run modal checkmark tofu, `FindNextFileW` error check, atomic `MoveFileExW` for `keep_list.json`, MCP `Content-Length` cap, and publish script parity guards), re-run Sandbox verification + packaging, and re-audit for an unconditional v1.0.0 stable GO.
