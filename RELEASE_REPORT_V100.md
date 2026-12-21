# BuildReap v1.0.0 — Final Release Report

> **Independent Cold Audit Verdict:** **`0 P0 / 0 P1 / 0 P2 — UNCONDITIONAL V1.0.0 STABLE GO`**
> See [`INTERNAL_AUDIT_BUILDREAP_V100.md`](INTERNAL_AUDIT_BUILDREAP_V100.md) for the full line-by-line audit record.

---

## 1. Executive Summary & Architecture

**BuildReap v1.0.0** is a single portable Windows x64 executable (`buildreap.exe`) engineered in pure Rust with **zero telemetry, zero network calls, and zero AppData pollution**.

| Component | Crate / Surface | Details |
| --- | --- | --- |
| Core Scanner & Safety Model | `buildreap-core` | 74 verified artifact/cache/AI rules, NTFS hardlink accounting, Active-Project Shield, `rayon` parallel scan |
| Purge & TOCTOU Engine | `buildreap-engine` | Immutable safety blocklist, SHA-256 plan manifests & receipts, Win32 handle-verified `FastPurge` & safe `RecycleBin`, portable `keep_list.json` |
| AI Agent MCP Server | `buildreap-mcp` | Zero-config JSON-RPC 2.0 over stdio (newline & `Content-Length` framing, 16 MiB cap), 3 guarded tools |
| Native GPU Desktop GUI | `buildreap-gui` | `eframe 0.38` / `egui 0.38` / `wgpu 30` dark slate/emerald dashboard with live English / العربية (Arabic RTL) |
| CLI & Interactive TUI | `buildreap-cli` | `clap` CLI (`scan`, `clean`, `keep`, `doctor`, `gui`, `tui`, `mcp`), `ratatui 0.30` TUI, zero-arg Explorer GUI launch |

- **Binary:** `buildreap.exe` — **`10.33 MiB`** (`10,835,456` bytes), `x86_64-pc-windows-msvc`, static CRT (`+crt-static`), full `--remap-path-prefix`
- **Supply Chain & Licenses:** **349 packages** audited via `cargo metadata` — **0 forbidden copyleft**, **0 unknown**, **0 MPL-2.0** (workspace license: MIT)
- **Portable State Isolation:** Strictly confined to `<exe_dir>/data/` (or `BUILDREAP_DATA_DIR` override)

---

## 2. Rule Coverage & Defense-in-Depth Safety

- **74 Verified Rules:**
  - **59** `ProjectArtifact` rules (Rust, JS/TS, Python, .NET, JVM, C/C++/CMake, Dart/Flutter, Go, PHP, Zig, Elixir, Ruby, Unity, Unreal, Godot) — every rule requires both a sibling/parent anchor manifest **and** an internal tool signature marker.
  - **10** `GlobalPackageCache` rules (`uv`, `pip`, `npm`, `pnpm`, `yarn`, `cargo`, `nuget`, `gradle`, `ms-playwright`).
  - **5** `AiModelCache` rules (HuggingFace `hub`, Ollama manifests/blobs, LM Studio `.gguf`, PyTorch/Whisper/SentenceTransformers, stale AI agent caches). Standalone un-anchored `*.gguf` folders are downgraded to `ReviewFirst`.
- **True Physical Disk Accounting:** Win32 `GetCompressedFileSizeW` + `GetFileInformationByHandle` (`vol_serial`, `idx_hi`, `idx_lo`, `nNumberOfLinks`) deduplicates intra-candidate hardlinks and excludes externally linked `pnpm` store inodes from `reclaimable_bytes`.
- **Active-Project Shield:** Exclusive Win32 handle lock probe (`dwShareMode = 0`) + Restart Manager lookup, in-tree process checks, recent Git/working-tree edits, lockless `.venv` review gate, and portable `keep_list.json` with atomic `MoveFileExW` writes and `.corrupt.bak` recovery.
- **Immutable Safety Blocklist:** Unconditionally rejects drive roots, OS directories, user profile roots, personal folders, `.git`, source files, lockfiles, shallow paths, NTFS Alternate Data Streams (`:`), trailing dots/spaces, mixed-case `\\?\Unc\` tricks, and non-cache `AppData\{Local,Roaming,LocalLow}` paths.
- **TOCTOU & Junction/Symlink Escape Immunity:** Both **Fast Purge** and **Windows Shell Recycle Bin** (`SHFileOperationW`) reject reparse roots, verify ancestor chains with `FILE_FLAG_OPEN_REPARSE_POINT`, fail closed on `FindNextFileW` errors (`GetLastError() != ERROR_NO_MORE_FILES`), unlink nested reparse stubs without recursion before deletion, and re-verify root file-ID/identity before deleting.
- **MCP Guardrails:** `preview_cleanup_plan` enforces strict `validate_save_plan_path` + exclusive `create_new` writes; `reclaim_approved_plan` enforces exact `plan_sha256` match + recomputed digest + `require_safe_stale_only = true`; transport caps `Content-Length` at **16 MiB**.

---

## 3. Build & Air-Gapped Windows Sandbox Verification

All binary executions, adversarial tests, benchmarks, MCP live stdio checks, and screenshot captures ran **strictly inside air-gapped Windows Sandbox** (`WDAGUtilityAccount`, `Networking=Disable`, `ClipboardRedirection=Disable`) — zero host executions.

| Check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | **PASS** (exit `0`) |
| `cargo clippy --workspace --all-targets --offline -- -D warnings` | **PASS** (exit `0`, 0 warnings) |
| Transitive License Audit | **PASS** (349 packages, 0 copyleft) |
| Release Build (`x86_64-pc-windows-msvc`, `+crt-static`) | **PASS** (`49.7s` warm build, `10.33 MiB`) |
| Tested Commit (`tested_head`) | `37e5ac3469b0a0bd995dc2e45c7004373ac4b85e` |
| Sandbox Test Suite (`DONE.json`) | **41 passed / 0 failed** (`all_passed: true`) |
| — `adversarial_suite` | **10 / 10 passed** |
| — `buildreap_core` | **11 / 11 passed** |
| — `buildreap_engine` | **6 / 6 passed** |
| — `buildreap_gui` | **10 / 10 passed** |
| — `buildreap_mcp` | **4 / 4 passed** |
| — `buildreap` (bin) | **0 / 0** |
| Scan Benchmark (`C:\DevWorkspace`) | `905.1 ms` (`13` items found, `132,387,329` reclaimable bytes, `92,541,036` safe stale bytes, decoy survived) |
| Purge Benchmark (disposable copy) | `263.6 ms` (`decoy_survived: true`) |
| Live MCP Stdio Smoke Test | **PASS** (`exit_code: 0`, `4` responses, `contains_plan_sha256: true`) |
| Sandbox Cleanup (`wsb list --raw`) | `{"WindowsSandboxEnvironments": []}` |

---

## 4. Verified Real Sandbox Screenshots

All 5 screenshots were captured live inside Windows Sandbox and visually inspected:

| Screenshot | Resolution | Verified Highlights |
| --- | :---: | --- |
| [`docs/screenshots/buildreap-gui-dashboard.png`](docs/screenshots/buildreap-gui-dashboard.png) | `1440×823` | Dark slate/emerald dashboard, edge-to-edge table rows, NTFS accounting, zero PII |
| [`docs/screenshots/buildreap-gui-ai-models.png`](docs/screenshots/buildreap-gui-ai-models.png) | `1440×823` | HuggingFace, Ollama & LM Studio cache inspector |
| [`docs/screenshots/buildreap-gui-dryrun-modal.png`](docs/screenshots/buildreap-gui-dryrun-modal.png) | `1440×823` | Cryptographic `SHA-256` dry-run modal with 3 crisp emerald vector checkmarks (0 tofu) |
| [`docs/screenshots/buildreap-gui-arabic.png`](docs/screenshots/buildreap-gui-arabic.png) | `1440×823` | Live Arabic RTL UI with connected shaping, 7 Arabic subtitles, and accurate LTR numbers/paths |
| [`docs/screenshots/buildreap-tui.png`](docs/screenshots/buildreap-tui.png) | `1072×647` | Interactive `ratatui` terminal UI captured live in Sandbox |

---

## 5. Independent Cold Audit Evolution

| Round | Result | Key Actions |
| --- | --- | --- |
| **Round 1** | `0 P0 / 4 P1 / 8 P2` (`CHANGES REQUIRED`) | Fixed UTF-8 byte-slice panics (`ai_bloat.rs`, `rules.rs`), `toggle_pin` fail-closed unpin + rescan (`app.rs`), MCP `save_plan_path` containment + exclusive writes (`buildreap-mcp`), LM Studio anchor for `*.gguf` (`ai_bloat.rs`), Arabic mixed-BiDi `push_unmerged_section` fix (`i18n.rs`), vector checkmarks + 7 localized subtitles (`app.rs`), `FindNextFileW` `GetLastError` + pre-`SHFileOperationW` root/ID re-verify (`toctou_win32.rs`), atomic `MoveFileExW` (`keep_list.rs`), 16 MiB MCP `Content-Length` cap (`buildreap-mcp`), blocklist ADS/trailing dot-space/`AppData` hardening (`blocklist.rs`), UTF-8 no-BOM manifests (`package_portable.ps1`), and 4 preflight guards in `publish_buildreap_v100_when_approved.ps1`. |
| **Round 2** | **`0 P0 / 0 P1 / 0 P2 — UNCONDITIONAL V1.0.0 STABLE GO`** | All 4 P1 and all 8 P2 findings independently verified closed across source code, 41/41 Sandbox tests, all 5 fresh screenshots, SHA-256 parity, Defender scan, PII scan, and Sandbox teardown. Only non-blocking P3 notes remain. |

---

## 6. Sealed Release Artifacts & Checksums

| Artifact | Size / Status | SHA-256 |
| --- | --- | --- |
| `release_publish_v100/BuildReap-v1.0.0-Portable/buildreap.exe` | `10.33 MiB` (`10,835,456` bytes) | `7ae0ed8b3ee324379fe87dc65932b01dea42b22d3b115377f4519ef5ecae8029` |
| `release_publish_v100/BuildReap-v1.0.0-win-x64-Portable.zip` | Sealed portable archive + `.sha256` sidecar | `d997927a6e067e2b49c254fc37dd58e294c78fc42e98c6c8c296b965b1d5ab41` |
| Scoop Manifest (`packaging/buildreap.json`) | UTF-8 **no BOM**, SHA-256 parity verified | `d997927a6e067e2b49c254fc37dd58e294c78fc42e98c6c8c296b965b1d5ab41` |
| Winget Manifest (`packaging/winget/byahmadammar.BuildReap.installer.yaml`) | UTF-8 **no BOM**, SHA-256 parity verified | `D997927A6E067E2B49C254FC37DD58E294C78FC42E98C6C8C296B965B1D5AB41` |
| Microsoft Defender (`MpCmdRun.exe -Scan -ScanType 3`) | **PASS** — `ExitCode: 0` (0 threats on EXE & ZIP) | Logged in `release_publish_v100/defender_scan_v100.log` |
| ASCII + UTF-16LE PII Scan | **PASS** — **0 hits** | Verified across repo + staged portable folder |

---

## 7. Owner Publish Instructions (NOT Executed Yet)

The publish script is strictly gated behind `-ConfirmOwnerApproval` and has **not** been executed. When you approve publishing BuildReap v1.0.0 to GitHub:

```powershell
.\publish_buildreap_v100_when_approved.ps1 -ConfirmOwnerApproval
```

What the script validates and performs automatically:
1. Confirms clean git working tree, `DONE.json` `all_passed == true`, zero code drift vs `tested_head`, exact SHA-256 parity across ZIP/sidecar/Scoop/Winget/EXE/manifest, and clean Defender log.
2. Creates standalone public repo `byahmadammar/buildreap` (`fork: false`), sets 20 GitHub SEO topics, disables GitHub Actions, pushes `main` + annotated tag `v1.0.0`.
3. Publishes Latest Stable Release with `BuildReap-v1.0.0-win-x64-Portable.zip` + `.sha256` sidecar (idempotent on re-run).
4. Updates `byahmadammar/byahmadammar` profile README.

Launch copy for `r/rust`, `r/Windows11`, `r/ClaudeAI`, `r/cursor`, `Show HN`, X/Twitter, and LinkedIn is ready in [`marketing_kit/BUILDREAP_VIRAL_LAUNCH_POSTS.md`](marketing_kit/BUILDREAP_VIRAL_LAUNCH_POSTS.md).
