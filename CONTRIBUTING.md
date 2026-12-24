# Contributing to BuildReap

Thank you for contributing to **BuildReap**. Because BuildReap reclaims files on developer machines, every change is reviewed against strict filesystem-safety, offline-privacy, and deterministic-build invariants.

---

## Non-Negotiable Safety Invariants

Before opening a pull request, make sure your changes preserve these core guarantees (documented in full in [`SECURITY.md`](SECURITY.md)):

1. **Zero telemetry & zero network access** — Never add HTTP clients, analytics SDKs, update checkers, or network-calling dependencies.
2. **Portable state only** — All persistent state (`keep_list.json`, `receipts/`, optional `reports/`) must stay inside `<exe_dir>/data/` or `BUILDREAP_DATA_DIR`. Never write to `%APPDATA%` or the Windows Registry.
3. **Anchor + internal marker verification** — Generic directories (`target/`, `build/`, `bin/`, `dist/`) must never match by directory name alone.
4. **TOCTOU, SHA-256 plan binding, and junction immunity** — Any change touching deletion paths (`buildreap-engine`) or MCP guardrails (`buildreap-mcp`) must preserve immutable blocklist checks, Win32 file-ID verification, `plan_sha256` verification, and `FILE_FLAG_OPEN_REPARSE_POINT` non-traversal.
5. **Permissive dependency licenses only** — BuildReap is MIT-licensed. Do not introduce strong/weak copyleft transitive crates (GPL, LGPL, AGPL, SSPL, BUSL).
6. **Zero PII in the repository** — Never commit real usernames, machine names, or personal filesystem paths in code, tests, screenshots, or documentation.

---

## Workspace Layout

| Path | Role |
| --- | --- |
| `crates/buildreap-core` | Artifact/cache/AI rules (`rules.rs`), parallel scanner (`scanner.rs`), NTFS hardlink disk accounting (`disk_usage.rs`), Active-Project Shield (`shield.rs`) |
| `crates/buildreap-engine` | Hardcoded safety blocklist (`blocklist.rs`), SHA-256 dry-run plans & receipts (`plan.rs`), Win32 TOCTOU/junction-safe `FastPurge` & `RecycleBin` (`toctou_win32.rs`), atomic `keep_list.json` (`keep_list.rs`) |
| `crates/buildreap-mcp` | Zero-config stdio JSON-RPC 2.0 MCP server and guarded tool handlers |
| `crates/buildreap-gui` | Native GPU desktop UI (`eframe` / `egui` / `wgpu`) with English & Arabic (العربية) RTL support |
| `crates/buildreap-cli` | `clap` CLI (`scan`, `clean`, `keep`, `doctor`, `gui`, `tui`, `mcp`), report formatters, and `ratatui` TUI |
| `tests/adversarial_suite.rs` | End-to-end adversarial safety tests (junction escapes, SHA-256 tamper, TOCTOU drift, blocklist, MCP guardrails) |

---

## Development Setup (Windows x64)

### Prerequisites

- Windows 10 or Windows 11 (x64)
- Rust `stable` toolchain targeting `x86_64-pc-windows-msvc` with Visual Studio C++ Build Tools (Windows SDK)
- `rustfmt` and `clippy` components

```powershell
rustup toolchain install stable-x86_64-pc-windows-msvc
rustup target add x86_64-pc-windows-msvc
rustup component add rustfmt clippy
```

Note: `.cargo/config.toml` configures `linker = "rust-lld.exe"` and `+crt-static` for `x86_64-pc-windows-msvc`. If `rust-lld.exe` is not already on your `PATH`, add your toolchain's bin directory for the current PowerShell session:

```powershell
$sysroot = (rustc --print sysroot).Trim()
$env:PATH = "$(Join-Path $sysroot 'lib\rustlib\x86_64-pc-windows-msvc\bin');$env:PATH"
```

### Standard Verification Commands

Run these checks before submitting a PR (the same gates enforced by [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

```powershell
# 1. Check formatting
cargo fmt --all -- --check

# 2. Run strict Clippy lints across all workspace targets
cargo clippy --workspace --all-targets --locked -- -D warnings

# 3. Run unit and adversarial tests (uses disposable tempfile::tempdir() fixtures only)
cargo test --workspace --locked

# 4. Build static-CRT, path-remapped release binary
$repoRoot = (Resolve-Path '.').Path
$env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = @(
    '-C target-feature=+crt-static'
    "--remap-path-prefix=$repoRoot=/buildreap"
    "--remap-path-prefix=$(Join-Path $env:USERPROFILE '.cargo')=/cargo"
    "--remap-path-prefix=$(Join-Path $env:USERPROFILE '.rustup')=/rustup"
    "--remap-path-prefix=$env:USERPROFILE=/user"
) -join ' '
cargo build --release --target x86_64-pc-windows-msvc --locked
```

You can also run the repository's offline build and license gate script:

```powershell
.\scripts\build_release.ps1
```

---

## Strict Rule for Destructive Tests

- **Every unit and integration test that creates, modifies, recycles, or purges files MUST run strictly inside a disposable `tempfile::tempdir()` directory.**
- Never write tests that scan, mutate, or depend on real host paths (`%USERPROFILE%`, `C:\Projects`, Desktop, Downloads, or real AI model caches).
- For full end-to-end binary verification, benchmarks, Recycle Bin checks, or GUI screenshot tours, use isolated **Windows Sandbox** (`.\sandbox\run_sandbox_host.ps1`). Note that `.\scripts\build_release.ps1` compiles test binaries with `--no-run` so host machines are never touched during release builds.
- Keep `tests/adversarial_suite.rs` green and add a new regression test whenever you fix a safety, TOCTOU, blocklist, or MCP validation bug.

---

## How to Add a New Artifact Rule

All built-in project, package-cache, and AI-cache rules live in `crates/buildreap-core/src/rules.rs` using `RuleDescriptor` (defined in `crates/buildreap-core/src/model.rs`):

```rust
RuleDescriptor {
    id: "ecosystem-short-name",
    ecosystem: "Ecosystem Name",
    display_name: "Human-readable artifact description",
    category: ArtifactCategory::ProjectArtifact,
    target_dir_names: &["build"],
    required_anchors: &["manifest.toml"],
    internal_markers: &["CACHEDIR.TAG", "tool_signature.json"],
    default_rebuild_hint: "tool build",
}
```

### Mandatory Anchor + Internal Marker Invariant

`match_project_rule()` in `crates/buildreap-core/src/rules.rs` requires **all three** conditions for every `ArtifactCategory::ProjectArtifact` rule:

1. **`target_dir_names`** matches the candidate folder name (case-insensitive).
2. **`required_anchors`** finds a sibling (or explicitly scoped parent) ecosystem manifest in the project root (exact filenames or `*` globs such as `*.csproj`).
3. **`internal_markers`** finds at least one tool-generated signature file or subdirectory **inside** the candidate folder (e.g., `CACHEDIR.TAG`, `.rustc_info.json`, `CMakeCache.txt`, `.bin`).

Rules that leave `required_anchors` or `internal_markers` empty for `ProjectArtifact` candidates will be rejected.

### Checklist for New Rule PRs

1. Add the `RuleDescriptor` to `RULES` in `crates/buildreap-core/src/rules.rs` with a unique `id` and an accurate `default_rebuild_hint`.
2. Add unit tests inside a disposable `tempfile::tempdir()` verifying:
   - **Positive match:** Directory with both a valid anchor and an internal marker matches the expected `rule_id`.
   - **False-positive rejection (missing anchor):** Bare directory with the same name and marker, but no project manifest, is **not** matched.
   - **False-positive rejection (missing marker):** Directory next to a valid project manifest, but containing only unrelated user files (no internal tool marker), is **not** matched.
3. Confirm the rule never targets source directories, `.git`, or lockfiles.
4. Update rule counts in documentation only if applicable and mention the new rule in `CHANGELOG.md`.

---

## Submitting a Pull Request

1. Fork the repository and create a focused feature or fix branch from `main`.
2. Keep commits clean and scoped to a single logical change.
3. Fill out every item in [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md).
4. Ensure all CI checks (`fmt`, `clippy`, `test`, release build) pass.

---

## Reporting Security Vulnerabilities

Do **not** open a public issue or pull request for security vulnerabilities. Follow the private disclosure process in [`SECURITY.md`](SECURITY.md) via [GitHub Security Advisories](https://github.com/byahmadammar/buildreap/security/advisories/new).
