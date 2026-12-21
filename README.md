<div align="center">

# BuildReap

**Reclaim tens of gigabytes of dead Rust `target/`, `node_modules`, Python `.venv`, `.NET`, and local AI model bloat — with mathematical safety guarantees.**

A single portable Windows binary (`buildreap.exe`) with a native GPU desktop app, interactive `ratatui` TUI, scriptable CLI, and zero-config **MCP server** for AI coding agents.

[![Version](https://img.shields.io/badge/release-v1.0.0-10B981?style=for-the-badge)](https://github.com/byahmadammar/buildreap/releases/latest)
[![Platform](https://img.shields.io/badge/Windows-x64_Portable-0EA5E9?style=for-the-badge)](https://github.com/byahmadammar/buildreap/releases/latest)
[![Built with Rust](https://img.shields.io/badge/Rust-100%25_Native-DEA584?style=for-the-badge&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![MCP Ready](https://img.shields.io/badge/MCP-Claude_%7C_Cursor_%7C_Codex-6366F1?style=for-the-badge)](#mcp-server-setup-1-line)
[![Zero Telemetry](https://img.shields.io/badge/Telemetry-Zero-059669?style=for-the-badge)](SECURITY.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B?style=for-the-badge)](LICENSE)

[**Download v1.0.0 Portable**](https://github.com/byahmadammar/buildreap/releases/latest) · [**Security Model**](SECURITY.md) · [**MCP Setup**](#mcp-server-setup-1-line) · [**Quick Start**](#30-second-quick-start)

</div>

---

## Why Developers Switch to BuildReap

Generic disk cleaners count logical file sizes, break active builds, follow NTFS junctions into personal folders, and have zero clue about local LLM caches. **BuildReap is engineered like a security boundary around your filesystem:**

- **58+ Verified Artifact Rules** — Requires *both* a sibling manifest (`Cargo.toml`, `package.json`, `pyproject.toml`, `*.csproj`) *and* an internal tool marker (`CACHEDIR.TAG`, `.rustc_info.json`, `CMakeCache.txt`). Your `marketing/target/q4_goals.xlsx` and `photos/build/house.jpg` are **never** touched.
- **2026 AI & Agent Bloat Detector** — Discovers forgotten HuggingFace `hub` caches, Ollama blobs & manifests, LM Studio `.gguf` models, PyTorch/Whisper caches, and stale package caches (`uv`, `pip`, `pnpm`, `cargo`, `nuget`, `gradle`).
- **True Physical Disk Savings (NTFS Hardlink-Aware)** — Uses `GetCompressedFileSizeW` + Win32 file indices to deduplicate `pnpm` stores and hardlinked artifacts so you see **actual bytes freed**, not phantom logical sums.
- **Active-Project Shield** — Locks projects with open Win32 handles, running toolchains, recent Git/source edits, or user-pinned `keep_list.json` entries.
- **Cryptographic Dry-Run Plans (`SHA-256`) + TOCTOU Lock** — Preview exact items, verify the canonical `plan_sha256` hash, and bind execution to Win32 file IDs and mtimes.
- **NTFS Junction & Symlink Escape Immunity** — Both **Fast Purge** and **Windows Recycle Bin** mode unlink nested reparse stubs safely without ever recursing outside the target.
- **Native GPU Dashboard + TUI + Arabic RTL** — Double-click `buildreap.exe` for the modern dark slate/emerald desktop GUI with live English / العربية toggle, or run `buildreap tui` in your terminal.
- **Zero-Config MCP Server** — Let Claude Code, Antigravity, Cursor, or Codex scan your bloat and propose safe `SHA-256`-bound cleanup plans directly over stdio JSON-RPC.

---

## Real Screenshots (Captured in Windows Sandbox)

### Desktop GUI — Dark Slate/Emerald Dashboard
![BuildReap Desktop GUI Dashboard](docs/screenshots/buildreap-gui-dashboard.png)

### AI Models & Global Caches Tab (HuggingFace, Ollama, LM Studio)
![BuildReap AI Models and Caches](docs/screenshots/buildreap-gui-ai-models.png)

### Cryptographic SHA-256 Dry-Run Simulation Modal
![BuildReap Dry-Run Simulation Modal](docs/screenshots/buildreap-gui-dryrun-modal.png)

### Live Arabic (العربية) RTL Interface
![BuildReap Arabic RTL Interface](docs/screenshots/buildreap-gui-arabic.png)

### Interactive Terminal UI (`ratatui`)
![BuildReap Interactive Terminal UI](docs/screenshots/buildreap-tui.png)

---

## How BuildReap Compares

| Capability | BuildReap v1.0 | `cargo-sweep` | `npkill` | `kondo` | TreeSize |
| --- | :---: | :---: | :---: | :---: | :---: |
| Multi-ecosystem (58+ rules: Rust, JS, Python, .NET, JVM, C++, Unity, Unreal, Godot) | ✅ | Rust only | JS only | ✅ | Manual |
| AI model cache detection (HuggingFace, Ollama, LM Studio) | ✅ | ❌ | ❌ | ❌ | ❌ |
| NTFS hardlink & `pnpm` deduplicated reclaim math | ✅ | ❌ | ❌ | ❌ | Partial |
| Active-project shield (Win32 locks, dirty Git, pinned keep list) | ✅ | ❌ | ❌ | ❌ | ❌ |
| SHA-256 dry-run plans & TOCTOU file-ID lock | ✅ | ❌ | ❌ | ❌ | ❌ |
| NTFS junction escape immunity (Fast Purge **and** Recycle Bin) | ✅ | Partial | ❌ | Partial | Manual |
| Native GPU GUI + Interactive TUI + CLI + Bilingual EN/AR | ✅ | CLI | TUI | CLI/GUI | GUI |
| Built-in MCP server for AI coding agents | ✅ | ❌ | ❌ | ❌ | ❌ |
| Zero telemetry, single portable static-CRT `.exe` | ✅ | ✅ | Node req. | ✅ | Installer |

---

## 30-Second Quick Start

### Install
- **Portable ZIP** — Download `BuildReap-v1.0.0-win-x64-Portable.zip` from [Releases](https://github.com/byahmadammar/buildreap/releases/latest), unzip anywhere, and double-click `buildreap.exe`.
- **Scoop** (Official Bucket — automatic `SHA-256` verification & persistent `data\`):
  ```powershell
  scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
  scoop install buildreap
  ```
- **WinGet** (manifests included in [`packaging/winget/`](packaging/winget/)):
  ```powershell
  winget install --manifest .\packaging\winget\
  ```

### Common Commands
```powershell
# Launch the native GPU desktop dashboard (or just double-click buildreap.exe!)
buildreap gui

# Launch the interactive terminal UI
buildreap tui C:\Projects --older-than 14d --include-ai-caches

# Read-only JSON scan report (safe to pipe into scripts)
buildreap scan C:\Projects --older-than 30d --include-ai-caches --json

# Generate a cryptographic SHA-256 dry-run plan without deleting anything
buildreap clean C:\Projects --older-than 14d --dry-run --out-plan plan.json

# Execute an approved plan to the Windows Recycle Bin (default safe mode)
buildreap clean --plan plan.json --recycle

# Fast parallel purge (explicit opt-in)
buildreap clean --plan plan.json --purge

# Protect a project forever in portable data/keep_list.json
buildreap keep add C:\Projects\mission-critical --note "active prod release"

# Inspect system health, drives, rule count, AI caches, and MCP config
buildreap doctor
```

---

## MCP Server Setup (1-Line)

BuildReap speaks standard **MCP JSON-RPC 2.0 over stdio** (auto-detecting both newline-delimited JSON and `Content-Length` framing) with three strictly guarded tools:
1. `scan_developer_bloat` — Read-only scan returning ecosystem breakdown, hardlink-deduped reclaimable bytes, and safety classes.
2. `preview_cleanup_plan` — Read-only dry-run returning a deterministic `plan_sha256` (includes **only** `SafeStale` items by default).
3. `reclaim_approved_plan` — Executes **only** if `plan_sha256` matches both your argument and the recomputed digest; unconditionally rejects `LockedActive`, `PinnedKeep`, `ReviewFirst`, reparse escapes, and blocked paths.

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

### OpenAI Codex CLI
```toml
[mcp_servers.buildreap]
command = "buildreap"
args = ["mcp"]
```

---

## Security Architecture

Every release is built offline-clean with static CRT (`+crt-static`) and `--remap-path-prefix` (zero leaked build-machine paths), then verified inside an isolated **Windows Sandbox** (`Networking=Disable`, `ClipboardRedirection=Disable`) against the 10-test adversarial suite in [`tests/adversarial_suite.rs`](tests/adversarial_suite.rs):

1. NTFS junction escape canary survives `FastPurge` byte-for-byte
2. NTFS junction escape canary survives `RecycleBin` byte-for-byte
3. 1-char `plan_sha256` tamper (`InvalidPlanHash`) and post-plan mtime swap (`ToctouMismatch`) rejected
4. Immutable blocklist rejects drive roots, OS folders, `%USERPROFILE%`, `.git`, source files, and lockfiles
5. False-positive immunity for bare `target/`, `build/`, and `bin/` directories
6. NTFS hardlink deduplication accuracy (intra-candidate & cross-dir `pnpm` store)
7. Active-project shield (`LockedActive`, dirty Git, bare `.venv` -> `ReviewFirst`, `PinnedKeep`)
8. MCP JSON-RPC roundtrip + adversarial hash/safety/blocklist rejection
9. Corrupted `keep_list.json` resilience with automatic `.corrupt.bak` recovery
10. Graceful empty and nonexistent scan root handling

Read the full security specification in [`SECURITY.md`](SECURITY.md).

---

## Build From Source

Requires Rust stable (`x86_64-pc-windows-msvc`):

```powershell
# Format, clippy (-D warnings), license audit, release build, and --no-run test compile
.\scripts\build_release.ps1

# Stage portable package, compute SHA-256, update manifests, PII scan, Defender scan
.\scripts\package_portable.ps1

# (Optional) Run full isolated Windows Sandbox verification + screenshot tour
.\sandbox\run_sandbox_host.ps1
```

> **Note:** BuildReap's verification scripts never execute destructive cleanup tests against your host machine. All test binaries are compiled with `--no-run` on the host and executed strictly inside Windows Sandbox.

---

## License

MIT © 2026 [Ahmed Ammar (@byahmadammar)](https://github.com/byahmadammar). See [`LICENSE`](LICENSE).
