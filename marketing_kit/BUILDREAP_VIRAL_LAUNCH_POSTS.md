# BuildReap v1.0.0 — Launch Posts Kit

All posts are written to be authentic, technical, hype-free, and genuinely useful to engineers. Replace placeholder screenshot attachments with the 5 verified captures from `docs/screenshots/`:
1. `buildreap-gui-dashboard.png`
2. `buildreap-gui-ai-models.png`
3. `buildreap-gui-dryrun-modal.png`
4. `buildreap-gui-arabic.png`
5. `buildreap-tui.png`

---

## 1. `r/rust`

**Title:** I built BuildReap v1.0 — a safe Rust dev-bloat & local AI model reclaimer with NTFS hardlink dedup, TOCTOU file-ID locks, junction immunity, egui GUI, ratatui TUI, and MCP server

**Body:**
Every Windows Rust dev eventually hits the moment where `C:\` hits 4 GB free and half of it is stale `target/`, `node_modules`, `.venv`, and forgotten HuggingFace/Ollama blobs.

I got tired of tools that either only scan one ecosystem, report phantom logical sizes on `pnpm` hardlinks, or blindly recurse into NTFS junctions. So I wrote **BuildReap v1.0.0** in pure Rust (`x86_64-pc-windows-msvc`, static CRT, zero telemetry, single portable `.exe`).

Key engineering decisions I think r/rust will appreciate:
- **Anchor + internal marker rules (58+ rules):** Never matches bare `target/`, `build/`, or `bin/` without both a sibling manifest (`Cargo.toml`, `package.json`, `*.csproj`) AND an internal tool marker (`CACHEDIR.TAG`, `.rustc_info.json`, `CMakeCache.txt`).
- **True physical reclaim math:** Uses `GetCompressedFileSizeW` + `GetFileInformationByHandle` (`vol_serial`, `file_index`, `nNumberOfLinks`) so intra-candidate hardlinks count once and external `pnpm` store links contribute `0` to `reclaimable_bytes`.
- **TOCTOU & SHA-256 plan binding:** Dry-run emits a canonical sorted JSON plan sealed with `plan_sha256` and Win32 file IDs + mtimes. A 1-char hash tamper returns `InvalidPlanHash`; any file swap/mtime drift returns `ToctouMismatch`.
- **Junction escape immunity for *both* Fast Purge and Shell Recycle Bin:** Always inspects `FILE_ATTRIBUTE_REPARSE_POINT` via `FILE_FLAG_OPEN_REPARSE_POINT` and unlinks nested stubs without recursing before calling `SHFileOperationW`.
- **Active-project shield:** Exclusive Win32 lockfile probe + Restart Manager fallback, recent Git/working-tree detection, and portable `keep_list.json` with `.corrupt.bak` recovery.
- **4 surfaces in one binary:** `eframe`/`egui` GPU desktop GUI (with live English / العربية RTL shaping), `ratatui` TUI, `clap` CLI, and a zero-config JSON-RPC 2.0 MCP server.

All 10 adversarial tests (including real `mklink /J` canary tests for both Fast Purge and Recycle Bin) execute inside an isolated Windows Sandbox (`Networking=Disable`) before release.

Repo & portable release (MIT): https://github.com/byahmadammar/buildreap

Happy to answer questions about the Win32 handle checks, `egui` 0.38 RTL Arabic shaping, or hardlink accounting!

---

## 2. `r/Windows11`

**Title:** Free open-source portable tool to safely clean stale dev caches (`target/`, `node_modules`, `.venv`) AND huge HuggingFace/Ollama/LM Studio AI models — zero telemetry

**Body:**
If you do software dev or run local LLMs on Windows 11, your SSD fills up fast with build folders and 14B–70B model caches you forgot you pulled.

I built **BuildReap** (MIT licensed, single portable `.exe`, no installer, no background service, zero telemetry):
- Double-click `buildreap.exe` to open the native dark GPU dashboard — or use `buildreap tui` in Windows Terminal.
- Defaults to **Windows Recycle Bin** (Fast Purge is explicit opt-in) with a **Dry-Run SHA-256 Simulation** modal before anything is deleted.
- Won't touch system folders, Desktop/Documents, `.git`, source files, lockfiles, or generic folders like `marketing\target\q4_goals.xlsx`.
- Includes an automatic **Active-Project Shield** so locked or recently edited repos stay untouched.
- Full English / العربية (Arabic RTL) live toggle.

Every release is Microsoft Defender scanned, ships with a `.sha256` checksum, and is tested inside Windows Sandbox with networking disabled.

Download: https://github.com/byahmadammar/buildreap/releases/latest

---

## 3. `r/ClaudeAI`

**Title:** I gave Claude Code a safe, cryptographically locked MCP server (`buildreap`) to clean dead build artifacts & Ollama/HuggingFace bloat

**Body:**
Running `rm -rf` from an AI coding agent to free disk space is terrifying. Giving it a dedicated read-first MCP tool sealed with SHA-256 plan hashes is way better.

**BuildReap v1.0** includes a zero-config stdio MCP server (`buildreap mcp`) with 3 strictly guarded tools:
1. `scan_developer_bloat` — Read-only scan across 58+ ecosystems + HuggingFace, Ollama, LM Studio, `uv`, `pnpm`, `cargo`, `gradle`.
2. `preview_cleanup_plan` — Read-only dry-run returning a deterministic `plan_sha256` (includes **only** `SafeStale` entries by default).
3. `reclaim_approved_plan` — Verifies caller `plan_sha256` matches the recomputed digest and enforces `require_safe_stale_only = true`. Unconditionally rejects `LockedActive`, `PinnedKeep`, `ReviewFirst`, NTFS junctions, and blocked paths with `isError: true`.

1-line setup:
```bash
claude mcp add buildreap -- buildreap mcp
```

Open source (MIT), single portable Rust binary for Windows, zero telemetry:
https://github.com/byahmadammar/buildreap

---

## 4. `r/cursor`

**Title:** Free MCP tool for Cursor: reclaim GBs of stale `node_modules`, Rust `target/`, `.venv` & local AI models safely with SHA-256 dry-run approval

**Body:**
If you keep dozens of Cursor workspaces around, your SSD quietly loses 40–150 GB to dead caches. Add **BuildReap** to `mcp.json`:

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

Ask Cursor: *"Scan my dev folders for stale bloat older than 30 days and preview a cleanup plan."* It can inspect exact hardlink-deduplicated physical savings and show you the `plan_sha256` before anything is ever removed. Locked/active repos and personal folders are hard-blocked inside the Rust engine.

MIT, portable Windows `.exe`: https://github.com/byahmadammar/buildreap

---

## 5. Hacker News (`Show HN`)

**Title:** Show HN: BuildReap – Portable Rust dev/AI-bloat reclaimer with TOCTOU locks and MCP

**Body:**
BuildReap is a single portable Windows Rust binary that finds and reclaims stale build artifacts (58+ rules across Rust, JS/TS, Python, .NET, JVM, C++, game engines) and local AI model caches (HuggingFace, Ollama, LM Studio).

Instead of treating cleanup as a recursive delete loop, we implemented it around a few explicit invariants:
- Both a sibling manifest and an internal tool marker are required before a directory matches (so `marketing/target/q4_goals.xlsx` never matches).
- NTFS hardlink deduplication via `GetCompressedFileSizeW` + file index tuples so externally linked `pnpm` store entries report 0 reclaimable bytes.
- Canonical SHA-256 dry-run plans pinned to Win32 file IDs and mtimes (`InvalidPlanHash` / `ToctouMismatch` on drift).
- Reparse-point unlinking without recursion before *both* Fast Purge and `SHFileOperationW` Recycle Bin deletion (Windows Shell Recycle Bin has a well-known junction traversal footgun).
- Built-in JSON-RPC 2.0 MCP server exposing `scan_developer_bloat`, `preview_cleanup_plan`, and `reclaim_approved_plan` (hard-restricted to `SafeStale`).

Ships with a native `egui`/`wgpu` desktop GUI (EN + Arabic RTL), a `ratatui` TUI, CLI, and MIT source. All adversarial tests run inside Windows Sandbox with networking disabled.

https://github.com/byahmadammar/buildreap

---

## 6. X / Twitter Thread

**1/5**
I kept losing 60–100 GB on Windows to stale Rust `target/`, `node_modules`, `.venv`, and forgotten Ollama/HuggingFace models.

So I shipped **BuildReap v1.0.0** — a single portable Rust binary with a GPU GUI, `ratatui` TUI, CLI, and MCP server. Zero telemetry. MIT.

🧵👇 [attach `buildreap-gui-dashboard.png`]

**2/5**
Why not just delete `target/` and `build/`?
Because generic disk cleaners don't understand:
- `pnpm` hardlinks (phantom GBs!)
- NTFS junctions escaping into personal folders
- Active builds & dirty Git repos
- `marketing/target/q4_goals.xlsx`

BuildReap requires manifest + internal marker AND deduplicates NTFS hardlinks via Win32 file indices.

**3/5**
Before anything is deleted, you get a deterministic **SHA-256 dry-run plan** locked to Win32 file IDs + mtimes.

- 1-char hash tamper -> rejected (`InvalidPlanHash`)
- Target swapped/modified -> rejected (`ToctouMismatch`)
- Junction trap inside `target/` -> canary survives byte-for-byte in BOTH Fast Purge and Recycle Bin.

[attach `buildreap-gui-dryrun-modal.png`]

**4/5**
Built for 2026 AI workflows:
- Detects HuggingFace, Ollama & LM Studio `.gguf` caches
- 1-line MCP server for Claude Code, Antigravity, Cursor & Codex:
  `claude mcp add buildreap -- buildreap mcp`
- MCP server hard-blocks `LockedActive`, `PinnedKeep`, `ReviewFirst` & blocked paths.

[attach `buildreap-gui-ai-models.png`]

**5/5**
Plus full live **English / العربية (Arabic RTL)** GUI toggle and a crisp `ratatui` TUI.

Download the Defender-scanned portable release + SHA-256 checksum:
https://github.com/byahmadammar/buildreap

[attach `buildreap-gui-arabic.png` + `buildreap-tui.png`]

---

## 7. LinkedIn Post

Most developer disk cleaners were built before local LLMs, `pnpm` hardlinks, and AI coding agents.

Today I'm open-sourcing **BuildReap v1.0.0** (MIT) — a single portable Windows executable written in pure Rust that reclaims tens of gigabytes of stale build artifacts and local AI model caches without risking your source code or active projects.

What makes it different:
• **58+ verified rules** requiring both a project manifest and an internal tool marker (zero false positives on generic `build/` or `target/` folders)
• **Local AI bloat detection** for HuggingFace, Ollama, and LM Studio caches
• **True physical NTFS savings** using hardlink deduplication (`GetCompressedFileSizeW` + Win32 file indices)
• **Cryptographic safety**: SHA-256 dry-run plans, TOCTOU file-ID verification, immutable blocklists, and NTFS junction escape immunity for both Fast Purge and Recycle Bin
• **Four interfaces in one binary**: native GPU desktop GUI (English & العربية RTL), interactive `ratatui` TUI, scriptable CLI, and a strictly guarded **MCP server** for Claude Code, Cursor, Antigravity, and Codex
• **Zero telemetry, zero network calls**, verified inside an isolated Windows Sandbox with networking disabled

Explore the code & portable release: https://github.com/byahmadammar/buildreap

#Rust #OpenSource #Windows #DeveloperTools #MCP #AI #CyberSecurity
