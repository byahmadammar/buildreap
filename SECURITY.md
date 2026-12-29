# Security Policy — BuildReap

BuildReap is a destructive-capable disk reclamation tool engineered with defense-in-depth safety invariants. It treats every filesystem path as adversarial until proven otherwise.

## Supported Versions

| Version | Security Support |
| --- | --- |
| `1.2.x` (`main`) | Supported |
| `1.1.x` | Unsupported — upgrade to `1.2.x` |
| `1.0.x` | Unsupported — upgrade to `1.2.x` |

## Core Security Guarantees

1. **Zero Telemetry, Zero Network Access & Data Handling**
   - BuildReap contains zero HTTP clients, zero analytics SDKs, zero auto-updaters, and zero outbound network calls.
   - All state (`keep_list.json`, cleanup receipts under `data/receipts/`, and optional weekly scan reports under `data/reports/`) is stored strictly inside the portable `data/` directory next to `buildreap.exe` (or `BUILDREAP_DATA_DIR` if explicitly configured). Delete `data/receipts/` or `data/reports/` at any time to purge historical metadata.
   - **Shareable Diagnostics:** Pass `--redact-paths` to `buildreap scan` (for HTML, JSON, CSV, and stdout table output) or `buildreap doctor --json --redact-paths` to mask user home prefixes before sharing reports publicly.
   - **MCP Host Privacy Boundary:** When `buildreap mcp` is connected over `stdio` to a cloud-hosted AI agent (Claude, Cursor, etc.), MCP tool responses return local filesystem paths, project names, AI model cache inventories, Git branch refs, and tracked developer process names/PIDs to the host client, which may send them to your configured LLM provider. BuildReap itself performs zero network transmission.

2. **Immutable Hardcoded Safety Blocklist**
   - Unconditionally rejects drive roots (`C:\`), OS directories (`Windows`, `Program Files`, `Program Files (x86)`, `ProgramData`, `$Recycle.Bin`, `System Volume Information`), user home roots (`%USERPROFILE%`), personal folders (`Desktop`, `Documents`, `Downloads`, `Pictures`, `Videos`, `Music`, `OneDrive`), `AppData` roots, shallow single-level paths (`C:\foo`), any `.git` directory or path inside `.git`, source files, and lockfiles (`Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml`, `uv.lock`, etc.).

3. **Anchor + Internal Marker Verification**
   - Generic directories such as `build/`, `target/`, or `bin/` are **never** matched by name alone.
   - Every project rule requires both a sibling/parent ecosystem manifest (e.g., `Cargo.toml`, `package.json`, `*.csproj`) **and** an internal tool signature marker (e.g., `CACHEDIR.TAG`, `.rustc_info.json`, `CMakeCache.txt`).

4. **TOCTOU Immunity & Deterministic SHA-256 Plan Binding**
   - Cleanup plans record each target's Win32 volume serial number, file index (`GetFileInformationByHandle`), modification timestamp, and anchor proof.
   - The canonical plan is sealed with a SHA-256 digest (`plan_sha256`).
   - Any 1-character tamper in `plan_sha256` fails with `InvalidPlanHash`; any file-ID or timestamp drift before execution fails with `ToctouMismatch`.

5. **NTFS Junction & Symlink Escape Immunity**
   - Directory traversal opens handles with `FILE_FLAG_OPEN_REPARSE_POINT` and **never** recurses into junctions (`mklink /J`) or symbolic links.
   - Both **Fast Purge** and **Windows Shell Recycle Bin** (`SHFileOperationW`) unlink nested reparse stubs first (without recursion) or reject reparse roots outright, preventing external target deletion.

6. **Active-Project Shield & Lock Enforcement**
   - Detects active Win32 exclusive locks, running toolchain processes tied to the project, recent Git/working-tree edits, and user-pinned `keep_list.json` paths.
   - `LockedActive` and `PinnedKeep` items are unconditionally rejected by both the core engine and the MCP server.

7. **Hardened MCP Server Guardrails**
   - `reclaim_approved_plan` strictly enforces `require_safe_stale_only = true`, verifies caller-supplied `plan_sha256` against the recomputed digest, and rejects `ReviewFirst`, `LockedActive`, `PinnedKeep`, reparse roots, and blocked paths.

8. **Clean Release Hygiene**
   - Compiled with static CRT (`+crt-static`) and `--remap-path-prefix` so no build-machine usernames or directory paths appear in the binary.
   - Every release ZIP is shipped with a `.sha256` checksum and scanned with Microsoft Defender (`MpCmdRun.exe`).

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities (especially path-escape, TOCTOU, blocklist bypass, or MCP authorization flaws).

Instead, report privately via **GitHub Security Advisories** on the repository:
`https://github.com/byahmadammar/buildreap/security/advisories/new`

Include:
- BuildReap version and SHA-256 of the binary
- Minimal reproduction steps (ideally inside a disposable temp folder or Windows Sandbox)
- Expected vs. actual behavior

We aim to acknowledge reports within **48 hours** and publish fixes with regression tests added to `tests/adversarial_suite.rs`.

## Release Verification Procedure

Before extracting or executing a downloaded portable release:

1. **Verify the Archive Checksum (`.sha256` / `SHA256SUMS.txt`):**
   ```powershell
   $expected = (Get-Content .\BuildReap-v1.2.0-win-x64-Portable.zip.sha256).Split(' ')[0].Trim().ToLowerInvariant()
   $actual = (Get-FileHash .\BuildReap-v1.2.0-win-x64-Portable.zip -Algorithm SHA256).Hash.ToLowerInvariant()
   if ($actual -ne $expected) { throw "SHA-256 mismatch: $actual != $expected" }
   Write-Host "ZIP SHA-256 verified: $actual"
   ```
2. **Verify Internal Executable & SBOM Parity (`BUILD_MANIFEST.json` & `SBOM.cdx.json`):**
   ```powershell
   $manifest = Get-Content .\BuildReap-v1.2.0-Portable\BUILD_MANIFEST.json -Raw | ConvertFrom-Json
   $exeSha = (Get-FileHash .\BuildReap-v1.2.0-Portable\buildreap.exe -Algorithm SHA256).Hash.ToLowerInvariant()
   if ($exeSha -ne $manifest.executable_sha256) { throw "Executable SHA-256 mismatch!" }
   ```
3. **Inspect Dependencies:** Review `SBOM.cdx.json` (CycloneDX 1.5) and `THIRD_PARTY_LICENSES.txt` shipped inside the portable package, or rebuild from audited source with `cargo build --release --locked --offline`.
