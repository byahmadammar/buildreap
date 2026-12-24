## Summary

<!-- Briefly describe what this PR changes and why. -->

-

## Affected Crates / Surfaces

- [ ] `crates/buildreap-core` (scanner, rules, disk usage, active-project shield)
- [ ] `crates/buildreap-engine` (blocklist, TOCTOU/Win32 purge & recycle, SHA-256 plans, keep-list)
- [ ] `crates/buildreap-mcp` (stdio JSON-RPC MCP server & tool guardrails)
- [ ] `crates/buildreap-gui` (eframe/egui/wgpu desktop GUI & EN/AR RTL)
- [ ] `crates/buildreap-cli` (CLI subcommands, reports, ratatui TUI)
- [ ] `tests/adversarial_suite.rs`
- [ ] Docs, packaging, scripts, or CI

## Safety & Verification Checklist

- [ ] `cargo fmt --all -- --check` passes cleanly.
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings` passes with zero warnings.
- [ ] `cargo test --workspace --locked` passes; all destructive tests run strictly inside disposable `tempfile::tempdir()` fixtures or Windows Sandbox (never against host user paths).
- [ ] Any new `ProjectArtifact` rule enforces **both** `required_anchors` and `internal_markers` (never matches generic directory names like `target/`, `build/`, or `bin/` alone) and includes positive + false-positive tests.
- [ ] Zero telemetry, zero outbound network dependencies, and all runtime state stays strictly inside portable `data/` (or `BUILDREAP_DATA_DIR`).
- [ ] Immutable safety blocklist, SHA-256 plan binding, TOCTOU file-ID checks, and NTFS junction/reparse-point safety invariants remain intact (with adversarial regression coverage if modified).
- [ ] No host usernames, local absolute paths, or PII appear in source files, fixtures, or docs.
- [ ] Updated `CHANGELOG.md` and relevant documentation if user-facing behavior changed.

## Testing Notes

<!-- Summarize how you verified the change (e.g., local unit/adversarial tests, Windows Sandbox run, GUI/TUI visual check). -->
