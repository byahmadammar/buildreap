use crate::blocklist::{
    is_unc_path, normalize_for_comparison, path_has_windows_reserved_device_name,
    validate_path_not_blocked, volume_root_for,
};
use crate::keep_list::{atomic_write_file, load_keep_list, ResolvedKeepList};
use crate::toctou_win32::{
    capture_root_identity, dir_contains_git_root, fast_purge_entry, meta_is_reparse,
    query_free_space, recycle_bin_entry, try_resolve_final_target_path_if_exists,
    verify_ancestor_chain_no_escape, verify_anchor_still_present,
};
use crate::{
    portable_data_dir, CleanupMode, CleanupPlan, CleanupReceipt, DriveSpaceDelta, EngineError,
    EntryResult, PlanEntry,
};
use buildreap_core::{CandidateItem, SafetyClass};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Instant;

const PLAN_SCHEMA_VERSION: u32 = 1;
const MAX_PLAN_FILE_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB cap for plan JSON files
/// Maximum age (24 hours) of a dry-run cleanup plan before re-scanning is required.
pub const DEFAULT_PLAN_TTL_SECS: i64 = 24 * 3600;
/// Maximum allowed future clock skew (5 minutes) on `plan.created_at_utc`.
const MAX_FUTURE_SKEW_SECS: i64 = 300;

fn norm_path_is_ancestor_or_eq(ancestor_norm: &str, child_norm: &str) -> bool {
    if ancestor_norm == child_norm {
        return true;
    }
    let sep = if cfg!(windows) || ancestor_norm.contains('\\') {
        '\\'
    } else {
        '/'
    };
    if ancestor_norm.ends_with(sep) {
        child_norm.starts_with(ancestor_norm)
    } else {
        child_norm.starts_with(ancestor_norm)
            && child_norm.as_bytes().get(ancestor_norm.len()) == Some(&(sep as u8))
    }
}

/// Reject duplicate or overlapping ancestor/descendant entries (both lexically AND
/// canonically when paths exist on disk) so dry-run byte totals can never double-count
/// via ancestor junctions or 8.3 aliases and execution never deletes a parent before its child.
fn validate_no_duplicate_or_overlapping_paths(paths: &[&Path]) -> Result<(), EngineError> {
    let mut lexical: Vec<(String, &Path)> = paths
        .iter()
        .map(|p| (normalize_for_comparison(p), *p))
        .collect();
    lexical.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));

    for i in 0..lexical.len() {
        let (ref anc_norm, anc_path) = lexical[i];
        for (child_norm, child_path) in &lexical[(i + 1)..] {
            if norm_path_is_ancestor_or_eq(anc_norm, child_norm) {
                return Err(EngineError::ConfigError(format!(
                    "duplicate or overlapping cleanup plan paths: '{}' and '{}'",
                    anc_path.display(),
                    child_path.display()
                )));
            }
        }
    }

    // Also detect canonical aliases (e.g. ancestor junction or 8.3 short-name pointing to
    // the same target or an ancestor/descendant of another entry).
    let mut canonical: Vec<(String, &Path)> = Vec::with_capacity(paths.len());
    for &p in paths {
        if let Some(resolved) = try_resolve_final_target_path_if_exists(p)? {
            canonical.push((normalize_for_comparison(&resolved), p));
        }
    }
    canonical.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));

    for i in 0..canonical.len() {
        let (ref anc_norm, anc_path) = canonical[i];
        for (child_norm, child_path) in &canonical[(i + 1)..] {
            if norm_path_is_ancestor_or_eq(anc_norm, child_norm) {
                return Err(EngineError::ConfigError(format!(
                    "canonically duplicate or overlapping cleanup plan paths: '{}' and '{}'",
                    anc_path.display(),
                    child_path.display()
                )));
            }
        }
    }
    Ok(())
}

/// Check whether `entry` (by lexical OR resolved canonical path, including `project_root`)
/// is protected by `keep_list`.
fn check_entry_not_pinned(
    entry: &PlanEntry,
    keep_list: &ResolvedKeepList,
) -> Result<(), EngineError> {
    if keep_list.is_path_pinned(&entry.path) {
        return Err(EngineError::LockedOrUnsafe {
            path: entry.path.clone(),
            safety: SafetyClass::PinnedKeep,
            reason: "path is currently pinned in keep_list.json".to_string(),
        });
    }

    if let Some(ref proj_root) = entry.project_root {
        if keep_list.is_path_pinned(proj_root) {
            return Err(EngineError::LockedOrUnsafe {
                path: entry.path.clone(),
                safety: SafetyClass::PinnedKeep,
                reason: format!(
                    "parent project root '{}' is currently pinned in keep_list.json",
                    proj_root.display()
                ),
            });
        }
    }

    // Also resolve canonical final paths via extended-length Win32 handles (immune to MAX_PATH)
    // to defeat ancestor-junction and 8.3 short-name pin/blocklist bypasses.
    if let Some(resolved_target) = try_resolve_final_target_path_if_exists(&entry.path)? {
        validate_path_not_blocked(&resolved_target)?;
        if dir_contains_git_root(&resolved_target) {
            return Err(EngineError::BlockedPath {
                path: entry.path.clone(),
                reason: format!(
                    "resolved target '{}' is a Git repository root containing `.git`",
                    resolved_target.display()
                ),
            });
        }
        if keep_list.is_path_pinned(&resolved_target) {
            return Err(EngineError::LockedOrUnsafe {
                path: entry.path.clone(),
                safety: SafetyClass::PinnedKeep,
                reason: format!(
                    "resolved target '{}' is currently pinned in keep_list.json",
                    resolved_target.display()
                ),
            });
        }
    }

    if let Some(ref proj_root) = entry.project_root {
        if let Some(resolved_proj) = try_resolve_final_target_path_if_exists(proj_root)? {
            if keep_list.is_path_pinned(&resolved_proj) {
                return Err(EngineError::LockedOrUnsafe {
                    path: entry.path.clone(),
                    safety: SafetyClass::PinnedKeep,
                    reason: format!(
                        "resolved project root '{}' is currently pinned in keep_list.json",
                        resolved_proj.display()
                    ),
                });
            }
        }
    }

    Ok(())
}

/// Deterministic SHA-256 over `schema_version`, `mode_hint`, `created_at_utc`, and canonically
/// path-sorted `entries` so neither `mode_hint` nor `created_at_utc` can be tampered without
/// breaking the plan signature (`InvalidPlanHash`).
pub fn compute_plan_sha256_for_plan(
    entries: &[PlanEntry],
    schema_version: u32,
    mode_hint: CleanupMode,
    created_at_utc: &str,
) -> String {
    let mut sorted: Vec<&PlanEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| {
        normalize_for_comparison(&a.path)
            .cmp(&normalize_for_comparison(&b.path))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    let mut hasher = Sha256::new();
    hasher.update(schema_version.to_le_bytes());
    if mode_hint == CleanupMode::FastPurge {
        hasher.update(b"mode:fast_purge\0");
    } else {
        hasher.update(b"mode:recycle_bin\0");
    }
    hasher.update(b"created:");
    hasher.update((created_at_utc.len() as u64).to_le_bytes());
    hasher.update(created_at_utc.as_bytes());
    hasher.update(b"\0");
    match serde_json::to_vec(&sorted) {
        Ok(json) => hasher.update(&json),
        Err(_) => {
            // Deterministic fallback when an entry contains non-UTF-8 OsStr path bytes so
            // hashing never silently collapses to the empty-entries digest.
            hasher.update(b"raw_fallback\0");
            for entry in &sorted {
                let path_bytes = entry.path.as_os_str().as_encoded_bytes();
                hasher.update((path_bytes.len() as u64).to_le_bytes());
                hasher.update(path_bytes);
                if let Some(ref root) = entry.project_root {
                    let root_bytes = root.as_os_str().as_encoded_bytes();
                    hasher.update((root_bytes.len() as u64).to_le_bytes());
                    hasher.update(root_bytes);
                } else {
                    hasher.update(0u64.to_le_bytes());
                }
                hasher.update(entry.rule_id.as_bytes());
                hasher.update(b"\0");
                hasher.update(entry.anchor_proof.as_bytes());
                hasher.update(b"\0");
                hasher.update(entry.expected_reclaimable_bytes.to_le_bytes());
                hasher.update(entry.root_mtime_nanos.to_le_bytes());
                if let Some((a, b, c)) = entry.root_file_id {
                    hasher.update(a.to_le_bytes());
                    hasher.update(b.to_le_bytes());
                    hasher.update(c.to_le_bytes());
                }
            }
        }
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

/// Deterministic SHA-256 over `schema_version`, `mode_hint`, and canonically path-sorted `entries`
/// (with empty `created_at_utc` for order-independence unit checks).
pub fn compute_plan_sha256_for_mode(
    entries: &[PlanEntry],
    schema_version: u32,
    mode_hint: CleanupMode,
) -> String {
    compute_plan_sha256_for_plan(entries, schema_version, mode_hint, "")
}

/// Deterministic SHA-256 over `schema_version` and canonically path-sorted `entries`
/// (for default `CleanupMode::RecycleBin` plans).
pub fn compute_plan_sha256(entries: &[PlanEntry], schema_version: u32) -> String {
    compute_plan_sha256_for_plan(entries, schema_version, CleanupMode::RecycleBin, "")
}

fn verify_plan_timestamp_not_expired(created_at_utc: &str) -> Result<i64, EngineError> {
    let dt = chrono::DateTime::parse_from_rfc3339(created_at_utc).map_err(|e| {
        EngineError::ConfigError(format!(
            "plan created_at_utc '{}' is not a valid RFC 3339 timestamp: {}",
            created_at_utc, e
        ))
    })?;
    let ts = dt.timestamp();
    let now = chrono::Utc::now().timestamp();
    if ts > now.saturating_add(MAX_FUTURE_SKEW_SECS) {
        return Err(EngineError::ConfigError(format!(
            "plan created_at_utc '{}' is in the future (>{}s clock skew); generate a fresh dry-run plan",
            created_at_utc, MAX_FUTURE_SKEW_SECS
        )));
    }
    let age_secs = now.saturating_sub(ts);
    if age_secs > DEFAULT_PLAN_TTL_SECS {
        return Err(EngineError::ConfigError(format!(
            "cleanup plan has expired ({}s old > {}s TTL); run a fresh scan and dry-run plan",
            age_secs, DEFAULT_PLAN_TTL_SECS
        )));
    }
    Ok(ts)
}

/// Build a cryptographically signed dry-run plan manifest from scanned candidates.
pub fn build_dry_run_plan(
    candidates: &[CandidateItem],
    mode_hint: CleanupMode,
    allow_review_first: bool,
) -> Result<CleanupPlan, EngineError> {
    let mut entries = Vec::with_capacity(candidates.len());

    for c in candidates {
        validate_path_not_blocked(&c.path)?;

        if c.is_reparse_root {
            return Err(EngineError::ReparseEscapeRejected {
                path: c.path.clone(),
                detail: "candidate root is a reparse point / symlink".to_string(),
            });
        }

        match c.safety {
            SafetyClass::LockedActive | SafetyClass::PinnedKeep => {
                return Err(EngineError::LockedOrUnsafe {
                    path: c.path.clone(),
                    safety: c.safety,
                    reason: c.safety_reason.clone(),
                });
            }
            SafetyClass::ReviewFirst if !allow_review_first => {
                return Err(EngineError::LockedOrUnsafe {
                    path: c.path.clone(),
                    safety: c.safety,
                    reason: "ReviewFirst item rejected because allow_review_first is false"
                        .to_string(),
                });
            }
            _ => {}
        }

        let (root_mtime_nanos, root_file_id, is_reparse_point) = capture_root_identity(&c.path)?;
        if is_reparse_point {
            return Err(EngineError::ReparseEscapeRejected {
                path: c.path.clone(),
                detail: "candidate root has FILE_ATTRIBUTE_REPARSE_POINT set".to_string(),
            });
        }

        // Fail fast during dry-run planning if target is a Git repository root, if any ancestor
        // is a reparse escape/blocked path, or if the recorded project anchor is missing/invalid.
        if dir_contains_git_root(&c.path) {
            return Err(EngineError::BlockedPath {
                path: c.path.clone(),
                reason: "target directory is a Git repository root containing `.git`".to_string(),
            });
        }
        verify_ancestor_chain_no_escape(&c.path, c.project_root.as_deref())?;

        let entry = PlanEntry {
            path: c.path.clone(),
            project_root: c.project_root.clone(),
            rule_id: c.rule_id.clone(),
            anchor_proof: c.anchor_proof.clone(),
            safety: c.safety,
            expected_reclaimable_bytes: c.reclaimable_bytes,
            expected_logical_bytes: c.logical_bytes,
            file_count: c.file_count,
            root_mtime_nanos,
            root_file_id,
            is_reparse_point,
            rebuild_command: c.rebuild_command.clone(),
        };
        verify_anchor_still_present(&entry)?;
        entries.push(entry);
    }

    let entry_paths: Vec<&Path> = entries.iter().map(|e| e.path.as_path()).collect();
    validate_no_duplicate_or_overlapping_paths(&entry_paths)?;

    // Store entries in canonical sorted order for deterministic manifests and diffs
    entries.sort_by(|a, b| {
        normalize_for_comparison(&a.path)
            .cmp(&normalize_for_comparison(&b.path))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    let total_expected_reclaimable_bytes = entries.iter().fold(0u64, |acc, e| {
        acc.saturating_add(e.expected_reclaimable_bytes)
    });
    let created_at_utc = chrono::Utc::now().to_rfc3339();
    let plan_sha256 =
        compute_plan_sha256_for_plan(&entries, PLAN_SCHEMA_VERSION, mode_hint, &created_at_utc);

    Ok(CleanupPlan {
        schema_version: PLAN_SCHEMA_VERSION,
        created_at_utc,
        mode_hint,
        total_expected_reclaimable_bytes,
        entries,
        plan_sha256,
    })
}

/// Atomically persist a cleanup plan JSON manifest to disk.
pub fn save_plan_to_file(plan: &CleanupPlan, out_path: &Path) -> Result<(), EngineError> {
    let bytes = serde_json::to_vec_pretty(plan)
        .map_err(|e| EngineError::ConfigError(format!("failed to serialize plan: {}", e)))?;
    atomic_write_file(out_path, &bytes)
}

/// Load a cleanup plan JSON file and verify its schema, bounds, and SHA-256 integrity hash.
pub fn load_and_verify_plan_file(plan_path: &Path) -> Result<CleanupPlan, EngineError> {
    let raw_str = plan_path.to_string_lossy().replace('/', "\\");
    if raw_str.starts_with(r"\\.\")
        || raw_str.starts_with(r"\\??\")
        || (raw_str.len() >= 10
            && raw_str.as_bytes()[..8].eq_ignore_ascii_case(br"\\?\unc\")
            && matches!(&raw_str.as_bytes()[8..10], br".\" | br"?\"))
    {
        return Err(EngineError::BlockedPath {
            path: plan_path.to_path_buf(),
            reason: "Win32 device namespace paths are forbidden for plan files".to_string(),
        });
    }
    if path_has_windows_reserved_device_name(plan_path) {
        return Err(EngineError::BlockedPath {
            path: plan_path.to_path_buf(),
            reason: "Windows reserved DOS device names are forbidden for plan files".to_string(),
        });
    }
    let meta = fs::symlink_metadata(plan_path).map_err(|e| {
        EngineError::IoError(format!(
            "failed to inspect plan '{}': {}",
            plan_path.display(),
            e
        ))
    })?;
    if meta_is_reparse(&meta) {
        return Err(EngineError::ReparseEscapeRejected {
            path: plan_path.to_path_buf(),
            detail: "plan file must not be a symlink or reparse point".to_string(),
        });
    }
    if !meta.is_file() {
        return Err(EngineError::ConfigError(format!(
            "plan path '{}' is not a regular file",
            plan_path.display()
        )));
    }
    if meta.len() > MAX_PLAN_FILE_BYTES {
        return Err(EngineError::ConfigError(format!(
            "plan file '{}' exceeds maximum allowed size of {} bytes",
            plan_path.display(),
            MAX_PLAN_FILE_BYTES
        )));
    }

    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(plan_path)
            .map_err(|e| {
                EngineError::IoError(format!(
                    "failed to open plan '{}': {}",
                    plan_path.display(),
                    e
                ))
            })?
    };
    #[cfg(not(windows))]
    let file = fs::File::open(plan_path).map_err(|e| {
        EngineError::IoError(format!(
            "failed to open plan '{}': {}",
            plan_path.display(),
            e
        ))
    })?;
    // Re-verify opened handle metadata (eliminates symlink-swap TOCTOU between metadata and open).
    let open_meta = file.metadata().map_err(|e| {
        EngineError::IoError(format!(
            "failed to inspect open plan handle '{}': {}",
            plan_path.display(),
            e
        ))
    })?;
    if meta_is_reparse(&open_meta) {
        return Err(EngineError::ReparseEscapeRejected {
            path: plan_path.to_path_buf(),
            detail: "plan file was swapped to a symlink or reparse point".to_string(),
        });
    }
    if !open_meta.is_file() {
        return Err(EngineError::ConfigError(format!(
            "plan path '{}' is not a regular file",
            plan_path.display()
        )));
    }
    let mut bytes = Vec::with_capacity(meta.len().min(MAX_PLAN_FILE_BYTES) as usize);
    file.take(MAX_PLAN_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| {
            EngineError::IoError(format!(
                "failed to read plan '{}': {}",
                plan_path.display(),
                e
            ))
        })?;
    if (bytes.len() as u64) > MAX_PLAN_FILE_BYTES {
        return Err(EngineError::ConfigError(format!(
            "plan file '{}' exceeds maximum allowed size of {} bytes",
            plan_path.display(),
            MAX_PLAN_FILE_BYTES
        )));
    }
    let plan: CleanupPlan = serde_json::from_slice(&bytes).map_err(|e| {
        EngineError::ConfigError(format!(
            "failed to parse plan '{}': {}",
            plan_path.display(),
            e
        ))
    })?;

    if plan.schema_version != PLAN_SCHEMA_VERSION {
        return Err(EngineError::ConfigError(format!(
            "unsupported cleanup plan schema_version {} (expected {})",
            plan.schema_version, PLAN_SCHEMA_VERSION
        )));
    }

    let actual = compute_plan_sha256_for_plan(
        &plan.entries,
        plan.schema_version,
        plan.mode_hint,
        &plan.created_at_utc,
    );
    if actual != plan.plan_sha256.to_ascii_lowercase() {
        return Err(EngineError::InvalidPlanHash {
            expected: plan.plan_sha256,
            actual,
        });
    }

    verify_plan_timestamp_not_expired(&plan.created_at_utc)?;

    let computed_total = plan.entries.iter().fold(0u64, |acc, e| {
        acc.saturating_add(e.expected_reclaimable_bytes)
    });
    if plan.total_expected_reclaimable_bytes != computed_total {
        return Err(EngineError::ConfigError(format!(
            "plan total_expected_reclaimable_bytes mismatch (header {}, entries sum {})",
            plan.total_expected_reclaimable_bytes, computed_total
        )));
    }

    Ok(plan)
}

/// Verify cryptographic plan hash, schema version, TTL expiry, blocklist safety, safety classes,
/// reparse flags, duplicate/overlap freedom, dry-run byte sum, and live `keep_list.json` pins
/// (including resolved canonical paths, protecting folders pinned *after* plan creation).
pub fn verify_plan_integrity(
    plan: &CleanupPlan,
    require_safe_stale_only: bool,
    data_dir: Option<&Path>,
) -> Result<(), EngineError> {
    if plan.schema_version != PLAN_SCHEMA_VERSION {
        return Err(EngineError::ConfigError(format!(
            "unsupported cleanup plan schema_version {} (expected {})",
            plan.schema_version, PLAN_SCHEMA_VERSION
        )));
    }

    let actual = compute_plan_sha256_for_plan(
        &plan.entries,
        plan.schema_version,
        plan.mode_hint,
        &plan.created_at_utc,
    );
    if actual != plan.plan_sha256.to_ascii_lowercase() {
        return Err(EngineError::InvalidPlanHash {
            expected: plan.plan_sha256.clone(),
            actual,
        });
    }

    verify_plan_timestamp_not_expired(&plan.created_at_utc)?;

    let keep_list = load_keep_list(data_dir);
    if let Some(ref warn) = keep_list.warning {
        return Err(EngineError::ConfigError(format!(
            "refusing cleanup while keep_list.json is unreadable or corrupt: {}",
            warn
        )));
    }
    let resolved_keep_list = ResolvedKeepList::from_keep_list(&keep_list);

    for entry in &plan.entries {
        validate_path_not_blocked(&entry.path)?;
        if dir_contains_git_root(&entry.path) {
            return Err(EngineError::BlockedPath {
                path: entry.path.clone(),
                reason: "target directory is a Git repository root containing `.git`".to_string(),
            });
        }

        if entry.is_reparse_point {
            return Err(EngineError::ReparseEscapeRejected {
                path: entry.path.clone(),
                detail: "plan entry is flagged as a reparse point".to_string(),
            });
        }

        match entry.safety {
            SafetyClass::LockedActive => {
                return Err(EngineError::LockedOrUnsafe {
                    path: entry.path.clone(),
                    safety: SafetyClass::LockedActive,
                    reason: "active/locked projects cannot be purged".to_string(),
                });
            }
            SafetyClass::PinnedKeep => {
                return Err(EngineError::LockedOrUnsafe {
                    path: entry.path.clone(),
                    safety: SafetyClass::PinnedKeep,
                    reason: "pinned keep-list entries cannot be purged".to_string(),
                });
            }
            SafetyClass::ReviewFirst if require_safe_stale_only => {
                return Err(EngineError::LockedOrUnsafe {
                    path: entry.path.clone(),
                    safety: SafetyClass::ReviewFirst,
                    reason: "ReviewFirst entry rejected when require_safe_stale_only is enabled"
                        .to_string(),
                });
            }
            SafetyClass::SafeStale if require_safe_stale_only => {
                let is_ollama_orphan_blob = entry.rule_id == "ai-ollama-models"
                    && entry
                        .path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("sha256-"))
                    && entry
                        .path
                        .parent()
                        .and_then(|p| p.file_name())
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.eq_ignore_ascii_case("blobs"));
                if matches!(
                    entry.rule_id.as_str(),
                    "ai-huggingface-model" | "ai-lm-studio-gguf"
                ) || (entry.rule_id == "ai-ollama-models" && !is_ollama_orphan_blob)
                {
                    return Err(EngineError::LockedOrUnsafe {
                        path: entry.path.clone(),
                        safety: SafetyClass::ReviewFirst,
                        reason: format!(
                            "downloaded AI model weight rule '{}' cannot be marked SafeStale when require_safe_stale_only is enabled",
                            entry.rule_id
                        ),
                    });
                }
            }
            _ => {}
        }

        check_entry_not_pinned(entry, &resolved_keep_list)?;
    }

    let entry_paths: Vec<&Path> = plan.entries.iter().map(|e| e.path.as_path()).collect();
    validate_no_duplicate_or_overlapping_paths(&entry_paths)?;

    let computed_total = plan.entries.iter().fold(0u64, |acc, e| {
        acc.saturating_add(e.expected_reclaimable_bytes)
    });
    if plan.total_expected_reclaimable_bytes != computed_total {
        return Err(EngineError::ConfigError(format!(
            "plan total_expected_reclaimable_bytes mismatch (header {}, entries sum {})",
            plan.total_expected_reclaimable_bytes, computed_total
        )));
    }

    Ok(())
}

/// Resolves `path` to its canonical target path on disk when accessible (without
/// following a reparse-point leaf), strips verbatim Windows `\\?\` prefixes, and
/// sanitizes all BiDi Trojan-Source and terminal/UI control characters for safe
/// display in dry-run previews and confirmation dialogs.
pub fn canonical_display_path(path: &Path) -> String {
    let resolved =
        crate::toctou_win32::resolve_final_target_path(path).unwrap_or_else(|_| path.to_path_buf());
    buildreap_core::sanitize_path_for_display(&resolved)
}

fn sanitize_markdown_cell(text: &str) -> String {
    buildreap_core::sanitize_for_display(text)
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('`', "'")
}

fn format_markdown_receipt(receipt: &CleanupReceipt) -> String {
    let mut md = String::new();
    md.push_str(&format!(
        "# BuildReap Cleanup Receipt `{}`\n\n",
        sanitize_markdown_cell(&receipt.receipt_id)
    ));
    md.push_str(&format!(
        "- **Executed (UTC):** {}\n",
        buildreap_core::sanitize_for_display(&receipt.executed_at_utc)
    ));
    md.push_str(&format!("- **Mode:** {:?}\n", receipt.mode));
    md.push_str(&format!(
        "- **Plan SHA-256:** `{}`\n",
        sanitize_markdown_cell(&receipt.plan_sha256)
    ));
    md.push_str(&format!(
        "- **Succeeded / Failed:** {} / {}\n",
        receipt.succeeded_count, receipt.failed_count
    ));
    md.push_str(&format!(
        "- **Expected Reclaimable Bytes:** {}\n",
        receipt.expected_reclaimable_bytes
    ));
    md.push_str(&format!(
        "- **Actual Drive Free Delta (Bytes):** {}\n",
        receipt.actual_drive_free_delta_bytes
    ));
    md.push_str(&format!("- **Duration (ms):** {}\n\n", receipt.duration_ms));

    if !receipt.drive_deltas.is_empty() {
        md.push_str("## Drive Space Deltas\n\n");
        md.push_str("| Volume | Free Before | Free After | Delta |\n");
        md.push_str("| --- | ---: | ---: | ---: |\n");
        for d in &receipt.drive_deltas {
            let root_disp =
                sanitize_markdown_cell(&buildreap_core::sanitize_path_for_display(&d.root));
            md.push_str(&format!(
                "| `{}` | {} | {} | {} |\n",
                root_disp, d.free_before, d.free_after, d.delta
            ));
        }
        md.push('\n');
    }

    md.push_str("## Entry Results\n\n");
    md.push_str("| Status | Path | Files Removed | Bytes Estimate | Message |\n");
    md.push_str("| --- | --- | ---: | ---: | --- |\n");
    for r in &receipt.results {
        let status = if r.succeeded {
            "OK"
        } else if r.skipped_or_rejected {
            "REJECTED"
        } else {
            "FAILED"
        };
        let path_cell = sanitize_markdown_cell(&buildreap_core::sanitize_path_for_display(&r.path));
        let msg = sanitize_markdown_cell(&r.message);
        md.push_str(&format!(
            "| {} | `{}` | {} | {} | {} |\n",
            status, path_cell, r.files_removed, r.bytes_reclaimed_estimate, msg
        ));
    }
    md
}

fn write_receipts(receipt: &mut CleanupReceipt, data_dir: Option<&Path>) {
    let base_dir = data_dir
        .map(PathBuf::from)
        .unwrap_or_else(portable_data_dir)
        .join("receipts");
    // Avoid overwriting an existing receipt written within the same UTC second.
    let base_id = receipt.receipt_id.clone();
    let mut chosen_id = base_id.clone();
    let mut json_path = base_dir.join(format!("{}.json", chosen_id));
    let mut md_path = base_dir.join(format!("{}.md", chosen_id));
    if fs::symlink_metadata(&json_path).is_ok() || fs::symlink_metadata(&md_path).is_ok() {
        for n in 1..=9999u32 {
            let cand_id = format!("{}-{}", base_id, n);
            let cand_json = base_dir.join(format!("{}.json", cand_id));
            let cand_md = base_dir.join(format!("{}.md", cand_id));
            if fs::symlink_metadata(&cand_json).is_err() && fs::symlink_metadata(&cand_md).is_err()
            {
                chosen_id = cand_id;
                json_path = cand_json;
                md_path = cand_md;
                break;
            }
        }
    }
    receipt.receipt_id = chosen_id;

    if let Ok(json_bytes) = serde_json::to_vec_pretty(receipt) {
        if atomic_write_file(&json_path, &json_bytes).is_ok() {
            receipt.json_receipt_path = Some(json_path);
        }
    }
    let md = format_markdown_receipt(receipt);
    if atomic_write_file(&md_path, md.as_bytes()).is_ok() {
        receipt.markdown_receipt_path = Some(md_path);
    }
}

/// Execute a verified cleanup plan using either Windows Recycle Bin or handle-verified FastPurge,
/// saving JSON + Markdown receipts in `<data_dir>/receipts/`.
pub fn execute_cleanup_plan<F: Fn(usize, usize, &Path) + Send + Sync>(
    plan: &CleanupPlan,
    mode: CleanupMode,
    require_safe_stale_only: bool,
    data_dir: Option<&Path>,
    on_progress: Option<&F>,
) -> Result<CleanupReceipt, EngineError> {
    if mode != plan.mode_hint {
        return Err(EngineError::ConfigError(format!(
            "cleanup mode mismatch: plan was signed for {:?} and cannot be executed as {:?} (mode escalation is forbidden; generate a fresh dry-run plan for {:?})",
            plan.mode_hint, mode, mode
        )));
    }

    if mode == CleanupMode::RecycleBin {
        if let Some(unc_entry) = plan.entries.iter().find(|e| is_unc_path(&e.path)) {
            return Err(EngineError::ConfigError(format!(
                "RecycleBin mode is not supported for UNC network path '{}' (Windows Shell silently permanently deletes UNC paths); retry with FastPurge / --purge explicitly",
                unc_entry.path.display()
            )));
        }
    }

    verify_plan_integrity(plan, require_safe_stale_only, data_dir)?;

    let plan_created_epoch = chrono::DateTime::parse_from_rfc3339(&plan.created_at_utc)
        .ok()
        .map(|dt| dt.timestamp());

    let start = Instant::now();
    let total = plan.entries.len();

    // Capture drive free space before execution per unique volume root
    let mut drive_before: BTreeMap<String, (PathBuf, u64)> = BTreeMap::new();
    for entry in &plan.entries {
        if let Some(root) = volume_root_for(&entry.path) {
            let key = normalize_for_comparison(&root);
            if let std::collections::btree_map::Entry::Vacant(vac) = drive_before.entry(key) {
                if let Some(free) = query_free_space(&root) {
                    vac.insert((root, free));
                }
            }
        }
    }

    let mut results = Vec::with_capacity(total);
    let mut succeeded_count = 0usize;
    let mut failed_count = 0usize;
    let mut expected_reclaimable_bytes = 0u64;

    for (idx, entry) in plan.entries.iter().enumerate() {
        if let Some(cb) = on_progress {
            cb(idx + 1, total, &entry.path);
        }

        expected_reclaimable_bytes =
            expected_reclaimable_bytes.saturating_add(entry.expected_reclaimable_bytes);

        // Live keep-list + canonical-path re-check right before deleting each entry
        let live_keep = load_keep_list(data_dir);
        if let Some(ref warn) = live_keep.warning {
            failed_count += 1;
            results.push(EntryResult {
                path: entry.path.clone(),
                succeeded: false,
                skipped_or_rejected: true,
                bytes_reclaimed_estimate: 0,
                files_removed: 0,
                message: format!(
                    "rejected before execution: keep_list.json is unreadable or corrupt ({})",
                    warn
                ),
            });
            continue;
        }
        let resolved_live_keep = ResolvedKeepList::from_keep_list(&live_keep);
        if let Err(pin_err) = check_entry_not_pinned(entry, &resolved_live_keep) {
            failed_count += 1;
            results.push(EntryResult {
                path: entry.path.clone(),
                succeeded: false,
                skipped_or_rejected: true,
                bytes_reclaimed_estimate: 0,
                files_removed: 0,
                message: format!("rejected before execution: {}", pin_err),
            });
            continue;
        }

        // Re-check Active-Project Shield right before deletion: lockfiles, active processes,
        // dirty Git state, and post-plan source edits.
        let ecosystem = buildreap_core::builtin_rules()
            .iter()
            .find(|r| r.id == entry.rule_id)
            .map(|r| r.ecosystem)
            .unwrap_or("");
        let proc_snapshot = buildreap_core::ActiveProcessSnapshot::capture();
        let active_lock = buildreap_core::probe_candidate_locks(&entry.path, ecosystem)
            .or_else(|| proc_snapshot.find_in_tree_lock(&entry.path, entry.project_root.as_deref()))
            .or_else(|| {
                if entry.rule_id == "ai-ollama-models" {
                    proc_snapshot.find_ollama_serving()
                } else {
                    None
                }
            });
        if let Some(lock_reason) = active_lock {
            failed_count += 1;
            results.push(EntryResult {
                path: entry.path.clone(),
                succeeded: false,
                skipped_or_rejected: true,
                bytes_reclaimed_estimate: 0,
                files_removed: 0,
                message: format!(
                    "rejected before execution: active build lock/process detected ({})",
                    lock_reason
                ),
            });
            continue;
        }
        if let Some(ref root) = entry.project_root {
            if require_safe_stale_only || entry.safety == SafetyClass::SafeStale {
                match buildreap_core::check_git_dirty_status(root) {
                    buildreap_core::GitRepoStatus::Dirty { detail, .. }
                    | buildreap_core::GitRepoStatus::Uncertain { detail, .. } => {
                        failed_count += 1;
                        results.push(EntryResult {
                            path: entry.path.clone(),
                            succeeded: false,
                            skipped_or_rejected: true,
                            bytes_reclaimed_estimate: 0,
                            files_removed: 0,
                            message: format!(
                                "rejected before execution: Git repository became dirty or uncertain ({})",
                                detail
                            ),
                        });
                        continue;
                    }
                    buildreap_core::GitRepoStatus::NotGitRepo
                    | buildreap_core::GitRepoStatus::Clean { .. } => {}
                }
            }
            if let Some(plan_ts) = plan_created_epoch {
                let (activity_secs, activity_src) =
                    buildreap_core::compute_project_activity_epoch_secs(root);
                if activity_secs > plan_ts {
                    failed_count += 1;
                    results.push(EntryResult {
                        path: entry.path.clone(),
                        succeeded: false,
                        skipped_or_rejected: true,
                        bytes_reclaimed_estimate: 0,
                        files_removed: 0,
                        message: format!(
                            "rejected before execution: project became active after plan creation via {}",
                            activity_src
                        ),
                    });
                    continue;
                }
            }
        }

        match mode {
            CleanupMode::FastPurge => {
                let outcome = fast_purge_entry(entry);
                if let Some(err) = outcome.error {
                    failed_count += 1;
                    let skipped_or_rejected = outcome.files_removed == 0
                        && outcome.stubs_unlinked == 0
                        && matches!(
                            err,
                            EngineError::BlockedPath { .. }
                                | EngineError::LockedOrUnsafe { .. }
                                | EngineError::ToctouMismatch { .. }
                                | EngineError::ReparseEscapeRejected { .. }
                        );
                    let message = if outcome.files_removed > 0 || outcome.stubs_unlinked > 0 {
                        format!(
                            "partial FastPurge (removed {} file(s), {} stub(s), {} bytes before error): {}",
                            outcome.files_removed, outcome.stubs_unlinked, outcome.bytes_removed, err
                        )
                    } else {
                        err.to_string()
                    };
                    results.push(EntryResult {
                        path: entry.path.clone(),
                        succeeded: false,
                        skipped_or_rejected,
                        bytes_reclaimed_estimate: outcome.bytes_removed,
                        files_removed: outcome.files_removed,
                        message,
                    });
                } else {
                    succeeded_count += 1;
                    let msg = if outcome.stubs_unlinked > 0 {
                        format!(
                            "FastPurge succeeded (unlinked {} reparse stub(s) safely without following)",
                            outcome.stubs_unlinked
                        )
                    } else {
                        "FastPurge succeeded".to_string()
                    };
                    results.push(EntryResult {
                        path: entry.path.clone(),
                        succeeded: true,
                        skipped_or_rejected: false,
                        bytes_reclaimed_estimate: entry.expected_reclaimable_bytes,
                        files_removed: outcome.files_removed,
                        message: msg,
                    });
                }
            }
            CleanupMode::RecycleBin => match recycle_bin_entry(entry) {
                Ok((files_removed, stubs_unlinked)) => {
                    succeeded_count += 1;
                    let msg = if stubs_unlinked > 0 {
                        format!(
                            "RecycleBin succeeded (unlinked {} reparse stub(s) safely without following)",
                            stubs_unlinked
                        )
                    } else {
                        "RecycleBin succeeded".to_string()
                    };
                    results.push(EntryResult {
                        path: entry.path.clone(),
                        succeeded: true,
                        skipped_or_rejected: false,
                        bytes_reclaimed_estimate: entry.expected_reclaimable_bytes,
                        files_removed,
                        message: msg,
                    });
                }
                Err(err) => {
                    failed_count += 1;
                    let skipped_or_rejected = matches!(
                        err,
                        EngineError::BlockedPath { .. }
                            | EngineError::LockedOrUnsafe { .. }
                            | EngineError::ToctouMismatch { .. }
                            | EngineError::ReparseEscapeRejected { .. }
                    );
                    results.push(EntryResult {
                        path: entry.path.clone(),
                        succeeded: false,
                        skipped_or_rejected,
                        bytes_reclaimed_estimate: 0,
                        files_removed: 0,
                        message: err.to_string(),
                    });
                }
            },
        }
    }

    // Measure drive free space deltas
    let mut drive_deltas = Vec::with_capacity(drive_before.len());
    let mut actual_drive_free_delta_bytes: i64 = 0;
    for (_, (root, free_before)) in drive_before {
        let free_after = query_free_space(&root).unwrap_or(free_before);
        let delta = free_after as i128 - free_before as i128;
        let delta_i64 = delta.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
        actual_drive_free_delta_bytes = actual_drive_free_delta_bytes.saturating_add(delta_i64);
        drive_deltas.push(DriveSpaceDelta {
            root,
            free_before,
            free_after,
            delta: delta_i64,
        });
    }

    let now = chrono::Utc::now();
    let short_hash: String = plan.plan_sha256.chars().take(8).collect();
    let receipt_id = format!("receipt-{}-{}", now.format("%Y%m%dT%H%M%SZ"), short_hash);

    let mut receipt = CleanupReceipt {
        receipt_id,
        executed_at_utc: now.to_rfc3339(),
        mode,
        plan_sha256: plan.plan_sha256.clone(),
        succeeded_count,
        failed_count,
        expected_reclaimable_bytes,
        actual_drive_free_delta_bytes,
        drive_deltas,
        duration_ms: start.elapsed().as_millis().min(u64::MAX as u128) as u64,
        results,
        json_receipt_path: None,
        markdown_receipt_path: None,
    };

    write_receipts(&mut receipt, data_dir);

    Ok(receipt)
}
