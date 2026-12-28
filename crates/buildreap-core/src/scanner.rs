use crate::ai_bloat::{
    build_gguf_candidate_from_names, has_gguf_ext, stable_item_id, try_match_ai_or_global_cache,
    CacheEnvOverrides,
};
use crate::disk_usage::{measure_path, meta_is_reparse, win_fs_path};
use crate::model::{
    CandidateItem, DriveSpaceInfo, SafetyClass, ScanOptions, ScanProgress, ScanReport,
};
use crate::rules::{match_project_rule, match_project_rule_anchor_only};
use crate::shield::{
    check_git_dirty_status, classify_candidate_with_norm_pins, compute_project_activity_epoch_secs,
    detect_rebuild_command, merge_last_active_epoch_secs, normalize_path_for_match,
    path_starts_with_norm, resolve_enclosing_git_dirs, ActiveProcessSnapshot, GitRepoStatus,
};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

struct ScanCounters {
    dirs_visited: AtomicU64,
    matches_found: AtomicU64,
    reclaimable_bytes: AtomicU64,
    seen_candidates: Mutex<HashSet<String>>,
    project_activity_cache: Mutex<HashMap<String, (i64, String)>>,
    git_status_cache: Mutex<HashMap<String, GitRepoStatus>>,
    proc_snapshot: OnceLock<ActiveProcessSnapshot>,
    env_overrides: CacheEnvOverrides,
    pinned_keep_norm: Vec<String>,
    items: Mutex<Vec<CandidateItem>>,
    warnings: Mutex<Vec<String>>,
}

impl ScanCounters {
    fn new(pinned_keep_paths: &[PathBuf]) -> Self {
        let mut pinned_keep_norm = Vec::with_capacity(pinned_keep_paths.len() * 2);
        for p in pinned_keep_paths {
            let lex = normalize_path_for_match(p);
            if !lex.is_empty() && !pinned_keep_norm.contains(&lex) {
                pinned_keep_norm.push(lex.clone());
            }
            if let Ok(canon) = std::fs::canonicalize(win_fs_path(p)) {
                let canon_norm = normalize_path_for_match(&canon);
                if !canon_norm.is_empty() && !pinned_keep_norm.contains(&canon_norm) {
                    pinned_keep_norm.push(canon_norm);
                }
            }
        }
        Self {
            dirs_visited: AtomicU64::new(0),
            matches_found: AtomicU64::new(0),
            reclaimable_bytes: AtomicU64::new(0),
            seen_candidates: Mutex::new(HashSet::new()),
            project_activity_cache: Mutex::new(HashMap::new()),
            git_status_cache: Mutex::new(HashMap::new()),
            proc_snapshot: OnceLock::new(),
            env_overrides: CacheEnvOverrides::capture(),
            pinned_keep_norm,
            items: Mutex::new(Vec::new()),
            warnings: Mutex::new(Vec::new()),
        }
    }

    fn proc_snapshot(&self) -> &ActiveProcessSnapshot {
        self.proc_snapshot
            .get_or_init(ActiveProcessSnapshot::capture)
    }

    fn record_candidate(&self, item: CandidateItem) -> Option<u64> {
        let key = normalize_path_for_match(&item.path);
        // Also compute canonical dedup key for non-reparse items so ancestor-junction
        // or 8.3 short-name scan roots can never emit duplicate candidates.
        let canon_key = if !item.is_reparse_root {
            std::fs::canonicalize(win_fs_path(&item.path))
                .ok()
                .map(|c| normalize_path_for_match(&c))
                .filter(|c| c != &key)
        } else {
            None
        };

        let mut seen = self
            .seen_candidates
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if seen.contains(&key) || canon_key.as_ref().is_some_and(|ck| seen.contains(ck)) {
            return None;
        }
        seen.insert(key);
        if let Some(ck) = canon_key {
            seen.insert(ck);
        }
        drop(seen);

        let reclaim = item.reclaimable_bytes;
        self.matches_found.fetch_add(1, Ordering::Relaxed);
        self.reclaimable_bytes.fetch_add(reclaim, Ordering::Relaxed);

        let mut items = self.items.lock().unwrap_or_else(|e| e.into_inner());
        items.push(item);
        Some(reclaim)
    }

    fn cached_project_activity(&self, project_root: &Path) -> (i64, String) {
        let key = normalize_path_for_match(project_root);
        {
            let cache = self
                .project_activity_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(hit) = cache.get(&key) {
                return hit.clone();
            }
        }
        let computed = compute_project_activity_epoch_secs(project_root);
        let mut cache = self
            .project_activity_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cache.entry(key).or_insert_with(|| computed.clone()).clone()
    }

    fn cached_git_status(&self, project_root: &Path) -> GitRepoStatus {
        let key = match resolve_enclosing_git_dirs(project_root) {
            Ok(Some(resolved)) => normalize_path_for_match(&resolved.worktree_root),
            Ok(None) => return GitRepoStatus::NotGitRepo,
            Err(detail) => {
                return GitRepoStatus::Uncertain {
                    worktree_root: project_root.to_path_buf(),
                    detail,
                };
            }
        };
        {
            let cache = self
                .git_status_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(hit) = cache.get(&key) {
                return hit.clone();
            }
        }
        let computed = check_git_dirty_status(project_root);
        let mut cache = self
            .git_status_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cache.entry(key).or_insert_with(|| computed.clone()).clone()
    }

    fn push_warning(&self, msg: String) {
        let mut w = self.warnings.lock().unwrap_or_else(|e| e.into_inner());
        w.push(msg);
    }
}

fn path_has_protected_skip_segment(path: &Path) -> bool {
    path.components().any(|comp| {
        if let Component::Normal(seg) = comp {
            if let Some(s) = seg.to_str() {
                return should_skip_dir_name(s.trim_end_matches([' ', '.']));
            }
        }
        false
    })
}

pub fn run_scan<F: Fn(ScanProgress) + Send + Sync>(
    opts: &ScanOptions,
    on_progress: Option<&F>,
) -> ScanReport {
    let started_instant = Instant::now();
    let started_at_utc = chrono::Utc::now().to_rfc3339();
    let now_secs = chrono::Utc::now().timestamp();
    let max_depth = opts.max_depth.unwrap_or(usize::MAX);

    let counters = ScanCounters::new(&opts.pinned_keep_paths);

    if opts.roots.is_empty() {
        return ScanReport {
            scanned_roots: Vec::new(),
            started_at_utc,
            duration_ms: started_instant.elapsed().as_millis() as u64,
            dirs_visited: 0,
            total_logical_bytes: 0,
            total_physical_bytes: 0,
            total_reclaimable_bytes: 0,
            safe_stale_reclaimable_bytes: 0,
            items: Vec::new(),
            warnings: Vec::new(),
        };
    }

    let mut raw_valid_roots: Vec<(PathBuf, bool)> = Vec::new();
    for root in &opts.roots {
        let root_fs = win_fs_path(root);
        let sym_meta = match std::fs::symlink_metadata(&root_fs) {
            Ok(m) => m,
            Err(_) => {
                counters.push_warning(format!("Scan root does not exist: {}", root.display()));
                continue;
            }
        };
        let root_is_reparse = meta_is_reparse(&sym_meta);
        let target_meta = match std::fs::metadata(&root_fs) {
            Ok(m) => m,
            Err(_) => {
                counters.push_warning(format!(
                    "Scan root is a broken symlink/reparse point: {}",
                    root.display()
                ));
                continue;
            }
        };
        if !target_meta.is_dir() {
            counters.push_warning(format!("Scan root is not a directory: {}", root.display()));
            continue;
        }

        let canon_target = std::fs::canonicalize(&root_fs).ok();
        if path_has_protected_skip_segment(root)
            || canon_target
                .as_deref()
                .is_some_and(path_has_protected_skip_segment)
        {
            counters.push_warning(format!(
                "Scan root resolves into a protected OS or .git directory and was skipped: {}",
                root.display()
            ));
            continue;
        }

        if root_is_reparse {
            let dest_desc = canon_target
                .as_ref()
                .map(|c| c.display().to_string())
                .unwrap_or_else(|| "<unresolved>".to_string());
            counters.push_warning(format!(
                "Scan root '{}' is a symlink/reparse point resolving to '{}'; root itself excluded from direct deletion",
                root.display(),
                dest_desc
            ));
        }

        raw_valid_roots.push((root.clone(), root_is_reparse));
    }

    // Prune exact duplicates and nested descendant roots up front so the walk operates
    // over strictly disjoint directory trees without locking a global visited-dirs mutex.
    let valid_roots = prune_overlapping_roots(raw_valid_roots);

    valid_roots.par_iter().for_each(|(root, root_is_reparse)| {
        scan_dir_recursive(
            root,
            0,
            *root_is_reparse,
            max_depth,
            now_secs,
            opts,
            &counters,
            on_progress,
        );
    });

    let mut items = counters
        .items
        .into_inner()
        .unwrap_or_else(|e| e.into_inner());
    items.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| b.physical_bytes.cmp(&a.physical_bytes))
            .then_with(|| a.path.cmp(&b.path))
    });

    let mut total_logical_bytes = 0u64;
    let mut total_physical_bytes = 0u64;
    let mut total_reclaimable_bytes = 0u64;
    let mut safe_stale_reclaimable_bytes = 0u64;

    for item in &items {
        total_logical_bytes = total_logical_bytes.saturating_add(item.logical_bytes);
        total_physical_bytes = total_physical_bytes.saturating_add(item.physical_bytes);
        total_reclaimable_bytes = total_reclaimable_bytes.saturating_add(item.reclaimable_bytes);
        if item.safety == SafetyClass::SafeStale {
            safe_stale_reclaimable_bytes =
                safe_stale_reclaimable_bytes.saturating_add(item.reclaimable_bytes);
        }
    }

    let warnings = counters
        .warnings
        .into_inner()
        .unwrap_or_else(|e| e.into_inner());

    ScanReport {
        scanned_roots: opts.roots.clone(),
        started_at_utc,
        duration_ms: started_instant.elapsed().as_millis() as u64,
        dirs_visited: counters.dirs_visited.load(Ordering::Relaxed),
        total_logical_bytes,
        total_physical_bytes,
        total_reclaimable_bytes,
        safe_stale_reclaimable_bytes,
        items,
        warnings,
    }
}

fn prune_overlapping_roots(roots: Vec<(PathBuf, bool)>) -> Vec<(PathBuf, bool)> {
    let mut entries: Vec<(PathBuf, bool, String, String)> = roots
        .into_iter()
        .map(|(p, is_rep)| {
            let lex = normalize_path_for_match(&p);
            let canon = std::fs::canonicalize(win_fs_path(&p))
                .map(|c| normalize_path_for_match(&c))
                .unwrap_or_else(|_| lex.clone());
            (p, is_rep, lex, canon)
        })
        .collect();
    // Sort shortest CANONICAL paths first (then non-reparse before reparse, then lexical) so
    // canonical ancestors are always kept even when a descendant is supplied via a shorter alias.
    entries.sort_by(|a, b| {
        a.3.len()
            .cmp(&b.3.len())
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.len().cmp(&b.2.len()))
            .then_with(|| a.3.cmp(&b.3))
            .then_with(|| a.2.cmp(&b.2))
    });

    let mut kept_lex: Vec<String> = Vec::new();
    let mut kept_canon: Vec<String> = Vec::new();
    let mut out: Vec<(PathBuf, bool)> = Vec::new();

    for (path, is_rep, lex, canon) in entries {
        if kept_lex.iter().any(|k| path_starts_with_norm(&lex, k))
            || kept_canon.iter().any(|k| path_starts_with_norm(&canon, k))
        {
            continue;
        }
        kept_lex.push(lex);
        kept_canon.push(canon);
        out.push((path, is_rep));
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn scan_dir_recursive<F: Fn(ScanProgress) + Send + Sync>(
    dir: &Path,
    depth: usize,
    dir_is_reparse: bool,
    max_depth: usize,
    now_secs: i64,
    opts: &ScanOptions,
    counters: &ScanCounters,
    on_progress: Option<&F>,
) {
    let visited = counters.dirs_visited.fetch_add(1, Ordering::Relaxed) + 1;
    if let Some(cb) = on_progress {
        if visited == 1 || visited.is_multiple_of(24) {
            cb(ScanProgress {
                dirs_visited: visited,
                matches_found: counters.matches_found.load(Ordering::Relaxed),
                reclaimable_bytes_so_far: counters.reclaimable_bytes.load(Ordering::Relaxed),
                current_path: dir.to_string_lossy().into_owned(),
            });
        }
    }

    let dir_name = dir.file_name().and_then(|n| n.to_str()).unwrap_or("");

    // Skip OS system roots & `.git` internals (never recurse inside them).
    if should_skip_dir_name(dir_name) {
        return;
    }

    // Never descend into symlinks or NTFS junctions discovered during traversal (`depth > 0`).
    if depth > 0 && dir_is_reparse {
        // Match using ONLY dir_name + sibling anchor (NEVER traverse inside the reparse point!)
        // so reparse-root project artifacts still surface as non-deletable ReviewFirst warnings.
        if let Some((rule, proj_holder, proof)) = match_project_rule_anchor_only(dir, dir_name) {
            let proj_root = Some(proj_holder.0.as_path());
            let proj_act = counters.cached_project_activity(&proj_holder.0);
            let git_status = counters.cached_git_status(&proj_holder.0);
            let (last_active_epoch_secs, active_source) =
                merge_last_active_epoch_secs(Some(&proj_act), dir, 0);
            let age_secs = now_secs.saturating_sub(last_active_epoch_secs).max(0) as u64;
            if let Some((safety, safety_reason, active_lock_detail)) =
                classify_candidate_with_norm_pins(
                    dir,
                    proj_root,
                    rule.category,
                    rule.ecosystem,
                    true,
                    age_secs,
                    &active_source,
                    Some(&git_status),
                    counters.proc_snapshot(),
                    &counters.pinned_keep_norm,
                    opts,
                )
            {
                let item = CandidateItem {
                    id: stable_item_id(rule.id, dir),
                    path: dir.to_path_buf(),
                    project_root: Some(proj_holder.0.clone()),
                    anchor_proof: proof,
                    rule_id: rule.id.to_string(),
                    ecosystem: rule.ecosystem.to_string(),
                    label: format_project_label(dir, proj_root, rule.display_name),
                    category: rule.category,
                    safety,
                    safety_reason,
                    rebuild_command: detect_rebuild_command(rule, proj_root, dir),
                    logical_bytes: 0,
                    physical_bytes: 0,
                    reclaimable_bytes: 0,
                    shared_hardlink_bytes: 0,
                    file_count: 0,
                    hardlinked_files: 0,
                    last_active_epoch_secs,
                    age_days: age_secs / 86_400,
                    active_lock_detail,
                    is_reparse_root: true,
                };
                counters.record_candidate(item);
            }
        }
        return;
    }

    // 1. Check fast name-based AI model caches / global package caches / stale agent caches
    //    (skip direct root match when `dir_is_reparse` at depth 0 so a symlinked scan root itself
    //    can never be emitted as a deletable cache target).
    if !dir_is_reparse {
        if let Some(matched_items) = try_match_ai_or_global_cache(
            dir,
            dir_name,
            now_secs,
            &counters.proc_snapshot,
            &counters.pinned_keep_norm,
            &counters.env_overrides,
            opts,
        ) {
            for item in matched_items {
                let path_str = item.path.to_string_lossy().into_owned();
                if counters.record_candidate(item).is_some() {
                    if let Some(cb) = on_progress {
                        cb(ScanProgress {
                            dirs_visited: counters.dirs_visited.load(Ordering::Relaxed),
                            matches_found: counters.matches_found.load(Ordering::Relaxed),
                            reclaimable_bytes_so_far: counters
                                .reclaimable_bytes
                                .load(Ordering::Relaxed),
                            current_path: path_str,
                        });
                    }
                }
            }
            // Never recurse inside a recognized AI/global cache directory.
            return;
        }
    }

    // 2. Check project artifact rules (strict anchor + internal marker verification, O(1) pre-filter).
    if depth > 0 {
        if let Some((rule, proj_holder, proof)) = match_project_rule(dir, dir_name) {
            let usage = measure_path(dir);
            let proj_root = Some(proj_holder.0.as_path());
            let proj_act = counters.cached_project_activity(&proj_holder.0);
            let git_status = counters.cached_git_status(&proj_holder.0);
            let (last_active_epoch_secs, active_source) =
                merge_last_active_epoch_secs(Some(&proj_act), dir, usage.newest_mtime_secs);
            let age_secs = now_secs.saturating_sub(last_active_epoch_secs).max(0) as u64;

            if let Some((safety, safety_reason, active_lock_detail)) =
                classify_candidate_with_norm_pins(
                    dir,
                    proj_root,
                    rule.category,
                    rule.ecosystem,
                    usage.is_reparse_root,
                    age_secs,
                    &active_source,
                    Some(&git_status),
                    counters.proc_snapshot(),
                    &counters.pinned_keep_norm,
                    opts,
                )
            {
                let path_str = dir.to_string_lossy().into_owned();
                let item = CandidateItem {
                    id: stable_item_id(rule.id, dir),
                    path: dir.to_path_buf(),
                    project_root: Some(proj_holder.0.clone()),
                    anchor_proof: proof,
                    rule_id: rule.id.to_string(),
                    ecosystem: rule.ecosystem.to_string(),
                    label: format_project_label(dir, proj_root, rule.display_name),
                    category: rule.category,
                    safety,
                    safety_reason,
                    rebuild_command: detect_rebuild_command(rule, proj_root, dir),
                    logical_bytes: usage.logical_bytes,
                    physical_bytes: usage.physical_bytes,
                    reclaimable_bytes: usage.reclaimable_bytes,
                    shared_hardlink_bytes: usage.shared_hardlink_bytes,
                    file_count: usage.file_count,
                    hardlinked_files: usage.hardlinked_files,
                    last_active_epoch_secs,
                    age_days: age_secs / 86_400,
                    active_lock_detail,
                    is_reparse_root: usage.is_reparse_root,
                };
                if counters.record_candidate(item).is_some() {
                    if let Some(cb) = on_progress {
                        cb(ScanProgress {
                            dirs_visited: counters.dirs_visited.load(Ordering::Relaxed),
                            matches_found: counters.matches_found.load(Ordering::Relaxed),
                            reclaimable_bytes_so_far: counters
                                .reclaimable_bytes
                                .load(Ordering::Relaxed),
                            current_path: path_str,
                        });
                    }
                }
            }
            // Never recurse inside a matched artifact directory (prevents double-counting).
            return;
        }
    }

    if depth >= max_depth && !opts.include_ai_caches {
        return;
    }

    // 3. Single `read_dir` pass collecting both subdirectories AND direct `.gguf` files.
    let entries = match std::fs::read_dir(win_fs_path(dir)) {
        Ok(e) => e,
        Err(_) => return,
    };

    let collect_subdirs = depth < max_depth;
    let check_gguf = opts.include_ai_caches && !dir_is_reparse;
    let mut subdirs: Vec<(PathBuf, bool)> = Vec::new();
    let mut direct_gguf_files = Vec::new();
    let mut has_git_or_project_manifest = false;

    for entry in entries.flatten() {
        let fname = entry.file_name();
        let name_str = fname.to_string_lossy();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if name_str.eq_ignore_ascii_case(".git") {
            has_git_or_project_manifest = true;
        }
        let is_reparse = meta_is_reparse(&meta);
        if is_reparse {
            if collect_subdirs && is_dir_like_reparse_meta(&meta) {
                subdirs.push((dir.join(&fname), true));
            }
            continue;
        }
        if meta.is_dir() {
            if collect_subdirs {
                subdirs.push((dir.join(&fname), false));
            }
        } else if check_gguf && meta.is_file() {
            if !has_git_or_project_manifest && is_project_root_manifest_file(&name_str) {
                has_git_or_project_manifest = true;
            }
            if has_gguf_ext(&name_str) {
                direct_gguf_files.push(name_str.into_owned());
            }
        }
    }

    // If direct `.gguf` files exist in a dedicated model directory (NEVER a Git repository
    // or developer project root containing manifests!), emit as LM Studio / Local GGUF and stop.
    if !direct_gguf_files.is_empty() && !has_git_or_project_manifest {
        if let Some(item) = build_gguf_candidate_from_names(
            dir,
            dir_name,
            direct_gguf_files,
            now_secs,
            counters.proc_snapshot(),
            &counters.pinned_keep_norm,
            &counters.env_overrides,
            opts,
        ) {
            let path_str = item.path.to_string_lossy().into_owned();
            if counters.record_candidate(item).is_some() {
                if let Some(cb) = on_progress {
                    cb(ScanProgress {
                        dirs_visited: counters.dirs_visited.load(Ordering::Relaxed),
                        matches_found: counters.matches_found.load(Ordering::Relaxed),
                        reclaimable_bytes_so_far: counters
                            .reclaimable_bytes
                            .load(Ordering::Relaxed),
                        current_path: path_str,
                    });
                }
            }
        }
        return;
    }

    if !collect_subdirs || subdirs.is_empty() {
        return;
    }

    if subdirs.len() >= 2 && depth <= 4 {
        subdirs.par_iter().for_each(|(sub, is_rep)| {
            scan_dir_recursive(
                sub,
                depth + 1,
                *is_rep,
                max_depth,
                now_secs,
                opts,
                counters,
                on_progress,
            );
        });
    } else {
        for (sub, is_rep) in subdirs {
            scan_dir_recursive(
                &sub,
                depth + 1,
                is_rep,
                max_depth,
                now_secs,
                opts,
                counters,
                on_progress,
            );
        }
    }
}

fn is_dir_like_reparse_meta(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        let attrs = meta.file_attributes();
        (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn ends_with_ignore_ascii_case(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.as_bytes()[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

pub(crate) fn is_project_root_manifest_file(name: &str) -> bool {
    const EXACT_MANIFESTS: &[&str] = &[
        "cargo.toml",
        "package.json",
        "pyproject.toml",
        "go.mod",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "cmakelists.txt",
        "composer.json",
        "gemfile",
        "mix.exs",
        "build.zig",
        "pubspec.yaml",
        "project.godot",
    ];
    EXACT_MANIFESTS.iter().any(|m| name.eq_ignore_ascii_case(m))
        || ends_with_ignore_ascii_case(name, ".sln")
        || ends_with_ignore_ascii_case(name, ".csproj")
        || ends_with_ignore_ascii_case(name, ".fsproj")
        || ends_with_ignore_ascii_case(name, ".vbproj")
        || ends_with_ignore_ascii_case(name, ".uproject")
}

fn should_skip_dir_name(name: &str) -> bool {
    const SKIP_DIRS: &[&str] = &[
        ".git",
        "$recycle.bin",
        "system volume information",
        "windows",
        "program files",
        "program files (x86)",
        "perflogs",
        "recovery",
    ];
    SKIP_DIRS.iter().any(|d| name.eq_ignore_ascii_case(d))
}

fn format_project_label(dir: &Path, project_root: Option<&Path>, fallback: &str) -> String {
    let dir_name = dir.file_name().and_then(|n| n.to_str()).unwrap_or(fallback);
    if let Some(root) = project_root {
        if let Some(proj_name) = root.file_name().and_then(|n| n.to_str()) {
            return format!("{}/{}", proj_name, dir_name);
        }
    }
    fallback.to_string()
}

/// Discover default developer workspace roots dynamically via environment variables
/// (zero hardcoded usernames or literal user paths).
pub fn default_scan_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from);

    if let Some(ref h) = home {
        const CANDIDATES: &[&str] = &[
            "source/repos",
            "source",
            "Projects",
            "projects",
            "Developer",
            "dev",
            "code",
            "repos",
            "workspace",
            "Documents/GitHub",
        ];
        for rel in CANDIDATES {
            let p = h.join(rel);
            if p.is_dir() {
                roots.push(p);
            }
        }
    }

    dedup_paths(roots)
}

/// Discover default local AI model & agent cache roots dynamically via environment variables.
pub fn default_ai_cache_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from);
    let local_app = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);

    for var in [
        "HF_HOME",
        "HF_HUB_CACHE",
        "HUGGINGFACE_HUB_CACHE",
        "OLLAMA_MODELS",
    ] {
        if let Some(val) = std::env::var_os(var) {
            let p = PathBuf::from(val);
            if p.is_dir() {
                roots.push(p);
            }
        }
    }

    if let Some(ref h) = home {
        const HOME_AI_CACHES: &[&str] = &[
            ".cache/huggingface",
            ".cache/torch",
            ".cache/whisper",
            ".cache/sentence_transformers",
            ".cache/lm-studio",
            ".cache/claude-code",
            ".ollama",
            ".lmstudio",
        ];
        for rel in HOME_AI_CACHES {
            let p = h.join(rel);
            if p.is_dir() {
                roots.push(p);
            }
        }
    }

    if let Some(ref la) = local_app {
        let ollama = la.join("Ollama");
        if ollama.is_dir() {
            roots.push(ollama);
        }
    }

    dedup_paths(roots)
}

/// Discover default global package manager & build cache roots dynamically via environment variables.
pub fn default_global_cache_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from);
    let local_app = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let roaming_app = std::env::var_os("APPDATA").map(PathBuf::from);
    let xdg_cache = std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from);

    for var in [
        "CARGO_HOME",
        "PIP_CACHE_DIR",
        "UV_CACHE_DIR",
        "NPM_CONFIG_CACHE",
        "PNPM_STORE_DIR",
        "YARN_CACHE_FOLDER",
        "NUGET_PACKAGES",
        "GOCACHE",
    ] {
        if let Some(val) = std::env::var_os(var) {
            let p = PathBuf::from(val);
            if p.is_dir() {
                roots.push(p);
            }
        }
    }

    if let Some(ref h) = home {
        const HOME_GLOBAL_CACHES: &[&str] = &[
            ".cache/uv",
            ".cache/pip",
            ".cache/yarn",
            ".cache/ms-playwright",
            ".cargo",
            ".nuget",
            ".gradle",
            ".npm",
            ".pnpm-store",
            ".bun/install/cache",
        ];
        for rel in HOME_GLOBAL_CACHES {
            let p = h.join(rel);
            if p.is_dir() {
                roots.push(p);
            }
        }
    }

    if let Some(ref la) = local_app {
        const LOCAL_CACHES: &[&str] = &[
            "uv",
            "pip",
            "npm-cache",
            "pnpm",
            "pnpm-store",
            "Yarn",
            "NuGet",
            "ms-playwright",
            "go-build",
        ];
        for rel in LOCAL_CACHES {
            let p = la.join(rel);
            if p.is_dir() {
                roots.push(p);
            }
        }
    }

    if let Some(ref ra) = roaming_app {
        let npm_cache = ra.join("npm-cache");
        if npm_cache.is_dir() {
            roots.push(npm_cache);
        }
    }

    if let Some(ref xdg) = xdg_cache {
        if xdg.is_dir() {
            roots.push(xdg.clone());
        }
    }

    dedup_paths(roots)
}

/// Discover default AI model cache & global package cache roots dynamically via
/// environment variables (zero hardcoded usernames or literal user paths).
pub fn default_ai_and_global_cache_roots() -> Vec<PathBuf> {
    let mut roots = default_ai_cache_roots();
    roots.extend(default_global_cache_roots());
    dedup_paths(roots)
}

fn dedup_paths(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for p in paths {
        let key = normalize_path_for_match(&p);
        if seen.insert(key) {
            out.push(p);
        }
    }
    out
}

pub fn query_drive_space(path: &Path) -> Option<DriveSpaceInfo> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

        let root = extract_volume_root(path);
        let probe = if root.exists() {
            root.clone()
        } else {
            let mut cur = path;
            while !cur.exists() {
                cur = cur.parent()?;
            }
            cur.to_path_buf()
        };

        let wide: Vec<u16> = probe
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut free_available: u64 = 0;
        let mut total_bytes: u64 = 0;
        let mut total_free: u64 = 0;
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut free_available,
                &mut total_bytes,
                &mut total_free,
            )
        };
        if ok == 0 {
            return None;
        }
        Some(DriveSpaceInfo {
            root,
            total_bytes,
            free_bytes: free_available,
        })
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

#[cfg(windows)]
fn extract_volume_root(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    let bytes = stripped.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        let drive = (bytes[0] as char).to_ascii_uppercase();
        return PathBuf::from(format!(r"{}:\", drive));
    }
    path.to_path_buf()
}
