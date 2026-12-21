use crate::ai_bloat::{stable_item_id, try_match_ai_or_global_cache};
use crate::disk_usage::{is_reparse_point, measure_path};
use crate::model::{
    CandidateItem, DriveSpaceInfo, SafetyClass, ScanOptions, ScanProgress, ScanReport,
};
use crate::rules::match_project_rule;
use crate::shield::{
    classify_candidate, compute_last_active_epoch_secs, detect_rebuild_command,
    normalize_path_for_match, ActiveProcessSnapshot,
};
use rayon::prelude::*;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

struct ScanCounters {
    dirs_visited: AtomicU64,
    matches_found: AtomicU64,
    reclaimable_bytes: AtomicU64,
    seen_candidates: Mutex<HashSet<String>>,
    seen_visited_dirs: Mutex<HashSet<String>>,
    items: Mutex<Vec<CandidateItem>>,
    warnings: Mutex<Vec<String>>,
}

impl ScanCounters {
    fn new() -> Self {
        Self {
            dirs_visited: AtomicU64::new(0),
            matches_found: AtomicU64::new(0),
            reclaimable_bytes: AtomicU64::new(0),
            seen_candidates: Mutex::new(HashSet::new()),
            seen_visited_dirs: Mutex::new(HashSet::new()),
            items: Mutex::new(Vec::new()),
            warnings: Mutex::new(Vec::new()),
        }
    }

    fn record_candidate(&self, item: CandidateItem) -> Option<u64> {
        let key = normalize_path_for_match(&item.path);
        let mut seen = self
            .seen_candidates
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !seen.insert(key) {
            return None;
        }
        drop(seen);

        let reclaim = item.reclaimable_bytes;
        self.matches_found.fetch_add(1, Ordering::Relaxed);
        self.reclaimable_bytes.fetch_add(reclaim, Ordering::Relaxed);

        let mut items = self.items.lock().unwrap_or_else(|e| e.into_inner());
        items.push(item);
        Some(reclaim)
    }

    fn mark_dir_visited(&self, path: &Path) -> bool {
        let key = normalize_path_for_match(path);
        let mut seen = self
            .seen_visited_dirs
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        seen.insert(key)
    }

    fn push_warning(&self, msg: String) {
        let mut w = self.warnings.lock().unwrap_or_else(|e| e.into_inner());
        w.push(msg);
    }
}

pub fn run_scan<F: Fn(ScanProgress) + Send + Sync>(
    opts: &ScanOptions,
    on_progress: Option<&F>,
) -> ScanReport {
    let started_instant = Instant::now();
    let started_at_utc = chrono::Utc::now().to_rfc3339();
    let now_secs = chrono::Utc::now().timestamp();
    let max_depth = opts.max_depth.unwrap_or(usize::MAX);

    let counters = ScanCounters::new();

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

    let proc_snapshot = ActiveProcessSnapshot::capture();

    let mut valid_roots = Vec::new();
    for root in &opts.roots {
        if !root.exists() {
            counters.push_warning(format!("Scan root does not exist: {}", root.display()));
            continue;
        }
        if !root.is_dir() {
            counters.push_warning(format!("Scan root is not a directory: {}", root.display()));
            continue;
        }
        valid_roots.push(root.clone());
    }

    valid_roots.par_iter().for_each(|root| {
        scan_dir_recursive(
            root,
            0,
            max_depth,
            now_secs,
            &proc_snapshot,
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

#[allow(clippy::too_many_arguments)]
fn scan_dir_recursive<F: Fn(ScanProgress) + Send + Sync>(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    now_secs: i64,
    proc_snapshot: &ActiveProcessSnapshot,
    opts: &ScanOptions,
    counters: &ScanCounters,
    on_progress: Option<&F>,
) {
    if !counters.mark_dir_visited(dir) {
        return;
    }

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
    if depth > 0 && should_skip_dir_name(dir_name) {
        return;
    }

    // Never descend into symlinks or NTFS junctions when walking scan roots.
    if depth > 0 && is_reparse_point(dir) {
        // Still allow matching a reparse-root project artifact ONLY so it surfaces as ReviewFirst!
        if let Some((rule, proj_holder, proof)) = match_project_rule(dir, dir_name) {
            let proj_root = Some(proj_holder.0.as_path());
            let (last_active_epoch_secs, active_source) =
                compute_last_active_epoch_secs(proj_root, dir, 0);
            let age_secs = now_secs.saturating_sub(last_active_epoch_secs).max(0) as u64;
            if let Some((safety, safety_reason, active_lock_detail)) = classify_candidate(
                dir,
                proj_root,
                rule.category,
                rule.ecosystem,
                true,
                age_secs,
                &active_source,
                proc_snapshot,
                opts,
            ) {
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

    // 1. Check AI model caches / global package caches / stale agent caches.
    if let Some(maybe_item) =
        try_match_ai_or_global_cache(dir, dir_name, now_secs, proc_snapshot, opts)
    {
        if let Some(item) = maybe_item {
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

    // 2. Check project artifact rules (strict anchor + internal marker verification).
    if depth > 0 {
        if let Some((rule, proj_holder, proof)) = match_project_rule(dir, dir_name) {
            let usage = measure_path(dir);
            let proj_root = Some(proj_holder.0.as_path());
            let (last_active_epoch_secs, active_source) =
                compute_last_active_epoch_secs(proj_root, dir, usage.newest_mtime_secs);
            let age_secs = now_secs.saturating_sub(last_active_epoch_secs).max(0) as u64;

            if let Some((safety, safety_reason, active_lock_detail)) = classify_candidate(
                dir,
                proj_root,
                rule.category,
                rule.ecosystem,
                usage.is_reparse_root,
                age_secs,
                &active_source,
                proc_snapshot,
                opts,
            ) {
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

    if depth >= max_depth {
        return;
    }

    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };

    let mut subdirs = Vec::new();
    for entry in entries.flatten() {
        let child = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() || ft.is_symlink() {
            // Skip plain file symlinks quickly.
            if ft.is_dir() || is_dir_like_reparse(&child) {
                subdirs.push(child);
            }
        }
    }

    if subdirs.len() >= 2 && depth <= 3 {
        subdirs.par_iter().for_each(|sub| {
            scan_dir_recursive(
                sub,
                depth + 1,
                max_depth,
                now_secs,
                proc_snapshot,
                opts,
                counters,
                on_progress,
            );
        });
    } else {
        for sub in subdirs {
            scan_dir_recursive(
                &sub,
                depth + 1,
                max_depth,
                now_secs,
                proc_snapshot,
                opts,
                counters,
                on_progress,
            );
        }
    }
}

fn is_dir_like_reparse(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                let attrs = meta.file_attributes();
                (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0
                    && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            }
            Err(_) => false,
        }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

fn should_skip_dir_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        ".git"
            | "$recycle.bin"
            | "system volume information"
            | "windows"
            | "program files"
            | "program files (x86)"
            | "perflogs"
            | "recovery"
    )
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

/// Discover default AI model cache & global package cache roots dynamically via
/// environment variables (zero hardcoded usernames or literal user paths).
pub fn default_ai_and_global_cache_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from);
    let local_app = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let xdg_cache = std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from);

    // Explicit env overrides first.
    for var in [
        "HF_HOME",
        "OLLAMA_MODELS",
        "CARGO_HOME",
        "PIP_CACHE_DIR",
        "UV_CACHE_DIR",
        "NPM_CONFIG_CACHE",
    ] {
        if let Some(val) = std::env::var_os(var) {
            let p = PathBuf::from(val);
            if p.is_dir() {
                roots.push(p);
            }
        }
    }

    if let Some(ref h) = home {
        const HOME_CACHES: &[&str] = &[
            ".cache/huggingface",
            ".cache/torch",
            ".cache/whisper",
            ".cache/sentence_transformers",
            ".cache/claude-code",
            ".cache/uv",
            ".cache/pip",
            ".cache/yarn",
            ".cache/ms-playwright",
            ".ollama",
            ".lmstudio",
            ".cargo",
            ".nuget",
            ".gradle",
            ".npm",
        ];
        for rel in HOME_CACHES {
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
            "Yarn",
            "ms-playwright",
            "Ollama",
        ];
        for rel in LOCAL_CACHES {
            let p = la.join(rel);
            if p.is_dir() {
                roots.push(p);
            }
        }
    }

    if let Some(ref xdg) = xdg_cache {
        if xdg.is_dir() {
            roots.push(xdg.clone());
        }
    }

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
