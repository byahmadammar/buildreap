pub mod model;

pub use model::*;

use std::path::{Path, PathBuf};

pub fn builtin_rules() -> &'static [RuleDescriptor] {
    &[]
}

pub fn default_scan_roots() -> Vec<PathBuf> {
    Vec::new()
}

pub fn default_ai_and_global_cache_roots() -> Vec<PathBuf> {
    Vec::new()
}

pub fn scan(opts: &ScanOptions) -> ScanReport {
    scan_with_progress::<fn(ScanProgress)>(opts, None)
}

pub fn scan_with_progress<F: Fn(ScanProgress) + Send + Sync>(
    opts: &ScanOptions,
    _on_progress: Option<&F>,
) -> ScanReport {
    ScanReport {
        scanned_roots: opts.roots.clone(),
        started_at_utc: chrono::Utc::now().to_rfc3339(),
        duration_ms: 0,
        dirs_visited: 0,
        total_logical_bytes: 0,
        total_physical_bytes: 0,
        total_reclaimable_bytes: 0,
        safe_stale_reclaimable_bytes: 0,
        items: Vec::new(),
        warnings: Vec::new(),
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;
    let b = bytes as f64;
    if b >= TIB {
        format!("{:.2} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.2} KiB", b / KIB)
    } else {
        format!("{} B", bytes)
    }
}

pub fn parse_age_duration(spec: &str) -> Result<u64, String> {
    humantime::parse_duration(spec.trim())
        .map(|d| d.as_secs())
        .map_err(|e| format!("invalid duration '{}': {}", spec, e))
}

pub fn query_drive_space(_path: &Path) -> Option<DriveSpaceInfo> {
    None
}
