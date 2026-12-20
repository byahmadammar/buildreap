use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactCategory {
    ProjectArtifact,
    GlobalPackageCache,
    AiModelCache,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetyClass {
    SafeStale,
    ReviewFirst,
    PinnedKeep,
    LockedActive,
}

#[derive(Debug, Clone, Copy)]
pub struct RuleDescriptor {
    pub id: &'static str,
    pub ecosystem: &'static str,
    pub display_name: &'static str,
    pub category: ArtifactCategory,
    pub target_dir_names: &'static [&'static str],
    pub required_anchors: &'static [&'static str],
    pub internal_markers: &'static [&'static str],
    pub default_rebuild_hint: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateItem {
    pub id: String,
    pub path: PathBuf,
    pub project_root: Option<PathBuf>,
    pub anchor_proof: String,
    pub rule_id: String,
    pub ecosystem: String,
    pub label: String,
    pub category: ArtifactCategory,
    pub safety: SafetyClass,
    pub safety_reason: String,
    pub rebuild_command: String,
    pub logical_bytes: u64,
    pub physical_bytes: u64,
    pub reclaimable_bytes: u64,
    pub shared_hardlink_bytes: u64,
    pub file_count: u64,
    pub hardlinked_files: u64,
    pub last_active_epoch_secs: i64,
    pub age_days: u64,
    pub active_lock_detail: Option<String>,
    pub is_reparse_root: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanOptions {
    pub roots: Vec<PathBuf>,
    pub min_age_secs: u64,
    pub include_ai_caches: bool,
    pub include_global_caches: bool,
    pub include_recent_as_review: bool,
    pub pinned_keep_paths: Vec<PathBuf>,
    pub max_depth: Option<usize>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            roots: Vec::new(),
            min_age_secs: 14 * 86_400,
            include_ai_caches: true,
            include_global_caches: true,
            include_recent_as_review: true,
            pinned_keep_paths: Vec::new(),
            max_depth: Some(12),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgress {
    pub dirs_visited: u64,
    pub matches_found: u64,
    pub reclaimable_bytes_so_far: u64,
    pub current_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveSpaceInfo {
    pub root: PathBuf,
    pub total_bytes: u64,
    pub free_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub scanned_roots: Vec<PathBuf>,
    pub started_at_utc: String,
    pub duration_ms: u64,
    pub dirs_visited: u64,
    pub total_logical_bytes: u64,
    pub total_physical_bytes: u64,
    pub total_reclaimable_bytes: u64,
    pub safe_stale_reclaimable_bytes: u64,
    pub items: Vec<CandidateItem>,
    pub warnings: Vec<String>,
}
