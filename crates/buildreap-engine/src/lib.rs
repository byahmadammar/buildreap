use buildreap_core::{CandidateItem, SafetyClass};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupMode {
    RecycleBin,
    FastPurge,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanEntry {
    pub path: PathBuf,
    pub project_root: Option<PathBuf>,
    pub rule_id: String,
    pub anchor_proof: String,
    pub safety: SafetyClass,
    pub expected_reclaimable_bytes: u64,
    pub expected_logical_bytes: u64,
    pub file_count: u64,
    pub root_mtime_nanos: i128,
    pub root_file_id: Option<(u32, u32, u32)>,
    pub is_reparse_point: bool,
    pub rebuild_command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupPlan {
    pub schema_version: u32,
    pub created_at_utc: String,
    pub mode_hint: CleanupMode,
    pub total_expected_reclaimable_bytes: u64,
    pub entries: Vec<PlanEntry>,
    pub plan_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveSpaceDelta {
    pub root: PathBuf,
    pub free_before: u64,
    pub free_after: u64,
    pub delta: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntryResult {
    pub path: PathBuf,
    pub succeeded: bool,
    pub skipped_or_rejected: bool,
    pub bytes_reclaimed_estimate: u64,
    pub files_removed: u64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupReceipt {
    pub receipt_id: String,
    pub executed_at_utc: String,
    pub mode: CleanupMode,
    pub plan_sha256: String,
    pub succeeded_count: usize,
    pub failed_count: usize,
    pub expected_reclaimable_bytes: u64,
    pub actual_drive_free_delta_bytes: i64,
    pub drive_deltas: Vec<DriveSpaceDelta>,
    pub duration_ms: u64,
    pub results: Vec<EntryResult>,
    pub json_receipt_path: Option<PathBuf>,
    pub markdown_receipt_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeepEntry {
    pub path: PathBuf,
    pub added_at_utc: String,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeepList {
    pub version: u32,
    pub entries: Vec<KeepEntry>,
    pub warning: Option<String>,
}

#[derive(Debug, Clone)]
pub enum EngineError {
    BlockedPath {
        path: PathBuf,
        reason: String,
    },
    LockedOrUnsafe {
        path: PathBuf,
        safety: SafetyClass,
        reason: String,
    },
    ToctouMismatch {
        path: PathBuf,
        detail: String,
    },
    ReparseEscapeRejected {
        path: PathBuf,
        detail: String,
    },
    InvalidPlanHash {
        expected: String,
        actual: String,
    },
    IoError(String),
    ConfigError(String),
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EngineError::BlockedPath { path, reason } => {
                write!(f, "blocked path '{}': {}", path.display(), reason)
            }
            EngineError::LockedOrUnsafe {
                path,
                safety,
                reason,
            } => write!(
                f,
                "unsafe/locked path '{}' ({:?}): {}",
                path.display(),
                safety,
                reason
            ),
            EngineError::ToctouMismatch { path, detail } => {
                write!(f, "TOCTOU mismatch '{}': {}", path.display(), detail)
            }
            EngineError::ReparseEscapeRejected { path, detail } => {
                write!(
                    f,
                    "reparse escape rejected '{}': {}",
                    path.display(),
                    detail
                )
            }
            EngineError::InvalidPlanHash { expected, actual } => {
                write!(
                    f,
                    "invalid plan SHA-256 (expected {}, actual {})",
                    expected, actual
                )
            }
            EngineError::IoError(msg) => write!(f, "I/O error: {}", msg),
            EngineError::ConfigError(msg) => write!(f, "config error: {}", msg),
        }
    }
}

impl std::error::Error for EngineError {}

pub fn portable_data_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("BUILDREAP_DATA_DIR") {
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("data")))
        .unwrap_or_else(|| PathBuf::from("data"))
}

pub fn validate_path_not_blocked(_path: &Path) -> Result<(), EngineError> {
    Ok(())
}

pub fn is_path_pinned(_path: &Path, _keep_list: &KeepList) -> bool {
    false
}

pub fn load_keep_list(_data_dir: Option<&Path>) -> KeepList {
    KeepList {
        version: 1,
        entries: Vec::new(),
        warning: None,
    }
}

pub fn save_keep_list(_list: &KeepList, data_dir: Option<&Path>) -> Result<PathBuf, EngineError> {
    let dir = data_dir
        .map(PathBuf::from)
        .unwrap_or_else(portable_data_dir);
    Ok(dir.join("keep_list.json"))
}

pub fn add_keep_path(
    _path: &Path,
    _note: Option<String>,
    data_dir: Option<&Path>,
) -> Result<KeepList, EngineError> {
    Ok(load_keep_list(data_dir))
}

pub fn remove_keep_path(_path: &Path, data_dir: Option<&Path>) -> Result<KeepList, EngineError> {
    Ok(load_keep_list(data_dir))
}

pub fn build_dry_run_plan(
    _candidates: &[CandidateItem],
    mode_hint: CleanupMode,
    _allow_review_first: bool,
) -> Result<CleanupPlan, EngineError> {
    let entries = Vec::new();
    let plan_sha256 = compute_plan_sha256(&entries, 1);
    Ok(CleanupPlan {
        schema_version: 1,
        created_at_utc: chrono::Utc::now().to_rfc3339(),
        mode_hint,
        total_expected_reclaimable_bytes: 0,
        entries,
        plan_sha256,
    })
}

pub fn compute_plan_sha256(entries: &[PlanEntry], schema_version: u32) -> String {
    let mut hasher = Sha256::new();
    hasher.update(schema_version.to_le_bytes());
    if let Ok(json) = serde_json::to_vec(entries) {
        hasher.update(&json);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

pub fn save_plan_to_file(_plan: &CleanupPlan, _out_path: &Path) -> Result<(), EngineError> {
    Ok(())
}

pub fn load_and_verify_plan_file(_plan_path: &Path) -> Result<CleanupPlan, EngineError> {
    Err(EngineError::IoError("stub".to_string()))
}

pub fn verify_plan_integrity(
    _plan: &CleanupPlan,
    _require_safe_stale_only: bool,
    _data_dir: Option<&Path>,
) -> Result<(), EngineError> {
    Ok(())
}

pub fn execute_cleanup_plan<F: Fn(usize, usize, &Path) + Send + Sync>(
    plan: &CleanupPlan,
    mode: CleanupMode,
    _require_safe_stale_only: bool,
    _data_dir: Option<&Path>,
    _on_progress: Option<&F>,
) -> Result<CleanupReceipt, EngineError> {
    Ok(CleanupReceipt {
        receipt_id: "stub".to_string(),
        executed_at_utc: chrono::Utc::now().to_rfc3339(),
        mode,
        plan_sha256: plan.plan_sha256.clone(),
        succeeded_count: 0,
        failed_count: 0,
        expected_reclaimable_bytes: 0,
        actual_drive_free_delta_bytes: 0,
        drive_deltas: Vec::new(),
        duration_ms: 0,
        results: Vec::new(),
        json_receipt_path: None,
        markdown_receipt_path: None,
    })
}
