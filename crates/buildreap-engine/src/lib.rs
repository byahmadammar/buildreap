mod blocklist;
mod keep_list;
mod plan;
mod toctou_win32;

use buildreap_core::SafetyClass;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::PathBuf;

pub use blocklist::validate_path_not_blocked;
pub use keep_list::{
    add_keep_path, is_path_pinned, load_keep_list, remove_keep_path, save_keep_list,
};
pub use plan::{
    build_dry_run_plan, compute_plan_sha256, execute_cleanup_plan, load_and_verify_plan_file,
    save_plan_to_file, verify_plan_integrity,
};
pub use toctou_win32::{
    capture_root_identity, query_free_space, verify_ancestor_chain_no_escape,
    verify_anchor_still_present,
};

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

#[cfg(test)]
mod tests {
    use super::*;
    use buildreap_core::{ArtifactCategory, CandidateItem};
    use std::fs;
    use std::path::Path;

    fn dummy_candidate(
        path: PathBuf,
        project_root: Option<PathBuf>,
        safety: SafetyClass,
    ) -> CandidateItem {
        CandidateItem {
            id: "test-id".to_string(),
            path,
            project_root,
            anchor_proof: "Cargo.toml".to_string(),
            rule_id: "rust-target".to_string(),
            ecosystem: "Rust".to_string(),
            label: "target".to_string(),
            category: ArtifactCategory::ProjectArtifact,
            safety,
            safety_reason: "test reason".to_string(),
            rebuild_command: "cargo build".to_string(),
            logical_bytes: 1024,
            physical_bytes: 1024,
            reclaimable_bytes: 1024,
            shared_hardlink_bytes: 0,
            file_count: 1,
            hardlinked_files: 0,
            last_active_epoch_secs: 0,
            age_days: 30,
            active_lock_detail: None,
            is_reparse_root: false,
        }
    }

    #[test]
    fn blocklist_rejects_roots_shallow_os_and_personal_dirs() {
        let blocked_paths = [
            "",
            r"C:\",
            r"C:/",
            r"\\?\C:\",
            r"C:\Windows",
            r"C:\Windows\System32",
            r"C:\Program Files\App\bin",
            r"C:\Program Files (x86)\App\cache",
            r"C:\ProgramData\Vendor\data",
            r"C:\$Recycle.Bin\S-1-5-21",
            r"C:\System Volume Information\meta",
            r"C:\PerfLogs\sub",
            r"C:\Recovery\OEM",
            r"C:\Boot\Fonts",
            r"C:\foo",
            r"C:\Users",
            r"C:\Users\example",
            r"C:\Users\example\Desktop",
            r"C:\Users\example\Documents",
            r"C:\Users\example\Downloads",
            r"C:\Users\example\Pictures",
            r"C:\Users\example\Videos",
            r"C:\Users\example\Music",
            r"C:\Users\example\OneDrive",
            r"C:\Users\example\AppData",
            r"C:\Users\example\AppData\Local",
            r"C:\Users\example\AppData\Roaming",
            r"C:\Users\example\AppData\Local\SomeApp",
            r"C:\Users\example\AppData\Local\Temp",
            r"C:\Users\example\AppData\Local\SomeApp\Settings",
            r"C:\Users\example\AppData\Roaming\SomeApp\Settings",
            r"C:\Users\example\AppData\LocalLow\SomeApp\Saves",
            r"C:\DevWorkspace\repo\.git.",
            r"C:\DevWorkspace\repo\Cargo.lock ",
            r"C:\DevWorkspace\repo\target:stream",
            r"C:\DevWorkspace\repo\target.",
            r"C:\DevWorkspace\repo\target ",
            r"C:\Users\example\.ssh\id_rsa",
            r"relative\target",
            r"C:relative\target",
            r"C:\proj\..\other\target",
            "C:\\proj\\tar\0get",
            r"\\.\PhysicalDrive0\part",
        ];

        for p in blocked_paths {
            assert!(
                validate_path_not_blocked(Path::new(p)).is_err(),
                "expected '{}' to be blocked",
                p
            );
        }
    }

    #[test]
    fn blocklist_rejects_git_source_files_and_lockfiles() {
        let blocked = [
            r"C:\DevWorkspace\repo\.git",
            r"C:\DevWorkspace\repo\.git\objects",
            r"C:\DevWorkspace\repo\.GIT\HEAD",
            r"C:\DevWorkspace\repo\src\main.rs",
            r"C:\DevWorkspace\repo\src\app.tsx",
            r"C:\DevWorkspace\repo\script.py",
            r"C:\DevWorkspace\repo\app.csproj",
            r"C:\DevWorkspace\repo\solution.sln",
            r"C:\DevWorkspace\repo\config.toml",
            r"C:\DevWorkspace\repo\README.md",
            r"C:\DevWorkspace\repo\Cargo.lock",
            r"C:\DevWorkspace\repo\package-lock.json",
            r"C:\DevWorkspace\repo\pnpm-lock.yaml",
            r"C:\DevWorkspace\repo\uv.lock",
            r"C:\DevWorkspace\repo\poetry.lock",
            r"C:\DevWorkspace\repo\yarn.lock",
            r"C:\DevWorkspace\repo\bun.lock",
            r"C:\DevWorkspace\repo\bun.lockb",
            r"C:\DevWorkspace\repo\go.sum",
            r"C:\DevWorkspace\repo\packages.lock.json",
        ];

        for p in blocked {
            assert!(
                validate_path_not_blocked(Path::new(p)).is_err(),
                "expected '{}' to be blocked",
                p
            );
        }
    }

    #[test]
    fn blocklist_allows_legitimate_build_artifacts_and_caches() {
        let allowed = [
            r"C:\DevWorkspace\my-rust-app\target",
            r"\\?\C:\DevWorkspace\my-rust-app\target",
            r"C:/DevWorkspace/my-web-app/node_modules",
            r"C:\DevWorkspace\hf_cache\models--org--model",
            r"C:\Users\example\AppData\Local\Temp\.tmp12345\proj\target",
            r"C:\Users\example\AppData\Local\uv\cache",
            r"C:\Users\example\AppData\Local\pip\Cache",
            r"C:\Users\example\AppData\Local\npm-cache\_cacache",
            r"C:\Users\example\AppData\Roaming\npm\node_modules",
            r"\\?\Unc\server\share\proj\target",
            r"C:\DevWorkspace\my-app\dist",
        ];

        for p in allowed {
            assert!(
                validate_path_not_blocked(Path::new(p)).is_ok(),
                "expected '{}' to be allowed, got {:?}",
                p,
                validate_path_not_blocked(Path::new(p))
            );
        }
    }

    #[test]
    fn plan_sha256_is_order_independent_and_detects_tampering() {
        let tmp = tempfile::tempdir().unwrap();
        let p1 = tmp.path().join("proj-a").join("target");
        let p2 = tmp.path().join("proj-b").join("target");
        fs::create_dir_all(&p1).unwrap();
        fs::create_dir_all(&p2).unwrap();

        let e1 = PlanEntry {
            path: p1.clone(),
            project_root: Some(tmp.path().join("proj-a")),
            rule_id: "rust-target".to_string(),
            anchor_proof: "Cargo.toml".to_string(),
            safety: SafetyClass::SafeStale,
            expected_reclaimable_bytes: 100,
            expected_logical_bytes: 100,
            file_count: 1,
            root_mtime_nanos: 12345,
            root_file_id: Some((1, 2, 3)),
            is_reparse_point: false,
            rebuild_command: "cargo build".to_string(),
        };
        let e2 = PlanEntry {
            path: p2.clone(),
            project_root: Some(tmp.path().join("proj-b")),
            ..e1.clone()
        };

        let h1 = compute_plan_sha256(&[e1.clone(), e2.clone()], 1);
        let h2 = compute_plan_sha256(&[e2, e1.clone()], 1);
        assert_eq!(h1, h2);

        let mut plan = CleanupPlan {
            schema_version: 1,
            created_at_utc: "2026-01-01T00:00:00Z".to_string(),
            mode_hint: CleanupMode::RecycleBin,
            total_expected_reclaimable_bytes: 100,
            entries: vec![e1],
            plan_sha256: compute_plan_sha256(&[], 1),
        };
        plan.plan_sha256 = compute_plan_sha256(&plan.entries, plan.schema_version);
        assert!(verify_plan_integrity(&plan, true, Some(tmp.path())).is_ok());

        // Single-character hash tamper must fail
        let mut chars: Vec<char> = plan.plan_sha256.chars().collect();
        chars[0] = if chars[0] == 'a' { 'b' } else { 'a' };
        plan.plan_sha256 = chars.into_iter().collect();
        assert!(matches!(
            verify_plan_integrity(&plan, true, Some(tmp.path())),
            Err(EngineError::InvalidPlanHash { .. })
        ));
    }

    #[test]
    fn plan_rejects_locked_pinned_review_first_and_post_plan_pins() {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let target = proj.join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(proj.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();

        let locked = dummy_candidate(
            target.clone(),
            Some(proj.clone()),
            SafetyClass::LockedActive,
        );
        assert!(matches!(
            build_dry_run_plan(&[locked], CleanupMode::FastPurge, true),
            Err(EngineError::LockedOrUnsafe {
                safety: SafetyClass::LockedActive,
                ..
            })
        ));

        let pinned = dummy_candidate(target.clone(), Some(proj.clone()), SafetyClass::PinnedKeep);
        assert!(matches!(
            build_dry_run_plan(&[pinned], CleanupMode::FastPurge, true),
            Err(EngineError::LockedOrUnsafe {
                safety: SafetyClass::PinnedKeep,
                ..
            })
        ));

        let review = dummy_candidate(target.clone(), Some(proj.clone()), SafetyClass::ReviewFirst);
        assert!(matches!(
            build_dry_run_plan(std::slice::from_ref(&review), CleanupMode::FastPurge, false),
            Err(EngineError::LockedOrUnsafe {
                safety: SafetyClass::ReviewFirst,
                ..
            })
        ));

        // Build allowed plan with review_first, then verify strict rejection when require_safe_stale_only=true
        let review_plan = build_dry_run_plan(&[review], CleanupMode::RecycleBin, true).unwrap();
        assert!(matches!(
            verify_plan_integrity(&review_plan, true, Some(tmp.path())),
            Err(EngineError::LockedOrUnsafe {
                safety: SafetyClass::ReviewFirst,
                ..
            })
        ));
        assert!(verify_plan_integrity(&review_plan, false, Some(tmp.path())).is_ok());

        // Pin project AFTER plan creation -> verify_plan_integrity must now reject!
        let safe = dummy_candidate(target, Some(proj.clone()), SafetyClass::SafeStale);
        let safe_plan = build_dry_run_plan(&[safe], CleanupMode::FastPurge, false).unwrap();
        add_keep_path(&proj, Some("keep project".to_string()), Some(tmp.path())).unwrap();
        assert!(matches!(
            verify_plan_integrity(&safe_plan, true, Some(tmp.path())),
            Err(EngineError::LockedOrUnsafe {
                safety: SafetyClass::PinnedKeep,
                ..
            })
        ));
    }

    #[test]
    fn keep_list_backs_up_corrupt_file_and_supports_prefix_pinning() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let keep_file = data_dir.join("keep_list.json");
        fs::write(&keep_file, "{ not valid json !!!").unwrap();

        let loaded = load_keep_list(Some(&data_dir));
        assert!(loaded.entries.is_empty());
        assert!(loaded.warning.is_some());

        let bak = data_dir.join("keep_list.json.corrupt.bak");
        assert!(bak.exists());
        assert_eq!(fs::read_to_string(&bak).unwrap(), "{ not valid json !!!");

        // Case-insensitive prefix pin check
        let proj = PathBuf::from(r"C:\DevWorkspace\MyApp");
        let list = add_keep_path(&proj, Some("prod".to_string()), Some(&data_dir)).unwrap();
        assert!(is_path_pinned(Path::new(r"c:\devworkspace\myapp"), &list));
        assert!(is_path_pinned(
            Path::new(r"C:\DevWorkspace\MyApp\target"),
            &list
        ));
        assert!(!is_path_pinned(
            Path::new(r"C:\DevWorkspace\MyApp2\target"),
            &list
        ));

        let removed = remove_keep_path(&proj, Some(&data_dir)).unwrap();
        assert!(!is_path_pinned(
            Path::new(r"C:\DevWorkspace\MyApp\target"),
            &removed
        ));
    }
}
