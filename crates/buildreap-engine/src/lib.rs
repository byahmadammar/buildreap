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
    ResolvedKeepList,
};
pub use plan::{
    build_dry_run_plan, canonical_display_path, compute_plan_sha256, compute_plan_sha256_for_mode,
    compute_plan_sha256_for_plan, execute_cleanup_plan, load_and_verify_plan_file,
    save_plan_to_file, verify_plan_integrity, DEFAULT_PLAN_TTL_SECS,
};
pub use toctou_win32::{
    capture_root_identity, query_free_space, resolve_final_target_path,
    verify_ancestor_chain_no_escape, verify_anchor_still_present, PurgeOutcome,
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

        let now_rfc3339 = chrono::Utc::now().to_rfc3339();
        let mut plan = CleanupPlan {
            schema_version: 1,
            created_at_utc: now_rfc3339.clone(),
            mode_hint: CleanupMode::RecycleBin,
            total_expected_reclaimable_bytes: 100,
            entries: vec![e1],
            plan_sha256: compute_plan_sha256(&[], 1),
        };
        plan.plan_sha256 = compute_plan_sha256_for_plan(
            &plan.entries,
            plan.schema_version,
            plan.mode_hint,
            &plan.created_at_utc,
        );
        assert!(verify_plan_integrity(&plan, true, Some(tmp.path())).is_ok());

        // Tampering created_at_utc without re-signing must fail InvalidPlanHash!
        let mut bad_ts = plan.clone();
        bad_ts.created_at_utc = "2099-01-01T00:00:00Z".to_string();
        assert!(matches!(
            verify_plan_integrity(&bad_ts, true, Some(tmp.path())),
            Err(EngineError::InvalidPlanHash { .. })
        ));

        // Even a validly re-signed expired plan (>24h old) must fail ConfigError!
        let mut expired = plan.clone();
        expired.created_at_utc = (chrono::Utc::now()
            - chrono::Duration::seconds(DEFAULT_PLAN_TTL_SECS + 60))
        .to_rfc3339();
        expired.plan_sha256 = compute_plan_sha256_for_plan(
            &expired.entries,
            expired.schema_version,
            expired.mode_hint,
            &expired.created_at_utc,
        );
        assert!(matches!(
            verify_plan_integrity(&expired, true, Some(tmp.path())),
            Err(EngineError::ConfigError(_))
        ));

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

        // Corrupt keep_list.json must not be overwritten by pin mutations.
        let proj = PathBuf::from(r"C:\DevWorkspace\MyApp");
        assert!(matches!(
            add_keep_path(&proj, Some("prod".to_string()), Some(&data_dir)),
            Err(EngineError::ConfigError(_))
        ));
        fs::remove_file(&keep_file).unwrap();

        // Case-insensitive prefix pin check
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

    #[test]
    fn blocklist_rejects_admin_shares_83_names_tool_roots_and_secrets() {
        let blocked = [
            r"\\server\ADMIN$\System32\drivers",
            r"\\127.0.0.1\admin$\Temp\cache",
            r"\\server\IPC$\pipe\foo",
            r"\\server\PRINT$\spool\drivers",
            r"\\server\C$\work\target",
            r"\\127.0.0.1\d$\proj\node_modules",
            r"C:\DevWorkspace\proj\*",
            r"C:\DevWorkspace\proj\tar?et",
            r"C:\DevWorkspace\proj\bad|name",
            r"C:\PROGRA~1\App\bin",
            r"C:\PROGRA~2\App\cache",
            r"C:\PROGRA~3\Vendor\data",
            r"C:\Users\example\.cargo",
            r"C:\Users\example\.rustup",
            r"C:\Users\example\.vscode",
            r"C:\Users\example\.claude",
            r"C:\Users\example\.cursor",
            r"C:\Users\example\.codex",
            r"C:\Users\example\.gemini",
            r"C:\Users\example\.ollama",
            r"C:\Users\example\.lmstudio",
            r"C:\Users\example\.nuget",
            r"C:\Users\example\.gradle",
            r"C:\Users\example\.bun",
            r"C:\Users\example\.cache",
            r"C:\Users\example\.azure\tokens",
            r"C:\Users\example\.gcloud\creds",
            r"C:\Users\example\.docker\config",
            r"C:\Users\example\AppData\Local\uv",
            r"C:\Users\example\AppData\Local\Yarn",
            r"C:\Users\example\AppData\Local\Ollama",
            r"C:\DevWorkspace\repo\.env",
            r"C:\DevWorkspace\repo\.env.local",
            r"C:\DevWorkspace\repo\.envrc",
            r"C:\DevWorkspace\repo\.gitconfig",
            r"C:\DevWorkspace\repo\.npmrc",
            r"C:\DevWorkspace\repo\id_ecdsa",
            r"C:\DevWorkspace\repo\authorized_keys",
            r"C:\DevWorkspace\repo\cert.pem",
            r"C:\DevWorkspace\repo\server.key",
            r"C:\DevWorkspace\repo\vault.kdbx",
            r"C:\DevWorkspace\repo\deploy.ppk",
            r"C:\DevWorkspace\repo\trust.jks",
            r"C:\DevWorkspace\repo\signing.keystore",
        ];

        for p in blocked {
            assert!(
                validate_path_not_blocked(Path::new(p)).is_err(),
                "expected '{}' to be blocked",
                p
            );
        }

        // Explicit cache subdirs inside protected user tool roots & pure Windows cache roots MUST remain cleanable.
        let allowed = [
            r"C:\Users\example\.cargo\registry\cache",
            r"C:\Users\example\.claude\cache",
            r"C:\Users\example\.ollama\models",
            r"C:\Users\example\.gradle\caches",
            r"C:\Users\example\.bun\install\cache",
            r"C:\Users\example\.cache\huggingface\hub\models--org--model",
            r"C:\Users\example\.npm",
            r"C:\Users\example\AppData\Local\npm-cache",
            r"C:\Users\example\AppData\Local\ms-playwright",
            r"C:\Users\example\AppData\Local\pnpm-store",
            r"C:\Users\example\AppData\Local\go-build",
            r"C:\Users\example\AppData\Roaming\npm-cache",
            r"C:\Users\example\AppData\Local\hf\spaces--org--demo",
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
    fn dry_run_plan_rejects_duplicates_overlaps_tampered_totals_and_bad_schema() {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        let target = proj.join("target");
        let debug = target.join("debug");
        fs::create_dir_all(&debug).unwrap();
        fs::write(proj.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();

        let c_target = dummy_candidate(target.clone(), Some(proj.clone()), SafetyClass::SafeStale);
        let c_debug = dummy_candidate(debug.clone(), Some(proj.clone()), SafetyClass::SafeStale);

        // Duplicate entry must fail
        assert!(matches!(
            build_dry_run_plan(
                &[c_target.clone(), c_target.clone()],
                CleanupMode::FastPurge,
                false
            ),
            Err(EngineError::ConfigError(_))
        ));

        // Overlapping ancestor/descendant entries must fail
        assert!(matches!(
            build_dry_run_plan(&[c_target.clone(), c_debug], CleanupMode::FastPurge, false),
            Err(EngineError::ConfigError(_))
        ));

        // Valid plan saved and verified
        let plan = build_dry_run_plan(&[c_target], CleanupMode::RecycleBin, false).unwrap();
        assert_eq!(plan.total_expected_reclaimable_bytes, 1024);

        // Tampered total_expected_reclaimable_bytes must fail verify_plan_integrity and load_and_verify_plan_file
        let mut tampered_total = plan.clone();
        tampered_total.total_expected_reclaimable_bytes = 1;
        assert!(matches!(
            verify_plan_integrity(&tampered_total, true, Some(tmp.path())),
            Err(EngineError::ConfigError(_))
        ));
        let bad_total_file = tmp.path().join("bad_total.json");
        save_plan_to_file(&tampered_total, &bad_total_file).unwrap();
        assert!(matches!(
            load_and_verify_plan_file(&bad_total_file),
            Err(EngineError::ConfigError(_))
        ));

        // Unsupported schema_version must fail even when re-hashed
        let mut bad_schema = plan.clone();
        bad_schema.schema_version = 99;
        bad_schema.plan_sha256 = compute_plan_sha256_for_mode(
            &bad_schema.entries,
            bad_schema.schema_version,
            bad_schema.mode_hint,
        );
        assert!(matches!(
            verify_plan_integrity(&bad_schema, true, Some(tmp.path())),
            Err(EngineError::ConfigError(_))
        ));

        // load_and_verify_plan_file must reject directories and Win32 device namespace paths
        assert!(load_and_verify_plan_file(tmp.path()).is_err());
        assert!(matches!(
            load_and_verify_plan_file(Path::new(r"\\.\CON")),
            Err(EngineError::BlockedPath { .. })
        ));
    }

    #[test]
    fn verify_anchor_handles_spaces_in_filenames_and_directory_anchors() {
        let tmp = tempfile::tempdir().unwrap();

        // Spaced filename anchor (`My App.csproj`)
        let dotnet_proj = tmp.path().join("My App");
        let bin_dir = dotnet_proj.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let csproj = dotnet_proj.join("My App.csproj");
        fs::write(&csproj, "<Project />").unwrap();

        let entry = PlanEntry {
            path: bin_dir.clone(),
            project_root: Some(dotnet_proj.clone()),
            rule_id: "dotnet-bin".to_string(),
            anchor_proof: "anchor: My App.csproj + marker: bin/Debug".to_string(),
            safety: SafetyClass::SafeStale,
            expected_reclaimable_bytes: 100,
            expected_logical_bytes: 100,
            file_count: 1,
            root_mtime_nanos: 0,
            root_file_id: None,
            is_reparse_point: false,
            rebuild_command: "dotnet build".to_string(),
        };
        assert!(verify_anchor_still_present(&entry).is_ok());

        // Swapping file anchor to a directory must fail with ToctouMismatch
        fs::remove_file(&csproj).unwrap();
        fs::create_dir_all(&csproj).unwrap();
        assert!(matches!(
            verify_anchor_still_present(&entry),
            Err(EngineError::ToctouMismatch { .. })
        ));

        // Unity directory anchor (`Assets`) succeeds when regular directory
        let unity_proj = tmp.path().join("UnityGame");
        let unity_lib = unity_proj.join("Library");
        fs::create_dir_all(unity_proj.join("Assets")).unwrap();
        fs::create_dir_all(&unity_lib).unwrap();
        let unity_entry = PlanEntry {
            path: unity_lib,
            project_root: Some(unity_proj),
            rule_id: "unity-library".to_string(),
            anchor_proof: "anchor: Assets + marker: Library/ArtifactDB".to_string(),
            ..entry
        };
        assert!(verify_anchor_still_present(&unity_entry).is_ok());
    }

    #[test]
    fn mode_hint_is_bound_by_plan_sha256_and_non_utf8_project_root_does_not_collapse() {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("rust-app");
        let target = proj.join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(proj.join("Cargo.toml"), "[package]\nname = \"a\"\n").unwrap();
        fs::write(target.join("artifact.bin"), vec![1u8; 256]).unwrap();

        let cand = dummy_candidate(target.clone(), Some(proj.clone()), SafetyClass::SafeStale);

        let plan = build_dry_run_plan(&[cand], CleanupMode::RecycleBin, false).unwrap();
        let data_dir = tmp.path().join("data");
        assert!(verify_plan_integrity(&plan, true, Some(&data_dir)).is_ok());

        // Escalating mode_hint from RecycleBin to FastPurge without re-signing MUST fail.
        let mut escalated = plan.clone();
        escalated.mode_hint = CleanupMode::FastPurge;
        assert!(matches!(
            verify_plan_integrity(&escalated, true, Some(&data_dir)),
            Err(EngineError::InvalidPlanHash { .. })
        ));
        let escalated_path = tmp.path().join("escalated.json");
        save_plan_to_file(&escalated, &escalated_path).unwrap();
        assert!(matches!(
            load_and_verify_plan_file(&escalated_path),
            Err(EngineError::InvalidPlanHash { .. })
        ));

        #[cfg(unix)]
        {
            use std::ffi::OsString;
            use std::os::unix::ffi::OsStringExt;

            let mut non_utf8_entry = plan.entries[0].clone();
            non_utf8_entry.project_root = Some(PathBuf::from(OsString::from_vec(
                b"/tmp/proj_\xff_bad".to_vec(),
            )));
            let digest = compute_plan_sha256_for_mode(
                std::slice::from_ref(&non_utf8_entry),
                1,
                CleanupMode::RecycleBin,
            );
            let empty_digest = compute_plan_sha256_for_mode(&[], 1, CleanupMode::RecycleBin);
            assert_ne!(
                digest, empty_digest,
                "non-UTF-8 project_root must never silently collapse to empty-entries digest"
            );
        }
    }

    #[test]
    fn keep_list_refuses_overwrite_when_corrupt_or_unreadable_and_resolves_relative_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        fs::create_dir_all(&data_dir).unwrap();

        // 1. Corrupt keep_list.json must block add_keep_path and remove_keep_path (never silently wipe pins).
        let keep_file = data_dir.join("keep_list.json");
        fs::write(&keep_file, "{ corrupt json").unwrap();
        let proj_b = tmp.path().join("proj_b");
        assert!(matches!(
            add_keep_path(&proj_b, None, Some(&data_dir)),
            Err(EngineError::ConfigError(_))
        ));
        assert!(matches!(
            remove_keep_path(&proj_b, Some(&data_dir)),
            Err(EngineError::ConfigError(_))
        ));
        assert_eq!(fs::read_to_string(&keep_file).unwrap(), "{ corrupt json");

        // 2. Clean keep_list resolves relative paths to absolute paths.
        fs::remove_file(&keep_file).unwrap();
        let added = add_keep_path(Path::new("./synthetic_rel_project"), None, Some(&data_dir))
            .expect("add relative keep path");
        assert_eq!(added.entries.len(), 1);
        assert!(
            added.entries[0].path.is_absolute(),
            "persisted keep_list path must be absolute, got: {:?}",
            added.entries[0].path
        );

        // 3. Unreadable keep_list.json (chmod 000 on Unix) must not be overwritten by add_keep_path.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let proj_a = tmp.path().join("proj_a");
            fs::create_dir_all(&proj_a).unwrap();
            add_keep_path(&proj_a, Some("critical".into()), Some(&data_dir)).unwrap();
            fs::set_permissions(&keep_file, fs::Permissions::from_mode(0o000)).unwrap();

            let err = add_keep_path(&proj_b, None, Some(&data_dir));
            fs::set_permissions(&keep_file, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(matches!(err, Err(EngineError::ConfigError(_))));

            let reloaded = load_keep_list(Some(&data_dir));
            assert!(reloaded.warning.is_none());
            assert!(
                is_path_pinned(&proj_a, &reloaded),
                "existing pin must survive rejected write while keep_list.json was unreadable"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn receipts_never_collide_same_second_and_execution_blocks_post_plan_edits_and_unix_toctou() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");

        // 1. Two cleanups within the same UTC second must produce two distinct receipt files.
        let p1 = tmp.path().join("app1");
        let t1 = p1.join("target");
        fs::create_dir_all(&t1).unwrap();
        fs::write(p1.join("Cargo.toml"), "[package]\nname = \"a1\"\n").unwrap();
        fs::write(t1.join("a.bin"), b"1234").unwrap();

        let p2 = tmp.path().join("app2");
        let t2 = p2.join("target");
        fs::create_dir_all(&t2).unwrap();
        fs::write(p2.join("Cargo.toml"), "[package]\nname = \"a2\"\n").unwrap();
        fs::write(t2.join("b.bin"), b"5678").unwrap();

        let make_cand = |proj: &Path, target: &Path| {
            dummy_candidate(
                target.to_path_buf(),
                Some(proj.to_path_buf()),
                SafetyClass::SafeStale,
            )
        };

        let plan1 =
            build_dry_run_plan(&[make_cand(&p1, &t1)], CleanupMode::FastPurge, false).unwrap();
        let plan2 =
            build_dry_run_plan(&[make_cand(&p2, &t2)], CleanupMode::FastPurge, false).unwrap();

        let r1 = execute_cleanup_plan(
            &plan1,
            CleanupMode::FastPurge,
            true,
            Some(&data_dir),
            None::<&fn(usize, usize, &Path)>,
        )
        .unwrap();
        let r2 = execute_cleanup_plan(
            &plan2,
            CleanupMode::FastPurge,
            true,
            Some(&data_dir),
            None::<&fn(usize, usize, &Path)>,
        )
        .unwrap();
        assert_eq!(r1.succeeded_count, 1);
        assert_eq!(r2.succeeded_count, 1);
        assert_ne!(r1.json_receipt_path, r2.json_receipt_path);
        assert!(r1.json_receipt_path.as_ref().unwrap().is_file());
        assert!(r2.json_receipt_path.as_ref().unwrap().is_file());

        // 2. Post-plan project activity (source edit after plan creation) must reject deletion.
        let p3 = tmp.path().join("app3");
        let t3 = p3.join("target");
        fs::create_dir_all(p3.join("src")).unwrap();
        fs::create_dir_all(&t3).unwrap();
        fs::write(p3.join("Cargo.toml"), "[package]\nname = \"a3\"\n").unwrap();
        fs::write(p3.join("src/lib.rs"), "pub fn v1() {}").unwrap();
        fs::write(t3.join("keep.bin"), b"KEEP").unwrap();

        let mut plan3 =
            build_dry_run_plan(&[make_cand(&p3, &t3)], CleanupMode::FastPurge, false).unwrap();
        // Simulate a validly signed plan created 2 minutes before the developer edited src/lib.rs.
        plan3.created_at_utc = (chrono::Utc::now() - chrono::Duration::seconds(120)).to_rfc3339();
        plan3.plan_sha256 = compute_plan_sha256_for_plan(
            &plan3.entries,
            plan3.schema_version,
            plan3.mode_hint,
            &plan3.created_at_utc,
        );
        fs::write(p3.join("src/lib.rs"), "pub fn v2_active_edit() {}").unwrap();

        let r3 = execute_cleanup_plan(
            &plan3,
            CleanupMode::FastPurge,
            true,
            Some(&data_dir),
            None::<&fn(usize, usize, &Path)>,
        )
        .unwrap();
        assert_eq!(r3.succeeded_count, 0);
        assert_eq!(r3.failed_count, 1);
        assert!(r3.results[0].skipped_or_rejected);
        assert!(
            t3.join("keep.bin").is_file(),
            "newly active project's target must survive"
        );

        // 3. Unix ancestor symlink swap between project_root and nested artifact must be rejected.
        let nested_proj = tmp.path().join("nested_app");
        let nested = nested_proj.join("nested");
        let nested_target = nested.join("target");
        let outside = tmp.path().join("outside_sensitive");
        fs::create_dir_all(&nested_target).unwrap();
        fs::create_dir_all(outside.join("target")).unwrap();
        fs::write(
            nested_proj.join("Cargo.toml"),
            "[package]\nname = \"nested\"\n",
        )
        .unwrap();
        fs::write(outside.join("target/canary.txt"), b"DO_NOT_DELETE").unwrap();

        let nested_plan = build_dry_run_plan(
            &[make_cand(&nested_proj, &nested_target)],
            CleanupMode::FastPurge,
            false,
        )
        .unwrap();

        // Replace intermediate `nested` directory with symlink pointing to `outside`.
        fs::remove_dir_all(&nested).unwrap();
        std::os::unix::fs::symlink(&outside, &nested).unwrap();

        let r_sym = execute_cleanup_plan(
            &nested_plan,
            CleanupMode::FastPurge,
            true,
            Some(&data_dir),
            None::<&fn(usize, usize, &Path)>,
        );
        // Either verify_plan_integrity or fast_purge_entry rejects it; outside canary must survive.
        if let Ok(rec) = r_sym {
            assert_eq!(rec.succeeded_count, 0);
            assert!(rec.results[0].skipped_or_rejected);
        }
        assert!(
            outside.join("target/canary.txt").is_file(),
            "ancestor symlink swap must never delete files outside project root"
        );
    }

    #[test]
    #[ignore = "micro-benchmark; run with `cargo test -p buildreap-engine --release perf_benchmark_verify_plan_keep_list -- --ignored --nocapture`"]
    fn perf_benchmark_verify_plan_keep_list() {
        use std::time::Instant;

        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        fs::create_dir_all(&data_dir).unwrap();

        // Create 50 pinned keep-list directories on disk.
        for k in 0..50usize {
            let pin_dir = tmp.path().join("pinned").join(format!("proj_{k:03}"));
            fs::create_dir_all(&pin_dir).unwrap();
            add_keep_path(&pin_dir, None, Some(&data_dir)).unwrap();
        }

        // Create 60 unpinned candidate artifact directories with valid Cargo.toml anchors.
        let mut candidates = Vec::with_capacity(60);
        for p in 0..60usize {
            let proj = tmp.path().join("work").join(format!("app_{p:03}"));
            let target = proj.join("target");
            fs::create_dir_all(&target).unwrap();
            fs::write(proj.join("Cargo.toml"), "[package]\nname = \"app\"\n").unwrap();
            candidates.push(dummy_candidate(target, Some(proj), SafetyClass::SafeStale));
        }
        let plan = build_dry_run_plan(&candidates, CleanupMode::FastPurge, false).unwrap();

        let t0 = Instant::now();
        verify_plan_integrity(&plan, true, Some(&data_dir)).unwrap();
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        println!("BENCH buildreap verify_plan_60x50={elapsed_ms:.2}ms");
    }

    #[test]
    fn resolved_keep_list_equivalence_and_atomic_persistence_regression() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        fs::create_dir_all(&data_dir).unwrap();

        let real_proj = tmp.path().join("real_project");
        let real_target = real_proj.join("target");
        let sibling_proj = tmp.path().join("real_project_sibling");
        fs::create_dir_all(&real_target).unwrap();
        fs::create_dir_all(&sibling_proj).unwrap();

        #[cfg(unix)]
        let alias_proj = {
            let link = tmp.path().join("alias_project");
            std::os::unix::fs::symlink(&real_proj, &link).unwrap();
            link
        };

        // Pin the alias (on Unix) or real_proj, then verify atomic write leaves zero .tmp files.
        #[cfg(unix)]
        let pinned_root = alias_proj.clone();
        #[cfg(not(unix))]
        let pinned_root = real_proj.clone();

        let list = add_keep_path(&pinned_root, Some("keep me".to_string()), Some(&data_dir))
            .expect("add_keep_path should succeed");
        let resolved = ResolvedKeepList::from_keep_list(&list);

        assert_eq!(
            resolved.is_path_pinned(&real_target),
            is_path_pinned(&real_target, &list)
        );
        assert!(resolved.is_path_pinned(&real_target));
        assert_eq!(
            resolved.is_path_pinned(&sibling_proj),
            is_path_pinned(&sibling_proj, &list)
        );
        assert!(!resolved.is_path_pinned(&sibling_proj));

        // Verify repeated atomic saves leave no stray .tmp files in data_dir.
        save_keep_list(&list, Some(&data_dir)).unwrap();
        let leftovers: Vec<_> = fs::read_dir(&data_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "atomic keep_list persistence must not leave stray temp files: {:?}",
            leftovers
        );
    }

    #[test]
    fn mode_escalation_from_recycle_bin_to_fast_purge_is_blocked() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let proj = tmp.path().join("app");
        let target = proj.join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(proj.join("Cargo.toml"), "[package]\nname = \"a\"\n").unwrap();
        fs::write(target.join("artifact.bin"), vec![1u8; 256]).unwrap();

        let cand = dummy_candidate(target.clone(), Some(proj), SafetyClass::SafeStale);
        let plan = build_dry_run_plan(&[cand], CleanupMode::RecycleBin, false).unwrap();

        let escalation = execute_cleanup_plan::<fn(usize, usize, &Path)>(
            &plan,
            CleanupMode::FastPurge,
            true,
            Some(&data_dir),
            None,
        );
        assert!(
            matches!(escalation, Err(EngineError::ConfigError(_))),
            "expected ConfigError blocking RecycleBin->FastPurge escalation, got {:?}",
            escalation
        );
        assert!(target.exists(), "target must survive rejected escalation");
    }

    #[test]
    fn blocklist_protects_personal_dirs_at_all_depths_and_rejects_forged_none_project_root() {
        let tmp = tempfile::tempdir().unwrap();
        for p in [
            r"C:\Users\alice\Documents\Clients\ACME\invoices",
            r"C:\Users\alice\Desktop\Tax2026\receipts\scan",
            r"C:\Users\alice\Pictures\Family\2025\trip",
            r"C:\Users\alice\Downloads\archive\extracted\target",
            r"C:\Users\alice\OneDrive\Documents\Work\notes",
            r"C:\Users\alice\OneDrive - Acme Corp\Desktop\Drafts\v1",
            "/home/alice/Documents/Projects/secret/data",
            "/home/alice/Desktop/notes/sub/folder",
        ] {
            assert!(
                matches!(
                    validate_path_not_blocked(Path::new(p)),
                    Err(EngineError::BlockedPath { .. })
                ),
                "personal dir descendant MUST be blocked: {}",
                p
            );
        }

        let arbitrary = tmp.path().join("random_data_dir");
        fs::create_dir_all(&arbitrary).unwrap();
        fs::write(arbitrary.join("important.bin"), b"keep me").unwrap();
        let forged_none = PlanEntry {
            path: arbitrary,
            project_root: None,
            rule_id: "rust-cargo-target".to_string(),
            anchor_proof: "none".to_string(),
            safety: SafetyClass::SafeStale,
            expected_reclaimable_bytes: 7,
            expected_logical_bytes: 7,
            file_count: 1,
            root_mtime_nanos: 0,
            root_file_id: None,
            is_reparse_point: false,
            rebuild_command: "none".to_string(),
        };
        assert!(matches!(
            verify_anchor_still_present(&forged_none),
            Err(EngineError::ToctouMismatch { .. })
        ));
    }

    #[test]
    fn recycle_bin_utf16_length_and_capacity_policy_guards() {
        use crate::toctou_win32::{
            evaluate_recycle_bin_safety, path_utf16_code_units, RecycleBinVolumePolicy,
            RECYCLE_BIN_ROOT_MAX_UTF16,
        };

        // 130 Arabic characters = 260 UTF-8 bytes, but only 130 UTF-16 code units (< 248).
        let arabic_path = format!(r"C:\{}", "م".repeat(130));
        assert!(arabic_path.len() > RECYCLE_BIN_ROOT_MAX_UTF16);
        assert!(path_utf16_code_units(&arabic_path) < RECYCLE_BIN_ROOT_MAX_UTF16);

        let ok_policy = RecycleBinVolumePolicy {
            is_fixed_drive: true,
            no_recycle_files_policy: false,
            nuke_on_delete: false,
            max_capacity_bytes: 10 * 1024 * 1024 * 1024,
            current_used_bytes: 1024 * 1024 * 1024,
            free_disk_bytes: 50 * 1024 * 1024 * 1024,
        };
        assert!(evaluate_recycle_bin_safety(100 * 1024 * 1024, &ok_policy).is_ok());
        assert!(evaluate_recycle_bin_safety(9 * 1024 * 1024 * 1024, &ok_policy).is_err());
        assert!(evaluate_recycle_bin_safety(
            1024,
            &RecycleBinVolumePolicy {
                is_fixed_drive: false,
                ..ok_policy
            }
        )
        .is_err());
        assert!(evaluate_recycle_bin_safety(
            1024,
            &RecycleBinVolumePolicy {
                nuke_on_delete: true,
                ..ok_policy
            }
        )
        .is_err());
        assert!(evaluate_recycle_bin_safety(
            1024,
            &RecycleBinVolumePolicy {
                no_recycle_files_policy: true,
                ..ok_policy
            }
        )
        .is_err());
        assert!(evaluate_recycle_bin_safety(
            1024,
            &RecycleBinVolumePolicy {
                max_capacity_bytes: 0,
                ..ok_policy
            }
        )
        .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn partial_fast_purge_reports_removed_files_and_bytes_on_error() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let proj = tmp.path().join("partial_proj");
        let target = proj.join("target");
        let ro_sub = target.join("ro_sub");
        fs::create_dir_all(&ro_sub).unwrap();
        fs::write(proj.join("Cargo.toml"), "[package]\nname = \"p\"\n").unwrap();
        fs::write(target.join("removable.bin"), vec![7u8; 512]).unwrap();
        fs::write(ro_sub.join("stuck.bin"), vec![9u8; 256]).unwrap();

        let cand = dummy_candidate(target.clone(), Some(proj), SafetyClass::SafeStale);
        let plan = build_dry_run_plan(&[cand], CleanupMode::FastPurge, false).unwrap();

        // Make ro_sub read-only (0o500) so removing stuck.bin fails after removable.bin is deleted.
        fs::set_permissions(&ro_sub, fs::Permissions::from_mode(0o500)).unwrap();
        let receipt = execute_cleanup_plan::<fn(usize, usize, &Path)>(
            &plan,
            CleanupMode::FastPurge,
            true,
            Some(&data_dir),
            None,
        )
        .unwrap();
        fs::set_permissions(&ro_sub, fs::Permissions::from_mode(0o700)).unwrap();

        assert_eq!(receipt.failed_count, 1);
        assert_eq!(receipt.succeeded_count, 0);
        let res = &receipt.results[0];
        assert!(!res.succeeded);
        assert_eq!(
            res.files_removed, 1,
            "expected 1 deleted file reported: {:?}",
            res
        );
        assert!(res.bytes_reclaimed_estimate >= 512, "got {:?}", res);
        assert!(res.message.contains("partial FastPurge"), "got {:?}", res);
    }

    #[test]
    fn utf8_unc_plan_path_does_not_panic_and_forged_ai_weights_and_mixed_plan_are_shielded() {
        // 1. Byte-index 10 inside multi-byte Arabic 'م' in `\\?\UNC\aمجلد\share\plan.json` must never panic!
        let err = load_and_verify_plan_file(Path::new(r"\\?\UNC\aمجلد\share\plan.json"));
        assert!(err.is_err());

        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        fs::create_dir_all(&data_dir).unwrap();

        // 2. Forged SafeStale downloaded AI weight entries must be rejected when require_safe_stale_only=true!
        for (rule_id, rel) in [
            ("ai-huggingface-model", "hf/models--org--m"),
            ("ai-lm-studio-gguf", "lmstudio/qwen"),
            ("ai-ollama-models", "ollama/models"),
        ] {
            let p = tmp.path().join(rel);
            fs::create_dir_all(&p).unwrap();
            let entry = PlanEntry {
                path: p,
                project_root: None,
                rule_id: rule_id.to_string(),
                anchor_proof: "forged".to_string(),
                safety: SafetyClass::SafeStale,
                expected_reclaimable_bytes: 0,
                expected_logical_bytes: 0,
                file_count: 0,
                root_mtime_nanos: 0,
                root_file_id: None,
                is_reparse_point: false,
                rebuild_command: "none".to_string(),
            };
            let created = chrono::Utc::now().to_rfc3339();
            let sha = compute_plan_sha256_for_plan(
                std::slice::from_ref(&entry),
                1,
                CleanupMode::RecycleBin,
                &created,
            );
            let plan = CleanupPlan {
                schema_version: 1,
                created_at_utc: created,
                mode_hint: CleanupMode::RecycleBin,
                total_expected_reclaimable_bytes: 0,
                entries: vec![entry],
                plan_sha256: sha,
            };
            assert!(
                matches!(
                    verify_plan_integrity(&plan, true, Some(&data_dir)),
                    Err(EngineError::LockedOrUnsafe { .. })
                ),
                "forged SafeStale '{}' MUST be rejected",
                rule_id
            );
        }

        // 3. Mixed plan (SafeStale target + ReviewFirst entry => require_safe_stale_only=false)
        //    must STILL reject SafeStale target if post-plan source edit occurred!
        let proj = tmp.path().join("mixed_rust");
        let target = proj.join("target");
        fs::create_dir_all(proj.join("src")).unwrap();
        fs::create_dir_all(&target).unwrap();
        fs::write(proj.join("Cargo.toml"), "[package]\nname = \"m\"\n").unwrap();
        fs::write(proj.join("src/lib.rs"), "pub fn v1() {}\n").unwrap();
        fs::write(target.join("a.bin"), b"keep").unwrap();

        let other = tmp.path().join("mixed_review");
        let other_target = other.join("target");
        fs::create_dir_all(&other_target).unwrap();
        fs::write(other.join("Cargo.toml"), "[package]\nname = \"r\"\n").unwrap();

        let safe_cand = dummy_candidate(target.clone(), Some(proj.clone()), SafetyClass::SafeStale);
        let review_cand = dummy_candidate(other_target, Some(other), SafetyClass::ReviewFirst);
        let mut mixed_plan =
            build_dry_run_plan(&[safe_cand, review_cand], CleanupMode::FastPurge, true).unwrap();
        mixed_plan.created_at_utc =
            (chrono::Utc::now() - chrono::Duration::seconds(120)).to_rfc3339();
        mixed_plan.plan_sha256 = compute_plan_sha256_for_plan(
            &mixed_plan.entries,
            mixed_plan.schema_version,
            mixed_plan.mode_hint,
            &mixed_plan.created_at_utc,
        );
        // Edit source file AFTER plan creation
        fs::write(proj.join("src/lib.rs"), "pub fn v2_after_plan() {}\n").unwrap();
        let receipt = execute_cleanup_plan::<fn(usize, usize, &Path)>(
            &mixed_plan,
            CleanupMode::FastPurge,
            false,
            Some(&data_dir),
            None,
        )
        .unwrap();
        assert!(
            target.join("a.bin").exists(),
            "SafeStale target in mixed plan must survive post-plan source edit! receipt={:?}",
            receipt
        );
    }
}
