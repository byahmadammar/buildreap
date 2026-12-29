mod ai_bloat;
mod disk_usage;
pub mod model;
pub mod redact;
mod rules;
pub mod sanitize;
mod scanner;
mod shield;

pub use ai_bloat::verify_non_project_rule_target;
pub use model::*;
pub use rules::{is_known_project_target_dir, matches_verified_project_artifact};
pub use sanitize::{
    contains_bidi_or_control, is_bidi_control, sanitize_for_display, sanitize_path_for_display,
    sanitize_rebuild_command, shorten_path_safe, truncate_chars_safe,
};
pub use shield::{
    check_git_dirty_status, compute_project_activity_epoch_secs, probe_candidate_locks,
    ActiveProcessSnapshot, GitRepoStatus,
};

use std::path::{Path, PathBuf};

pub fn builtin_rules() -> &'static [RuleDescriptor] {
    rules::builtin_rules()
}

pub fn default_scan_roots() -> Vec<PathBuf> {
    scanner::default_scan_roots()
}

pub fn default_ai_cache_roots() -> Vec<PathBuf> {
    scanner::default_ai_cache_roots()
}

pub fn default_global_cache_roots() -> Vec<PathBuf> {
    scanner::default_global_cache_roots()
}

pub fn default_ai_and_global_cache_roots() -> Vec<PathBuf> {
    scanner::default_ai_and_global_cache_roots()
}

pub fn scan(opts: &ScanOptions) -> ScanReport {
    scan_with_progress::<fn(ScanProgress)>(opts, None)
}

pub fn scan_with_progress<F: Fn(ScanProgress) + Send + Sync>(
    opts: &ScanOptions,
    on_progress: Option<&F>,
) -> ScanReport {
    scanner::run_scan(opts, on_progress)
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
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("invalid duration '': empty string".to_string());
    }
    // Support compact single-token suffixes (w, d, h, m, s) and compound/verbose human durations
    // (e.g. "2w 3d", "1 day 12 hours", "30 mins", "1y") without relying on unmaintained crates.
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    let mut total_secs: u64 = 0;
    let mut total_nanos: u128 = 0;
    let mut parsed_any = false;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }

        let num_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == num_start {
            return Err(format!(
                "invalid duration '{}': expected number at offset {}",
                spec, i
            ));
        }
        let value = trimmed[num_start..i]
            .parse::<u64>()
            .map_err(|_| format!("duration overflow: '{}'", spec))?;

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && !bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == unit_start {
            return Err(format!(
                "invalid duration '{}': missing unit after {}",
                spec, value
            ));
        }
        let unit = &trimmed[unit_start..i];
        let unit_lower = unit.to_ascii_lowercase();

        let sec_mult = match unit_lower.as_str() {
            "y" | "yr" | "yrs" | "year" | "years" => Some(31_557_600u64),
            "mo" | "month" | "months" => Some(2_630_016u64),
            "w" | "wk" | "wks" | "week" | "weeks" => Some(7 * 86_400u64),
            "d" | "day" | "days" => Some(86_400u64),
            "h" | "hr" | "hrs" | "hour" | "hours" => Some(3_600u64),
            "m" | "min" | "mins" | "minute" | "minutes" => Some(60u64),
            "s" | "sec" | "secs" | "second" | "seconds" => Some(1u64),
            _ => None,
        };

        if let Some(m) = sec_mult {
            let term = value
                .checked_mul(m)
                .ok_or_else(|| format!("duration overflow: '{}'", spec))?;
            total_secs = total_secs
                .checked_add(term)
                .ok_or_else(|| format!("duration overflow: '{}'", spec))?;
        } else {
            let nano_mult: u128 = match unit_lower.as_str() {
                "ms" | "msec" | "msecs" | "millisecond" | "milliseconds" => 1_000_000,
                "us" | "usec" | "usecs" | "µs" | "μs" | "microsecond" | "microseconds" => 1_000,
                "ns" | "nsec" | "nsecs" | "nanosecond" | "nanoseconds" => 1,
                _ => {
                    return Err(format!(
                        "invalid duration '{}': unknown unit '{}'",
                        spec, unit
                    ));
                }
            };
            let nanos = (u128::from(value))
                .checked_mul(nano_mult)
                .ok_or_else(|| format!("duration overflow: '{}'", spec))?;
            total_nanos = total_nanos
                .checked_add(nanos)
                .ok_or_else(|| format!("duration overflow: '{}'", spec))?;
        }
        parsed_any = true;
    }

    if !parsed_any {
        return Err(format!("invalid duration '{}'", spec));
    }

    let extra_secs = u64::try_from(total_nanos / 1_000_000_000)
        .map_err(|_| format!("duration overflow: '{}'", spec))?;
    total_secs
        .checked_add(extra_secs)
        .ok_or_else(|| format!("duration overflow: '{}'", spec))
}

pub fn query_drive_space(path: &Path) -> Option<DriveSpaceInfo> {
    scanner::query_drive_space(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn builtin_rules_exceeds_58_with_valid_metadata() {
        let all = builtin_rules();
        assert!(
            all.len() >= 58,
            "expected >= 58 builtin rules, got {}",
            all.len()
        );
        for rule in all {
            assert!(!rule.id.is_empty());
            assert!(!rule.ecosystem.is_empty());
            assert!(!rule.target_dir_names.is_empty());
            assert!(!rule.internal_markers.is_empty());
            if rule.category == ArtifactCategory::ProjectArtifact {
                assert!(
                    !rule.required_anchors.is_empty(),
                    "project rule {} must require anchor manifest",
                    rule.id
                );
                for dir_name in rule.target_dir_names {
                    assert!(
                        rules::is_known_project_target_dir(dir_name),
                        "is_known_project_target_dir must accept '{}' for rule '{}'",
                        dir_name,
                        rule.id
                    );
                }
            }
        }
    }

    #[test]
    fn parse_age_duration_supports_common_units() {
        assert_eq!(parse_age_duration("14d").unwrap(), 14 * 86_400);
        assert_eq!(parse_age_duration("30d").unwrap(), 30 * 86_400);
        assert_eq!(parse_age_duration("2w").unwrap(), 14 * 86_400);
        assert_eq!(parse_age_duration("24h").unwrap(), 86_400);
        assert_eq!(parse_age_duration("15m").unwrap(), 900);
        assert_eq!(parse_age_duration("45s").unwrap(), 45);
        assert!(parse_age_duration("").is_err());
        assert!(parse_age_duration("abc").is_err());
    }

    #[test]
    fn parse_age_duration_supports_compound_verbose_and_rejects_overflow() {
        assert_eq!(parse_age_duration("1w 2d 3h 4m 5s").unwrap(), 788_645);
        assert_eq!(
            parse_age_duration("2 days 12 hours").unwrap(),
            2 * 86_400 + 12 * 3_600
        );
        assert_eq!(parse_age_duration("1 year").unwrap(), 31_557_600);
        assert_eq!(parse_age_duration("1 month").unwrap(), 2_630_016);
        assert_eq!(parse_age_duration("1500ms").unwrap(), 1);
        assert_eq!(parse_age_duration("500ms").unwrap(), 0);
        assert!(parse_age_duration("14").is_err());
        assert!(parse_age_duration("10lightyears").is_err());
        assert!(parse_age_duration("99999999999999999999d").is_err());
        assert!(parse_age_duration("18446744073709551615d").is_err());
    }

    #[test]
    fn false_positive_rejection_without_anchor_and_marker() {
        let tmp = tempdir().unwrap();
        let marketing_target = tmp.path().join("marketing").join("target");
        let photos_build = tmp.path().join("photos").join("build");
        let notes_bin = tmp.path().join("notes").join("bin");
        fs::create_dir_all(&marketing_target).unwrap();
        fs::create_dir_all(&photos_build).unwrap();
        fs::create_dir_all(&notes_bin).unwrap();
        fs::write(marketing_target.join("q4_goals.xlsx"), b"data").unwrap();
        fs::write(photos_build.join("house.jpg"), b"img").unwrap();
        fs::write(notes_bin.join("summary.txt"), b"txt").unwrap();

        let opts = ScanOptions {
            roots: vec![tmp.path().to_path_buf()],
            min_age_secs: 0,
            include_ai_caches: true,
            include_global_caches: true,
            include_recent_as_review: true,
            pinned_keep_paths: Vec::new(),
            max_depth: Some(6),
        };
        let report = scan(&opts);
        assert!(
            report.items.is_empty(),
            "expected 0 false positives, got {:?}",
            report.items.iter().map(|i| &i.path).collect::<Vec<_>>()
        );
    }

    #[test]
    fn detects_rust_and_node_artifacts_with_context_rebuild_command() {
        let tmp = tempdir().unwrap();

        let rust_proj = tmp.path().join("aurora");
        fs::create_dir_all(rust_proj.join("target").join("debug").join(".fingerprint")).unwrap();
        fs::write(
            rust_proj.join("Cargo.toml"),
            "[package]\nname = \"aurora\"\n",
        )
        .unwrap();
        fs::write(
            rust_proj.join("target").join("CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55",
        )
        .unwrap();

        let web_proj = tmp.path().join("nexus");
        fs::create_dir_all(web_proj.join("node_modules").join(".bin")).unwrap();
        fs::write(web_proj.join("package.json"), "{}").unwrap();
        fs::write(web_proj.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'").unwrap();

        let opts = ScanOptions {
            roots: vec![tmp.path().to_path_buf()],
            min_age_secs: 0,
            include_ai_caches: false,
            include_global_caches: false,
            include_recent_as_review: true,
            pinned_keep_paths: Vec::new(),
            max_depth: Some(6),
        };
        let report = scan(&opts);
        assert_eq!(report.items.len(), 2);

        let nm = report
            .items
            .iter()
            .find(|i| i.rule_id == "js-node-modules")
            .unwrap();
        assert_eq!(nm.rebuild_command, "pnpm install");

        let tgt = report
            .items
            .iter()
            .find(|i| i.rule_id == "rust-cargo-target")
            .unwrap();
        assert_eq!(tgt.rebuild_command, "cargo build");
        assert!(tgt.anchor_proof.contains("Cargo.toml"));
    }

    #[test]
    fn detects_ai_models_hf_ollama_and_lm_studio() {
        let tmp = tempdir().unwrap();

        // HuggingFace
        let hf_model = tmp
            .path()
            .join("ai-models")
            .join("huggingface")
            .join("hub")
            .join("models--meta-llama--Llama-3.3-70B-Instruct");
        fs::create_dir_all(hf_model.join("blobs")).unwrap();
        fs::create_dir_all(hf_model.join("snapshots")).unwrap();
        fs::write(hf_model.join("blobs").join("abc123"), vec![7u8; 4096]).unwrap();

        // Ollama (1 referenced blob + 1 orphan blob)
        let ollama_models = tmp.path().join("ai-models").join("ollama").join("models");
        let manifest_dir = ollama_models
            .join("manifests")
            .join("registry.ollama.ai")
            .join("library")
            .join("deepseek-r1");
        fs::create_dir_all(&manifest_dir).unwrap();
        fs::create_dir_all(ollama_models.join("blobs")).unwrap();
        fs::write(
            manifest_dir.join("14b"),
            r#"{"config":{"digest":"sha256:1111"},"layers":[{"digest":"sha256:2222"}]}"#,
        )
        .unwrap();
        fs::write(
            ollama_models.join("blobs").join("sha256-1111"),
            vec![1u8; 1024],
        )
        .unwrap();
        fs::write(
            ollama_models.join("blobs").join("sha256-2222"),
            vec![2u8; 8192],
        )
        .unwrap();
        let orphan_blob = ollama_models.join("blobs").join("sha256-orphan");
        fs::write(&orphan_blob, vec![3u8; 2048]).unwrap();

        // LM Studio anchored inside `.cache/lm-studio/...`
        let lms_dir = tmp
            .path()
            .join(".cache")
            .join("lm-studio")
            .join("DeepSeek-R1-Distill-Qwen-14B-GGUF");
        fs::create_dir_all(&lms_dir).unwrap();
        fs::write(lms_dir.join("model.gguf"), vec![5u8; 4096]).unwrap();

        let opts = ScanOptions {
            roots: vec![tmp.path().to_path_buf()],
            min_age_secs: 0,
            include_ai_caches: true,
            include_global_caches: false,
            include_recent_as_review: true,
            pinned_keep_paths: Vec::new(),
            max_depth: Some(8),
        };
        let report = scan(&opts);
        assert_eq!(report.items.len(), 4, "got items: {:?}", report.items);

        let hf = report
            .items
            .iter()
            .find(|i| i.ecosystem == "HuggingFace")
            .unwrap();
        assert!(hf.label.contains("Llama-3.3-70B-Instruct"));
        assert_eq!(hf.safety, SafetyClass::ReviewFirst);

        let ollama_store = report
            .items
            .iter()
            .find(|i| i.path == ollama_models)
            .unwrap();
        assert!(ollama_store.label.contains("deepseek-r1:14b"));
        assert!(ollama_store.anchor_proof.contains("1 orphaned blob"));
        assert_eq!(ollama_store.safety, SafetyClass::ReviewFirst);

        let ollama_orphan = report
            .items
            .iter()
            .find(|i| i.path == orphan_blob)
            .expect("orphan blob emitted separately");
        assert_eq!(ollama_orphan.ecosystem, "Ollama");
        assert_eq!(ollama_orphan.safety, SafetyClass::SafeStale);
        assert_eq!(ollama_orphan.logical_bytes, 2048);

        let lms = report
            .items
            .iter()
            .find(|i| i.ecosystem == "LM Studio")
            .unwrap();
        assert!(lms.anchor_proof.contains("model.gguf"));
        assert_eq!(lms.safety, SafetyClass::ReviewFirst);
    }

    #[test]
    fn hardlink_deduplication_intra_and_external() {
        let tmp = tempdir().unwrap();
        let cand = tmp.path().join("target");
        fs::create_dir_all(&cand).unwrap();

        // Intra-candidate hardlink: a.bin and b.bin share one inode.
        let a = cand.join("a.bin");
        let b = cand.join("b.bin");
        fs::write(&a, vec![42u8; 65_536]).unwrap();
        fs::hard_link(&a, &b).unwrap();

        let stats_intra = disk_usage::measure_path(&cand);
        assert_eq!(stats_intra.file_count, 2);
        assert_eq!(stats_intra.logical_bytes, 131_072);
        assert!(stats_intra.physical_bytes >= 65_536);
        assert_eq!(stats_intra.reclaimable_bytes, stats_intra.physical_bytes);
        assert_eq!(stats_intra.shared_hardlink_bytes, 0);

        // External hardlink: ext.bin lives outside `cand`.
        let store = tmp.path().join("store");
        fs::create_dir_all(&store).unwrap();
        let ext = store.join("pkg.bin");
        fs::write(&ext, vec![99u8; 65_536]).unwrap();
        fs::hard_link(&ext, cand.join("linked.bin")).unwrap();

        let stats_ext = disk_usage::measure_path(&cand);
        assert_eq!(stats_ext.file_count, 3);
        assert!(stats_ext.shared_hardlink_bytes >= 65_536);
        assert_eq!(stats_ext.hardlinked_files, 1);
        assert_eq!(
            stats_ext.reclaimable_bytes + stats_ext.shared_hardlink_bytes,
            stats_ext.physical_bytes
        );
    }

    #[test]
    fn shield_marks_pinned_and_lockless_venv_and_dirty_git() {
        use std::process::Command;

        let tmp = tempdir().unwrap();

        // 1. Pinned Rust project
        let pinned_proj = tmp.path().join("pinned");
        fs::create_dir_all(pinned_proj.join("target")).unwrap();
        fs::write(pinned_proj.join("Cargo.toml"), "[package]\nname=\"p\"\n").unwrap();
        fs::write(pinned_proj.join("target").join("CACHEDIR.TAG"), "sig").unwrap();

        // 2. Lockless Python .venv
        let py_proj = tmp.path().join("py_nolock");
        fs::create_dir_all(py_proj.join(".venv")).unwrap();
        fs::write(py_proj.join("setup.py"), "").unwrap();
        fs::write(
            py_proj.join(".venv").join("pyvenv.cfg"),
            "home = C:\\Python",
        )
        .unwrap();

        // 3. Genuine initialized Git repository with uncommitted modification (`min_age_secs: 0`
        //    proves dirty Git shields the project regardless of age!)
        let dirty_repo = tmp.path().join("dirty_git_repo");
        fs::create_dir_all(dirty_repo.join("src")).unwrap();
        fs::create_dir_all(dirty_repo.join("target")).unwrap();
        fs::write(dirty_repo.join(".gitignore"), "/target/\n").unwrap();
        fs::write(
            dirty_repo.join("Cargo.toml"),
            "[package]\nname=\"dirty\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        fs::write(dirty_repo.join("src/lib.rs"), "pub fn v1() {}\n").unwrap();
        fs::write(dirty_repo.join("target/CACHEDIR.TAG"), "sig").unwrap();

        assert!(Command::new("git")
            .args(["init", "-q"])
            .current_dir(&dirty_repo)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "add",
                ".gitignore",
                "Cargo.toml",
                "src/lib.rs",
            ])
            .current_dir(&dirty_repo)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-q",
                "-m",
                "init",
            ])
            .current_dir(&dirty_repo)
            .status()
            .unwrap()
            .success());

        // Modify tracked file WITHOUT committing -> repo is now genuinely dirty!
        fs::write(dirty_repo.join("src/lib.rs"), "pub fn v2_dirty() {}\n").unwrap();

        let opts = ScanOptions {
            roots: vec![tmp.path().to_path_buf()],
            min_age_secs: 0, // even at 0s threshold, dirty Git MUST stay ReviewFirst!
            include_ai_caches: false,
            include_global_caches: false,
            include_recent_as_review: true,
            pinned_keep_paths: vec![pinned_proj.clone()],
            max_depth: Some(6),
        };
        let report = scan(&opts);
        let p_item = report
            .items
            .iter()
            .find(|i| i.path == pinned_proj.join("target"))
            .unwrap();
        assert_eq!(p_item.safety, SafetyClass::PinnedKeep);

        let py_item = report
            .items
            .iter()
            .find(|i| i.path == py_proj.join(".venv"))
            .unwrap();
        assert_eq!(py_item.safety, SafetyClass::ReviewFirst);
        assert!(py_item.safety_reason.contains("no lockfile"));

        let dirty_item = report
            .items
            .iter()
            .find(|i| i.path == dirty_repo.join("target"))
            .unwrap();
        assert_eq!(dirty_item.safety, SafetyClass::ReviewFirst);
        assert!(
            dirty_item.safety_reason.contains("Dirty Git repository"),
            "expected dirty Git reason, got: {}",
            dirty_item.safety_reason
        );
    }

    #[cfg(windows)]
    #[test]
    fn shield_detects_exclusive_win32_file_lock() {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{
            CloseHandle, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
        };
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
        };

        let tmp = tempdir().unwrap();
        let proj = tmp.path().join("locked_rust");
        let target = proj.join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(proj.join("Cargo.toml"), "[package]\nname=\"lr\"\n").unwrap();
        fs::write(target.join("CACHEDIR.TAG"), "sig").unwrap();
        let lockfile = target.join(".cargo-lock");

        let wide: Vec<u16> = lockfile
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0, // exclusive lock
                std::ptr::null(),
                CREATE_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(handle, INVALID_HANDLE_VALUE);

        let opts = ScanOptions {
            roots: vec![tmp.path().to_path_buf()],
            min_age_secs: 0,
            include_ai_caches: false,
            include_global_caches: false,
            include_recent_as_review: true,
            pinned_keep_paths: Vec::new(),
            max_depth: Some(6),
        };
        let report = scan(&opts);
        unsafe { CloseHandle(handle) };

        let item = report.items.iter().find(|i| i.path == target).unwrap();
        assert_eq!(item.safety, SafetyClass::LockedActive);
        assert!(item.active_lock_detail.is_some());
    }

    #[test]
    fn empty_and_missing_roots_return_gracefully() {
        let report_empty = scan(&ScanOptions::default());
        assert_eq!(report_empty.dirs_visited, 0);
        assert!(report_empty.items.is_empty());

        let tmp = tempdir().unwrap();
        let missing = tmp.path().join("does_not_exist_12345");
        let opts = ScanOptions {
            roots: vec![missing],
            ..Default::default()
        };
        let report_missing = scan(&opts);
        assert!(report_missing.items.is_empty());
        assert!(!report_missing.warnings.is_empty());
    }

    #[test]
    fn utf8_arabic_filenames_never_panic() {
        // Multi-byte UTF-8 boundary regression test for `pattern_matches_ci` & GGUF matching.
        assert!(!rules::pattern_matches_ci("ملف.txt", "*.csproj"));
        assert!(rules::pattern_matches_ci("مشروع.csproj", "*.csproj"));
        assert!(rules::pattern_matches_ci("نموذج--arabic", "نموذج*"));
        assert!(!rules::pattern_matches_ci("م", "models--*"));

        let tmp = tempdir().unwrap();
        let arabic_dir = tmp.path().join("مشروع_عربي");
        fs::create_dir_all(&arabic_dir).unwrap();
        // 3 Arabic chars (6 bytes) + ".txt" (4 bytes) -> naive byte slice `len - 5` panics!
        fs::write(arabic_dir.join("ملف.txt"), b"hello").unwrap();
        fs::write(arabic_dir.join("أ.txt"), b"x").unwrap();
        let gguf_dir = arabic_dir.join("نموذج");
        fs::create_dir_all(&gguf_dir).unwrap();
        fs::write(gguf_dir.join("نموذج.gguf"), vec![1u8; 64]).unwrap();

        let opts = ScanOptions {
            roots: vec![tmp.path().to_path_buf()],
            min_age_secs: 0,
            include_ai_caches: true,
            include_global_caches: true,
            include_recent_as_review: true,
            pinned_keep_paths: Vec::new(),
            max_depth: Some(6),
        };
        let report = scan(&opts);
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].ecosystem, "Local GGUF");
        assert_eq!(report.items[0].safety, SafetyClass::ReviewFirst);
    }

    #[test]
    fn standalone_and_lm_studio_gguf_default_to_review_first_and_require_cache_ancestry() {
        let tmp = tempdir().unwrap();

        // 1. Standalone GGUF outside LM Studio
        let custom_dir = tmp.path().join("my_weights");
        fs::create_dir_all(&custom_dir).unwrap();
        fs::write(custom_dir.join("custom-finetune.gguf"), vec![1u8; 1024]).unwrap();

        // 2. Un-anchored `lm-studio` directory without `.cache` / `.lmstudio` / `AppData`
        let unanchored_lms = tmp.path().join("lm-studio").join("decoy-GGUF");
        fs::create_dir_all(&unanchored_lms).unwrap();
        fs::write(unanchored_lms.join("decoy.gguf"), vec![3u8; 1024]).unwrap();

        // 3. Properly anchored `.lmstudio/models/...` GGUF directory
        let lms_dir = tmp
            .path()
            .join(".lmstudio")
            .join("models")
            .join("org")
            .join("model-GGUF");
        fs::create_dir_all(&lms_dir).unwrap();
        fs::write(lms_dir.join("model.gguf"), vec![2u8; 1024]).unwrap();

        let opts = ScanOptions {
            roots: vec![tmp.path().to_path_buf()],
            min_age_secs: 0,
            include_ai_caches: true,
            include_global_caches: false,
            include_recent_as_review: true,
            pinned_keep_paths: Vec::new(),
            max_depth: Some(8),
        };
        let report = scan(&opts);
        assert_eq!(report.items.len(), 3, "got items: {:?}", report.items);

        let custom = report.items.iter().find(|i| i.path == custom_dir).unwrap();
        assert_eq!(custom.safety, SafetyClass::ReviewFirst);
        assert_eq!(custom.ecosystem, "Local GGUF");

        let decoy = report
            .items
            .iter()
            .find(|i| i.path == unanchored_lms)
            .unwrap();
        assert_eq!(decoy.safety, SafetyClass::ReviewFirst);
        assert_eq!(decoy.ecosystem, "Local GGUF");

        let lms = report.items.iter().find(|i| i.path == lms_dir).unwrap();
        assert_eq!(lms.safety, SafetyClass::ReviewFirst);
        assert_eq!(lms.ecosystem, "LM Studio");
    }

    #[test]
    fn detects_modern_ai_and_global_cache_targets() {
        let tmp = tempdir().unwrap();

        // 1. `.ollama/models` (leading dot, with 1 installed model + 1 unreferenced orphan blob!)
        let dot_ollama = tmp.path().join(".ollama").join("models");
        let qwen_dir = dot_ollama.join("manifests").join("local").join("qwen");
        fs::create_dir_all(&qwen_dir).unwrap();
        fs::write(
            qwen_dir.join("latest"),
            r#"{"config":{"digest":"sha256:referenced"}}"#,
        )
        .unwrap();
        fs::create_dir_all(dot_ollama.join("blobs")).unwrap();
        fs::write(dot_ollama.join("blobs").join("sha256-aaa"), vec![1u8; 512]).unwrap();

        // 2. HuggingFace Xet chunk cache (`huggingface/xet`)
        let hf_xet = tmp.path().join("huggingface").join("xet");
        fs::create_dir_all(hf_xet.join("chunk-cache")).unwrap();
        fs::write(hf_xet.join("chunk-cache").join("chunk.bin"), vec![2u8; 512]).unwrap();

        // 3. `.cache/uv` with modern versioned markers (`wheels-v6`, `simple-v16`)
        let uv_cache = tmp.path().join(".cache").join("uv");
        fs::create_dir_all(uv_cache.join("wheels-v6")).unwrap();
        fs::write(uv_cache.join("wheels-v6").join("w.whl"), vec![3u8; 512]).unwrap();

        // 4. `.cache/pip` with `http-v2`
        let pip_cache = tmp.path().join(".cache").join("pip");
        fs::create_dir_all(pip_cache.join("http-v2")).unwrap();
        fs::write(pip_cache.join("http-v2").join("entry"), vec![4u8; 512]).unwrap();

        // 5. Yarn Berry (`Yarn/Berry/cache`)
        let yarn_berry = tmp.path().join("Yarn").join("Berry").join("cache");
        fs::create_dir_all(&yarn_berry).unwrap();
        fs::write(yarn_berry.join("lodash-npm.zip"), vec![5u8; 512]).unwrap();

        // 6. `.pnpm-store`
        let pnpm_store = tmp.path().join(".pnpm-store");
        fs::create_dir_all(pnpm_store.join("v10")).unwrap();
        fs::write(pnpm_store.join("v10").join("index"), vec![6u8; 512]).unwrap();

        // 7. `.bun/install/cache`
        let bun_cache = tmp.path().join(".bun").join("install").join("cache");
        fs::create_dir_all(bun_cache.join("react@19.0.0@@@1")).unwrap();
        fs::write(
            bun_cache.join("react@19.0.0@@@1").join("pkg.tgz"),
            vec![7u8; 512],
        )
        .unwrap();

        // 8. `go-build`
        let go_build = tmp.path().join("go-build");
        fs::create_dir_all(go_build.join("00")).unwrap();
        fs::write(go_build.join("trim.txt"), b"1700000000").unwrap();
        fs::write(go_build.join("00").join("obj"), vec![8u8; 512]).unwrap();

        // 9. Custom Cargo home registry cache (`my_cargo/registry/cache`)
        let cargo_reg = tmp.path().join("my_cargo").join("registry").join("cache");
        fs::create_dir_all(cargo_reg.join("index.crates.io-6f17d22bba15001f")).unwrap();
        fs::write(
            cargo_reg
                .join("index.crates.io-6f17d22bba15001f")
                .join("serde.crate"),
            vec![9u8; 512],
        )
        .unwrap();

        // 10. NuGet v3-cache (`NuGet/v3-cache`)
        let nuget_v3 = tmp.path().join("NuGet").join("v3-cache");
        fs::create_dir_all(&nuget_v3).unwrap();
        fs::write(nuget_v3.join("index.json"), vec![10u8; 512]).unwrap();

        let opts = ScanOptions {
            roots: vec![tmp.path().to_path_buf()],
            min_age_secs: 0,
            include_ai_caches: true,
            include_global_caches: true,
            include_recent_as_review: true,
            pinned_keep_paths: Vec::new(),
            max_depth: Some(8),
        };
        let report = scan(&opts);
        let found_paths: Vec<&Path> = report.items.iter().map(|i| i.path.as_path()).collect();
        for expected in [
            dot_ollama.as_path(),
            hf_xet.as_path(),
            uv_cache.as_path(),
            pip_cache.as_path(),
            yarn_berry.as_path(),
            pnpm_store.as_path(),
            bun_cache.as_path(),
            go_build.as_path(),
            cargo_reg.as_path(),
            nuget_v3.as_path(),
        ] {
            assert!(
                found_paths.contains(&expected),
                "expected {:?} to be detected; found: {:?}",
                expected,
                found_paths
            );
        }
    }

    #[test]
    fn overlapping_and_duplicate_scan_roots_never_double_count() {
        let tmp = tempdir().unwrap();
        let proj = tmp.path().join("ws").join("app");
        let target = proj.join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(proj.join("Cargo.toml"), "[package]\nname=\"app\"\n").unwrap();
        fs::write(target.join("CACHEDIR.TAG"), "Signature: test").unwrap();
        fs::write(target.join("blob.bin"), vec![1u8; 4096]).unwrap();

        let opts = ScanOptions {
            roots: vec![
                tmp.path().to_path_buf(),
                tmp.path().join("ws"),
                proj.clone(),
                tmp.path().to_path_buf(),
            ],
            min_age_secs: 0,
            include_ai_caches: false,
            include_global_caches: false,
            include_recent_as_review: true,
            pinned_keep_paths: Vec::new(),
            max_depth: Some(8),
        };
        let report = scan(&opts);
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].path, target);
    }

    #[test]
    fn cross_subdirectory_parallel_hardlink_dedup_is_exact() {
        let tmp = tempdir().unwrap();
        let cand = tmp.path().join("target");
        let sub0 = cand.join("sub0");
        let sub1 = cand.join("sub1");
        let sub2 = cand.join("sub2");
        let sub3 = cand.join("sub3");
        for d in [&sub0, &sub1, &sub2, &sub3] {
            fs::create_dir_all(d).unwrap();
        }

        // Cross-subdir intra-candidate hardlink (sub0/shared.bin <-> sub2/shared.bin)
        let intra_a = sub0.join("shared.bin");
        let intra_b = sub2.join("shared.bin");
        fs::write(&intra_a, vec![0x11u8; 65_536]).unwrap();
        fs::hard_link(&intra_a, &intra_b).unwrap();

        // Unique file in sub3
        fs::write(sub3.join("unique.bin"), vec![0x22u8; 32_768]).unwrap();

        // External hardlink in sub1 pointing outside candidate
        let ext_dir = tmp.path().join("ext_store");
        fs::create_dir_all(&ext_dir).unwrap();
        let ext_src = ext_dir.join("pkg.bin");
        fs::write(&ext_src, vec![0x33u8; 65_536]).unwrap();
        fs::hard_link(&ext_src, sub1.join("ext_link.bin")).unwrap();

        let stats = disk_usage::measure_path(&cand);
        assert_eq!(stats.file_count, 4);
        assert_eq!(stats.logical_bytes, 65_536 * 3 + 32_768);
        assert_eq!(stats.physical_bytes, 65_536 * 2 + 32_768);
        assert_eq!(stats.reclaimable_bytes, 65_536 + 32_768);
        assert_eq!(stats.shared_hardlink_bytes, 65_536);
        assert_eq!(stats.hardlinked_files, 1);
    }

    #[test]
    fn rust_worktree_target_requires_cargo_toml_and_not_bare_git() {
        let tmp = tempdir().unwrap();

        // Non-Rust git repo with target/debug/deps must NOT match without Cargo.toml
        let decoy = tmp.path().join("not_rust");
        fs::create_dir_all(decoy.join(".git")).unwrap();
        fs::create_dir_all(decoy.join("target").join("debug").join("deps")).unwrap();

        // Real Rust worktree with .git + Cargo.toml + target/debug/deps MUST match with Cargo.toml anchor
        let rust_wt = tmp.path().join("real_rust_wt");
        fs::create_dir_all(rust_wt.join(".git")).unwrap();
        fs::write(rust_wt.join("Cargo.toml"), "[package]\nname=\"wt\"\n").unwrap();
        fs::create_dir_all(rust_wt.join("target").join("debug").join("deps")).unwrap();

        let opts = ScanOptions {
            roots: vec![tmp.path().to_path_buf()],
            min_age_secs: 0,
            include_ai_caches: false,
            include_global_caches: false,
            include_recent_as_review: true,
            pinned_keep_paths: Vec::new(),
            max_depth: Some(6),
        };
        let report = scan(&opts);
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].path, rust_wt.join("target"));
        assert!(report.items[0]
            .anchor_proof
            .starts_with("anchor: Cargo.toml"));
    }

    #[cfg(windows)]
    #[test]
    fn reparse_root_and_junction_cycles_never_traverse_or_loop() {
        use std::process::Command;

        let tmp = tempdir().unwrap();
        let canary = tmp.path().join("canary_outside");
        fs::create_dir_all(&canary).unwrap();
        fs::write(canary.join("secret.dat"), vec![0x99u8; 4096]).unwrap();

        // 1. Rust project where target/ itself is an NTFS junction pointing to canary_outside
        //    (which has NO CACHEDIR.TAG!) -> must still surface as ReviewFirst with 0 bytes.
        let proj = tmp.path().join("ws").join("junc_proj");
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join("Cargo.toml"), "[package]\nname=\"jp\"\n").unwrap();
        let target_junc = proj.join("target");
        let st = Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                &target_junc.to_string_lossy(),
                &canary.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(st.success());

        // 2. Junction cycle inside project root + inside Ollama manifests
        let cyc_proj = tmp.path().join("ws").join("cycle_proj");
        fs::create_dir_all(cyc_proj.join("target")).unwrap();
        fs::write(cyc_proj.join("Cargo.toml"), "[package]\nname=\"cp\"\n").unwrap();
        fs::write(cyc_proj.join("target").join("CACHEDIR.TAG"), "sig").unwrap();
        let proj_loop = cyc_proj.join("self_loop");
        let st2 = Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                &proj_loop.to_string_lossy(),
                &cyc_proj.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(st2.success());

        let ollama = tmp.path().join("ws").join(".ollama").join("models");
        let reg = ollama.join("manifests").join("registry.ollama.ai");
        fs::create_dir_all(&reg).unwrap();
        fs::create_dir_all(ollama.join("blobs")).unwrap();
        let ollama_loop = reg.join("loop_back");
        let st3 = Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                &ollama_loop.to_string_lossy(),
                &ollama.join("manifests").to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(st3.success());

        let opts = ScanOptions {
            roots: vec![tmp.path().join("ws")],
            min_age_secs: 0,
            include_ai_caches: true,
            include_global_caches: false,
            include_recent_as_review: true,
            pinned_keep_paths: Vec::new(),
            max_depth: Some(8),
        };
        let report = scan(&opts);

        let junc_item = report
            .items
            .iter()
            .find(|i| i.path == target_junc)
            .expect("reparse-root project target should surface as ReviewFirst");
        assert!(junc_item.is_reparse_root);
        assert_eq!(junc_item.safety, SafetyClass::ReviewFirst);
        assert_eq!(junc_item.logical_bytes, 0);
        assert_eq!(junc_item.reclaimable_bytes, 0);
        assert_eq!(junc_item.file_count, 0);

        assert!(report
            .items
            .iter()
            .any(|i| i.path == cyc_proj.join("target")));
        assert!(report.items.iter().any(|i| i.path == ollama));
    }

    #[test]
    fn directory_named_like_file_anchor_is_not_matched() {
        let tmp = tempdir().unwrap();

        // A directory named `app.py` (NOT a file!) next to `__pycache__/x.pyc` must NOT match.
        let fake_py = tmp.path().join("fake_py");
        fs::create_dir_all(fake_py.join("app.py")).unwrap();
        fs::create_dir_all(fake_py.join("__pycache__")).unwrap();
        fs::write(fake_py.join("__pycache__").join("x.pyc"), b"pyc").unwrap();

        // A directory named `Cargo.toml` (NOT a file!) next to `target/CACHEDIR.TAG` must NOT match.
        let fake_rs = tmp.path().join("fake_rs");
        fs::create_dir_all(fake_rs.join("Cargo.toml")).unwrap();
        fs::create_dir_all(fake_rs.join("target")).unwrap();
        fs::write(fake_rs.join("target").join("CACHEDIR.TAG"), "sig").unwrap();

        let opts = ScanOptions {
            roots: vec![tmp.path().to_path_buf()],
            min_age_secs: 0,
            include_ai_caches: false,
            include_global_caches: false,
            include_recent_as_review: true,
            pinned_keep_paths: Vec::new(),
            max_depth: Some(6),
        };
        let report = scan(&opts);
        assert!(
            report.items.is_empty(),
            "directories masquerading as manifest file anchors must not match: {:?}",
            report.items
        );
    }

    #[test]
    #[ignore = "micro-benchmark; run with `cargo test -p buildreap-core --release perf_benchmark_workspace_scan -- --ignored --nocapture`"]
    fn perf_benchmark_workspace_scan() {
        use std::time::Instant;

        let tmp = tempdir().unwrap();
        // 100 synthetic source directories x 40 files = 4,000 files (non-artifact dirs).
        for d in 0..100usize {
            let src_dir = tmp.path().join(format!("repo_{d:03}")).join("src");
            fs::create_dir_all(&src_dir).unwrap();
            for f in 0..40usize {
                fs::write(src_dir.join(format!("module_{f:02}.rs")), b"// src").unwrap();
            }
        }

        let opts = ScanOptions {
            roots: vec![tmp.path().to_path_buf()],
            min_age_secs: 0,
            include_ai_caches: false,
            include_global_caches: false,
            include_recent_as_review: true,
            pinned_keep_paths: Vec::new(),
            max_depth: Some(6),
        };
        let t0 = Instant::now();
        let report = scan(&opts);
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert!(report.items.is_empty());
        assert!(report.dirs_visited >= 200);
        println!(
            "BENCH buildreap scan_4k_files={elapsed_ms:.2}ms dirs={}",
            report.dirs_visited
        );
    }

    #[test]
    fn dirty_git_protects_worktrees_submodules_monorepos_and_deep_edits() {
        use std::process::Command;

        let tmp = tempdir().unwrap();

        let git_run = |cwd: &Path, args: &[&str]| {
            let st = Command::new("git")
                .args(["-c", "user.name=Test", "-c", "user.email=test@example.com"])
                .args(args)
                .current_dir(cwd)
                .status()
                .unwrap();
            assert!(st.success(), "git {:?} failed in {:?}", args, cwd);
        };

        // 1. Monorepo with sub-package `packages/web/node_modules`:
        //    First clean -> SafeStale at min_age_secs=0; then dirty at monorepo root -> ReviewFirst!
        let mono = tmp.path().join("monorepo");
        let pkg_web = mono.join("packages").join("web");
        fs::create_dir_all(pkg_web.join("node_modules").join(".bin")).unwrap();
        fs::write(mono.join(".gitignore"), "node_modules/\ntarget/\n").unwrap();
        fs::write(pkg_web.join("package.json"), r#"{"name":"web"}"#).unwrap();
        fs::write(mono.join("README.md"), "# Monorepo\n").unwrap();
        git_run(&mono, &["init", "-q"]);
        git_run(&mono, &["add", "."]);
        git_run(&mono, &["commit", "-q", "-m", "clean init"]);

        let clean_report = scan(&ScanOptions {
            roots: vec![mono.clone()],
            min_age_secs: 0,
            include_ai_caches: false,
            include_global_caches: false,
            include_recent_as_review: true,
            pinned_keep_paths: Vec::new(),
            max_depth: Some(8),
        });
        let clean_nm = clean_report
            .items
            .iter()
            .find(|i| i.path == pkg_web.join("node_modules"))
            .unwrap();
        assert_eq!(clean_nm.safety, SafetyClass::SafeStale);

        // Add an untracked file in monorepo root -> sub-package `packages/web/node_modules` MUST become ReviewFirst!
        fs::write(mono.join("uncommitted_notes.md"), "WIP").unwrap();
        let dirty_mono_report = scan(&ScanOptions {
            roots: vec![mono.clone()],
            min_age_secs: 0,
            include_ai_caches: false,
            include_global_caches: false,
            include_recent_as_review: false, // Even with include_recent_as_review=false, dirty Git MUST surface as ReviewFirst!
            pinned_keep_paths: Vec::new(),
            max_depth: Some(8),
        });
        let dirty_nm = dirty_mono_report
            .items
            .iter()
            .find(|i| i.path == pkg_web.join("node_modules"))
            .unwrap();
        assert_eq!(dirty_nm.safety, SafetyClass::ReviewFirst);
        assert!(dirty_nm.safety_reason.contains("Dirty Git repository"));

        // 2. Linked Git worktree (`.git` is a regular file containing `gitdir: ...`)!
        let main_repo = tmp.path().join("wt_main");
        fs::create_dir_all(main_repo.join("src")).unwrap();
        fs::write(main_repo.join(".gitignore"), "/target/\n").unwrap();
        fs::write(
            main_repo.join("Cargo.toml"),
            "[package]\nname=\"wtm\"\nversion=\"0.1.0\"\n",
        )
        .unwrap();
        fs::write(main_repo.join("src/lib.rs"), "pub fn base() {}\n").unwrap();
        git_run(&main_repo, &["init", "-q"]);
        git_run(&main_repo, &["add", "."]);
        git_run(&main_repo, &["commit", "-q", "-m", "base"]);

        let linked_wt = tmp.path().join("wt_linked");
        git_run(
            &main_repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "feat-branch",
                &linked_wt.to_string_lossy(),
            ],
        );
        assert!(
            linked_wt.join(".git").is_file(),
            "linked worktree must use .git pointer file"
        );
        fs::create_dir_all(linked_wt.join("target")).unwrap();
        fs::write(linked_wt.join("target/CACHEDIR.TAG"), "sig").unwrap();

        // Clean linked worktree -> SafeStale at min_age_secs=0
        assert!(matches!(
            check_git_dirty_status(&linked_wt),
            GitRepoStatus::Clean { .. }
        ));
        // Dirty linked worktree -> Dirty & shielded as ReviewFirst!
        fs::write(linked_wt.join("src/lib.rs"), "pub fn dirty_wt() {}\n").unwrap();
        assert!(matches!(
            check_git_dirty_status(&linked_wt),
            GitRepoStatus::Dirty { .. }
        ));
        let wt_report = scan(&ScanOptions {
            roots: vec![linked_wt.clone()],
            min_age_secs: 0,
            include_ai_caches: false,
            include_global_caches: false,
            include_recent_as_review: true,
            pinned_keep_paths: Vec::new(),
            max_depth: Some(6),
        });
        let wt_item = wt_report
            .items
            .iter()
            .find(|i| i.path == linked_wt.join("target"))
            .unwrap();
        assert_eq!(wt_item.safety, SafetyClass::ReviewFirst);

        // 3. Corrupt `.git` gitdir pointer file -> fails closed as Uncertain -> ReviewFirst!
        let corrupt_wt = tmp.path().join("corrupt_wt");
        fs::create_dir_all(corrupt_wt.join("target")).unwrap();
        fs::write(
            corrupt_wt.join(".git"),
            "gitdir: /nonexistent/gitdir/path\n",
        )
        .unwrap();
        fs::write(corrupt_wt.join("Cargo.toml"), "[package]\nname=\"c\"\n").unwrap();
        fs::write(corrupt_wt.join("target/CACHEDIR.TAG"), "sig").unwrap();
        assert!(matches!(
            check_git_dirty_status(&corrupt_wt),
            GitRepoStatus::Uncertain { .. }
        ));
        let corrupt_report = scan(&ScanOptions {
            roots: vec![corrupt_wt.clone()],
            min_age_secs: 0,
            include_ai_caches: false,
            include_global_caches: false,
            include_recent_as_review: true,
            pinned_keep_paths: Vec::new(),
            max_depth: Some(6),
        });
        assert_eq!(corrupt_report.items[0].safety, SafetyClass::ReviewFirst);

        // 4. Depth-4 source edit (`crates/engine/src/deep/mod.rs`) detected by newest_working_tree_mtime
        //    even when root `Cargo.toml` and `target/CACHEDIR.TAG` are 30 days old!
        let deep_proj = tmp.path().join("deep_non_git");
        let deep_src = deep_proj
            .join("crates")
            .join("engine")
            .join("src")
            .join("deep");
        fs::create_dir_all(&deep_src).unwrap();
        fs::create_dir_all(deep_proj.join("target")).unwrap();
        let deep_toml = deep_proj.join("Cargo.toml");
        let deep_tag = deep_proj.join("target/CACHEDIR.TAG");
        fs::write(&deep_toml, "[package]\nname=\"deep\"\n").unwrap();
        fs::write(&deep_tag, "sig").unwrap();
        let thirty_days_ago =
            std::time::SystemTime::now() - std::time::Duration::from_secs(30 * 86_400);
        fs::OpenOptions::new()
            .write(true)
            .open(&deep_toml)
            .unwrap()
            .set_modified(thirty_days_ago)
            .unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&deep_tag)
            .unwrap()
            .set_modified(thirty_days_ago)
            .unwrap();
        fs::write(deep_src.join("mod.rs"), "pub fn edited_deep() {}\n").unwrap();
        let (epoch, src_desc) = compute_project_activity_epoch_secs(&deep_proj);
        assert!(epoch > 0);
        assert!(
            src_desc.contains("crates/engine/src/deep/mod.rs"),
            "expected depth-4 source edit detection, got: {}",
            src_desc
        );
        let deep_report = scan(&ScanOptions {
            roots: vec![deep_proj.clone()],
            min_age_secs: 14 * 86_400,
            include_ai_caches: false,
            include_global_caches: false,
            include_recent_as_review: true,
            pinned_keep_paths: Vec::new(),
            max_depth: Some(6),
        });
        assert_eq!(deep_report.items[0].safety, SafetyClass::ReviewFirst);
    }

    #[test]
    fn unanchored_whisper_torch_and_agent_dirs_never_match_while_anchored_do() {
        let tmp = tempdir().unwrap();

        // Decoys that MUST NEVER match (research checkpoints, ML source code, project tmp):
        let research_whisper = tmp.path().join("Research").join("whisper");
        fs::create_dir_all(&research_whisper).unwrap();
        fs::write(research_whisper.join("best.pt"), vec![1u8; 2048]).unwrap();

        let ml_repo_torch = tmp.path().join("code").join("my-ml").join("torch");
        fs::create_dir_all(ml_repo_torch.join("kernels")).unwrap();
        fs::write(ml_repo_torch.join("kernels").join("attn.cu"), b"__global__").unwrap();

        let repo_agent_tmp = tmp.path().join("Projects").join("antigravity").join("tmp");
        fs::create_dir_all(&repo_agent_tmp).unwrap();
        fs::write(repo_agent_tmp.join("fixture.json"), b"{}").unwrap();

        // Legitimate `.cache`-anchored caches that MUST match:
        let real_whisper = tmp.path().join(".cache").join("whisper");
        fs::create_dir_all(&real_whisper).unwrap();
        fs::write(real_whisper.join("large-v3.pt"), vec![2u8; 2048]).unwrap();

        let real_torch = tmp.path().join(".cache").join("torch");
        fs::create_dir_all(real_torch.join("hub").join("checkpoints")).unwrap();
        fs::write(
            real_torch
                .join("hub")
                .join("checkpoints")
                .join("resnet.pth"),
            vec![3u8; 2048],
        )
        .unwrap();

        let real_agent = tmp
            .path()
            .join(".cache")
            .join("antigravity")
            .join("browser_sandbox");
        fs::create_dir_all(&real_agent).unwrap();
        fs::write(real_agent.join("session.log"), b"ok").unwrap();

        let report = scan(&ScanOptions {
            roots: vec![tmp.path().to_path_buf()],
            min_age_secs: 0,
            include_ai_caches: true,
            include_global_caches: true,
            include_recent_as_review: true,
            pinned_keep_paths: Vec::new(),
            max_depth: Some(8),
        });

        let paths: Vec<&Path> = report.items.iter().map(|i| i.path.as_path()).collect();
        assert!(!paths.contains(&research_whisper.as_path()));
        assert!(!paths.contains(&ml_repo_torch.as_path()));
        assert!(!paths.contains(&repo_agent_tmp.as_path()));
        assert!(paths.contains(&real_whisper.as_path()));
        assert!(paths.contains(&real_torch.as_path()));
        assert!(paths.contains(&real_agent.as_path()));

        // Also test live rule verification (`BR-C1`): forged `project_root: None` on decoys or project rules fails!
        assert!(verify_non_project_rule_target(&research_whisper, "ai-pytorch-whisper").is_err());
        assert!(verify_non_project_rule_target(&ml_repo_torch, "ai-pytorch-whisper").is_err());
        assert!(verify_non_project_rule_target(&real_whisper, "rust-cargo-target").is_err());
        assert!(verify_non_project_rule_target(&real_whisper, "unknown-rule").is_err());
        assert!(verify_non_project_rule_target(&real_whisper, "ai-pytorch-whisper").is_ok());
        assert!(verify_non_project_rule_target(&real_torch, "ai-pytorch-whisper").is_ok());
        assert!(verify_non_project_rule_target(&real_agent, "ai-agent-scratch-cache").is_ok());
    }

    #[test]
    fn appdata_local_temp_descendants_never_falsely_anchor_ai_caches() {
        let tmp = tempdir().unwrap();
        let appdata_local = tmp.path().join("AppData").join("Local");

        // Nested under AppData/Local/Temp — must NOT inherit AppData cache ancestry!
        let temp_job = appdata_local.join("Temp").join("job1");
        let temp_whisper = temp_job.join("Research").join("whisper");
        fs::create_dir_all(&temp_whisper).unwrap();
        fs::write(temp_whisper.join("best.pt"), vec![1u8; 2048]).unwrap();

        let temp_agent = temp_job.join("Projects").join("antigravity").join("tmp");
        fs::create_dir_all(&temp_agent).unwrap();
        fs::write(temp_agent.join("fixture.json"), b"{}").unwrap();

        let temp_lms = temp_job.join("lm-studio").join("decoy-GGUF");
        fs::create_dir_all(&temp_lms).unwrap();
        fs::write(temp_lms.join("decoy.gguf"), vec![1u8; 1024]).unwrap();

        // Direct children of AppData/Local — MUST anchor legitimately!
        let direct_whisper = appdata_local.join("whisper");
        fs::create_dir_all(&direct_whisper).unwrap();
        fs::write(direct_whisper.join("small.pt"), vec![2u8; 2048]).unwrap();

        let direct_agent = appdata_local.join("claude-code").join("cache");
        fs::create_dir_all(&direct_agent).unwrap();
        fs::write(direct_agent.join("index.json"), b"{}").unwrap();

        let direct_lms = appdata_local
            .join("LM Studio")
            .join("models")
            .join("org")
            .join("model-GGUF");
        fs::create_dir_all(&direct_lms).unwrap();
        fs::write(direct_lms.join("model.gguf"), vec![2u8; 1024]).unwrap();

        let report = scan(&ScanOptions {
            roots: vec![appdata_local],
            min_age_secs: 0,
            include_ai_caches: true,
            include_global_caches: true,
            include_recent_as_review: true,
            pinned_keep_paths: Vec::new(),
            max_depth: Some(10),
        });

        let paths: Vec<&Path> = report.items.iter().map(|i| i.path.as_path()).collect();
        assert!(!paths.contains(&temp_whisper.as_path()));
        assert!(!paths.contains(&temp_agent.as_path()));
        assert!(paths.contains(&direct_whisper.as_path()));
        assert!(paths.contains(&direct_agent.as_path()));

        let decoy = report.items.iter().find(|i| i.path == temp_lms).unwrap();
        assert_eq!(decoy.ecosystem, "Local GGUF");

        let real_lms = report.items.iter().find(|i| i.path == direct_lms).unwrap();
        assert_eq!(real_lms.ecosystem, "LM Studio");
    }

    #[cfg(unix)]
    #[test]
    fn reparse_scan_roots_warn_and_skip_protected_or_direct_cache_targets() {
        let tmp = tempdir().unwrap();

        // 1. Symlink pointing into `.git` -> must be skipped with warning!
        let git_secret = tmp.path().join("repo").join(".git");
        fs::create_dir_all(&git_secret).unwrap();
        let link_to_git = tmp.path().join("git_link");
        std::os::unix::fs::symlink(&git_secret, &link_to_git).unwrap();

        // 2. Symlink pointing directly to `.npm` cache -> must NOT emit the symlink root as a deletable cache!
        let real_npm = tmp.path().join("real_home").join(".npm");
        fs::create_dir_all(real_npm.join("_cacache")).unwrap();
        let npm_link = tmp.path().join(".npm");
        std::os::unix::fs::symlink(&real_npm, &npm_link).unwrap();

        // 3. Broken symlink -> must warn gracefully without panicking.
        let broken_link = tmp.path().join("broken_root");
        std::os::unix::fs::symlink(tmp.path().join("missing_dest"), &broken_link).unwrap();

        let report = scan(&ScanOptions {
            roots: vec![link_to_git, npm_link.clone(), broken_link],
            min_age_secs: 0,
            include_ai_caches: true,
            include_global_caches: true,
            include_recent_as_review: true,
            pinned_keep_paths: Vec::new(),
            max_depth: Some(6),
        });
        assert!(
            !report.items.iter().any(|i| i.path == npm_link),
            "symlinked scan root itself must not be emitted as a deletable cache target"
        );
        assert!(
            report.warnings.len() >= 3,
            "warnings: {:?}",
            report.warnings
        );
    }
}
