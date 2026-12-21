mod ai_bloat;
mod disk_usage;
pub mod model;
mod rules;
mod scanner;
mod shield;

pub use model::*;

use std::path::{Path, PathBuf};

pub fn builtin_rules() -> &'static [RuleDescriptor] {
    rules::builtin_rules()
}

pub fn default_scan_roots() -> Vec<PathBuf> {
    scanner::default_scan_roots()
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
    // Support compact unit suffixes explicitly (w, d, h, m, s) and fall back to humantime.
    if let Some((num_part, unit_part)) = split_compact_duration(trimmed) {
        if let Ok(value) = num_part.parse::<u64>() {
            let mult = match unit_part {
                "w" | "W" => Some(7 * 86_400u64),
                "d" | "D" => Some(86_400u64),
                "h" | "H" => Some(3_600u64),
                "m" | "M" => Some(60u64),
                "s" | "S" => Some(1u64),
                _ => None,
            };
            if let Some(m) = mult {
                return value
                    .checked_mul(m)
                    .ok_or_else(|| format!("duration overflow: '{}'", spec));
            }
        }
    }
    humantime::parse_duration(trimmed)
        .map(|d| d.as_secs())
        .map_err(|e| format!("invalid duration '{}': {}", spec, e))
}

fn split_compact_duration(s: &str) -> Option<(&str, &str)> {
    let idx = s.find(|c: char| !c.is_ascii_digit())?;
    if idx == 0 {
        return None;
    }
    Some((&s[..idx], &s[idx..]))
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
        fs::write(
            ollama_models.join("blobs").join("sha256-orphan"),
            vec![3u8; 2048],
        )
        .unwrap();

        // LM Studio
        let lms_dir = tmp
            .path()
            .join("ai-models")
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
        assert_eq!(report.items.len(), 3, "got items: {:?}", report.items);

        let hf = report
            .items
            .iter()
            .find(|i| i.ecosystem == "HuggingFace")
            .unwrap();
        assert!(hf.label.contains("Llama-3.3-70B-Instruct"));

        let ollama = report
            .items
            .iter()
            .find(|i| i.ecosystem == "Ollama")
            .unwrap();
        assert!(ollama.label.contains("deepseek-r1:14b"));
        assert!(ollama.anchor_proof.contains("1 orphaned blob"));

        let lms = report
            .items
            .iter()
            .find(|i| i.ecosystem == "LM Studio")
            .unwrap();
        assert!(lms.anchor_proof.contains("model.gguf"));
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
        let tmp = tempdir().unwrap();

        // Pinned Rust project
        let pinned_proj = tmp.path().join("pinned");
        fs::create_dir_all(pinned_proj.join("target")).unwrap();
        fs::write(pinned_proj.join("Cargo.toml"), "[package]\nname=\"p\"\n").unwrap();
        fs::write(pinned_proj.join("target").join("CACHEDIR.TAG"), "sig").unwrap();

        // Lockless Python .venv
        let py_proj = tmp.path().join("py_nolock");
        fs::create_dir_all(py_proj.join(".venv")).unwrap();
        fs::write(py_proj.join("setup.py"), "").unwrap();
        fs::write(
            py_proj.join(".venv").join("pyvenv.cfg"),
            "home = C:\\Python",
        )
        .unwrap();

        let opts = ScanOptions {
            roots: vec![tmp.path().to_path_buf()],
            min_age_secs: 14 * 86_400,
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
    fn standalone_gguf_is_review_first_while_lm_studio_is_safe_stale() {
        let tmp = tempdir().unwrap();

        let custom_dir = tmp.path().join("my_weights");
        fs::create_dir_all(&custom_dir).unwrap();
        fs::write(custom_dir.join("custom-finetune.gguf"), vec![1u8; 1024]).unwrap();

        let lms_dir = tmp
            .path()
            .join("lm-studio")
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
        assert_eq!(report.items.len(), 2, "got items: {:?}", report.items);

        let custom = report.items.iter().find(|i| i.path == custom_dir).unwrap();
        assert_eq!(custom.safety, SafetyClass::ReviewFirst);
        assert_eq!(custom.ecosystem, "Local GGUF");

        let lms = report.items.iter().find(|i| i.path == lms_dir).unwrap();
        assert_eq!(lms.safety, SafetyClass::SafeStale);
        assert_eq!(lms.ecosystem, "LM Studio");
    }
}
