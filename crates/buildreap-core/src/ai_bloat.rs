use crate::disk_usage::{measure_files, measure_path, meta_is_reparse, win_fs_path};
use crate::model::{ArtifactCategory, CandidateItem, SafetyClass, ScanOptions};
use crate::rules::{builtin_rules, find_matching_marker};
use crate::shield::{
    classify_candidate_with_norm_pins, compute_last_active_epoch_secs, normalize_path_for_match,
    path_starts_with_norm, ActiveProcessSnapshot,
};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Pre-captured normalized environment overrides for custom cache locations.
/// Captured once per scan so directory traversal never contends on process env locks.
#[derive(Debug, Default)]
pub struct CacheEnvOverrides {
    hf_home: Option<String>,
    ollama_models: Option<String>,
    torch_home: Option<String>,
    lms_home: Option<String>,
    lm_studio_models: Option<String>,
    xdg_cache_home: Option<String>,
    user_home: Option<String>,
    local_appdata: Option<String>,
    roaming_appdata: Option<String>,
    uv_cache_dir: Option<String>,
    pip_cache_dir: Option<String>,
    npm_config_cache: Option<String>,
    pnpm_store_dir: Option<String>,
    yarn_cache_folder: Option<String>,
    cargo_home: Option<String>,
    nuget_packages: Option<String>,
    gocache: Option<String>,
    has_any: bool,
}

impl CacheEnvOverrides {
    pub fn capture() -> Self {
        fn read_norm(var: &str) -> Option<String> {
            let val = std::env::var_os(var)?;
            if val.is_empty() {
                return None;
            }
            Some(normalize_path_for_match(Path::new(&val)))
        }
        let hf_home = read_norm("HF_HOME");
        let ollama_models = read_norm("OLLAMA_MODELS");
        let torch_home = read_norm("TORCH_HOME");
        let lms_home = read_norm("LMS_HOME");
        let lm_studio_models = read_norm("LM_STUDIO_MODELS");
        let xdg_cache_home = read_norm("XDG_CACHE_HOME");
        let user_home = read_norm("USERPROFILE").or_else(|| read_norm("HOME"));
        let local_appdata = read_norm("LOCALAPPDATA");
        let roaming_appdata = read_norm("APPDATA");
        let uv_cache_dir = read_norm("UV_CACHE_DIR");
        let pip_cache_dir = read_norm("PIP_CACHE_DIR");
        let npm_config_cache = read_norm("NPM_CONFIG_CACHE");
        let pnpm_store_dir = read_norm("PNPM_STORE_DIR");
        let yarn_cache_folder = read_norm("YARN_CACHE_FOLDER");
        let cargo_home = read_norm("CARGO_HOME");
        let nuget_packages = read_norm("NUGET_PACKAGES");
        let gocache = read_norm("GOCACHE");
        let has_any = hf_home.is_some()
            || ollama_models.is_some()
            || torch_home.is_some()
            || lms_home.is_some()
            || lm_studio_models.is_some()
            || xdg_cache_home.is_some()
            || uv_cache_dir.is_some()
            || pip_cache_dir.is_some()
            || npm_config_cache.is_some()
            || pnpm_store_dir.is_some()
            || yarn_cache_folder.is_some()
            || cargo_home.is_some()
            || nuget_packages.is_some()
            || gocache.is_some();
        Self {
            hf_home,
            ollama_models,
            torch_home,
            lms_home,
            lm_studio_models,
            xdg_cache_home,
            user_home,
            local_appdata,
            roaming_appdata,
            uv_cache_dir,
            pip_cache_dir,
            npm_config_cache,
            pnpm_store_dir,
            yarn_cache_folder,
            cargo_home,
            nuget_packages,
            gocache,
            has_any,
        }
    }

    fn matches(opt: &Option<String>, dir: &Path) -> bool {
        opt.as_deref()
            .is_some_and(|expected| normalize_path_for_match(dir) == expected)
    }

    fn matches_parent(opt: &Option<String>, dir: &Path) -> bool {
        opt.as_deref().is_some_and(|expected| {
            dir.parent()
                .is_some_and(|p| normalize_path_for_match(p) == expected)
        })
    }

    fn is_ancestor_of(opt: &Option<String>, dir: &Path) -> bool {
        opt.as_deref().is_some_and(|anc| {
            let norm = normalize_path_for_match(dir);
            path_starts_with_norm(&norm, anc)
        })
    }
}

fn is_dir_non_reparse(path: &Path) -> bool {
    std::fs::symlink_metadata(win_fs_path(path)).is_ok_and(|m| !meta_is_reparse(&m) && m.is_dir())
}

/// Returns `true` if `dir` itself is a recognized OS/user cache root:
/// `.cache`, `XDG_CACHE_HOME`, `Library/Caches`, `LOCALAPPDATA`, `APPDATA`,
/// `AppData/Local`, `AppData/Roaming`, or `cache` directly under an AppData root.
///
/// Checking the immediate cache root (rather than arbitrary ancestor depth) prevents
/// false positives on unrelated directories nested under `AppData\Local\Temp` or
/// `AppData\Local\Programs` on Windows (e.g. `AppData\Local\Temp\...\Research\whisper`).
fn is_cache_root(dir: &Path, env_overrides: &CacheEnvOverrides) -> bool {
    if CacheEnvOverrides::matches(&env_overrides.xdg_cache_home, dir)
        || CacheEnvOverrides::matches(&env_overrides.local_appdata, dir)
        || CacheEnvOverrides::matches(&env_overrides.roaming_appdata, dir)
    {
        return true;
    }

    let Some(seg) = dir.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if seg.eq_ignore_ascii_case(".cache") {
        return true;
    }
    let parent = dir.parent();
    let parent_seg = parent.and_then(|p| p.file_name()).and_then(|n| n.to_str());
    if seg.eq_ignore_ascii_case("caches")
        && parent_seg.is_some_and(|p| p.eq_ignore_ascii_case("library"))
    {
        return true;
    }
    if (seg.eq_ignore_ascii_case("local") || seg.eq_ignore_ascii_case("roaming"))
        && parent_seg.is_some_and(|p| p.eq_ignore_ascii_case("appdata"))
    {
        return true;
    }
    if seg.eq_ignore_ascii_case("cache")
        && parent.is_some_and(|p| {
            CacheEnvOverrides::matches(&env_overrides.local_appdata, p)
                || CacheEnvOverrides::matches(&env_overrides.roaming_appdata, p)
                || (p.file_name().and_then(|n| n.to_str()).is_some_and(|s| {
                    s.eq_ignore_ascii_case("local") || s.eq_ignore_ascii_case("roaming")
                }) && p
                    .parent()
                    .and_then(|gp| gp.file_name())
                    .and_then(|n| n.to_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("appdata")))
        })
    {
        return true;
    }
    false
}

/// Verify that an AI coding agent `cache`/`tmp`/`browser_sandbox` directory genuinely resides
/// directly inside `.cache`, `AppData/{Local,Roaming}`, `Library/Caches`, `XDG_CACHE_HOME`,
/// or a dot-directory (`.claude`, `.cursor`, `.codex`, `.gemini`) directly under a user home
/// profile — never inside an arbitrary repo or `AppData\Local\Temp` subdir!
fn has_agent_cache_ancestry(
    dir: &Path,
    parent_lower: &str,
    env_overrides: &CacheEnvOverrides,
) -> bool {
    let Some(parent) = dir.parent() else {
        return false;
    };
    if parent
        .parent()
        .is_some_and(|gp| is_cache_root(gp, env_overrides))
    {
        return true;
    }

    // Also allow `~/.claude/cache`, `~/.cursor/cache`, `~/.codex/tmp`, `~/.gemini/antigravity/tmp`
    // when anchored under a dot-directory directly inside the user's home directory or `Users/<user>`.
    let dot_holder = if parent_lower.starts_with('.') {
        Some(parent)
    } else {
        parent.parent().filter(|gp| {
            gp.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|s| s.starts_with('.'))
        })
    };
    let Some(dot_dir) = dot_holder else {
        return false;
    };
    let Some(profile_root) = dot_dir.parent() else {
        return false;
    };
    if CacheEnvOverrides::matches(&env_overrides.user_home, profile_root) {
        return true;
    }
    profile_root
        .parent()
        .and_then(|u| u.file_name())
        .and_then(|n| n.to_str())
        .is_some_and(|u| u.eq_ignore_ascii_case("users") || u.eq_ignore_ascii_case("home"))
}

/// Downloaded multi-GB AI model weights (`ai-huggingface-model`, `ai-ollama-models` store,
/// `ai-lm-studio-gguf`) must default to `ReviewFirst` rather than auto-`SafeStale` because
/// NTFS read access does not update `mtime` on actively used local models.
fn downgrade_downloaded_model_weights_to_review(item: &mut CandidateItem, reason: &str) {
    if item.safety == SafetyClass::SafeStale {
        item.safety = SafetyClass::ReviewFirst;
        item.safety_reason = reason.to_string();
    }
}

fn could_be_ai_or_global_cache_name(name_lower: &str) -> bool {
    name_lower.starts_with("models--")
        || name_lower.starts_with("datasets--")
        || name_lower.starts_with("spaces--")
        || matches!(
            name_lower,
            "xet"
                | "models"
                | "torch"
                | "whisper"
                | "sentence_transformers"
                | "cache"
                | "tmp"
                | "browser_sandbox"
                | "uv"
                | "pip"
                | "npm-cache"
                | ".npm"
                | "store"
                | "pnpm-store"
                | ".pnpm-store"
                | "yarn"
                | "src"
                | "git"
                | "packages"
                | "v3-cache"
                | "http-cache"
                | "caches"
                | "ms-playwright"
                | "go-build"
        )
}

/// Fast name/structure-based check for AI model caches, global package caches, or
/// stale AI agent cache/scratch subdirs. Does NOT enumerate arbitrary directories
/// for `.gguf` files (handled by `scanner.rs` in its single `read_dir` pass via
/// `build_gguf_candidate_from_names`).
///
/// Returning `Some(items)` (non-empty) means matched & emitted (do NOT recurse inside `dir`).
/// Returning `Some(vec![])` means matched a recognized cache/AI dir that was excluded by
/// options/age (still do NOT recurse inside `dir` to prevent mis-matching internal folders).
/// Returning `None` means not an AI/global cache directory; continue walking normally.
#[allow(clippy::too_many_arguments)]
pub fn try_match_ai_or_global_cache(
    dir: &Path,
    dir_name: &str,
    now_secs: i64,
    proc_snapshot: &OnceLock<ActiveProcessSnapshot>,
    pinned_keep_norm: &[String],
    env_overrides: &CacheEnvOverrides,
    opts: &ScanOptions,
) -> Option<Vec<CandidateItem>> {
    try_match_ai_or_global_cache_inner(
        dir,
        dir_name,
        now_secs,
        proc_snapshot,
        pinned_keep_norm,
        env_overrides,
        opts,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn try_match_ai_or_global_cache_inner(
    dir: &Path,
    dir_name: &str,
    now_secs: i64,
    proc_snapshot: &OnceLock<ActiveProcessSnapshot>,
    pinned_keep_norm: &[String],
    env_overrides: &CacheEnvOverrides,
    opts: &ScanOptions,
    structural_verify_rule: Option<&str>,
) -> Option<Vec<CandidateItem>> {
    let get_proc = || proc_snapshot.get_or_init(ActiveProcessSnapshot::capture);
    let name_lower = dir_name.to_ascii_lowercase();
    if !env_overrides.has_any && !could_be_ai_or_global_cache_name(&name_lower) {
        return None;
    }

    let parent_lower = dir
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let structural_match = |rule_id: &str| -> Vec<CandidateItem> {
        vec![CandidateItem {
            id: String::new(),
            path: dir.to_path_buf(),
            project_root: None,
            anchor_proof: String::new(),
            rule_id: rule_id.to_string(),
            ecosystem: String::new(),
            label: String::new(),
            category: ArtifactCategory::AiModelCache,
            safety: SafetyClass::ReviewFirst,
            safety_reason: String::new(),
            rebuild_command: String::new(),
            logical_bytes: 0,
            physical_bytes: 0,
            reclaimable_bytes: 0,
            shared_hardlink_bytes: 0,
            file_count: 0,
            hardlinked_files: 0,
            last_active_epoch_secs: 0,
            age_days: 0,
            active_lock_detail: None,
            is_reparse_root: false,
        }]
    };

    // 1. HuggingFace hub model/dataset/space cache: `models--<org>--<repo>`
    let is_hf_dir = name_lower.starts_with("models--")
        || name_lower.starts_with("datasets--")
        || name_lower.starts_with("spaces--");
    if is_hf_dir
        && (is_dir_non_reparse(&dir.join("blobs"))
            || is_dir_non_reparse(&dir.join("snapshots"))
            || is_dir_non_reparse(&dir.join("refs")))
    {
        if !opts.include_ai_caches {
            return Some(Vec::new());
        }
        if structural_verify_rule.is_some() {
            return Some(structural_match("ai-huggingface-model"));
        }
        let friendly = format_hf_friendly_name(dir_name);
        let proof = hf_proof(dir);
        let mut maybe = build_cache_item(
            dir,
            "ai-huggingface-model",
            "HuggingFace",
            friendly,
            ArtifactCategory::AiModelCache,
            proof,
            "Re-downloaded automatically by huggingface_hub".to_string(),
            now_secs,
            get_proc(),
            pinned_keep_norm,
            opts,
        );
        if let Some(ref mut item) = maybe {
            downgrade_downloaded_model_weights_to_review(
                item,
                "Downloaded HuggingFace model/dataset weights default to ReviewFirst; confirm before deleting",
            );
        }
        return Some(maybe.into_iter().collect());
    }

    // 1b. HuggingFace Xet chunk cache (`huggingface/xet` or `$HF_HOME/xet`)
    if name_lower == "xet"
        && (parent_lower == "huggingface"
            || CacheEnvOverrides::matches_parent(&env_overrides.hf_home, dir))
    {
        if let Some(m) = find_matching_marker(dir, &["chunk-cache", "staging", "logs"]) {
            if !opts.include_ai_caches {
                return Some(Vec::new());
            }
            if structural_verify_rule.is_some() {
                return Some(structural_match("ai-huggingface-xet"));
            }
            return Some(
                build_cache_item(
                    dir,
                    "ai-huggingface-xet",
                    "HuggingFace",
                    "HuggingFace Xet chunk cache".to_string(),
                    ArtifactCategory::AiModelCache,
                    format!("anchor: huggingface + marker: xet/{}", m),
                    "Re-downloaded automatically by huggingface_hub".to_string(),
                    now_secs,
                    get_proc(),
                    pinned_keep_norm,
                    opts,
                )
                .into_iter()
                .collect(),
            );
        }
    }

    // 2. Ollama model store: `<parent>/models` under `ollama` / `.ollama`, OR any custom
    // `OLLAMA_MODELS` directory containing `manifests/` + `blobs/`.
    let is_ollama_candidate =
        name_lower == "models" || CacheEnvOverrides::matches(&env_overrides.ollama_models, dir);
    if is_ollama_candidate
        && is_dir_non_reparse(&dir.join("manifests"))
        && is_dir_non_reparse(&dir.join("blobs"))
    {
        let is_named_ollama =
            name_lower == "models" && matches!(parent_lower.as_str(), "ollama" | ".ollama");
        let has_ollama_registry =
            is_dir_non_reparse(&dir.join("manifests").join("registry.ollama.ai"));
        if is_named_ollama
            || has_ollama_registry
            || CacheEnvOverrides::matches(&env_overrides.ollama_models, dir)
        {
            if !opts.include_ai_caches {
                return Some(Vec::new());
            }
            if structural_verify_rule.is_some() {
                return Some(structural_match("ai-ollama-models"));
            }
            return Some(build_ollama_store_items(
                dir,
                now_secs,
                get_proc(),
                pinned_keep_norm,
                opts,
            ));
        }
    }

    // 3. PyTorch / Whisper / Sentence-Transformers caches — STRICTLY anchored directly under
    // `.cache`, `AppData/{Local,Roaming}`, `Library/Caches`, `XDG_CACHE_HOME`, or `TORCH_HOME`!
    let has_pytorch_whisper_anchor = dir.parent().is_some_and(|p| {
        is_cache_root(p, env_overrides)
            || (name_lower == "sentence_transformers"
                && p.file_name().and_then(|n| n.to_str()).is_some_and(|s| {
                    s.eq_ignore_ascii_case("huggingface") || s.eq_ignore_ascii_case("torch")
                })
                && p.parent()
                    .is_some_and(|gp| is_cache_root(gp, env_overrides)))
    });
    if matches!(
        name_lower.as_str(),
        "torch" | "whisper" | "sentence_transformers"
    ) && (has_pytorch_whisper_anchor
        || (name_lower == "torch" && CacheEnvOverrides::matches(&env_overrides.torch_home, dir)))
    {
        let marker = if name_lower == "torch" {
            find_matching_marker(dir, &["hub/checkpoints", "hub", "kernels"])
        } else if name_lower == "whisper" {
            find_matching_marker(dir, &["*.pt", "*.pth"])
        } else {
            find_matching_marker(dir, &["models--*", "sentence-transformers_*"])
        };
        if let Some(m) = marker {
            if !opts.include_ai_caches {
                return Some(Vec::new());
            }
            if structural_verify_rule.is_some() {
                return Some(structural_match("ai-pytorch-whisper"));
            }
            let eco = if name_lower == "whisper" {
                "Whisper"
            } else if name_lower == "sentence_transformers" {
                "SentenceTransformers"
            } else {
                "PyTorch"
            };
            let label = format!("{} cache ({})", eco, dir_name);
            let proof = format!("AI model cache marker: .cache/{}/{}", dir_name, m);
            return Some(
                build_cache_item(
                    dir,
                    "ai-pytorch-whisper",
                    eco,
                    label,
                    ArtifactCategory::AiModelCache,
                    proof,
                    "Re-downloaded automatically on next model load".to_string(),
                    now_secs,
                    get_proc(),
                    pinned_keep_norm,
                    opts,
                )
                .into_iter()
                .collect(),
            );
        }
    }

    // 4. Stale AI coding agent cache/sandbox subdirs — STRICTLY anchored under
    // `.cache`, `AppData`, `XDG_CACHE_HOME`, or user home agent dot-directories!
    if matches!(name_lower.as_str(), "cache" | "tmp" | "browser_sandbox")
        && matches!(
            parent_lower.as_str(),
            "claude-code" | ".claude" | ".cursor" | ".codex" | "antigravity"
        )
        && has_agent_cache_ancestry(dir, &parent_lower, env_overrides)
    {
        if !opts.include_ai_caches {
            return Some(Vec::new());
        }
        if structural_verify_rule.is_some() {
            return Some(structural_match("ai-agent-scratch-cache"));
        }
        let label = format!("AI agent {} ({})", dir_name, parent_lower);
        let proof = format!(
            "Anchored agent cache/sandbox dir: {}/{}",
            parent_lower, dir_name
        );
        return Some(
            build_cache_item(
                dir,
                "ai-agent-scratch-cache",
                "AI Agent",
                label,
                ArtifactCategory::AiModelCache,
                proof,
                "Recreated automatically by agent runtime".to_string(),
                now_secs,
                get_proc(),
                pinned_keep_norm,
                opts,
            )
            .into_iter()
            .collect(),
        );
    }

    // 5. Global package caches
    if let Some((rule_id, ecosystem, label, proof, rebuild)) =
        match_global_package_cache(dir, &name_lower, &parent_lower, env_overrides)
    {
        if !opts.include_global_caches {
            return Some(Vec::new());
        }
        if structural_verify_rule.is_some() {
            return Some(structural_match(rule_id));
        }
        return Some(
            build_cache_item(
                dir,
                rule_id,
                ecosystem,
                label.to_string(),
                ArtifactCategory::GlobalPackageCache,
                proof,
                rebuild.to_string(),
                now_secs,
                get_proc(),
                pinned_keep_norm,
                opts,
            )
            .into_iter()
            .collect(),
        );
    }

    None
}

/// Build an LM Studio or standalone Local GGUF candidate from direct `.gguf` filenames
/// already collected during `scanner.rs`'s single `read_dir` pass.
///
/// All downloaded GGUF weight directories (both LM Studio anchored and standalone Local GGUF)
/// default to `ReviewFirst` so multi-GB model weights are never deleted without explicit review.
#[allow(clippy::too_many_arguments)]
pub fn build_gguf_candidate_from_names(
    dir: &Path,
    dir_name: &str,
    mut gguf_files: Vec<String>,
    now_secs: i64,
    proc_snapshot: &ActiveProcessSnapshot,
    pinned_keep_norm: &[String],
    env_overrides: &CacheEnvOverrides,
    opts: &ScanOptions,
) -> Option<CandidateItem> {
    if !opts.include_ai_caches || gguf_files.is_empty() {
        return None;
    }
    gguf_files.sort();
    let first_name = gguf_files
        .first()
        .cloned()
        .unwrap_or_else(|| dir_name.to_string());
    let label = if gguf_files.len() > 1 {
        format!("{} (+{} GGUF)", dir_name, gguf_files.len() - 1)
    } else {
        dir_name.to_string()
    };
    let anchored = is_lm_studio_anchored(dir, env_overrides);
    let (ecosystem, proof, rebuild, review_reason) = if anchored {
        (
            "LM Studio",
            format!("LM Studio GGUF model ({})", first_name),
            "Re-download model in LM Studio".to_string(),
            "Downloaded LM Studio GGUF model weights default to ReviewFirst; confirm before deleting",
        )
    } else {
        (
            "Local GGUF",
            format!(
                "Un-anchored local GGUF file ({}) outside LM Studio cache",
                first_name
            ),
            "Verify backup before deleting custom local GGUF weights".to_string(),
            "Standalone .gguf directory outside LM Studio cache; review manually before deleting",
        )
    };
    let mut item = build_cache_item(
        dir,
        "ai-lm-studio-gguf",
        ecosystem,
        label,
        ArtifactCategory::AiModelCache,
        proof,
        rebuild,
        now_secs,
        proc_snapshot,
        pinned_keep_norm,
        opts,
    );
    if let Some(ref mut cand) = item {
        downgrade_downloaded_model_weights_to_review(cand, review_reason);
    }
    item
}

fn match_global_package_cache(
    dir: &Path,
    name_lower: &str,
    parent_lower: &str,
    env_overrides: &CacheEnvOverrides,
) -> Option<(
    &'static str,
    &'static str,
    &'static str,
    String,
    &'static str,
)> {
    // uv cache (`AppData/Local/uv/cache`, `~/.cache/uv`, or custom `UV_CACHE_DIR`)
    let is_uv_named = (name_lower == "cache" && parent_lower == "uv")
        || (name_lower == "uv" && parent_lower == ".cache");
    if is_uv_named {
        if let Some(m) = find_matching_marker(
            dir,
            &[
                "CACHEDIR.TAG",
                "archive-v*",
                "wheels-v*",
                "simple-v*",
                "sdists-v*",
                "builds-v*",
                "git-v*",
            ],
        ) {
            return Some((
                "global-uv-cache",
                "uv",
                "uv global package cache",
                format!("anchor: uv + marker: {}/{}", name_lower, m),
                "uv sync",
            ));
        }
    } else if CacheEnvOverrides::matches(&env_overrides.uv_cache_dir, dir) {
        if let Some(m) = find_matching_marker(
            dir,
            &[
                "archive-v*",
                "wheels-v*",
                "simple-v*",
                "sdists-v*",
                "builds-v*",
            ],
        ) {
            return Some((
                "global-uv-cache",
                "uv",
                "uv global package cache",
                format!("anchor: UV_CACHE_DIR + marker: {}/{}", name_lower, m),
                "uv sync",
            ));
        }
    }

    // pip cache (`AppData/Local/pip/Cache`, `~/.cache/pip`, or custom `PIP_CACHE_DIR`)
    let is_pip_named = (name_lower == "cache" && parent_lower == "pip")
        || (name_lower == "pip" && parent_lower == ".cache")
        || CacheEnvOverrides::matches(&env_overrides.pip_cache_dir, dir);
    if is_pip_named {
        if let Some(m) = find_matching_marker(dir, &["http", "http-v2", "wheels", "selfcheck"]) {
            return Some((
                "global-pip-cache",
                "pip",
                "pip global package cache",
                format!("anchor: pip + marker: {}/{}", name_lower, m),
                "pip install -r requirements.txt",
            ));
        }
    }

    // npm cache
    if matches!(name_lower, "npm-cache" | ".npm")
        || CacheEnvOverrides::matches(&env_overrides.npm_config_cache, dir)
    {
        if let Some(m) = find_matching_marker(dir, &["_cacache", "_npx"]) {
            return Some((
                "global-npm-cache",
                "npm",
                "npm global cache",
                format!("marker: {}/{}", name_lower, m),
                "npm install",
            ));
        }
    }

    // pnpm store (`AppData/Local/pnpm/store`, `pnpm-store`, `.pnpm-store`, or `PNPM_STORE_DIR`)
    if (name_lower == "store" && parent_lower == "pnpm")
        || matches!(name_lower, "pnpm-store" | ".pnpm-store")
        || CacheEnvOverrides::matches(&env_overrides.pnpm_store_dir, dir)
    {
        if let Some(m) = find_matching_marker(dir, &["v3", "v10", "files", "index"]) {
            return Some((
                "global-pnpm-store",
                "pnpm",
                "pnpm content-addressable store",
                format!("anchor: pnpm + marker: {}/{}", name_lower, m),
                "pnpm install",
            ));
        }
    }

    // yarn cache (classic `Yarn/Cache`, `~/.cache/yarn`, Yarn Berry `Yarn/Berry/cache`, or `YARN_CACHE_FOLDER`)
    if name_lower == "cache" && parent_lower == "berry" {
        let grandparent_lower = dir
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if grandparent_lower == "yarn" {
            if let Some(m) = find_matching_marker(dir, &["*.zip", "*.cjs", "metadata", "v6", "v4"])
            {
                return Some((
                    "global-yarn-cache",
                    "Yarn",
                    "Yarn Berry global cache",
                    format!("anchor: yarn/berry + marker: cache/{}", m),
                    "yarn install",
                ));
            }
        }
    }
    if (name_lower == "cache" && parent_lower == "yarn")
        || (name_lower == "yarn" && parent_lower == ".cache")
        || CacheEnvOverrides::matches(&env_overrides.yarn_cache_folder, dir)
    {
        if let Some(m) = find_matching_marker(dir, &["v6", "v4", "berry", "npm-*", "*.zip"]) {
            return Some((
                "global-yarn-cache",
                "Yarn",
                "Yarn global cache",
                format!("marker: {}/{}", name_lower, m),
                "yarn install",
            ));
        }
    }

    // cargo registry cache / src (supports standard `.cargo`, `cargo`, and custom `CARGO_HOME`)
    if matches!(name_lower, "cache" | "src") && parent_lower == "registry" {
        if let Some(m) = find_matching_marker(dir, &["index.crates.io-*", "github.com-*"]) {
            return Some((
                "global-cargo-registry",
                "Cargo",
                "Cargo registry cache",
                format!("anchor: cargo/registry + marker: {}/{}", name_lower, m),
                "cargo fetch",
            ));
        }
    }

    // cargo git cache
    if name_lower == "git"
        && (matches!(parent_lower, ".cargo" | "cargo")
            || CacheEnvOverrides::matches_parent(&env_overrides.cargo_home, dir))
    {
        if let Some(m) = find_matching_marker(dir, &["checkouts", "db", "CACHEDIR.TAG"]) {
            return Some((
                "global-cargo-git",
                "Cargo",
                "Cargo git checkout cache",
                format!("anchor: {} + marker: git/{}", parent_lower, m),
                "cargo fetch",
            ));
        }
    }

    // nuget global packages & HTTP v3 cache
    if (name_lower == "packages" && matches!(parent_lower, ".nuget" | "nuget"))
        || CacheEnvOverrides::matches(&env_overrides.nuget_packages, dir)
    {
        if let Some(m) = find_matching_marker(
            dir,
            &[
                "microsoft.*",
                "system.*",
                "newtonsoft.*",
                "runtime.*",
                "*.nupkg",
            ],
        ) {
            return Some((
                "global-nuget-packages",
                "NuGet",
                "NuGet global packages",
                format!("anchor: {} + marker: packages/{}", parent_lower, m),
                "dotnet restore",
            ));
        }
    }
    if matches!(name_lower, "v3-cache" | "http-cache") && matches!(parent_lower, ".nuget" | "nuget")
    {
        if let Some(m) = find_matching_marker(dir, &["*.dat", "*.bin", "index.json"]) {
            return Some((
                "global-nuget-packages",
                "NuGet",
                "NuGet HTTP cache",
                format!("anchor: {} + marker: {}/{}", parent_lower, name_lower, m),
                "dotnet restore",
            ));
        }
    }

    // gradle global caches
    if name_lower == "caches" && parent_lower == ".gradle" {
        if let Some(m) = find_matching_marker(
            dir,
            &["modules-2", "jars-9", "transforms-3", "transforms-4"],
        ) {
            return Some((
                "global-gradle-caches",
                "Gradle",
                "Gradle global caches",
                format!("anchor: .gradle + marker: caches/{}", m),
                "./gradlew build",
            ));
        }
    }

    // Playwright browsers
    if name_lower == "ms-playwright" {
        if let Some(m) = find_matching_marker(dir, &["chromium-*", "firefox-*", "webkit-*"]) {
            return Some((
                "global-playwright-browsers",
                "Playwright",
                "Playwright browser cache",
                format!("marker: ms-playwright/{}", m),
                "npx playwright install",
            ));
        }
    }

    // Bun global install cache (`~/.bun/install/cache`)
    if name_lower == "cache" && parent_lower == "install" {
        let grandparent_lower = dir
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(grandparent_lower.as_str(), ".bun" | "bun") {
            if let Some(m) = find_matching_marker(dir, &["@*", "*@@@*", "*.npm", "bun.lock"]) {
                return Some((
                    "global-bun-cache",
                    "Bun",
                    "Bun global install cache",
                    format!("anchor: .bun/install + marker: cache/{}", m),
                    "bun install",
                ));
            }
        }
    }

    // Go build cache (`%LOCALAPPDATA%/go-build` or `GOCACHE`)
    if (name_lower == "go-build" || CacheEnvOverrides::matches(&env_overrides.gocache, dir))
        && is_dir_non_reparse(&dir.join("00"))
    {
        if let Some(m) = find_matching_marker(dir, &["trim.txt", "README"]) {
            return Some((
                "global-go-build-cache",
                "Go",
                "Go build cache",
                format!("marker: {}/{} + 00/", name_lower, m),
                "go build ./...",
            ));
        }
    }

    None
}

fn format_hf_friendly_name(dir_name: &str) -> String {
    let (kind, rest) = if let Some(r) = dir_name.strip_prefix("models--") {
        ("HF Model", r)
    } else if let Some(r) = dir_name.strip_prefix("datasets--") {
        ("HF Dataset", r)
    } else if let Some(r) = dir_name.strip_prefix("spaces--") {
        ("HF Space", r)
    } else {
        ("HF Cache", dir_name)
    };

    let parts: Vec<&str> = rest.split("--").filter(|p| !p.is_empty()).collect();
    if parts.len() >= 2 {
        format!("{} ({}/{})", parts[1..].join("/"), parts[0], kind)
    } else {
        format!("{} ({})", rest, kind)
    }
}

fn hf_proof(dir: &Path) -> String {
    let mut parts = Vec::new();
    if is_dir_non_reparse(&dir.join("blobs")) {
        parts.push("blobs/");
    }
    if is_dir_non_reparse(&dir.join("snapshots")) {
        parts.push("snapshots/");
    }
    if is_dir_non_reparse(&dir.join("refs")) {
        parts.push("refs/");
    }
    if parts.is_empty() {
        "HuggingFace hub cache".to_string()
    } else {
        format!("HuggingFace hub cache ({})", parts.join(" + "))
    }
}

pub fn has_gguf_ext(name: &str) -> bool {
    name.rsplit_once('.')
        .is_some_and(|(stem, ext)| !stem.is_empty() && ext.eq_ignore_ascii_case("gguf"))
}

/// Requires `~/.lmstudio`, `LMS_HOME`/`LM_STUDIO_MODELS`, OR `lm-studio`/`lmstudio`/`LM Studio`
/// inside `.cache`, `AppData`, or `Library/Caches` (never an arbitrary folder named `lm-studio`).
fn is_lm_studio_anchored(dir: &Path, env_overrides: &CacheEnvOverrides) -> bool {
    if CacheEnvOverrides::is_ancestor_of(&env_overrides.lms_home, dir)
        || CacheEnvOverrides::is_ancestor_of(&env_overrides.lm_studio_models, dir)
    {
        return true;
    }
    if dir.ancestors().any(|anc| {
        anc.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|seg| seg.eq_ignore_ascii_case(".lmstudio"))
    }) {
        return true;
    }
    dir.ancestors().any(|anc| {
        let is_lms_seg = anc.file_name().and_then(|n| n.to_str()).is_some_and(|seg| {
            seg.eq_ignore_ascii_case("lm-studio")
                || seg.eq_ignore_ascii_case("lmstudio")
                || seg.eq_ignore_ascii_case("lm studio")
        });
        is_lms_seg
            && anc
                .parent()
                .is_some_and(|p| is_cache_root(p, env_overrides))
    })
}

fn build_ollama_store_items(
    models_dir: &Path,
    now_secs: i64,
    proc_snapshot: &ActiveProcessSnapshot,
    pinned_keep_norm: &[String],
    opts: &ScanOptions,
) -> Vec<CandidateItem> {
    let manifests_dir = models_dir.join("manifests");
    let blobs_dir = models_dir.join("blobs");

    let mut model_names = Vec::new();
    let mut referenced_blobs: HashSet<String> = HashSet::new();
    collect_ollama_manifests(
        &manifests_dir,
        &manifests_dir,
        0,
        &mut model_names,
        &mut referenced_blobs,
    );
    model_names.sort();
    model_names.dedup();

    // Detect orphaned unreferenced sha256-* blobs (never following symlinks/reparse points).
    let mut orphan_blobs: Vec<PathBuf> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(win_fs_path(&blobs_dir)) {
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta_is_reparse(&meta) || !meta.is_file() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().into_owned();
            if fname.starts_with("sha256-")
                && !referenced_blobs.contains(&fname.to_ascii_lowercase())
            {
                orphan_blobs.push(entry.path());
            }
        }
    }
    orphan_blobs.sort();

    let orphan_aggregate = if !orphan_blobs.is_empty() {
        Some(measure_files(&orphan_blobs))
    } else {
        None
    };

    let mut emitted = Vec::with_capacity(orphan_blobs.len() + 1);

    // 1. Emit each unreferenced `sha256-*` orphan blob separately so stale orphan layers can
    //    be safely reclaimed without deleting `models/` or any active Ollama model!
    for blob_path in &orphan_blobs {
        let blob_usage = measure_files(std::slice::from_ref(blob_path));
        let (last_active_epoch_secs, active_source) =
            compute_last_active_epoch_secs(None, blob_path, blob_usage.newest_mtime_secs);
        let age_secs = now_secs.saturating_sub(last_active_epoch_secs).max(0) as u64;
        if let Some((safety, safety_reason, active_lock_detail)) = classify_candidate_with_norm_pins(
            blob_path,
            None,
            ArtifactCategory::AiModelCache,
            "Ollama",
            blob_usage.is_reparse_root,
            age_secs,
            &active_source,
            None,
            proc_snapshot,
            pinned_keep_norm,
            opts,
        ) {
            let fname = blob_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("sha256-orphan");
            let short: String = fname.chars().take(19).collect();
            emitted.push(CandidateItem {
                id: stable_item_id("ai-ollama-models", blob_path),
                path: blob_path.clone(),
                project_root: None,
                anchor_proof: format!(
                    "Unreferenced Ollama blob in blobs/{} (0 manifests reference digest)",
                    fname
                ),
                rule_id: "ai-ollama-models".to_string(),
                ecosystem: "Ollama".to_string(),
                label: format!("Ollama Orphan Blob ({})", short),
                category: ArtifactCategory::AiModelCache,
                safety,
                safety_reason,
                rebuild_command:
                    "Unreferenced orphan blob; safe to reclaim without affecting pulled models"
                        .to_string(),
                logical_bytes: blob_usage.logical_bytes,
                physical_bytes: blob_usage.physical_bytes,
                reclaimable_bytes: blob_usage.reclaimable_bytes,
                shared_hardlink_bytes: blob_usage.shared_hardlink_bytes,
                file_count: blob_usage.file_count,
                hardlinked_files: blob_usage.hardlinked_files,
                last_active_epoch_secs,
                age_days: age_secs / 86_400,
                active_lock_detail,
                is_reparse_root: blob_usage.is_reparse_root,
            });
        }
    }

    // 2. Emit referenced Ollama models store strictly as ReviewFirst (never auto-SafeStale!),
    //    subtracting separately-emitted orphan blob bytes so ScanReport totals never double-count.
    if !model_names.is_empty() || orphan_blobs.is_empty() {
        let safe_display_names: Vec<String> = model_names
            .iter()
            .map(|m| crate::sanitize::sanitize_for_display(m))
            .collect();
        let label = if safe_display_names.is_empty() {
            "Ollama Models (empty store)".to_string()
        } else if safe_display_names.len() <= 3 {
            format!("Ollama Models ({})", safe_display_names.join(", "))
        } else {
            format!(
                "Ollama Models ({}, +{} more)",
                safe_display_names[..2].join(", "),
                safe_display_names.len() - 2
            )
        };

        let mut proof = format!(
            "Ollama manifests/ + blobs/ ({} model(s), {} referenced blob(s)",
            model_names.len(),
            referenced_blobs.len()
        );
        if !orphan_blobs.is_empty() {
            let orphan_bytes = orphan_aggregate
                .as_ref()
                .map(|s| s.physical_bytes)
                .unwrap_or(0);
            proof.push_str(&format!(
                "; {} orphaned blob(s) / {} emitted separately",
                orphan_blobs.len(),
                crate::format_bytes(orphan_bytes)
            ));
        }
        proof.push(')');

        let rebuild = match model_names
            .iter()
            .find(|name| is_safe_ollama_model_ref(name))
        {
            Some(first) => format!("ollama pull {}", first),
            None => "ollama pull <model>".to_string(),
        };

        if let Some(mut store_item) = build_cache_item(
            models_dir,
            "ai-ollama-models",
            "Ollama",
            label,
            ArtifactCategory::AiModelCache,
            proof,
            rebuild,
            now_secs,
            proc_snapshot,
            pinned_keep_norm,
            opts,
        ) {
            if let Some(ref o_stats) = orphan_aggregate {
                store_item.logical_bytes = store_item
                    .logical_bytes
                    .saturating_sub(o_stats.logical_bytes);
                store_item.physical_bytes = store_item
                    .physical_bytes
                    .saturating_sub(o_stats.physical_bytes);
                store_item.reclaimable_bytes = store_item
                    .reclaimable_bytes
                    .saturating_sub(o_stats.reclaimable_bytes);
                store_item.shared_hardlink_bytes = store_item
                    .shared_hardlink_bytes
                    .saturating_sub(o_stats.shared_hardlink_bytes);
                store_item.file_count = store_item.file_count.saturating_sub(o_stats.file_count);
                store_item.hardlinked_files = store_item
                    .hardlinked_files
                    .saturating_sub(o_stats.hardlinked_files);
            }
            downgrade_downloaded_model_weights_to_review(
                &mut store_item,
                "Downloaded Ollama model store defaults to ReviewFirst; only unreferenced orphan blobs are eligible for SafeStale",
            );
            emitted.push(store_item);
        }
    }

    emitted
}

const MAX_OLLAMA_MANIFEST_DEPTH: usize = 16;

fn collect_ollama_manifests(
    root: &Path,
    cur: &Path,
    depth: usize,
    model_names: &mut Vec<String>,
    referenced_blobs: &mut HashSet<String>,
) {
    if depth > MAX_OLLAMA_MANIFEST_DEPTH {
        return;
    }
    let Ok(entries) = std::fs::read_dir(win_fs_path(cur)) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta_is_reparse(&meta) {
            continue;
        }
        let path = entry.path();
        if meta.is_dir() {
            collect_ollama_manifests(root, &path, depth + 1, model_names, referenced_blobs);
        } else if meta.is_file() {
            if let Ok(rel) = path.strip_prefix(root) {
                let comps: Vec<String> = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect();
                if comps.len() >= 2 {
                    let tag = &comps[comps.len() - 1];
                    let model = &comps[comps.len() - 2];
                    model_names.push(format!("{}:{}", model, tag));
                }
            }
            if let Ok(content) = std::fs::read_to_string(win_fs_path(&path)) {
                if let Ok(json) = serde_json::from_str::<serde_json::Value>(&content) {
                    if let Some(d) = json.pointer("/config/digest").and_then(|v| v.as_str()) {
                        referenced_blobs.insert(digest_to_blob_name(d));
                    }
                    if let Some(layers) = json.get("layers").and_then(|v| v.as_array()) {
                        for layer in layers {
                            if let Some(d) = layer.get("digest").and_then(|v| v.as_str()) {
                                referenced_blobs.insert(digest_to_blob_name(d));
                            }
                        }
                    }
                }
            }
        }
    }
}

fn digest_to_blob_name(digest: &str) -> String {
    digest.replace(':', "-").to_ascii_lowercase()
}

/// Validates that an Ollama `model:tag` reference contains strictly safe identifier
/// characters (`[A-Za-z0-9._:/-]`), starts with an alphanumeric character, contains
/// no `..`, and never embeds shell metacharacters, whitespace, quotes, or BiDi/control chars.
fn is_safe_ollama_model_ref(model_ref: &str) -> bool {
    !model_ref.is_empty()
        && model_ref.len() <= 128
        && model_ref.as_bytes()[0].is_ascii_alphanumeric()
        && !model_ref.contains("..")
        && model_ref
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'/'))
}

/// Live execution-time re-verification for plan entries whose `project_root` is `None`.
/// Rejects unknown rules, `ProjectArtifact` rules missing a `project_root`, and any directory
/// or file that does not currently satisfy the strict ancestry + internal marker invariants of
/// `rule_id` on disk.
pub fn verify_non_project_rule_target(path: &Path, rule_id: &str) -> Result<(), String> {
    let Some(rule) = builtin_rules().iter().find(|r| r.id == rule_id) else {
        return Err(format!("unknown rule_id '{}'", rule_id));
    };
    if rule.category == ArtifactCategory::ProjectArtifact {
        return Err(format!(
            "ProjectArtifact rule '{}' requires a verified project_root (got None)",
            rule_id
        ));
    }

    let meta = std::fs::symlink_metadata(win_fs_path(path))
        .map_err(|e| format!("target '{}' inaccessible: {}", path.display(), e))?;
    if meta_is_reparse(&meta) {
        return Err(format!(
            "target '{}' is a symlink/reparse point",
            path.display()
        ));
    }

    let env_overrides = CacheEnvOverrides::capture();

    // Case 1: Individual unreferenced Ollama orphan blob file (`models/blobs/sha256-<digest>`).
    if meta.is_file() {
        if rule_id != "ai-ollama-models" {
            return Err(format!(
                "file target '{}' is invalid for directory cache rule '{}'",
                path.display(),
                rule_id
            ));
        }
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("non-UTF-8 blob filename '{}'", path.display()))?;
        if !fname.starts_with("sha256-") || fname.len() <= 7 {
            return Err(format!(
                "file '{}' is not an Ollama sha256-* blob",
                path.display()
            ));
        }
        let blobs_dir = path
            .parent()
            .ok_or_else(|| "missing blobs parent".to_string())?;
        let blobs_name = blobs_dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !blobs_name.eq_ignore_ascii_case("blobs") || !is_dir_non_reparse(blobs_dir) {
            return Err(format!(
                "blob '{}' does not reside inside a regular 'blobs' directory",
                path.display()
            ));
        }
        let models_dir = blobs_dir
            .parent()
            .ok_or_else(|| "missing models parent".to_string())?;
        let manifests_dir = models_dir.join("manifests");
        if !is_dir_non_reparse(models_dir) || !is_dir_non_reparse(&manifests_dir) {
            return Err(format!(
                "Ollama store '{}' is missing manifests/ directory",
                models_dir.display()
            ));
        }
        let models_name = models_dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let store_parent = models_dir
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let valid_store = (models_name == "models"
            && matches!(store_parent.as_str(), "ollama" | ".ollama"))
            || is_dir_non_reparse(&manifests_dir.join("registry.ollama.ai"))
            || CacheEnvOverrides::matches(&env_overrides.ollama_models, models_dir);
        if !valid_store {
            return Err(format!(
                "'{}' is not an anchored Ollama models store",
                models_dir.display()
            ));
        }
        let mut names = Vec::new();
        let mut referenced = HashSet::new();
        collect_ollama_manifests(
            &manifests_dir,
            &manifests_dir,
            0,
            &mut names,
            &mut referenced,
        );
        if referenced.contains(&fname.to_ascii_lowercase()) {
            return Err(format!(
                "Ollama blob '{}' is now referenced by an installed model manifest",
                fname
            ));
        }
        return Ok(());
    }

    if !meta.is_dir() {
        return Err(format!(
            "target '{}' is neither a directory nor a verified blob file",
            path.display()
        ));
    }

    let dir_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("target '{}' has no valid directory name", path.display()))?;

    // Case 2: LM Studio / Local GGUF model directory (`ai-lm-studio-gguf`).
    if rule_id == "ai-lm-studio-gguf" {
        let entries = std::fs::read_dir(win_fs_path(path))
            .map_err(|e| format!("cannot read '{}': {}", path.display(), e))?;
        let mut has_gguf = false;
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let name_str = fname.to_string_lossy();
            if name_str.eq_ignore_ascii_case(".git") {
                return Err(format!(
                    "target '{}' is a Git repository root",
                    path.display()
                ));
            }
            let Ok(emeta) = entry.metadata() else {
                continue;
            };
            if meta_is_reparse(&emeta) || !emeta.is_file() {
                continue;
            }
            if crate::scanner::is_project_root_manifest_file(&name_str) {
                return Err(format!(
                    "target '{}' contains developer project manifest '{}'",
                    path.display(),
                    name_str
                ));
            }
            if has_gguf_ext(&name_str) {
                has_gguf = true;
            }
        }
        if !has_gguf {
            return Err(format!(
                "target '{}' contains no direct .gguf files for rule 'ai-lm-studio-gguf'",
                path.display()
            ));
        }
        return Ok(());
    }

    // Case 3: All other GlobalPackageCache and AiModelCache directory rules.
    let probe_opts = ScanOptions {
        roots: Vec::new(),
        min_age_secs: 0,
        include_ai_caches: true,
        include_global_caches: true,
        include_recent_as_review: true,
        pinned_keep_paths: Vec::new(),
        max_depth: Some(1),
    };
    let dummy_proc: OnceLock<ActiveProcessSnapshot> = OnceLock::new();
    let _ = dummy_proc.set(ActiveProcessSnapshot::default());
    let target_norm = normalize_path_for_match(path);
    if let Some(items) = try_match_ai_or_global_cache_inner(
        path,
        dir_name,
        0,
        &dummy_proc,
        &[],
        &env_overrides,
        &probe_opts,
        Some(rule_id),
    ) {
        if items.iter().any(|item| {
            item.rule_id == rule_id && normalize_path_for_match(&item.path) == target_norm
        }) {
            return Ok(());
        }
    }

    Err(format!(
        "target '{}' does not match rule '{}' markers or required cache ancestry",
        path.display(),
        rule_id
    ))
}

#[allow(clippy::too_many_arguments)]
fn build_cache_item(
    dir: &Path,
    rule_id: &str,
    ecosystem: &str,
    label: String,
    category: ArtifactCategory,
    anchor_proof: String,
    rebuild_command: String,
    now_secs: i64,
    proc_snapshot: &ActiveProcessSnapshot,
    pinned_keep_norm: &[String],
    opts: &ScanOptions,
) -> Option<CandidateItem> {
    let usage = measure_path(dir);
    let (last_active_epoch_secs, active_source) =
        compute_last_active_epoch_secs(None, dir, usage.newest_mtime_secs);
    let age_secs = now_secs.saturating_sub(last_active_epoch_secs).max(0) as u64;

    let (safety, safety_reason, active_lock_detail) = classify_candidate_with_norm_pins(
        dir,
        None,
        category,
        ecosystem,
        usage.is_reparse_root,
        age_secs,
        &active_source,
        None,
        proc_snapshot,
        pinned_keep_norm,
        opts,
    )?;

    Some(CandidateItem {
        id: stable_item_id(rule_id, dir),
        path: dir.to_path_buf(),
        project_root: None,
        anchor_proof,
        rule_id: rule_id.to_string(),
        ecosystem: ecosystem.to_string(),
        label,
        category,
        safety,
        safety_reason,
        rebuild_command,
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
    })
}

pub fn stable_item_id(rule_id: &str, path: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(rule_id.as_bytes());
    hasher.update(b"::");
    hasher.update(normalize_path_for_match(path).as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(16);
    for b in &digest[..8] {
        hex.push_str(&format!("{:02x}", b));
    }
    hex
}
