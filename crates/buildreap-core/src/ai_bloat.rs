use crate::disk_usage::{measure_files, measure_path, meta_is_reparse};
use crate::model::{ArtifactCategory, CandidateItem, SafetyClass, ScanOptions};
use crate::rules::find_matching_marker;
use crate::shield::{
    classify_candidate_with_norm_pins, compute_last_active_epoch_secs, normalize_path_for_match,
    ActiveProcessSnapshot,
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
}

fn is_dir_non_reparse(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| !meta_is_reparse(&m) && m.is_dir())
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
/// Returning `Some(Some(item))` means matched & emitted (do NOT recurse inside `dir`).
/// Returning `Some(None)` means matched a recognized cache/AI dir that was excluded by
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
) -> Option<Option<CandidateItem>> {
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
            return Some(None);
        }
        let friendly = format_hf_friendly_name(dir_name);
        let proof = hf_proof(dir);
        return Some(build_cache_item(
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
        ));
    }

    // 1b. HuggingFace Xet chunk cache (`huggingface/xet` or `$HF_HOME/xet`)
    if name_lower == "xet"
        && (parent_lower == "huggingface"
            || CacheEnvOverrides::matches_parent(&env_overrides.hf_home, dir))
    {
        if let Some(m) = find_matching_marker(dir, &["chunk-cache", "staging", "logs"]) {
            if !opts.include_ai_caches {
                return Some(None);
            }
            return Some(build_cache_item(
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
            ));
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
                return Some(None);
            }
            return Some(build_ollama_store_item(
                dir,
                now_secs,
                get_proc(),
                pinned_keep_norm,
                opts,
            ));
        }
    }

    // 3. PyTorch / Whisper / Sentence-Transformers caches
    if matches!(
        name_lower.as_str(),
        "torch" | "whisper" | "sentence_transformers"
    ) {
        let marker = if name_lower == "torch" {
            find_matching_marker(dir, &["hub/checkpoints", "hub", "kernels"])
        } else if name_lower == "whisper" {
            find_matching_marker(dir, &["*.pt", "*.pth"])
        } else {
            find_matching_marker(dir, &["models--*", "sentence-transformers_*"])
        };
        if let Some(m) = marker {
            if !opts.include_ai_caches {
                return Some(None);
            }
            let eco = if name_lower == "whisper" {
                "Whisper"
            } else if name_lower == "sentence_transformers" {
                "SentenceTransformers"
            } else {
                "PyTorch"
            };
            let label = format!("{} cache ({})", eco, dir_name);
            let proof = format!("AI model cache marker: {}/{}", dir_name, m);
            return Some(build_cache_item(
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
            ));
        }
    }

    // 4. Stale AI coding agent cache/sandbox subdirs (strictly cache/tmp/browser_sandbox only!)
    if matches!(name_lower.as_str(), "cache" | "tmp" | "browser_sandbox")
        && matches!(
            parent_lower.as_str(),
            "claude-code" | ".claude" | ".cursor" | ".codex" | "antigravity"
        )
    {
        if !opts.include_ai_caches {
            return Some(None);
        }
        let label = format!("AI agent {} ({})", dir_name, parent_lower);
        let proof = format!(
            "Explicit agent cache/sandbox dir: {}/{}",
            parent_lower, dir_name
        );
        return Some(build_cache_item(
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
        ));
    }

    // 5. Global package caches
    if let Some((rule_id, ecosystem, label, proof, rebuild)) =
        match_global_package_cache(dir, &name_lower, &parent_lower, env_overrides)
    {
        if !opts.include_global_caches {
            return Some(None);
        }
        return Some(build_cache_item(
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
        ));
    }

    None
}

/// Build an LM Studio or standalone Local GGUF candidate from direct `.gguf` filenames
/// already collected during `scanner.rs`'s single `read_dir` pass.
///
/// Standalone `.gguf` dirs outside LM Studio (`lm-studio`, `lmstudio`, `.lmstudio`)
/// are always downgraded to `ReviewFirst` so custom local weights can never be
/// auto-selected or MCP-deleted.
#[allow(clippy::too_many_arguments)]
pub fn build_gguf_candidate_from_names(
    dir: &Path,
    dir_name: &str,
    mut gguf_files: Vec<String>,
    now_secs: i64,
    proc_snapshot: &ActiveProcessSnapshot,
    pinned_keep_norm: &[String],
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
    let anchored = is_lm_studio_anchored(dir);
    let (ecosystem, proof, rebuild) = if anchored {
        (
            "LM Studio",
            format!("LM Studio GGUF model ({})", first_name),
            "Re-download model in LM Studio".to_string(),
        )
    } else {
        (
            "Local GGUF",
            format!(
                "Un-anchored local GGUF file ({}) outside LM Studio cache",
                first_name
            ),
            "Verify backup before deleting custom local GGUF weights".to_string(),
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
    if let Some(cand) = item
        .as_mut()
        .filter(|c| !anchored && c.safety == SafetyClass::SafeStale)
    {
        cand.safety = SafetyClass::ReviewFirst;
        cand.safety_reason =
            "Standalone .gguf directory outside LM Studio cache; review manually before deleting"
                .to_string();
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

fn is_lm_studio_anchored(dir: &Path) -> bool {
    dir.ancestors().any(|anc| {
        anc.file_name().and_then(|n| n.to_str()).is_some_and(|seg| {
            seg.eq_ignore_ascii_case("lm-studio")
                || seg.eq_ignore_ascii_case("lmstudio")
                || seg.eq_ignore_ascii_case(".lmstudio")
        })
    })
}

fn build_ollama_store_item(
    models_dir: &Path,
    now_secs: i64,
    proc_snapshot: &ActiveProcessSnapshot,
    pinned_keep_norm: &[String],
    opts: &ScanOptions,
) -> Option<CandidateItem> {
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
    if let Ok(entries) = std::fs::read_dir(&blobs_dir) {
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

    let orphan_stats = if !orphan_blobs.is_empty() {
        Some(measure_files(&orphan_blobs))
    } else {
        None
    };

    let label = if model_names.is_empty() {
        format!("Ollama Models ({} orphan blobs)", orphan_blobs.len())
    } else if model_names.len() <= 3 {
        format!("Ollama Models ({})", model_names.join(", "))
    } else {
        format!(
            "Ollama Models ({}, +{} more)",
            model_names[..2].join(", "),
            model_names.len() - 2
        )
    };

    let mut proof = format!(
        "Ollama manifests/ + blobs/ ({} model(s), {} referenced blob(s)",
        model_names.len(),
        referenced_blobs.len()
    );
    if !orphan_blobs.is_empty() {
        let orphan_bytes = orphan_stats.as_ref().map(|s| s.physical_bytes).unwrap_or(0);
        proof.push_str(&format!(
            ", {} orphaned blob(s) / {}",
            orphan_blobs.len(),
            crate::format_bytes(orphan_bytes)
        ));
    }
    proof.push(')');

    let rebuild = if let Some(first) = model_names.first() {
        format!("ollama pull {}", first)
    } else {
        "ollama pull <model>".to_string()
    };

    build_cache_item(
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
    )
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
    let Ok(entries) = std::fs::read_dir(cur) else {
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
            if let Ok(content) = std::fs::read_to_string(&path) {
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
