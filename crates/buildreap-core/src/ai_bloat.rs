use crate::disk_usage::{measure_files, measure_path};
use crate::model::{ArtifactCategory, CandidateItem, ScanOptions};
use crate::rules::{find_matching_marker, name_eq_ci};
use crate::shield::{classify_candidate, compute_last_active_epoch_secs, ActiveProcessSnapshot};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Returns true if `dir` matches an AI model cache, global package cache, or
/// stale AI agent cache/scratch subdir, returning the constructed `CandidateItem`
/// (or `None` if filtered out by age/options).
///
/// Returning `Some(Some(item))` means matched & emitted (do NOT recurse inside `dir`).
/// Returning `Some(None)` means matched a recognized cache/AI dir that was excluded by
/// options/age (still do NOT recurse inside `dir` to prevent mis-matching internal folders).
/// Returning `None` means not an AI/global cache directory; continue walking normally.
pub fn try_match_ai_or_global_cache(
    dir: &Path,
    dir_name: &str,
    now_secs: i64,
    proc_snapshot: &ActiveProcessSnapshot,
    opts: &ScanOptions,
) -> Option<Option<CandidateItem>> {
    let name_lower = dir_name.to_ascii_lowercase();

    // 1. HuggingFace hub model/dataset/space cache: `models--<org>--<repo>`
    let is_hf_dir = name_lower.starts_with("models--")
        || name_lower.starts_with("datasets--")
        || name_lower.starts_with("spaces--");
    if is_hf_dir
        && (dir.join("blobs").is_dir()
            || dir.join("snapshots").is_dir()
            || dir.join("refs").is_dir())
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
            proc_snapshot,
            opts,
        ));
    }

    // 2. Ollama model store: `<parent>/models` containing `manifests/` AND `blobs/`
    if name_lower == "models" && dir.join("manifests").is_dir() && dir.join("blobs").is_dir() {
        let parent_name = dir
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("");
        if name_eq_ci(parent_name, "ollama")
            || dir.join("manifests").join("registry.ollama.ai").is_dir()
        {
            if !opts.include_ai_caches {
                return Some(None);
            }
            return Some(build_ollama_store_item(dir, now_secs, proc_snapshot, opts));
        }
    }

    // 3. LM Studio / standalone GGUF model directory (contains direct `.gguf` file(s)).
    // Require an LM Studio ancestor (`lm-studio`, `lmstudio`, `.lmstudio`) to allow
    // `SafeStale`; standalone `.gguf` dirs elsewhere are always downgraded to `ReviewFirst`
    // so custom local weights can never be auto-selected or MCP-deleted.
    if dir_contains_direct_gguf(dir) {
        if !opts.include_ai_caches {
            return Some(None);
        }
        let gguf_files = list_direct_gguf_names(dir);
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
            opts,
        );
        if let Some(cand) = item
            .as_mut()
            .filter(|c| !anchored && c.safety == crate::model::SafetyClass::SafeStale)
        {
            cand.safety = crate::model::SafetyClass::ReviewFirst;
            cand.safety_reason =
                "Standalone .gguf directory outside LM Studio cache; review manually before deleting"
                    .to_string();
        }
        return Some(item);
    }

    // 4. PyTorch / Whisper / Sentence-Transformers caches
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
                proc_snapshot,
                opts,
            ));
        }
    }

    // 5. Stale AI coding agent cache/sandbox subdirs (strictly cache/tmp/browser_sandbox only!)
    if matches!(name_lower.as_str(), "cache" | "tmp" | "browser_sandbox") {
        let parent_name = dir
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(
            parent_name.as_str(),
            "claude-code" | ".claude" | ".cursor" | ".codex" | "antigravity"
        ) {
            if !opts.include_ai_caches {
                return Some(None);
            }
            let label = format!("AI agent {} ({})", dir_name, parent_name);
            let proof = format!(
                "Explicit agent cache/sandbox dir: {}/{}",
                parent_name, dir_name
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
                proc_snapshot,
                opts,
            ));
        }
    }

    // 6. Global package caches
    if let Some((rule_id, ecosystem, label, proof, rebuild)) =
        match_global_package_cache(dir, &name_lower)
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
            proc_snapshot,
            opts,
        ));
    }

    None
}

fn match_global_package_cache(
    dir: &Path,
    name_lower: &str,
) -> Option<(
    &'static str,
    &'static str,
    &'static str,
    String,
    &'static str,
)> {
    let parent_lower = dir
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let grandparent_lower = dir
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    // uv cache
    if name_lower == "cache" && parent_lower == "uv" {
        if let Some(m) = find_matching_marker(
            dir,
            &[
                "CACHEDIR.TAG",
                "archive-v0",
                "wheels-v3",
                "wheels-v4",
                "simple-v14",
            ],
        ) {
            return Some((
                "global-uv-cache",
                "uv",
                "uv global package cache",
                format!("anchor: uv + marker: cache/{}", m),
                "uv sync",
            ));
        }
    }

    // pip cache
    if name_lower == "cache" && parent_lower == "pip" {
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
    if matches!(name_lower, "npm-cache" | ".npm") {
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

    // pnpm store
    if name_lower == "store" && parent_lower == "pnpm" {
        if let Some(m) = find_matching_marker(dir, &["v3", "v10", "files", "index"]) {
            return Some((
                "global-pnpm-store",
                "pnpm",
                "pnpm content-addressable store",
                format!("anchor: pnpm + marker: store/{}", m),
                "pnpm install",
            ));
        }
    }

    // yarn cache
    if (name_lower == "cache" && parent_lower == "yarn") || name_lower == "yarn" {
        if let Some(m) = find_matching_marker(dir, &["v6", "v4", "berry", "npm-*"]) {
            return Some((
                "global-yarn-cache",
                "Yarn",
                "Yarn global cache",
                format!("marker: {}/{}", name_lower, m),
                "yarn install",
            ));
        }
    }

    // cargo registry cache / src
    if matches!(name_lower, "cache" | "src")
        && parent_lower == "registry"
        && matches!(grandparent_lower.as_str(), ".cargo" | "cargo")
    {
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
    if name_lower == "git" && matches!(parent_lower.as_str(), ".cargo" | "cargo") {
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

    // nuget global packages
    if name_lower == "packages" && matches!(parent_lower.as_str(), ".nuget" | "nuget") {
        if let Some(m) = find_matching_marker(dir, &["microsoft.*", "system.*", "newtonsoft.*"]) {
            return Some((
                "global-nuget-packages",
                "NuGet",
                "NuGet global packages",
                format!("anchor: {} + marker: packages/{}", parent_lower, m),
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
    if dir.join("blobs").is_dir() {
        parts.push("blobs/");
    }
    if dir.join("snapshots").is_dir() {
        parts.push("snapshots/");
    }
    if dir.join("refs").is_dir() {
        parts.push("refs/");
    }
    if parts.is_empty() {
        "HuggingFace hub cache".to_string()
    } else {
        format!("HuggingFace hub cache ({})", parts.join(" + "))
    }
}

fn has_gguf_ext(name: &str) -> bool {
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

fn dir_contains_direct_gguf(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let s = name.to_string_lossy();
        if has_gguf_ext(&s) && entry.path().is_file() {
            return true;
        }
    }
    false
}

fn list_direct_gguf_names(dir: &Path) -> Vec<String> {
    let mut names = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let s = entry.file_name().to_string_lossy().into_owned();
            if has_gguf_ext(&s) {
                names.push(s);
            }
        }
    }
    names.sort();
    names
}

fn build_ollama_store_item(
    models_dir: &Path,
    now_secs: i64,
    proc_snapshot: &ActiveProcessSnapshot,
    opts: &ScanOptions,
) -> Option<CandidateItem> {
    let manifests_dir = models_dir.join("manifests");
    let blobs_dir = models_dir.join("blobs");

    let mut model_names = Vec::new();
    let mut referenced_blobs: HashSet<String> = HashSet::new();
    collect_ollama_manifests(
        &manifests_dir,
        &manifests_dir,
        &mut model_names,
        &mut referenced_blobs,
    );
    model_names.sort();
    model_names.dedup();

    // Detect orphaned unreferenced sha256-* blobs.
    let mut orphan_blobs: Vec<PathBuf> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&blobs_dir) {
        for entry in entries.flatten() {
            let fname = entry.file_name().to_string_lossy().into_owned();
            if fname.starts_with("sha256-")
                && entry.path().is_file()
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
        opts,
    )
}

fn collect_ollama_manifests(
    root: &Path,
    cur: &Path,
    model_names: &mut Vec<String>,
    referenced_blobs: &mut HashSet<String>,
) {
    let Ok(entries) = std::fs::read_dir(cur) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_ollama_manifests(root, &path, model_names, referenced_blobs);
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
    opts: &ScanOptions,
) -> Option<CandidateItem> {
    let usage = measure_path(dir);
    let (last_active_epoch_secs, active_source) =
        compute_last_active_epoch_secs(None, dir, usage.newest_mtime_secs);
    let age_secs = now_secs.saturating_sub(last_active_epoch_secs).max(0) as u64;

    let (safety, safety_reason, active_lock_detail) = classify_candidate(
        dir,
        None,
        category,
        ecosystem,
        usage.is_reparse_root,
        age_secs,
        &active_source,
        proc_snapshot,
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
    hasher.update(crate::shield::normalize_path_for_match(path).as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(16);
    for b in &digest[..8] {
        hex.push_str(&format!("{:02x}", b));
    }
    hex
}
