use crate::disk_usage::{join_rel_path, meta_is_reparse, system_time_to_epoch, win_fs_path};
use crate::model::{ArtifactCategory, RuleDescriptor, SafetyClass, ScanOptions};
use std::path::{Component, Path};

/// Known developer/runtime executables tracked by the active-project shield.
const TRACKED_PROCESS_NAMES: &[&str] = &[
    "rustc.exe",
    "cargo.exe",
    "node.exe",
    "bun.exe",
    "python.exe",
    "python3.exe",
    "dotnet.exe",
    "java.exe",
    "devenv.exe",
    "code.exe",
    "ollama.exe",
    "unity.exe",
    "unrealeditor.exe",
];

#[derive(Debug, Clone)]
pub struct RunningProcess {
    pub pid: u32,
    pub exe_name_lower: String,
    pub normalized_image_path: String,
}

#[derive(Debug, Clone, Default)]
pub struct ActiveProcessSnapshot {
    processes: Vec<RunningProcess>,
}

impl ActiveProcessSnapshot {
    pub fn capture() -> Self {
        #[cfg(windows)]
        {
            Self {
                processes: snapshot_processes_windows(),
            }
        }
        #[cfg(not(windows))]
        {
            Self::default()
        }
    }

    /// Check if any running tracked executable image resides inside `candidate_path`
    /// or `project_root` (avoids false-locking every project just because `node.exe`
    /// or `code.exe` is running globally elsewhere).
    pub fn find_in_tree_lock(
        &self,
        candidate_path: &Path,
        project_root: Option<&Path>,
    ) -> Option<String> {
        if self.processes.is_empty() {
            return None;
        }
        let cand_norm = normalize_path_for_match(candidate_path);
        let cand_canon_norm = std::fs::symlink_metadata(win_fs_path(candidate_path))
            .is_ok_and(|m| !meta_is_reparse(&m))
            .then(|| {
                std::fs::canonicalize(win_fs_path(candidate_path))
                    .ok()
                    .map(|c| normalize_path_for_match(&c))
                    .filter(|c| c != &cand_norm)
            })
            .flatten();

        let proj_norm = project_root.map(normalize_path_for_match);
        let proj_canon_norm = project_root.and_then(|proj| {
            std::fs::symlink_metadata(win_fs_path(proj))
                .is_ok_and(|m| !meta_is_reparse(&m))
                .then(|| {
                    std::fs::canonicalize(win_fs_path(proj))
                        .ok()
                        .map(|c| normalize_path_for_match(&c))
                        .filter(|c| proj_norm.as_deref() != Some(c.as_str()))
                })
                .flatten()
        });

        for proc in &self.processes {
            if proc.normalized_image_path.is_empty() {
                continue;
            }
            if path_starts_with_norm(&proc.normalized_image_path, &cand_norm)
                || cand_canon_norm
                    .as_deref()
                    .is_some_and(|c| path_starts_with_norm(&proc.normalized_image_path, c))
            {
                return Some(format!(
                    "Running process {} (PID {}) inside artifact path",
                    proc.exe_name_lower, proc.pid
                ));
            }
            let in_project = proj_norm
                .as_deref()
                .is_some_and(|p| path_starts_with_norm(&proc.normalized_image_path, p))
                || proj_canon_norm
                    .as_deref()
                    .is_some_and(|p| path_starts_with_norm(&proc.normalized_image_path, p));
            if in_project
                && matches!(
                    proc.exe_name_lower.as_str(),
                    "python.exe"
                        | "python3.exe"
                        | "node.exe"
                        | "bun.exe"
                        | "dotnet.exe"
                        | "rustc.exe"
                        | "cargo.exe"
                        | "java.exe"
                )
            {
                return Some(format!(
                    "Running project process {} (PID {}) inside project",
                    proc.exe_name_lower, proc.pid
                ));
            }
        }
        None
    }

    /// Check if `ollama.exe` is currently running (protects active model store).
    pub fn find_ollama_serving(&self) -> Option<String> {
        for proc in &self.processes {
            if proc.exe_name_lower == "ollama.exe" {
                return Some(format!("Ollama server running (PID {})", proc.pid));
            }
        }
        None
    }
}

/// Normalize a path string for case-insensitive prefix matching on Windows
/// (handles `\\?\`, mixed-case `\\?\UNC\`, forward slashes, and trailing separators).
pub fn normalize_path_for_match(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let unified_raw = raw.replace('/', "\\");
    let stripped = if unified_raw.len() >= 8
        && unified_raw.as_bytes()[..8].eq_ignore_ascii_case(br"\\?\unc\")
    {
        format!(r"\\{}", &unified_raw[8..])
    } else if let Some(rest) = unified_raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        unified_raw
    };

    let trimmed = stripped.trim_end_matches('\\');
    if cfg!(windows) {
        if trimmed.len() == 2 && trimmed.ends_with(':') {
            format!("{}\\", trimmed.to_ascii_lowercase())
        } else {
            trimmed.to_ascii_lowercase()
        }
    } else {
        stripped
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_string()
    }
}

pub fn path_starts_with_norm(child_norm: &str, ancestor_norm: &str) -> bool {
    if ancestor_norm.is_empty() {
        return false;
    }
    if child_norm == ancestor_norm {
        return true;
    }
    let sep = if cfg!(windows) { '\\' } else { '/' };
    if ancestor_norm.ends_with(sep) {
        child_norm.starts_with(ancestor_norm)
    } else {
        child_norm.starts_with(ancestor_norm)
            && child_norm.as_bytes().get(ancestor_norm.len()) == Some(&(sep as u8))
    }
}

pub fn is_pinned_path_norm(
    candidate_path: &Path,
    project_root: Option<&Path>,
    is_reparse_root: bool,
    pinned_keep_norm: &[String],
) -> bool {
    if pinned_keep_norm.is_empty() {
        return false;
    }
    let cand_norm = normalize_path_for_match(candidate_path);
    let proj_norm = project_root.map(normalize_path_for_match);

    for keep_norm in pinned_keep_norm {
        if path_starts_with_norm(&cand_norm, keep_norm) {
            return true;
        }
        if let Some(ref p_norm) = proj_norm {
            if path_starts_with_norm(p_norm, keep_norm) {
                return true;
            }
        }
    }

    // Also check canonical target/project paths (only when keep_list is non-empty and
    // target itself is NOT a reparse root) so scanning through an ancestor junction or
    // 8.3 short name still respects pins on the real path at scan time.
    if !is_reparse_root {
        if let Ok(canon) = std::fs::canonicalize(win_fs_path(candidate_path)) {
            let canon_norm = normalize_path_for_match(&canon);
            if canon_norm != cand_norm
                && pinned_keep_norm
                    .iter()
                    .any(|k| path_starts_with_norm(&canon_norm, k))
            {
                return true;
            }
        }
    }
    if let Some(proj) = project_root {
        if std::fs::symlink_metadata(win_fs_path(proj)).is_ok_and(|m| !meta_is_reparse(&m)) {
            if let Ok(canon_proj) = std::fs::canonicalize(win_fs_path(proj)) {
                let canon_proj_norm = normalize_path_for_match(&canon_proj);
                if proj_norm.as_deref() != Some(canon_proj_norm.as_str())
                    && pinned_keep_norm
                        .iter()
                        .any(|k| path_starts_with_norm(&canon_proj_norm, k))
                {
                    return true;
                }
            }
        }
    }

    false
}

/// Compute project-root-only last active timestamp (pure-Rust `.git` signals + 2-level working tree).
/// Cacheable per `project_root` across multiple artifacts inside the same project.
pub fn compute_project_activity_epoch_secs(project_root: &Path) -> (i64, String) {
    let mut best = 0i64;
    let mut source = String::new();

    let git_dir = project_root.join(".git");
    if let Ok(git_meta) = std::fs::symlink_metadata(win_fs_path(&git_dir)) {
        if !meta_is_reparse(&git_meta) && git_meta.is_dir() {
            // 1. .git/logs/HEAD (reflog timestamp + mtime)
            let logs_head = git_dir.join("logs").join("HEAD");
            if let Ok(meta) = std::fs::symlink_metadata(win_fs_path(&logs_head)) {
                if !meta_is_reparse(&meta) && meta.is_file() {
                    let mt = system_time_to_epoch(meta.modified().ok());
                    if mt > best {
                        best = mt;
                        source = ".git/logs/HEAD".to_string();
                    }
                    if let Some(ts) = parse_git_reflog_latest_timestamp(&logs_head) {
                        if ts > best {
                            best = ts;
                            source = ".git/logs/HEAD commit".to_string();
                        }
                    }
                }
            }

            // 2. .git/HEAD and referenced branch file (guarded against path traversal / symlinks)
            let head_path = git_dir.join("HEAD");
            if let Ok(meta) = std::fs::symlink_metadata(win_fs_path(&head_path)) {
                if !meta_is_reparse(&meta) && meta.is_file() {
                    let mt = system_time_to_epoch(meta.modified().ok());
                    if mt > best {
                        best = mt;
                        source = ".git/HEAD".to_string();
                    }
                    if let Ok(head_contents) = std::fs::read_to_string(win_fs_path(&head_path)) {
                        if let Some(rel_ref) = head_contents.trim().strip_prefix("ref:") {
                            let rel_trimmed = rel_ref.trim();
                            let rel_path = Path::new(rel_trimmed);
                            let safe_rel = !rel_trimmed.is_empty()
                                && !rel_path.is_absolute()
                                && !rel_path.components().any(|c| {
                                    matches!(
                                        c,
                                        Component::ParentDir
                                            | Component::RootDir
                                            | Component::Prefix(_)
                                    )
                                });
                            if safe_rel {
                                let ref_path = join_rel_path(&git_dir, rel_trimmed);
                                if let Ok(rmeta) = std::fs::symlink_metadata(win_fs_path(&ref_path))
                                {
                                    if !meta_is_reparse(&rmeta) && rmeta.is_file() {
                                        let mt = system_time_to_epoch(rmeta.modified().ok());
                                        if mt > best {
                                            best = mt;
                                            source = format!(".git/{}", rel_trimmed);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 3. .git/index mtime
            let index_path = git_dir.join("index");
            if let Ok(meta) = std::fs::symlink_metadata(win_fs_path(&index_path)) {
                if !meta_is_reparse(&meta) && meta.is_file() {
                    let mt = system_time_to_epoch(meta.modified().ok());
                    if mt > best {
                        best = mt;
                        source = ".git/index".to_string();
                    }
                }
            }
        }
    }

    // 4. Working-tree source edits (2 levels deep, skipping heavy/generated dirs).
    if let Some((wt_mtime, wt_file)) = newest_working_tree_mtime(project_root, 2) {
        if wt_mtime > best {
            best = wt_mtime;
            source = format!("source edit ({})", wt_file);
        }
    }

    (best, source)
}

/// Merge candidate mtime with precomputed project activity timestamp.
pub fn merge_last_active_epoch_secs(
    project_activity: Option<&(i64, String)>,
    candidate_path: &Path,
    candidate_newest_mtime: i64,
) -> (i64, String) {
    let mut best = candidate_newest_mtime;
    let mut source = "artifact mtime".to_string();

    if let Some((proj_mtime, proj_source)) = project_activity {
        if *proj_mtime > best && !proj_source.is_empty() {
            best = *proj_mtime;
            source = proj_source.clone();
        }
    }

    // Fallback to candidate dir mtime itself if still 0.
    if best == 0 {
        if let Ok(meta) = std::fs::symlink_metadata(candidate_path) {
            best = system_time_to_epoch(meta.modified().ok());
        }
    }

    (best, source)
}

/// Compute the newest "Last Active" Unix epoch seconds for a project/artifact using:
/// 1. Pure-Rust `.git/logs/HEAD` (last timestamp entry + mtime)
/// 2. `.git/HEAD` target ref file mtime (or `.git/packed-refs`)
/// 3. `.git/index` mtime
/// 4. Dirty working-tree source edits (up to 2 levels deep, skipping heavy artifact dirs)
/// 5. Candidate/marker newest mtime
pub fn compute_last_active_epoch_secs(
    project_root: Option<&Path>,
    candidate_path: &Path,
    candidate_newest_mtime: i64,
) -> (i64, String) {
    let proj_act = project_root.map(compute_project_activity_epoch_secs);
    merge_last_active_epoch_secs(proj_act.as_ref(), candidate_path, candidate_newest_mtime)
}

fn parse_git_reflog_latest_timestamp(logs_head: &Path) -> Option<i64> {
    let contents = std::fs::read_to_string(win_fs_path(logs_head)).ok()?;
    let last_line = contents.lines().rev().find(|l| !l.trim().is_empty())?;
    // Reflog format: <old> <new> <name> <<email>> <unix_secs> <tz>\t<msg>
    let before_tab = last_line.split('\t').next()?;
    let mut parts = before_tab.split_whitespace().rev();
    let _tz = parts.next()?;
    let secs_str = parts.next()?;
    secs_str.parse::<i64>().ok()
}

fn newest_working_tree_mtime(root: &Path, max_depth: usize) -> Option<(i64, String)> {
    let mut best_mtime = 0i64;
    let mut best_name = String::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];

    while let Some((dir, depth)) = stack.pop() {
        let entries = match std::fs::read_dir(win_fs_path(&dir)) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let name_os = entry.file_name();
            let name = name_os.to_string_lossy();
            if should_skip_for_activity_scan(&name) {
                continue;
            }
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta_is_reparse(&meta) {
                continue;
            }
            if meta.is_dir() {
                if depth < max_depth {
                    stack.push((dir.join(&name_os), depth + 1));
                }
            } else if meta.is_file() {
                let mt = system_time_to_epoch(meta.modified().ok());
                if mt > best_mtime {
                    best_mtime = mt;
                    best_name = name.into_owned();
                }
            }
        }
    }

    if best_mtime > 0 {
        Some((best_mtime, best_name))
    } else {
        None
    }
}

fn should_skip_for_activity_scan(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        ".git"
            | "target"
            | "node_modules"
            | ".next"
            | ".nuxt"
            | ".output"
            | ".turbo"
            | ".vite"
            | ".parcel-cache"
            | ".svelte-kit"
            | ".astro"
            | ".angular"
            | ".venv"
            | "venv"
            | "__pycache__"
            | ".pytest_cache"
            | ".mypy_cache"
            | ".ruff_cache"
            | "bin"
            | "obj"
            | ".vs"
            | ".gradle"
            | "build"
            | "dist"
            | "library"
            | "temp"
            | "logs"
            | "intermediate"
            | "saved"
            | "deriveddatacache"
            | ".godot"
            | "vendor"
    )
}

/// Probe known runtime lockfiles inside `candidate_path` with exclusive Win32 share mode (`0`).
/// Scoped by ecosystem to avoid unnecessary Win32 metadata probes on unrelated artifacts
/// (e.g., skipping `.cargo-lock` and `UnityLockfile` probes inside Python `__pycache__`).
/// If a sharing/lock violation occurs, queries Restart Manager for the owning process name/PID.
pub fn probe_candidate_locks(candidate_path: &Path, ecosystem: &str) -> Option<String> {
    #[cfg(windows)]
    {
        let locks: &[&str] = match ecosystem {
            "Rust" | "Cargo" => &[
                ".cargo-lock",
                ".cargo-build-lock",
                "Cargo.toml.lock",
                "debug/.cargo-lock",
                "release/.cargo-lock",
                "lock",
                ".lock",
            ],
            "Unity" => &["UnityLockfile", "Temp/UnityLockfile", "lock", ".lock"],
            "Node.js" | "npm" | "pnpm" | "Yarn" | "Bun" => &[
                "package-lock.json.lock",
                "file-access.bin.lock",
                "lock",
                ".lock",
            ],
            _ => &["lock", ".lock"],
        };

        for rel in locks {
            let p = join_rel_path(candidate_path, rel);
            if std::fs::symlink_metadata(win_fs_path(&p))
                .is_ok_and(|m| !meta_is_reparse(&m) && m.is_file())
            {
                if let Some(detail) = probe_exclusive_file_lock_windows(&p) {
                    return Some(detail);
                }
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        let _ = (candidate_path, ecosystem);
        None
    }
}

/// Check if a Python `.venv`/`venv` lacks any dependency manifest/lockfile.
pub fn venv_lacks_lockfile(candidate_path: &Path, project_root: Option<&Path>) -> bool {
    let name = candidate_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if !name.eq_ignore_ascii_case(".venv") && !name.eq_ignore_ascii_case("venv") {
        return false;
    }
    let Some(root) = project_root else {
        return true;
    };
    const PY_SPECS: &[&str] = &[
        "uv.lock",
        "poetry.lock",
        "requirements.txt",
        "pyproject.toml",
        "Pipfile.lock",
    ];
    !PY_SPECS.iter().any(|f| root.join(f).is_file())
}

/// Classify a candidate according to the Active-Project Shield policy using pre-normalized pins.
/// Returns `None` only when `age_secs < opts.min_age_secs` and `!opts.include_recent_as_review`.
#[allow(clippy::too_many_arguments)]
pub fn classify_candidate_with_norm_pins(
    candidate_path: &Path,
    project_root: Option<&Path>,
    category: ArtifactCategory,
    ecosystem: &str,
    is_reparse_root: bool,
    age_secs: u64,
    active_source: &str,
    proc_snapshot: &ActiveProcessSnapshot,
    pinned_keep_norm: &[String],
    opts: &ScanOptions,
) -> Option<(SafetyClass, String, Option<String>)> {
    // 1. PinnedKeep has highest priority.
    if is_pinned_path_norm(
        candidate_path,
        project_root,
        is_reparse_root,
        pinned_keep_norm,
    ) {
        return Some((
            SafetyClass::PinnedKeep,
            "Protected by pinned keep list".to_string(),
            None,
        ));
    }

    // 2. Active locks / running in-tree processes.
    let mut lock_detail = probe_candidate_locks(candidate_path, ecosystem);
    if lock_detail.is_none() {
        lock_detail = proc_snapshot.find_in_tree_lock(candidate_path, project_root);
    }
    if lock_detail.is_none() && category == ArtifactCategory::AiModelCache && ecosystem == "Ollama"
    {
        lock_detail = proc_snapshot.find_ollama_serving();
    }
    if let Some(detail) = lock_detail {
        return Some((
            SafetyClass::LockedActive,
            format!("Active lock detected: {}", detail),
            Some(detail),
        ));
    }

    // 3. ReviewFirst guards.
    if is_reparse_root {
        return Some((
            SafetyClass::ReviewFirst,
            "Target root is a symlink/NTFS junction; excluded from automatic purge".to_string(),
            None,
        ));
    }

    if category == ArtifactCategory::ProjectArtifact
        && venv_lacks_lockfile(candidate_path, project_root)
    {
        return Some((
            SafetyClass::ReviewFirst,
            "Python virtualenv has no lockfile/manifest (uv.lock, poetry.lock, requirements.txt, pyproject.toml)".to_string(),
            None,
        ));
    }

    if age_secs < opts.min_age_secs {
        if opts.include_recent_as_review {
            let days = age_secs / 86_400;
            let min_days = opts.min_age_secs / 86_400;
            return Some((
                SafetyClass::ReviewFirst,
                format!(
                    "Recently active ({}d ago via {}; threshold {}d)",
                    days, active_source, min_days
                ),
                None,
            ));
        } else {
            return None;
        }
    }

    // 4. SafeStale!
    let days = age_secs / 86_400;
    Some((
        SafetyClass::SafeStale,
        format!("Stale for {}d (last active via {})", days, active_source),
        None,
    ))
}

/// Emit a context-aware rebuild command inspecting sibling lockfiles.
pub fn detect_rebuild_command(
    rule: &RuleDescriptor,
    project_root: Option<&Path>,
    _candidate_path: &Path,
) -> String {
    let Some(root) = project_root else {
        return rule.default_rebuild_hint.to_string();
    };

    match rule.ecosystem {
        "Node.js" | "Next.js" | "Nuxt" | "Nuxt/Nitro" | "Vite" | "Parcel" | "SvelteKit"
        | "Astro" | "Angular" | "Docusaurus" | "Expo" | "Turborepo" | "Nx" | "Webpack"
        | "Storybook" | "Vercel" | "Remix" => {
            if rule.id == "js-node-modules" {
                if root.join("pnpm-lock.yaml").is_file() {
                    return "pnpm install".to_string();
                }
                if root.join("bun.lock").is_file() || root.join("bun.lockb").is_file() {
                    return "bun install".to_string();
                }
                if root.join("yarn.lock").is_file() {
                    return "yarn install".to_string();
                }
                return "npm install".to_string();
            }
            if root.join("pnpm-lock.yaml").is_file() {
                return "pnpm build".to_string();
            }
            if root.join("bun.lock").is_file() || root.join("bun.lockb").is_file() {
                return "bun run build".to_string();
            }
            if root.join("yarn.lock").is_file() {
                return "yarn build".to_string();
            }
            rule.default_rebuild_hint.to_string()
        }
        "Python" => {
            if rule.id == "py-venv-dot" || rule.id == "py-venv-plain" {
                if root.join("uv.lock").is_file() {
                    return "uv sync".to_string();
                }
                if root.join("poetry.lock").is_file() {
                    return "poetry install".to_string();
                }
                if root.join("Pipfile.lock").is_file() {
                    return "pipenv install".to_string();
                }
                if root.join("requirements.txt").is_file() {
                    return "pip install -r requirements.txt".to_string();
                }
                if root.join("pyproject.toml").is_file() {
                    return "pip install -e .".to_string();
                }
            }
            rule.default_rebuild_hint.to_string()
        }
        "Rust" => {
            if root.join("Cargo.toml").is_file() {
                "cargo build".to_string()
            } else {
                rule.default_rebuild_hint.to_string()
            }
        }
        _ => rule.default_rebuild_hint.to_string(),
    }
}

#[cfg(windows)]
fn to_wide_null(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn snapshot_processes_windows() -> Vec<RunningProcess> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let mut out = Vec::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE {
        return out;
    }

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            let name_len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let exe_name_lower =
                String::from_utf16_lossy(&entry.szExeFile[..name_len]).to_ascii_lowercase();

            if TRACKED_PROCESS_NAMES.contains(&exe_name_lower.as_str()) {
                let mut image_path = String::new();
                let proc_handle = unsafe {
                    OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32ProcessID)
                };
                if !proc_handle.is_null() {
                    let mut buf = vec![0u16; 1024];
                    let mut size = buf.len() as u32;
                    let ok = unsafe {
                        QueryFullProcessImageNameW(proc_handle, 0, buf.as_mut_ptr(), &mut size)
                    };
                    if ok != 0 && size > 0 {
                        let raw = String::from_utf16_lossy(&buf[..size as usize]);
                        image_path = normalize_path_for_match(Path::new(&raw));
                    }
                    unsafe { CloseHandle(proc_handle) };
                }

                out.push(RunningProcess {
                    pid: entry.th32ProcessID,
                    exe_name_lower,
                    normalized_image_path: image_path,
                });
            }

            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }

    unsafe { CloseHandle(snap) };
    out
}

#[cfg(windows)]
fn probe_exclusive_file_lock_windows(file_path: &Path) -> Option<String> {
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION, GENERIC_READ,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OPEN_REPARSE_POINT, OPEN_EXISTING,
    };

    let wide = crate::disk_usage::to_win_extended_wide(file_path);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            0, // dwShareMode = 0 (exclusive probe)
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };

    if handle != INVALID_HANDLE_VALUE {
        unsafe { CloseHandle(handle) };
        return None;
    }

    let err = unsafe { GetLastError() };
    if err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION {
        let file_name = file_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("lockfile");
        if let Some(rm_detail) = restart_manager_lock_owner(file_path) {
            return Some(format!("{} locked by {}", file_name, rm_detail));
        }
        return Some(format!("Exclusive handle held on {}", file_name));
    }
    None
}

#[cfg(windows)]
fn restart_manager_lock_owner(file_path: &Path) -> Option<String> {
    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::System::RestartManager::{
        RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY,
        RM_PROCESS_INFO,
    };

    let mut session: u32 = 0;
    let mut session_key = [0u16; (CCH_RM_SESSION_KEY as usize) + 1];
    let rc = unsafe { RmStartSession(&mut session, 0, session_key.as_mut_ptr()) };
    if rc != ERROR_SUCCESS {
        return None;
    }

    let wide = to_wide_null(file_path);
    let files = [wide.as_ptr()];
    let reg_rc = unsafe {
        RmRegisterResources(
            session,
            1,
            files.as_ptr(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
        )
    };
    if reg_rc != ERROR_SUCCESS {
        unsafe { RmEndSession(session) };
        return None;
    }

    let mut needed: u32 = 0;
    let mut count: u32 = 0;
    let mut reasons: u32 = 0;
    let rc = unsafe {
        RmGetList(
            session,
            &mut needed,
            &mut count,
            std::ptr::null_mut(),
            &mut reasons,
        )
    };
    if rc != ERROR_MORE_DATA || needed == 0 {
        unsafe { RmEndSession(session) };
        return None;
    }

    let mut procs: Vec<RM_PROCESS_INFO> = vec![unsafe { std::mem::zeroed() }; needed as usize];
    count = needed;
    let rc2 = unsafe {
        RmGetList(
            session,
            &mut needed,
            &mut count,
            procs.as_mut_ptr(),
            &mut reasons,
        )
    };
    unsafe { RmEndSession(session) };

    if rc2 != ERROR_SUCCESS || count == 0 {
        return None;
    }

    let p = &procs[0];
    let name_len = p
        .strAppName
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(p.strAppName.len());
    let app_name = String::from_utf16_lossy(&p.strAppName[..name_len]);
    Some(format!("{} (PID {})", app_name, p.Process.dwProcessId))
}
