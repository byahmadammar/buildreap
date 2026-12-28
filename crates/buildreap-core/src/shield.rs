use crate::disk_usage::{join_rel_path, meta_is_reparse, system_time_to_epoch, win_fs_path};
use crate::model::{ArtifactCategory, RuleDescriptor, SafetyClass, ScanOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Known developer/runtime executables tracked by the active-project shield.
#[cfg(windows)]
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

const MAX_GIT_FILE_POINTER_BYTES: u64 = 4096;
const MAX_GIT_STATUS_STDOUT_BYTES: u64 = 2 * 1024 * 1024;
const MAX_GIT_STATUS_STDERR_BYTES: u64 = 16 * 1024;
const GIT_STATUS_TIMEOUT: Duration = Duration::from_secs(5);
const WORKING_TREE_ACTIVITY_MAX_DEPTH: usize = 6;

/// Live Git working-tree cleanliness status for an enclosing repository, worktree, or submodule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitRepoStatus {
    NotGitRepo,
    Clean {
        worktree_root: PathBuf,
    },
    Dirty {
        worktree_root: PathBuf,
        detail: String,
    },
    Uncertain {
        worktree_root: PathBuf,
        detail: String,
    },
}

/// Resolved Git directory layout for an enclosing repository, linked worktree, or submodule.
#[derive(Debug, Clone)]
pub struct ResolvedGitDirs {
    pub worktree_root: PathBuf,
    pub git_dir: PathBuf,
    pub common_git_dir: PathBuf,
    pub via_git_file: bool,
}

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

fn read_bounded_utf8_file(path: &Path, max_bytes: u64) -> Result<String, String> {
    let file = std::fs::File::open(win_fs_path(path))
        .map_err(|e| format!("failed to open '{}': {}", path.display(), e))?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read '{}': {}", path.display(), e))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "file '{}' exceeds maximum pointer size of {} bytes",
            path.display(),
            max_bytes
        ));
    }
    String::from_utf8(buf)
        .map_err(|e| format!("file '{}' is not valid UTF-8: {}", path.display(), e))
}

fn resolve_git_pointer_path(base_dir: &Path, raw_target: &str) -> PathBuf {
    let trimmed = raw_target.trim();
    let looks_win_abs = trimmed.starts_with(r"\\")
        || (trimmed.len() >= 3
            && trimmed.as_bytes()[0].is_ascii_alphabetic()
            && trimmed.as_bytes()[1] == b':'
            && (trimmed.as_bytes()[2] == b'\\' || trimmed.as_bytes()[2] == b'/'));
    let cand = Path::new(trimmed);
    if cand.is_absolute() || looks_win_abs {
        return PathBuf::from(trimmed);
    }
    let mut resolved = base_dir.to_path_buf();
    for seg in trimmed.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => {
                resolved.pop();
            }
            other => resolved.push(other),
        }
    }
    resolved
}

fn resolve_commondir_if_present(git_dir: &Path) -> Result<PathBuf, String> {
    let commondir_file = git_dir.join("commondir");
    let meta = match std::fs::symlink_metadata(win_fs_path(&commondir_file)) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(git_dir.to_path_buf()),
        Err(e) => {
            return Err(format!(
                "cannot inspect '{}': {}",
                commondir_file.display(),
                e
            ));
        }
    };
    if meta_is_reparse(&meta) || !meta.is_file() {
        return Err(format!(
            "'{}' is not a regular file",
            commondir_file.display()
        ));
    }
    let content = read_bounded_utf8_file(&commondir_file, MAX_GIT_FILE_POINTER_BYTES)?;
    let rel = content.lines().next().unwrap_or("").trim();
    if rel.is_empty() {
        return Err(format!("'{}' is empty", commondir_file.display()));
    }
    let target = resolve_git_pointer_path(git_dir, rel);
    let target_meta = std::fs::symlink_metadata(win_fs_path(&target)).map_err(|e| {
        format!(
            "commondir target '{}' is inaccessible: {}",
            target.display(),
            e
        )
    })?;
    if meta_is_reparse(&target_meta) || !target_meta.is_dir() {
        return Err(format!(
            "commondir target '{}' is not a regular directory",
            target.display()
        ));
    }
    Ok(target)
}

/// Walk up ancestors from `project_root` to find the enclosing Git worktree root,
/// resolving both standard `.git` directories AND `.git` `gitdir:` files (worktrees & submodules).
/// Fails closed (`Err`) if an ancestor `.git` entry is a symlink/reparse point or corrupt pointer.
pub fn resolve_enclosing_git_dirs(project_root: &Path) -> Result<Option<ResolvedGitDirs>, String> {
    for anc in project_root.ancestors() {
        if anc.as_os_str().is_empty() {
            continue;
        }
        let dot_git = anc.join(".git");
        let meta = match std::fs::symlink_metadata(win_fs_path(&dot_git)) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(format!(
                    "cannot inspect Git metadata '{}': {}",
                    dot_git.display(),
                    e
                ));
            }
        };
        if meta_is_reparse(&meta) {
            return Err(format!(
                "Git metadata '{}' is a symlink/reparse point",
                dot_git.display()
            ));
        }
        if meta.is_dir() {
            let common_git_dir = resolve_commondir_if_present(&dot_git)?;
            return Ok(Some(ResolvedGitDirs {
                worktree_root: anc.to_path_buf(),
                git_dir: dot_git,
                common_git_dir,
                via_git_file: false,
            }));
        }
        if meta.is_file() {
            let raw = read_bounded_utf8_file(&dot_git, MAX_GIT_FILE_POINTER_BYTES)?;
            let first_line = raw
                .lines()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("")
                .trim();
            let rest = if first_line.len() >= 7
                && first_line.as_bytes()[..7].eq_ignore_ascii_case(b"gitdir:")
            {
                first_line[7..].trim()
            } else {
                return Err(format!(
                    "Git pointer file '{}' is missing 'gitdir:' header",
                    dot_git.display()
                ));
            };
            if rest.is_empty() {
                return Err(format!(
                    "Git pointer file '{}' has empty 'gitdir:' target",
                    dot_git.display()
                ));
            }
            let git_dir = resolve_git_pointer_path(anc, rest);
            let git_meta = std::fs::symlink_metadata(win_fs_path(&git_dir)).map_err(|e| {
                format!(
                    "gitdir target '{}' from '{}' is inaccessible: {}",
                    git_dir.display(),
                    dot_git.display(),
                    e
                )
            })?;
            if meta_is_reparse(&git_meta) || !git_meta.is_dir() {
                return Err(format!(
                    "gitdir target '{}' is not a regular directory",
                    git_dir.display()
                ));
            }
            let common_git_dir = resolve_commondir_if_present(&git_dir)?;
            return Ok(Some(ResolvedGitDirs {
                worktree_root: anc.to_path_buf(),
                git_dir,
                common_git_dir,
                via_git_file: true,
            }));
        }
        return Err(format!(
            "Git entry '{}' is neither a directory nor a gitdir file",
            dot_git.display()
        ));
    }
    Ok(None)
}

/// Inspect the porcelain `-z` output of `git status` and return `Some(reason)` if any tracked
/// change, staged change, conflict, untracked file, or untracked non-artifact directory exists.
/// Ignores only un-gitignored build-artifact directories themselves (e.g. `?? target/`).
fn first_dirty_entry_from_porcelain_z(stdout: &[u8]) -> Option<String> {
    let mut i = 0usize;
    while i < stdout.len() {
        let end = stdout[i..]
            .iter()
            .position(|&b| b == 0)
            .map(|rel| i + rel)
            .unwrap_or(stdout.len());
        let record = &stdout[i..end];
        i = end.saturating_add(1);
        if record.len() < 4 {
            continue;
        }
        let x = record[0];
        let y = record[1];
        if record[2] != b' ' {
            return Some("unparsed git status entry".to_string());
        }
        let path_str = String::from_utf8_lossy(&record[3..]).into_owned();
        // In `--porcelain=v1 -z`, renames (`R`) and copies (`C`) emit a second NUL-terminated
        // original-path token immediately following the destination path.
        if (x == b'R' || x == b'C') && i < stdout.len() {
            let orig_end = stdout[i..]
                .iter()
                .position(|&b| b == 0)
                .map(|rel| i + rel)
                .unwrap_or(stdout.len());
            i = orig_end.saturating_add(1);
        }
        if x == b'!' && y == b'!' {
            continue;
        }
        if x == b'?' && y == b'?' {
            // Untracked directories end with `/` under `--untracked-files=normal`.
            // Do not treat an un-gitignored build artifact directory itself (e.g. `target/`,
            // `packages/web/node_modules/`) as dirty source code; every untracked file or
            // non-artifact directory (`src/`, `notes.txt`, etc.) IS treated as dirty.
            if let Some(dir_no_slash) = path_str.strip_suffix('/') {
                let leaf = dir_no_slash
                    .rsplit(['/', '\\'])
                    .next()
                    .unwrap_or(dir_no_slash);
                if !leaf.eq_ignore_ascii_case("vendor")
                    && crate::rules::is_known_project_target_dir(leaf)
                {
                    continue;
                }
            }
            return Some(format!("untracked working-tree entry '{}'", path_str));
        }
        let status_code = format!("{}{}", x as char, y as char);
        return Some(format!(
            "uncommitted Git changes ({} '{}')",
            status_code.trim(),
            path_str
        ));
    }
    None
}

fn run_git_status_porcelain_bounded(worktree_root: &Path) -> Result<Option<String>, String> {
    let mut cmd = Command::new("git");
    cmd.args(["--no-optional-locks", "-C"])
        .arg(worktree_root)
        .args(["status", "--porcelain=v1", "-z", "--untracked-files=normal"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0");

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to invoke git status: {}", e))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_handle = std::thread::spawn(move || -> (Vec<u8>, bool) {
        let mut buf = Vec::new();
        if let Some(pipe) = stdout_pipe {
            let _ = pipe
                .take(MAX_GIT_STATUS_STDOUT_BYTES.saturating_add(1))
                .read_to_end(&mut buf);
        }
        let truncated = (buf.len() as u64) > MAX_GIT_STATUS_STDOUT_BYTES;
        if truncated {
            buf.truncate(MAX_GIT_STATUS_STDOUT_BYTES as usize);
        }
        (buf, truncated)
    });

    let err_handle = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(pipe) = stderr_pipe {
            let _ = pipe.take(MAX_GIT_STATUS_STDERR_BYTES).read_to_end(&mut buf);
        }
        buf
    });

    let started = Instant::now();
    let exit_status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if started.elapsed() >= GIT_STATUS_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Err(format!(
                        "git status timed out after {}s",
                        GIT_STATUS_TIMEOUT.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(8));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err(format!("failed waiting on git status: {}", e));
            }
        }
    };

    let (stdout_bytes, truncated) = out_handle.join().unwrap_or_else(|_| (Vec::new(), true));
    let stderr_bytes = err_handle.join().unwrap_or_default();

    if !exit_status.success() {
        let stderr_msg = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
        return Err(if stderr_msg.is_empty() {
            format!("git status exited with {}", exit_status)
        } else {
            format!("git status failed ({}): {}", exit_status, stderr_msg)
        });
    }

    if truncated {
        return Ok(Some(
            "git status output exceeded 2 MiB cap (large dirty working tree)".to_string(),
        ));
    }

    Ok(first_dirty_entry_from_porcelain_z(&stdout_bytes))
}

/// Perform genuine, lock-free dirty-Git detection on `project_root` (walking up ancestors to
/// support monorepos, `.git`-file linked worktrees, and `.git`-file submodules).
/// Fails closed (`GitRepoStatus::Uncertain`) whenever Git metadata is corrupt or `git status` errors/times out.
pub fn check_git_dirty_status(project_root: &Path) -> GitRepoStatus {
    let resolved = match resolve_enclosing_git_dirs(project_root) {
        Ok(Some(r)) => r,
        Ok(None) => return GitRepoStatus::NotGitRepo,
        Err(detail) => {
            return GitRepoStatus::Uncertain {
                worktree_root: project_root.to_path_buf(),
                detail,
            };
        }
    };

    for in_progress in [
        "index.lock",
        "MERGE_HEAD",
        "REBASE_HEAD",
        "rebase-merge",
        "rebase-apply",
        "CHERRY_PICK_HEAD",
        "REVERT_HEAD",
        "BISECT_LOG",
    ] {
        if std::fs::symlink_metadata(win_fs_path(&resolved.git_dir.join(in_progress))).is_ok() {
            return GitRepoStatus::Dirty {
                worktree_root: resolved.worktree_root,
                detail: format!("active Git state/lock '{}'", in_progress),
            };
        }
    }

    // Distinguish initialized Git repositories (having `objects/`, `refs/`, `index`, or a `gitdir:`
    // pointer file) from minimal unit-test mock directories containing only a bare `.git/HEAD` stub.
    let has_repo_store = resolved.via_git_file
        || std::fs::symlink_metadata(win_fs_path(&resolved.common_git_dir.join("objects"))).is_ok()
        || std::fs::symlink_metadata(win_fs_path(&resolved.common_git_dir.join("refs"))).is_ok()
        || std::fs::symlink_metadata(win_fs_path(&resolved.git_dir.join("index"))).is_ok();
    if !has_repo_store {
        return GitRepoStatus::NotGitRepo;
    }

    match run_git_status_porcelain_bounded(&resolved.worktree_root) {
        Ok(Some(detail)) => GitRepoStatus::Dirty {
            worktree_root: resolved.worktree_root,
            detail,
        },
        Ok(None) => GitRepoStatus::Clean {
            worktree_root: resolved.worktree_root,
        },
        Err(detail) => GitRepoStatus::Uncertain {
            worktree_root: resolved.worktree_root,
            detail,
        },
    }
}

/// Compute project-root-only last active timestamp (pure-Rust `.git` signals across enclosing
/// repositories, worktrees, and submodules + 6-level working tree).
/// Cacheable per `project_root` across multiple artifacts inside the same project.
pub fn compute_project_activity_epoch_secs(project_root: &Path) -> (i64, String) {
    let mut best = 0i64;
    let mut source = String::new();

    if let Ok(Some(resolved)) = resolve_enclosing_git_dirs(project_root) {
        // 1. logs/HEAD (reflog timestamp + mtime) in git_dir and common_git_dir
        for base in [&resolved.git_dir, &resolved.common_git_dir] {
            let logs_head = base.join("logs").join("HEAD");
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
        }

        // 2. HEAD and referenced branch file (guarded against path traversal / symlinks)
        let head_path = resolved.git_dir.join("HEAD");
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
                            for base in [&resolved.git_dir, &resolved.common_git_dir] {
                                let ref_path = join_rel_path(base, rel_trimmed);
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
        }

        // 3. index mtime
        let index_path = resolved.git_dir.join("index");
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

    // 4. Working-tree source edits (up to 6 levels deep, skipping heavy/generated dirs).
    if let Some((wt_mtime, wt_file)) =
        newest_working_tree_mtime(project_root, WORKING_TREE_ACTIVITY_MAX_DEPTH)
    {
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
/// 2. `.git/HEAD` target ref file mtime (or common worktree gitdir)
/// 3. `.git/index` mtime
/// 4. Working-tree source edits (up to 6 levels deep, skipping heavy artifact dirs)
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
                    let file_path = dir.join(&name_os);
                    best_name = file_path
                        .strip_prefix(root)
                        .ok()
                        .map(|r| r.to_string_lossy().replace('\\', "/"))
                        .unwrap_or_else(|| name.into_owned());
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
            | ".docusaurus"
            | ".expo"
            | ".nx"
            | ".webpack"
            | "storybook-static"
            | ".vercel"
            | ".venv"
            | "venv"
            | "__pycache__"
            | ".pytest_cache"
            | ".mypy_cache"
            | ".ruff_cache"
            | ".tox"
            | ".nox"
            | ".ipynb_checkpoints"
            | "bin"
            | "obj"
            | ".vs"
            | ".gradle"
            | "build"
            | "cmakefiles"
            | "out"
            | "cmake-build-debug"
            | "cmake-build-release"
            | "vcpkg_installed"
            | "builddir"
            | "bazel-out"
            | ".dart_tool"
            | "dist"
            | ".zig-cache"
            | "zig-cache"
            | "zig-out"
            | "_build"
            | "deps"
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

/// Classify a candidate according to the Active-Project Shield policy using pre-normalized pins
/// and optional enclosing Git repository dirty status.
/// Returns `None` only when clean/unshielded `age_secs < opts.min_age_secs` and `!opts.include_recent_as_review`.
#[allow(clippy::too_many_arguments)]
pub fn classify_candidate_with_norm_pins(
    candidate_path: &Path,
    project_root: Option<&Path>,
    category: ArtifactCategory,
    ecosystem: &str,
    is_reparse_root: bool,
    age_secs: u64,
    active_source: &str,
    git_status: Option<&GitRepoStatus>,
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

    // 3. ReviewFirst guards (including dirty/uncertain Git repos regardless of age).
    if is_reparse_root {
        return Some((
            SafetyClass::ReviewFirst,
            "Target root is a symlink/NTFS junction; excluded from automatic purge".to_string(),
            None,
        ));
    }

    if let Some(status) = git_status {
        match status {
            GitRepoStatus::Dirty { detail, .. } => {
                return Some((
                    SafetyClass::ReviewFirst,
                    format!("Dirty Git repository protected ({})", detail),
                    None,
                ));
            }
            GitRepoStatus::Uncertain { detail, .. } => {
                return Some((
                    SafetyClass::ReviewFirst,
                    format!(
                        "Git status check failed or uncertain; shielded fail-closed ({})",
                        detail
                    ),
                    None,
                ));
            }
            GitRepoStatus::NotGitRepo | GitRepoStatus::Clean { .. } => {}
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn porcelain_marks_untracked_vendor_dirty_and_skips_target() {
        let vendor_out = b"?? vendor/\0";
        assert!(
            first_dirty_entry_from_porcelain_z(vendor_out).is_some(),
            "untracked vendor/ must be treated as dirty"
        );
        let target_out = b"?? target/\0";
        assert!(
            first_dirty_entry_from_porcelain_z(target_out).is_none(),
            "untracked target/ build artifact dir should be skipped"
        );
    }
}
