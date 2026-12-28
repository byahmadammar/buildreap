use crate::blocklist::normalize_for_comparison;
use crate::{portable_data_dir, EngineError, KeepEntry, KeepList};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(windows)]
fn to_win32_fs_path(path: &Path) -> PathBuf {
    use crate::blocklist::normalize_windows_display_path;
    let raw = path.to_string_lossy();
    if raw.starts_with(r"\\?\") {
        return PathBuf::from(raw.replace('/', "\\"));
    }
    if raw.len() >= 240 && path.is_absolute() {
        if let Ok(disp) = normalize_windows_display_path(path) {
            if let Some(unc_rest) = disp.strip_prefix(r"\\") {
                return PathBuf::from(format!(r"\\?\UNC\{}", unc_rest));
            }
            return PathBuf::from(format!(r"\\?\{}", disp));
        }
    }
    path.to_path_buf()
}

#[cfg(not(windows))]
fn to_win32_fs_path(path: &Path) -> PathBuf {
    path.to_path_buf()
}

fn canonicalize_extended(path: &Path) -> std::io::Result<PathBuf> {
    fs::canonicalize(to_win32_fs_path(path))
}

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn resolve_data_dir(data_dir: Option<&Path>) -> PathBuf {
    data_dir
        .map(PathBuf::from)
        .unwrap_or_else(portable_data_dir)
}

fn keep_list_path(data_dir: Option<&Path>) -> PathBuf {
    resolve_data_dir(data_dir).join("keep_list.json")
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Write bytes atomically to `dest` via a sibling temporary file created exclusively
/// (`create_new(true)`), flushed via `sync_all()`, and guarded against orphan leaks on error.
pub(crate) fn atomic_write_file(dest: &Path, bytes: &[u8]) -> Result<(), EngineError> {
    use std::io::Write;

    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                EngineError::IoError(format!("failed to create '{}': {}", parent.display(), e))
            })?;
        }
    }

    let base_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("buildreap");
    let pid = std::process::id();

    let (tmp_path, mut tmp_file) = {
        let mut created = None;
        let mut last_err = None;
        for _ in 0..16 {
            let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_name = format!(".{}.tmp.{}.{}", base_name, pid, seq);
            let candidate = dest
                .parent()
                .map(|p| p.join(&tmp_name))
                .unwrap_or_else(|| PathBuf::from(&tmp_name));

            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&candidate) {
                Ok(file) => {
                    created = Some((candidate, file));
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    last_err = Some(e);
                    continue;
                }
                Err(e) => {
                    return Err(EngineError::IoError(format!(
                        "failed to create temp file '{}': {}",
                        candidate.display(),
                        e
                    )));
                }
            }
        }
        match created {
            Some(pair) => pair,
            None => {
                return Err(EngineError::IoError(format!(
                    "failed to allocate unique temp file for '{}': {}",
                    dest.display(),
                    last_err
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "name collision".to_string())
                )));
            }
        }
    };

    let mut guard = TempFileGuard::new(tmp_path.clone());

    tmp_file.write_all(bytes).map_err(|e| {
        EngineError::IoError(format!(
            "failed to write temp file '{}': {}",
            tmp_path.display(),
            e
        ))
    })?;
    tmp_file.sync_all().map_err(|e| {
        EngineError::IoError(format!(
            "failed to flush temp file '{}': {}",
            tmp_path.display(),
            e
        ))
    })?;
    drop(tmp_file);

    // On Windows, use MoveFileExW with MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH
    // for truly atomic replacement without deleting `dest` first.
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::GetLastError;
        use windows_sys::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };

        let tmp_fs = to_win32_fs_path(&tmp_path);
        let dest_fs = to_win32_fs_path(dest);
        let tmp_wide: Vec<u16> = tmp_fs
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let dest_wide: Vec<u16> = dest_fs
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let ok = unsafe {
            MoveFileExW(
                tmp_wide.as_ptr(),
                dest_wide.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(EngineError::IoError(format!(
                "failed to replace '{}' atomically (MoveFileExW error {})",
                dest.display(),
                err
            )));
        }
        guard.disarm();
        Ok(())
    }

    #[cfg(not(windows))]
    {
        fs::rename(&tmp_path, dest).map_err(|e| {
            EngineError::IoError(format!(
                "failed to replace '{}' atomically: {}",
                dest.display(),
                e
            ))
        })?;
        guard.disarm();
        Ok(())
    }
}

/// Backup a corrupt keep_list.json file to `keep_list.json.corrupt.bak` without panicking.
fn backup_corrupt_file(path: &Path, raw_bytes: &[u8]) -> Option<PathBuf> {
    let bak_path = path
        .parent()
        .map(|p| p.join("keep_list.json.corrupt.bak"))
        .unwrap_or_else(|| PathBuf::from("keep_list.json.corrupt.bak"));
    if atomic_write_file(&bak_path, raw_bytes).is_ok() {
        Some(bak_path)
    } else {
        None
    }
}

/// Load portable `keep_list.json`. If the file exists and fails to parse, atomically back it up
/// to `keep_list.json.corrupt.bak` and return an empty list with a descriptive `warning`.
pub fn load_keep_list(data_dir: Option<&Path>) -> KeepList {
    let path = keep_list_path(data_dir);
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return KeepList {
                version: 1,
                entries: Vec::new(),
                warning: None,
            };
        }
        Err(e) => {
            return KeepList {
                version: 1,
                entries: Vec::new(),
                warning: Some(format!("failed to read '{}': {}", path.display(), e)),
            };
        }
    };

    match serde_json::from_slice::<KeepList>(&bytes) {
        Ok(mut list) => {
            list.warning = None;
            list
        }
        Err(e) => {
            let backup_note = match backup_corrupt_file(&path, &bytes) {
                Some(bak) => format!("backed up corrupt file to '{}'", bak.display()),
                None => "could not write corrupt backup file".to_string(),
            };
            KeepList {
                version: 1,
                entries: Vec::new(),
                warning: Some(format!(
                    "corrupt keep_list.json ({}): {}; starting with empty keep list",
                    e, backup_note
                )),
            }
        }
    }
}

/// Persist `keep_list.json` atomically to `<data_dir>/keep_list.json`.
pub fn save_keep_list(list: &KeepList, data_dir: Option<&Path>) -> Result<PathBuf, EngineError> {
    let path = keep_list_path(data_dir);
    let serialized = serde_json::to_vec_pretty(list)
        .map_err(|e| EngineError::ConfigError(format!("failed to serialize keep_list: {}", e)))?;
    atomic_write_file(&path, &serialized)?;
    Ok(path)
}

fn resolve_keep_entry_path(path: &Path) -> Result<PathBuf, EngineError> {
    let s = path.to_string_lossy();
    let looks_windows_abs = s.starts_with(r"\\")
        || (s.len() >= 3
            && s.as_bytes()[0].is_ascii_alphabetic()
            && s.as_bytes()[1] == b':'
            && (s.as_bytes()[2] == b'\\' || s.as_bytes()[2] == b'/'));
    if path.is_absolute() || looks_windows_abs {
        return Ok(path.to_path_buf());
    }

    let cwd = std::env::current_dir().map_err(|e| {
        EngineError::ConfigError(format!(
            "cannot resolve relative keep path '{}': failed to read current working directory ({})",
            path.display(),
            e
        ))
    })?;
    let joined = cwd.join(path);
    if let Ok(canon) = fs::canonicalize(&joined) {
        return Ok(canon);
    }

    let mut normalized = PathBuf::new();
    for comp in joined.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    Ok(normalized)
}

/// Pin a path (and all its descendant paths) in `keep_list.json`.
pub fn add_keep_path(
    path: &Path,
    note: Option<String>,
    data_dir: Option<&Path>,
) -> Result<KeepList, EngineError> {
    let mut list = load_keep_list(data_dir);
    if let Some(ref warn) = list.warning {
        return Err(EngineError::ConfigError(format!(
            "refusing to modify keep_list.json while existing file is unreadable or corrupt: {}",
            warn
        )));
    }

    let resolved = resolve_keep_entry_path(path)?;
    let target_norm = normalize_for_comparison(&resolved);
    let now = chrono::Utc::now().to_rfc3339();

    if let Some(existing) = list
        .entries
        .iter_mut()
        .find(|e| normalize_for_comparison(&e.path) == target_norm)
    {
        existing.note = note;
        existing.added_at_utc = now;
    } else {
        list.entries.push(KeepEntry {
            path: resolved,
            added_at_utc: now,
            note,
        });
    }

    list.entries
        .sort_by_key(|a| normalize_for_comparison(&a.path));
    save_keep_list(&list, data_dir)?;
    Ok(list)
}

/// Unpin a path from `keep_list.json`.
pub fn remove_keep_path(path: &Path, data_dir: Option<&Path>) -> Result<KeepList, EngineError> {
    let mut list = load_keep_list(data_dir);
    if let Some(ref warn) = list.warning {
        return Err(EngineError::ConfigError(format!(
            "refusing to modify keep_list.json while existing file is unreadable or corrupt: {}",
            warn
        )));
    }

    let resolved = resolve_keep_entry_path(path)?;
    let target_norm = normalize_for_comparison(&resolved);
    let raw_norm = normalize_for_comparison(path);
    list.entries.retain(|e| {
        let en = normalize_for_comparison(&e.path);
        en != target_norm && en != raw_norm
    });
    save_keep_list(&list, data_dir)?;
    Ok(list)
}

fn norm_matches_pin_prefix(norm_target: &str, norm_entry: &str, sep: char) -> bool {
    if norm_entry.is_empty() {
        return false;
    }
    if norm_target == norm_entry {
        return true;
    }
    if norm_entry.ends_with(sep) {
        norm_target.starts_with(norm_entry)
    } else {
        norm_target.starts_with(norm_entry)
            && norm_target.as_bytes().get(norm_entry.len()) == Some(&(sep as u8))
    }
}

/// Returns `true` if `path` matches any pinned entry or resides strictly inside a pinned
/// directory (boundary-safe, case-insensitive normalized prefix match on Windows).
///
/// Symmetrically resolves canonical paths of BOTH `path` AND pinned entries (following
/// junctions/symlinks/8.3 aliases and >MAX_PATH paths) when accessible on disk so:
/// - pinning a junction alias protects the real path and any second alias, AND
/// - pinning the real path protects any junction/8.3 alias pointing to it.
pub fn is_path_pinned(path: &Path, keep_list: &KeepList) -> bool {
    if keep_list.entries.is_empty() {
        return false;
    }
    let norm_target = normalize_for_comparison(path);
    if norm_target.is_empty() {
        return false;
    }
    let sep = if cfg!(windows) || norm_target.contains('\\') {
        '\\'
    } else {
        '/'
    };

    let norm_canon_target = canonicalize_extended(path)
        .ok()
        .map(|c| normalize_for_comparison(&c))
        .filter(|c| !c.is_empty() && c != &norm_target);

    for entry in &keep_list.entries {
        let norm_entry = normalize_for_comparison(&entry.path);
        if norm_matches_pin_prefix(&norm_target, &norm_entry, sep) {
            return true;
        }
        if norm_canon_target
            .as_deref()
            .is_some_and(|ct| norm_matches_pin_prefix(ct, &norm_entry, sep))
        {
            return true;
        }
        // Also resolve canonical destination of the pinned entry (e.g. if user pinned an
        // NTFS junction or 8.3 short-name alias and later scans/cleans the real path).
        if let Ok(canon_entry) = canonicalize_extended(&entry.path) {
            let norm_canon = normalize_for_comparison(&canon_entry);
            if norm_canon != norm_entry {
                if norm_matches_pin_prefix(&norm_target, &norm_canon, sep) {
                    return true;
                }
                if norm_canon_target
                    .as_deref()
                    .is_some_and(|ct| norm_matches_pin_prefix(ct, &norm_canon, sep))
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Pre-normalized and pre-canonicalized keep-list index built once per batch
/// verification so checking `N` plan entries against `K` pinned paths performs
/// `O(K)` canonicalize syscalls instead of `O(N * K)`.
#[derive(Debug, Clone, Default)]
pub struct ResolvedKeepList {
    /// Pre-normalized lexical and distinct canonical prefixes for all keep entries.
    prefixes: Vec<String>,
}

impl ResolvedKeepList {
    pub fn from_keep_list(keep_list: &KeepList) -> Self {
        if keep_list.entries.is_empty() {
            return Self::default();
        }
        let mut prefixes = Vec::with_capacity(keep_list.entries.len());
        for entry in &keep_list.entries {
            let norm_entry = normalize_for_comparison(&entry.path);
            if !norm_entry.is_empty() {
                prefixes.push(norm_entry.clone());
            }
            if let Ok(canon_entry) = canonicalize_extended(&entry.path) {
                let norm_canon = normalize_for_comparison(&canon_entry);
                if !norm_canon.is_empty() && norm_canon != norm_entry {
                    prefixes.push(norm_canon);
                }
            }
        }
        Self { prefixes }
    }

    pub fn is_path_pinned(&self, path: &Path) -> bool {
        if self.prefixes.is_empty() {
            return false;
        }
        let norm_target = normalize_for_comparison(path);
        if norm_target.is_empty() {
            return false;
        }
        let sep = if cfg!(windows) || norm_target.contains('\\') {
            '\\'
        } else {
            '/'
        };

        let norm_canon_target = canonicalize_extended(path)
            .ok()
            .map(|c| normalize_for_comparison(&c))
            .filter(|c| !c.is_empty() && c != &norm_target);

        for norm_prefix in &self.prefixes {
            if norm_matches_pin_prefix(&norm_target, norm_prefix, sep) {
                return true;
            }
            if norm_canon_target
                .as_deref()
                .is_some_and(|ct| norm_matches_pin_prefix(ct, norm_prefix, sep))
            {
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod atomic_tests {
    use super::*;

    #[test]
    fn atomic_write_file_leaves_zero_orphan_temps_and_cleans_up_on_replace_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dest = dir.path().join("keep_list.json");
        atomic_write_file(&dest, br#"{"version":1,"entries":[]}"#).expect("atomic write");
        assert!(dest.is_file());
        let stray_temps: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(
            stray_temps.is_empty(),
            "successful write must leave 0 temp files"
        );

        // Attempting to atomically replace an existing directory fails on rename,
        // and the TempFileGuard must remove the staged temp file automatically.
        let blocking_dir = dir.path().join("cannot_replace_dir");
        fs::create_dir(&blocking_dir).expect("mkdir");
        assert!(atomic_write_file(&blocking_dir, b"synthetic").is_err());
        let stray_after_err: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(
            stray_after_err.is_empty(),
            "failed atomic replace must clean up staged temp file"
        );
    }
}
