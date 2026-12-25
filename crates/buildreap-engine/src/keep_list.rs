use crate::blocklist::{normalize_for_comparison, normalize_windows_display_path};
use crate::{portable_data_dir, EngineError, KeepEntry, KeepList};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(windows)]
fn to_win32_fs_path(path: &Path) -> PathBuf {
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

/// Write bytes atomically to `dest` via a sibling temporary file and replace.
pub(crate) fn atomic_write_file(dest: &Path, bytes: &[u8]) -> Result<(), EngineError> {
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                EngineError::IoError(format!("failed to create '{}': {}", parent.display(), e))
            })?;
        }
    }

    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        dest.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("buildreap"),
        std::process::id(),
        seq
    );
    let tmp_path = dest
        .parent()
        .map(|p| p.join(&tmp_name))
        .unwrap_or_else(|| PathBuf::from(&tmp_name));

    fs::write(&tmp_path, bytes).map_err(|e| {
        EngineError::IoError(format!(
            "failed to write temp file '{}': {}",
            tmp_path.display(),
            e
        ))
    })?;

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
            let _ = fs::remove_file(&tmp_path);
            return Err(EngineError::IoError(format!(
                "failed to replace '{}' atomically (MoveFileExW error {})",
                dest.display(),
                err
            )));
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        fs::rename(&tmp_path, dest).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            EngineError::IoError(format!(
                "failed to replace '{}' atomically: {}",
                dest.display(),
                e
            ))
        })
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

/// Pin a path (and all its descendant paths) in `keep_list.json`.
pub fn add_keep_path(
    path: &Path,
    note: Option<String>,
    data_dir: Option<&Path>,
) -> Result<KeepList, EngineError> {
    let mut list = load_keep_list(data_dir);
    let target_norm = normalize_for_comparison(path);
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
            path: path.to_path_buf(),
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
    let target_norm = normalize_for_comparison(path);
    list.entries
        .retain(|e| normalize_for_comparison(&e.path) != target_norm);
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
