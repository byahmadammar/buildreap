use crate::blocklist::{
    is_unc_path, normalize_for_comparison, normalize_windows_display_path,
    validate_path_not_blocked, volume_root_for,
};
use crate::{EngineError, PlanEntry};
use std::path::{Path, PathBuf};

/// Maximum allowed modification timestamp drift (1 ms) between plan creation and execution.
const MAX_MTIME_DRIFT_NANOS: u128 = 1_000_000;

/// Platform-aware reparse-point check (catches BOTH symlinks AND NTFS junctions on Windows).
pub(crate) fn meta_is_reparse(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Convert a path to an extended-length Windows `\\?\` path when >= 240 chars or normalize
/// `/` to `\` if already `\\?\`-prefixed, so `std::fs` calls succeed reliably beyond `MAX_PATH`.
#[cfg(windows)]
fn win_fs_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if raw.starts_with(r"\\?\") {
        return PathBuf::from(raw.replace('/', "\\"));
    }
    if raw.len() >= 240 && path.is_absolute() && !raw.starts_with(r"\\.\") {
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
fn win_fs_path(path: &Path) -> PathBuf {
    path.to_path_buf()
}

/// Join a relative anchor token containing `/` or `\` onto `base` with native separators.
fn join_rel_token(base: &Path, rel: &str) -> PathBuf {
    let mut out = base.to_path_buf();
    for seg in rel.split(['/', '\\']) {
        if !seg.is_empty() {
            out.push(seg);
        }
    }
    out
}

/// Returns `true` if `dir` directly contains a `.git` entry (indicating `dir` is a Git
/// repository root and must NEVER be deleted as a build artifact or cache).
pub(crate) fn dir_contains_git_root(dir: &Path) -> bool {
    let git_child = dir.join(".git");
    #[cfg(windows)]
    {
        win::exists_no_follow(&git_child)
    }
    #[cfg(not(windows))]
    {
        std::fs::symlink_metadata(&git_child).is_ok()
    }
}

/// Query available free bytes for the volume hosting `path`.
pub fn query_free_space(path: &Path) -> Option<u64> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

        let root = volume_root_for(path)?;
        let wide: Vec<u16> = root
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut free_available: u64 = 0;
        let mut total_bytes: u64 = 0;
        let mut total_free: u64 = 0;
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut free_available,
                &mut total_bytes,
                &mut total_free,
            )
        };
        if ok != 0 {
            Some(free_available)
        } else {
            None
        }
    }

    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

fn is_safe_single_anchor_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.contains('/')
        && !seg.contains('\\')
        && !seg.contains(':')
        && !seg.ends_with('.')
        && !seg.ends_with(' ')
}

/// Extract candidate anchor tokens `(token, allow_directory)` from `anchor_proof`.
///
/// Parses BuildReap's structured `"anchor: <ANCHOR> + marker: <MARKER>"` format verbatim first
/// so filenames containing spaces or punctuation (e.g. `My App.csproj`, `My Game.uproject`) and
/// directory anchors (`Assets`) are preserved intact. Falls back to token splitting for legacy
/// or manually-constructed anchor proof strings. Strictly rejects traversal tokens (`.`, `..`).
fn extract_anchor_tokens(proof: &str) -> Vec<(String, bool)> {
    let trimmed_proof = proof.trim();
    if let Some(after_prefix) = trimmed_proof.strip_prefix("anchor:") {
        let anchor_raw = after_prefix
            .split(" + marker:")
            .next()
            .unwrap_or(after_prefix)
            .trim()
            .trim_matches(|c| matches!(c, '\'' | '"' | '`'));
        if !anchor_raw.is_empty() {
            let norm_sub = anchor_raw.replace('\\', "/");
            if norm_sub.eq_ignore_ascii_case("assets") {
                return vec![(anchor_raw.to_string(), true)];
            }
            if norm_sub.eq_ignore_ascii_case("projectsettings/projectversion.txt") {
                return vec![(norm_sub, false)];
            }
            if is_safe_single_anchor_segment(&norm_sub) {
                return vec![(norm_sub, false)];
            }
            // Structured `anchor:` prefix present, but invalid/traversal value -> fail closed!
            return Vec::new();
        }
        return Vec::new();
    }

    let mut tokens = Vec::new();
    for raw in proof.split(|c: char| {
        c.is_whitespace() || matches!(c, ',' | ';' | '+' | '|' | '(' | ')' | '[' | ']' | '{' | '}')
    }) {
        let trimmed = raw.trim().trim_matches(|c| matches!(c, '\'' | '"' | '`'));
        // Handle "anchor:Cargo.toml" style prefixes
        let part = if let Some((_, after)) = trimmed.rsplit_once(':') {
            if after.contains('.') || after == "Makefile" || after == "CMakeLists.txt" {
                after
            } else {
                trimmed
            }
        } else {
            trimmed
        };
        if part.is_empty() || part == "." || part == ".." {
            continue;
        }
        let lower = part.to_ascii_lowercase();
        if lower == "assets" {
            tokens.push((part.to_string(), true));
            continue;
        }
        // Only keep plausible manifest/anchor names (with extension or known extensionless manifests)
        let looks_like_manifest = part.starts_with("*.")
            || part.contains('.')
            || matches!(
                lower.as_str(),
                "makefile" | "gemfile" | "podfile" | "pipfile" | "build" | "workspace"
            );
        if looks_like_manifest
            && is_safe_single_anchor_segment(part)
            && !part.eq_ignore_ascii_case("cachedir.tag")
            && !part.eq_ignore_ascii_case(".rustc_info.json")
        {
            tokens.push((part.to_string(), false));
        } else {
            // Preserve recognized subpath anchors (e.g., Unity ProjectSettings/ProjectVersion.txt)
            let norm_sub = part.replace('\\', "/");
            if norm_sub.eq_ignore_ascii_case("projectsettings/projectversion.txt") {
                tokens.push((norm_sub, false));
            }
        }
    }
    tokens
}

/// Verify that the sibling anchor proof recorded at dry-run time still exists inside
/// `entry.project_root` and has not been swapped to a directory or reparse point escape.
/// Fails closed if `project_root` is set but `anchor_proof` yields no verifiable anchor token.
pub fn verify_anchor_still_present(entry: &PlanEntry) -> Result<(), EngineError> {
    let Some(ref project_root) = entry.project_root else {
        return Ok(());
    };

    let (_, _, proj_is_reparse) =
        capture_root_identity(project_root).map_err(|_| EngineError::ToctouMismatch {
            path: entry.path.clone(),
            detail: format!(
                "project root '{}' is no longer accessible",
                project_root.display()
            ),
        })?;
    if proj_is_reparse {
        return Err(EngineError::ReparseEscapeRejected {
            path: entry.path.clone(),
            detail: format!(
                "project root '{}' became a reparse point / symlink",
                project_root.display()
            ),
        });
    }

    let proj_fs = win_fs_path(project_root);
    let proj_meta =
        std::fs::symlink_metadata(&proj_fs).map_err(|e| EngineError::ToctouMismatch {
            path: entry.path.clone(),
            detail: format!(
                "project root '{}' metadata unavailable: {}",
                project_root.display(),
                e
            ),
        })?;
    if !proj_meta.is_dir() {
        return Err(EngineError::ToctouMismatch {
            path: entry.path.clone(),
            detail: format!(
                "project root '{}' is no longer a directory",
                project_root.display()
            ),
        });
    }

    let tokens = extract_anchor_tokens(&entry.anchor_proof);
    if tokens.is_empty() {
        return Err(EngineError::ToctouMismatch {
            path: entry.path.clone(),
            detail: format!(
                "missing or unparseable anchor_proof '{}' for project root '{}'",
                entry.anchor_proof,
                project_root.display()
            ),
        });
    }

    let mut matched = false;
    for (token, allow_dir) in &tokens {
        if let Some(ext) = token.strip_prefix("*.") {
            let ext_lower = format!(".{}", ext.to_ascii_lowercase());
            if let Ok(rd) = std::fs::read_dir(&proj_fs) {
                for item in rd.flatten() {
                    let name = item.file_name().to_string_lossy().to_ascii_lowercase();
                    if name.ends_with(&ext_lower) {
                        let item_path = proj_fs.join(item.file_name());
                        let meta = std::fs::symlink_metadata(&item_path).map_err(|e| {
                            EngineError::ToctouMismatch {
                                path: entry.path.clone(),
                                detail: format!("anchor check failed for '{}': {}", name, e),
                            }
                        })?;
                        if meta_is_reparse(&meta) {
                            return Err(EngineError::ReparseEscapeRejected {
                                path: entry.path.clone(),
                                detail: format!(
                                    "anchor '{}' was swapped to a symlink/reparse point",
                                    name
                                ),
                            });
                        }
                        if meta.is_file() {
                            matched = true;
                            break;
                        }
                    }
                }
            }
        } else {
            let candidate = join_rel_token(project_root, token);
            if candidate.parent().is_some_and(|p| {
                p != project_root.as_path() && matches!(capture_root_identity(p), Ok((_, _, true)))
            }) {
                return Err(EngineError::ReparseEscapeRejected {
                    path: entry.path.clone(),
                    detail: format!(
                        "anchor parent of '{}' is a symlink/reparse point",
                        candidate.display()
                    ),
                });
            }
            let cand_fs = win_fs_path(&candidate);
            if let Ok(meta) = std::fs::symlink_metadata(&cand_fs) {
                if meta_is_reparse(&meta) {
                    return Err(EngineError::ReparseEscapeRejected {
                        path: entry.path.clone(),
                        detail: format!(
                            "anchor '{}' was swapped to a symlink/reparse point",
                            candidate.display()
                        ),
                    });
                }
                if *allow_dir {
                    if meta.is_dir() {
                        matched = true;
                        break;
                    }
                } else {
                    if meta.is_file() {
                        matched = true;
                        break;
                    }
                    // File swapped to directory -> reject as TOCTOU escape!
                    if meta.is_dir() {
                        return Err(EngineError::ToctouMismatch {
                            path: entry.path.clone(),
                            detail: format!(
                                "anchor '{}' was swapped from file to directory",
                                candidate.display()
                            ),
                        });
                    }
                }
            }
        }
    }

    if !matched {
        let names: Vec<&str> = tokens.iter().map(|(t, _)| t.as_str()).collect();
        return Err(EngineError::ToctouMismatch {
            path: entry.path.clone(),
            detail: format!(
                "none of expected anchor proof files ({}) exist under '{}'",
                names.join(", "),
                project_root.display()
            ),
        });
    }

    Ok(())
}

/// Windows `(volume_serial, file_index_high, file_index_low)` file identifier.
type FileId = (u32, u32, u32);
/// Root identity tuple: `(mtime_nanos, optional_file_id, is_reparse_point)`.
type RootIdentity = (i128, Option<FileId>, bool);

/// Validate a live `(cur_mtime, cur_file_id, cur_is_reparse)` observation against `entry`.
///
/// Fails closed if:
/// - target has `FILE_ATTRIBUTE_REPARSE_POINT` set,
/// - `entry.root_file_id` is missing (on Windows) or does not match `cur_file_id`,
/// - `entry.root_mtime_nanos` is missing (`0` when live mtime is non-zero) or drifted > 1 ms.
///
/// Uses overflow-free `abs_diff` so extreme `i128` values (e.g. `i128::MIN`) can never panic.
fn validate_observed_identity(
    entry: &PlanEntry,
    cur_mtime: i128,
    cur_file_id: Option<FileId>,
    cur_is_reparse: bool,
    check_mtime: bool,
) -> Result<(i128, Option<FileId>), EngineError> {
    if cur_is_reparse {
        return Err(EngineError::ReparseEscapeRejected {
            path: entry.path.clone(),
            detail: "target root has FILE_ATTRIBUTE_REPARSE_POINT set".to_string(),
        });
    }
    #[cfg(windows)]
    if entry.root_file_id.is_none() {
        return Err(EngineError::ToctouMismatch {
            path: entry.path.clone(),
            detail: "plan entry is missing required Windows root_file_id TOCTOU anchor".to_string(),
        });
    }
    if entry.root_file_id.is_some() && cur_file_id != entry.root_file_id {
        return Err(EngineError::ToctouMismatch {
            path: entry.path.clone(),
            detail: format!(
                "root file ID changed (expected {:?}, actual {:?})",
                entry.root_file_id, cur_file_id
            ),
        });
    }
    if check_mtime {
        if entry.root_mtime_nanos == 0 && cur_mtime != 0 {
            return Err(EngineError::ToctouMismatch {
                path: entry.path.clone(),
                detail: "plan entry is missing required root_mtime_nanos TOCTOU anchor".to_string(),
            });
        }
        let drift = cur_mtime.abs_diff(entry.root_mtime_nanos);
        if drift > MAX_MTIME_DRIFT_NANOS {
            return Err(EngineError::ToctouMismatch {
                path: entry.path.clone(),
                detail: format!(
                    "root mtime changed (expected {}, actual {}, drift {}ns > {}ns)",
                    entry.root_mtime_nanos, cur_mtime, drift, MAX_MTIME_DRIFT_NANOS
                ),
            });
        }
    }
    Ok((cur_mtime, cur_file_id))
}

#[cfg(not(windows))]
fn verify_root_identity_matches(entry: &PlanEntry) -> Result<(i128, Option<FileId>), EngineError> {
    let (cur_mtime, cur_file_id, cur_is_reparse) = capture_root_identity(&entry.path)?;
    validate_observed_identity(entry, cur_mtime, cur_file_id, cur_is_reparse, true)
}

#[cfg(windows)]
mod win {
    use super::*;
    use rayon::prelude::*;
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::PathBuf;
    use std::ptr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_NO_MORE_FILES, FILETIME, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FileBasicInfo, FileDispositionInfo, FindClose, FindFirstFileW, FindNextFileW,
        GetFileInformationByHandle, GetFinalPathNameByHandleW, SetFileInformationByHandle,
        BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO,
        FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FILE_WRITE_ATTRIBUTES, OPEN_EXISTING, WIN32_FIND_DATAW,
    };
    use windows_sys::Win32::UI::Shell::{
        SHFileOperationW, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT, FO_DELETE,
        SHFILEOPSTRUCTW,
    };

    const WINDOWS_TO_UNIX_EPOCH_100NS: i128 = 116_444_736_000_000_000;
    const FILE_NAME_NORMALIZED: u32 = 0x0;
    const ERROR_FILE_NOT_FOUND: u32 = 2;
    const ERROR_PATH_NOT_FOUND: u32 = 3;

    struct HandleGuard(HANDLE);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct FindGuard(HANDLE);

    impl Drop for FindGuard {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
                unsafe {
                    FindClose(self.0);
                }
            }
        }
    }

    fn to_wide_double_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0, 0]).collect()
    }

    /// Format a path with extended-length `\\?\` prefix for reliable Win32 long-path ops.
    /// Supports non-UTF-8 (unpaired UTF-16) NTFS child names cleanly when `path` is already
    /// absolute without invalid UTF-8 in the drive/UNC prefix.
    fn to_extended_wide(path: &Path) -> Result<Vec<u16>, EngineError> {
        if let Some(s) = path.to_str() {
            let disp = normalize_windows_display_path(Path::new(s)).map_err(|r| {
                EngineError::BlockedPath {
                    path: path.to_path_buf(),
                    reason: r.to_string(),
                }
            })?;
            let extended = if let Some(unc_rest) = disp.strip_prefix(r"\\") {
                format!(r"\\?\UNC\{}", unc_rest)
            } else {
                format!(r"\\?\{}", disp)
            };
            return Ok(extended.encode_utf16().chain(std::iter::once(0)).collect());
        }
        // Fallback for NTFS filenames containing unpaired UTF-16 surrogates:
        let raw_units: Vec<u16> = path.as_os_str().encode_wide().collect();
        if raw_units.contains(&0) {
            return Err(EngineError::BlockedPath {
                path: path.to_path_buf(),
                reason: "path contains NUL byte".to_string(),
            });
        }
        let mut out: Vec<u16> = Vec::with_capacity(raw_units.len() + 9);
        let prefix_ext: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
        let prefix_unc: [u16; 2] = [b'\\' as u16, b'\\' as u16];
        if raw_units.starts_with(&prefix_ext) {
            out.extend_from_slice(&raw_units);
        } else if raw_units.starts_with(&prefix_unc) {
            out.extend(r"\\?\UNC\".encode_utf16());
            out.extend_from_slice(&raw_units[2..]);
        } else {
            out.extend_from_slice(&prefix_ext);
            out.extend_from_slice(&raw_units);
        }
        for u in &mut out {
            if *u == b'/' as u16 {
                *u = b'\\' as u16;
            }
        }
        out.push(0);
        Ok(out)
    }

    fn make_find_pattern(dir: &Path) -> Result<Vec<u16>, EngineError> {
        let mut wide = to_extended_wide(dir)?;
        // Remove trailing NUL
        if wide.last() == Some(&0) {
            wide.pop();
        }
        if wide.last() != Some(&(b'\\' as u16)) {
            wide.push(b'\\' as u16);
        }
        wide.push(b'*' as u16);
        wide.push(0);
        Ok(wide)
    }

    fn filetime_to_unix_nanos(ft: &FILETIME) -> i128 {
        let raw = ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
        (raw as i128 - WINDOWS_TO_UNIX_EPOCH_100NS) * 100
    }

    fn open_no_follow(path: &Path) -> Result<HandleGuard, EngineError> {
        let wide = to_extended_wide(path)?;
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let err = unsafe { GetLastError() };
            return Err(EngineError::IoError(format!(
                "CreateFileW failed for '{}' (Win32 error {})",
                path.display(),
                err
            )));
        }
        Ok(HandleGuard(handle))
    }

    pub(super) fn exists_no_follow(path: &Path) -> bool {
        open_no_follow(path).is_ok()
    }

    /// Open a handle to `path` WITHOUT following reparse points and WITHOUT `FILE_SHARE_DELETE`.
    /// While this handle remains open, the Windows kernel strictly forbids renaming, deleting,
    /// or replacing this directory/file OR any of its ancestor directories with a junction!
    fn open_pinned_no_follow(path: &Path, desired_access: u32) -> Result<HandleGuard, EngineError> {
        let wide = to_extended_wide(path)?;
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE; // Intentionally OMITS FILE_SHARE_DELETE!
        let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                desired_access,
                share,
                ptr::null(),
                OPEN_EXISTING,
                flags,
                ptr::null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            return Ok(HandleGuard(handle));
        }
        let err = unsafe { GetLastError() };
        // Fallback without FILE_WRITE_ATTRIBUTES if caller has DELETE + READ_ATTRIBUTES only.
        if err == ERROR_ACCESS_DENIED && (desired_access & FILE_WRITE_ATTRIBUTES) != 0 {
            let fallback_access = desired_access & !FILE_WRITE_ATTRIBUTES;
            let handle2 = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    fallback_access,
                    share,
                    ptr::null(),
                    OPEN_EXISTING,
                    flags,
                    ptr::null_mut(),
                )
            };
            if handle2 != INVALID_HANDLE_VALUE {
                return Ok(HandleGuard(handle2));
            }
            let err2 = unsafe { GetLastError() };
            return Err(EngineError::IoError(format!(
                "CreateFileW(pinned) failed for '{}' (Win32 error {})",
                path.display(),
                err2
            )));
        }
        Err(EngineError::IoError(format!(
            "CreateFileW(pinned) failed for '{}' (Win32 error {})",
            path.display(),
            err
        )))
    }

    fn final_path_from_handle(handle: HANDLE, path: &Path) -> Result<String, EngineError> {
        let mut buf = vec![0u16; 1024];
        let len = unsafe {
            GetFinalPathNameByHandleW(
                handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                FILE_NAME_NORMALIZED,
            )
        };
        if len == 0 {
            let err = unsafe { GetLastError() };
            return Err(EngineError::IoError(format!(
                "GetFinalPathNameByHandleW failed for '{}' (Win32 error {})",
                path.display(),
                err
            )));
        }
        if (len as usize) >= buf.len() {
            buf.resize(len as usize + 1, 0);
            let len2 = unsafe {
                GetFinalPathNameByHandleW(
                    handle,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    FILE_NAME_NORMALIZED,
                )
            };
            if len2 == 0 {
                let err = unsafe { GetLastError() };
                return Err(EngineError::IoError(format!(
                    "GetFinalPathNameByHandleW retry failed for '{}' (Win32 error {})",
                    path.display(),
                    err
                )));
            }
            buf.truncate(len2 as usize);
        } else {
            buf.truncate(len as usize);
        }
        Ok(String::from_utf16_lossy(&buf))
    }

    fn open_follow_for_final_path(path: &Path) -> Result<String, EngineError> {
        let wide = to_extended_wide(path)?;
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let err = unsafe { GetLastError() };
            return Err(EngineError::IoError(format!(
                "CreateFileW(follow) failed for '{}' (Win32 error {})",
                path.display(),
                err
            )));
        }
        let guard = HandleGuard(handle);
        final_path_from_handle(guard.0, path)
    }

    fn get_file_info(
        handle: HANDLE,
        path: &Path,
    ) -> Result<BY_HANDLE_FILE_INFORMATION, EngineError> {
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(EngineError::IoError(format!(
                "GetFileInformationByHandle failed for '{}' (Win32 error {})",
                path.display(),
                err
            )));
        }
        Ok(info)
    }

    fn clear_readonly_on_handle(handle: HANDLE, attrs: u32) {
        if (attrs & FILE_ATTRIBUTE_READONLY) == 0 {
            return;
        }
        let new_attrs = attrs & !FILE_ATTRIBUTE_READONLY;
        let basic = FILE_BASIC_INFO {
            CreationTime: 0,
            LastAccessTime: 0,
            LastWriteTime: 0,
            ChangeTime: 0,
            FileAttributes: if new_attrs == 0 {
                FILE_ATTRIBUTE_NORMAL
            } else {
                new_attrs
            },
        };
        unsafe {
            let _ = SetFileInformationByHandle(
                handle,
                FileBasicInfo,
                (&basic as *const FILE_BASIC_INFO).cast(),
                std::mem::size_of::<FILE_BASIC_INFO>() as u32,
            );
        }
    }

    /// Mark an already-verified open handle for atomic deletion on close via
    /// `SetFileInformationByHandle(FileDispositionInfo)` — ZERO path-based TOCTOU window!
    fn dispose_open_handle(handle: HANDLE, attrs: u32, path: &Path) -> Result<(), EngineError> {
        let disp = FILE_DISPOSITION_INFO { DeleteFile: 1 };
        let ok = unsafe {
            SetFileInformationByHandle(
                handle,
                FileDispositionInfo,
                (&disp as *const FILE_DISPOSITION_INFO).cast(),
                std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        };
        if ok != 0 {
            return Ok(());
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_ACCESS_DENIED && (attrs & FILE_ATTRIBUTE_READONLY) != 0 {
            clear_readonly_on_handle(handle, attrs);
            let ok2 = unsafe {
                SetFileInformationByHandle(
                    handle,
                    FileDispositionInfo,
                    (&disp as *const FILE_DISPOSITION_INFO).cast(),
                    std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
                )
            };
            if ok2 != 0 {
                return Ok(());
            }
            let err2 = unsafe { GetLastError() };
            return Err(EngineError::IoError(format!(
                "SetFileInformationByHandle(FileDispositionInfo) failed for '{}' (Win32 error {})",
                path.display(),
                err2
            )));
        }
        Err(EngineError::IoError(format!(
            "SetFileInformationByHandle(FileDispositionInfo) failed for '{}' (Win32 error {})",
            path.display(),
            err
        )))
    }

    /// Open a child file or reparse stub without following reparse points and unlink ONLY
    /// that exact handle. Returns `Ok(true)` if a reparse stub was unlinked, `Ok(false)` if
    /// a regular file was deleted. Refuses to delete a non-reparse directory here.
    fn dispose_child_file_or_stub(path: &Path) -> Result<bool, EngineError> {
        let guard =
            open_pinned_no_follow(path, DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES)?;
        let info = get_file_info(guard.0, path)?;
        let is_reparse = (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        let is_dir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if is_dir && !is_reparse {
            return Err(EngineError::ToctouMismatch {
                path: path.to_path_buf(),
                detail: "expected file or reparse stub, found non-reparse directory".to_string(),
            });
        }
        dispose_open_handle(guard.0, info.dwFileAttributes, path)?;
        Ok(is_reparse)
    }

    /// Capture `(mtime_nanos, Some((vol_serial, index_high, index_low)), is_reparse_point)`
    /// without following symlinks or junctions.
    pub fn capture_root_identity(path: &Path) -> Result<RootIdentity, EngineError> {
        let guard = open_no_follow(path)?;
        let info = get_file_info(guard.0, path)?;
        let mtime_nanos = filetime_to_unix_nanos(&info.ftLastWriteTime);
        let file_id = (
            info.dwVolumeSerialNumber,
            info.nFileIndexHigh,
            info.nFileIndexLow,
        );
        let is_reparse = (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        Ok((mtime_nanos, Some(file_id), is_reparse))
    }

    /// Resolve the canonical Win32 final path of `path` (expanding all ancestor junctions,
    /// symlinks, and 8.3 short names) after confirming `path` itself is NOT a reparse point.
    pub fn resolve_final_target_path(path: &Path) -> Result<PathBuf, EngineError> {
        let (_, _, is_reparse) = capture_root_identity(path)?;
        if is_reparse {
            return Err(EngineError::ReparseEscapeRejected {
                path: path.to_path_buf(),
                detail: "target root has FILE_ATTRIBUTE_REPARSE_POINT set".to_string(),
            });
        }
        let final_raw = open_follow_for_final_path(path)?;
        let clean = normalize_windows_display_path(Path::new(&final_raw)).map_err(|r| {
            EngineError::BlockedPath {
                path: path.to_path_buf(),
                reason: format!("resolved path '{}' invalid: {}", final_raw, r),
            }
        })?;
        Ok(PathBuf::from(clean))
    }

    /// Resolve the canonical Win32 final path of `path` when `path` exists on disk,
    /// returning `Ok(None)` ONLY when the target genuinely does not exist (`ERROR_FILE_NOT_FOUND`
    /// or `ERROR_PATH_NOT_FOUND`). Reparse targets and inaccessible targets still fail closed.
    pub fn try_resolve_final_target_path_if_exists(
        path: &Path,
    ) -> Result<Option<PathBuf>, EngineError> {
        let wide = to_extended_wide(path)?;
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let err = unsafe { GetLastError() };
            if err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND {
                return Ok(None);
            }
            return Err(EngineError::IoError(format!(
                "CreateFileW failed for '{}' (Win32 error {})",
                path.display(),
                err
            )));
        }
        let guard = HandleGuard(handle);
        let info = get_file_info(guard.0, path)?;
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(EngineError::ReparseEscapeRejected {
                path: path.to_path_buf(),
                detail: "target root has FILE_ATTRIBUTE_REPARSE_POINT set".to_string(),
            });
        }
        let final_raw = final_path_from_handle(guard.0, path)?;
        let clean = normalize_windows_display_path(Path::new(&final_raw)).map_err(|r| {
            EngineError::BlockedPath {
                path: path.to_path_buf(),
                reason: format!("resolved path '{}' invalid: {}", final_raw, r),
            }
        })?;
        Ok(Some(PathBuf::from(clean)))
    }

    /// Walk ancestors from volume root down to `target`'s parent verifying no intermediate
    /// ancestor between `project_root` (or drive root) and `target` is a reparse point escape,
    /// AND validating that the resolved canonical final target path passes the immutable blocklist
    /// (preventing ancestor-junction aliasing or 8.3 short-name bypass into protected paths).
    pub fn verify_ancestor_chain_no_escape(
        target: &Path,
        project_root: Option<&Path>,
    ) -> Result<(), EngineError> {
        let norm_target =
            normalize_windows_display_path(target).map_err(|r| EngineError::BlockedPath {
                path: target.to_path_buf(),
                reason: r.to_string(),
            })?;
        let norm_target_path = PathBuf::from(&norm_target);
        let parent = match norm_target_path.parent() {
            Some(p) => p.to_path_buf(),
            None => {
                return Err(EngineError::BlockedPath {
                    path: target.to_path_buf(),
                    reason: "target has no parent directory".to_string(),
                });
            }
        };

        let proj_norm_cmp = project_root.map(normalize_for_comparison);
        let proj_sep_prefix = proj_norm_cmp.as_ref().map(|p| {
            if p.ends_with('\\') {
                p.clone()
            } else {
                format!("{}\\", p)
            }
        });

        // Enforce lexical containment: when `project_root` is declared, `target`'s parent
        // must lexically be `project_root` or inside it. Prevents bypassing the
        // `inside_or_at_project` reparse check by supplying a mismatched/canonical `project_root`.
        if let (Some(proj), Some(p), Some(pref)) = (project_root, &proj_norm_cmp, &proj_sep_prefix)
        {
            let parent_lex_cmp = normalize_for_comparison(&parent);
            if parent_lex_cmp != *p && !parent_lex_cmp.starts_with(pref) {
                return Err(EngineError::ReparseEscapeRejected {
                    path: target.to_path_buf(),
                    detail: format!(
                        "target parent '{}' is not lexically inside project root '{}'",
                        parent.display(),
                        proj.display()
                    ),
                });
            }
        }

        let target_vol_cmp =
            volume_root_for(&norm_target_path).map(|v| normalize_for_comparison(&v));

        // Build ancestor list from volume root down to target's parent (inclusive)
        let mut ancestors: Vec<PathBuf> = Vec::new();
        let mut cur = Some(parent.as_path());
        while let Some(p) = cur {
            ancestors.push(p.to_path_buf());
            cur = p.parent();
        }
        ancestors.reverse();

        for anc in &ancestors {
            let anc_cmp = normalize_for_comparison(anc);
            // Skip pure volume root ("c:\") or pure UNC share root ("\\server\share")
            if (anc_cmp.len() <= 3 && anc_cmp.ends_with(":\\"))
                || target_vol_cmp.as_deref() == Some(anc_cmp.as_str())
            {
                continue;
            }

            let guard = open_no_follow(anc).map_err(|e| EngineError::ReparseEscapeRejected {
                path: target.to_path_buf(),
                detail: format!("ancestor '{}' inaccessible: {}", anc.display(), e),
            })?;
            let info = get_file_info(guard.0, anc)?;
            let is_reparse = (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;

            if is_reparse {
                // Any reparse point at or strictly between project_root and target is forbidden!
                let inside_or_at_project = match (&proj_norm_cmp, &proj_sep_prefix) {
                    (Some(p), Some(pref)) => anc_cmp == *p || anc_cmp.starts_with(pref),
                    _ => true,
                };
                if inside_or_at_project {
                    return Err(EngineError::ReparseEscapeRejected {
                        path: target.to_path_buf(),
                        detail: format!(
                            "ancestor '{}' is a reparse point / junction",
                            anc.display()
                        ),
                    });
                }

                // Above project_root: resolve final path and ensure it stays on the same volume
                let resolved = open_follow_for_final_path(anc)?;
                let resolved_cmp = normalize_for_comparison(Path::new(&resolved));
                let anc_vol = volume_root_for(anc).map(|v| normalize_for_comparison(&v));
                let res_vol =
                    volume_root_for(Path::new(&resolved_cmp)).map(|v| normalize_for_comparison(&v));
                if anc_vol != res_vol {
                    return Err(EngineError::ReparseEscapeRejected {
                        path: target.to_path_buf(),
                        detail: format!(
                            "ancestor '{}' redirects across volumes to '{}'",
                            anc.display(),
                            resolved
                        ),
                    });
                }
            }
        }

        // Resolve final canonical path of parent + leaf (and target directly when accessible)
        // and enforce the immutable blocklist + Git repo root guard against the REAL destination.
        let parent_final = open_follow_for_final_path(&parent)?;
        let parent_clean =
            normalize_windows_display_path(Path::new(&parent_final)).map_err(|r| {
                EngineError::BlockedPath {
                    path: target.to_path_buf(),
                    reason: format!("resolved parent '{}' invalid: {}", parent_final, r),
                }
            })?;
        if let Some(leaf) = norm_target_path.file_name() {
            let resolved_via_parent = PathBuf::from(&parent_clean).join(leaf);
            validate_path_not_blocked(&resolved_via_parent)?;
        }
        if let Some(resolved_target) = try_resolve_final_target_path_if_exists(target)? {
            validate_path_not_blocked(&resolved_target)?;
            if dir_contains_git_root(&resolved_target) {
                return Err(EngineError::BlockedPath {
                    path: target.to_path_buf(),
                    reason: format!(
                        "resolved target '{}' is a Git repository root containing `.git`",
                        resolved_target.display()
                    ),
                });
            }
        }

        // Also check final resolved path of target parent matches expected if project_root is set
        if let Some(proj) = project_root {
            let proj_final = open_follow_for_final_path(proj)?;
            let parent_cmp = normalize_for_comparison(Path::new(&parent_final));
            let proj_cmp = normalize_for_comparison(Path::new(&proj_final));
            let proj_pref = if proj_cmp.ends_with('\\') {
                proj_cmp.clone()
            } else {
                format!("{}\\", proj_cmp)
            };
            if parent_cmp != proj_cmp && !parent_cmp.starts_with(&proj_pref) {
                return Err(EngineError::ReparseEscapeRejected {
                    path: target.to_path_buf(),
                    detail: format!(
                        "resolved parent '{}' escapes project root '{}'",
                        parent_final, proj_final
                    ),
                });
            }
        }

        Ok(())
    }

    fn is_dot_or_dotdot(name_utf16: &[u16]) -> bool {
        matches!(name_utf16, [0x2E] | [0x2E, 0x2E])
    }

    fn entry_os_name_from_find_data(data: &WIN32_FIND_DATAW) -> Option<OsString> {
        let nul_pos = data
            .cFileName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(data.cFileName.len());
        let slice = &data.cFileName[..nul_pos];
        if slice.is_empty() || is_dot_or_dotdot(slice) {
            return None;
        }
        Some(OsString::from_wide(slice))
    }

    /// Pin `entry.path` with an open no-follow handle (WITHOUT `FILE_SHARE_DELETE`), verify
    /// `!is_reparse`, exact `file_id`, `mtime`, canonical path blocklist, and Git-root safety
    /// on THAT EXACT HANDLE, and return `(root_handle, root_info, canonical_root_path)`.
    fn open_and_verify_pinned_root(
        entry: &PlanEntry,
        desired_access: u32,
    ) -> Result<(HandleGuard, BY_HANDLE_FILE_INFORMATION, PathBuf), EngineError> {
        let root_handle = open_pinned_no_follow(&entry.path, desired_access)?;
        let info = get_file_info(root_handle.0, &entry.path)?;
        let cur_mtime = filetime_to_unix_nanos(&info.ftLastWriteTime);
        let cur_file_id = Some((
            info.dwVolumeSerialNumber,
            info.nFileIndexHigh,
            info.nFileIndexLow,
        ));
        let cur_is_reparse = (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        validate_observed_identity(entry, cur_mtime, cur_file_id, cur_is_reparse, true)?;

        // Resolve canonical path directly from the pinned handle — strips ALL ancestor junctions
        // so subsequent operations NEVER traverse through a mutable ancestor junction!
        let final_raw = final_path_from_handle(root_handle.0, &entry.path)?;
        let clean = normalize_windows_display_path(Path::new(&final_raw)).map_err(|r| {
            EngineError::BlockedPath {
                path: entry.path.clone(),
                reason: format!("resolved root '{}' invalid: {}", final_raw, r),
            }
        })?;
        let canonical_root = PathBuf::from(clean);
        validate_path_not_blocked(&canonical_root)?;
        if dir_contains_git_root(&canonical_root) {
            return Err(EngineError::BlockedPath {
                path: entry.path.clone(),
                reason: format!(
                    "resolved target '{}' is a Git repository root containing `.git`",
                    canonical_root.display()
                ),
            });
        }
        Ok((root_handle, info, canonical_root))
    }

    struct StubWalkFrame {
        path: PathBuf,
        // Kept open without FILE_SHARE_DELETE to kernel-pin this dir & all ancestors during scan.
        _pin_guard: Option<HandleGuard>,
        pending_subdirs: Vec<PathBuf>,
        enumerated: bool,
    }

    /// Scan `canonical_root` (while caller ALREADY holds `root_handle` pinned without
    /// `FILE_SHARE_DELETE`) using a handle-pinned DFS stack so no ancestor or active subdir
    /// can be swapped to a junction mid-scan. Unlinks ONLY reparse stubs via handle-bound
    /// `SetFileInformationByHandle(FileDispositionInfo)` — NEVER follows any reparse point!
    ///
    /// Returns `(stubs_unlinked, direct_root_modified)`.
    fn unlink_reparse_stubs_pinned(canonical_root: &Path) -> Result<(u64, bool), EngineError> {
        let mut stack = vec![StubWalkFrame {
            path: canonical_root.to_path_buf(),
            _pin_guard: None, // Root is already pinned by caller's `root_handle`.
            pending_subdirs: Vec::new(),
            enumerated: false,
        }];
        let mut stubs_unlinked: u64 = 0;
        let mut direct_root_modified = false;

        while !stack.is_empty() {
            let is_root_dir = stack.len() == 1;
            let next_sub = {
                let Some(frame) = stack.last_mut() else {
                    break;
                };
                if !frame.enumerated {
                    frame.enumerated = true;
                    let dir_path = frame.path.clone();

                    let pattern = make_find_pattern(&dir_path)?;
                    let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
                    let find_handle = unsafe { FindFirstFileW(pattern.as_ptr(), &mut data) };
                    if find_handle == INVALID_HANDLE_VALUE {
                        let err = unsafe { GetLastError() };
                        if err == ERROR_NO_MORE_FILES || err == ERROR_FILE_NOT_FOUND {
                            continue;
                        }
                        return Err(EngineError::IoError(format!(
                            "FindFirstFileW failed while scanning reparse points in '{}' (Win32 error {})",
                            dir_path.display(),
                            err
                        )));
                    }
                    let _find_guard = FindGuard(find_handle);

                    let mut subdirs = Vec::new();
                    loop {
                        if let Some(name) = entry_os_name_from_find_data(&data) {
                            let child = dir_path.join(&name);
                            let attrs = data.dwFileAttributes;
                            let is_reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                            let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;

                            if is_reparse {
                                dispose_child_file_or_stub(&child)?;
                                stubs_unlinked += 1;
                                if is_root_dir {
                                    direct_root_modified = true;
                                }
                            } else if is_dir {
                                subdirs.push(child);
                            }
                        }

                        if unsafe { FindNextFileW(find_handle, &mut data) } == 0 {
                            let err = unsafe { GetLastError() };
                            if err != ERROR_NO_MORE_FILES {
                                return Err(EngineError::IoError(format!(
                                    "FindNextFileW failed while scanning reparse points in '{}' (Win32 error {})",
                                    dir_path.display(),
                                    err
                                )));
                            }
                            break;
                        }
                    }
                    frame.pending_subdirs = subdirs;
                }
                frame.pending_subdirs.pop()
            };

            if let Some(sub) = next_sub {
                // Open subdir handle WITHOUT FILE_SHARE_DELETE to pin it before enumerating.
                let sub_guard = open_pinned_no_follow(
                    &sub,
                    DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
                )?;
                let sub_info = get_file_info(sub_guard.0, &sub)?;
                let sub_is_reparse =
                    (sub_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                let sub_is_dir = (sub_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;

                if sub_is_reparse {
                    // Swapped to a junction/symlink before we descended -> unlink ONLY the stub!
                    dispose_open_handle(sub_guard.0, sub_info.dwFileAttributes, &sub)?;
                    stubs_unlinked += 1;
                    if is_root_dir {
                        direct_root_modified = true;
                    }
                } else if sub_is_dir {
                    stack.push(StubWalkFrame {
                        path: sub,
                        _pin_guard: Some(sub_guard),
                        pending_subdirs: Vec::new(),
                        enumerated: false,
                    });
                }
            } else {
                stack.pop();
            }
        }

        Ok((stubs_unlinked, direct_root_modified))
    }

    struct PurgeFrame {
        path: PathBuf,
        handle: HandleGuard,
        attrs: u32,
        pending_subdirs: Vec<PathBuf>,
        enumerated: bool,
        is_root: bool,
    }

    /// Handle-pinned, canonical-path parallel fast purge immune to NTFS junctions, symlinks,
    /// ancestor-junction repointing, and mid-walk subdirectory TOCTOU swaps.
    ///
    /// Security properties enforced by the Windows kernel:
    /// 1. `root_handle` is opened without `FILE_SHARE_DELETE`, verified for `!is_reparse`,
    ///    exact `file_id`, `mtime`, and canonical path safety, and held open for the entire purge.
    /// 2. All traversal and deletion happens strictly under `canonical_root` (zero ancestor
    ///    junctions!), with every active DFS ancestor directory handle held open without
    ///    `FILE_SHARE_DELETE` so no ancestor or active subdirectory can be swapped mid-walk.
    /// 3. Every file, reparse stub, and emptied directory (including the root itself) is
    ///    deleted via handle-bound `SetFileInformationByHandle(FileDispositionInfo)` on its
    ///    verified handle!
    pub fn fast_purge_entry(entry: &PlanEntry) -> Result<(u64, u64), EngineError> {
        validate_path_not_blocked(&entry.path)?;
        verify_ancestor_chain_no_escape(&entry.path, entry.project_root.as_deref())?;
        verify_anchor_still_present(entry)?;

        let (root_handle, root_info, canonical_root) = open_and_verify_pinned_root(
            entry,
            DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
        )?;

        let root_is_dir = (root_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if !root_is_dir {
            dispose_open_handle(root_handle.0, root_info.dwFileAttributes, &canonical_root)?;
            drop(root_handle);
            return Ok((1, 0));
        }

        let files_removed = AtomicU64::new(0);
        let stubs_unlinked = AtomicU64::new(0);
        let mut first_error: Option<EngineError> = None;

        let mut stack = vec![PurgeFrame {
            path: canonical_root.clone(),
            handle: root_handle,
            attrs: root_info.dwFileAttributes,
            pending_subdirs: Vec::new(),
            enumerated: false,
            is_root: true,
        }];

        while let Some(frame) = stack.last_mut() {
            if !frame.enumerated {
                frame.enumerated = true;
                let dir_path = frame.path.clone();

                let pattern = match make_find_pattern(&dir_path) {
                    Ok(p) => p,
                    Err(e) => {
                        if first_error.is_none() {
                            first_error = Some(e);
                        }
                        continue;
                    }
                };

                let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
                let find_handle = unsafe { FindFirstFileW(pattern.as_ptr(), &mut data) };
                if find_handle == INVALID_HANDLE_VALUE {
                    let err = unsafe { GetLastError() };
                    if err != ERROR_NO_MORE_FILES
                        && err != ERROR_FILE_NOT_FOUND
                        && first_error.is_none()
                    {
                        first_error = Some(EngineError::IoError(format!(
                            "FindFirstFileW failed for '{}' (Win32 error {})",
                            dir_path.display(),
                            err
                        )));
                    }
                    continue;
                }

                let mut level_files: Vec<PathBuf> = Vec::new();
                let mut subdirs: Vec<PathBuf> = Vec::new();
                {
                    let _find_guard = FindGuard(find_handle);
                    loop {
                        if let Some(name) = entry_os_name_from_find_data(&data) {
                            let child = dir_path.join(&name);
                            let attrs = data.dwFileAttributes;
                            let is_reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                            let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;

                            if is_reparse {
                                // Unlink ONLY the reparse stub via handle — NEVER recurse!
                                match dispose_child_file_or_stub(&child) {
                                    Ok(_) => {
                                        stubs_unlinked.fetch_add(1, Ordering::Relaxed);
                                    }
                                    Err(e) => {
                                        if first_error.is_none() {
                                            first_error = Some(e);
                                        }
                                    }
                                }
                            } else if is_dir {
                                subdirs.push(child);
                            } else {
                                level_files.push(child);
                            }
                        }

                        if unsafe { FindNextFileW(find_handle, &mut data) } == 0 {
                            let err = unsafe { GetLastError() };
                            if err != ERROR_NO_MORE_FILES && first_error.is_none() {
                                first_error = Some(EngineError::IoError(format!(
                                    "FindNextFileW failed for '{}' (Win32 error {})",
                                    dir_path.display(),
                                    err
                                )));
                            }
                            break;
                        }
                    }
                }

                // Delete all regular files in this pinned directory in parallel via handle-bound
                // `SetFileInformationByHandle(FileDispositionInfo)` while `frame.handle` pins `dir_path`.
                if !level_files.is_empty() {
                    let err_opt: Option<EngineError> =
                        level_files.par_iter().find_map_any(|file_path| {
                            match dispose_child_file_or_stub(file_path) {
                                Ok(true) => {
                                    stubs_unlinked.fetch_add(1, Ordering::Relaxed);
                                    None
                                }
                                Ok(false) => {
                                    files_removed.fetch_add(1, Ordering::Relaxed);
                                    None
                                }
                                Err(e) => Some(e),
                            }
                        });
                    if first_error.is_none() {
                        first_error = err_opt;
                    }
                }

                frame.pending_subdirs = subdirs;
            }

            if let Some(sub) = frame.pending_subdirs.pop() {
                match open_pinned_no_follow(
                    &sub,
                    DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
                ) {
                    Ok(sub_handle) => match get_file_info(sub_handle.0, &sub) {
                        Ok(sub_info) => {
                            let sub_is_reparse =
                                (sub_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                            let sub_is_dir =
                                (sub_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;

                            if sub_is_reparse {
                                // Subdir was swapped to a junction/symlink before descent ->
                                // unlink ONLY the stub via handle and NEVER follow it!
                                match dispose_open_handle(
                                    sub_handle.0,
                                    sub_info.dwFileAttributes,
                                    &sub,
                                ) {
                                    Ok(()) => {
                                        stubs_unlinked.fetch_add(1, Ordering::Relaxed);
                                    }
                                    Err(e) => {
                                        if first_error.is_none() {
                                            first_error = Some(e);
                                        }
                                    }
                                }
                            } else if !sub_is_dir {
                                // Swapped from dir to regular file -> unlink the file via handle.
                                match dispose_open_handle(
                                    sub_handle.0,
                                    sub_info.dwFileAttributes,
                                    &sub,
                                ) {
                                    Ok(()) => {
                                        files_removed.fetch_add(1, Ordering::Relaxed);
                                    }
                                    Err(e) => {
                                        if first_error.is_none() {
                                            first_error = Some(e);
                                        }
                                    }
                                }
                            } else {
                                stack.push(PurgeFrame {
                                    path: sub,
                                    handle: sub_handle,
                                    attrs: sub_info.dwFileAttributes,
                                    pending_subdirs: Vec::new(),
                                    enumerated: false,
                                    is_root: false,
                                });
                            }
                        }
                        Err(e) => {
                            if first_error.is_none() {
                                first_error = Some(e);
                            }
                        }
                    },
                    Err(e) => {
                        if first_error.is_none() {
                            first_error = Some(e);
                        }
                    }
                }
            } else if let Some(done) = stack.pop() {
                if done.is_root {
                    if let Some(err) = first_error {
                        return Err(err);
                    }
                    // Final handle-bound deletion of the exact pinned root MFT entry!
                    dispose_open_handle(done.handle.0, done.attrs, &done.path)?;
                    drop(done.handle);
                } else if let Err(e) = dispose_open_handle(done.handle.0, done.attrs, &done.path) {
                    if first_error.is_none() {
                        first_error = Some(e);
                    }
                }
            }
        }

        if let Some(err) = first_error {
            return Err(err);
        }

        Ok((
            files_removed.load(Ordering::Relaxed),
            stubs_unlinked.load(Ordering::Relaxed),
        ))
    }

    /// Safe Windows Shell Recycle Bin move via `SHFileOperationW`.
    /// - Rejects UNC network paths (where `SHFileOperationW` silently permanently deletes).
    /// - Rejects >= 248-char target paths BEFORE mutating/unlinking any nested reparse stubs.
    /// - Resolves and pins `canonical_root` so mutable ancestor junctions cannot redirect deletion.
    /// - Always unlinks every nested junction/symlink stub FIRST using handle-pinned DFS.
    pub fn recycle_bin_entry(entry: &PlanEntry) -> Result<(u64, u64), EngineError> {
        if is_unc_path(&entry.path) {
            return Err(EngineError::ConfigError(format!(
                "RecycleBin mode is not supported for UNC network path '{}' (Windows Shell silently permanently deletes UNC paths); retry with FastPurge / --purge explicitly",
                entry.path.display()
            )));
        }

        validate_path_not_blocked(&entry.path)?;
        verify_ancestor_chain_no_escape(&entry.path, entry.project_root.as_deref())?;
        verify_anchor_still_present(entry)?;

        // Pin target root without FILE_SHARE_DELETE and resolve canonical_root directly from handle.
        let (root_handle, root_info, canonical_root) =
            open_and_verify_pinned_root(entry, FILE_READ_ATTRIBUTES)?;

        let display_path = normalize_windows_display_path(&canonical_root).map_err(|r| {
            EngineError::BlockedPath {
                path: entry.path.clone(),
                reason: r.to_string(),
            }
        })?;
        if is_unc_path(Path::new(&display_path)) {
            return Err(EngineError::ConfigError(format!(
                "RecycleBin mode is not supported for resolved UNC network path '{}'; retry with FastPurge / --purge explicitly",
                display_path
            )));
        }
        // Fail fast BEFORE unlinking any nested stubs if path exceeds Shell MAX_PATH limit!
        if display_path.len() >= 248 {
            return Err(EngineError::IoError(format!(
                "target '{}' exceeds Windows Recycle Bin MAX_PATH limit ({} chars >= 248); retry with FastPurge / --purge",
                entry.path.display(),
                display_path.len()
            )));
        }

        let root_is_dir = (root_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        let (stubs_unlinked, direct_root_modified) = if root_is_dir {
            unlink_reparse_stubs_pinned(&canonical_root)?
        } else {
            (0, false)
        };

        // Re-verify live identity on the still-pinned handle right before releasing it to Shell.
        let post_info = get_file_info(root_handle.0, &canonical_root)?;
        let post_mtime = filetime_to_unix_nanos(&post_info.ftLastWriteTime);
        let post_file_id = Some((
            post_info.dwVolumeSerialNumber,
            post_info.nFileIndexHigh,
            post_info.nFileIndexLow,
        ));
        let post_is_reparse = (post_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        validate_observed_identity(
            entry,
            post_mtime,
            post_file_id,
            post_is_reparse,
            !direct_root_modified,
        )?;
        verify_ancestor_chain_no_escape(&canonical_root, None)?;

        // Release our pinned handle immediately before SHFileOperationW moves `canonical_root`.
        drop(root_handle);

        // SHFileOperationW expects a standard Windows path (no \\?\ prefix) double-NUL terminated
        let p_from = to_wide_double_null(&display_path);

        let mut op: SHFILEOPSTRUCTW = unsafe { std::mem::zeroed() };
        op.hwnd = ptr::null_mut();
        op.wFunc = FO_DELETE;
        op.pFrom = p_from.as_ptr();
        op.pTo = ptr::null();
        op.fFlags = (FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT) as u16;

        let ret = unsafe { SHFileOperationW(&mut op) };
        if ret != 0 {
            return Err(EngineError::IoError(format!(
                "SHFileOperationW failed for '{}' (code 0x{:X})",
                entry.path.display(),
                ret
            )));
        }
        if op.fAnyOperationsAborted != 0 {
            return Err(EngineError::IoError(format!(
                "SHFileOperationW aborted for '{}'",
                entry.path.display()
            )));
        }
        if exists_no_follow(&canonical_root) {
            return Err(EngineError::IoError(format!(
                "target '{}' still exists after SHFileOperationW",
                entry.path.display()
            )));
        }

        Ok((entry.file_count, stubs_unlinked))
    }
}

#[cfg(not(windows))]
mod unix_stub {
    use super::*;
    use std::path::PathBuf;

    pub fn capture_root_identity(path: &Path) -> Result<RootIdentity, EngineError> {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;

        let meta = std::fs::symlink_metadata(path).map_err(|e| {
            EngineError::IoError(format!("metadata failed for '{}': {}", path.display(), e))
        })?;
        let mtime_nanos = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i128)
            .unwrap_or(0);
        let is_reparse = meta.file_type().is_symlink();
        #[cfg(unix)]
        let file_id = Some((
            meta.dev() as u32,
            (meta.ino() >> 32) as u32,
            meta.ino() as u32,
        ));
        #[cfg(not(unix))]
        let file_id = None;
        Ok((mtime_nanos, file_id, is_reparse))
    }

    pub fn resolve_final_target_path(path: &Path) -> Result<PathBuf, EngineError> {
        let meta = std::fs::symlink_metadata(path).map_err(|e| {
            EngineError::IoError(format!("metadata failed for '{}': {}", path.display(), e))
        })?;
        if meta_is_reparse(&meta) {
            return Err(EngineError::ReparseEscapeRejected {
                path: path.to_path_buf(),
                detail: "target root is a symlink".to_string(),
            });
        }
        std::fs::canonicalize(path).map_err(|e| {
            EngineError::IoError(format!(
                "canonicalize failed for '{}': {}",
                path.display(),
                e
            ))
        })
    }

    pub fn try_resolve_final_target_path_if_exists(
        path: &Path,
    ) -> Result<Option<PathBuf>, EngineError> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta_is_reparse(&meta) {
                    return Err(EngineError::ReparseEscapeRejected {
                        path: path.to_path_buf(),
                        detail: "target root is a symlink".to_string(),
                    });
                }
                let canon = std::fs::canonicalize(path).map_err(|e| {
                    EngineError::IoError(format!(
                        "canonicalize failed for '{}': {}",
                        path.display(),
                        e
                    ))
                })?;
                Ok(Some(canon))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(EngineError::IoError(format!(
                "metadata failed for '{}': {}",
                path.display(),
                e
            ))),
        }
    }

    pub fn verify_ancestor_chain_no_escape(
        target: &Path,
        project_root: Option<&Path>,
    ) -> Result<(), EngineError> {
        // Verify no intermediate component between `project_root` (if supplied) and `target`
        // has been swapped for a symlink redirecting outside the project boundary.
        if let Some(root) = project_root {
            if let Ok(rel) = target.strip_prefix(root) {
                let mut cur = root.to_path_buf();
                for comp in rel.components() {
                    cur.push(comp.as_os_str());
                    if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                        if meta_is_reparse(&meta) {
                            return Err(EngineError::ReparseEscapeRejected {
                                path: target.to_path_buf(),
                                detail: format!(
                                    "ancestor '{}' inside project root is a symlink",
                                    cur.display()
                                ),
                            });
                        }
                    }
                }
            }
        }

        if target.symlink_metadata().is_ok() {
            let resolved = resolve_final_target_path(target)?;
            validate_path_not_blocked(&resolved)?;
            if let Some(root) = project_root {
                if let Ok(canon_root) = std::fs::canonicalize(root) {
                    if !resolved.starts_with(&canon_root) {
                        return Err(EngineError::ReparseEscapeRejected {
                            path: target.to_path_buf(),
                            detail: format!(
                                "resolved target '{}' escapes project root '{}'",
                                resolved.display(),
                                canon_root.display()
                            ),
                        });
                    }
                }
            }
            if dir_contains_git_root(&resolved) {
                return Err(EngineError::BlockedPath {
                    path: target.to_path_buf(),
                    reason: format!(
                        "resolved target '{}' is a Git repository root containing `.git`",
                        resolved.display()
                    ),
                });
            }
        }
        Ok(())
    }

    pub fn fast_purge_entry(entry: &PlanEntry) -> Result<(u64, u64), EngineError> {
        validate_path_not_blocked(&entry.path)?;
        verify_ancestor_chain_no_escape(&entry.path, entry.project_root.as_deref())?;
        if dir_contains_git_root(&entry.path) {
            return Err(EngineError::BlockedPath {
                path: entry.path.clone(),
                reason: "target directory is a Git repository root containing `.git`".to_string(),
            });
        }
        verify_anchor_still_present(entry)?;
        verify_root_identity_matches(entry)?;
        let meta = std::fs::symlink_metadata(&entry.path).map_err(|e| {
            EngineError::IoError(format!("metadata failed '{}': {}", entry.path.display(), e))
        })?;
        if meta.file_type().is_symlink() {
            return Err(EngineError::ReparseEscapeRejected {
                path: entry.path.clone(),
                detail: "target root is a symlink".to_string(),
            });
        }
        if meta.is_dir() {
            std::fs::remove_dir_all(&entry.path).map_err(|e| {
                EngineError::IoError(format!("remove_dir_all '{}': {}", entry.path.display(), e))
            })?;
        } else {
            std::fs::remove_file(&entry.path).map_err(|e| {
                EngineError::IoError(format!("remove_file '{}': {}", entry.path.display(), e))
            })?;
        }
        Ok((entry.file_count, 0))
    }

    pub fn recycle_bin_entry(entry: &PlanEntry) -> Result<(u64, u64), EngineError> {
        Err(EngineError::IoError(format!(
            "RecycleBin mode is only supported on Windows ('{}')",
            entry.path.display()
        )))
    }
}

#[cfg(windows)]
pub use win::{
    capture_root_identity, fast_purge_entry, recycle_bin_entry, resolve_final_target_path,
    try_resolve_final_target_path_if_exists, verify_ancestor_chain_no_escape,
};

#[cfg(not(windows))]
pub use unix_stub::{
    capture_root_identity, fast_purge_entry, recycle_bin_entry, resolve_final_target_path,
    try_resolve_final_target_path_if_exists, verify_ancestor_chain_no_escape,
};
