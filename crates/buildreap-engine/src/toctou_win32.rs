use crate::blocklist::{
    normalize_for_comparison, normalize_windows_display_path, validate_path_not_blocked,
    volume_root_for,
};
use crate::{EngineError, PlanEntry};
use std::path::Path;

/// Maximum allowed modification timestamp drift (1 ms) between plan creation and execution.
const MAX_MTIME_DRIFT_NANOS: i128 = 1_000_000;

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

/// Extract candidate anchor tokens `(token, allow_directory)` from `anchor_proof`.
///
/// Parses BuildReap's structured `"anchor: <ANCHOR> + marker: <MARKER>"` format verbatim first
/// so filenames containing spaces or punctuation (e.g. `My App.csproj`, `My Game.uproject`) and
/// directory anchors (`Assets`) are preserved intact. Falls back to token splitting for legacy
/// or manually-constructed anchor proof strings.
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
            if !norm_sub.contains('/')
                || norm_sub.eq_ignore_ascii_case("projectsettings/projectversion.txt")
            {
                return vec![(norm_sub, false)];
            }
        }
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
        if part.is_empty() {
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
                "makefile" | "gemfile" | "podfile" | "build" | "workspace"
            );
        if looks_like_manifest
            && !part.contains('/')
            && !part.contains('\\')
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

    let proj_meta =
        std::fs::symlink_metadata(project_root).map_err(|e| EngineError::ToctouMismatch {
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
        return Ok(());
    }

    let mut matched = false;
    for (token, allow_dir) in &tokens {
        if let Some(ext) = token.strip_prefix("*.") {
            let ext_lower = format!(".{}", ext.to_ascii_lowercase());
            if let Ok(rd) = std::fs::read_dir(project_root) {
                for item in rd.flatten() {
                    let name = item.file_name().to_string_lossy().to_ascii_lowercase();
                    if name.ends_with(&ext_lower) {
                        let meta = std::fs::symlink_metadata(item.path()).map_err(|e| {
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
            let candidate = project_root.join(token);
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
            if let Ok(meta) = std::fs::symlink_metadata(&candidate) {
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

/// Re-verify live identity (reparse flag, file ID, mtime within 1ms) against `PlanEntry`.
fn verify_root_identity_matches(entry: &PlanEntry) -> Result<(i128, Option<FileId>), EngineError> {
    let (cur_mtime, cur_file_id, cur_is_reparse) = capture_root_identity(&entry.path)?;
    if cur_is_reparse {
        return Err(EngineError::ReparseEscapeRejected {
            path: entry.path.clone(),
            detail: "target root has FILE_ATTRIBUTE_REPARSE_POINT set".to_string(),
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
    if entry.root_mtime_nanos != 0
        && (cur_mtime - entry.root_mtime_nanos).abs() > MAX_MTIME_DRIFT_NANOS
    {
        return Err(EngineError::ToctouMismatch {
            path: entry.path.clone(),
            detail: format!(
                "root mtime changed (expected {}, actual {}, drift {}ns > {}ns)",
                entry.root_mtime_nanos,
                cur_mtime,
                (cur_mtime - entry.root_mtime_nanos).abs(),
                MAX_MTIME_DRIFT_NANOS
            ),
        });
    }
    Ok((cur_mtime, cur_file_id))
}

#[cfg(windows)]
mod win {
    use super::*;
    use rayon::prelude::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::PathBuf;
    use std::ptr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_NO_MORE_FILES, FILETIME, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, DeleteFileW, FindClose, FindFirstFileW, FindNextFileW, GetFileAttributesW,
        GetFileInformationByHandle, GetFinalPathNameByHandleW, RemoveDirectoryW,
        SetFileAttributesW, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, INVALID_FILE_ATTRIBUTES, OPEN_EXISTING,
        WIN32_FIND_DATAW,
    };
    use windows_sys::Win32::UI::Shell::{
        SHFileOperationW, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT, FO_DELETE,
        SHFILEOPSTRUCTW,
    };

    const WINDOWS_TO_UNIX_EPOCH_100NS: i128 = 116_444_736_000_000_000;
    const FILE_NAME_NORMALIZED: u32 = 0x0;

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

    fn to_wide_null(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn to_wide_double_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0, 0]).collect()
    }

    /// Format a path with extended-length `\\?\` prefix for reliable Win32 long-path ops.
    fn to_extended_wide(path: &Path) -> Result<Vec<u16>, EngineError> {
        let disp = normalize_windows_display_path(path).map_err(|r| EngineError::BlockedPath {
            path: path.to_path_buf(),
            reason: r.to_string(),
        })?;
        let extended = if let Some(unc_rest) = disp.strip_prefix(r"\\") {
            format!(r"\\?\UNC\{}", unc_rest)
        } else {
            format!(r"\\?\{}", disp)
        };
        Ok(extended.encode_utf16().chain(std::iter::once(0)).collect())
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
        let mut buf = vec![0u16; 1024];
        let len = unsafe {
            GetFinalPathNameByHandleW(
                guard.0,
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
                    guard.0,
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

    /// Capture `(is_dir, is_reparse_point)` using extended-length no-follow handle open
    /// (immune to `MAX_PATH` limits and never follows symlinks or junctions).
    fn capture_root_kind(path: &Path) -> Result<(bool, bool), EngineError> {
        let guard = open_no_follow(path)?;
        let info = get_file_info(guard.0, path)?;
        let is_dir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        let is_reparse = (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        Ok((is_dir, is_reparse))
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
        const ERROR_PATH_NOT_FOUND: u32 = 3;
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
        drop(guard);
        let final_raw = open_follow_for_final_path(path)?;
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
            // Skip pure volume root like "c:\"
            if anc_cmp.len() <= 3 && anc_cmp.ends_with(":\\") {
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

                // Above project_root: resolve final path and ensure it stays valid and matches expected root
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
        // and enforce the immutable blocklist against the REAL filesystem destination.
        // This defeats BOTH same-volume ancestor-junction aliasing into protected paths
        // (e.g. junction -> C:\Windows / Documents / AppData\Settings / .git) AND 8.3 short names.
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

    fn clear_readonly_if_needed(wide_path: &[u16]) {
        let attrs = unsafe { GetFileAttributesW(wide_path.as_ptr()) };
        if attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY) != 0 {
            let new_attrs = attrs & !FILE_ATTRIBUTE_READONLY;
            let set_val = if new_attrs == 0 {
                FILE_ATTRIBUTE_NORMAL
            } else {
                new_attrs
            };
            unsafe {
                SetFileAttributesW(wide_path.as_ptr(), set_val);
            }
        }
    }

    fn delete_file_wide(path: &Path) -> Result<(), EngineError> {
        let wide = to_extended_wide(path)?;
        let ok = unsafe { DeleteFileW(wide.as_ptr()) };
        if ok != 0 {
            return Ok(());
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_ACCESS_DENIED {
            clear_readonly_if_needed(&wide);
            let ok2 = unsafe { DeleteFileW(wide.as_ptr()) };
            if ok2 != 0 {
                return Ok(());
            }
            let err2 = unsafe { GetLastError() };
            return Err(EngineError::IoError(format!(
                "DeleteFileW failed for '{}' (Win32 error {})",
                path.display(),
                err2
            )));
        }
        Err(EngineError::IoError(format!(
            "DeleteFileW failed for '{}' (Win32 error {})",
            path.display(),
            err
        )))
    }

    fn remove_dir_wide(path: &Path) -> Result<(), EngineError> {
        let wide = to_extended_wide(path)?;
        let ok = unsafe { RemoveDirectoryW(wide.as_ptr()) };
        if ok != 0 {
            return Ok(());
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_ACCESS_DENIED {
            clear_readonly_if_needed(&wide);
            let ok2 = unsafe { RemoveDirectoryW(wide.as_ptr()) };
            if ok2 != 0 {
                return Ok(());
            }
            let err2 = unsafe { GetLastError() };
            return Err(EngineError::IoError(format!(
                "RemoveDirectoryW failed for '{}' (Win32 error {})",
                path.display(),
                err2
            )));
        }
        Err(EngineError::IoError(format!(
            "RemoveDirectoryW failed for '{}' (Win32 error {})",
            path.display(),
            err
        )))
    }

    fn is_dot_or_dotdot(name_utf16: &[u16]) -> bool {
        matches!(name_utf16, [0x2E] | [0x2E, 0x2E])
    }

    fn entry_name_from_find_data(data: &WIN32_FIND_DATAW) -> Option<String> {
        let nul_pos = data
            .cFileName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(data.cFileName.len());
        let slice = &data.cFileName[..nul_pos];
        if slice.is_empty() || is_dot_or_dotdot(slice) {
            return None;
        }
        Some(String::from_utf16_lossy(slice))
    }

    fn make_find_pattern(dir: &Path) -> Result<Vec<u16>, EngineError> {
        let disp = normalize_windows_display_path(dir).map_err(|r| EngineError::BlockedPath {
            path: dir.to_path_buf(),
            reason: r.to_string(),
        })?;
        let extended = if let Some(unc_rest) = disp.strip_prefix(r"\\") {
            format!(r"\\?\UNC\{}\*", unc_rest)
        } else if disp.ends_with('\\') {
            format!(r"\\?\{}*", disp)
        } else {
            format!(r"\\?\{}\*", disp)
        };
        Ok(to_wide_null(OsStr::new(&extended)))
    }

    const ERROR_FILE_NOT_FOUND: u32 = 2;

    /// Scan `root` iteratively without EVER recursing into any reparse point (junction/symlink),
    /// and unlink ONLY the reparse stub itself (`RemoveDirectoryW` for reparse dirs,
    /// `DeleteFileW` for reparse files). Fails closed on unexpected scan errors.
    ///
    /// Returns `(stubs_unlinked, direct_root_modified)` where `direct_root_modified` is `true`
    /// when a direct child stub of `root` was unlinked (legitimately updating `root`'s NTFS mtime).
    pub fn unlink_reparse_stubs_recursive(root: &Path) -> Result<(u64, bool), EngineError> {
        let (_, _, root_is_reparse) = capture_root_identity(root)?;
        if root_is_reparse {
            return Err(EngineError::ReparseEscapeRejected {
                path: root.to_path_buf(),
                detail: "target root itself is a reparse point / junction".to_string(),
            });
        }

        let mut stack = vec![root.to_path_buf()];
        let mut stubs_unlinked: u64 = 0;
        let mut direct_root_modified = false;

        while let Some(dir) = stack.pop() {
            // TOCTOU guard: re-check that `dir` itself has not been swapped to a reparse point
            let (_, _, dir_is_reparse) = capture_root_identity(&dir)?;
            if dir_is_reparse {
                if dir == root {
                    return Err(EngineError::ReparseEscapeRejected {
                        path: root.to_path_buf(),
                        detail: "target root became a reparse point during scan".to_string(),
                    });
                }
                remove_dir_wide(&dir)?;
                stubs_unlinked += 1;
                if dir.parent() == Some(root) {
                    direct_root_modified = true;
                }
                continue;
            }

            let pattern = make_find_pattern(&dir)?;
            let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
            let find_handle = unsafe { FindFirstFileW(pattern.as_ptr(), &mut data) };
            if find_handle == INVALID_HANDLE_VALUE {
                let err = unsafe { GetLastError() };
                if err == ERROR_NO_MORE_FILES || err == ERROR_FILE_NOT_FOUND {
                    continue;
                }
                return Err(EngineError::IoError(format!(
                    "FindFirstFileW failed while scanning reparse points in '{}' (Win32 error {})",
                    dir.display(),
                    err
                )));
            }
            let _guard = FindGuard(find_handle);

            loop {
                if let Some(name) = entry_name_from_find_data(&data) {
                    let child = dir.join(&name);
                    let attrs = data.dwFileAttributes;
                    let is_reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                    let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;

                    if is_reparse {
                        if is_dir {
                            remove_dir_wide(&child)?;
                        } else {
                            delete_file_wide(&child)?;
                        }
                        stubs_unlinked += 1;
                        if dir == root {
                            direct_root_modified = true;
                        }
                    } else if is_dir {
                        stack.push(child);
                    }
                }

                let has_next = unsafe { FindNextFileW(find_handle, &mut data) };
                if has_next == 0 {
                    let err = unsafe { GetLastError() };
                    if err != ERROR_NO_MORE_FILES {
                        return Err(EngineError::IoError(format!(
                            "FindNextFileW failed while scanning reparse points in '{}' (Win32 error {})",
                            dir.display(),
                            err
                        )));
                    }
                    break;
                }
            }
        }

        Ok((stubs_unlinked, direct_root_modified))
    }

    /// Parallel handle-verified fast purge immune to NTFS junctions and symlinks.
    pub fn fast_purge_entry(entry: &PlanEntry) -> Result<(u64, u64), EngineError> {
        validate_path_not_blocked(&entry.path)?;
        verify_ancestor_chain_no_escape(&entry.path, entry.project_root.as_deref())?;
        verify_anchor_still_present(entry)?;
        let (_, expected_file_id) = verify_root_identity_matches(entry)?;

        // Check if target is actually a single regular file (rare, e.g. orphaned .gguf model)
        // using extended-length Win32 handle inspection (immune to MAX_PATH limits).
        let (root_is_dir, root_is_reparse) = capture_root_kind(&entry.path)?;
        if root_is_reparse {
            return Err(EngineError::ReparseEscapeRejected {
                path: entry.path.clone(),
                detail: "target root is a symlink/reparse point".to_string(),
            });
        }
        if !root_is_dir {
            delete_file_wide(&entry.path)?;
            return Ok((1, 0));
        }

        // BFS level-by-level traversal: NEVER recurse into reparse points!
        let mut levels: Vec<Vec<PathBuf>> = Vec::new();
        let mut current_level = vec![entry.path.clone()];
        let files_removed = AtomicU64::new(0);
        let stubs_unlinked = AtomicU64::new(0);
        let mut first_error: Option<EngineError> = None;

        while !current_level.is_empty() {
            let mut next_level: Vec<PathBuf> = Vec::new();
            let mut level_files: Vec<PathBuf> = Vec::new();

            let mut visited_dirs_this_level: Vec<PathBuf> = Vec::with_capacity(current_level.len());

            for dir in &current_level {
                // TOCTOU guard: re-verify `dir` is still not a reparse point right before enumerating
                match capture_root_identity(dir) {
                    Ok((_, _, true)) => {
                        if *dir == entry.path {
                            return Err(EngineError::ReparseEscapeRejected {
                                path: entry.path.clone(),
                                detail: "target root became a reparse point during purge"
                                    .to_string(),
                            });
                        }
                        if let Err(e) = remove_dir_wide(dir) {
                            if first_error.is_none() {
                                first_error = Some(e);
                            }
                        } else {
                            stubs_unlinked.fetch_add(1, Ordering::Relaxed);
                        }
                        continue;
                    }
                    Ok((_, _, false)) => {
                        visited_dirs_this_level.push(dir.clone());
                    }
                    Err(e) => {
                        if first_error.is_none() {
                            first_error = Some(e);
                        }
                        continue;
                    }
                }

                let pattern = match make_find_pattern(dir) {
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
                            dir.display(),
                            err
                        )));
                    }
                    continue;
                }
                let _guard = FindGuard(find_handle);

                loop {
                    if let Some(name) = entry_name_from_find_data(&data) {
                        let child = dir.join(&name);
                        let attrs = data.dwFileAttributes;
                        let is_reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                        let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;

                        if is_reparse {
                            // Unlink ONLY the reparse stub itself — NEVER recurse!
                            let res = if is_dir {
                                remove_dir_wide(&child)
                            } else {
                                delete_file_wide(&child)
                            };
                            match res {
                                Ok(()) => {
                                    stubs_unlinked.fetch_add(1, Ordering::Relaxed);
                                }
                                Err(e) => {
                                    if first_error.is_none() {
                                        first_error = Some(e);
                                    }
                                }
                            }
                        } else if is_dir {
                            next_level.push(child);
                        } else {
                            level_files.push(child);
                        }
                    }

                    if unsafe { FindNextFileW(find_handle, &mut data) } == 0 {
                        let err = unsafe { GetLastError() };
                        if err != ERROR_NO_MORE_FILES && first_error.is_none() {
                            first_error = Some(EngineError::IoError(format!(
                                "FindNextFileW failed for '{}' (Win32 error {})",
                                dir.display(),
                                err
                            )));
                        }
                        break;
                    }
                }
            }

            // Delete regular files in this level in parallel with rayon
            if !level_files.is_empty() {
                let err_opt: Option<EngineError> =
                    level_files.par_iter().find_map_any(|file_path| {
                        match delete_file_wide(file_path) {
                            Ok(()) => {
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

            levels.push(visited_dirs_this_level);
            current_level = next_level;
        }

        // Remove emptied subdirectories strictly bottom-up (skipping root at level 0)
        for level in levels.into_iter().skip(1).rev() {
            let err_opt: Option<EngineError> = level
                .par_iter()
                .find_map_any(|dir_path| remove_dir_wide(dir_path).err());
            if first_error.is_none() {
                first_error = err_opt;
            }
        }

        if let Some(err) = first_error {
            return Err(err);
        }

        // Final identity check on target root right before removing it
        let (_, cur_file_id, cur_is_reparse) = capture_root_identity(&entry.path)?;
        if cur_is_reparse {
            return Err(EngineError::ReparseEscapeRejected {
                path: entry.path.clone(),
                detail: "target root was swapped to a reparse point before final removal"
                    .to_string(),
            });
        }
        if expected_file_id.is_some() && cur_file_id != expected_file_id {
            return Err(EngineError::ToctouMismatch {
                path: entry.path.clone(),
                detail: "target root file ID changed before final removal".to_string(),
            });
        }

        remove_dir_wide(&entry.path)?;
        Ok((
            files_removed.load(Ordering::Relaxed),
            stubs_unlinked.load(Ordering::Relaxed),
        ))
    }

    /// Safe Windows Shell Recycle Bin move via `SHFileOperationW`.
    /// ALWAYS unlinks every nested junction/symlink stub FIRST (zero recursion) so
    /// Recycle Bin can never follow a reparse point to destroy an external target.
    pub fn recycle_bin_entry(entry: &PlanEntry) -> Result<(u64, u64), EngineError> {
        validate_path_not_blocked(&entry.path)?;
        verify_ancestor_chain_no_escape(&entry.path, entry.project_root.as_deref())?;
        verify_anchor_still_present(entry)?;
        let (_, expected_file_id) = verify_root_identity_matches(entry)?;

        let (root_is_dir, root_is_reparse) = capture_root_kind(&entry.path)?;
        if root_is_reparse {
            return Err(EngineError::ReparseEscapeRejected {
                path: entry.path.clone(),
                detail: "target root is a reparse point / symlink".to_string(),
            });
        }

        let (stubs_unlinked, direct_root_modified) = if root_is_dir {
            unlink_reparse_stubs_recursive(&entry.path)?
        } else {
            (0, false)
        };

        // TOCTOU defense-in-depth: re-verify ancestor chain and root identity right before SHFileOperationW.
        // If we just unlinked a direct child stub of `root`, NTFS legitimately updated `root`'s mtime,
        // so still enforce `!is_reparse` and exact file-ID match while skipping only the mtime drift check.
        verify_ancestor_chain_no_escape(&entry.path, entry.project_root.as_deref())?;
        if direct_root_modified {
            let (_, cur_file_id, cur_is_reparse) = capture_root_identity(&entry.path)?;
            if cur_is_reparse {
                return Err(EngineError::ReparseEscapeRejected {
                    path: entry.path.clone(),
                    detail: "target root has FILE_ATTRIBUTE_REPARSE_POINT set before RecycleBin"
                        .to_string(),
                });
            }
            if expected_file_id.is_some() && cur_file_id != expected_file_id {
                return Err(EngineError::ToctouMismatch {
                    path: entry.path.clone(),
                    detail: format!(
                        "root file ID changed before RecycleBin (expected {:?}, actual {:?})",
                        expected_file_id, cur_file_id
                    ),
                });
            }
        } else {
            verify_root_identity_matches(entry)?;
        }

        // SHFileOperationW expects a standard Windows path (no \\?\ prefix) double-NUL terminated
        let display_path =
            normalize_windows_display_path(&entry.path).map_err(|r| EngineError::BlockedPath {
                path: entry.path.clone(),
                reason: r.to_string(),
            })?;
        let p_from = to_wide_double_null(&display_path);

        let mut op: SHFILEOPSTRUCTW = unsafe { std::mem::zeroed() };
        op.hwnd = ptr::null_mut();
        op.wFunc = FO_DELETE;
        op.pFrom = p_from.as_ptr();
        op.pTo = ptr::null();
        op.fFlags = (FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT) as u16;

        let ret = unsafe { SHFileOperationW(&mut op) };
        if ret != 0 {
            let long_path_hint = if display_path.len() >= 248 {
                " (path exceeds Windows Recycle Bin MAX_PATH limit; retry with FastPurge / --purge)"
            } else {
                ""
            };
            return Err(EngineError::IoError(format!(
                "SHFileOperationW failed for '{}' (code 0x{:X}){}",
                entry.path.display(),
                ret,
                long_path_hint
            )));
        }
        if op.fAnyOperationsAborted != 0 {
            return Err(EngineError::IoError(format!(
                "SHFileOperationW aborted for '{}'",
                entry.path.display()
            )));
        }
        if entry.path.symlink_metadata().is_ok() {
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
        Ok((mtime_nanos, None, is_reparse))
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
        _project_root: Option<&Path>,
    ) -> Result<(), EngineError> {
        if target.symlink_metadata().is_ok() {
            let resolved = resolve_final_target_path(target)?;
            validate_path_not_blocked(&resolved)?;
        }
        Ok(())
    }

    pub fn fast_purge_entry(entry: &PlanEntry) -> Result<(u64, u64), EngineError> {
        validate_path_not_blocked(&entry.path)?;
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
