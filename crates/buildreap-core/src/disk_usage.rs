use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct DiskUsageStats {
    pub logical_bytes: u64,
    pub physical_bytes: u64,
    pub reclaimable_bytes: u64,
    pub shared_hardlink_bytes: u64,
    pub file_count: u64,
    pub hardlinked_files: u64,
    pub newest_mtime_secs: i64,
    pub is_reparse_root: bool,
}

#[derive(Debug, Clone, Copy)]
struct InodeEntry {
    physical_bytes: u64,
    n_links: u32,
    observed_count: u32,
}

/// Check if a path is a symlink or NTFS reparse point (junction, symlink, etc.)
/// without following it.
pub fn is_reparse_point(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        match std::fs::symlink_metadata(path) {
            Ok(meta) => (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0,
            Err(_) => false,
        }
    }
    #[cfg(not(windows))]
    {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => meta.file_type().is_symlink(),
            Err(_) => false,
        }
    }
}

/// Measure true physical disk usage, logical apparent size, and NTFS hardlink
/// deduplication / external-link reclaimability for a directory or single file.
///
/// Safety guarantees:
/// - Never follows child symlinks or NTFS junctions (`FILE_ATTRIBUTE_REPARSE_POINT`).
/// - If the root itself is a reparse point, returns immediately with `is_reparse_root = true`
///   and zeroed sizes without descending.
pub fn measure_path(root: &Path) -> DiskUsageStats {
    let mut stats = DiskUsageStats::default();
    let root_meta = match std::fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(_) => return stats,
    };

    stats.newest_mtime_secs = system_time_to_epoch(root_meta.modified().ok());

    if meta_is_reparse(&root_meta) {
        stats.is_reparse_root = true;
        return stats;
    }

    let mut inodes: HashMap<(u32, u32, u32), InodeEntry> = HashMap::new();

    if root_meta.is_file() {
        record_file(root, &root_meta, &mut stats, &mut inodes);
    } else if root_meta.is_dir() {
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let entries = match std::fs::read_dir(&dir) {
                Ok(e) => e,
                Err(_) => continue,
            };
            for entry in entries.flatten() {
                let child = entry.path();
                let meta = match std::fs::symlink_metadata(&child) {
                    Ok(m) => m,
                    Err(_) => continue,
                };
                if meta_is_reparse(&meta) {
                    // Never descend into symlinks or NTFS junctions or let reparse stubs skew age.
                    continue;
                }
                let mtime = system_time_to_epoch(meta.modified().ok());
                if mtime > stats.newest_mtime_secs {
                    stats.newest_mtime_secs = mtime;
                }
                if meta.is_dir() {
                    stack.push(child);
                } else if meta.is_file() {
                    record_file(&child, &meta, &mut stats, &mut inodes);
                }
            }
        }
    }

    finalize_inode_accounting(&mut stats, inodes);
    stats
}

/// Measure a set of specific files (e.g. Ollama blobs) with hardlink dedup.
#[allow(dead_code)]
pub fn measure_files(files: &[PathBuf]) -> DiskUsageStats {
    let mut stats = DiskUsageStats::default();
    let mut inodes: HashMap<(u32, u32, u32), InodeEntry> = HashMap::new();

    for path in files {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta_is_reparse(&meta) || !meta.is_file() {
            continue;
        }
        let mtime = system_time_to_epoch(meta.modified().ok());
        if mtime > stats.newest_mtime_secs {
            stats.newest_mtime_secs = mtime;
        }
        record_file(path, &meta, &mut stats, &mut inodes);
    }

    finalize_inode_accounting(&mut stats, inodes);
    stats
}

fn finalize_inode_accounting(
    stats: &mut DiskUsageStats,
    inodes: HashMap<(u32, u32, u32), InodeEntry>,
) {
    for entry in inodes.into_values() {
        stats.physical_bytes = stats.physical_bytes.saturating_add(entry.physical_bytes);
        if entry.n_links > 1 && entry.observed_count < entry.n_links {
            // At least one hardlink points to this inode outside the measured candidate.
            // Deleting only this candidate will NOT free these physical blocks.
            stats.shared_hardlink_bytes = stats
                .shared_hardlink_bytes
                .saturating_add(entry.physical_bytes);
            stats.hardlinked_files = stats
                .hardlinked_files
                .saturating_add(entry.observed_count as u64);
        } else {
            stats.reclaimable_bytes = stats.reclaimable_bytes.saturating_add(entry.physical_bytes);
        }
    }
}

fn meta_is_reparse(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn record_file(
    path: &Path,
    meta: &std::fs::Metadata,
    stats: &mut DiskUsageStats,
    inodes: &mut HashMap<(u32, u32, u32), InodeEntry>,
) {
    let logical = meta.len();
    stats.logical_bytes = stats.logical_bytes.saturating_add(logical);
    stats.file_count = stats.file_count.saturating_add(1);

    let physical = query_physical_size(path, logical);

    if let Some((key, n_links)) = query_file_id_and_links(path) {
        let entry = inodes.entry(key).or_insert(InodeEntry {
            physical_bytes: physical,
            n_links,
            observed_count: 0,
        });
        entry.observed_count = entry.observed_count.saturating_add(1);
        if n_links > entry.n_links {
            entry.n_links = n_links;
        }
        // Keep the larger reported physical size if metadata differed.
        if physical > entry.physical_bytes {
            entry.physical_bytes = physical;
        }
    } else {
        // Fallback when file index handle cannot be queried: treat as unique single-link file.
        stats.physical_bytes = stats.physical_bytes.saturating_add(physical);
        stats.reclaimable_bytes = stats.reclaimable_bytes.saturating_add(physical);
    }
}

pub fn system_time_to_epoch(time: Option<std::time::SystemTime>) -> i64 {
    time.and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(windows)]
fn to_wide_null(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    let raw = path.to_string_lossy();
    let needs_extended = raw.len() >= 240 && !raw.starts_with(r"\\?\");
    if needs_extended && path.is_absolute() {
        let extended = if let Some(unc) = raw.strip_prefix(r"\\") {
            format!(r"\\?\UNC\{}", unc)
        } else {
            format!(r"\\?\{}", raw)
        };
        extended.encode_utf16().chain(std::iter::once(0)).collect()
    } else {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }
}

#[cfg(windows)]
fn query_physical_size(path: &Path, fallback_logical: u64) -> u64 {
    use windows_sys::Win32::Foundation::{GetLastError, NO_ERROR};
    use windows_sys::Win32::Storage::FileSystem::{GetCompressedFileSizeW, INVALID_FILE_SIZE};

    let wide = to_wide_null(path);
    let mut high: u32 = 0;
    let low = unsafe { GetCompressedFileSizeW(wide.as_ptr(), &mut high) };
    if low == INVALID_FILE_SIZE {
        let err = unsafe { GetLastError() };
        if err != NO_ERROR {
            return fallback_logical;
        }
    }
    ((high as u64) << 32) | (low as u64)
}

#[cfg(not(windows))]
fn query_physical_size(_path: &Path, fallback_logical: u64) -> u64 {
    fallback_logical
}

#[cfg(windows)]
fn query_file_id_and_links(path: &Path) -> Option<((u32, u32, u32), u32)> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    let wide = to_wide_null(path);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return None;
    }

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    unsafe { CloseHandle(handle) };
    if ok == 0 {
        return None;
    }

    Some((
        (
            info.dwVolumeSerialNumber,
            info.nFileIndexHigh,
            info.nFileIndexLow,
        ),
        info.nNumberOfLinks,
    ))
}

#[cfg(not(windows))]
fn query_file_id_and_links(path: &Path) -> Option<((u32, u32, u32), u32)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(path).ok()?;
        let dev = meta.dev() as u32;
        let ino = meta.ino();
        let hi = (ino >> 32) as u32;
        let lo = ino as u32;
        Some(((dev, hi, lo), meta.nlink().min(u32::MAX as u64) as u32))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}
