use rayon::prelude::*;
use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Join a relative path string that may contain `/` or `\` onto `base` using native
/// path separators, preventing invalid `/` inside Windows `\\?\` extended-length paths.
pub(crate) fn join_rel_path(base: &Path, rel: &str) -> PathBuf {
    let mut out = base.to_path_buf();
    for seg in rel.split(['/', '\\']) {
        if !seg.is_empty() {
            out.push(seg);
        }
    }
    out
}

/// Convert a path to an extended-length Windows `\\?\` path when needed (>= 240 chars)
/// or normalize `/` to `\` when already `\\?\`-prefixed, so `std::fs` and Win32 APIs
/// work reliably beyond `MAX_PATH` even when `LongPathsEnabled = 0`.
#[cfg(windows)]
pub(crate) fn win_fs_path(path: &Path) -> Cow<'_, Path> {
    let raw = path.to_string_lossy();
    if raw.starts_with(r"\\?\") {
        if raw.contains('/') {
            return Cow::Owned(PathBuf::from(raw.replace('/', "\\")));
        }
        return Cow::Borrowed(path);
    }
    if raw.len() >= 240 && path.is_absolute() && !raw.starts_with(r"\\.\") {
        let unified = raw.replace('/', "\\");
        let extended = if let Some(unc) = unified.strip_prefix(r"\\") {
            format!(r"\\?\UNC\{}", unc)
        } else {
            format!(r"\\?\{}", unified)
        };
        return Cow::Owned(PathBuf::from(extended));
    }
    Cow::Borrowed(path)
}

#[cfg(not(windows))]
pub(crate) fn win_fs_path(path: &Path) -> Cow<'_, Path> {
    Cow::Borrowed(path)
}

#[cfg(windows)]
pub(crate) fn to_win_extended_wide(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    let fs_path = win_fs_path(path);
    fs_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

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

type FileId = (u32, u32, u32);
type MultiLinkMap = HashMap<FileId, InodeEntry>;
type PhysicalAndLinks = (u64, Option<(FileId, u32)>);

/// Check if already-fetched metadata represents a symlink or NTFS reparse point.
pub(crate) fn meta_is_reparse(meta: &std::fs::Metadata) -> bool {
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

/// Measure true physical disk usage, logical apparent size, and NTFS hardlink
/// deduplication / external-link reclaimability for a directory or single file.
///
/// Safety guarantees:
/// - Never follows child symlinks or NTFS junctions (`FILE_ATTRIBUTE_REPARSE_POINT`).
/// - If the root itself is a reparse point, returns immediately with `is_reparse_root = true`
///   and zeroed sizes without descending.
pub fn measure_path(root: &Path) -> DiskUsageStats {
    let mut stats = DiskUsageStats::default();
    let root_meta = match std::fs::symlink_metadata(win_fs_path(root)) {
        Ok(m) => m,
        Err(_) => return stats,
    };

    stats.newest_mtime_secs = system_time_to_epoch(root_meta.modified().ok());

    if meta_is_reparse(&root_meta) {
        stats.is_reparse_root = true;
        return stats;
    }

    let mut multi_links: MultiLinkMap = HashMap::new();

    if root_meta.is_file() {
        record_file(root, &root_meta, &mut stats, &mut multi_links);
    } else if root_meta.is_dir() {
        let mut top_subdirs = Vec::new();
        if let Ok(entries) = std::fs::read_dir(win_fs_path(root)) {
            for entry in entries.flatten() {
                // `DirEntry::metadata()` on Windows reads directly from WIN32_FIND_DATAW
                // without following symlinks/junctions and without issuing an extra syscall.
                let meta = match entry.metadata() {
                    Ok(m) => m,
                    Err(_) => continue,
                };
                if meta_is_reparse(&meta) {
                    continue;
                }
                let mtime = system_time_to_epoch(meta.modified().ok());
                if mtime > stats.newest_mtime_secs {
                    stats.newest_mtime_secs = mtime;
                }
                let child = root.join(entry.file_name());
                if meta.is_dir() {
                    top_subdirs.push(child);
                } else if meta.is_file() {
                    record_file(&child, &meta, &mut stats, &mut multi_links);
                }
            }
        }

        if top_subdirs.len() >= 2 {
            let partials: Vec<(DiskUsageStats, MultiLinkMap)> = top_subdirs
                .par_iter()
                .map(|sub| measure_subtree_iterative(sub))
                .collect();
            for (part_stats, part_links) in partials {
                merge_stats(&mut stats, &part_stats);
                merge_multi_links(&mut multi_links, part_links);
            }
        } else {
            for sub in top_subdirs {
                let (part_stats, part_links) = measure_subtree_iterative(&sub);
                merge_stats(&mut stats, &part_stats);
                merge_multi_links(&mut multi_links, part_links);
            }
        }
    }

    finalize_inode_accounting(&mut stats, multi_links);
    stats
}

fn measure_subtree_iterative(start: &Path) -> (DiskUsageStats, MultiLinkMap) {
    let mut stats = DiskUsageStats::default();
    let mut multi_links: MultiLinkMap = HashMap::new();
    let mut stack = vec![start.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(win_fs_path(&dir)) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let meta = match entry.metadata() {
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
            let child = dir.join(entry.file_name());
            if meta.is_dir() {
                stack.push(child);
            } else if meta.is_file() {
                record_file(&child, &meta, &mut stats, &mut multi_links);
            }
        }
    }

    (stats, multi_links)
}

fn merge_stats(dst: &mut DiskUsageStats, src: &DiskUsageStats) {
    dst.logical_bytes = dst.logical_bytes.saturating_add(src.logical_bytes);
    dst.physical_bytes = dst.physical_bytes.saturating_add(src.physical_bytes);
    dst.reclaimable_bytes = dst.reclaimable_bytes.saturating_add(src.reclaimable_bytes);
    dst.shared_hardlink_bytes = dst
        .shared_hardlink_bytes
        .saturating_add(src.shared_hardlink_bytes);
    dst.file_count = dst.file_count.saturating_add(src.file_count);
    dst.hardlinked_files = dst.hardlinked_files.saturating_add(src.hardlinked_files);
    if src.newest_mtime_secs > dst.newest_mtime_secs {
        dst.newest_mtime_secs = src.newest_mtime_secs;
    }
}

fn merge_multi_links(dst: &mut MultiLinkMap, src: MultiLinkMap) {
    for (key, entry) in src {
        dst.entry(key)
            .and_modify(|existing| {
                existing.observed_count =
                    existing.observed_count.saturating_add(entry.observed_count);
                if entry.n_links > existing.n_links {
                    existing.n_links = entry.n_links;
                }
                if entry.physical_bytes > existing.physical_bytes {
                    existing.physical_bytes = entry.physical_bytes;
                }
            })
            .or_insert(entry);
    }
}

/// Measure a set of specific files (e.g. Ollama blobs) with hardlink dedup.
#[allow(dead_code)]
pub fn measure_files(files: &[PathBuf]) -> DiskUsageStats {
    let mut stats = DiskUsageStats::default();
    let mut multi_links: MultiLinkMap = HashMap::new();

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
        record_file(path, &meta, &mut stats, &mut multi_links);
    }

    finalize_inode_accounting(&mut stats, multi_links);
    stats
}

fn finalize_inode_accounting(stats: &mut DiskUsageStats, inodes: MultiLinkMap) {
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

fn record_file(
    path: &Path,
    meta: &std::fs::Metadata,
    stats: &mut DiskUsageStats,
    multi_links: &mut MultiLinkMap,
) {
    let logical = meta.len();
    stats.logical_bytes = stats.logical_bytes.saturating_add(logical);
    stats.file_count = stats.file_count.saturating_add(1);

    let (physical, file_id_and_links) = query_physical_and_links(path, meta, logical);

    if let Some((key, n_links)) = file_id_and_links {
        if n_links <= 1 {
            // Fast path: 99%+ of files have a single link and cannot share an inode.
            // Avoids HashMap allocation and hashing completely.
            stats.physical_bytes = stats.physical_bytes.saturating_add(physical);
            stats.reclaimable_bytes = stats.reclaimable_bytes.saturating_add(physical);
            return;
        }
        let entry = multi_links.entry(key).or_insert(InodeEntry {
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
    to_win_extended_wide(path)
}

#[cfg(windows)]
fn query_compressed_size_wide(wide: &[u16], fallback_logical: u64) -> u64 {
    use windows_sys::Win32::Foundation::{GetLastError, NO_ERROR};
    use windows_sys::Win32::Storage::FileSystem::{GetCompressedFileSizeW, INVALID_FILE_SIZE};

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

#[cfg(windows)]
fn query_physical_and_links(
    path: &Path,
    meta: &std::fs::Metadata,
    logical: u64,
) -> PhysicalAndLinks {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_SPARSE_FILE, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };

    let wide = to_wide_null(path);
    let attrs_hint = meta.file_attributes();
    let mut attrs = attrs_hint;

    // Open with dwDesiredAccess = 0 (metadata-only open, avoids content read checks)
    // and FILE_FLAG_OPEN_REPARSE_POINT (never follows symlinks/junctions).
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };

    let file_id_and_links = if handle != INVALID_HANDLE_VALUE {
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
        unsafe { CloseHandle(handle) };
        if ok != 0 {
            attrs = info.dwFileAttributes;
            Some((
                (
                    info.dwVolumeSerialNumber,
                    info.nFileIndexHigh,
                    info.nFileIndexLow,
                ),
                info.nNumberOfLinks,
            ))
        } else {
            None
        }
    } else {
        None
    };

    // Only invoke GetCompressedFileSizeW when NTFS reports the file is compressed or sparse;
    // for regular uncompressed files GetCompressedFileSizeW returns the logical file size.
    let physical = if (attrs & (FILE_ATTRIBUTE_COMPRESSED | FILE_ATTRIBUTE_SPARSE_FILE)) != 0 {
        query_compressed_size_wide(&wide, logical)
    } else {
        logical
    };

    (physical, file_id_and_links)
}

#[cfg(not(windows))]
fn query_physical_and_links(
    path: &Path,
    meta: &std::fs::Metadata,
    logical: u64,
) -> PhysicalAndLinks {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = path;
        let dev = meta.dev() as u32;
        let ino = meta.ino();
        let hi = (ino >> 32) as u32;
        let lo = ino as u32;
        (
            logical,
            Some(((dev, hi, lo), meta.nlink().min(u32::MAX as u64) as u32)),
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (path, meta);
        (logical, None)
    }
}
