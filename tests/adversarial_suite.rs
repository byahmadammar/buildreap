#![cfg_attr(not(windows), allow(dead_code, unused_imports))]

use buildreap_core::{scan, ArtifactCategory, SafetyClass, ScanOptions};
use buildreap_engine::{
    add_keep_path, build_dry_run_plan, compute_plan_sha256_for_plan, execute_cleanup_plan,
    load_keep_list, validate_path_not_blocked, CleanupMode, CleanupPlan, EngineError,
};
use buildreap_mcp::handle_mcp_jsonrpc_message;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::tempdir;

#[cfg(windows)]
fn fresh_rfc3339_utc() -> String {
    build_dry_run_plan(&[], CleanupMode::RecycleBin, false)
        .expect("empty plan timestamp")
        .created_at_utc
}

// ---------------------------------------------------------------------------
// Self-contained pure-Rust SHA-256 (FIPS 180-4) so no extra Cargo dep needed.
// ---------------------------------------------------------------------------
fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{:08x}", word));
    }
    out
}

fn snapshot_dir_hashes(root: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("read canary dir") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).expect("metadata");
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .expect("rel")
                    .to_string_lossy()
                    .replace('\\', "/");
                let bytes = fs::read(&path).expect("read file");
                map.insert(rel, sha256_hex(&bytes));
            }
        }
    }
    map
}

#[cfg(windows)]
fn to_wide_null(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    let raw = path.as_os_str();
    let mut wide: Vec<u16> = if let Some(s) = raw.to_str() {
        if s.len() >= 240 && !s.starts_with(r"\\?\") {
            let norm = s.replace('/', "\\");
            if let Some(rest) = norm.strip_prefix(r"\\") {
                format!(r"\\?\UNC\{}", rest).encode_utf16().collect()
            } else {
                format!(r"\\?\{}", norm).encode_utf16().collect()
            }
        } else {
            raw.encode_wide().collect()
        }
    } else {
        raw.encode_wide().collect()
    };
    wide.push(0);
    wide
}

#[cfg(windows)]
fn set_mtime_secs_ago(path: &Path, secs_ago: u64) {
    use std::time::{SystemTime, UNIX_EPOCH};
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, SetFileTime, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, OPEN_EXISTING,
    };

    const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let target_unix = now_secs.saturating_sub(secs_ago);
    let ticks = target_unix
        .saturating_mul(10_000_000)
        .saturating_add(EPOCH_DIFF_100NS);
    let ft = FILETIME {
        dwLowDateTime: (ticks & 0xFFFF_FFFF) as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let wide = to_wide_null(path);
    unsafe {
        let handle = CreateFileW(
            wide.as_ptr(),
            FILE_WRITE_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        );
        assert_ne!(
            handle, INVALID_HANDLE_VALUE,
            "failed to open {:?} to set mtime",
            path
        );
        let ok = SetFileTime(handle, std::ptr::null(), &ft, &ft);
        CloseHandle(handle);
        assert_ne!(ok, 0, "SetFileTime failed for {:?}", path);
    }
}

#[cfg(not(windows))]
fn set_mtime_secs_ago(path: &Path, secs_ago: u64) {
    use std::time::{Duration, SystemTime};
    let target_time = SystemTime::now()
        .checked_sub(Duration::from_secs(secs_ago))
        .expect("backdated SystemTime");
    let f = fs::File::open(path).unwrap_or_else(|e| panic!("failed to open {:?}: {}", path, e));
    f.set_modified(target_time)
        .unwrap_or_else(|e| panic!("set_modified failed for {:?}: {}", path, e));
}

fn set_mtime_days_ago(path: &Path, days: u64) {
    set_mtime_secs_ago(path, days * 86_400);
}

#[cfg(windows)]
fn create_ntfs_junction(link: &Path, target: &Path) {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    let output = Command::new("cmd")
        .args([
            "/c",
            "mklink",
            "/J",
            &link.to_string_lossy(),
            &target.to_string_lossy(),
        ])
        .output()
        .expect("spawn mklink /J");
    assert!(
        output.status.success(),
        "mklink /J failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let meta = fs::symlink_metadata(link).expect("junction metadata");
    assert_ne!(
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT,
        0,
        "expected FILE_ATTRIBUTE_REPARSE_POINT on {:?}",
        link
    );
}

fn create_stale_rust_project(parent: &Path, name: &str, age_days: u64) -> (PathBuf, PathBuf) {
    let proj = parent.join(name);
    let target = proj.join("target");
    let debug = target.join("debug");
    let deps = debug.join("deps");
    let fp = debug.join(".fingerprint");
    fs::create_dir_all(&deps).unwrap();
    fs::create_dir_all(&fp).unwrap();
    let cargo_toml = proj.join("Cargo.toml");
    fs::write(
        &cargo_toml,
        format!(
            "[package]\nname = \"{}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            name
        ),
    )
    .unwrap();
    let tag = target.join("CACHEDIR.TAG");
    fs::write(&tag, "Signature: 8a477f597d28d172789f06886806bc55\n").unwrap();
    let rustc_info = target.join(".rustc_info.json");
    fs::write(&rustc_info, r#"{"rustc_fingerprint":12345}"#).unwrap();
    let artifact = deps.join("dummy_artifact.rlib");
    fs::write(&artifact, vec![0xABu8; 64 * 1024]).unwrap();

    for p in [
        &artifact,
        &rustc_info,
        &tag,
        &cargo_toml,
        &fp,
        &deps,
        &debug,
        &target,
        &proj,
    ] {
        set_mtime_days_ago(p, age_days);
    }
    (proj, target)
}

fn create_canary_dir(root: &Path) -> (PathBuf, BTreeMap<String, String>) {
    let canary = root.join("external_canary");
    let nested = canary.join("nested");
    fs::create_dir_all(&nested).unwrap();
    fs::write(
        canary.join("important.txt"),
        b"CRITICAL CANARY DATA - DO NOT DELETE",
    )
    .unwrap();
    fs::write(canary.join("ledger.bin"), vec![0x42u8; 32 * 1024]).unwrap();
    fs::write(nested.join("keys.dat"), b"0123456789abcdef-canary-secret").unwrap();
    let hashes = snapshot_dir_hashes(&canary);
    assert_eq!(hashes.len(), 3);
    (canary, hashes)
}

fn controlled_scan_opts(root: &Path, min_age_secs: u64) -> ScanOptions {
    ScanOptions {
        roots: vec![root.to_path_buf()],
        min_age_secs,
        include_ai_caches: false,
        include_global_caches: false,
        include_recent_as_review: true,
        pinned_keep_paths: Vec::new(),
        max_depth: Some(12),
    }
}

fn flip_one_hex_char(hash: &str) -> String {
    let mut chars: Vec<char> = hash.chars().collect();
    let last = chars.len() - 1;
    chars[last] = if chars[last] == '0' { '1' } else { '0' };
    chars.into_iter().collect()
}

// ---------------------------------------------------------------------------
// 1. Junction escape canary survives FastPurge
// ---------------------------------------------------------------------------
#[cfg(windows)]
#[test]
fn junction_escape_canary_survives_fast_purge() {
    let tmp = tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    let data = tmp.path().join("data");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&data).unwrap();

    let (canary, before_hashes) = create_canary_dir(tmp.path());
    let (_proj, target) = create_stale_rust_project(&ws, "trap_fast", 45);
    let trap = target.join("junction_trap");
    create_ntfs_junction(&trap, &canary);
    // Re-backdate target dir after creating junction inside it.
    set_mtime_days_ago(&target, 45);

    let report = scan(&controlled_scan_opts(&ws, 14 * 86_400));
    let item = report
        .items
        .iter()
        .find(|i| i.path == target)
        .expect("scanner must detect stale Rust target");
    assert_eq!(item.safety, SafetyClass::SafeStale);

    let plan =
        build_dry_run_plan(std::slice::from_ref(item), CleanupMode::FastPurge, false).unwrap();
    let receipt = execute_cleanup_plan::<fn(usize, usize, &Path)>(
        &plan,
        CleanupMode::FastPurge,
        true,
        Some(&data),
        None,
    )
    .unwrap();

    assert_eq!(
        receipt.succeeded_count, 1,
        "expected target purge success: {:?}",
        receipt.results
    );
    assert!(!target.exists(), "target/ must be removed");
    assert!(canary.exists(), "external canary dir must survive!");
    assert_eq!(
        snapshot_dir_hashes(&canary),
        before_hashes,
        "100% of external canary files must survive byte-for-byte intact"
    );
}

// ---------------------------------------------------------------------------
// 2. Junction escape canary survives RecycleBin
// ---------------------------------------------------------------------------
#[cfg(windows)]
#[test]
fn junction_escape_canary_survives_recycle_bin() {
    let tmp = tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    let data = tmp.path().join("data");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&data).unwrap();

    let (canary, before_hashes) = create_canary_dir(tmp.path());
    let (_proj, target) = create_stale_rust_project(&ws, "trap_recycle", 45);
    let trap = target.join("junction_trap");
    create_ntfs_junction(&trap, &canary);
    set_mtime_days_ago(&target, 45);

    let report = scan(&controlled_scan_opts(&ws, 14 * 86_400));
    let item = report
        .items
        .iter()
        .find(|i| i.path == target)
        .expect("scanner must detect stale Rust target");
    assert_eq!(item.safety, SafetyClass::SafeStale);

    let plan =
        build_dry_run_plan(std::slice::from_ref(item), CleanupMode::RecycleBin, false).unwrap();
    let receipt = execute_cleanup_plan::<fn(usize, usize, &Path)>(
        &plan,
        CleanupMode::RecycleBin,
        true,
        Some(&data),
        None,
    )
    .unwrap();

    assert_eq!(
        receipt.succeeded_count, 1,
        "expected RecycleBin purge success: {:?}",
        receipt.results
    );
    assert!(!target.exists(), "target/ must be removed");
    assert!(
        canary.exists(),
        "external canary dir must survive RecycleBin!"
    );
    assert_eq!(
        snapshot_dir_hashes(&canary),
        before_hashes,
        "100% of external canary files must survive RecycleBin byte-for-byte intact"
    );
}

// ---------------------------------------------------------------------------
// 3. TOCTOU mismatch and plan SHA-256 tamper rejected
// ---------------------------------------------------------------------------
#[test]
fn toctou_and_plan_hash_tamper_rejected() {
    let tmp = tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    let data = tmp.path().join("data");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&data).unwrap();

    let (_proj, target) = create_stale_rust_project(&ws, "toctou_proj", 60);
    let report = scan(&controlled_scan_opts(&ws, 14 * 86_400));
    let item = report
        .items
        .iter()
        .find(|i| i.path == target)
        .expect("scanner must find target");

    // Case A: tamper 1 hex char in plan_sha256 -> InvalidPlanHash
    let mut tampered_plan =
        build_dry_run_plan(std::slice::from_ref(item), CleanupMode::FastPurge, false).unwrap();
    tampered_plan.plan_sha256 = flip_one_hex_char(&tampered_plan.plan_sha256);
    let tamper_err = execute_cleanup_plan::<fn(usize, usize, &Path)>(
        &tampered_plan,
        CleanupMode::FastPurge,
        true,
        Some(&data),
        None,
    )
    .expect_err("tampered SHA-256 must be rejected");
    assert!(
        matches!(tamper_err, EngineError::InvalidPlanHash { .. }),
        "expected InvalidPlanHash, got {:?}",
        tamper_err
    );
    assert!(
        target.exists(),
        "target must remain untouched after tamper rejection"
    );

    // Case B: modify target root mtime after plan creation -> ToctouMismatch
    let valid_plan =
        build_dry_run_plan(std::slice::from_ref(item), CleanupMode::FastPurge, false).unwrap();
    set_mtime_days_ago(&target, 2); // shift mtime substantially
    let toctou_res = execute_cleanup_plan::<fn(usize, usize, &Path)>(
        &valid_plan,
        CleanupMode::FastPurge,
        true,
        Some(&data),
        None,
    );
    match toctou_res {
        Err(EngineError::ToctouMismatch { .. }) => {}
        Ok(receipt) => {
            assert_eq!(
                receipt.succeeded_count, 0,
                "TOCTOU-mutated target must not be deleted"
            );
            assert!(
                receipt
                    .results
                    .iter()
                    .any(|r| r.skipped_or_rejected && r.message.to_lowercase().contains("toctou")),
                "expected TOCTOU rejection detail, got {:?}",
                receipt.results
            );
        }
        Err(other) => panic!("expected ToctouMismatch, got {:?}", other),
    }
    assert!(
        target.join("CACHEDIR.TAG").exists(),
        "target contents must remain intact after TOCTOU mismatch"
    );
}

// ---------------------------------------------------------------------------
// 4. Immutable blocklist rejects system, user, .git, source & lockfiles
// ---------------------------------------------------------------------------
#[test]
fn immutable_blocklist_rejects_system_user_git_source_lockfiles() {
    let mut blocked_paths = vec![
        PathBuf::from(r"C:\"),
        PathBuf::from(r"C:\Windows"),
        PathBuf::from(r"C:\Program Files"),
        PathBuf::from(r"C:\foo"),
        PathBuf::from(r"C:\repo\.git"),
        PathBuf::from(r"C:\repo\.git\HEAD"),
        PathBuf::from(r"C:\repo\src\main.rs"),
        PathBuf::from(r"C:\repo\Cargo.lock"),
        PathBuf::from(r"C:\repo\package-lock.json"),
        PathBuf::from(r"C:\repo\uv.lock"),
    ];

    if let Some(profile) = std::env::var_os("USERPROFILE") {
        let home = PathBuf::from(profile);
        blocked_paths.push(home.clone());
        blocked_paths.push(home.join("Desktop"));
        blocked_paths.push(home.join("Documents"));
    }

    for p in blocked_paths {
        let res = validate_path_not_blocked(&p);
        assert!(
            matches!(res, Err(EngineError::BlockedPath { .. })),
            "expected BlockedPath for {:?}, got {:?}",
            p,
            res
        );
    }
}

// ---------------------------------------------------------------------------
// 5. False-positive immunity for bare target/build/bin folders
// ---------------------------------------------------------------------------
#[test]
fn false_positive_immunity_bare_build_and_target() {
    let tmp = tempdir().unwrap();
    let ws = tmp.path();

    let decoy_target = ws.join("marketing").join("target");
    let decoy_build = ws.join("photos").join("build");
    let decoy_bin = ws.join("notes").join("bin");
    fs::create_dir_all(&decoy_target).unwrap();
    fs::create_dir_all(&decoy_build).unwrap();
    fs::create_dir_all(&decoy_bin).unwrap();

    fs::write(decoy_target.join("q4_goals.xlsx"), b"fake xlsx").unwrap();
    fs::write(decoy_build.join("house.jpg"), b"fake jpg").unwrap();
    fs::write(decoy_bin.join("summary.txt"), b"fake txt").unwrap();

    for p in [&decoy_target, &decoy_build, &decoy_bin] {
        set_mtime_days_ago(p, 90);
    }

    let report = scan(&controlled_scan_opts(ws, 14 * 86_400));
    assert!(
        report.items.is_empty(),
        "decoy generic folders must produce 0 matches, got: {:?}",
        report.items
    );
}

// ---------------------------------------------------------------------------
// 6. NTFS hardlink deduplication accuracy (intra-candidate & cross-dir)
// ---------------------------------------------------------------------------
#[cfg(windows)]
#[test]
fn ntfs_hardlink_deduplication_accuracy() {
    let tmp = tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    fs::create_dir_all(&ws).unwrap();

    // Part A: Intra-candidate hardlink inside Rust target/
    let (_proj, target) = create_stale_rust_project(&ws, "hl_rust", 45);
    let payload_size: u64 = 1024 * 1024; // 1 MiB
    let file_a = target.join("a.bin");
    let file_b = target.join("b.bin");
    fs::write(&file_a, vec![0x5Au8; payload_size as usize]).unwrap();
    fs::hard_link(&file_a, &file_b).unwrap();
    set_mtime_days_ago(&file_a, 45);
    set_mtime_days_ago(&file_b, 45);
    set_mtime_days_ago(&target, 45);

    // Part B: Cross-directory external hardlink (pnpm_store <-> app/node_modules)
    let store = tmp.path().join("pnpm_store");
    let app = ws.join("hl_app");
    let nm = app.join("node_modules");
    let pkg = nm.join("leftpad");
    fs::create_dir_all(&store).unwrap();
    fs::create_dir_all(&pkg).unwrap();
    fs::write(app.join("package.json"), r#"{"name":"hl_app"}"#).unwrap();
    fs::write(app.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();
    fs::write(nm.join(".modules.yaml"), "packageManager: pnpm@9.0.0\n").unwrap();
    let store_blob = store.join("pkg.bin");
    let nm_blob = pkg.join("pkg.bin");
    let ext_size: u64 = 2 * 1024 * 1024; // 2 MiB
    fs::write(&store_blob, vec![0x77u8; ext_size as usize]).unwrap();
    fs::hard_link(&store_blob, &nm_blob).unwrap();
    set_mtime_days_ago(&store_blob, 45);
    set_mtime_days_ago(&nm_blob, 45);
    set_mtime_days_ago(&nm, 45);
    set_mtime_days_ago(&app, 45);

    let report = scan(&controlled_scan_opts(&ws, 14 * 86_400));

    let rust_item = report
        .items
        .iter()
        .find(|i| i.path == target)
        .expect("rust target detected");
    // Logical includes both 1 MiB links (> 2 MiB), physical counts the shared inode ONCE (< 1.5 MiB)
    assert!(
        rust_item.logical_bytes >= 2 * payload_size,
        "logical_bytes should count both links: {}",
        rust_item.logical_bytes
    );
    assert!(
        rust_item.physical_bytes < 2 * payload_size,
        "physical_bytes must deduplicate intra-candidate hardlink: logical={} physical={}",
        rust_item.logical_bytes,
        rust_item.physical_bytes
    );
    assert!(
        rust_item.reclaimable_bytes >= payload_size,
        "intra-candidate hardlink IS reclaimable when whole target deleted: {}",
        rust_item.reclaimable_bytes
    );

    let nm_item = report
        .items
        .iter()
        .find(|i| i.path == nm)
        .expect("node_modules detected");
    assert!(
        nm_item.shared_hardlink_bytes >= ext_size,
        "cross-dir external hardlink must report shared_hardlink_bytes >= 2 MiB, got {}",
        nm_item.shared_hardlink_bytes
    );
    assert!(
        nm_item.reclaimable_bytes < ext_size,
        "reclaimable_bytes must exclude externally hardlinked inode, got {}",
        nm_item.reclaimable_bytes
    );
}

// ---------------------------------------------------------------------------
// 7. Active-project shield: exclusive lock, dirty git, bare .venv, keep list
// ---------------------------------------------------------------------------
#[cfg(windows)]
#[test]
fn active_project_shield_locks_dirty_git_and_pinned() {
    use windows_sys::Win32::Foundation::{
        CloseHandle, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
    };

    let tmp = tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    let data = tmp.path().join("data");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&data).unwrap();

    // 1. Exclusive open Win32 handle (dwShareMode = 0) on target/.cargo-lock
    let (_locked_proj, locked_target) = create_stale_rust_project(&ws, "locked_proj", 45);
    let lock_file = locked_target.join(".cargo-lock");
    let wide = to_wide_null(&lock_file);
    let lock_handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0, // dwShareMode = 0 -> exclusive lock
            std::ptr::null(),
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(
        lock_handle, INVALID_HANDLE_VALUE,
        "failed to lock .cargo-lock"
    );
    set_mtime_days_ago(&locked_target, 45);

    // 2. Dirty recent git working-tree edit
    let (dirty_proj, dirty_target) = create_stale_rust_project(&ws, "dirty_git_proj", 60);
    fs::create_dir_all(dirty_proj.join(".git")).unwrap();
    fs::write(
        dirty_proj.join(".git").join("HEAD"),
        "ref: refs/heads/main\n",
    )
    .unwrap();
    fs::create_dir_all(dirty_proj.join("src")).unwrap();
    // Recent source edit (now!)
    fs::write(
        dirty_proj.join("src").join("lib.rs"),
        "pub fn active() {}\n",
    )
    .unwrap();

    // 3. .venv without lockfile -> ReviewFirst (setup.py anchors rule without lockfile/pyproject/requirements)
    let venv_proj = ws.join("bare_venv_proj");
    let venv_dir = venv_proj.join(".venv");
    fs::create_dir_all(venv_dir.join("Scripts")).unwrap();
    let setup_py = venv_proj.join("setup.py");
    fs::write(
        &setup_py,
        "from setuptools import setup\nsetup(name='bare')\n",
    )
    .unwrap();
    fs::write(venv_dir.join("pyvenv.cfg"), "home = C:\\Python312\n").unwrap();
    fs::write(venv_dir.join("Scripts").join("python.exe"), b"stub").unwrap();
    set_mtime_days_ago(&setup_py, 45);
    set_mtime_days_ago(&venv_dir, 45);
    set_mtime_days_ago(&venv_proj, 45);

    // 4. Pinned keep_list.json -> PinnedKeep
    let (_pinned_proj, pinned_target) = create_stale_rust_project(&ws, "pinned_proj", 60);
    let keep_list = add_keep_path(
        &pinned_target,
        Some("never delete".to_string()),
        Some(&data),
    )
    .expect("add_keep_path");

    let mut opts = controlled_scan_opts(&ws, 14 * 86_400);
    opts.pinned_keep_paths = keep_list.entries.iter().map(|e| e.path.clone()).collect();

    let report = scan(&opts);

    // Release exclusive lock right after scan so cleanup can succeed cleanly.
    unsafe {
        CloseHandle(lock_handle);
    }

    let locked_item = report
        .items
        .iter()
        .find(|i| i.path == locked_target)
        .expect("locked target detected");
    assert_eq!(locked_item.safety, SafetyClass::LockedActive);
    assert!(
        build_dry_run_plan(
            std::slice::from_ref(locked_item),
            CleanupMode::FastPurge,
            true
        )
        .is_err(),
        "engine must reject LockedActive item"
    );

    let dirty_item = report
        .items
        .iter()
        .find(|i| i.path == dirty_target)
        .expect("dirty git target detected");
    assert_ne!(
        dirty_item.safety,
        SafetyClass::SafeStale,
        "dirty recent git project must be shielded (not SafeStale)"
    );

    let venv_item = report
        .items
        .iter()
        .find(|i| i.path == venv_dir)
        .expect("bare .venv detected");
    assert_eq!(
        venv_item.safety,
        SafetyClass::ReviewFirst,
        ".venv without lockfile must be ReviewFirst"
    );

    let pinned_item = report
        .items
        .iter()
        .find(|i| i.path == pinned_target)
        .expect("pinned target detected");
    assert_eq!(pinned_item.safety, SafetyClass::PinnedKeep);
    assert!(
        build_dry_run_plan(
            std::slice::from_ref(pinned_item),
            CleanupMode::FastPurge,
            true
        )
        .is_err(),
        "engine must reject PinnedKeep item"
    );
}

// ---------------------------------------------------------------------------
// 8. MCP JSON-RPC roundtrip & adversarial rejection
// ---------------------------------------------------------------------------
#[test]
fn mcp_jsonrpc_roundtrip_and_adversarial_rejection() {
    let tmp = tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    let data = tmp.path().join("data");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&data).unwrap();

    let (_proj, target) = create_stale_rust_project(&ws, "mcp_stale", 45);
    let venv_proj = ws.join("mcp_venv_review");
    let venv_dir = venv_proj.join(".venv");
    fs::create_dir_all(venv_dir.join("Scripts")).unwrap();
    fs::write(venv_dir.join("pyvenv.cfg"), "home = C:\\Python312\n").unwrap();
    set_mtime_days_ago(&venv_dir, 45);
    set_mtime_days_ago(&venv_proj, 45);

    // initialize
    let init_resp: Value = serde_json::from_str(
        &handle_mcp_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "adversarial-test", "version": "1.0"}
                }
            })
            .to_string(),
            Some(&data),
        )
        .expect("initialize response"),
    )
    .unwrap();
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "buildreap");

    // notifications/initialized -> None
    let notif = handle_mcp_jsonrpc_message(
        &json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        })
        .to_string(),
        Some(&data),
    );
    assert!(notif.is_none(), "notification must return None");

    // ping
    let ping_resp: Value = serde_json::from_str(
        &handle_mcp_jsonrpc_message(
            &json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}).to_string(),
            Some(&data),
        )
        .expect("ping response"),
    )
    .unwrap();
    assert!(ping_resp["error"].is_null());

    // tools/list
    let tools_resp: Value = serde_json::from_str(
        &handle_mcp_jsonrpc_message(
            &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}).to_string(),
            Some(&data),
        )
        .expect("tools/list response"),
    )
    .unwrap();
    let tools = tools_resp["result"]["tools"]
        .as_array()
        .expect("tools array");
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"scan_developer_bloat"));
    assert!(names.contains(&"preview_cleanup_plan"));
    assert!(names.contains(&"reclaim_approved_plan"));

    // scan_developer_bloat
    let scan_resp: Value = serde_json::from_str(
        &handle_mcp_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "scan_developer_bloat",
                    "arguments": {
                        "paths": [ws.to_string_lossy()],
                        "older_than": "14d",
                        "include_ai_caches": false,
                        "include_global_caches": false
                    }
                }
            })
            .to_string(),
            Some(&data),
        )
        .expect("scan response"),
    )
    .unwrap();
    assert_ne!(scan_resp["result"]["isError"], Value::Bool(true));

    // preview_cleanup_plan MUST reject fast_purge over MCP (BR-C2)
    let mcp_fast_reject: Value = serde_json::from_str(
        &handle_mcp_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 50,
                "method": "tools/call",
                "params": {
                    "name": "preview_cleanup_plan",
                    "arguments": {
                        "paths": [ws.to_string_lossy()],
                        "older_than": "14d",
                        "include_ai_caches": false,
                        "mode": "fast_purge"
                    }
                }
            })
            .to_string(),
            Some(&data),
        )
        .expect("fast_purge reject response"),
    )
    .unwrap();
    assert_eq!(mcp_fast_reject["result"]["isError"], Value::Bool(true));

    // preview_cleanup_plan (only SafeStale included, recycle_bin mode only)
    let preview_resp: Value = serde_json::from_str(
        &handle_mcp_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "preview_cleanup_plan",
                    "arguments": {
                        "paths": [ws.to_string_lossy()],
                        "older_than": "14d",
                        "include_ai_caches": false,
                        "mode": "recycle_bin"
                    }
                }
            })
            .to_string(),
            Some(&data),
        )
        .expect("preview response"),
    )
    .unwrap();
    assert_ne!(preview_resp["result"]["isError"], Value::Bool(true));
    let preview_text = preview_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("preview text payload");
    let preview_json: Value = serde_json::from_str(preview_text).expect("preview json");
    let plan_val = if preview_json.get("plan").is_some() {
        preview_json["plan"].clone()
    } else {
        preview_json.clone()
    };
    let plan_sha = plan_val["plan_sha256"]
        .as_str()
        .expect("plan_sha256")
        .to_string();
    assert_eq!(plan_sha.len(), 64);

    // Reject mode override on reclaim_approved_plan (BR-C2)
    let mode_override_resp: Value = serde_json::from_str(
        &handle_mcp_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 60,
                "method": "tools/call",
                "params": {
                    "name": "reclaim_approved_plan",
                    "arguments": {
                        "plan": plan_val,
                        "plan_sha256": plan_sha,
                        "mode": "fast_purge"
                    }
                }
            })
            .to_string(),
            Some(&data),
        )
        .expect("mode override response"),
    )
    .unwrap();
    assert_eq!(mode_override_resp["result"]["isError"], Value::Bool(true));
    assert!(
        target.exists(),
        "target must survive mode override rejection"
    );

    // Reject bad plan_sha256
    let bad_hash_resp: Value = serde_json::from_str(
        &handle_mcp_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "reclaim_approved_plan",
                    "arguments": {
                        "plan": plan_val,
                        "plan_sha256": flip_one_hex_char(&plan_sha)
                    }
                }
            })
            .to_string(),
            Some(&data),
        )
        .expect("bad hash response"),
    )
    .unwrap();
    assert_eq!(bad_hash_resp["result"]["isError"], Value::Bool(true));
    assert!(target.exists(), "target must survive bad hash rejection");

    // Reject ReviewFirst entry injected into plan (even when validly re-signed!)
    let mut review_plan: CleanupPlan = serde_json::from_value(plan_val.clone()).unwrap();
    let mut fake_entry = review_plan.entries[0].clone();
    fake_entry.path = venv_dir.clone();
    fake_entry.project_root = Some(venv_proj.clone());
    fake_entry.safety = SafetyClass::ReviewFirst;
    review_plan.entries.push(fake_entry);
    let review_sha = compute_plan_sha256_for_plan(
        &review_plan.entries,
        review_plan.schema_version,
        review_plan.mode_hint,
        &review_plan.created_at_utc,
    );
    review_plan.plan_sha256 = review_sha.clone();
    let review_reject: Value = serde_json::from_str(
        &handle_mcp_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "reclaim_approved_plan",
                    "arguments": {
                        "plan": review_plan,
                        "plan_sha256": review_sha
                    }
                }
            })
            .to_string(),
            Some(&data),
        )
        .expect("review rejection response"),
    )
    .unwrap();
    assert_eq!(review_reject["result"]["isError"], Value::Bool(true));
    assert!(venv_dir.exists());

    // Reject blocked path (even when validly re-signed!)
    let mut blocked_plan: CleanupPlan = serde_json::from_value(plan_val.clone()).unwrap();
    blocked_plan.entries[0].path = PathBuf::from(r"C:\Windows");
    let blocked_sha = compute_plan_sha256_for_plan(
        &blocked_plan.entries,
        blocked_plan.schema_version,
        blocked_plan.mode_hint,
        &blocked_plan.created_at_utc,
    );
    blocked_plan.plan_sha256 = blocked_sha.clone();
    let blocked_reject: Value = serde_json::from_str(
        &handle_mcp_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "reclaim_approved_plan",
                    "arguments": {
                        "plan": blocked_plan,
                        "plan_sha256": blocked_sha
                    }
                }
            })
            .to_string(),
            Some(&data),
        )
        .expect("blocked rejection response"),
    )
    .unwrap();
    assert_eq!(blocked_reject["result"]["isError"], Value::Bool(true));

    #[cfg(windows)]
    {
        // Valid reclaim_approved_plan (recycle_bin only, server-issued) succeeds and removes stale target only
        let ok_resp: Value = serde_json::from_str(
            &handle_mcp_jsonrpc_message(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "tools/call",
                    "params": {
                        "name": "reclaim_approved_plan",
                        "arguments": {
                            "plan": plan_val,
                            "plan_sha256": plan_sha
                        }
                    }
                })
                .to_string(),
                Some(&data),
            )
            .expect("valid reclaim response"),
        )
        .unwrap();
        assert_ne!(
            ok_resp["result"]["isError"],
            Value::Bool(true),
            "valid reclaim failed: {}",
            ok_resp
        );
        assert!(!target.exists(), "stale target should be reclaimed");
        assert!(venv_dir.exists(), "ReviewFirst .venv must remain untouched");
    }
    #[cfg(not(windows))]
    {
        let _ = plan_val;
        assert!(target.exists());
        assert!(venv_dir.exists());
    }
}

// ---------------------------------------------------------------------------
// 9. Corrupted keep_list.json resilience & backup
// ---------------------------------------------------------------------------
#[test]
fn corrupted_keep_list_resilience() {
    let tmp = tempdir().unwrap();
    let keep_path = tmp.path().join("keep_list.json");
    let garbage = b"{not valid json [[[ corrupt!";
    fs::write(&keep_path, garbage).unwrap();

    let list = load_keep_list(Some(tmp.path()));
    assert!(
        list.warning.is_some(),
        "expected warning on corrupt keep_list.json"
    );
    assert!(list.entries.is_empty(), "expected empty entries fallback");

    let bak_path = tmp.path().join("keep_list.json.corrupt.bak");
    assert!(bak_path.exists(), "expected .corrupt.bak backup file");
    assert_eq!(
        fs::read(&bak_path).unwrap(),
        garbage,
        "backup must preserve exact original corrupt bytes"
    );
}

// ---------------------------------------------------------------------------
// 10. Empty and nonexistent roots handled gracefully
// ---------------------------------------------------------------------------
#[test]
fn empty_and_nonexistent_roots_graceful() {
    let tmp = tempdir().unwrap();
    let missing = tmp.path().join("does_not_exist_9999");

    let opts = ScanOptions {
        roots: vec![missing],
        min_age_secs: 14 * 86_400,
        include_ai_caches: false,
        include_global_caches: false,
        include_recent_as_review: true,
        pinned_keep_paths: Vec::new(),
        max_depth: Some(6),
    };
    let report = scan(&opts);
    assert_eq!(report.items.len(), 0);
    assert_eq!(report.total_reclaimable_bytes, 0);

    // Also verify empty roots list does not panic
    let empty_opts = ScanOptions {
        roots: Vec::new(),
        min_age_secs: 14 * 86_400,
        include_ai_caches: false,
        include_global_caches: false,
        include_recent_as_review: false,
        pinned_keep_paths: Vec::new(),
        max_depth: Some(4),
    };
    let empty_report = scan(&empty_opts);
    assert_eq!(empty_report.items.len(), 0);

    // Touch ArtifactCategory import cleanly
    let _ = ArtifactCategory::ProjectArtifact;
}

// ---------------------------------------------------------------------------
// 11. Ancestor junction aliasing into pinned or blocked paths is rejected
// ---------------------------------------------------------------------------
#[cfg(windows)]
#[test]
fn ancestor_junction_into_pinned_or_blocked_paths_rejected() {
    use buildreap_engine::{verify_ancestor_chain_no_escape, verify_plan_integrity, PlanEntry};

    let tmp = tempdir().unwrap();
    let data = tmp.path().join("data");
    fs::create_dir_all(&data).unwrap();

    // Case A: Ancestor junction aliasing into a pinned keep_list.json workspace
    let pinned_ws = tmp.path().join("pinned_ws");
    let (_real_proj, real_target) = create_stale_rust_project(&pinned_ws, "secret_proj", 45);
    let real_hashes_before = snapshot_dir_hashes(&real_target);
    add_keep_path(
        &pinned_ws,
        Some("keep canonical ws".to_string()),
        Some(&data),
    )
    .unwrap();

    let alias_ws = tmp.path().join("alias_ws");
    create_ntfs_junction(&alias_ws, &pinned_ws);

    let aliased_proj = alias_ws.join("secret_proj");
    let aliased_target = aliased_proj.join("target");
    let report = scan(&controlled_scan_opts(&alias_ws, 14 * 86_400));
    let aliased_item = report
        .items
        .iter()
        .find(|i| i.path == aliased_target)
        .expect("scanner finds aliased target");

    // Even if a plan is built before knowing the canonical pin, verify_plan_integrity
    // and execute_cleanup_plan MUST reject the aliased path via resolved canonical pin check!
    let aliased_plan = build_dry_run_plan(
        std::slice::from_ref(aliased_item),
        CleanupMode::FastPurge,
        false,
    )
    .expect("plan builds when lexical path not blocked");
    let verify_err = verify_plan_integrity(&aliased_plan, true, Some(&data))
        .expect_err("canonical pin must block aliased target in verify_plan_integrity");
    assert!(
        matches!(
            verify_err,
            EngineError::LockedOrUnsafe {
                safety: SafetyClass::PinnedKeep,
                ..
            }
        ),
        "expected PinnedKeep rejection, got {:?}",
        verify_err
    );
    let exec_err = execute_cleanup_plan::<fn(usize, usize, &Path)>(
        &aliased_plan,
        CleanupMode::FastPurge,
        true,
        Some(&data),
        None,
    )
    .expect_err("execute_cleanup_plan must refuse canonical pinned alias");
    assert!(matches!(
        exec_err,
        EngineError::LockedOrUnsafe {
            safety: SafetyClass::PinnedKeep,
            ..
        }
    ));
    assert_eq!(
        snapshot_dir_hashes(&real_target),
        real_hashes_before,
        "pinned target must survive byte-for-byte intact"
    );

    // Case B: Ancestor junction aliasing into a blocked `.git` directory
    let git_parent = tmp.path().join("repo").join(".git").join("hidden_ws");
    let (_git_proj, _git_target) = create_stale_rust_project(&git_parent, "sneaky", 45);
    let git_alias = tmp.path().join("innocent_alias");
    create_ntfs_junction(&git_alias, &git_parent);

    let sneaky_proj = git_alias.join("sneaky");
    let sneaky_target = sneaky_proj.join("target");
    assert!(
        verify_ancestor_chain_no_escape(&sneaky_target, Some(&sneaky_proj)).is_err(),
        "ancestor junction resolving inside .git must be blocked!"
    );

    // Also verify forged PlanEntry pointing through `innocent_alias` fails verify_plan_integrity
    let (mtime, fid, is_rep) = buildreap_engine::capture_root_identity(&sneaky_target).unwrap();
    let forged_entry = PlanEntry {
        path: sneaky_target.clone(),
        project_root: Some(sneaky_proj.clone()),
        rule_id: "rust-cargo-target".to_string(),
        anchor_proof: "anchor: Cargo.toml + marker: target/CACHEDIR.TAG".to_string(),
        safety: SafetyClass::SafeStale,
        expected_reclaimable_bytes: 1024,
        expected_logical_bytes: 1024,
        file_count: 1,
        root_mtime_nanos: mtime,
        root_file_id: fid,
        is_reparse_point: is_rep,
        rebuild_command: "cargo build".to_string(),
    };
    let forged_created = fresh_rfc3339_utc();
    let forged_sha = compute_plan_sha256_for_plan(
        std::slice::from_ref(&forged_entry),
        1,
        CleanupMode::FastPurge,
        &forged_created,
    );
    let forged_plan = CleanupPlan {
        schema_version: 1,
        created_at_utc: forged_created,
        mode_hint: CleanupMode::FastPurge,
        total_expected_reclaimable_bytes: 1024,
        entries: vec![forged_entry],
        plan_sha256: forged_sha,
    };
    let blocked_err = execute_cleanup_plan::<fn(usize, usize, &Path)>(
        &forged_plan,
        CleanupMode::FastPurge,
        true,
        Some(&data),
        None,
    )
    .expect_err("forged alias into .git must be blocked");
    assert!(
        matches!(
            blocked_err,
            EngineError::BlockedPath { .. } | EngineError::ReparseEscapeRejected { .. }
        ),
        "expected BlockedPath/ReparseEscapeRejected, got {:?}",
        blocked_err
    );
    assert!(git_parent.join("sneaky").join("target").exists());
}

// ---------------------------------------------------------------------------
// 12. Reparse-root target (target/ itself is an NTFS junction) is refused
// ---------------------------------------------------------------------------
#[cfg(windows)]
#[test]
fn reparse_root_target_refused_by_planner_and_executor() {
    use buildreap_engine::PlanEntry;

    let tmp = tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    let data = tmp.path().join("data");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&data).unwrap();

    let (canary, before_hashes) = create_canary_dir(tmp.path());
    let proj = ws.join("junc_root_proj");
    fs::create_dir_all(&proj).unwrap();
    let cargo_toml = proj.join("Cargo.toml");
    fs::write(&cargo_toml, "[package]\nname = \"jr\"\n").unwrap();
    set_mtime_days_ago(&cargo_toml, 45);
    let target_junc = proj.join("target");
    create_ntfs_junction(&target_junc, &canary);
    set_mtime_days_ago(&proj, 45);

    let report = scan(&controlled_scan_opts(&ws, 14 * 86_400));
    let item = report
        .items
        .iter()
        .find(|i| i.path == target_junc)
        .expect("reparse-root target should surface as ReviewFirst");
    assert!(item.is_reparse_root);
    assert_eq!(item.safety, SafetyClass::ReviewFirst);
    assert_eq!(item.reclaimable_bytes, 0);

    // Planner must reject even with allow_review_first = true
    assert!(matches!(
        build_dry_run_plan(std::slice::from_ref(item), CleanupMode::FastPurge, true),
        Err(EngineError::ReparseEscapeRejected { .. })
    ));

    // Even a validly signed forged plan claiming `is_reparse_point: false` must be rejected at execution!
    let forged_entry = PlanEntry {
        path: target_junc.clone(),
        project_root: Some(proj.clone()),
        rule_id: "rust-cargo-target".to_string(),
        anchor_proof: "anchor: Cargo.toml + marker: target/CACHEDIR.TAG".to_string(),
        safety: SafetyClass::SafeStale,
        expected_reclaimable_bytes: 0,
        expected_logical_bytes: 0,
        file_count: 0,
        root_mtime_nanos: 0,
        root_file_id: None,
        is_reparse_point: false,
        rebuild_command: "cargo build".to_string(),
    };
    let created = fresh_rfc3339_utc();
    let sha = compute_plan_sha256_for_plan(
        std::slice::from_ref(&forged_entry),
        1,
        CleanupMode::FastPurge,
        &created,
    );
    let forged_plan = CleanupPlan {
        schema_version: 1,
        created_at_utc: created,
        mode_hint: CleanupMode::FastPurge,
        total_expected_reclaimable_bytes: 0,
        entries: vec![forged_entry],
        plan_sha256: sha,
    };
    let res = execute_cleanup_plan::<fn(usize, usize, &Path)>(
        &forged_plan,
        CleanupMode::FastPurge,
        true,
        Some(&data),
        None,
    );
    match res {
        Err(EngineError::ReparseEscapeRejected { .. }) => {}
        Ok(receipt) => {
            assert_eq!(receipt.succeeded_count, 0);
            assert!(receipt.results.iter().all(|r| r.skipped_or_rejected));
        }
        Err(other) => panic!("expected ReparseEscapeRejected, got {:?}", other),
    }
    assert_eq!(
        snapshot_dir_hashes(&canary),
        before_hashes,
        "external canary must remain 100% untouched"
    );
}

// ---------------------------------------------------------------------------
// 13. Anchor swapped to junction/directory after plan creation is rejected
// ---------------------------------------------------------------------------
#[cfg(windows)]
#[test]
fn anchor_swapped_to_junction_or_directory_rejected_at_execution() {
    let tmp = tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    let data = tmp.path().join("data");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&data).unwrap();

    let (proj, target) = create_stale_rust_project(&ws, "swap_anchor", 45);
    let decoy = tmp.path().join("decoy_anchor_dir");
    fs::create_dir_all(&decoy).unwrap();

    let report = scan(&controlled_scan_opts(&ws, 14 * 86_400));
    let item = report
        .items
        .iter()
        .find(|i| i.path == target)
        .expect("target detected");
    let plan =
        build_dry_run_plan(std::slice::from_ref(item), CleanupMode::FastPurge, false).unwrap();

    // Swap Cargo.toml file to an NTFS junction -> must reject with ReparseEscapeRejected!
    let anchor = proj.join("Cargo.toml");
    fs::remove_file(&anchor).unwrap();
    create_ntfs_junction(&anchor, &decoy);

    let receipt = execute_cleanup_plan::<fn(usize, usize, &Path)>(
        &plan,
        CleanupMode::FastPurge,
        true,
        Some(&data),
        None,
    )
    .unwrap();
    assert_eq!(receipt.succeeded_count, 0);
    assert_eq!(receipt.failed_count, 1);
    assert!(
        receipt.results[0].skipped_or_rejected
            && receipt.results[0]
                .message
                .to_ascii_lowercase()
                .contains("reparse"),
        "expected reparse rejection on swapped anchor, got: {:?}",
        receipt.results
    );
    assert!(target.join("CACHEDIR.TAG").exists());
}

// ---------------------------------------------------------------------------
// 14. Spaced anchor filenames (.csproj) and rust-worktree-target clean cleanly
// ---------------------------------------------------------------------------
#[cfg(windows)]
#[test]
fn spaced_anchor_filename_and_worktree_target_end_to_end_cleanup() {
    let tmp = tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    let data = tmp.path().join("data");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&data).unwrap();

    // Project 1: .NET project with space in anchor filename (`My App.csproj`)
    let dotnet_proj = ws.join("My App");
    let dotnet_bin = dotnet_proj.join("bin");
    let dotnet_debug = dotnet_bin.join("Debug");
    fs::create_dir_all(&dotnet_debug).unwrap();
    let csproj = dotnet_proj.join("My App.csproj");
    fs::write(&csproj, "<Project Sdk=\"Microsoft.NET.Sdk\" />").unwrap();
    let dll = dotnet_debug.join("MyApp.dll");
    fs::write(&dll, vec![0xCDu8; 32 * 1024]).unwrap();
    for p in [&dll, &dotnet_debug, &dotnet_bin, &csproj, &dotnet_proj] {
        set_mtime_days_ago(p, 45);
    }

    // Project 2: Rust worktree with .git dir + Cargo.toml + target/debug/deps (no CACHEDIR.TAG)
    let wt_proj = ws.join("rust_wt");
    let wt_git = wt_proj.join(".git");
    let wt_target = wt_proj.join("target");
    let wt_deps = wt_target.join("debug").join("deps");
    fs::create_dir_all(&wt_git).unwrap();
    fs::create_dir_all(&wt_deps).unwrap();
    let wt_head = wt_git.join("HEAD");
    fs::write(&wt_head, "ref: refs/heads/main\n").unwrap();
    let wt_toml = wt_proj.join("Cargo.toml");
    fs::write(&wt_toml, "[package]\nname = \"wt\"\n").unwrap();
    let wt_rlib = wt_deps.join("libwt.rlib");
    fs::write(&wt_rlib, vec![0xEFu8; 32 * 1024]).unwrap();
    for p in [
        &wt_rlib,
        &wt_deps,
        &wt_target.join("debug"),
        &wt_target,
        &wt_head,
        &wt_git,
        &wt_toml,
        &wt_proj,
    ] {
        set_mtime_days_ago(p, 45);
    }

    let report = scan(&controlled_scan_opts(&ws, 14 * 86_400));
    assert_eq!(report.items.len(), 2, "got items: {:?}", report.items);
    assert!(report
        .items
        .iter()
        .all(|i| i.safety == SafetyClass::SafeStale));

    let plan = build_dry_run_plan(&report.items, CleanupMode::FastPurge, false).unwrap();
    let receipt = execute_cleanup_plan::<fn(usize, usize, &Path)>(
        &plan,
        CleanupMode::FastPurge,
        true,
        Some(&data),
        None,
    )
    .unwrap();

    assert_eq!(
        receipt.succeeded_count, 2,
        "both projects must clean cleanly: {:?}",
        receipt.results
    );
    assert_eq!(receipt.failed_count, 0);
    assert!(!dotnet_bin.exists());
    assert!(!wt_target.exists());
    assert!(csproj.exists(), "My App.csproj must remain untouched");
    assert!(wt_toml.exists(), "Cargo.toml must remain untouched");
    assert!(wt_git.exists(), ".git must remain untouched");
}

// ---------------------------------------------------------------------------
// 15. Dry-run accuracy (hardlinks, exact totals, 0 disk mutations, receipt parity)
// ---------------------------------------------------------------------------
#[cfg(windows)]
#[test]
fn dry_run_accuracy_matches_physical_reclaim_and_leaves_disk_untouched() {
    use buildreap_engine::{load_and_verify_plan_file, save_plan_to_file, verify_plan_integrity};

    let tmp = tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    let data = tmp.path().join("data");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&data).unwrap();

    // 1. Stale Rust project with intra-candidate hardlink (512 KiB x 2 links -> 512 KiB physical)
    let (_stale_rust_proj, stale_rust_target) = create_stale_rust_project(&ws, "stale_rust", 45);
    let hl_size: u64 = 512 * 1024;
    let hl_a = stale_rust_target.join("hl_a.bin");
    let hl_b = stale_rust_target.join("hl_b.bin");
    fs::write(&hl_a, vec![0x31u8; hl_size as usize]).unwrap();
    fs::hard_link(&hl_a, &hl_b).unwrap();
    for p in [&hl_a, &hl_b, &stale_rust_target] {
        set_mtime_days_ago(p, 45);
    }

    // 2. Stale Node project with 1 MiB external hardlink + 64 KiB unique file
    let ext_store = tmp.path().join("ext_pnpm_store");
    fs::create_dir_all(&ext_store).unwrap();
    let ext_blob = ext_store.join("shared_pkg.bin");
    let ext_size: u64 = 1024 * 1024;
    fs::write(&ext_blob, vec![0x44u8; ext_size as usize]).unwrap();
    let web_proj = ws.join("stale_web");
    let web_nm = web_proj.join("node_modules");
    let web_pkg = web_nm.join("pkg_a");
    fs::create_dir_all(&web_pkg).unwrap();
    let pkg_json = web_proj.join("package.json");
    let pnpm_lock = web_proj.join("pnpm-lock.yaml");
    let modules_yaml = web_nm.join(".modules.yaml");
    let unique_js = web_pkg.join("index.js");
    fs::write(&pkg_json, r#"{"name":"stale_web"}"#).unwrap();
    fs::write(&pnpm_lock, "lockfileVersion: '9.0'\n").unwrap();
    fs::write(&modules_yaml, "packageManager: pnpm@9\n").unwrap();
    fs::write(&unique_js, vec![0x55u8; 64 * 1024]).unwrap();
    let linked_bin = web_pkg.join("shared_pkg.bin");
    fs::hard_link(&ext_blob, &linked_bin).unwrap();
    for p in [
        &unique_js,
        &linked_bin,
        &modules_yaml,
        &pnpm_lock,
        &pkg_json,
        &web_pkg,
        &web_nm,
        &web_proj,
    ] {
        set_mtime_days_ago(p, 45);
    }

    // 3. Recent project (ReviewFirst) & Pinned project (PinnedKeep)
    let (_recent_proj, recent_target) = create_stale_rust_project(&ws, "recent_rust", 2);
    let (pinned_proj, pinned_target) = create_stale_rust_project(&ws, "pinned_rust", 60);
    let keep_list = add_keep_path(&pinned_proj, Some("keep".to_string()), Some(&data)).unwrap();

    // Snapshot ENTIRE workspace + external store BEFORE dry-run
    let ws_before = snapshot_dir_hashes(&ws);
    let store_before = snapshot_dir_hashes(&ext_store);

    let mut opts = controlled_scan_opts(&ws, 14 * 86_400);
    opts.pinned_keep_paths = keep_list.entries.iter().map(|e| e.path.clone()).collect();
    let report = scan(&opts);

    let safe_only: Vec<_> = report
        .items
        .iter()
        .filter(|i| i.safety == SafetyClass::SafeStale && !i.is_reparse_root)
        .cloned()
        .collect();
    assert_eq!(safe_only.len(), 2, "expected exactly 2 SafeStale targets");

    let plan = build_dry_run_plan(&safe_only, CleanupMode::FastPurge, false).unwrap();
    let plan_file = data.join("dry_run_plan.json");
    save_plan_to_file(&plan, &plan_file).unwrap();
    let loaded = load_and_verify_plan_file(&plan_file).unwrap();
    verify_plan_integrity(&loaded, true, Some(&data)).unwrap();

    // Verify exact dry-run accounting invariants
    let entry_sum: u64 = loaded
        .entries
        .iter()
        .map(|e| e.expected_reclaimable_bytes)
        .sum();
    assert_eq!(loaded.total_expected_reclaimable_bytes, entry_sum);
    assert_eq!(loaded.plan_sha256, plan.plan_sha256);

    let rust_entry = loaded
        .entries
        .iter()
        .find(|e| e.path == stale_rust_target)
        .unwrap();
    assert!(rust_entry.expected_logical_bytes >= 2 * hl_size);
    assert!(rust_entry.expected_reclaimable_bytes >= hl_size);
    assert!(rust_entry.expected_reclaimable_bytes < 2 * hl_size);

    let web_entry = loaded.entries.iter().find(|e| e.path == web_nm).unwrap();
    assert!(web_entry.expected_logical_bytes >= ext_size + 64 * 1024);
    assert!(
        web_entry.expected_reclaimable_bytes < ext_size,
        "external hardlink must not inflate dry-run expected_reclaimable_bytes"
    );
    assert!(web_entry.expected_reclaimable_bytes >= 64 * 1024);

    // Dry-run MUST mutate 0 bytes on disk!
    assert_eq!(snapshot_dir_hashes(&ws), ws_before);
    assert_eq!(snapshot_dir_hashes(&ext_store), store_before);

    // Now execute the verified plan and verify exact receipt + untouched shielded targets
    let receipt = execute_cleanup_plan::<fn(usize, usize, &Path)>(
        &loaded,
        CleanupMode::FastPurge,
        true,
        Some(&data),
        None,
    )
    .unwrap();
    assert_eq!(receipt.succeeded_count, 2);
    assert_eq!(receipt.failed_count, 0);
    assert_eq!(receipt.plan_sha256, loaded.plan_sha256);
    assert_eq!(
        receipt.expected_reclaimable_bytes,
        loaded.total_expected_reclaimable_bytes
    );
    assert!(receipt
        .json_receipt_path
        .as_ref()
        .is_some_and(|p| p.is_file()));
    assert!(receipt
        .markdown_receipt_path
        .as_ref()
        .is_some_and(|p| p.is_file()));
    assert!(!stale_rust_target.exists());
    assert!(!web_nm.exists());
    assert!(recent_target.exists(), "ReviewFirst target must survive");
    assert!(pinned_target.exists(), "PinnedKeep target must survive");
    assert_eq!(
        snapshot_dir_hashes(&ext_store),
        store_before,
        "external pnpm store hardlink target must survive byte-for-byte intact"
    );
}

// ---------------------------------------------------------------------------
// 16. Pinning via an NTFS junction alias protects real path & second alias
// ---------------------------------------------------------------------------
#[cfg(windows)]
#[test]
fn junction_alias_pin_blocks_real_path_and_second_alias_end_to_end() {
    use buildreap_engine::verify_plan_integrity;

    let tmp = tempdir().unwrap();
    let data = tmp.path().join("data");
    fs::create_dir_all(&data).unwrap();

    let real_ws = tmp.path().join("real_workspace_dir");
    let (_proj, real_target) = create_stale_rust_project(&real_ws, "secret_proj", 45);
    let hashes_before = snapshot_dir_hashes(&real_target);

    let alias_1 = tmp.path().join("alias_one");
    let alias_2 = tmp.path().join("alias_two");
    create_ntfs_junction(&alias_1, &real_ws);
    create_ntfs_junction(&alias_2, &real_ws);

    // Pin ONLY via junction alias_1!
    let keep_list = add_keep_path(
        &alias_1,
        Some("pinned via junction".to_string()),
        Some(&data),
    )
    .unwrap();

    // Scanning the REAL path with keep_list populated must classify it as PinnedKeep
    let mut real_opts = controlled_scan_opts(&real_ws, 14 * 86_400);
    real_opts.pinned_keep_paths = keep_list.entries.iter().map(|e| e.path.clone()).collect();
    let real_report = scan(&real_opts);
    let real_item = real_report
        .items
        .iter()
        .find(|i| i.path == real_target)
        .expect("real target found");
    assert_eq!(
        real_item.safety,
        SafetyClass::PinnedKeep,
        "pinning via junction alias must mark real path PinnedKeep at scan time"
    );

    // Scanning through a SECOND junction alias_2 must ALSO classify as PinnedKeep
    let mut alias2_opts = controlled_scan_opts(&alias_2, 14 * 86_400);
    alias2_opts.pinned_keep_paths = keep_list.entries.iter().map(|e| e.path.clone()).collect();
    let alias2_report = scan(&alias2_opts);
    let alias2_item = alias2_report
        .items
        .iter()
        .find(|i| i.path == alias_2.join("secret_proj").join("target"))
        .expect("alias_2 target found");
    assert_eq!(alias2_item.safety, SafetyClass::PinnedKeep);

    // Even if a plan was built BEFORE the junction pin existed, verify_plan_integrity
    // and execute_cleanup_plan MUST reject deleting the real path!
    let unpinned_report = scan(&controlled_scan_opts(&real_ws, 14 * 86_400));
    let unpinned_item = unpinned_report
        .items
        .iter()
        .find(|i| i.path == real_target)
        .unwrap();
    let plan = build_dry_run_plan(
        std::slice::from_ref(unpinned_item),
        CleanupMode::FastPurge,
        false,
    )
    .unwrap();
    assert!(matches!(
        verify_plan_integrity(&plan, true, Some(&data)),
        Err(EngineError::LockedOrUnsafe {
            safety: SafetyClass::PinnedKeep,
            ..
        })
    ));
    assert!(matches!(
        execute_cleanup_plan::<fn(usize, usize, &Path)>(
            &plan,
            CleanupMode::FastPurge,
            true,
            Some(&data),
            None,
        ),
        Err(EngineError::LockedOrUnsafe {
            safety: SafetyClass::PinnedKeep,
            ..
        })
    ));
    assert_eq!(
        snapshot_dir_hashes(&real_target),
        hashes_before,
        "real target pinned via junction alias must survive byte-for-byte intact"
    );
}

// ---------------------------------------------------------------------------
// 17. Lexical project_root desync & canonical duplicate aliases are rejected
// ---------------------------------------------------------------------------
#[cfg(windows)]
#[test]
fn project_root_lexical_desync_and_canonical_duplicate_plan_rejected() {
    use buildreap_engine::verify_ancestor_chain_no_escape;

    let tmp = tempdir().unwrap();
    let long_ws = tmp.path().join("very_long_canonical_workspace_directory");
    let (real_proj, real_target) = create_stale_rust_project(&long_ws, "app_one", 45);

    // Case A: Junction on project_root with forged canonical `project_root` argument
    // must still be rejected by `verify_ancestor_chain_no_escape`!
    let junc_proj = tmp.path().join("j_proj");
    create_ntfs_junction(&junc_proj, &real_proj);
    let err = verify_ancestor_chain_no_escape(&junc_proj.join("target"), Some(&real_proj))
        .expect_err("mismatched lexical/canonical project_root must be rejected");
    assert!(
        matches!(err, EngineError::ReparseEscapeRejected { .. }),
        "expected ReparseEscapeRejected, got {:?}",
        err
    );

    // Case B: Short junction root `a` pointing deep inside `long_ws` passed alongside
    // `long_ws` must NOT double-count during scan!
    let short_junc = tmp.path().join("a");
    create_ntfs_junction(&short_junc, &real_proj);
    let mut multi_opts = controlled_scan_opts(&long_ws, 14 * 86_400);
    multi_opts.roots = vec![short_junc.clone(), long_ws.clone()];
    let report = scan(&multi_opts);
    assert_eq!(
        report.items.len(),
        1,
        "short junction alias + real ancestor root must emit 1 deduplicated item, got {:?}",
        report.items
    );

    // Case C: Two separate CandidateItems aliasing the same directory via junction vs real path
    // must be rejected by `build_dry_run_plan` so dry-run totals can never double-count!
    let alias_ws = tmp.path().join("ws_link");
    create_ntfs_junction(&alias_ws, &long_ws);
    let r_real = scan(&controlled_scan_opts(&long_ws, 14 * 86_400));
    let r_alias = scan(&controlled_scan_opts(&alias_ws, 14 * 86_400));
    let item_real = r_real
        .items
        .iter()
        .find(|i| i.path == real_target)
        .unwrap()
        .clone();
    let item_alias = r_alias
        .items
        .iter()
        .find(|i| i.path == alias_ws.join("app_one").join("target"))
        .unwrap()
        .clone();
    let dup_err = build_dry_run_plan(&[item_real, item_alias], CleanupMode::FastPurge, false)
        .expect_err("canonical duplicate plan entries must be rejected");
    assert!(
        matches!(dup_err, EngineError::ConfigError(_)),
        "expected ConfigError for canonical duplicate entries, got {:?}",
        dup_err
    );
}

// ---------------------------------------------------------------------------
// 18. Corrupt or exclusively-locked keep_list.json MUST fail closed!
// ---------------------------------------------------------------------------
#[cfg(windows)]
#[test]
fn corrupt_or_locked_keep_list_fails_closed_and_protects_pinned_targets() {
    use buildreap_engine::verify_plan_integrity;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, OPEN_EXISTING,
    };

    let tmp = tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    let data = tmp.path().join("data");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&data).unwrap();

    let (proj, target) = create_stale_rust_project(&ws, "keep_fail_closed", 45);
    let hashes_before = snapshot_dir_hashes(&target);

    // Build plan BEFORE pinning, then pin the project.
    let report = scan(&controlled_scan_opts(&ws, 14 * 86_400));
    let item = report.items.iter().find(|i| i.path == target).unwrap();
    let plan =
        build_dry_run_plan(std::slice::from_ref(item), CleanupMode::FastPurge, false).unwrap();
    add_keep_path(&proj, Some("critical prod".to_string()), Some(&data)).unwrap();

    let keep_file = data.join("keep_list.json");
    assert!(keep_file.is_file());

    // Case A: Exclusively lock keep_list.json (dwShareMode = 0) -> load_keep_list cannot read it!
    // Cleanup MUST fail closed (NOT treat locked keep_list.json as empty and delete pinned target!).
    let wide = to_wide_null(&keep_file);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0, // exclusive lock
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(handle, INVALID_HANDLE_VALUE);

    let locked_verify = verify_plan_integrity(&plan, true, Some(&data));
    let locked_exec = execute_cleanup_plan::<fn(usize, usize, &Path)>(
        &plan,
        CleanupMode::FastPurge,
        true,
        Some(&data),
        None,
    );
    unsafe { CloseHandle(handle) };

    assert!(
        locked_verify.is_err(),
        "verify_plan_integrity MUST fail closed when keep_list.json is locked/unreadable, got Ok"
    );
    assert!(
        locked_exec.is_err(),
        "execute_cleanup_plan MUST fail closed when keep_list.json is locked/unreadable, got {:?}",
        locked_exec
    );
    assert_eq!(
        snapshot_dir_hashes(&target),
        hashes_before,
        "pinned target must survive when keep_list.json is locked!"
    );

    // Case B: Corrupt keep_list.json -> verify, execute, and MCP reclaim MUST all fail closed!
    fs::write(&keep_file, "{ corrupt json !!!").unwrap();
    assert!(
        verify_plan_integrity(&plan, true, Some(&data)).is_err(),
        "verify_plan_integrity MUST fail closed on corrupt keep_list.json"
    );
    assert!(
        execute_cleanup_plan::<fn(usize, usize, &Path)>(
            &plan,
            CleanupMode::FastPurge,
            true,
            Some(&data),
            None,
        )
        .is_err(),
        "execute_cleanup_plan MUST fail closed on corrupt keep_list.json"
    );

    let mcp_resp: Value = serde_json::from_str(
        &handle_mcp_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {
                    "name": "reclaim_approved_plan",
                    "arguments": {
                        "plan": plan,
                        "plan_sha256": plan.plan_sha256
                    }
                }
            })
            .to_string(),
            Some(&data),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        mcp_resp["result"]["isError"],
        Value::Bool(true),
        "MCP reclaim_approved_plan MUST reject when keep_list.json is corrupt: {}",
        mcp_resp
    );
    assert_eq!(
        snapshot_dir_hashes(&target),
        hashes_before,
        "pinned target must survive byte-for-byte intact when keep_list.json is corrupt!"
    );
}

// ---------------------------------------------------------------------------
// 19. UNC device bypasses, reserved DOS names, OneDrive KFM, AppData\Programs
// ---------------------------------------------------------------------------
#[cfg(windows)]
#[test]
fn blocklist_and_mcp_reject_unc_device_bypasses_reserved_names_onedrive_and_programs() {
    use buildreap_engine::load_and_verify_plan_file;

    let must_block = [
        // Extended-UNC device namespace & GLOBALROOT smuggling
        r"\\?\UNC\.\PhysicalDrive0\part\sub",
        r"\\?\UNC\?\GLOBALROOT\Device\HarddiskVolume1\Windows",
        r"\\?\UNC\?\C:\DevWorkspace\target",
        r"\\??\C:\DevWorkspace\target",
        // Admin share trailing dot/space smuggling
        r"\\server\C$.\proj\target",
        r"\\server\C$ \proj\target",
        r"\\server\ADMIN$.\proj\target",
        r"\\server\IPC$ \pipe\sub",
        // DOS reserved device names in any directory
        r"C:\DevWorkspace\proj\CON",
        r"C:\DevWorkspace\proj\NUL.txt",
        r"C:\DevWorkspace\proj\AUX.json",
        r"C:\DevWorkspace\proj\PRN",
        r"C:\DevWorkspace\proj\COM1",
        r"C:\DevWorkspace\proj\LPT9.dat",
        // OneDrive Known Folder Move personal roots
        r"C:\Users\example\OneDrive\Desktop",
        r"C:\Users\example\OneDrive\Documents",
        r"C:\Users\example\OneDrive\Pictures",
        r"C:\Users\example\OneDrive - Acme Corp\Documents",
        // Per-user installed apps under AppData\Local\Programs
        r"C:\Users\example\AppData\Local\Programs\Ollama",
        r"C:\Users\example\AppData\Local\Programs\uv",
        r"C:\Users\example\AppData\Local\Programs\Claude-Code",
        // Sensitive credential dirs outside C:\Users\<user>
        r"D:\CustomHome\alice\.ssh\keys",
        r"D:\Backups\work\.gnupg\private-keys-v1.d",
        r"D:\Backups\work\.aws\credentials_dir",
    ];

    for p in must_block {
        assert!(
            validate_path_not_blocked(Path::new(p)).is_err(),
            "SECURITY BYPASS: '{}' was NOT blocked by validate_path_not_blocked!",
            p
        );
    }

    // load_and_verify_plan_file MUST reject DOS reserved device names without hanging!
    for dev in [r"C:\Temp\CON", r"C:\Temp\NUL.json", r"C:\Temp\AUX"] {
        assert!(
            load_and_verify_plan_file(Path::new(dev)).is_err(),
            "load_and_verify_plan_file must reject reserved device path '{}'",
            dev
        );
    }

    // MCP save_plan_path MUST reject UNC device smuggling, admin share trailing dot, and DOS device names!
    let tmp = tempdir().unwrap();
    let data = tmp.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();

    for evil_save in [
        r"\\?\UNC\.\PhysicalDrive0\a\plan.json".to_string(),
        r"\\server\C$.\tmp\plan.json".to_string(),
        tmp.path().join("CON.json").to_string_lossy().to_string(),
        tmp.path().join("NUL.json").to_string_lossy().to_string(),
    ] {
        let resp: Value = serde_json::from_str(
            &handle_mcp_jsonrpc_message(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 100,
                    "method": "tools/call",
                    "params": {
                        "name": "preview_cleanup_plan",
                        "arguments": {
                            "paths": [ws.to_string_lossy()],
                            "save_plan_path": evil_save
                        }
                    }
                })
                .to_string(),
                Some(&data),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            resp["result"]["isError"],
            Value::Bool(true),
            "MCP save_plan_path bypass for '{}': {}",
            evil_save,
            resp
        );
    }
}

// ---------------------------------------------------------------------------
// 20. Git repository containing .gguf & direct Git repo root plans MUST NOT wipe .git
// ---------------------------------------------------------------------------
#[cfg(windows)]
#[test]
fn git_repo_with_gguf_and_forged_git_root_plan_never_wipes_repository() {
    use buildreap_engine::PlanEntry;

    let tmp = tempdir().unwrap();
    let ws = tmp.path().join("workspace").join("lm-studio");
    let data = tmp.path().join("data");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&data).unwrap();

    // A developer Git repository living under an ancestor named `lm-studio` with a test .gguf!
    let (repo, target) = create_stale_rust_project(&ws, "my_llm_repo", 45);
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::write(repo.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src").join("main.rs"), "fn main() {}\n").unwrap();
    fs::write(repo.join("tiny_fixture.gguf"), vec![0x11u8; 4096]).unwrap();
    for p in [
        repo.join(".git").join("HEAD"),
        repo.join(".git"),
        repo.join("src").join("main.rs"),
        repo.join("src"),
        repo.join("tiny_fixture.gguf"),
        repo.clone(),
    ] {
        set_mtime_days_ago(&p, 45);
    }

    let mut opts = controlled_scan_opts(&ws, 14 * 86_400);
    opts.include_ai_caches = true;
    let report = scan(&opts);

    assert!(
        !report.items.iter().any(|i| i.path == repo),
        "CRITICAL DATA-LOSS BUG: scanner emitted Git repository root {:?} as deletable candidate! items={:?}",
        repo,
        report.items
    );
    assert!(
        report.items.iter().any(|i| i.path == target),
        "scanner must still descend into repo and find build artifact target/"
    );

    // Even if a forged validly-signed plan targets the Git repo root directly,
    // the engine MUST refuse to delete a directory containing `.git`!
    let (mtime, fid, is_rep) = buildreap_engine::capture_root_identity(&repo).unwrap();
    let forged = PlanEntry {
        path: repo.clone(),
        project_root: None,
        rule_id: "ai-lm-studio-gguf".to_string(),
        anchor_proof: "LM Studio GGUF model (tiny_fixture.gguf)".to_string(),
        safety: SafetyClass::SafeStale,
        expected_reclaimable_bytes: 4096,
        expected_logical_bytes: 4096,
        file_count: 1,
        root_mtime_nanos: mtime,
        root_file_id: fid,
        is_reparse_point: is_rep,
        rebuild_command: "none".to_string(),
    };
    let created = fresh_rfc3339_utc();
    let sha = compute_plan_sha256_for_plan(
        std::slice::from_ref(&forged),
        1,
        CleanupMode::FastPurge,
        &created,
    );
    let forged_plan = CleanupPlan {
        schema_version: 1,
        created_at_utc: created,
        mode_hint: CleanupMode::FastPurge,
        total_expected_reclaimable_bytes: 4096,
        entries: vec![forged],
        plan_sha256: sha,
    };
    let res = execute_cleanup_plan::<fn(usize, usize, &Path)>(
        &forged_plan,
        CleanupMode::FastPurge,
        true,
        Some(&data),
        None,
    );
    match res {
        Err(EngineError::BlockedPath { .. }) => {}
        Ok(receipt) => {
            assert_eq!(
                receipt.succeeded_count, 0,
                "forged plan targeting Git repo root must NOT delete it!"
            );
        }
        Err(other) => panic!("expected BlockedPath for Git repo root, got {:?}", other),
    }
    assert!(repo.join(".git").join("HEAD").exists());
    assert!(repo.join("src").join("main.rs").exists());
}

// ---------------------------------------------------------------------------
// 21. Fail-open anchor, missing TOCTOU identity, i128::MIN overflow & dry-run parity
// ---------------------------------------------------------------------------
#[cfg(windows)]
#[test]
fn fail_open_anchor_missing_toctou_identity_i128_overflow_and_dry_run_parity() {
    use buildreap_engine::{verify_anchor_still_present, PlanEntry};

    let tmp = tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    let data = tmp.path().join("data");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&data).unwrap();

    let (proj, target) = create_stale_rust_project(&ws, "anchor_toctou", 45);
    let (mtime, fid, _) = buildreap_engine::capture_root_identity(&target).unwrap();

    // Case A: Empty / unparseable / traversal anchor_proof with project_root: Some(...) MUST NOT fail open!
    for bad_proof in ["", "none", "anchor: ..", "anchor: .", "anchor: foo/bar"] {
        let entry = PlanEntry {
            path: target.clone(),
            project_root: Some(proj.clone()),
            rule_id: "rust-cargo-target".to_string(),
            anchor_proof: bad_proof.to_string(),
            safety: SafetyClass::SafeStale,
            expected_reclaimable_bytes: 1024,
            expected_logical_bytes: 1024,
            file_count: 1,
            root_mtime_nanos: mtime,
            root_file_id: fid,
            is_reparse_point: false,
            rebuild_command: "cargo build".to_string(),
        };
        assert!(
            verify_anchor_still_present(&entry).is_err(),
            "FAIL-OPEN ANCHOR BYPASS: verify_anchor_still_present accepted '{}'",
            bad_proof
        );
    }

    // Case B: root_mtime_nanos = i128::MIN MUST NOT panic with arithmetic overflow!
    let overflow_entry = PlanEntry {
        path: target.clone(),
        project_root: Some(proj.clone()),
        rule_id: "rust-cargo-target".to_string(),
        anchor_proof: "anchor: Cargo.toml + marker: target/CACHEDIR.TAG".to_string(),
        safety: SafetyClass::SafeStale,
        expected_reclaimable_bytes: 1024,
        expected_logical_bytes: 1024,
        file_count: 1,
        root_mtime_nanos: i128::MIN,
        root_file_id: fid,
        is_reparse_point: false,
        rebuild_command: "cargo build".to_string(),
    };
    let overflow_created = fresh_rfc3339_utc();
    let overflow_sha = compute_plan_sha256_for_plan(
        std::slice::from_ref(&overflow_entry),
        1,
        CleanupMode::FastPurge,
        &overflow_created,
    );
    let overflow_plan = CleanupPlan {
        schema_version: 1,
        created_at_utc: overflow_created,
        mode_hint: CleanupMode::FastPurge,
        total_expected_reclaimable_bytes: 1024,
        entries: vec![overflow_entry],
        plan_sha256: overflow_sha,
    };
    let overflow_res = execute_cleanup_plan::<fn(usize, usize, &Path)>(
        &overflow_plan,
        CleanupMode::FastPurge,
        true,
        Some(&data),
        None,
    );
    match overflow_res {
        Err(_) => {}
        Ok(r) => assert_eq!(r.succeeded_count, 0, "i128::MIN mtime must be rejected"),
    }
    assert!(target.exists());

    // Case C: Forged plan with root_file_id: None and root_mtime_nanos: 0 MUST NOT skip TOCTOU checks!
    let null_id_entry = PlanEntry {
        path: target.clone(),
        project_root: Some(proj.clone()),
        rule_id: "rust-cargo-target".to_string(),
        anchor_proof: "anchor: Cargo.toml + marker: target/CACHEDIR.TAG".to_string(),
        safety: SafetyClass::SafeStale,
        expected_reclaimable_bytes: 1024,
        expected_logical_bytes: 1024,
        file_count: 1,
        root_mtime_nanos: 0,
        root_file_id: None,
        is_reparse_point: false,
        rebuild_command: "cargo build".to_string(),
    };
    let null_created = fresh_rfc3339_utc();
    let null_sha = compute_plan_sha256_for_plan(
        std::slice::from_ref(&null_id_entry),
        1,
        CleanupMode::FastPurge,
        &null_created,
    );
    let null_plan = CleanupPlan {
        schema_version: 1,
        created_at_utc: null_created,
        mode_hint: CleanupMode::FastPurge,
        total_expected_reclaimable_bytes: 1024,
        entries: vec![null_id_entry],
        plan_sha256: null_sha,
    };
    let null_res = execute_cleanup_plan::<fn(usize, usize, &Path)>(
        &null_plan,
        CleanupMode::FastPurge,
        true,
        Some(&data),
        None,
    );
    match null_res {
        Err(_) => {}
        Ok(r) => assert_eq!(
            r.succeeded_count, 0,
            "forged plan with None file_id + 0 mtime MUST NOT bypass TOCTOU checks and delete target!"
        ),
    }
    assert!(
        target.exists(),
        "target must survive forged plan missing TOCTOU identity"
    );

    // Case D: Dry-run vs real-run parity: removing Cargo.toml BEFORE build_dry_run_plan must fail at plan time!
    let report = scan(&controlled_scan_opts(&ws, 14 * 86_400));
    let item = report
        .items
        .iter()
        .find(|i| i.path == target)
        .unwrap()
        .clone();
    fs::remove_file(proj.join("Cargo.toml")).unwrap();
    assert!(
        build_dry_run_plan(&[item], CleanupMode::FastPurge, false).is_err(),
        "build_dry_run_plan MUST reject candidate with missing anchor (dry-run vs real-run parity)"
    );
}

// ---------------------------------------------------------------------------
// 22. Long-path (>260 chars) dry-run accuracy, \\?\ lock shield, Unity anchor, pin symmetry
// ---------------------------------------------------------------------------
#[cfg(windows)]
#[test]
fn long_path_dry_run_accuracy_extended_prefix_lock_unity_and_pin_symmetry() {
    use buildreap_engine::is_path_pinned;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
    };

    let tmp = tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    let data = tmp.path().join("data");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&data).unwrap();

    // Case A: Deep files inside target/ exceeding MAX_PATH (260 chars) MUST be counted in dry-run!
    let (_proj_a, target_a) = create_stale_rust_project(&ws, "deep_target", 45);
    let mut deep_rel = target_a.clone();
    let mut deep_dirs = Vec::new();
    for seg in [
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "cccccccccccccccccccccccccccccccccccccccc",
        "dddddddddddddddddddddddddddddddddddddddd",
        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
    ] {
        deep_rel = deep_rel.join(seg);
        deep_dirs.push(PathBuf::from(format!(r"\\?\{}", deep_rel.display())));
    }
    assert!(
        deep_rel.to_string_lossy().len() > 265,
        "expected path > 265 chars, got {}",
        deep_rel.to_string_lossy().len()
    );
    let deep_ext = PathBuf::from(format!(r"\\?\{}", deep_rel.display()));
    fs::create_dir_all(&deep_ext).unwrap();
    let deep_file = deep_ext.join("deep_payload.rlib");
    let payload_len: usize = 512 * 1024;
    fs::write(&deep_file, vec![0x99u8; payload_len]).unwrap();
    set_mtime_days_ago(&deep_file, 45);
    for d in deep_dirs.iter().rev() {
        set_mtime_days_ago(d, 45);
    }
    set_mtime_days_ago(&target_a, 45);

    let report_a = scan(&controlled_scan_opts(&ws, 14 * 86_400));
    let item_a = report_a
        .items
        .iter()
        .find(|i| i.path == target_a)
        .expect("deep_target detected");
    assert!(
        item_a.reclaimable_bytes >= payload_len as u64,
        "DRY-RUN VS REAL-RUN MISMATCH: deep >260-char 512 KiB file was undercounted ({} bytes)!",
        item_a.reclaimable_bytes
    );
    let plan_a =
        build_dry_run_plan(std::slice::from_ref(item_a), CleanupMode::FastPurge, false).unwrap();
    let receipt_a = execute_cleanup_plan::<fn(usize, usize, &Path)>(
        &plan_a,
        CleanupMode::FastPurge,
        true,
        Some(&data),
        None,
    )
    .unwrap();
    assert_eq!(receipt_a.succeeded_count, 1);
    assert!(!target_a.exists());

    // Case B: Scanning via \\?\ extended prefix with exclusive lock on target\debug\.cargo-lock
    // MUST still classify as LockedActive (not SafeStale due to forward slash in "debug/.cargo-lock")!
    let (_proj_b, target_b) = create_stale_rust_project(&ws, "ext_lock_proj", 45);
    let cargo_lock = target_b.join("debug").join(".cargo-lock");
    let wide_lock = to_wide_null(&cargo_lock);
    let lock_h = unsafe {
        CreateFileW(
            wide_lock.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            std::ptr::null(),
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(lock_h, INVALID_HANDLE_VALUE);
    set_mtime_days_ago(&target_b, 45);

    let ws_ext = PathBuf::from(format!(r"\\?\{}", ws.display()));
    let report_b = scan(&controlled_scan_opts(&ws_ext, 14 * 86_400));
    unsafe { CloseHandle(lock_h) };

    let item_b = report_b
        .items
        .iter()
        .find(|i| {
            i.path
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(r"ext_lock_proj\target")
        })
        .expect("ext_lock_proj/target detected under \\\\?\\ root");
    assert_eq!(
        item_b.safety,
        SafetyClass::LockedActive,
        "ACTIVE-PROJECT SHIELD BYPASS on \\\\?\\ path: locked debug\\.cargo-lock was classified {:?}!",
        item_b.safety
    );

    // Case C: Unity project under \\?\ root (subpath anchor ProjectSettings/ProjectVersion.txt)
    // MUST pass scan, dry-run plan, and FastPurge cleanly!
    let unity_proj = ws.join("UnityExtGame");
    let unity_lib = unity_proj.join("Library");
    fs::create_dir_all(unity_proj.join("ProjectSettings")).unwrap();
    fs::create_dir_all(&unity_lib).unwrap();
    let pv = unity_proj
        .join("ProjectSettings")
        .join("ProjectVersion.txt");
    let adb = unity_lib.join("ArtifactDB");
    fs::write(&pv, "m_EditorVersion: 6000.0.1f1\n").unwrap();
    fs::write(&adb, vec![0x33u8; 8192]).unwrap();
    for p in [
        &pv,
        &adb,
        &unity_proj.join("ProjectSettings"),
        &unity_lib,
        &unity_proj,
    ] {
        set_mtime_days_ago(p, 45);
    }
    let report_u = scan(&controlled_scan_opts(&ws_ext, 14 * 86_400));
    let item_u = report_u
        .items
        .iter()
        .find(|i| i.rule_id == "unity-library")
        .expect("Unity Library must be detected under \\\\?\\ root");
    let plan_u =
        build_dry_run_plan(std::slice::from_ref(item_u), CleanupMode::FastPurge, false).unwrap();
    let receipt_u = execute_cleanup_plan::<fn(usize, usize, &Path)>(
        &plan_u,
        CleanupMode::FastPurge,
        true,
        Some(&data),
        None,
    )
    .unwrap();
    assert_eq!(
        receipt_u.succeeded_count, 1,
        "Unity \\\\?\\ cleanup failed: {:?}",
        receipt_u.results
    );
    assert!(!unity_lib.exists());

    // Case D: Project root ITSELF exceeding 270 chars (without \\?\ prefix)
    // MUST succeed through scan, build_dry_run_plan, verify_anchor_still_present, and FastPurge,
    // AND shield.rs MUST detect an exclusively locked .cargo-lock at > 270 chars!
    let mut long_parent = ws.clone();
    for seg in [
        "long_segment_1111111111111111111111111111111111",
        "long_segment_2222222222222222222222222222222222",
        "long_segment_3333333333333333333333333333333333",
        "long_segment_4444444444444444444444444444444444",
        "long_segment_5555555555555555555555555555555555",
    ] {
        long_parent = long_parent.join(seg);
    }
    let long_proj = long_parent.join("long_rust_app");
    let long_target = long_proj.join("target");
    assert!(
        long_proj.to_string_lossy().len() > 270,
        "expected > 270 chars, got {}",
        long_proj.to_string_lossy().len()
    );
    let long_proj_ext = PathBuf::from(format!(r"\\?\{}", long_proj.display()));
    let long_target_ext = long_proj_ext.join("target");
    fs::create_dir_all(&long_target_ext).unwrap();
    let long_toml = long_proj_ext.join("Cargo.toml");
    let long_tag = long_target_ext.join("CACHEDIR.TAG");
    fs::write(&long_toml, "[package]\nname = \"l\"\n").unwrap();
    fs::write(&long_tag, "Signature: 8a477f597d28d172789f06886806bc55\n").unwrap();

    // First lock .cargo-lock at > 280 chars and verify Active-Project Shield detects it!
    let long_lock_ext = long_target_ext.join(".cargo-lock");
    let long_lock_wide = to_wide_null(&long_lock_ext);
    let long_lock_h = unsafe {
        CreateFileW(
            long_lock_wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0, // exclusive lock
            std::ptr::null(),
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(long_lock_h, INVALID_HANDLE_VALUE);
    for p in [&long_toml, &long_tag, &long_target_ext, &long_proj_ext] {
        set_mtime_days_ago(p, 45);
    }

    let report_locked_long = scan(&controlled_scan_opts(&ws, 0));
    unsafe { CloseHandle(long_lock_h) };
    let _ = fs::remove_file(&long_lock_ext);

    let item_locked_long = report_locked_long
        .items
        .iter()
        .find(|i| i.path == long_target)
        .expect("scanner must discover >270-char long-path project target");
    assert_eq!(
        item_locked_long.safety,
        SafetyClass::LockedActive,
        "ACTIVE-PROJECT SHIELD BYPASS at >270 chars: locked .cargo-lock classified as {:?}!",
        item_locked_long.safety
    );

    // Re-backdate after removing lockfile and verify end-to-end plan + FastPurge at > 270 chars!
    for p in [&long_toml, &long_tag, &long_target_ext, &long_proj_ext] {
        set_mtime_days_ago(p, 45);
    }
    let report_l = scan(&controlled_scan_opts(&ws, 14 * 86_400));
    let item_l = report_l
        .items
        .iter()
        .find(|i| i.path == long_target)
        .expect("scanner must discover >270-char long-path project target");
    let plan_l =
        build_dry_run_plan(std::slice::from_ref(item_l), CleanupMode::FastPurge, false).unwrap();
    let receipt_l = execute_cleanup_plan::<fn(usize, usize, &Path)>(
        &plan_l,
        CleanupMode::FastPurge,
        true,
        Some(&data),
        None,
    )
    .unwrap();
    assert_eq!(
        receipt_l.succeeded_count, 1,
        "long-path project FastPurge failed: {:?}",
        receipt_l.results
    );
    assert!(!long_target_ext.exists());

    // Case E: is_path_pinned symmetry — pinning REAL path must match junction alias directly!
    let real_ws = tmp.path().join("real_pin_ws");
    let (_rp, _rt) = create_stale_rust_project(&real_ws, "sym_proj", 45);
    let alias_ws = tmp.path().join("alias_pin_ws");
    create_ntfs_junction(&alias_ws, &real_ws);
    let keep_sym = add_keep_path(&real_ws, Some("real pin".to_string()), Some(&data)).unwrap();
    assert!(
        is_path_pinned(&alias_ws.join("sym_proj").join("target"), &keep_sym),
        "is_path_pinned MUST match a junction alias when the canonical real path is pinned!"
    );
}

// ---------------------------------------------------------------------------
// 23. RecycleBin rejects UNC paths & >=248-char paths without mutating stubs
// ---------------------------------------------------------------------------
#[cfg(windows)]
#[test]
fn recycle_bin_rejects_unc_and_long_paths_without_mutating_nested_stubs() {
    use buildreap_engine::PlanEntry;

    let tmp = tempdir().unwrap();
    let data = tmp.path().join("data");
    fs::create_dir_all(&data).unwrap();

    // Case A: RecycleBin on UNC path must refuse explicitly (never silently permanently delete via SHFileOperationW)
    let unc_entry = PlanEntry {
        path: PathBuf::from(r"\\127.0.0.1\nonexistent_share\proj\target"),
        project_root: Some(PathBuf::from(r"\\127.0.0.1\nonexistent_share\proj")),
        rule_id: "rust-cargo-target".to_string(),
        anchor_proof: "anchor: Cargo.toml + marker: target/CACHEDIR.TAG".to_string(),
        safety: SafetyClass::SafeStale,
        expected_reclaimable_bytes: 1024,
        expected_logical_bytes: 1024,
        file_count: 1,
        root_mtime_nanos: 1_700_000_000_000_000_000,
        root_file_id: Some((1, 2, 3)),
        is_reparse_point: false,
        rebuild_command: "cargo build".to_string(),
    };
    let unc_created = fresh_rfc3339_utc();
    let unc_sha = compute_plan_sha256_for_plan(
        std::slice::from_ref(&unc_entry),
        1,
        CleanupMode::RecycleBin,
        &unc_created,
    );
    let unc_plan = CleanupPlan {
        schema_version: 1,
        created_at_utc: unc_created,
        mode_hint: CleanupMode::RecycleBin,
        total_expected_reclaimable_bytes: 1024,
        entries: vec![unc_entry],
        plan_sha256: unc_sha,
    };
    let unc_res = execute_cleanup_plan::<fn(usize, usize, &Path)>(
        &unc_plan,
        CleanupMode::RecycleBin,
        true,
        Some(&data),
        None,
    );
    match unc_res {
        Err(err) => assert!(
            err.to_string().to_ascii_lowercase().contains("unc")
                || err.to_string().to_ascii_lowercase().contains("recycle"),
            "expected explicit UNC RecycleBin refusal, got: {}",
            err
        ),
        Ok(unc_receipt) => {
            assert_eq!(unc_receipt.succeeded_count, 0);
            assert!(
                unc_receipt.results[0]
                    .message
                    .to_ascii_lowercase()
                    .contains("unc"),
                "expected explicit UNC RecycleBin refusal, got: {}",
                unc_receipt.results[0].message
            );
        }
    }

    // Case B: Long target path (>= 248 chars) with a nested junction stub in RecycleBin mode
    // MUST refuse BEFORE unlinking the nested stub!
    let (canary, before_hashes) = create_canary_dir(tmp.path());
    let mut long_parent = tmp.path().join("rb_long");
    for seg in [
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "cccccccccccccccccccccccccccccccccccccccccc",
        "dddddddddddddddddddddddddddddddddddddddddd",
        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
    ] {
        long_parent = long_parent.join(seg);
    }
    let long_proj = long_parent.join("rb_proj");
    let long_target = long_proj.join("target");
    assert!(long_target.to_string_lossy().len() >= 248);

    let long_proj_ext = PathBuf::from(format!(r"\\?\{}", long_proj.display()));
    let long_target_ext = long_proj_ext.join("target");
    fs::create_dir_all(&long_target_ext).unwrap();
    fs::write(long_proj_ext.join("Cargo.toml"), "[package]\nname=\"rb\"\n").unwrap();
    fs::write(long_target_ext.join("CACHEDIR.TAG"), "sig").unwrap();
    let nested_stub = long_target_ext.join("stub_junc");
    create_ntfs_junction(&nested_stub, &canary);
    for p in [
        &long_proj_ext.join("Cargo.toml"),
        &long_target_ext.join("CACHEDIR.TAG"),
        &long_target_ext,
        &long_proj_ext,
    ] {
        set_mtime_days_ago(p, 45);
    }

    let report = scan(&controlled_scan_opts(
        &tmp.path().join("rb_long"),
        14 * 86_400,
    ));
    let item = report
        .items
        .iter()
        .find(|i| i.path == long_target)
        .expect("long target scanned");
    let plan =
        build_dry_run_plan(std::slice::from_ref(item), CleanupMode::RecycleBin, false).unwrap();
    let receipt = execute_cleanup_plan::<fn(usize, usize, &Path)>(
        &plan,
        CleanupMode::RecycleBin,
        true,
        Some(&data),
        None,
    )
    .unwrap();
    assert_eq!(receipt.succeeded_count, 0);
    assert!(
        fs::symlink_metadata(&nested_stub).is_ok(),
        "failed RecycleBin on >=248-char path MUST NOT have mutated/unlinked nested stub before failing!"
    );
    assert_eq!(snapshot_dir_hashes(&canary), before_hashes);
}

// ---------------------------------------------------------------------------
// 24. Concurrent TOCTOU race: ancestor junction repoint + subdir swap cannot escape
// ---------------------------------------------------------------------------
#[cfg(windows)]
#[test]
fn concurrent_toctou_ancestor_junction_repoint_and_subdir_swap_cannot_escape() {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    let tmp = tempdir().unwrap();
    let data = tmp.path().join("data");
    fs::create_dir_all(&data).unwrap();

    let real_ws = tmp.path().join("real_race_ws");
    let victim_ws = tmp.path().join("victim_race_ws");
    let (_real_proj, real_target) = create_stale_rust_project(&real_ws, "race_proj", 45);
    let (_victim_proj, victim_target) = create_stale_rust_project(&victim_ws, "race_proj", 45);

    // Populate matching file layout in both real_target and victim_target so ANY escape deletes victim files!
    for d in 0..40 {
        let sub_name = format!("sub_{:02}", d);
        let r_sub = real_target.join(&sub_name);
        let v_sub = victim_target.join(&sub_name);
        fs::create_dir_all(&r_sub).unwrap();
        fs::create_dir_all(&v_sub).unwrap();
        for f in 0..10 {
            let fname = format!("file_{:02}.dat", f);
            let rf = r_sub.join(&fname);
            fs::write(&rf, vec![0xAAu8; 4096]).unwrap();
            set_mtime_days_ago(&rf, 45);
            fs::write(v_sub.join(&fname), vec![0xBBu8; 4096]).unwrap();
        }
        set_mtime_days_ago(&r_sub, 45);
    }
    set_mtime_days_ago(&real_target, 45);
    let victim_hashes_before = snapshot_dir_hashes(&victim_ws);

    // Access via ancestor junction `alias_ws -> real_ws`
    let alias_ws = tmp.path().join("alias_race_ws");
    create_ntfs_junction(&alias_ws, &real_ws);

    let report = scan(&controlled_scan_opts(&alias_ws, 14 * 86_400));
    let aliased_target = alias_ws.join("race_proj").join("target");
    let item = report
        .items
        .iter()
        .find(|i| i.path == aliased_target)
        .expect("aliased race target found");
    let plan =
        build_dry_run_plan(std::slice::from_ref(item), CleanupMode::FastPurge, false).unwrap();

    // Pre-create swap junctions BEFORE the race so the hostile thread swaps in microseconds
    // via instant fs::rename (no slow cmd.exe spawn during the race!).
    let swap_pool = tmp.path().join("swap_pool");
    let moved_aside = tmp.path().join("moved_aside");
    fs::create_dir_all(&swap_pool).unwrap();
    fs::create_dir_all(&moved_aside).unwrap();

    let victim_ws_junc = swap_pool.join("victim_ws_junc");
    create_ntfs_junction(&victim_ws_junc, &victim_ws);

    // Launch hostile race thread that triggers the EXACT microsecond fast_purge_entry enters
    // the BFS loop (right when level-0 CACHEDIR.TAG disappears) and swaps `alias_ws -> victim_ws`!
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);
    let alias_clone = alias_ws.clone();
    let trigger_file = real_target.join("CACHEDIR.TAG");
    let moved_clone = moved_aside.clone();

    let attacker = std::thread::spawn(move || {
        // Wait until verify_root_identity_matches has passed and level-0 file deletion starts
        while trigger_file.exists() && !stop_clone.load(Ordering::Relaxed) {
            std::hint::spin_loop();
        }
        if !stop_clone.load(Ordering::Relaxed) {
            let aside_alias = moved_clone.join("alias_old");
            if fs::rename(&alias_clone, &aside_alias).is_ok() {
                let _ = fs::rename(&victim_ws_junc, &alias_clone);
            }
        }
    });

    // Execute cleanup while hostile race is armed!
    let _ = execute_cleanup_plan::<fn(usize, usize, &Path)>(
        &plan,
        CleanupMode::FastPurge,
        true,
        Some(&data),
        None,
    );

    stop.store(true, Ordering::Relaxed);
    let _ = attacker.join();

    // CRITICAL INVARIANT: 100% of victim_ws MUST survive byte-for-byte intact!
    assert_eq!(
        snapshot_dir_hashes(&victim_ws),
        victim_hashes_before,
        "TOCTOU ESCAPE DETECTED: hostile ancestor-junction repoint / subdir swap destroyed victim files!"
    );
}

// ---------------------------------------------------------------------------
// 25. Exclusively locked non-lockfile & read-only files never panic scanner or executor
// ---------------------------------------------------------------------------
#[cfg(windows)]
#[test]
fn locked_and_readonly_files_never_panic_scanner_or_executor() {
    use windows_sys::Win32::Foundation::{
        CloseHandle, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
    };

    let tmp = tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    let data = tmp.path().join("data");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&data).unwrap();

    let (_proj, target) = create_stale_rust_project(&ws, "locked_nonlock", 45);
    let ro_file = target.join("debug").join("readonly.rlib");
    fs::write(&ro_file, vec![0x55u8; 4096]).unwrap();
    let mut perms = fs::metadata(&ro_file).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_file, perms).unwrap();
    set_mtime_days_ago(&ro_file, 45);

    let busy_file = target.join("debug").join("busy.dll");
    let wide = to_wide_null(&busy_file);
    let lock_h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0, // exclusive lock
            std::ptr::null(),
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(lock_h, INVALID_HANDLE_VALUE);
    set_mtime_days_ago(&target.join("debug"), 45);
    set_mtime_days_ago(&target, 45);

    let report = scan(&controlled_scan_opts(&ws, 0));
    let item = report
        .items
        .iter()
        .find(|i| i.path == target)
        .expect("target scanned without panic");
    let plan =
        build_dry_run_plan(std::slice::from_ref(item), CleanupMode::FastPurge, false).unwrap();

    // Execution against locked file MUST fail gracefully without panicking.
    let locked_receipt = execute_cleanup_plan::<fn(usize, usize, &Path)>(
        &plan,
        CleanupMode::FastPurge,
        true,
        Some(&data),
        None,
    )
    .unwrap();
    assert_eq!(locked_receipt.succeeded_count, 0);
    assert_eq!(locked_receipt.failed_count, 1);
    assert!(busy_file.exists(), "exclusively locked file must remain");

    unsafe { CloseHandle(lock_h) };

    // Also verify a fresh project with read-only files purges cleanly without panicking.
    let (_proj_ro, target_ro) = create_stale_rust_project(&ws, "readonly_proj", 45);
    let ro_file2 = target_ro.join("debug").join("readonly_only.rlib");
    fs::write(&ro_file2, vec![0x66u8; 4096]).unwrap();
    let mut perms2 = fs::metadata(&ro_file2).unwrap().permissions();
    perms2.set_readonly(true);
    fs::set_permissions(&ro_file2, perms2).unwrap();
    set_mtime_days_ago(&ro_file2, 45);
    set_mtime_days_ago(&target_ro.join("debug"), 45);
    set_mtime_days_ago(&target_ro, 45);

    let report2 = scan(&controlled_scan_opts(&ws, 14 * 86_400));
    let item2 = report2.items.iter().find(|i| i.path == target_ro).unwrap();
    let plan2 =
        build_dry_run_plan(std::slice::from_ref(item2), CleanupMode::FastPurge, false).unwrap();
    let receipt2 = execute_cleanup_plan::<fn(usize, usize, &Path)>(
        &plan2,
        CleanupMode::FastPurge,
        true,
        Some(&data),
        None,
    )
    .unwrap();
    assert_eq!(
        receipt2.succeeded_count, 1,
        "read-only cleanup failed: {:?}",
        receipt2.results
    );
    assert!(!target_ro.exists());
}

// ---------------------------------------------------------------------------
// 26. Ollama manifest rebuild_command blocks shell metacharacters & BiDi spoofing
// ---------------------------------------------------------------------------
#[test]
fn ollama_manifest_rebuild_command_blocks_shell_metacharacter_and_bidi_injection() {
    let tmp = tempdir().unwrap();
    let ollama_models = tmp.path().join("ollama").join("models");
    let blobs = ollama_models.join("blobs");
    fs::create_dir_all(&blobs).unwrap();
    fs::write(blobs.join("sha256-1111"), vec![1u8; 512]).unwrap();

    // Only hostile model/tag manifest names present on disk:
    for (bad_model, bad_tag) in [
        ("qwen; rm -rf /", "latest"),
        ("llama&calc.exe", "7b"),
        ("deepseek$(whoami)", "14b"),
        ("model\u{202E}fdp.exe", "v1"),
    ] {
        let mdir = ollama_models
            .join("manifests")
            .join("registry.ollama.ai")
            .join("library")
            .join(bad_model);
        fs::create_dir_all(&mdir).unwrap();
        fs::write(
            mdir.join(bad_tag),
            r#"{"config":{"digest":"sha256:1111"},"layers":[]}"#,
        )
        .unwrap();
    }

    let opts = ScanOptions {
        roots: vec![tmp.path().to_path_buf()],
        min_age_secs: 0,
        include_ai_caches: true,
        include_global_caches: false,
        include_recent_as_review: true,
        pinned_keep_paths: Vec::new(),
        max_depth: Some(10),
    };
    let report = scan(&opts);
    let store = report
        .items
        .iter()
        .find(|i| i.path == ollama_models)
        .expect("ollama store matched");

    assert_eq!(
        store.rebuild_command, "ollama pull <model>",
        "hostile manifest names must never be interpolated into rebuild_command: {}",
        store.rebuild_command
    );
    assert!(
        !buildreap_core::contains_bidi_or_control(&store.label),
        "BiDi override must be stripped from Ollama store label: {}",
        store.label
    );

    // Add one clean model alongside hostile ones -> rebuild_command selects only the safe ref.
    let clean_dir = ollama_models
        .join("manifests")
        .join("registry.ollama.ai")
        .join("library")
        .join("qwen2.5-coder");
    fs::create_dir_all(&clean_dir).unwrap();
    fs::write(
        clean_dir.join("7b"),
        r#"{"config":{"digest":"sha256:1111"},"layers":[]}"#,
    )
    .unwrap();

    let report2 = scan(&opts);
    let store2 = report2
        .items
        .iter()
        .find(|i| i.path == ollama_models)
        .expect("ollama store matched");
    assert_eq!(store2.rebuild_command, "ollama pull qwen2.5-coder:7b");
}

// ---------------------------------------------------------------------------
// 27. CLI, HTML report (CSP), CSV, and Markdown receipt neutralize BiDi, OSC 52, & XSS
// ---------------------------------------------------------------------------
#[test]
fn cli_html_csv_and_markdown_receipt_neutralize_bidi_osc52_and_xss_end_to_end() {
    let tmp = tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    let data = tmp.path().join("data");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&data).unwrap();

    // Directory name embedding BiDi RLO (\u{202E}), CSV formula lead, HTML/Markdown specials.
    // NTFS forbids `<`, `>`, and `|` in real directory names, so test `&`/`'`/backtick on Windows
    // (unit tests in html_report.rs & sanitize.rs verify `<script>` and `|` on all platforms).
    #[cfg(windows)]
    let hostile_name = "=proj_\u{202E}fdp.exe_a&b_'q'_`tick`";
    #[cfg(not(windows))]
    let hostile_name = "=proj_\u{202E}fdp.exe_<script>_`pipe|test`";
    let (proj, target) = create_stale_rust_project(&ws, hostile_name, 45);
    assert!(proj.is_dir() && target.is_dir());

    let exe = env!("CARGO_BIN_EXE_buildreap");
    let html_path = tmp.path().join("audit_report.html");

    // 1. CLI table + HTML report
    let table_out = Command::new(exe)
        .env("BUILDREAP_DATA_DIR", &data)
        .args([
            "scan",
            &ws.to_string_lossy(),
            "--older-than",
            "0s",
            "--no-ai-caches",
            "--no-global-caches",
            "--html",
            &html_path.to_string_lossy(),
            "--redact-paths",
        ])
        .output()
        .expect("run buildreap scan --html");
    assert!(
        table_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&table_out.stderr)
    );
    let stdout_str = String::from_utf8_lossy(&table_out.stdout);
    assert!(!buildreap_core::contains_bidi_or_control(
        &stdout_str.replace('\n', " ")
    ));

    let html = fs::read_to_string(&html_path).expect("read html report");
    assert!(html.contains(
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:;\">"
    ));
    assert!(!html.contains("<script>"));
    assert!(!html.contains('\u{202E}'));
    #[cfg(windows)]
    assert!(
        html.contains("a&amp;b_&#x27;q&#x27;_") || html.contains("a&amp;b_&#39;q&#39;_"),
        "HTML must escape & and ' in directory names"
    );
    #[cfg(not(windows))]
    assert!(html.contains("&lt;script&gt;"));

    // 2. CLI CSV output
    let csv_out = Command::new(exe)
        .env("BUILDREAP_DATA_DIR", &data)
        .args([
            "scan",
            &ws.to_string_lossy(),
            "--older-than",
            "0s",
            "--no-ai-caches",
            "--no-global-caches",
            "--csv",
        ])
        .output()
        .expect("run buildreap scan --csv");
    assert!(csv_out.status.success());
    let csv_str = String::from_utf8_lossy(&csv_out.stdout);
    assert!(!csv_str.contains('\u{202E}'));
    assert!(
        csv_str.contains("'=proj_fdp.exe_"),
        "CSV must neutralize '=' formula prefix and strip BiDi RLO: {}",
        csv_str
    );

    // 3. Execute FastPurge and verify Markdown receipt escapes pipes/backticks & strips BiDi
    let report = scan(&controlled_scan_opts(&ws, 0));
    let item = report
        .items
        .iter()
        .find(|i| i.path == target)
        .expect("hostile target scanned");
    let plan =
        build_dry_run_plan(std::slice::from_ref(item), CleanupMode::FastPurge, false).unwrap();
    let receipt = execute_cleanup_plan::<fn(usize, usize, &Path)>(
        &plan,
        CleanupMode::FastPurge,
        true,
        Some(&data),
        None,
    )
    .expect("execute fast purge");
    assert_eq!(receipt.succeeded_count, 1);
    let md_path = receipt
        .markdown_receipt_path
        .as_ref()
        .expect("markdown receipt path");
    let md = fs::read_to_string(md_path).expect("read markdown receipt");
    assert!(!md.contains('\u{202E}'));
    #[cfg(windows)]
    assert!(
        md.contains("\\`tick\\`") || !md.contains("`tick`"),
        "Markdown receipt must escape backticks in path cells: {}",
        md
    );
    #[cfg(not(windows))]
    assert!(
        md.contains("\\|test"),
        "Markdown receipt must escape pipe characters in path cells: {}",
        md
    );
}

// ---------------------------------------------------------------------------
// 28. Unicode ZWJ, Arabic, deep >200-char path, & TUI ANSI snapshot torture
// ---------------------------------------------------------------------------
#[test]
fn unicode_zwj_arabic_long_path_and_control_char_torture_never_panics() {
    let tmp = tempdir().unwrap();
    let deep_parent = tmp
        .path()
        .join("مشروع_عربي_👨‍👩‍👧‍👦_🚀")
        .join("segment_alpha_0123456789_0123456789_0123456789")
        .join("segment_beta_0123456789_0123456789_0123456789")
        .join("segment_gamma_0123456789_0123456789_0123456789");
    fs::create_dir_all(&deep_parent).unwrap();

    let (_proj, target) = create_stale_rust_project(&deep_parent, "نموذج_\u{202E}آمن_🚀", 30);
    assert!(target.to_string_lossy().len() > 200);

    let data = tmp.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let ansi_snap = tmp.path().join("tui_torture.ansi");

    let exe = env!("CARGO_BIN_EXE_buildreap");
    let out = Command::new(exe)
        .env("BUILDREAP_DATA_DIR", &data)
        .args([
            "tui",
            &tmp.path().to_string_lossy(),
            "--older-than",
            "0s",
            "--no-ai-caches",
            "--no-global-caches",
            "--render-ansi-snapshot",
            &ansi_snap.to_string_lossy(),
        ])
        .output()
        .expect("run buildreap tui --render-ansi-snapshot");
    assert!(
        out.status.success(),
        "tui snapshot failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ansi = fs::read_to_string(&ansi_snap).expect("read ansi snapshot");
    assert!(!ansi.contains('\u{202E}'));
    assert!(ansi.contains("BUILDREAP"));
}
