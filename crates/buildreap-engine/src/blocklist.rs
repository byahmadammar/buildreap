use crate::EngineError;
use std::path::{Component, Path, PathBuf};

/// Hardcoded OS directories that may never be targeted at depth 1 under a drive root.
const BLOCKED_ROOT_OS_DIRS: &[&str] = &[
    "windows",
    "program files",
    "program files (x86)",
    "progra~1",
    "progra~2",
    "progra~3",
    "programdata",
    "$recycle.bin",
    "system volume information",
    "perflogs",
    "recovery",
    "boot",
    "efi",
    "config.msi",
    "msocache",
    "onedrivetemp",
];

/// Top-level personal directories directly under a user home directory.
const BLOCKED_USER_PERSONAL_DIRS: &[&str] = &[
    "desktop",
    "documents",
    "downloads",
    "pictures",
    "videos",
    "music",
    "onedrive",
    "favorites",
    "contacts",
    "links",
    "saved games",
    "searches",
    "dropbox",
    "icloud drive",
    "google drive",
];

/// Sensitive user dot-directories that should never be targeted directly or inside.
const BLOCKED_USER_SENSITIVE_DIRS: &[&str] = &[
    ".ssh", ".gnupg", ".aws", ".kube", ".azure", ".gcloud", ".docker",
];

/// Tool/config roots directly under `C:\Users\<user>\<dir>` (depth 3) that must never be deleted
/// as a whole (they contain binaries, auth tokens, signing keys, or user settings), while explicit
/// cache subdirectories inside them (depth >= 4, e.g. `.cargo\registry\cache`, `.claude\cache`)
/// remain cleanable.
const BLOCKED_USER_TOOL_ROOT_DIRS: &[&str] = &[
    ".cache",
    ".cargo",
    ".rustup",
    ".vscode",
    ".claude",
    ".cursor",
    ".codex",
    ".gemini",
    ".config",
    ".ollama",
    ".lmstudio",
    ".nuget",
    ".gradle",
    ".bun",
];

/// Sensitive dotfiles and private key filenames rejected as direct deletion targets (lowercased).
const BLOCKED_SENSITIVE_FILENAMES: &[&str] = &[
    ".env",
    ".envrc",
    ".gitconfig",
    ".gitignore",
    ".gitmodules",
    ".gitattributes",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "authorized_keys",
];

/// Pure single-purpose developer cache directories that Windows tools place directly
/// under `AppData\Local\<dir>` (or `AppData\Roaming\npm-cache`) at depth 5, never holding
/// user settings or installed binaries.
const ALLOWED_APPDATA_DIRECT_CACHE_DIRS: &[&str] =
    &["npm-cache", "ms-playwright", "pnpm-store", "go-build"];

/// Recognized cache path segments permitted inside `AppData\{Local,Roaming,LocalLow}\<app>\...` (depth >= 6).
const ALLOWED_APPDATA_CACHE_MARKERS: &[&str] = &[
    "temp",
    "tmp",
    "cache",
    "caches",
    ".cache",
    "hf_cache",
    "huggingface",
    "hub",
    "xet",
    "pip",
    "uv",
    "npm",
    "npm-cache",
    "pnpm",
    "yarn",
    "bun",
    "nuget",
    "ms-playwright",
    "playwright",
    "node-gyp",
    "electron",
    "turbo",
    "cargo",
    "rustup",
    "go-build",
    "gradle",
    "maven",
    "composer",
    "pub",
    "ollama",
    "lm-studio",
    "lmstudio",
    "torch",
    "whisper",
    "sentence_transformers",
    "claude-code",
    "matplotlib",
    "fontconfig",
    "__pycache__",
    "code cache",
    "gpucache",
    "shader cache",
    "cacheddata",
    "cachedextensionvsixs",
    "crashdumps",
];

/// Exact lockfile names rejected as direct deletion targets (lowercased).
const BLOCKED_LOCKFILES: &[&str] = &[
    "cargo.lock",
    "package-lock.json",
    "pnpm-lock.yaml",
    "uv.lock",
    "poetry.lock",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "composer.lock",
    "pubspec.lock",
    "gemfile.lock",
    "mix.lock",
    "go.sum",
    "packages.lock.json",
];

/// Source, config, project, key/secret, and documentation file extensions rejected as direct deletion targets.
const BLOCKED_SOURCE_EXTENSIONS: &[&str] = &[
    ".rs",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".py",
    ".cs",
    ".fs",
    ".vb",
    ".cpp",
    ".cc",
    ".c",
    ".h",
    ".hpp",
    ".go",
    ".java",
    ".kt",
    ".scala",
    ".dart",
    ".php",
    ".rb",
    ".zig",
    ".ex",
    ".exs",
    ".sql",
    ".toml",
    ".yaml",
    ".yml",
    ".json",
    ".md",
    ".sln",
    ".csproj",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".kdbx",
    ".ppk",
    ".jks",
    ".keystore",
];

/// Check whether a Windows path segment matches a DOS reserved device name
/// (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`, `LPT1`..`LPT9`), with or without extension
/// (e.g. `CON`, `CON.json`, `NUL.txt`).
pub(crate) fn is_windows_reserved_device_segment(seg: &str) -> bool {
    let trimmed = seg.trim_end_matches([' ', '.']);
    let base = trimmed.split('.').next().unwrap_or(trimmed);
    matches!(
        base.to_ascii_lowercase().as_str(),
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

/// Check if any normal segment of `path` is a Windows DOS reserved device name.
pub(crate) fn path_has_windows_reserved_device_name(path: &Path) -> bool {
    let raw = path.to_string_lossy().replace('/', "\\");
    raw.split('\\')
        .filter(|s| !s.is_empty())
        .any(is_windows_reserved_device_segment)
}

/// Returns `true` if `path` refers to a UNC network path (`\\server\share\...` or `\\?\UNC\...`).
pub(crate) fn is_unc_path(path: &Path) -> bool {
    let Some(raw) = path.to_str() else {
        return false;
    };
    let unified = raw.replace('/', "\\");
    if unified.len() >= 8 && unified.as_bytes()[..8].eq_ignore_ascii_case(br"\\?\unc\") {
        return true;
    }
    if unified.starts_with(r"\\?\") || unified.starts_with(r"\\.\") || unified.starts_with(r"\\??\")
    {
        return false;
    }
    unified.starts_with(r"\\")
}

/// Strip Windows extended-length prefixes (`\\?\`, `\\?\UNC\`) and normalize slashes to `\`.
/// Preserves the original casing except for normalizing the prefix.
/// Strictly rejects Win32 device namespace (`\\.\`), NT object manager (`\\??\`),
/// `GLOBALROOT`, `Volume{...}`, and UNC-smuggled device paths (`\\?\UNC\.\...`, `\\?\UNC\?\...`).
pub(crate) fn strip_extended_prefix_str(raw: &str) -> Result<String, &'static str> {
    if raw.is_empty() || raw.trim().is_empty() {
        return Err("path is empty");
    }
    if raw.contains('\0') {
        return Err("path contains NUL byte");
    }
    let unified = raw.replace('/', "\\");

    // Reject device namespace paths like \\.\PhysicalDrive0 or \\.\C:\ and NT object paths \\??\
    if unified.starts_with(r"\\.\") {
        return Err("Win32 device namespace paths are forbidden");
    }
    if unified.starts_with(r"\\??\") {
        return Err("Win32 NT object namespace paths are forbidden");
    }

    if unified.len() >= 8 && unified.as_bytes()[..8].eq_ignore_ascii_case(br"\\?\unc\") {
        let rest = &unified[8..];
        if rest.is_empty()
            || rest.starts_with('\\')
            || rest.starts_with(r".\")
            || rest == "."
            || rest.starts_with(r"?\")
            || rest == "?"
        {
            return Err("Win32 device or malformed UNC extended paths are forbidden");
        }
        return Ok(format!(r"\\{}", rest));
    }
    if let Some(rest) = unified.strip_prefix(r"\\?\") {
        if rest.is_empty()
            || rest.starts_with('\\')
            || rest.starts_with(r".\")
            || rest.starts_with(r"?\")
            || (rest.len() >= 10 && rest.as_bytes()[..10].eq_ignore_ascii_case(b"globalroot"))
            || (rest.len() >= 7 && rest.as_bytes()[..7].eq_ignore_ascii_case(b"volume{"))
        {
            return Err("Win32 device/GLOBALROOT/Volume extended paths are forbidden");
        }
        return Ok(rest.to_string());
    }
    Ok(unified)
}

/// Convert a path to a clean normalized string for Windows Win32 display/API comparison
/// (no `\\?\` prefix, backslashes, no trailing separator except drive root).
#[cfg(windows)]
pub(crate) fn normalize_windows_display_path(path: &Path) -> Result<String, &'static str> {
    let raw = path.to_str().ok_or("path is not valid UTF-8")?;
    let stripped = strip_extended_prefix_str(raw)?;
    let trimmed = if stripped.len() > 3 && stripped.ends_with('\\') {
        let mut s = stripped.as_str();
        while s.len() > 3 && s.ends_with('\\') {
            s = &s[..s.len() - 1];
        }
        s.to_string()
    } else {
        stripped
    };
    Ok(trimmed)
}

/// Produce a canonical comparison key for a path.
/// Strips extended prefixes, unifies separators, removes trailing separators, and
/// normalizes Windows drive/UNC paths case-insensitively on every platform.
pub(crate) fn normalize_for_comparison(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let unified = raw.replace('/', "\\");
    let stripped =
        if unified.len() >= 8 && unified.as_bytes()[..8].eq_ignore_ascii_case(br"\\?\unc\") {
            format!(r"\\{}", &unified[8..])
        } else if let Some(rest) = unified.strip_prefix(r"\\?\") {
            rest.to_string()
        } else {
            unified
        };

    let looks_windows_path = cfg!(windows)
        || stripped.starts_with(r"\\")
        || (stripped.len() >= 2
            && stripped.as_bytes()[0].is_ascii_alphabetic()
            && stripped.as_bytes()[1] == b':');

    if looks_windows_path {
        let mut s = stripped.as_str();
        while s.len() > 3 && s.ends_with('\\') {
            s = &s[..s.len() - 1];
        }
        // Keep drive root as "c:\"
        let lower = s.to_lowercase();
        if lower.len() == 2
            && lower.as_bytes()[0].is_ascii_alphabetic()
            && lower.as_bytes()[1] == b':'
        {
            format!(r"{}\", lower)
        } else {
            lower
        }
    } else {
        let mut s = stripped.replace('\\', "/");
        while s.len() > 1 && s.ends_with('/') {
            s.pop();
        }
        s
    }
}

/// Returns a volume root suitable for `GetDiskFreeSpaceExW` (e.g. `C:\` or `\\server\share\`).
pub(crate) fn volume_root_for(path: &Path) -> Option<PathBuf> {
    let raw = path.to_str()?;
    let norm = strip_extended_prefix_str(raw).ok()?;
    let bytes = norm.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        return Some(PathBuf::from(format!(
            "{}:\\",
            (bytes[0] as char).to_ascii_uppercase()
        )));
    }
    if let Some(rest) = norm.strip_prefix(r"\\") {
        let mut parts = rest.split('\\').filter(|p| !p.is_empty());
        let server = parts.next()?;
        let share = parts.next()?;
        return Some(PathBuf::from(format!(r"\\{}\{}\", server, share)));
    }
    None
}

/// Parse an absolute Windows path into `(lowercase_root, lowercase_components)`.
/// Rejects relative paths, drive-relative paths (`C:foo`), root-relative paths (`\foo`),
/// `..` traversal components, NUL bytes, and empty paths.
fn parse_windows_components(raw: &str) -> Result<(String, Vec<String>), &'static str> {
    let stripped = strip_extended_prefix_str(raw)?;
    let bytes = stripped.as_bytes();

    let (root, remainder) = if bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
    {
        if bytes.len() >= 3 && bytes[2] == b'\\' {
            let root = format!("{}:\\", (bytes[0] as char).to_ascii_lowercase());
            (root, &stripped[3..])
        } else {
            return Err("drive-relative paths (without backslash after ':') are forbidden");
        }
    } else if let Some(rest) = stripped.strip_prefix(r"\\") {
        let mut iter = rest.splitn(3, '\\');
        let server = iter.next().unwrap_or("");
        let share = iter.next().unwrap_or("");
        if server.is_empty() || share.is_empty() {
            return Err("incomplete UNC path");
        }
        for unc_part in [server, share] {
            if matches!(unc_part, "." | ".." | "?")
                || unc_part.contains(':')
                || unc_part
                    .chars()
                    .any(|c| matches!(c, '*' | '?' | '<' | '>' | '"' | '|'))
                || unc_part.ends_with('.')
                || unc_part.ends_with(' ')
            {
                return Err("malformed or device-namespace UNC server/share segment is forbidden");
            }
        }
        let share_lower = share.trim_end_matches([' ', '.']).to_lowercase();
        let is_drive_admin_share = share_lower.len() == 2
            && share_lower.as_bytes()[0].is_ascii_alphabetic()
            && share_lower.as_bytes()[1] == b'$';
        if is_drive_admin_share || matches!(share_lower.as_str(), "admin$" | "ipc$" | "print$") {
            return Err("administrative UNC shares (ADMIN$, IPC$, PRINT$, C$..Z$) are forbidden");
        }
        let rem = iter.next().unwrap_or("");
        (
            format!(r"\\{}\{}\", server.to_lowercase(), share_lower),
            rem,
        )
    } else if stripped.starts_with('\\') {
        return Err("root-relative paths are forbidden; use a fully qualified drive or UNC path");
    } else {
        return Err("relative paths are forbidden");
    };

    let mut comps = Vec::new();
    for seg in remainder.split('\\') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." {
            return Err("current-directory '.' segments are forbidden in cleanup paths");
        }
        if seg == ".." {
            return Err("path traversal '..' components are forbidden");
        }
        if seg.contains(':') {
            return Err("NTFS alternate data streams (':') are forbidden in cleanup paths");
        }
        if seg
            .chars()
            .any(|c| matches!(c, '*' | '?' | '<' | '>' | '"' | '|'))
        {
            return Err("wildcard or illegal Windows path characters are forbidden");
        }
        if seg.ends_with('.') || seg.ends_with(' ') {
            return Err("trailing '.' or space characters on path segments are forbidden");
        }
        if is_windows_reserved_device_segment(seg) {
            return Err("Windows reserved DOS device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9) are forbidden");
        }
        comps.push(seg.to_lowercase());
    }

    Ok((root, comps))
}

fn check_env_exact_blocked(norm_target: &str, env_key: &str, label: &str) -> Result<(), String> {
    if let Some(val) = std::env::var_os(env_key) {
        if !val.is_empty() {
            let env_norm = normalize_for_comparison(Path::new(&val));
            if norm_target == env_norm {
                return Err(format!("matches protected {} root", label));
            }
        }
    }
    Ok(())
}

fn blocked(path: &Path, reason: impl Into<String>) -> EngineError {
    EngineError::BlockedPath {
        path: path.to_path_buf(),
        reason: reason.into(),
    }
}

fn verify_allowed_inside_personal_dir(
    path: &Path,
    comps: &[String],
    personal_idx: usize,
    personal_label: &str,
) -> Result<(), EngineError> {
    if comps.len() <= personal_idx + 1 {
        return Err(blocked(
            path,
            format!("personal directory '{}' is protected", personal_label),
        ));
    }
    if comps.len() == personal_idx + 2 {
        return Err(blocked(
            path,
            format!(
                "direct child inside personal directory '{}' is protected",
                personal_label
            ),
        ));
    }
    let last = comps.last().map(String::as_str).unwrap_or("");
    if !buildreap_core::is_known_project_target_dir(last)
        || !buildreap_core::matches_verified_project_artifact(path)
    {
        return Err(blocked(
            path,
            format!(
                "path inside personal directory '{}' is protected unless it matches a verified build-artifact rule inside an anchored developer project",
                personal_label
            ),
        ));
    }
    Ok(())
}

fn check_home_env_personal_dirs(
    path: &Path,
    norm_full: &str,
    sep: char,
) -> Result<(), EngineError> {
    for (var, label) in [("USERPROFILE", "%USERPROFILE%"), ("HOME", "$HOME")] {
        let Some(val) = std::env::var_os(var) else {
            continue;
        };
        if val.is_empty() {
            continue;
        }
        let home_norm = normalize_for_comparison(Path::new(&val));
        if home_norm.is_empty() {
            continue;
        }
        if norm_full == home_norm {
            return Err(blocked(
                path,
                format!("exact environment directory {} is protected", label),
            ));
        }
        let prefix = if home_norm.ends_with(sep) {
            home_norm.clone()
        } else {
            format!("{}{}", home_norm, sep)
        };
        let Some(rest) = norm_full.strip_prefix(&prefix) else {
            continue;
        };
        let rel: Vec<String> = rest
            .split(['\\', '/'])
            .filter(|s| !s.is_empty())
            .map(|s| s.to_lowercase())
            .collect();
        if rel.is_empty() {
            continue;
        }
        let first_sub = rel[0].as_str();
        if (first_sub == "onedrive" || first_sub.starts_with("onedrive - "))
            && rel
                .get(1)
                .is_some_and(|s| BLOCKED_USER_PERSONAL_DIRS.contains(&s.as_str()))
        {
            let lbl = format!("{}\\{}", rel[0], rel[1]);
            verify_allowed_inside_personal_dir(path, &rel, 1, &lbl)?;
        } else if BLOCKED_USER_PERSONAL_DIRS.contains(&first_sub)
            || first_sub.starts_with("onedrive - ")
        {
            verify_allowed_inside_personal_dir(path, &rel, 0, first_sub)?;
        }
    }
    Ok(())
}

/// Hardcoded immutable safety blocklist validator.
/// Ensures BuildReap can never target OS directories, user roots, personal folders,
/// `.git` internals, source files, lockfiles, shallow paths, or malformed/traversal paths.
pub fn validate_path_not_blocked(path: &Path) -> Result<(), EngineError> {
    // Raw NUL byte check on Windows wide chars or Unix bytes
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        if path.as_os_str().is_empty() {
            return Err(blocked(path, "path is empty"));
        }
        if path.as_os_str().encode_wide().any(|u| u == 0) {
            return Err(blocked(path, "path contains NUL byte"));
        }
    }

    let raw = match path.to_str() {
        Some(s) => s,
        None => return Err(blocked(path, "path is not valid UTF-8")),
    };

    // Also guard against Component::ParentDir via std::path
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(blocked(
            path,
            "path traversal '..' components are forbidden",
        ));
    }

    // Platform-specific absolute parsing
    #[cfg(windows)]
    let (root, comps) = parse_windows_components(raw).map_err(|r| blocked(path, r))?;

    #[cfg(not(windows))]
    let (root, comps) = {
        if raw.is_empty() || raw.trim().is_empty() {
            return Err(blocked(path, "path is empty"));
        }
        if raw.contains('\0') {
            return Err(blocked(path, "path contains NUL byte"));
        }
        // If someone passes a Windows-style drive, extended `\\?\`, device `\\.\`, or UNC `\\` path
        // in a cross-platform test or plan manifest, parse it with full Windows validation rules.
        if raw.starts_with(r"\\")
            || (raw.len() >= 2
                && raw.as_bytes()[0].is_ascii_alphabetic()
                && raw.as_bytes()[1] == b':')
        {
            parse_windows_components(raw).map_err(|r| blocked(path, r))?
        } else if let Some(rest) = raw.strip_prefix('/') {
            let mut cs = Vec::new();
            for seg in rest.split('/') {
                if seg.is_empty() {
                    continue;
                }
                if seg == "." {
                    return Err(blocked(
                        path,
                        "current-directory '.' segments are forbidden",
                    ));
                }
                if seg == ".." {
                    return Err(blocked(
                        path,
                        "path traversal '..' components are forbidden",
                    ));
                }
                cs.push(seg.to_lowercase());
            }
            ("/".to_string(), cs)
        } else {
            return Err(blocked(path, "relative paths are forbidden"));
        }
    };

    // Reject drive roots / share roots and single-component root dirs (must have >= 2 components past root)
    if comps.is_empty() {
        return Err(blocked(path, "cannot target drive or filesystem root"));
    }
    if comps.len() < 2 {
        return Err(blocked(
            path,
            "path is too shallow (must have at least 2 components past drive root)",
        ));
    }

    // Reject any path containing a `.git` component (or targeting `.git`),
    // normalizing trailing dots/spaces as defense-in-depth against Win32 aliasing.
    if comps
        .iter()
        .any(|c| c.trim_end_matches([' ', '.']) == ".git")
    {
        return Err(blocked(
            path,
            "`.git` directory or internal git path is protected",
        ));
    }

    // Reject sensitive credential/key directories anywhere in the path (protects both
    // standard `C:\Users\<user>` profiles and custom/secondary drive home directories).
    if let Some(sens) = comps.iter().find(|c| {
        let clean = c.trim_end_matches([' ', '.']);
        BLOCKED_USER_SENSITIVE_DIRS.contains(&clean)
    }) {
        return Err(blocked(
            path,
            format!("sensitive credential directory '{}' is protected", sens),
        ));
    }

    // Reject source files, sensitive dotfiles, and lockfiles as direct deletion targets
    let last = comps[comps.len() - 1].trim_end_matches([' ', '.']);
    if BLOCKED_LOCKFILES.contains(&last) {
        return Err(blocked(
            path,
            format!(
                "lockfile '{}' is protected and cannot be deleted directly",
                last
            ),
        ));
    }
    if BLOCKED_SENSITIVE_FILENAMES.contains(&last) || last.starts_with(".env.") {
        return Err(blocked(
            path,
            format!(
                "sensitive config/secret file '{}' is protected and cannot be deleted directly",
                last
            ),
        ));
    }
    if let Some(ext) = BLOCKED_SOURCE_EXTENSIONS
        .iter()
        .find(|ext| last.ends_with(*ext) && !last.is_empty())
    {
        return Err(blocked(
            path,
            format!("source/config file extension '{}' is protected", ext),
        ));
    }

    let is_windows_style = root.contains(':') || root.starts_with(r"\\");
    let first = &comps[0];

    if is_windows_style {
        // OS directories directly under drive root
        if BLOCKED_ROOT_OS_DIRS.iter().any(|d| first == d) {
            return Err(blocked(
                path,
                format!("OS/system directory '{}' is protected", first),
            ));
        }

        // Exact env var root guards
        let norm_full = format!("{}{}", root, comps.join("\\"));
        if let Err(reason) = check_env_exact_blocked(&norm_full, "USERPROFILE", "%USERPROFILE%") {
            return Err(blocked(path, reason));
        }
        if let Err(reason) = check_env_exact_blocked(&norm_full, "LOCALAPPDATA", "%LOCALAPPDATA%") {
            return Err(blocked(path, reason));
        }
        if let Err(reason) = check_env_exact_blocked(&norm_full, "APPDATA", "%APPDATA%") {
            return Err(blocked(path, reason));
        }
        if let Err(reason) = check_env_exact_blocked(&norm_full, "TEMP", "%TEMP%") {
            return Err(blocked(path, reason));
        }
        if let Err(reason) = check_env_exact_blocked(&norm_full, "TMP", "%TMP%") {
            return Err(blocked(path, reason));
        }
        check_home_env_personal_dirs(path, &norm_full, '\\')?;

        // C:\Users\<any>... rules
        if first == "users" {
            // C:\Users\<any>
            if comps.len() == 2 {
                return Err(blocked(path, "user profile root directory is protected"));
            }

            let user_sub = &comps[2];

            // OneDrive Known Folder Move personal roots & all descendants:
            // C:\Users\<any>\OneDrive\Desktop\..., Documents\..., Pictures\..., etc.
            // and C:\Users\<any>\OneDrive - <Org>\Documents\..., etc.
            if (user_sub == "onedrive" || user_sub.starts_with("onedrive - "))
                && comps
                    .get(3)
                    .is_some_and(|s| BLOCKED_USER_PERSONAL_DIRS.contains(&s.as_str()))
            {
                let label = format!("{}\\{}", user_sub, comps[3]);
                verify_allowed_inside_personal_dir(path, &comps, 3, &label)?;
            } else if BLOCKED_USER_PERSONAL_DIRS.iter().any(|d| user_sub == d)
                || user_sub.starts_with("onedrive - ")
            {
                // Personal directories (Desktop, Documents, Downloads, Pictures, Videos, Music,
                // OneDrive, Dropbox, etc.) at ALL depths >= 3 unless matching a verified
                // build-artifact rule inside an anchored developer project!
                verify_allowed_inside_personal_dir(path, &comps, 2, user_sub)?;
            }

            // Sensitive credential dirs: .ssh, .gnupg, .aws, .kube, .azure, .gcloud, .docker (root or contents)
            if BLOCKED_USER_SENSITIVE_DIRS.iter().any(|d| user_sub == d) {
                return Err(blocked(
                    path,
                    format!("sensitive user directory '{}' is protected", user_sub),
                ));
            }

            // Tool/config root dirs directly under C:\Users\<user>\<tool> (depth 3 only; cache subdirs remain cleanable)
            if comps.len() == 3 && BLOCKED_USER_TOOL_ROOT_DIRS.iter().any(|d| user_sub == d) {
                return Err(blocked(
                    path,
                    format!(
                        "user tool/config root directory '{}' is protected (target a specific cache subdirectory instead)",
                        user_sub
                    ),
                ));
            }

            // AppData protections
            if user_sub == "appdata" {
                if comps.len() == 3 {
                    return Err(blocked(path, "AppData root directory is protected"));
                }
                let appdata_tier = &comps[3];
                if comps.len() == 4
                    && (appdata_tier == "local"
                        || appdata_tier == "roaming"
                        || appdata_tier == "locallow")
                {
                    return Err(blocked(
                        path,
                        format!("AppData\\{} root directory is protected", appdata_tier),
                    ));
                }
                // Protect per-user installed application binaries under AppData\Local\Programs\*
                // (e.g. VS Code, Python, Ollama, uv, Claude-Code).
                if comps.len() >= 5 && appdata_tier == "local" && comps[4] == "programs" {
                    return Err(blocked(
                        path,
                        "AppData\\Local\\Programs installed application directory is protected",
                    ));
                }
                // Direct app root under AppData\Local\<app>, AppData\Roaming\<app>, AppData\LocalLow\<app>
                // (except the 4 explicit single-purpose Windows cache directories above).
                if comps.len() == 5
                    && (appdata_tier == "local"
                        || appdata_tier == "roaming"
                        || appdata_tier == "locallow")
                {
                    let app_dir = comps[4].as_str();
                    let is_allowed_direct_cache = (appdata_tier == "local"
                        && ALLOWED_APPDATA_DIRECT_CACHE_DIRS.contains(&app_dir))
                        || (appdata_tier == "roaming" && app_dir == "npm-cache");
                    if !is_allowed_direct_cache {
                        return Err(blocked(
                            path,
                            format!(
                                "direct application root under AppData\\{} is protected",
                                appdata_tier
                            ),
                        ));
                    }
                }
                // Deeper than AppData\{Local,Roaming,LocalLow}\<app>: require recognized cache/temp marker
                if comps.len() >= 6
                    && (appdata_tier == "local"
                        || appdata_tier == "roaming"
                        || appdata_tier == "locallow")
                {
                    let app_and_below = &comps[4..];
                    let has_cache_marker = app_and_below.iter().any(|seg| {
                        ALLOWED_APPDATA_CACHE_MARKERS.iter().any(|m| seg == m)
                            || seg.contains("cache")
                            || seg.starts_with("models--")
                            || seg.starts_with("datasets--")
                            || seg.starts_with("spaces--")
                    });
                    if !has_cache_marker {
                        return Err(blocked(
                            path,
                            format!(
                                "AppData\\{} path is not inside a recognized cache or temp location",
                                appdata_tier
                            ),
                        ));
                    }
                }
            }
        }
    } else {
        // Unix root & user personal directory protection
        const BLOCKED_UNIX: &[&str] = &[
            "bin", "boot", "dev", "etc", "lib", "lib64", "proc", "root", "run", "sbin", "sys",
            "usr", "var",
        ];
        if BLOCKED_UNIX.iter().any(|d| first == d) {
            return Err(blocked(
                path,
                format!("system directory '/{}' is protected", first),
            ));
        }

        let norm_unix = normalize_for_comparison(path);
        check_home_env_personal_dirs(path, &norm_unix, '/')?;

        if first == "home" || first == "users" {
            if comps.len() == 2 {
                return Err(blocked(path, "user home root directory is protected"));
            }
            let user_sub = &comps[2];
            if BLOCKED_USER_PERSONAL_DIRS.iter().any(|d| user_sub == d) {
                verify_allowed_inside_personal_dir(path, &comps, 2, user_sub)?;
            }
            if comps.len() == 3 && BLOCKED_USER_TOOL_ROOT_DIRS.iter().any(|d| user_sub == d) {
                return Err(blocked(
                    path,
                    format!(
                        "user tool/config root directory '{}' is protected",
                        user_sub
                    ),
                ));
            }
        }
    }

    Ok(())
}
