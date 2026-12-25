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

/// Strip Windows extended-length prefixes (`\\?\`, `\\?\UNC\`) and normalize slashes to `\`.
/// Preserves the original casing except for normalizing the prefix.
pub(crate) fn strip_extended_prefix_str(raw: &str) -> Result<String, &'static str> {
    if raw.is_empty() || raw.trim().is_empty() {
        return Err("path is empty");
    }
    if raw.contains('\0') {
        return Err("path contains NUL byte");
    }
    let unified = raw.replace('/', "\\");

    // Reject device namespace paths like \\.\PhysicalDrive0 or \\.\C:\
    if unified.starts_with(r"\\.\") {
        return Err("Win32 device namespace paths are forbidden");
    }

    if unified.len() >= 8 && unified.as_bytes()[..8].eq_ignore_ascii_case(br"\\?\unc\") {
        return Ok(format!(r"\\{}", &unified[8..]));
    }
    if let Some(rest) = unified.strip_prefix(r"\\?\") {
        return Ok(rest.to_string());
    }
    Ok(unified)
}

/// Convert a path to a clean normalized string for Windows Win32 display/API comparison
/// (no `\\?\` prefix, backslashes, no trailing separator except drive root).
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

/// Produce a canonical lowercase comparison key for a path.
/// Strips extended prefixes, unifies separators, removes trailing separators.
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

    #[cfg(windows)]
    {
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
    }

    #[cfg(not(windows))]
    {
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
        let share_lower = share.to_lowercase();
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
        // If someone passes a Windows-style path in a cross-platform unit test, parse it cleanly
        if raw.len() >= 3
            && raw.as_bytes()[0].is_ascii_alphabetic()
            && raw.as_bytes()[1] == b':'
            && (raw.as_bytes()[2] == b'\\' || raw.as_bytes()[2] == b'/')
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

        // C:\Users\<any>... rules
        if first == "users" {
            // C:\Users\<any>
            if comps.len() == 2 {
                return Err(blocked(path, "user profile root directory is protected"));
            }

            let user_sub = &comps[2];

            // Top-level personal dirs: C:\Users\<any>\Desktop, Documents, etc.
            if comps.len() == 3 && BLOCKED_USER_PERSONAL_DIRS.iter().any(|d| user_sub == d) {
                return Err(blocked(
                    path,
                    format!("personal directory '{}' is protected", user_sub),
                ));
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
        // Basic Unix root protection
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
    }

    Ok(())
}
