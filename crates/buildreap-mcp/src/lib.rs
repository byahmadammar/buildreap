use buildreap_core::{
    default_ai_cache_roots, default_global_cache_roots, default_scan_roots, format_bytes,
    parse_age_duration, scan, CandidateItem, SafetyClass, ScanOptions,
};
use buildreap_engine::{
    build_dry_run_plan, compute_plan_sha256_for_mode, execute_cleanup_plan, is_path_pinned,
    load_and_verify_plan_file, load_keep_list, validate_path_not_blocked, verify_plan_integrity,
    CleanupMode, CleanupPlan,
};
use serde_json::{json, Map, Value};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::path::{Component, Path, PathBuf};

const SUPPORTED_PROTOCOL_VERSIONS: &[&str] =
    &["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];
const LATEST_PROTOCOL_VERSION: &str = "2025-11-25";
const SERVER_NAME: &str = "buildreap";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

const MAX_MCP_MESSAGE_BYTES: usize = 16 * 1024 * 1024; // 16 MiB hard cap
const MAX_MCP_HEADER_LINE_BYTES: usize = 16 * 1024; // 16 KiB per header line
const MAX_MCP_HEADERS: usize = 64;

const RESERVED_CONFIG_FILENAMES: &[&str] = &[
    "keep_list.json",
    "package.json",
    "package-lock.json",
    "tsconfig.json",
    "jsconfig.json",
    "composer.json",
    "angular.json",
    "settings.json",
    "launch.json",
    "tasks.json",
    "manifest.json",
];

const BLOCKED_PLAN_ROOT_DIRS: &[&str] = &[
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

const BLOCKED_PLAN_SEGMENTS: &[&str] = &[
    ".git", ".ssh", ".gnupg", ".aws", ".kube", ".azure", ".gcloud", ".docker",
];

const ERR_PARSE_ERROR: i64 = -32700;
const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;
const ERR_INVALID_PARAMS: i64 = -32602;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransportFraming {
    Newline,
    ContentLength,
}

/// Starts the zero-config BuildReap JSON-RPC 2.0 MCP server over stdio.
///
/// Automatically detects both newline-delimited JSON-RPC frames and LSP-style
/// `Content-Length: N\r\n\r\n` frames and replies using the matching framing.
/// Never writes non-protocol logs to `stdout`.
pub fn run_mcp_stdio_server(data_dir: Option<PathBuf>) -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    let resolved_data_dir = data_dir.unwrap_or_else(buildreap_engine::portable_data_dir);

    while let Some((framing, payload)) = read_next_message(&mut reader)? {
        if let Some(response) = handle_mcp_jsonrpc_message(&payload, Some(&resolved_data_dir)) {
            write_framed_message(&mut writer, framing, &response)?;
        }
    }

    Ok(())
}

/// Pure JSON-RPC 2.0 message handler for BuildReap's MCP server.
///
/// Returns `None` for notifications (such as `notifications/initialized`) and
/// `Some(json_string)` for requests and protocol errors.
pub fn handle_mcp_jsonrpc_message(raw_json: &str, data_dir: Option<&Path>) -> Option<String> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return Some(jsonrpc_error(
            Value::Null,
            ERR_PARSE_ERROR,
            "Empty JSON-RPC payload",
        ));
    }

    let parsed: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(e) => {
            return Some(jsonrpc_error(
                Value::Null,
                ERR_PARSE_ERROR,
                &format!("Parse error: {}", e),
            ));
        }
    };

    let obj = match parsed.as_object() {
        Some(o) => o,
        None => {
            return Some(jsonrpc_error(
                Value::Null,
                ERR_INVALID_REQUEST,
                "Invalid Request: expected JSON object",
            ));
        }
    };

    let id = obj.get("id").cloned();

    let jsonrpc_ok = obj
        .get("jsonrpc")
        .and_then(Value::as_str)
        .map(|s| s == "2.0")
        .unwrap_or(false);
    let method = match obj.get("method").and_then(Value::as_str) {
        Some(m) if !m.is_empty() && jsonrpc_ok => m,
        _ => {
            return Some(jsonrpc_error(
                id.unwrap_or(Value::Null),
                ERR_INVALID_REQUEST,
                "Invalid Request: requires jsonrpc=\"2.0\" and non-empty string method",
            ));
        }
    };

    // Notifications produce no response.
    if method == "notifications/initialized" || method.starts_with("notifications/") || id.is_none()
    {
        return None;
    }

    let req_id = id.unwrap_or(Value::Null);
    let params = obj.get("params");

    let response = match method {
        "initialize" => {
            let negotiated_version = negotiate_protocol_version(params);
            jsonrpc_result(
                req_id,
                json!({
                    "protocolVersion": negotiated_version,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": SERVER_VERSION
                    }
                }),
            )
        }
        "ping" => jsonrpc_result(req_id, json!({})),
        "tools/list" => jsonrpc_result(req_id, tools_list_payload()),
        "tools/call" => handle_tools_call(req_id, params, data_dir),
        _ => jsonrpc_error(
            req_id,
            ERR_METHOD_NOT_FOUND,
            &format!("Method not found: {}", method),
        ),
    };

    Some(response)
}

fn negotiate_protocol_version(params: Option<&Value>) -> &'static str {
    params
        .and_then(|p| p.get("protocolVersion"))
        .and_then(Value::as_str)
        .and_then(|requested| {
            SUPPORTED_PROTOCOL_VERSIONS
                .iter()
                .copied()
                .find(|&supported| supported == requested)
        })
        .unwrap_or(LATEST_PROTOCOL_VERSION)
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut String,
    max_bytes: usize,
) -> Result<usize, String> {
    buf.clear();
    let limit = max_bytes.saturating_add(1) as u64;
    let bytes_read = reader
        .take(limit)
        .read_line(buf)
        .map_err(|e| format!("MCP stdin read error: {}", e))?;
    if bytes_read > max_bytes {
        return Err(format!(
            "MCP line length exceeds maximum allowed size of {} bytes",
            max_bytes
        ));
    }
    Ok(bytes_read)
}

fn parse_content_length(raw: &str) -> Result<usize, String> {
    let digits = raw.trim();
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("Invalid Content-Length header '{}'", digits));
    }
    let parsed: u64 = digits
        .parse()
        .map_err(|e| format!("Invalid Content-Length header '{}': {}", digits, e))?;
    if parsed == 0 {
        return Err("Invalid Content-Length header: must be greater than 0".to_string());
    }
    if parsed > MAX_MCP_MESSAGE_BYTES as u64 {
        return Err(format!(
            "Content-Length {} exceeds maximum allowed message size of {} bytes",
            parsed, MAX_MCP_MESSAGE_BYTES
        ));
    }
    Ok(parsed as usize)
}

fn read_next_message<R: BufRead>(
    reader: &mut R,
) -> Result<Option<(TransportFraming, String)>, String> {
    let mut line = String::new();
    loop {
        let bytes_read = read_bounded_line(reader, &mut line, MAX_MCP_MESSAGE_BYTES)?;
        if bytes_read == 0 {
            return Ok(None);
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "content-length:") {
            let content_len = parse_content_length(rest)?;

            // Consume remaining headers until blank line (bounded count and line length).
            let mut header_count = 1usize;
            loop {
                header_count += 1;
                if header_count > MAX_MCP_HEADERS {
                    return Err(format!(
                        "MCP request exceeded maximum header count ({})",
                        MAX_MCP_HEADERS
                    ));
                }
                let header_read = read_bounded_line(reader, &mut line, MAX_MCP_HEADER_LINE_BYTES)?;
                if header_read == 0 {
                    return Err("Unexpected EOF while reading MCP headers".to_string());
                }
                if line.trim().is_empty() {
                    break;
                }
            }

            let mut body = vec![0u8; content_len];
            reader
                .read_exact(&mut body)
                .map_err(|e| format!("MCP body read error: {}", e))?;
            let payload = String::from_utf8(body)
                .map_err(|e| format!("MCP body is not valid UTF-8: {}", e))?;
            return Ok(Some((TransportFraming::ContentLength, payload)));
        }

        return Ok(Some((TransportFraming::Newline, trimmed.to_string())));
    }
}

fn write_framed_message<W: Write>(
    writer: &mut W,
    framing: TransportFraming,
    payload: &str,
) -> Result<(), String> {
    match framing {
        TransportFraming::ContentLength => {
            write!(
                writer,
                "Content-Length: {}\r\n\r\n{}",
                payload.len(),
                payload
            )
            .map_err(|e| format!("MCP stdout write error: {}", e))?;
        }
        TransportFraming::Newline => {
            writeln!(writer, "{}", payload)
                .map_err(|e| format!("MCP stdout write error: {}", e))?;
        }
    }
    writer
        .flush()
        .map_err(|e| format!("MCP stdout flush error: {}", e))
}

fn strip_ascii_prefix_ignore_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if input.len() < prefix.len() {
        return None;
    }
    let head = input.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        input.get(prefix.len()..)
    } else {
        None
    }
}

fn jsonrpc_result(id: Value, result: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
    .to_string()
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
    .to_string()
}

fn tool_text_result(text: String, is_error: bool) -> Value {
    json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "isError": is_error
    })
}

fn tool_json_result(value: &Value, is_error: bool) -> Value {
    let text = serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string());
    tool_text_result(text, is_error)
}

fn tools_list_payload() -> Value {
    json!({
        "tools": [
            {
                "name": "scan_developer_bloat",
                "description": "Scan developer workspaces, global package caches, and AI model caches for reclaimable build artifacts with anchor proof, hardlink deduplication, and Active-Project Shield classification.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "paths": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Optional directories to scan. Defaults to BuildReap's detected developer workspace roots."
                        },
                        "older_than": {
                            "type": "string",
                            "default": "14d",
                            "description": "Minimum age threshold for SafeStale classification (e.g. '7d', '14d', '30d', '24h')."
                        },
                        "include_ai_caches": {
                            "type": "boolean",
                            "default": true,
                            "description": "Include HuggingFace, Ollama, LM Studio, PyTorch, and AI cache detection."
                        },
                        "include_global_caches": {
                            "type": "boolean",
                            "default": true,
                            "description": "Include global package manager caches (cargo, npm, pnpm, pip, uv, nuget, gradle)."
                        }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "preview_cleanup_plan",
                "description": "Read-only dry-run that builds a deterministic SHA-256 cleanup plan containing ONLY SafeStale developer artifacts (never LockedActive, PinnedKeep, or ReviewFirst).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "paths": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Optional directories to scan. Defaults to BuildReap's detected developer workspace roots."
                        },
                        "older_than": {
                            "type": "string",
                            "default": "14d",
                            "description": "Minimum age threshold for SafeStale classification."
                        },
                        "include_ai_caches": {
                            "type": "boolean",
                            "default": true,
                            "description": "Include AI model and cache bloat detection."
                        },
                        "include_global_caches": {
                            "type": "boolean",
                            "default": true,
                            "description": "Include global package manager cache detection."
                        },
                        "mode": {
                            "type": "string",
                            "enum": ["recycle_bin", "fast_purge"],
                            "default": "recycle_bin",
                            "description": "Hinted execution mode recorded in the plan manifest."
                        },
                        "save_plan_path": {
                            "type": "string",
                            "description": "Optional file path where the generated SHA-256 plan manifest JSON will be saved."
                        },
                        "selected_paths": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Optional subset of candidate paths to include (must still be SafeStale)."
                        }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "reclaim_approved_plan",
                "description": "Execute a previously previewed cleanup plan ONLY after verifying its exact SHA-256 hash and enforcing SafeStale-only, keep-list, reparse-point, and immutable blocklist invariants.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "plan": {
                            "type": "object",
                            "description": "Full CleanupPlan JSON object returned by preview_cleanup_plan."
                        },
                        "plan_file": {
                            "type": "string",
                            "description": "Path to a saved CleanupPlan JSON file created by preview_cleanup_plan or the CLI."
                        },
                        "plan_sha256": {
                            "type": "string",
                            "description": "Exact 64-character lowercase hex SHA-256 hash approving the cleanup plan."
                        },
                        "mode": {
                            "type": "string",
                            "enum": ["recycle_bin", "fast_purge"],
                            "description": "Optional override execution mode (defaults to the plan's mode_hint or recycle_bin)."
                        }
                    },
                    "required": ["plan_sha256"],
                    "additionalProperties": false
                }
            }
        ]
    })
}

fn handle_tools_call(req_id: Value, params: Option<&Value>, data_dir: Option<&Path>) -> String {
    let params_obj = match params.and_then(Value::as_object) {
        Some(o) => o,
        None => {
            return jsonrpc_error(
                req_id,
                ERR_INVALID_PARAMS,
                "Invalid params: tools/call requires an object with 'name'",
            );
        }
    };

    let tool_name = match params_obj.get("name").and_then(Value::as_str) {
        Some(n) if !n.is_empty() => n,
        _ => {
            return jsonrpc_error(
                req_id,
                ERR_INVALID_PARAMS,
                "Invalid params: missing or empty tool 'name'",
            );
        }
    };

    let empty_args = Map::new();
    let args = match params_obj.get("arguments") {
        None | Some(Value::Null) => &empty_args,
        Some(Value::Object(map)) => map,
        Some(_) => {
            return jsonrpc_error(
                req_id,
                ERR_INVALID_PARAMS,
                "Invalid params: 'arguments' must be a JSON object",
            );
        }
    };

    let result = match tool_name {
        "scan_developer_bloat" => tool_scan_developer_bloat(args, data_dir),
        "preview_cleanup_plan" => tool_preview_cleanup_plan(args, data_dir),
        "reclaim_approved_plan" => tool_reclaim_approved_plan(args, data_dir),
        _ => {
            return jsonrpc_error(
                req_id,
                ERR_INVALID_PARAMS,
                &format!("Unknown tool: {}", tool_name),
            );
        }
    };

    jsonrpc_result(req_id, result)
}

fn build_scan_options(
    args: &Map<String, Value>,
    data_dir: Option<&Path>,
) -> Result<ScanOptions, String> {
    let older_than_spec = match args.get("older_than") {
        None | Some(Value::Null) => "14d",
        Some(Value::String(s)) => s.as_str(),
        Some(_) => return Err("parameter 'older_than' must be a string (e.g. '14d')".to_string()),
    };
    let min_age_secs = parse_age_duration(older_than_spec)?;

    let include_ai_caches = parse_optional_bool(args, "include_ai_caches", true)?;
    let include_global_caches = parse_optional_bool(args, "include_global_caches", true)?;

    let roots = match parse_string_array(args, "paths")? {
        Some(list) if !list.is_empty() => list.into_iter().map(PathBuf::from).collect(),
        _ => {
            let mut defaults = default_scan_roots();
            if include_ai_caches {
                defaults.extend(default_ai_cache_roots());
            }
            if include_global_caches {
                defaults.extend(default_global_cache_roots());
            }
            defaults
        }
    };

    let keep_list = load_keep_list(data_dir);
    let pinned_keep_paths = keep_list.entries.into_iter().map(|e| e.path).collect();

    Ok(ScanOptions {
        roots,
        min_age_secs,
        include_ai_caches,
        include_global_caches,
        include_recent_as_review: true,
        pinned_keep_paths,
        max_depth: Some(12),
    })
}

fn parse_string_array(args: &Map<String, Value>, key: &str) -> Result<Option<Vec<String>>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                match item.as_str() {
                    Some(s) if !s.trim().is_empty() => out.push(s.to_string()),
                    _ => {
                        return Err(format!(
                            "parameter '{}' must contain non-empty strings",
                            key
                        ))
                    }
                }
            }
            Ok(Some(out))
        }
        Some(_) => Err(format!("parameter '{}' must be an array of strings", key)),
    }
}

fn parse_optional_bool(
    args: &Map<String, Value>,
    key: &str,
    default: bool,
) -> Result<bool, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("parameter '{}' must be a boolean", key)),
    }
}

fn parse_cleanup_mode(
    args: &Map<String, Value>,
    fallback: CleanupMode,
) -> Result<CleanupMode, String> {
    match args.get("mode") {
        None | Some(Value::Null) => Ok(fallback),
        Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "recycle_bin" | "recycle" => Ok(CleanupMode::RecycleBin),
            "fast_purge" | "purge" => Ok(CleanupMode::FastPurge),
            other => Err(format!(
                "invalid mode '{}': expected 'recycle_bin' or 'fast_purge'",
                other
            )),
        },
        Some(_) => {
            Err("parameter 'mode' must be a string ('recycle_bin' or 'fast_purge')".to_string())
        }
    }
}

fn normalize_path_key(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('/', "\\");
    let stripped = strip_ascii_prefix_ignore_case(&raw, r"\\?\unc\")
        .map(|s| format!(r"\\{}", s))
        .or_else(|| raw.strip_prefix(r"\\?\").map(str::to_string))
        .unwrap_or(raw);
    let trimmed = stripped.trim_end_matches('\\');
    if cfg!(windows) {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed.to_string()
    }
}

fn tool_scan_developer_bloat(args: &Map<String, Value>, data_dir: Option<&Path>) -> Value {
    let opts = match build_scan_options(args, data_dir) {
        Ok(o) => o,
        Err(e) => return tool_text_result(e, true),
    };

    let report = scan(&opts);
    let payload = json!({
        "scanned_roots": report.scanned_roots,
        "started_at_utc": report.started_at_utc,
        "duration_ms": report.duration_ms,
        "dirs_visited": report.dirs_visited,
        "total_logical_bytes": report.total_logical_bytes,
        "total_physical_bytes": report.total_physical_bytes,
        "total_reclaimable_bytes": report.total_reclaimable_bytes,
        "total_reclaimable_human": format_bytes(report.total_reclaimable_bytes),
        "safe_stale_reclaimable_bytes": report.safe_stale_reclaimable_bytes,
        "safe_stale_reclaimable_human": format_bytes(report.safe_stale_reclaimable_bytes),
        "item_count": report.items.len(),
        "items": report.items,
        "warnings": report.warnings
    });

    tool_json_result(&payload, false)
}

fn metadata_is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

fn is_windows_reserved_device_segment(seg: &str) -> bool {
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

fn validate_save_plan_path(raw: &str, data_dir: Option<&Path>) -> Result<PathBuf, String> {
    if raw.trim().is_empty() {
        return Err("parameter 'save_plan_path' must be a non-empty path".to_string());
    }
    if raw.contains('\0') {
        return Err("rejected 'save_plan_path': path contains NUL byte".to_string());
    }

    let unified = raw.replace('/', "\\");
    if unified.starts_with(r"\\.\") || unified.starts_with(r"\\??\") {
        return Err(
            "rejected 'save_plan_path': Win32 device/NT namespace paths are forbidden".to_string(),
        );
    }
    let stripped = if let Some(unc_rest) = strip_ascii_prefix_ignore_case(&unified, r"\\?\unc\") {
        if unc_rest.is_empty()
            || unc_rest.starts_with('\\')
            || unc_rest.starts_with(r".\")
            || unc_rest == "."
            || unc_rest.starts_with(r"?\")
            || unc_rest == "?"
        {
            return Err(
                "rejected 'save_plan_path': Win32 device/malformed UNC extended path is forbidden"
                    .to_string(),
            );
        }
        format!(r"\\{}", unc_rest)
    } else if let Some(rest) = unified.strip_prefix(r"\\?\") {
        if rest.is_empty()
            || rest.starts_with('\\')
            || rest.starts_with(r".\")
            || rest.starts_with(r"?\")
            || strip_ascii_prefix_ignore_case(rest, "globalroot").is_some()
            || strip_ascii_prefix_ignore_case(rest, "volume{").is_some()
        {
            return Err(
                "rejected 'save_plan_path': Win32 device/GLOBALROOT/Volume path is forbidden"
                    .to_string(),
            );
        }
        rest.to_string()
    } else {
        unified
    };

    if let Some(unc_rest) = stripped.strip_prefix(r"\\") {
        let mut parts = unc_rest.split('\\');
        let server = parts.next().unwrap_or("");
        let share = parts.next().unwrap_or("");
        if server.is_empty() || share.is_empty() {
            return Err("rejected 'save_plan_path': incomplete UNC path".to_string());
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
                return Err(format!(
                    "rejected 'save_plan_path': malformed or device UNC segment '{}' is forbidden",
                    unc_part
                ));
            }
        }
        let share_lower = share.trim_end_matches([' ', '.']).to_ascii_lowercase();
        let is_drive_admin_share = share_lower.len() == 2
            && share_lower.as_bytes()[0].is_ascii_alphabetic()
            && share_lower.as_bytes()[1] == b'$';
        if is_drive_admin_share || matches!(share_lower.as_str(), "admin$" | "ipc$" | "print$") {
            return Err(format!(
                "rejected 'save_plan_path': administrative UNC share '{}' is forbidden",
                share
            ));
        }
    }

    let path = PathBuf::from(&stripped);
    if !path.is_absolute() {
        return Err("rejected 'save_plan_path': path must be absolute".to_string());
    }

    let mut normal_segments: Vec<String> = Vec::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                return Err(
                    "rejected 'save_plan_path': '..' path traversal components are forbidden"
                        .to_string(),
                );
            }
            Component::CurDir => {
                return Err(
                    "rejected 'save_plan_path': '.' path components are forbidden".to_string(),
                );
            }
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| "rejected 'save_plan_path': non-UTF-8 segment".to_string())?;
                if s.contains(':') {
                    return Err(format!(
                        "rejected 'save_plan_path': alternate data stream ':' forbidden in '{}'",
                        s
                    ));
                }
                if s.chars()
                    .any(|c| matches!(c, '*' | '?' | '<' | '>' | '"' | '|'))
                {
                    return Err(format!(
                        "rejected 'save_plan_path': illegal/wildcard character in '{}'",
                        s
                    ));
                }
                if s.ends_with('.') || s.ends_with(' ') {
                    return Err(format!(
                        "rejected 'save_plan_path': trailing dot/space forbidden in '{}'",
                        s
                    ));
                }
                if is_windows_reserved_device_segment(s) {
                    return Err(format!(
                        "rejected 'save_plan_path': Windows reserved device name '{}' is forbidden",
                        s
                    ));
                }
                let lower = s.to_ascii_lowercase();
                if BLOCKED_PLAN_SEGMENTS.contains(&lower.as_str()) {
                    return Err(format!(
                        "rejected 'save_plan_path': sensitive directory '{}' is forbidden",
                        s
                    ));
                }
                normal_segments.push(lower);
            }
            Component::Prefix(_) | Component::RootDir => {}
        }
    }

    if normal_segments.len() < 2 {
        return Err(
            "rejected 'save_plan_path': must reside inside a subdirectory (not drive root)"
                .to_string(),
        );
    }
    if let Some(first) = normal_segments
        .first()
        .filter(|first| BLOCKED_PLAN_ROOT_DIRS.contains(&first.as_str()))
    {
        return Err(format!(
            "rejected 'save_plan_path': system directory '{}' is forbidden",
            first
        ));
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "rejected 'save_plan_path': missing file name".to_string())?;
    let file_name_lower = file_name.to_ascii_lowercase();
    if !file_name_lower.ends_with(".json") {
        return Err("rejected 'save_plan_path': file extension must be '.json'".to_string());
    }
    if RESERVED_CONFIG_FILENAMES.contains(&file_name_lower.as_str()) {
        return Err(format!(
            "rejected 'save_plan_path': reserved config filename '{}' is forbidden",
            file_name
        ));
    }

    // Refuse overwriting any existing file, directory, or symlink/reparse point.
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if metadata_is_reparse_or_symlink(&meta) {
                return Err(format!(
                    "rejected 'save_plan_path': target '{}' is a symlink/reparse point",
                    path.display()
                ));
            }
            return Err(format!(
                "rejected 'save_plan_path': refusing to overwrite existing path '{}'",
                path.display()
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "rejected 'save_plan_path': cannot inspect '{}': {}",
                path.display(),
                e
            ));
        }
    }

    let parent = path
        .parent()
        .ok_or_else(|| "rejected 'save_plan_path': missing parent directory".to_string())?;

    // Check every existing ancestor up to root for symlinks/reparse points.
    let mut ancestor = Some(parent);
    while let Some(dir) = ancestor {
        match fs::symlink_metadata(dir) {
            Ok(meta) => {
                if metadata_is_reparse_or_symlink(&meta) {
                    return Err(format!(
                        "rejected 'save_plan_path': ancestor '{}' is a symlink/reparse point",
                        dir.display()
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "rejected 'save_plan_path': cannot inspect ancestor '{}': {}",
                    dir.display(),
                    e
                ));
            }
        }
        ancestor = dir.parent();
    }

    // Allow creating subdirectories only inside <data_dir>; otherwise parent must already exist.
    let inside_data_dir = data_dir
        .map(|d| {
            let base = normalize_path_key(d);
            let candidate = normalize_path_key(parent);
            candidate == base || candidate.starts_with(&format!("{}\\", base))
        })
        .unwrap_or(false);

    if !parent.exists() {
        if inside_data_dir {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed to create plan directory '{}': {}",
                    parent.display(),
                    e
                )
            })?;
        } else {
            return Err(format!(
                "rejected 'save_plan_path': parent directory '{}' does not exist",
                parent.display()
            ));
        }
    }

    // Verify canonicalized parent path does not resolve into a blocked OS or sensitive dir
    // (defeats 8.3 short-name aliases on existing directories).
    if let Ok(canon_parent) = fs::canonicalize(parent) {
        let mut canon_segs: Vec<String> = Vec::new();
        for comp in canon_parent.components() {
            if let Component::Normal(seg) = comp {
                let lower = seg.to_string_lossy().to_ascii_lowercase();
                if BLOCKED_PLAN_SEGMENTS.contains(&lower.as_str()) {
                    return Err(format!(
                        "rejected 'save_plan_path': resolved parent '{}' enters sensitive directory '{}'",
                        canon_parent.display(),
                        lower
                    ));
                }
                canon_segs.push(lower);
            }
        }
        if let Some(first) = canon_segs
            .first()
            .filter(|first| BLOCKED_PLAN_ROOT_DIRS.contains(&first.as_str()))
        {
            return Err(format!(
                "rejected 'save_plan_path': resolved parent '{}' enters system directory '{}'",
                canon_parent.display(),
                first
            ));
        }
    }

    Ok(path)
}

fn write_plan_exclusively(plan: &CleanupPlan, out_path: &Path) -> Result<(), String> {
    let serialized = serde_json::to_string_pretty(plan)
        .map_err(|e| format!("failed to serialize cleanup plan: {}", e))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(out_path)
        .map_err(|e| format!("failed to create plan file '{}': {}", out_path.display(), e))?;
    if let Err(e) = file
        .write_all(serialized.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(out_path);
        return Err(format!(
            "failed to write plan file '{}': {}",
            out_path.display(),
            e
        ));
    }
    Ok(())
}

fn tool_preview_cleanup_plan(args: &Map<String, Value>, data_dir: Option<&Path>) -> Value {
    let keep_check = load_keep_list(data_dir);
    if let Some(ref warn) = keep_check.warning {
        return tool_text_result(
            format!(
                "MCP safety rejection: refusing to build cleanup plan while keep_list.json is unreadable or corrupt ({})",
                warn
            ),
            true,
        );
    }

    let opts = match build_scan_options(args, data_dir) {
        Ok(o) => o,
        Err(e) => return tool_text_result(e, true),
    };

    let mode = match parse_cleanup_mode(args, CleanupMode::RecycleBin) {
        Ok(m) => m,
        Err(e) => return tool_text_result(e, true),
    };

    let selected_filter: Option<Vec<String>> = match parse_string_array(args, "selected_paths") {
        Ok(Some(list)) => Some(
            list.into_iter()
                .map(|p| normalize_path_key(Path::new(&p)))
                .collect(),
        ),
        Ok(None) => None,
        Err(e) => return tool_text_result(e, true),
    };

    let save_path: Option<PathBuf> = match args.get("save_plan_path") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => match validate_save_plan_path(s, data_dir) {
            Ok(p) => Some(p),
            Err(e) => return tool_text_result(e, true),
        },
        Some(_) => {
            return tool_text_result(
                "parameter 'save_plan_path' must be a non-empty string".to_string(),
                true,
            );
        }
    };

    let report = scan(&opts);
    // MCP safety invariant: dry-run plans generated through MCP ONLY ever include SafeStale items.
    let safe_candidates: Vec<CandidateItem> = report
        .items
        .into_iter()
        .filter(|item| item.safety == SafetyClass::SafeStale && !item.is_reparse_root)
        .filter(|item| match &selected_filter {
            Some(keys) => {
                let item_key = normalize_path_key(&item.path);
                keys.iter().any(|k| k == &item_key)
            }
            None => true,
        })
        .collect();

    let plan = match build_dry_run_plan(&safe_candidates, mode, false) {
        Ok(p) => p,
        Err(e) => {
            return tool_text_result(format!("Failed to build dry-run plan: {}", e), true);
        }
    };

    let mut saved_plan_path = None;
    if let Some(ref out_path) = save_path {
        if let Err(e) = write_plan_exclusively(&plan, out_path) {
            return tool_text_result(e, true);
        }
        saved_plan_path = Some(out_path.to_string_lossy().to_string());
    }

    let payload = json!({
        "dry_run": true,
        "safe_stale_only": true,
        "plan_sha256": plan.plan_sha256,
        "item_count": plan.entries.len(),
        "total_expected_reclaimable_bytes": plan.total_expected_reclaimable_bytes,
        "total_expected_reclaimable_human": format_bytes(plan.total_expected_reclaimable_bytes),
        "saved_plan_path": saved_plan_path,
        "plan": plan
    });

    tool_json_result(&payload, false)
}

fn tool_reclaim_approved_plan(args: &Map<String, Value>, data_dir: Option<&Path>) -> Value {
    let caller_sha = match args.get("plan_sha256").and_then(Value::as_str) {
        Some(s) => s.trim().to_ascii_lowercase(),
        None => {
            return tool_text_result("Missing required parameter 'plan_sha256'".to_string(), true);
        }
    };

    if caller_sha.len() != 64 || !caller_sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return tool_text_result(
            format!(
                "Invalid 'plan_sha256': expected 64 hexadecimal characters, got '{}'",
                caller_sha
            ),
            true,
        );
    }

    let plan_obj = args.get("plan").filter(|v| !v.is_null());
    let plan_file = args.get("plan_file").filter(|v| !v.is_null());

    let plan: CleanupPlan = match (plan_obj, plan_file) {
        (Some(val), None) => match serde_json::from_value(val.clone()) {
            Ok(p) => p,
            Err(e) => {
                return tool_text_result(format!("Invalid 'plan' object: {}", e), true);
            }
        },
        (None, Some(Value::String(path_str))) if !path_str.trim().is_empty() => {
            match load_and_verify_plan_file(Path::new(path_str)) {
                Ok(p) => p,
                Err(e) => {
                    return tool_text_result(
                        format!("Rejected plan file '{}': {}", path_str, e),
                        true,
                    );
                }
            }
        }
        (Some(_), Some(_)) => {
            return tool_text_result(
                "Provide either 'plan' or 'plan_file', not both".to_string(),
                true,
            );
        }
        (None, Some(_)) => {
            return tool_text_result(
                "Parameter 'plan_file' must be a non-empty file path string".to_string(),
                true,
            );
        }
        (None, None) => {
            return tool_text_result(
                "Either 'plan' or 'plan_file' must be supplied".to_string(),
                true,
            );
        }
    };

    let plan_sha = plan.plan_sha256.trim().to_ascii_lowercase();
    let recomputed_sha =
        compute_plan_sha256_for_mode(&plan.entries, plan.schema_version, plan.mode_hint)
            .trim()
            .to_ascii_lowercase();

    if caller_sha != plan_sha || caller_sha != recomputed_sha {
        return tool_text_result(
            format!(
                "Plan SHA-256 verification failed: caller='{}', plan='{}', recomputed='{}'",
                caller_sha, plan_sha, recomputed_sha
            ),
            true,
        );
    }

    let mode = match parse_cleanup_mode(args, plan.mode_hint) {
        Ok(m) => m,
        Err(e) => return tool_text_result(e, true),
    };

    // Enforce MCP safety invariants strictly before execution.
    let keep_list = load_keep_list(data_dir);
    if let Some(ref warn) = keep_list.warning {
        return tool_text_result(
            format!(
                "MCP safety rejection: keep_list.json is unreadable or corrupt ({})",
                warn
            ),
            true,
        );
    }
    for entry in &plan.entries {
        if entry.safety != SafetyClass::SafeStale {
            return tool_text_result(
                format!(
                    "MCP safety rejection: entry '{}' has safety {:?}; only SafeStale entries are allowed",
                    entry.path.display(),
                    entry.safety
                ),
                true,
            );
        }
        if entry.is_reparse_point {
            return tool_text_result(
                format!(
                    "MCP safety rejection: entry '{}' is a reparse point (junction/symlink)",
                    entry.path.display()
                ),
                true,
            );
        }
        if let Err(e) = validate_path_not_blocked(&entry.path) {
            return tool_text_result(format!("MCP safety rejection: {}", e), true);
        }
        if is_path_pinned(&entry.path, &keep_list)
            || entry
                .project_root
                .as_deref()
                .is_some_and(|p| is_path_pinned(p, &keep_list))
        {
            return tool_text_result(
                format!(
                    "MCP safety rejection: entry '{}' is protected by keep_list.json",
                    entry.path.display()
                ),
                true,
            );
        }
    }

    if let Err(e) = verify_plan_integrity(&plan, true, data_dir) {
        return tool_text_result(format!("Plan integrity verification failed: {}", e), true);
    }

    let progress_noop: Option<&fn(usize, usize, &Path)> = None;
    match execute_cleanup_plan(&plan, mode, true, data_dir, progress_noop) {
        Ok(receipt) => {
            let payload = json!({
                "executed": true,
                "receipt": receipt
            });
            tool_json_result(&payload, false)
        }
        Err(e) => tool_text_result(format!("Cleanup execution rejected/failed: {}", e), true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn rejects_oversized_and_malformed_content_length() {
        let oversized = format!("Content-Length: {}\r\n\r\n{{}}", MAX_MCP_MESSAGE_BYTES + 1);
        let mut cursor = Cursor::new(oversized.as_bytes());
        let err = read_next_message(&mut cursor).unwrap_err();
        assert!(err.contains("exceeds maximum"), "unexpected error: {}", err);

        for bad in [
            "Content-Length: 999999999999\r\n\r\n",
            "Content-Length: -5\r\n\r\n",
            "Content-Length: +10\r\n\r\n",
            "Content-Length: 0\r\n\r\n",
            "Content-Length: abc\r\n\r\n",
        ] {
            let mut c = Cursor::new(bad.as_bytes());
            assert!(
                read_next_message(&mut c).is_err(),
                "expected rejection for {:?}",
                bad
            );
        }
    }

    #[test]
    fn accepts_valid_content_length_and_newline_frames() {
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        let framed = format!("Content-Length: {}\r\n\r\n{}", body.len(), body);
        let mut c1 = Cursor::new(framed.as_bytes());
        let (f1, p1) = read_next_message(&mut c1).unwrap().unwrap();
        assert_eq!(f1, TransportFraming::ContentLength);
        assert_eq!(p1, body);

        let nl = format!("{}\n", body);
        let mut c2 = Cursor::new(nl.as_bytes());
        let (f2, p2) = read_next_message(&mut c2).unwrap().unwrap();
        assert_eq!(f2, TransportFraming::Newline);
        assert_eq!(p2, body);
    }

    #[test]
    fn rejects_unsafe_save_plan_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");

        let bad_cases = vec![
            "".to_string(),
            "relative_plan.json".to_string(),
            tmp.path()
                .join("a")
                .join("..")
                .join("plan.json")
                .to_string_lossy()
                .to_string(),
            tmp.path().join("plan.txt").to_string_lossy().to_string(),
            tmp.path()
                .join("keep_list.json")
                .to_string_lossy()
                .to_string(),
            tmp.path()
                .join("package.json")
                .to_string_lossy()
                .to_string(),
            tmp.path()
                .join(".git")
                .join("plan.json")
                .to_string_lossy()
                .to_string(),
            tmp.path()
                .join(".azure")
                .join("plan.json")
                .to_string_lossy()
                .to_string(),
            tmp.path()
                .join(".gcloud")
                .join("plan.json")
                .to_string_lossy()
                .to_string(),
            tmp.path()
                .join(".docker")
                .join("plan.json")
                .to_string_lossy()
                .to_string(),
            tmp.path().join("plan*.json").to_string_lossy().to_string(),
            tmp.path()
                .join("plan.json:stream")
                .to_string_lossy()
                .to_string(),
            format!("{}\\plan.json ", tmp.path().display()),
            format!("{}\\plan.json.", tmp.path().display()),
        ];

        for bad in &bad_cases {
            assert!(
                validate_save_plan_path(bad, Some(&data_dir)).is_err(),
                "expected rejection for '{}'",
                bad
            );
        }

        #[cfg(windows)]
        {
            assert!(
                validate_save_plan_path(r"C:\Windows\System32\evil.json", Some(&data_dir)).is_err()
            );
            assert!(
                validate_save_plan_path(r"C:\PROGRA~1\App\plan.json", Some(&data_dir)).is_err()
            );
            assert!(
                validate_save_plan_path(r"\\server\ADMIN$\Temp\plan.json", Some(&data_dir))
                    .is_err()
            );
            assert!(
                validate_save_plan_path(r"\\server\C$\Temp\plan.json", Some(&data_dir)).is_err()
            );
            assert!(validate_save_plan_path(r"C:\plan.json", Some(&data_dir)).is_err());
            assert!(validate_save_plan_path(r"\\.\pipe\plan.json", Some(&data_dir)).is_err());
        }

        // Existing file must never be overwritten.
        let existing = tmp.path().join("existing.json");
        fs::write(&existing, "{}").unwrap();
        assert!(validate_save_plan_path(&existing.to_string_lossy(), Some(&data_dir)).is_err());
    }

    #[test]
    fn allows_new_json_plan_inside_temp_and_data_dir_without_overwrite() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");

        let plan_in_data = data_dir.join("plans").join("dry_run_1.json");
        let validated =
            validate_save_plan_path(&plan_in_data.to_string_lossy(), Some(&data_dir)).unwrap();
        let plan = build_dry_run_plan(&[], CleanupMode::RecycleBin, false).unwrap();
        write_plan_exclusively(&plan, &validated).unwrap();
        assert!(validated.exists());

        // Second write to the exact same path must be rejected (no overwrite).
        assert!(write_plan_exclusively(&plan, &validated).is_err());
        assert!(validate_save_plan_path(&plan_in_data.to_string_lossy(), Some(&data_dir)).is_err());
    }

    #[test]
    fn initialize_negotiates_supported_protocol_versions() {
        for expected in SUPPORTED_PROTOCOL_VERSIONS {
            let req = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": expected,
                    "capabilities": {},
                    "clientInfo": { "name": "test-client", "version": "1.0" }
                }
            })
            .to_string();
            let raw = handle_mcp_jsonrpc_message(&req, None).expect("initialize response");
            let resp: Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(resp["result"]["protocolVersion"], *expected);
            assert_eq!(resp["result"]["serverInfo"]["name"], SERVER_NAME);
            assert_eq!(resp["result"]["serverInfo"]["version"], SERVER_VERSION);
        }
    }

    #[test]
    fn initialize_falls_back_to_latest_on_unknown_or_missing_version() {
        let cases = [
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "initialize",
                "params": { "protocolVersion": "2099-01-01" }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "initialize",
                "params": {}
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "initialize"
            }),
        ];

        for req in cases {
            let raw =
                handle_mcp_jsonrpc_message(&req.to_string(), None).expect("initialize response");
            let resp: Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(resp["result"]["protocolVersion"], LATEST_PROTOCOL_VERSION);
        }
    }

    #[test]
    fn handles_mixed_case_unc_prefix_in_validation_and_normalization() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");

        assert_eq!(
            normalize_path_key(Path::new(r"\\?\Unc\server\share\proj\target\")),
            r"\\server\share\proj\target"
        );
        assert_eq!(
            normalize_path_key(Path::new(r"\\?\UNC\server\share\proj\target")),
            normalize_path_key(Path::new(r"\\?\unc\server\share\proj\target"))
        );

        let err =
            validate_save_plan_path(r"\\?\Unc\server\share\Windows\plan.json", Some(&data_dir))
                .unwrap_err();
        #[cfg(windows)]
        assert!(
            err.contains("system directory 'windows' is forbidden"),
            "expected system directory rejection for mixed-case UNC, got: {}",
            err
        );
        #[cfg(not(windows))]
        assert!(!err.is_empty());
    }
}
