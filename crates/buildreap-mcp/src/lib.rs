use buildreap_core::{
    default_scan_roots, format_bytes, parse_age_duration, scan, CandidateItem, SafetyClass,
    ScanOptions,
};
use buildreap_engine::{
    build_dry_run_plan, compute_plan_sha256, execute_cleanup_plan, is_path_pinned,
    load_and_verify_plan_file, load_keep_list, save_plan_to_file, validate_path_not_blocked,
    verify_plan_integrity, CleanupMode, CleanupPlan,
};
use serde_json::{json, Map, Value};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

const PROTOCOL_VERSION: &str = "2024-11-05";
const SERVER_NAME: &str = "buildreap";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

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
        "initialize" => jsonrpc_result(
            req_id,
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": SERVER_NAME,
                    "version": SERVER_VERSION
                }
            }),
        ),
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

fn read_next_message<R: BufRead>(
    reader: &mut R,
) -> Result<Option<(TransportFraming, String)>, String> {
    let mut line = String::new();
    loop {
        line.clear();
        let bytes_read = reader
            .read_line(&mut line)
            .map_err(|e| format!("MCP stdin read error: {}", e))?;
        if bytes_read == 0 {
            return Ok(None);
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "content-length:") {
            let content_len: usize = rest
                .trim()
                .parse()
                .map_err(|e| format!("Invalid Content-Length header '{}': {}", rest.trim(), e))?;

            // Consume remaining headers until blank line.
            loop {
                line.clear();
                let header_read = reader
                    .read_line(&mut line)
                    .map_err(|e| format!("MCP header read error: {}", e))?;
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
    let roots = match parse_string_array(args, "paths")? {
        Some(list) if !list.is_empty() => list.into_iter().map(PathBuf::from).collect(),
        _ => default_scan_roots(),
    };

    let older_than_spec = match args.get("older_than") {
        None | Some(Value::Null) => "14d",
        Some(Value::String(s)) => s.as_str(),
        Some(_) => return Err("parameter 'older_than' must be a string (e.g. '14d')".to_string()),
    };
    let min_age_secs = parse_age_duration(older_than_spec)?;

    let include_ai_caches = parse_optional_bool(args, "include_ai_caches", true)?;
    let include_global_caches = parse_optional_bool(args, "include_global_caches", true)?;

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
    let stripped = raw
        .strip_prefix(r"\\?\UNC\")
        .map(|s| format!(r"\\{}", s))
        .or_else(|| raw.strip_prefix(r"\\?\").map(|s| s.to_string()))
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

fn tool_preview_cleanup_plan(args: &Map<String, Value>, data_dir: Option<&Path>) -> Value {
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
        Some(Value::String(s)) if !s.trim().is_empty() => Some(PathBuf::from(s)),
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
        if let Err(e) = save_plan_to_file(&plan, out_path) {
            return tool_text_result(
                format!("Failed to save plan to '{}': {}", out_path.display(), e),
                true,
            );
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
    let recomputed_sha = compute_plan_sha256(&plan.entries, plan.schema_version)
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
        if is_path_pinned(&entry.path, &keep_list) {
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
