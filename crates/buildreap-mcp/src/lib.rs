use std::path::{Path, PathBuf};

pub fn run_mcp_stdio_server(_data_dir: Option<PathBuf>) -> Result<(), String> {
    Err("buildreap-mcp stub".to_string())
}

pub fn handle_mcp_jsonrpc_message(_raw_json: &str, _data_dir: Option<&Path>) -> Option<String> {
    None
}
