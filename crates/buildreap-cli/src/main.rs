fn main() {
    let _ = buildreap_gui::GuiLaunchOptions::default();
    let _ = buildreap_core::format_bytes(0);
    let _ = buildreap_engine::portable_data_dir();
    let _ = buildreap_mcp::handle_mcp_jsonrpc_message("{}", None);
}
