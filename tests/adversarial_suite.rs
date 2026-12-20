#[test]
fn scaffold_placeholder_compiles() {
    let opts = buildreap_core::ScanOptions::default();
    let report = buildreap_core::scan(&opts);
    assert_eq!(report.dirs_visited, 0);
}
