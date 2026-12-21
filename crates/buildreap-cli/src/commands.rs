use crate::tui;
use buildreap_core::{
    builtin_rules, default_ai_and_global_cache_roots, default_scan_roots, format_bytes,
    parse_age_duration, query_drive_space, scan, CandidateItem, DriveSpaceInfo, SafetyClass,
    ScanOptions, ScanReport,
};
use buildreap_engine::{
    add_keep_path, build_dry_run_plan, execute_cleanup_plan, load_and_verify_plan_file,
    load_keep_list, portable_data_dir, remove_keep_path, save_plan_to_file, verify_plan_integrity,
    CleanupMode, CleanupPlan, CleanupReceipt,
};
use buildreap_gui::{run_gui, GuiLaunchOptions};
use clap::{Args, Parser, Subcommand};
use serde::Serialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Parser)]
#[command(
    name = "buildreap",
    version,
    about = "Ultra-safe, lightning-fast developer build artifact & AI cache reclaimer",
    long_about = "BuildReap reclaims stale build artifacts, global package caches, and AI model caches with anchor-manifest verification, Active-Project Shield, NTFS hardlink deduplication, and SHA-256 dry-run plans."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Scan workspaces, global caches, and AI model caches for reclaimable bloat
    Scan(ScanArgs),
    /// Preview or execute safe cleanup of stale developer artifacts
    Clean(CleanArgs),
    /// Manage the portable keep-list protecting pinned projects and paths
    Keep(KeepArgs),
    /// Print diagnostics, drives, AI cache roots, keep-list health, and MCP setup snippet
    Doctor(DoctorArgs),
    /// Launch the native GPU desktop dashboard
    Gui(GuiArgs),
    /// Launch the interactive terminal UI (or render an ANSI snapshot)
    Tui(TuiArgs),
    /// Run the zero-config JSON-RPC 2.0 MCP server over stdio
    Mcp,
}

#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Paths to scan (defaults to detected developer workspace roots)
    pub paths: Vec<PathBuf>,
    /// Minimum age threshold for SafeStale classification (e.g. 7d, 14d, 30d, 24h)
    #[arg(long, default_value = "14d")]
    pub older_than: String,
    /// Include AI model and cache bloat (HuggingFace, Ollama, LM Studio, PyTorch)
    #[arg(long, default_value_t = true, action = clap::ArgAction::SetTrue)]
    pub include_ai_caches: bool,
    /// Disable AI model and cache detection
    #[arg(long, conflicts_with = "include_ai_caches")]
    pub no_ai_caches: bool,
    /// Exclude global package manager caches (cargo, npm, pnpm, pip, uv, etc.)
    #[arg(long)]
    pub no_global_caches: bool,
    /// Emit JSON report
    #[arg(long, conflicts_with = "csv")]
    pub json: bool,
    /// Emit RFC-4180 CSV report
    #[arg(long, conflicts_with = "json")]
    pub csv: bool,
}

#[derive(Debug, Args)]
pub struct CleanArgs {
    /// Paths to scan (defaults to detected developer workspace roots)
    pub paths: Vec<PathBuf>,
    /// Minimum age threshold for SafeStale classification (e.g. 7d, 14d, 30d, 24h)
    #[arg(long, default_value = "14d")]
    pub older_than: String,
    /// Include AI model and cache bloat
    #[arg(long, default_value_t = true, action = clap::ArgAction::SetTrue)]
    pub include_ai_caches: bool,
    /// Disable AI model and cache detection
    #[arg(long, conflicts_with = "include_ai_caches")]
    pub no_ai_caches: bool,
    /// Exclude global package manager caches
    #[arg(long)]
    pub no_global_caches: bool,
    /// Preview cleanup plan and SHA-256 hash without deleting anything
    #[arg(long)]
    pub dry_run: bool,
    /// Move cleaned artifacts to the Recycle Bin (default)
    #[arg(long, conflicts_with = "purge")]
    pub recycle: bool,
    /// Fast parallel handle-verified permanent purge
    #[arg(long, conflicts_with = "recycle")]
    pub purge: bool,
    /// Execute a previously generated SHA-256 plan manifest file
    #[arg(long, value_name = "FILE")]
    pub plan: Option<PathBuf>,
    /// Save the generated dry-run plan manifest to a JSON file
    #[arg(long, value_name = "FILE")]
    pub out_plan: Option<PathBuf>,
    /// Allow ReviewFirst items in addition to SafeStale items
    #[arg(long)]
    pub allow_review: bool,
    /// Confirm destructive cleanup execution without interactive prompting
    #[arg(long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct KeepArgs {
    #[command(subcommand)]
    pub action: KeepAction,
}

#[derive(Debug, Subcommand)]
pub enum KeepAction {
    /// Pin a project or artifact path so BuildReap never cleans it
    Add {
        /// Path to protect
        path: PathBuf,
        /// Optional human-readable note
        #[arg(long)]
        note: Option<String>,
    },
    /// Remove a path from the portable keep-list
    Remove {
        /// Path to unpin
        path: PathBuf,
    },
    /// List all pinned paths in keep_list.json
    List {
        /// Emit JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Emit JSON diagnostics
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct GuiArgs {
    /// Initial scan roots to load in the dashboard
    pub paths: Vec<PathBuf>,
    /// Launch directly in Arabic RTL UI mode
    #[arg(long)]
    pub arabic: bool,
    /// Run deterministic screenshot tour and save PNGs to directory
    #[arg(long, value_name = "DIR")]
    pub screenshot_tour: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct TuiArgs {
    /// Paths to scan (defaults to detected developer workspace roots)
    pub paths: Vec<PathBuf>,
    /// Minimum age threshold for SafeStale classification
    #[arg(long, default_value = "14d")]
    pub older_than: String,
    /// Include AI model and cache bloat
    #[arg(long, default_value_t = true, action = clap::ArgAction::SetTrue)]
    pub include_ai_caches: bool,
    /// Disable AI model and cache detection
    #[arg(long, conflicts_with = "include_ai_caches")]
    pub no_ai_caches: bool,
    /// Exclude global package manager caches
    #[arg(long)]
    pub no_global_caches: bool,
    /// Render a single frame via TestBackend to a UTF-8+ANSI snapshot file and exit
    #[arg(long, value_name = "FILE")]
    pub render_ansi_snapshot: Option<PathBuf>,
}

pub fn run_cli(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Scan(args) => cmd_scan(args),
        Commands::Clean(args) => cmd_clean(args),
        Commands::Keep(args) => cmd_keep(args),
        Commands::Doctor(args) => cmd_doctor(args),
        Commands::Gui(args) => run_gui(GuiLaunchOptions {
            initial_roots: args.paths,
            initial_lang_arabic: args.arabic,
            screenshot_tour_dir: args.screenshot_tour,
        }),
        Commands::Tui(args) => cmd_tui(args),
        Commands::Mcp => buildreap_mcp::run_mcp_stdio_server(Some(portable_data_dir())),
    }
}

pub fn build_scan_options(
    paths: &[PathBuf],
    older_than: &str,
    include_ai_caches: bool,
    include_global_caches: bool,
    data_dir: &Path,
) -> Result<ScanOptions, String> {
    let min_age_secs = parse_age_duration(older_than)?;
    let roots = if paths.is_empty() {
        default_scan_roots()
    } else {
        paths.to_vec()
    };
    let keep_list = load_keep_list(Some(data_dir));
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

fn cmd_scan(args: ScanArgs) -> Result<(), String> {
    let data_dir = portable_data_dir();
    let include_ai = !args.no_ai_caches && args.include_ai_caches;
    let opts = build_scan_options(
        &args.paths,
        &args.older_than,
        include_ai,
        !args.no_global_caches,
        &data_dir,
    )?;

    let report = scan(&opts);
    if args.json {
        let out = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("failed to serialize JSON report: {}", e))?;
        println!("{}", out);
    } else if args.csv {
        print_scan_csv(&report);
    } else {
        print_scan_table(&report);
    }
    Ok(())
}

fn print_scan_csv(report: &ScanReport) {
    println!(
        "safety,category,ecosystem,label,age_days,logical_bytes,physical_bytes,reclaimable_bytes,shared_hardlink_bytes,file_count,hardlinked_files,rule_id,anchor_proof,rebuild_command,path"
    );
    for item in &report.items {
        println!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
            csv_escape(&format!("{:?}", item.safety)),
            csv_escape(&format!("{:?}", item.category)),
            csv_escape(&item.ecosystem),
            csv_escape(&item.label),
            item.age_days,
            item.logical_bytes,
            item.physical_bytes,
            item.reclaimable_bytes,
            item.shared_hardlink_bytes,
            item.file_count,
            item.hardlinked_files,
            csv_escape(&item.rule_id),
            csv_escape(&item.anchor_proof),
            csv_escape(&item.rebuild_command),
            csv_escape(&item.path.to_string_lossy()),
        );
    }
}

fn csv_escape(field: &str) -> String {
    if field.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

fn print_scan_table(report: &ScanReport) {
    println!(
        "BuildReap v{} — Scan Report ({} ms, {} dirs visited)",
        env!("CARGO_PKG_VERSION"),
        report.duration_ms,
        report.dirs_visited
    );
    if !report.scanned_roots.is_empty() {
        let roots: Vec<String> = report
            .scanned_roots
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        println!("Roots: {}", roots.join(", "));
    }
    println!(
        "Found {} items | Logical: {} | Physical: {} | Reclaimable: {} | SafeStale: {}",
        report.items.len(),
        format_bytes(report.total_logical_bytes),
        format_bytes(report.total_physical_bytes),
        format_bytes(report.total_reclaimable_bytes),
        format_bytes(report.safe_stale_reclaimable_bytes),
    );
    println!("{}", "-".repeat(108));
    println!(
        "{:<10} {:<14} {:>6} {:>12} {:>12}  PATH",
        "SAFETY", "ECOSYSTEM", "AGE", "PHYSICAL", "RECLAIM"
    );
    println!("{}", "-".repeat(108));

    for item in &report.items {
        let safety = safety_label(item.safety);
        let age = format!("{}d", item.age_days);
        let dedup = if item.shared_hardlink_bytes > 0 {
            format!(" (shared {})", format_bytes(item.shared_hardlink_bytes))
        } else {
            String::new()
        };
        println!(
            "{:<10} {:<14} {:>6} {:>12} {:>12}  {}{}",
            safety,
            truncate(&item.ecosystem, 14),
            age,
            format_bytes(item.physical_bytes),
            format_bytes(item.reclaimable_bytes),
            item.path.display(),
            dedup
        );
    }

    if report.items.is_empty() {
        println!("(no matching developer artifacts found)");
    }

    for warn in &report.warnings {
        eprintln!("warning: {}", warn);
    }
}

fn cmd_clean(args: CleanArgs) -> Result<(), String> {
    let data_dir = portable_data_dir();
    let mode_override = if args.purge {
        Some(CleanupMode::FastPurge)
    } else if args.recycle {
        Some(CleanupMode::RecycleBin)
    } else {
        None
    };

    // Path 1: execute (or preview) an explicit pre-verified SHA-256 plan file.
    if let Some(ref plan_path) = args.plan {
        let plan = load_and_verify_plan_file(plan_path).map_err(|e| {
            format!(
                "failed to load/verify plan '{}': {}",
                plan_path.display(),
                e
            )
        })?;
        let mode = mode_override.unwrap_or(plan.mode_hint);
        verify_plan_integrity(&plan, !args.allow_review, Some(&data_dir))
            .map_err(|e| format!("plan integrity check failed: {}", e))?;

        if args.dry_run {
            print_plan_summary(&plan, mode);
            println!("Dry-run only (--dry-run specified). No files were deleted.");
            return Ok(());
        }

        print_plan_summary(&plan, mode);
        let receipt = execute_with_output(&plan, mode, !args.allow_review, &data_dir)?;
        print_receipt_summary(&receipt);
        return Ok(());
    }

    // Path 2: scan and construct a deterministic SHA-256 cleanup plan.
    let mode = mode_override.unwrap_or(CleanupMode::RecycleBin);
    let include_ai = !args.no_ai_caches && args.include_ai_caches;
    let opts = build_scan_options(
        &args.paths,
        &args.older_than,
        include_ai,
        !args.no_global_caches,
        &data_dir,
    )?;

    let report = scan(&opts);
    let eligible: Vec<CandidateItem> = report
        .items
        .into_iter()
        .filter(|item| match item.safety {
            SafetyClass::SafeStale => !item.is_reparse_root,
            SafetyClass::ReviewFirst => args.allow_review && !item.is_reparse_root,
            SafetyClass::PinnedKeep | SafetyClass::LockedActive => false,
        })
        .collect();

    let plan = build_dry_run_plan(&eligible, mode, args.allow_review)
        .map_err(|e| format!("failed to build cleanup plan: {}", e))?;

    if let Some(ref out_path) = args.out_plan {
        save_plan_to_file(&plan, out_path)
            .map_err(|e| format!("failed to save plan to '{}': {}", out_path.display(), e))?;
        println!("Saved plan manifest to: {}", out_path.display());
    }

    print_plan_summary(&plan, mode);

    if args.dry_run || !args.yes {
        if plan.entries.is_empty() {
            println!("Nothing eligible to reclaim.");
        } else if args.dry_run {
            println!("Dry-run complete. No files were deleted.");
        } else {
            println!("Safety stop: destructive cleanup refused without --yes or --plan <FILE>.");
            println!(
                "To execute this exact plan safely, save with --out-plan <FILE> and run: buildreap clean --plan <FILE>"
            );
            println!("Or re-run with --yes to confirm deletion.");
        }
        return Ok(());
    }

    if plan.entries.is_empty() {
        println!("Nothing eligible to reclaim.");
        return Ok(());
    }

    let receipt = execute_with_output(&plan, mode, !args.allow_review, &data_dir)?;
    print_receipt_summary(&receipt);
    Ok(())
}

fn execute_with_output(
    plan: &CleanupPlan,
    mode: CleanupMode,
    require_safe_stale_only: bool,
    data_dir: &Path,
) -> Result<CleanupReceipt, String> {
    let progress = |idx: usize, total: usize, path: &Path| {
        eprintln!("[{}/{}] Processing {}", idx + 1, total, path.display());
    };
    execute_cleanup_plan(
        plan,
        mode,
        require_safe_stale_only,
        Some(data_dir),
        Some(&progress),
    )
    .map_err(|e| format!("cleanup execution failed: {}", e))
}

fn print_plan_summary(plan: &CleanupPlan, mode: CleanupMode) {
    println!("Cleanup Plan Summary");
    println!("  Mode:          {}", mode_label(mode));
    println!("  Entries:       {}", plan.entries.len());
    println!(
        "  Expected:      {}",
        format_bytes(plan.total_expected_reclaimable_bytes)
    );
    println!("  Plan SHA-256:  {}", plan.plan_sha256);
    if !plan.entries.is_empty() {
        println!("{}", "-".repeat(96));
        for entry in &plan.entries {
            println!(
                "  [{:<9}] {:>11}  {}  (rebuild: {})",
                safety_label(entry.safety),
                format_bytes(entry.expected_reclaimable_bytes),
                entry.path.display(),
                entry.rebuild_command
            );
        }
        println!("{}", "-".repeat(96));
    }
}

fn print_receipt_summary(receipt: &CleanupReceipt) {
    println!("Cleanup Receipt");
    println!("  Receipt ID:    {}", receipt.receipt_id);
    println!("  Mode:          {}", mode_label(receipt.mode));
    println!("  Plan SHA-256:  {}", receipt.plan_sha256);
    println!(
        "  Result:        {} succeeded, {} failed",
        receipt.succeeded_count, receipt.failed_count
    );
    println!(
        "  Expected:      {}",
        format_bytes(receipt.expected_reclaimable_bytes)
    );
    println!(
        "  Free Δ (disk): {}",
        format_signed_bytes(receipt.actual_drive_free_delta_bytes)
    );
    println!("  Duration:      {} ms", receipt.duration_ms);
    if let Some(ref p) = receipt.json_receipt_path {
        println!("  JSON receipt:  {}", p.display());
    }
    if let Some(ref p) = receipt.markdown_receipt_path {
        println!("  MD receipt:    {}", p.display());
    }
}

fn cmd_keep(args: KeepArgs) -> Result<(), String> {
    let data_dir = portable_data_dir();
    match args.action {
        KeepAction::Add { path, note } => {
            let list = add_keep_path(&path, note, Some(&data_dir))
                .map_err(|e| format!("failed to pin '{}': {}", path.display(), e))?;
            println!(
                "Pinned '{}' (keep_list.json now has {} entries).",
                path.display(),
                list.entries.len()
            );
            if let Some(w) = list.warning {
                eprintln!("warning: {}", w);
            }
        }
        KeepAction::Remove { path } => {
            let list = remove_keep_path(&path, Some(&data_dir))
                .map_err(|e| format!("failed to unpin '{}': {}", path.display(), e))?;
            println!(
                "Removed '{}' (keep_list.json now has {} entries).",
                path.display(),
                list.entries.len()
            );
            if let Some(w) = list.warning {
                eprintln!("warning: {}", w);
            }
        }
        KeepAction::List { json } => {
            let list = load_keep_list(Some(&data_dir));
            if json {
                let out = serde_json::to_string_pretty(&list)
                    .map_err(|e| format!("failed to serialize keep_list: {}", e))?;
                println!("{}", out);
            } else {
                println!(
                    "Keep-List ({} entries, data dir: {})",
                    list.entries.len(),
                    data_dir.display()
                );
                if let Some(w) = list.warning {
                    eprintln!("warning: {}", w);
                }
                for entry in &list.entries {
                    let note = entry
                        .note
                        .as_deref()
                        .map(|n| format!(" — {}", n))
                        .unwrap_or_default();
                    println!(
                        "  {} (added {}){}",
                        entry.path.display(),
                        entry.added_at_utc,
                        note
                    );
                }
            }
        }
    }
    Ok(())
}

#[derive(Debug, Serialize)]
struct CacheRootStatus {
    path: PathBuf,
    exists: bool,
}

#[derive(Debug, Serialize)]
struct DoctorReport {
    version: String,
    os: String,
    arch: String,
    portable_data_dir: PathBuf,
    keep_list_entries: usize,
    keep_list_warning: Option<String>,
    builtin_rule_count: usize,
    default_scan_roots: Vec<PathBuf>,
    drives: Vec<DriveSpaceInfo>,
    ai_and_global_cache_roots: Vec<CacheRootStatus>,
    mcp_setup_snippet: String,
}

fn cmd_doctor(args: DoctorArgs) -> Result<(), String> {
    let data_dir = portable_data_dir();
    let keep_list = load_keep_list(Some(&data_dir));
    let rules = builtin_rules();
    let scan_roots = default_scan_roots();
    let drives = discover_drives();
    let cache_roots: Vec<CacheRootStatus> = default_ai_and_global_cache_roots()
        .into_iter()
        .map(|p| {
            let exists = p.exists();
            CacheRootStatus { path: p, exists }
        })
        .collect();

    let exe_cmd = std::env::current_exe()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| "buildreap".to_string());
    let mcp_snippet = format!(
        "{{\"mcpServers\":{{\"buildreap\":{{\"command\":{},\"args\":[\"mcp\"]}}}}}}",
        serde_json::to_string(&exe_cmd).unwrap_or_else(|_| "\"buildreap\"".to_string())
    );

    let report = DoctorReport {
        version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        portable_data_dir: data_dir,
        keep_list_entries: keep_list.entries.len(),
        keep_list_warning: keep_list.warning,
        builtin_rule_count: rules.len(),
        default_scan_roots: scan_roots,
        drives,
        ai_and_global_cache_roots: cache_roots,
        mcp_setup_snippet: mcp_snippet,
    };

    if args.json {
        let out = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("failed to serialize doctor report: {}", e))?;
        println!("{}", out);
        return Ok(());
    }

    println!("BuildReap v{} Doctor", report.version);
    println!("  Platform:          {}/{}", report.os, report.arch);
    println!(
        "  Portable data/:    {}",
        report.portable_data_dir.display()
    );
    println!(
        "  keep_list.json:    {} pinned entries{}",
        report.keep_list_entries,
        report
            .keep_list_warning
            .as_deref()
            .map(|w| format!(" [WARNING: {}]", w))
            .unwrap_or_default()
    );
    println!("  Builtin rules:     {}", report.builtin_rule_count);

    println!("\nDrives:");
    if report.drives.is_empty() {
        println!("  (none detected)");
    } else {
        for d in &report.drives {
            println!(
                "  {}  free {} / total {}",
                d.root.display(),
                format_bytes(d.free_bytes),
                format_bytes(d.total_bytes)
            );
        }
    }

    println!("\nDefault Scan Roots:");
    if report.default_scan_roots.is_empty() {
        println!("  (none detected)");
    } else {
        for r in &report.default_scan_roots {
            println!("  {}", r.display());
        }
    }

    println!("\nAI & Global Cache Roots:");
    if report.ai_and_global_cache_roots.is_empty() {
        println!("  (none detected)");
    } else {
        for c in &report.ai_and_global_cache_roots {
            let tag = if c.exists { "found" } else { "absent" };
            println!("  [{:<6}] {}", tag, c.path.display());
        }
    }

    println!("\nMCP 1-Line Setup Snippet:");
    println!("  {}", report.mcp_setup_snippet);
    Ok(())
}

fn cmd_tui(args: TuiArgs) -> Result<(), String> {
    let data_dir = portable_data_dir();
    let include_ai = !args.no_ai_caches && args.include_ai_caches;
    let opts = build_scan_options(
        &args.paths,
        &args.older_than,
        include_ai,
        !args.no_global_caches,
        &data_dir,
    )?;

    tui::run_tui(opts, data_dir, args.render_ansi_snapshot)
}

fn discover_drives() -> Vec<DriveSpaceInfo> {
    let mut drives = Vec::new();
    #[cfg(windows)]
    {
        for letter in b'A'..=b'Z' {
            let root = PathBuf::from(format!("{}:\\", letter as char));
            if let Some(info) = query_drive_space(&root) {
                drives.push(info);
            }
        }
    }
    #[cfg(not(windows))]
    {
        let root = PathBuf::from("/");
        if let Some(info) = query_drive_space(&root) {
            drives.push(info);
        }
    }
    drives
}

fn safety_label(safety: SafetyClass) -> &'static str {
    match safety {
        SafetyClass::SafeStale => "SAFE",
        SafetyClass::ReviewFirst => "REVIEW",
        SafetyClass::PinnedKeep => "PINNED",
        SafetyClass::LockedActive => "LOCKED",
    }
}

fn mode_label(mode: CleanupMode) -> &'static str {
    match mode {
        CleanupMode::RecycleBin => "RECYCLE BIN",
        CleanupMode::FastPurge => "FAST PURGE",
    }
}

fn format_signed_bytes(bytes: i64) -> String {
    if bytes >= 0 {
        format!("+{}", format_bytes(bytes as u64))
    } else {
        format!("-{}", format_bytes(bytes.unsigned_abs()))
    }
}

fn truncate(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else if max_chars <= 1 {
        "…".to_string()
    } else {
        let mut out: String = s.chars().take(max_chars - 1).collect();
        out.push('…');
        out
    }
}
