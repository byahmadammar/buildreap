use crate::html_report;
use crate::tui;
use buildreap_core::{
    builtin_rules, default_ai_and_global_cache_roots, default_ai_cache_roots,
    default_global_cache_roots, default_scan_roots, format_bytes, parse_age_duration,
    query_drive_space, sanitize_for_display, sanitize_path_for_display, sanitize_rebuild_command,
    scan, CandidateItem, DriveSpaceInfo, SafetyClass, ScanOptions, ScanReport,
};
use buildreap_engine::{
    add_keep_path, build_dry_run_plan, canonical_display_path, execute_cleanup_plan,
    load_and_verify_plan_file, load_keep_list, portable_data_dir, remove_keep_path,
    save_plan_to_file, verify_plan_integrity, CleanupMode, CleanupPlan, CleanupReceipt,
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
    /// Write a self-contained shareable HTML disk-bloat report to FILE
    #[arg(long, value_name = "FILE")]
    pub html: Option<PathBuf>,
    /// Mask user home directory prefixes in generated reports (HTML, JSON, CSV, and table) for safe sharing
    #[arg(long)]
    pub redact_paths: bool,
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
    /// Mask user home directory prefixes in doctor output for safe bug-report sharing
    #[arg(long)]
    pub redact_paths: bool,
}

#[derive(Debug, Args)]
pub struct GuiArgs {
    /// Initial scan roots to load in the dashboard
    pub paths: Vec<PathBuf>,
    /// Launch directly in Arabic RTL UI mode
    #[arg(long)]
    pub arabic: bool,
    /// Launch directly in Aegis Graphite Dark mode (defaults to Windows 11 Light)
    #[arg(long)]
    pub dark: bool,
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
            initial_dark_mode: args.dark,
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
        let mut defaults = default_scan_roots();
        if include_ai_caches {
            defaults.extend(default_ai_cache_roots());
        }
        if include_global_caches {
            defaults.extend(default_global_cache_roots());
        }
        defaults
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

fn current_home_dir() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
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

    let raw_report = scan(&opts);
    let home_dir = current_home_dir();
    let report = if args.redact_paths {
        buildreap_core::redact::redact_scan_report(&raw_report, home_dir.as_deref())
    } else {
        raw_report
    };
    if let Some(ref html_path) = args.html {
        html_report::write_html_report(&report, html_path, args.redact_paths)?;
        if args.json || args.csv {
            eprintln!("HTML report written to: {}", html_path.display());
        }
    }
    if args.json {
        let out = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("failed to serialize JSON report: {}", e))?;
        println!("{}", out);
    } else if args.csv {
        print_scan_csv(&report);
    } else {
        print_scan_table(&report);
        if let Some(ref html_path) = args.html {
            println!("\nHTML report written to: {}", html_path.display());
        }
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
    let clean = sanitize_for_display(field);
    let trimmed_start = clean.trim_start_matches([' ', '\t']);
    let formula_risk = trimmed_start
        .chars()
        .next()
        .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '|' | '\t' | '\r'));
    let neutralized = if formula_risk {
        format!("'{}", clean)
    } else {
        clean
    };
    if neutralized.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", neutralized.replace('"', "\"\""))
    } else {
        neutralized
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
            .map(|p| sanitize_path_for_display(p))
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
        let eco_clean = sanitize_for_display(&item.ecosystem);
        let path_clean = sanitize_path_for_display(&item.path);
        println!(
            "{:<10} {:<14} {:>6} {:>12} {:>12}  {}{}",
            safety,
            truncate(&eco_clean, 14),
            age,
            format_bytes(item.physical_bytes),
            format_bytes(item.reclaimable_bytes),
            path_clean,
            dedup
        );
    }

    if report.items.is_empty() {
        println!("(no matching developer artifacts found)");
    } else {
        let wins = format_biggest_wins(report, 5);
        if !wins.is_empty() {
            println!("\nBiggest Wins (Physical Reclaimable):");
            for line in wins {
                println!("{}", line);
            }
        }
    }

    for warn in &report.warnings {
        eprintln!("warning: {}", sanitize_for_display(warn));
    }
}

fn format_biggest_wins(report: &ScanReport, limit: usize) -> Vec<String> {
    let mut ranked: Vec<&CandidateItem> = report
        .items
        .iter()
        .filter(|item| item.reclaimable_bytes > 0)
        .collect();
    ranked.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| b.physical_bytes.cmp(&a.physical_bytes))
            .then_with(|| a.path.cmp(&b.path))
    });
    ranked
        .into_iter()
        .take(limit)
        .enumerate()
        .map(|(idx, item)| {
            let eco_clean = sanitize_for_display(&item.ecosystem);
            let path_clean = sanitize_path_for_display(&item.path);
            format!(
                "  #{:<2} [{:<6}] {:>12}  {:<14}  {}",
                idx + 1,
                safety_label(item.safety),
                format_bytes(item.reclaimable_bytes),
                truncate(&eco_clean, 14),
                path_clean,
            )
        })
        .collect()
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
        if let Some(requested) = mode_override {
            if requested != plan.mode_hint {
                return Err(format!(
                    "cleanup mode mismatch: plan '{}' was signed for {:?} and cannot be executed as {:?} (mode escalation is forbidden; generate a fresh dry-run plan for {:?})",
                    plan_path.display(),
                    plan.mode_hint,
                    requested,
                    requested
                ));
            }
        }
        let mode = plan.mode_hint;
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
    let keep_check = load_keep_list(Some(&data_dir));
    if let Some(ref warn) = keep_check.warning {
        return Err(format!(
            "refusing cleanup while keep_list.json is unreadable or corrupt: {}",
            warn
        ));
    }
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
        eprintln!(
            "[{}/{}] Processing {}",
            idx,
            total,
            sanitize_path_for_display(path)
        );
    };
    execute_cleanup_plan(
        plan,
        mode,
        require_safe_stale_only,
        Some(data_dir),
        Some(&progress),
    )
    .map_err(|e| {
        format!(
            "cleanup execution failed: {}",
            sanitize_for_display(&e.to_string())
        )
    })
}

fn print_plan_summary(plan: &CleanupPlan, mode: CleanupMode) {
    println!("Cleanup Plan Summary");
    println!("  Mode:          {}", mode_label(mode));
    println!("  Entries:       {}", plan.entries.len());
    println!(
        "  Expected:      {}",
        format_bytes(plan.total_expected_reclaimable_bytes)
    );
    println!(
        "  Plan SHA-256:  {}",
        sanitize_for_display(&plan.plan_sha256)
    );
    if !plan.entries.is_empty() {
        println!("{}", "-".repeat(96));
        for entry in &plan.entries {
            let canon_disp = canonical_display_path(&entry.path);
            let rebuild_disp = sanitize_rebuild_command(&entry.rebuild_command);
            println!(
                "  [{:<9}] {:>11}  {}  (rebuild: {})",
                safety_label(entry.safety),
                format_bytes(entry.expected_reclaimable_bytes),
                canon_disp,
                rebuild_disp
            );
        }
        println!("{}", "-".repeat(96));
    }
}

fn print_receipt_summary(receipt: &CleanupReceipt) {
    println!("Cleanup Receipt");
    println!(
        "  Receipt ID:    {}",
        sanitize_for_display(&receipt.receipt_id)
    );
    println!("  Mode:          {}", mode_label(receipt.mode));
    println!(
        "  Plan SHA-256:  {}",
        sanitize_for_display(&receipt.plan_sha256)
    );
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
        println!("  JSON receipt:  {}", sanitize_path_for_display(p));
    }
    if let Some(ref p) = receipt.markdown_receipt_path {
        println!("  MD receipt:    {}", sanitize_path_for_display(p));
    }
    if let Some(tip) = format_recycle_bin_restore_tip(receipt) {
        println!("\n{}", tip);
    }
}

fn format_recycle_bin_restore_tip(receipt: &CleanupReceipt) -> Option<String> {
    if receipt.mode != CleanupMode::RecycleBin || receipt.succeeded_count == 0 {
        return None;
    }
    let receipt_ref = receipt
        .markdown_receipt_path
        .as_ref()
        .or(receipt.json_receipt_path.as_ref())
        .map(|p| sanitize_path_for_display(p))
        .unwrap_or_else(|| sanitize_for_display(&receipt.receipt_id));
    Some(format!(
        "Recycle Bin Restore Tip: {} item(s) were moved to the Windows Recycle Bin and can be restored from Explorer.\n  See docs/RECYCLE_BIN_RESTORE.md for step-by-step recovery | Receipt: {}",
        receipt.succeeded_count, receipt_ref
    ))
}

fn cmd_keep(args: KeepArgs) -> Result<(), String> {
    let data_dir = portable_data_dir();
    match args.action {
        KeepAction::Add { path, note } => {
            let safe_path = sanitize_path_for_display(&path);
            let list = add_keep_path(&path, note, Some(&data_dir)).map_err(|e| {
                format!(
                    "failed to pin '{}': {}",
                    safe_path,
                    sanitize_for_display(&e.to_string())
                )
            })?;
            println!(
                "Pinned '{}' (keep_list.json now has {} entries).",
                safe_path,
                list.entries.len()
            );
            if let Some(w) = list.warning {
                eprintln!("warning: {}", sanitize_for_display(&w));
            }
        }
        KeepAction::Remove { path } => {
            let safe_path = sanitize_path_for_display(&path);
            let list = remove_keep_path(&path, Some(&data_dir)).map_err(|e| {
                format!(
                    "failed to unpin '{}': {}",
                    safe_path,
                    sanitize_for_display(&e.to_string())
                )
            })?;
            println!(
                "Removed '{}' (keep_list.json now has {} entries).",
                safe_path,
                list.entries.len()
            );
            if let Some(w) = list.warning {
                eprintln!("warning: {}", sanitize_for_display(&w));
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
                    sanitize_path_for_display(&data_dir)
                );
                if let Some(w) = list.warning {
                    eprintln!("warning: {}", sanitize_for_display(&w));
                }
                for entry in &list.entries {
                    let note = entry
                        .note
                        .as_deref()
                        .map(|n| format!(" — {}", sanitize_for_display(n)))
                        .unwrap_or_default();
                    println!(
                        "  {} (added {}){}",
                        sanitize_path_for_display(&entry.path),
                        sanitize_for_display(&entry.added_at_utc),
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

    let mut report = DoctorReport {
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

    if args.redact_paths {
        let home_dir = current_home_dir();
        let home_ref = home_dir.as_deref();
        report.portable_data_dir = PathBuf::from(buildreap_core::redact::redact_path_str(
            &report.portable_data_dir.to_string_lossy(),
            home_ref,
        ));
        report.keep_list_warning = report
            .keep_list_warning
            .as_deref()
            .map(|w| buildreap_core::redact::redact_text_for_sharing(w, home_ref));
        report.default_scan_roots = report
            .default_scan_roots
            .iter()
            .map(|p| {
                PathBuf::from(buildreap_core::redact::redact_path_str(
                    &p.to_string_lossy(),
                    home_ref,
                ))
            })
            .collect();
        for root in &mut report.ai_and_global_cache_roots {
            root.path = PathBuf::from(buildreap_core::redact::redact_path_str(
                &root.path.to_string_lossy(),
                home_ref,
            ));
        }
        report.mcp_setup_snippet =
            buildreap_core::redact::redact_text_for_sharing(&report.mcp_setup_snippet, home_ref);
    }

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
        sanitize_path_for_display(&report.portable_data_dir)
    );
    println!(
        "  keep_list.json:    {} pinned entries{}",
        report.keep_list_entries,
        report
            .keep_list_warning
            .as_deref()
            .map(|w| format!(" [WARNING: {}]", sanitize_for_display(w)))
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
                sanitize_path_for_display(&d.root),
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
            println!("  {}", sanitize_path_for_display(r));
        }
    }

    println!("\nAI & Global Cache Roots:");
    if report.ai_and_global_cache_roots.is_empty() {
        println!("  (none detected)");
    } else {
        for c in &report.ai_and_global_cache_roots {
            let tag = if c.exists { "found" } else { "absent" };
            println!("  [{:<6}] {}", tag, sanitize_path_for_display(&c.path));
        }
    }

    println!("\nMCP 1-Line Setup Snippet:");
    println!("  {}", sanitize_for_display(&report.mcp_setup_snippet));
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

#[cfg(test)]
mod tests {
    use super::*;
    use buildreap_core::ArtifactCategory;

    fn sample_candidate(path: &str, eco: &str, safety: SafetyClass, reclaim: u64) -> CandidateItem {
        CandidateItem {
            id: path.to_string(),
            path: PathBuf::from(path),
            project_root: None,
            anchor_proof: "Cargo.toml".to_string(),
            rule_id: "rust-cargo-target".to_string(),
            ecosystem: eco.to_string(),
            label: "target".to_string(),
            category: ArtifactCategory::ProjectArtifact,
            safety,
            safety_reason: "stale".to_string(),
            rebuild_command: "cargo build".to_string(),
            logical_bytes: reclaim,
            physical_bytes: reclaim,
            reclaimable_bytes: reclaim,
            shared_hardlink_bytes: 0,
            file_count: 4,
            hardlinked_files: 0,
            last_active_epoch_secs: 0,
            age_days: 30,
            active_lock_detail: None,
            is_reparse_root: false,
        }
    }

    #[test]
    fn biggest_wins_sorts_by_reclaimable_bytes_descending_and_caps_at_five() {
        let report = ScanReport {
            scanned_roots: vec![],
            started_at_utc: "2026-12-24T00:00:00Z".to_string(),
            duration_ms: 10,
            dirs_visited: 50,
            total_logical_bytes: 0,
            total_physical_bytes: 0,
            total_reclaimable_bytes: 0,
            safe_stale_reclaimable_bytes: 0,
            items: vec![
                sample_candidate(r"C:\dev\small\target", "Rust", SafetyClass::SafeStale, 1024),
                sample_candidate(
                    r"C:\dev\huge\target",
                    "Rust",
                    SafetyClass::SafeStale,
                    50 * 1024 * 1024,
                ),
                sample_candidate(
                    r"C:\dev\zero\node_modules",
                    "Node.js",
                    SafetyClass::SafeStale,
                    0,
                ),
                sample_candidate(
                    r"C:\dev\mid\node_modules",
                    "Node.js",
                    SafetyClass::ReviewFirst,
                    10 * 1024 * 1024,
                ),
                sample_candidate(
                    r"C:\dev\p4\target",
                    "Rust",
                    SafetyClass::SafeStale,
                    4 * 1024 * 1024,
                ),
                sample_candidate(
                    r"C:\dev\p5\target",
                    "Rust",
                    SafetyClass::SafeStale,
                    3 * 1024 * 1024,
                ),
                sample_candidate(
                    r"C:\dev\p6\target",
                    "Rust",
                    SafetyClass::SafeStale,
                    2 * 1024 * 1024,
                ),
            ],
            warnings: vec![],
        };

        let lines = format_biggest_wins(&report, 5);
        assert_eq!(lines.len(), 5);
        assert!(lines[0].contains("#1") && lines[0].contains(r"C:\dev\huge\target"));
        assert!(lines[1].contains("#2") && lines[1].contains(r"C:\dev\mid\node_modules"));
        assert!(lines[4].contains("#5") && lines[4].contains(r"C:\dev\p6\target"));
        assert!(!lines.iter().any(|l| l.contains(r"C:\dev\zero")));
        assert!(!lines.iter().any(|l| l.contains(r"C:\dev\small")));
    }

    #[test]
    fn recycle_bin_restore_tip_only_emits_for_successful_recycle_bin_runs() {
        let mut receipt = CleanupReceipt {
            receipt_id: "receipt-20261224T000000Z-abcdef01".to_string(),
            executed_at_utc: "2026-12-24T00:00:00Z".to_string(),
            mode: CleanupMode::RecycleBin,
            plan_sha256: "a".repeat(64),
            succeeded_count: 3,
            failed_count: 0,
            expected_reclaimable_bytes: 1024,
            actual_drive_free_delta_bytes: 1024,
            drive_deltas: vec![],
            duration_ms: 15,
            results: vec![],
            json_receipt_path: Some(PathBuf::from(r"C:\data\receipts\r1.json")),
            markdown_receipt_path: Some(PathBuf::from(r"C:\data\receipts\r1.md")),
        };

        let tip = format_recycle_bin_restore_tip(&receipt).expect("expected restore tip");
        assert_eq!(tip.lines().count(), 2);
        assert!(tip.contains("Windows Recycle Bin"));
        assert!(tip.contains("docs/RECYCLE_BIN_RESTORE.md"));
        assert!(tip.contains(r"C:\data\receipts\r1.md"));

        receipt.succeeded_count = 0;
        assert!(format_recycle_bin_restore_tip(&receipt).is_none());

        receipt.succeeded_count = 2;
        receipt.mode = CleanupMode::FastPurge;
        assert!(format_recycle_bin_restore_tip(&receipt).is_none());
    }

    #[test]
    fn cli_parses_scan_html_and_redact_paths_flags() {
        let cli = Cli::try_parse_from([
            "buildreap",
            "scan",
            "--html",
            "report.html",
            "--redact-paths",
        ])
        .expect("parse scan with --html and --redact-paths");
        match cli.command {
            Commands::Scan(args) => {
                assert_eq!(args.html, Some(PathBuf::from("report.html")));
                assert!(args.redact_paths);
            }
            other => panic!("expected Scan command, got {:?}", other),
        }
    }

    #[test]
    fn build_scan_options_preserves_explicit_paths_without_leaking_defaults() {
        let tmp = tempfile::tempdir().unwrap();
        let explicit = vec![tmp.path().join("only_here")];
        let opts = build_scan_options(&explicit, "7d", true, true, tmp.path()).unwrap();
        assert_eq!(opts.roots, explicit);
        assert_eq!(opts.min_age_secs, 7 * 86_400);
        assert!(opts.include_ai_caches);
        assert!(opts.include_global_caches);
    }

    #[test]
    fn csv_escape_neutralizes_spreadsheet_formulas() {
        assert_eq!(csv_escape("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0");
        assert_eq!(csv_escape("+1+1"), "'+1+1");
        assert_eq!(csv_escape("-2+3"), "'-2+3");
        assert_eq!(csv_escape("@SUM(1,2)"), "\"'@SUM(1,2)\"");
        assert_eq!(csv_escape("  =SUM(A1:A2)"), "'  =SUM(A1:A2)");
        assert_eq!(csv_escape("normal_label"), "normal_label");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
    }
}
