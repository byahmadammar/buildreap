use crate::i18n::{self, Language, Strings};
#[cfg(windows)]
use crate::png_writer;
use crate::software_render::HeadlessRenderer;
use crate::theme::{self, ThemeMode, ThemePalette};
use crate::GuiLaunchOptions;
use buildreap_core::{
    default_ai_and_global_cache_roots, default_scan_roots, format_bytes, query_drive_space,
    sanitize_for_display, sanitize_path_for_display, sanitize_rebuild_command, scan,
    scan_with_progress, shorten_path_safe, truncate_chars_safe, ArtifactCategory, CandidateItem,
    DriveSpaceInfo, SafetyClass, ScanOptions, ScanProgress, ScanReport,
};
use buildreap_engine::{
    add_keep_path, build_dry_run_plan, canonical_display_path, execute_cleanup_plan,
    is_path_pinned, load_keep_list, remove_keep_path, CleanupMode, CleanupPlan, CleanupReceipt,
    KeepList,
};
#[cfg(windows)]
use egui::ViewportCommand;
use egui::{
    Align, Color32, CornerRadius, FontId, Layout, Margin, Pos2, Rect, RichText, ScrollArea, Sense,
    Stroke, StrokeKind, Ui, Vec2,
};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
#[cfg(windows)]
use std::sync::Mutex;
use std::thread;
use std::time::Instant;

const BIGGEST_WINS_LIMIT: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    All,
    Projects,
    AiCaches,
    Shielded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgeFilter {
    All,
    Days7,
    Days14,
    Days30,
    Days90,
}

impl AgeFilter {
    fn min_days(self) -> u64 {
        match self {
            AgeFilter::All => 0,
            AgeFilter::Days7 => 7,
            AgeFilter::Days14 => 14,
            AgeFilter::Days30 => 30,
            AgeFilter::Days90 => 90,
        }
    }

    fn label(self, s: &Strings) -> String {
        match self {
            AgeFilter::All => s.age_all.to_string(),
            AgeFilter::Days7 => "7d".to_string(),
            AgeFilter::Days14 => "14d".to_string(),
            AgeFilter::Days30 => "30d".to_string(),
            AgeFilter::Days90 => "90d".to_string(),
        }
    }
}

enum ScanMsg {
    Progress(ScanProgress),
    Finished(ScanReport),
}

enum ExecMsg {
    Progress {
        done: usize,
        total: usize,
        current: String,
    },
    Finished(Result<CleanupReceipt, String>),
}

#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TourStage {
    WaitScan,
    PrepareDashboardLight,
    WaitCaptureDashboardLight,
    PrepareDashboardDark,
    WaitCaptureDashboardDark,
    PrepareAiModels,
    WaitCaptureAiModels,
    PrepareDryRunModal,
    WaitCaptureDryRunModal,
    PrepareArabic,
    WaitCaptureArabic,
    Done,
}

#[cfg(windows)]
struct ScreenshotTour {
    dir: PathBuf,
    stage: TourStage,
    frames_waited: u32,
    pending_image: Arc<Mutex<Option<Arc<egui::ColorImage>>>>,
    current_filename: &'static str,
    awaiting_callback: bool,
    wait_ticks: u32,
}

#[cfg(windows)]
impl ScreenshotTour {
    fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            stage: TourStage::WaitScan,
            frames_waited: 0,
            pending_image: Arc::new(Mutex::new(None)),
            current_filename: "",
            awaiting_callback: false,
            wait_ticks: 0,
        }
    }
}

pub struct BuildReapApp {
    lang: Language,
    theme_mode: ThemeMode,
    data_dir_override: Option<PathBuf>,
    roots: Vec<PathBuf>,
    add_root_input: String,
    keep_list: KeepList,

    // Scan state
    scanning: bool,
    rescan_pending: bool,
    scan_rx: Option<Receiver<ScanMsg>>,
    scan_progress: Option<ScanProgress>,
    scan_report: Option<Arc<ScanReport>>,
    scan_started_at: Option<Instant>,
    drive_info: Option<DriveSpaceInfo>,

    // Filters & selection
    active_tab: ActiveTab,
    age_filter: AgeFilter,
    biggest_wins_only: bool,
    search_query: String,
    selected_ids: HashSet<String>,
    inspected_id: Option<String>,

    // Cleanup state
    cleanup_mode: CleanupMode,
    session_reclaimed_bytes: u64,
    show_dry_run_modal: bool,
    pending_plan: Option<CleanupPlan>,
    executing: bool,
    exec_rx: Option<Receiver<ExecMsg>>,
    exec_progress: Option<(usize, usize, String)>,
    last_receipt: Option<CleanupReceipt>,
    status_error: Option<String>,
    status_notice: Option<String>,
    copied_marker: Option<(String, Instant)>,
    last_copied_text: Option<String>,

    // Automated Sandbox Screenshot Tour (Windows native viewport capture)
    #[cfg(windows)]
    tour: Option<ScreenshotTour>,
}

impl BuildReapApp {
    #[cfg(windows)]
    pub fn new(cc: &eframe::CreationContext<'_>, opts: GuiLaunchOptions) -> Self {
        Self::new_from_ctx(&cc.egui_ctx, opts)
    }

    pub fn new_from_ctx(ctx: &egui::Context, opts: GuiLaunchOptions) -> Self {
        let mut app = Self::build_initial(ctx, opts, None);
        app.start_scan();
        app
    }

    /// Synchronous constructor used for deterministic headless screenshot tours and unit tests.
    pub fn new_synchronous(ctx: &egui::Context, opts: GuiLaunchOptions) -> Self {
        let mut app = Self::build_initial(ctx, opts, None);
        let scan_opts = app.current_scan_options();
        let report = scan(&scan_opts);
        app.apply_finished_report(report);
        app
    }

    /// Test-friendly constructor backed by an isolated `data_dir` and pre-built `ScanReport`
    /// so unit tests never touch host user directories or spawn background threads.
    pub fn new_with_report_for_test(
        ctx: &egui::Context,
        report: ScanReport,
        data_dir: PathBuf,
        theme_mode: ThemeMode,
        lang: Language,
    ) -> Self {
        let opts = GuiLaunchOptions {
            initial_roots: report.scanned_roots.clone(),
            initial_lang_arabic: lang.is_arabic(),
            initial_dark_mode: theme_mode.is_dark(),
            screenshot_tour_dir: None,
        };
        let mut app = Self::build_initial(ctx, opts, Some(data_dir));
        app.apply_finished_report(report);
        app
    }

    fn build_initial(
        ctx: &egui::Context,
        opts: GuiLaunchOptions,
        data_dir_override: Option<PathBuf>,
    ) -> Self {
        let theme_mode = if opts.initial_dark_mode {
            ThemeMode::Dark
        } else {
            ThemeMode::Light
        };
        theme::configure_theme(ctx, theme_mode);

        let initial_roots = if !opts.initial_roots.is_empty() {
            opts.initial_roots
        } else {
            let mut defaults = default_scan_roots();
            defaults.extend(default_ai_and_global_cache_roots());
            defaults
        };
        let keep_list = load_keep_list(data_dir_override.as_deref());
        let lang = if opts.initial_lang_arabic {
            Language::Arabic
        } else {
            Language::English
        };

        let drive_info = initial_roots
            .iter()
            .find_map(|p| query_drive_space(p))
            .or_else(|| {
                std::env::current_dir()
                    .ok()
                    .and_then(|d| query_drive_space(&d))
            });

        #[cfg(windows)]
        let tour = opts.screenshot_tour_dir.map(ScreenshotTour::new);

        Self {
            lang,
            theme_mode,
            data_dir_override,
            roots: initial_roots,
            add_root_input: String::new(),
            keep_list,
            scanning: false,
            rescan_pending: false,
            scan_rx: None,
            scan_progress: None,
            scan_report: None,
            scan_started_at: None,
            drive_info,
            active_tab: ActiveTab::All,
            age_filter: AgeFilter::All,
            biggest_wins_only: false,
            search_query: String::new(),
            selected_ids: HashSet::new(),
            inspected_id: None,
            cleanup_mode: CleanupMode::RecycleBin,
            session_reclaimed_bytes: 0,
            show_dry_run_modal: false,
            pending_plan: None,
            executing: false,
            exec_rx: None,
            exec_progress: None,
            last_receipt: None,
            status_error: None,
            status_notice: None,
            copied_marker: None,
            last_copied_text: None,
            #[cfg(windows)]
            tour,
        }
    }

    pub fn theme_mode(&self) -> ThemeMode {
        self.theme_mode
    }

    pub fn set_theme_mode(&mut self, ctx: &egui::Context, mode: ThemeMode) {
        self.theme_mode = mode;
        theme::apply_theme(ctx, mode);
    }

    pub fn language(&self) -> Language {
        self.lang
    }

    pub fn set_language(&mut self, lang: Language) {
        self.lang = lang;
    }

    pub fn set_drive_info_for_preview(&mut self, info: DriveSpaceInfo) {
        self.drive_info = Some(info);
    }

    fn palette(&self) -> &'static ThemePalette {
        ThemePalette::for_mode(self.theme_mode)
    }

    fn t(&self, text: &str) -> String {
        i18n::tr(self.lang, text)
    }

    fn current_scan_options(&self) -> ScanOptions {
        let pinned_keep_paths: Vec<PathBuf> = self
            .keep_list
            .entries
            .iter()
            .map(|e| e.path.clone())
            .collect();

        ScanOptions {
            roots: self.roots.clone(),
            min_age_secs: 14 * 86_400,
            include_ai_caches: true,
            include_global_caches: true,
            include_recent_as_review: true,
            pinned_keep_paths,
            max_depth: Some(12),
        }
    }

    fn apply_finished_report(&mut self, report: ScanReport) {
        self.scanning = false;
        self.scan_rx = None;
        self.scan_progress = None;
        self.selected_ids.clear();
        for item in &report.items {
            if item.safety == SafetyClass::SafeStale && !item.is_reparse_root {
                self.selected_ids.insert(item.id.clone());
            }
        }
        if self.inspected_id.is_none()
            || !report
                .items
                .iter()
                .any(|i| Some(&i.id) == self.inspected_id.as_ref())
        {
            self.inspected_id = report
                .items
                .iter()
                .filter(|i| matches!(i.safety, SafetyClass::SafeStale | SafetyClass::ReviewFirst))
                .max_by_key(|i| i.reclaimable_bytes)
                .or_else(|| report.items.first())
                .map(|i| i.id.clone());
        }
        self.scan_report = Some(Arc::new(report));
        self.refresh_drive_info();
    }

    fn refresh_drive_info(&mut self) {
        self.drive_info = self
            .roots
            .iter()
            .find_map(|p| query_drive_space(p))
            .or_else(|| {
                self.scan_report
                    .as_ref()
                    .and_then(|r| r.items.first())
                    .and_then(|i| query_drive_space(&i.path))
            })
            .or_else(|| {
                std::env::current_dir()
                    .ok()
                    .and_then(|d| query_drive_space(&d))
            });
    }

    fn start_scan(&mut self) {
        if self.scanning {
            return;
        }
        self.status_error = None;
        self.scanning = true;
        self.scan_started_at = Some(Instant::now());
        self.scan_progress = Some(ScanProgress {
            dirs_visited: 0,
            matches_found: 0,
            reclaimable_bytes_so_far: 0,
            current_path: String::new(),
        });

        let opts = self.current_scan_options();
        let (tx, rx) = mpsc::channel();
        self.scan_rx = Some(rx);

        thread::spawn(move || {
            let tx_prog = tx.clone();
            let report = scan_with_progress(
                &opts,
                Some(&move |p: ScanProgress| {
                    let _ = tx_prog.send(ScanMsg::Progress(p));
                }),
            );
            let _ = tx.send(ScanMsg::Finished(report));
        });
    }

    fn try_add_scan_root(&mut self) -> bool {
        let trimmed = self.add_root_input.trim();
        if trimmed.is_empty() {
            return false;
        }
        if trimmed.contains('\0') {
            self.status_error = Some("Invalid folder path: contains NUL byte.".to_string());
            return false;
        }
        let candidate = PathBuf::from(trimmed);
        match std::fs::metadata(&candidate) {
            Ok(meta) if meta.is_dir() => {
                let display = sanitize_path_for_display(&candidate);
                if !self.roots.contains(&candidate) {
                    self.roots.push(candidate);
                }
                self.add_root_input.clear();
                self.status_error = None;
                self.status_notice = Some(format!("Added scan folder: {display}"));
                self.refresh_drive_info();
                if self.data_dir_override.is_none() {
                    if self.scanning {
                        self.rescan_pending = true;
                    } else {
                        self.start_scan();
                    }
                }
                true
            }
            Ok(_) => {
                let display = sanitize_path_for_display(&candidate);
                self.status_error = Some(format!("Path is not a directory: {display}"));
                false
            }
            Err(e) => {
                let display = sanitize_path_for_display(&candidate);
                let clean_err = sanitize_for_display(&e.to_string());
                self.status_error = Some(format!(
                    "Scan folder not accessible ('{display}'): {clean_err}"
                ));
                false
            }
        }
    }

    fn poll_background_tasks(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.scan_rx {
            let mut finished = None;
            while let Ok(msg) = rx.try_recv() {
                match msg {
                    ScanMsg::Progress(p) => {
                        self.scan_progress = Some(p);
                    }
                    ScanMsg::Finished(r) => {
                        finished = Some(r);
                    }
                }
            }
            if let Some(report) = finished {
                self.apply_finished_report(report);
                if self.rescan_pending {
                    self.rescan_pending = false;
                    self.start_scan();
                    ctx.request_repaint();
                }
            } else {
                ctx.request_repaint();
            }
        }

        if let Some(rx) = &self.exec_rx {
            let mut finished = None;
            while let Ok(msg) = rx.try_recv() {
                match msg {
                    ExecMsg::Progress {
                        done,
                        total,
                        current,
                    } => {
                        self.exec_progress = Some((done, total, current));
                    }
                    ExecMsg::Finished(res) => {
                        finished = Some(res);
                    }
                }
            }
            if let Some(res) = finished {
                self.executing = false;
                self.exec_rx = None;
                self.exec_progress = None;
                match res {
                    Ok(receipt) => {
                        let estimated_reclaimed: u64 = receipt
                            .results
                            .iter()
                            .filter(|r| r.succeeded)
                            .map(|r| r.bytes_reclaimed_estimate)
                            .sum();
                        let delta_pos = receipt.actual_drive_free_delta_bytes.max(0) as u64;
                        self.session_reclaimed_bytes = self
                            .session_reclaimed_bytes
                            .saturating_add(delta_pos.max(estimated_reclaimed));
                        self.last_receipt = Some(receipt);
                        self.pending_plan = None;
                        self.show_dry_run_modal = false;
                        self.start_scan();
                    }
                    Err(e) => {
                        self.status_error = Some(sanitize_for_display(&e));
                    }
                }
            } else {
                ctx.request_repaint();
            }
        }

        if let Some((_, ts)) = &self.copied_marker {
            if ts.elapsed().as_secs_f32() > 2.0 {
                self.copied_marker = None;
            }
        }
    }

    pub fn selected_items(&self) -> Vec<CandidateItem> {
        let Some(report) = &self.scan_report else {
            return Vec::new();
        };
        report
            .items
            .iter()
            .filter(|i| {
                self.selected_ids.contains(&i.id)
                    && matches!(i.safety, SafetyClass::SafeStale | SafetyClass::ReviewFirst)
                    && !i.is_reparse_root
            })
            .cloned()
            .collect()
    }

    pub fn selected_reclaimable_bytes(&self) -> u64 {
        self.selected_items()
            .iter()
            .map(|i| i.reclaimable_bytes)
            .sum()
    }

    pub fn open_dry_run_modal(&mut self) {
        if let Some(ref warn) = self.keep_list.warning {
            self.status_error = Some(format!(
                "Refusing cleanup while keep_list.json is unreadable or corrupt: {}",
                sanitize_for_display(warn)
            ));
            return;
        }
        self.status_error = None;
        let selected = self.selected_items();
        if selected.is_empty() {
            self.status_error = Some("No eligible artifacts selected.".to_string());
            return;
        }
        let allow_review = selected
            .iter()
            .any(|i| i.safety == SafetyClass::ReviewFirst);
        match build_dry_run_plan(&selected, self.cleanup_mode, allow_review) {
            Ok(plan) => {
                self.pending_plan = Some(plan);
                self.show_dry_run_modal = true;
            }
            Err(e) => {
                self.status_error = Some(sanitize_for_display(&e.to_string()));
            }
        }
    }

    fn start_execute_plan(&mut self) {
        if self.executing {
            return;
        }
        if let Some(ref warn) = self.keep_list.warning {
            self.status_error = Some(format!(
                "Refusing cleanup while keep_list.json is unreadable or corrupt: {}",
                sanitize_for_display(warn)
            ));
            return;
        }
        let Some(plan) = self.pending_plan.clone() else {
            return;
        };
        // Strictly execute in the exact mode bound to the cryptographic plan hash (`BR-C2`).
        let mode = plan.mode_hint;
        let require_safe_stale_only = plan
            .entries
            .iter()
            .all(|e| e.safety == SafetyClass::SafeStale);
        let data_dir = self.data_dir_override.clone();

        self.show_dry_run_modal = false;
        self.executing = true;
        self.status_error = None;
        self.exec_progress = Some((0, plan.entries.len(), String::new()));

        let (tx, rx) = mpsc::channel();
        self.exec_rx = Some(rx);

        thread::spawn(move || {
            let tx_prog = tx.clone();
            let result = execute_cleanup_plan(
                &plan,
                mode,
                require_safe_stale_only,
                data_dir.as_deref(),
                Some(&move |done: usize, total: usize, path: &Path| {
                    let _ = tx_prog.send(ExecMsg::Progress {
                        done,
                        total,
                        current: sanitize_path_for_display(path),
                    });
                }),
            )
            .map_err(|e| e.to_string());
            let _ = tx.send(ExecMsg::Finished(result));
        });
    }

    pub fn toggle_pin(&mut self, item: &CandidateItem) {
        let target = item.project_root.as_deref().unwrap_or(item.path.as_path());
        let data_dir = self.data_dir_override.as_deref();
        if item.safety == SafetyClass::PinnedKeep {
            let unpin_res = remove_keep_path(target, data_dir).and_then(|updated| {
                if item.path.as_path() != target {
                    remove_keep_path(&item.path, data_dir)
                } else {
                    Ok(updated)
                }
            });
            match unpin_res {
                Ok(updated) => {
                    self.keep_list = updated;
                    self.selected_ids.remove(&item.id);
                    // Fail-closed: NEVER blindly downgrade to ReviewFirst because
                    // the item may be LockedActive. Keep it unselectable until the
                    // fresh Active-Project Shield rescan re-classifies it.
                    self.status_notice = Some(format!(
                        "Unpinned (re-verifying locks): {}",
                        sanitize_path_for_display(target)
                    ));
                    if self.data_dir_override.is_none() {
                        if self.scanning {
                            self.rescan_pending = true;
                        } else {
                            self.start_scan();
                        }
                    }
                }
                Err(e) => self.status_error = Some(sanitize_for_display(&e.to_string())),
            }
        } else {
            match add_keep_path(
                target,
                Some("Pinned from BuildReap GUI".to_string()),
                data_dir,
            ) {
                Ok(updated) => {
                    self.keep_list = updated;
                    self.status_notice =
                        Some(format!("Pinned: {}", sanitize_path_for_display(target)));
                    if let Some(report_arc) = &mut self.scan_report {
                        let report = Arc::make_mut(report_arc);
                        for row in &mut report.items {
                            let covered = is_path_pinned(&row.path, &self.keep_list)
                                || row
                                    .project_root
                                    .as_deref()
                                    .is_some_and(|p| is_path_pinned(p, &self.keep_list));
                            if covered {
                                row.safety = SafetyClass::PinnedKeep;
                                row.safety_reason = "Protected by pinned keep list".to_string();
                                self.selected_ids.remove(&row.id);
                            }
                        }
                        report.safe_stale_reclaimable_bytes = report
                            .items
                            .iter()
                            .filter(|i| i.safety == SafetyClass::SafeStale)
                            .fold(0u64, |acc, i| acc.saturating_add(i.reclaimable_bytes));
                    } else {
                        self.selected_ids.remove(&item.id);
                    }
                }
                Err(e) => self.status_error = Some(sanitize_for_display(&e.to_string())),
            }
        }
    }

    pub fn filtered_indices(&self) -> Vec<usize> {
        let Some(report) = &self.scan_report else {
            return Vec::new();
        };
        let min_days = self.age_filter.min_days();
        let q = sanitize_for_display(&self.search_query)
            .trim()
            .to_ascii_lowercase();

        let mut indices: Vec<usize> = report
            .items
            .iter()
            .enumerate()
            .filter(|(_, item)| {
                let tab_ok = match self.active_tab {
                    ActiveTab::All => matches!(
                        item.safety,
                        SafetyClass::SafeStale | SafetyClass::ReviewFirst
                    ),
                    ActiveTab::Projects => {
                        item.category == ArtifactCategory::ProjectArtifact
                            && matches!(
                                item.safety,
                                SafetyClass::SafeStale | SafetyClass::ReviewFirst
                            )
                    }
                    ActiveTab::AiCaches => matches!(
                        item.category,
                        ArtifactCategory::AiModelCache | ArtifactCategory::GlobalPackageCache
                    ),
                    ActiveTab::Shielded => matches!(
                        item.safety,
                        SafetyClass::PinnedKeep | SafetyClass::LockedActive
                    ),
                };
                if !tab_ok {
                    return false;
                }
                if self.active_tab != ActiveTab::Shielded && item.age_days < min_days {
                    return false;
                }
                if !q.is_empty() {
                    let hay = format!(
                        "{} {} {} {}",
                        sanitize_for_display(&item.label),
                        sanitize_for_display(&item.ecosystem),
                        sanitize_for_display(&item.rule_id),
                        sanitize_path_for_display(&item.path)
                    )
                    .to_ascii_lowercase();
                    if !hay.contains(&q) {
                        return false;
                    }
                }
                true
            })
            .map(|(idx, _)| idx)
            .collect();

        if self.biggest_wins_only {
            return select_biggest_wins_indices(&report.items, &indices, BIGGEST_WINS_LIMIT);
        }

        indices.sort_by(|&a, &b| {
            let ia = &report.items[a];
            let ib = &report.items[b];
            ib.reclaimable_bytes
                .cmp(&ia.reclaimable_bytes)
                .then_with(|| ib.age_days.cmp(&ia.age_days))
        });
        indices
    }

    fn copy_with_feedback(&mut self, ctx: &egui::Context, key: &str, text: String) {
        let safe_text = sanitize_for_display(&text);
        ctx.copy_text(safe_text.clone());
        self.last_copied_text = Some(safe_text);
        self.copied_marker = Some((key.to_string(), Instant::now()));
    }

    fn is_copied(&self, key: &str) -> bool {
        self.copied_marker.as_ref().is_some_and(|(k, _)| k == key)
    }

    /// Captures the full Aegis Native Light + Dark + AI Models + Dry-Run + Arabic
    /// screenshot suite deterministically via the headless software renderer.
    pub fn capture_headless_tour(
        &mut self,
        ctx: &egui::Context,
        out_dir: &Path,
    ) -> Result<(), String> {
        if self.drive_info.is_none() {
            self.drive_info = Some(DriveSpaceInfo {
                root: PathBuf::from("D:\\"),
                total_bytes: 256 * 1024 * 1024 * 1024,
                free_bytes: 87_500 * 1024 * 1024,
            });
        }
        let mut renderer = HeadlessRenderer::new();

        // 1. Light Dashboard
        self.prepare_dashboard_state(ctx, ThemeMode::Light, Language::English);
        renderer.render_to_png(
            ctx,
            &out_dir.join("buildreap-gui-dashboard.png"),
            1440.0,
            900.0,
            1.0,
            self.palette().canvas,
            |ui| self.render_ui(ui),
        )?;

        // 2. Dark Dashboard
        self.prepare_dashboard_state(ctx, ThemeMode::Dark, Language::English);
        renderer.render_to_png(
            ctx,
            &out_dir.join("buildreap-gui-dashboard-dark.png"),
            1440.0,
            900.0,
            1.0,
            self.palette().canvas,
            |ui| self.render_ui(ui),
        )?;

        // 3. AI Models (Light)
        self.set_theme_mode(ctx, ThemeMode::Light);
        self.lang = Language::English;
        self.active_tab = ActiveTab::AiCaches;
        self.show_dry_run_modal = false;
        if let Some(report) = &self.scan_report {
            self.inspected_id = report
                .items
                .iter()
                .filter(|i| {
                    matches!(
                        i.category,
                        ArtifactCategory::AiModelCache | ArtifactCategory::GlobalPackageCache
                    )
                })
                .max_by_key(|i| i.reclaimable_bytes)
                .or_else(|| report.items.first())
                .map(|i| i.id.clone());
        }
        renderer.render_to_png(
            ctx,
            &out_dir.join("buildreap-gui-ai-models.png"),
            1440.0,
            900.0,
            1.0,
            self.palette().canvas,
            |ui| self.render_ui(ui),
        )?;

        // 4. Dry-Run Modal (Dark)
        self.prepare_dashboard_state(ctx, ThemeMode::Dark, Language::English);
        self.open_dry_run_modal();
        renderer.render_to_png(
            ctx,
            &out_dir.join("buildreap-gui-dryrun-modal.png"),
            1440.0,
            900.0,
            1.0,
            self.palette().canvas,
            |ui| self.render_ui(ui),
        )?;

        // 5. Arabic RTL Dashboard (Light)
        self.prepare_dashboard_state(ctx, ThemeMode::Light, Language::Arabic);
        renderer.render_to_png(
            ctx,
            &out_dir.join("buildreap-gui-arabic.png"),
            1440.0,
            900.0,
            1.0,
            self.palette().canvas,
            |ui| self.render_ui(ui),
        )?;

        Ok(())
    }

    fn prepare_dashboard_state(&mut self, ctx: &egui::Context, mode: ThemeMode, lang: Language) {
        self.set_theme_mode(ctx, mode);
        self.lang = lang;
        self.active_tab = ActiveTab::All;
        self.age_filter = AgeFilter::All;
        self.biggest_wins_only = false;
        self.search_query.clear();
        self.show_dry_run_modal = false;
        if let Some(report) = &self.scan_report {
            self.selected_ids.clear();
            for item in &report.items {
                if item.safety == SafetyClass::SafeStale && !item.is_reparse_root {
                    self.selected_ids.insert(item.id.clone());
                }
            }
            self.inspected_id = report
                .items
                .iter()
                .filter(|i| matches!(i.safety, SafetyClass::SafeStale | SafetyClass::ReviewFirst))
                .max_by_key(|i| i.reclaimable_bytes)
                .or_else(|| report.items.first())
                .map(|i| i.id.clone());
        }
    }

    #[cfg(windows)]
    fn advance_screenshot_tour(&mut self, ctx: &egui::Context) {
        let Some(tour) = self.tour.as_mut() else {
            return;
        };
        if tour.stage == TourStage::Done {
            return;
        }
        ctx.request_repaint();

        if tour.awaiting_callback {
            let maybe_img = tour.pending_image.lock().ok().and_then(|mut g| g.take());
            if let Some(img) = maybe_img {
                let width = img.width() as u32;
                let height = img.height() as u32;
                let mut rgba = Vec::with_capacity((width as usize) * (height as usize) * 4);
                for px in img.pixels() {
                    rgba.push(px.r());
                    rgba.push(px.g());
                    rgba.push(px.b());
                    rgba.push(px.a());
                }
                let out_path = tour.dir.join(tour.current_filename);
                if let Err(err) = png_writer::save_rgba_png(&out_path, width, height, &rgba) {
                    eprintln!(
                        "buildreap-gui screenshot save error ({}): {}",
                        tour.current_filename, err
                    );
                }
                tour.awaiting_callback = false;
                tour.frames_waited = 0;
                tour.wait_ticks = 0;
                tour.stage = match tour.stage {
                    TourStage::WaitCaptureDashboardLight => TourStage::PrepareDashboardDark,
                    TourStage::WaitCaptureDashboardDark => TourStage::PrepareAiModels,
                    TourStage::WaitCaptureAiModels => TourStage::PrepareDryRunModal,
                    TourStage::WaitCaptureDryRunModal => TourStage::PrepareArabic,
                    TourStage::WaitCaptureArabic => {
                        ctx.send_viewport_cmd(ViewportCommand::Close);
                        TourStage::Done
                    }
                    other => other,
                };
            } else {
                tour.wait_ticks += 1;
                if tour.wait_ticks > 180 {
                    eprintln!(
                        "buildreap-gui screenshot timeout on {}",
                        tour.current_filename
                    );
                    tour.awaiting_callback = false;
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                    tour.stage = TourStage::Done;
                }
            }
            return;
        }

        let stage = tour.stage;
        match stage {
            TourStage::WaitScan => {
                if !self.scanning && self.scan_report.is_some() {
                    tour.stage = TourStage::PrepareDashboardLight;
                    tour.frames_waited = 0;
                }
            }
            TourStage::PrepareDashboardLight => {
                self.prepare_dashboard_state(ctx, ThemeMode::Light, Language::English);
                if let Some(t) = self.tour.as_mut() {
                    t.stage = TourStage::WaitCaptureDashboardLight;
                    t.frames_waited = 0;
                    t.current_filename = "buildreap-gui-dashboard.png";
                }
            }
            TourStage::PrepareDashboardDark => {
                self.prepare_dashboard_state(ctx, ThemeMode::Dark, Language::English);
                if let Some(t) = self.tour.as_mut() {
                    t.stage = TourStage::WaitCaptureDashboardDark;
                    t.frames_waited = 0;
                    t.current_filename = "buildreap-gui-dashboard-dark.png";
                }
            }
            TourStage::PrepareAiModels => {
                self.set_theme_mode(ctx, ThemeMode::Light);
                self.lang = Language::English;
                self.active_tab = ActiveTab::AiCaches;
                self.show_dry_run_modal = false;
                if let Some(report) = &self.scan_report {
                    self.inspected_id = report
                        .items
                        .iter()
                        .filter(|i| {
                            matches!(
                                i.category,
                                ArtifactCategory::AiModelCache
                                    | ArtifactCategory::GlobalPackageCache
                            )
                        })
                        .max_by_key(|i| i.reclaimable_bytes)
                        .or_else(|| report.items.first())
                        .map(|i| i.id.clone());
                }
                if let Some(t) = self.tour.as_mut() {
                    t.stage = TourStage::WaitCaptureAiModels;
                    t.frames_waited = 0;
                    t.current_filename = "buildreap-gui-ai-models.png";
                }
            }
            TourStage::PrepareDryRunModal => {
                self.prepare_dashboard_state(ctx, ThemeMode::Dark, Language::English);
                self.open_dry_run_modal();
                if let Some(t) = self.tour.as_mut() {
                    t.stage = TourStage::WaitCaptureDryRunModal;
                    t.frames_waited = 0;
                    t.current_filename = "buildreap-gui-dryrun-modal.png";
                }
            }
            TourStage::PrepareArabic => {
                self.prepare_dashboard_state(ctx, ThemeMode::Light, Language::Arabic);
                if let Some(t) = self.tour.as_mut() {
                    t.stage = TourStage::WaitCaptureArabic;
                    t.frames_waited = 0;
                    t.current_filename = "buildreap-gui-arabic.png";
                }
            }
            TourStage::WaitCaptureDashboardLight
            | TourStage::WaitCaptureDashboardDark
            | TourStage::WaitCaptureAiModels
            | TourStage::WaitCaptureDryRunModal
            | TourStage::WaitCaptureArabic => {
                tour.frames_waited += 1;
                if tour.frames_waited >= 6 {
                    let slot = Arc::clone(&tour.pending_image);
                    tour.awaiting_callback = true;
                    tour.wait_ticks = 0;
                    ctx.request_screenshot(move |img| {
                        if let Ok(mut g) = slot.lock() {
                            *g = Some(img);
                        }
                    });
                }
            }
            TourStage::Done => {}
        }
    }

    // ───────────────────────────── UI Rendering ─────────────────────────────

    /// Renders a complete frame of the BuildReap dashboard into `ui`.
    pub fn render_ui(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        self.poll_background_tasks(&ctx);

        self.render_header(ui);
        self.render_bottom_bar(ui);
        self.render_inspector_panel(ui);

        let filtered = self.filtered_indices();
        let canvas = self.palette().canvas;
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(canvas)
                    .inner_margin(Margin::symmetric(16, 12)),
            )
            .show(ui, |ui| {
                self.render_hero_and_controls(ui);
                ui.add_space(8.0);
                self.render_artifact_table(ui, &filtered);
            });

        self.render_dry_run_modal(&ctx);

        #[cfg(windows)]
        self.advance_screenshot_tour(&ctx);
    }

    fn render_header(&mut self, ui: &mut Ui) {
        let s = Strings::for_lang(self.lang);
        let p = *self.palette();

        egui::Panel::top("header_panel")
            .frame(
                egui::Frame::new()
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0, p.hairline))
                    .inner_margin(Margin::symmetric(18, 10)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    draw_brand_logo(ui, &p, 34.0);
                    ui.add_space(6.0);

                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("BuildReap")
                                    .size(17.5)
                                    .strong()
                                    .color(p.ink_primary),
                            );
                            render_neutral_tag(ui, &p, concat!("v", env!("CARGO_PKG_VERSION")));
                            if self.scanning {
                                render_status_indicator(
                                    ui,
                                    p.accent,
                                    p.accent,
                                    &self.t(s.scanning_badge),
                                );
                            }
                        });
                        ui.label(bidi_text(&self.t(s.app_subtitle), 11.0, p.ink_secondary));
                    });

                    ui.add_space(12.0);

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        // Quiet session reclaimed metric
                        egui::Frame::new()
                            .fill(p.recessed)
                            .stroke(Stroke::new(1.0, p.hairline))
                            .corner_radius(CornerRadius::same(5))
                            .inner_margin(Margin::symmetric(10, 5))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format_bytes(self.session_reclaimed_bytes))
                                            .size(12.5)
                                            .strong()
                                            .monospace()
                                            .color(if self.session_reclaimed_bytes > 0 {
                                                p.safe
                                            } else {
                                                p.ink_primary
                                            }),
                                    );
                                    ui.label(bidi_text(
                                        &self.t(s.reclaimed_session),
                                        11.0,
                                        p.ink_secondary,
                                    ));
                                });
                            });

                        // Language toggle button (EN / العربية)
                        let lang_btn = egui::Button::new(
                            RichText::new(s.lang_toggle_label)
                                .size(11.5)
                                .strong()
                                .color(p.ink_primary),
                        )
                        .fill(p.elevated)
                        .stroke(Stroke::new(1.0, p.border_strong))
                        .corner_radius(CornerRadius::same(5))
                        .min_size(Vec2::new(68.0, 28.0));
                        if ui.add(lang_btn).clicked() {
                            self.lang = self.lang.toggle();
                        }

                        // Light / Dark Theme toggle button with crisp vector glyph
                        let next_theme_label = if self.theme_mode.is_dark() {
                            s.theme_light_label
                        } else {
                            s.theme_dark_label
                        };
                        let theme_resp = render_theme_toggle_button(
                            ui,
                            &p,
                            self.theme_mode,
                            &self.t(next_theme_label),
                        );
                        if theme_resp.clicked() {
                            let next = self.theme_mode.toggle();
                            self.set_theme_mode(ui.ctx(), next);
                        }

                        // Rescan secondary button
                        let roots_tooltip = if self.roots.is_empty() {
                            "No active scan roots configured".to_string()
                        } else {
                            let list: Vec<String> = self
                                .roots
                                .iter()
                                .take(8)
                                .map(|r| sanitize_path_for_display(r))
                                .collect();
                            format!("Active roots ({}):\n{}", self.roots.len(), list.join("\n"))
                        };
                        let rescan_btn = egui::Button::new(bidi_text(
                            &self.t(s.rescan_btn),
                            11.5,
                            if self.scanning {
                                p.ink_muted
                            } else {
                                p.ink_primary
                            },
                        ))
                        .fill(if self.scanning {
                            p.recessed
                        } else {
                            p.elevated
                        })
                        .stroke(Stroke::new(
                            1.0,
                            if self.scanning {
                                p.hairline
                            } else {
                                p.border_strong
                            },
                        ))
                        .corner_radius(CornerRadius::same(5))
                        .min_size(Vec2::new(72.0, 28.0));
                        if ui
                            .add_enabled(!self.scanning, rescan_btn)
                            .on_hover_text(roots_tooltip)
                            .clicked()
                        {
                            self.start_scan();
                        }

                        // Add root button
                        let can_add = !self.add_root_input.trim().is_empty();
                        let add_btn = egui::Button::new(bidi_text(
                            &self.t(s.add_root_btn),
                            11.5,
                            if can_add { p.ink_primary } else { p.ink_muted },
                        ))
                        .fill(p.elevated)
                        .stroke(Stroke::new(
                            1.0,
                            if can_add { p.border_strong } else { p.hairline },
                        ))
                        .corner_radius(CornerRadius::same(5))
                        .min_size(Vec2::new(50.0, 28.0));
                        let add_clicked = ui.add_enabled(can_add, add_btn).clicked();

                        // Add root singleline input
                        let input_width = (ui.available_width() - 10.0).clamp(140.0, 260.0);
                        let add_hint = bidi_text(&self.t(s.add_root_hint), 12.0, p.ink_muted);
                        let input_resp = ui.add(
                            egui::TextEdit::singleline(&mut self.add_root_input)
                                .hint_text(add_hint)
                                .background_color(p.recessed)
                                .text_color(p.ink_primary)
                                .desired_width(input_width),
                        );
                        let enter_pressed = input_resp.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter));

                        if add_clicked || enter_pressed {
                            let _ = self.try_add_scan_root();
                        }
                    });
                });
            });
    }

    fn render_bottom_bar(&mut self, ui: &mut Ui) {
        let s = Strings::for_lang(self.lang);
        let p = *self.palette();
        let selected_count = self.selected_items().len();
        let selected_bytes = self.selected_reclaimable_bytes();

        egui::Panel::bottom("action_bar")
            .frame(
                egui::Frame::new()
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0, p.hairline))
                    .inner_margin(Margin::symmetric(18, 10)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    // Segmented cleanup mode selector (Safe Recycle Bin | Fast Parallel Purge)
                    let is_recycle = self.cleanup_mode == CleanupMode::RecycleBin;
                    egui::Frame::new()
                        .fill(p.recessed)
                        .stroke(Stroke::new(1.0, p.hairline))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::same(3))
                        .show(ui, |ui| {
                            ui.spacing_mut().item_spacing.x = 3.0;
                            if render_mode_segment(
                                ui,
                                &p,
                                &self.t(s.mode_recycle_bin),
                                is_recycle,
                                p.accent,
                            )
                            .clicked()
                            {
                                self.cleanup_mode = CleanupMode::RecycleBin;
                            }
                            if render_mode_segment(
                                ui,
                                &p,
                                &self.t(s.mode_fast_purge),
                                !is_recycle,
                                p.warn,
                            )
                            .clicked()
                            {
                                self.cleanup_mode = CleanupMode::FastPurge;
                            }
                        });

                    ui.add_space(12.0);
                    ui.label(bidi_text(
                        &format!("{} {}", selected_count, self.t(s.selected_count_label)),
                        12.0,
                        p.ink_secondary,
                    ));
                    ui.label(RichText::new("·").color(p.ink_muted));
                    ui.label(
                        RichText::new(format_bytes(selected_bytes))
                            .size(13.0)
                            .strong()
                            .monospace()
                            .color(p.ink_primary),
                    );

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let can_act = selected_count > 0
                            && !self.scanning
                            && !self.executing
                            && self.keep_list.warning.is_none();

                        // Primary Windows 11 Cobalt button: Reclaim Space
                        let reclaim_btn = egui::Button::new(bidi_text(
                            &self.t(s.reclaim_btn),
                            12.5,
                            if can_act {
                                p.accent_on_fill
                            } else {
                                p.ink_muted
                            },
                        ))
                        .fill(if can_act { p.accent_fill } else { p.recessed })
                        .stroke(Stroke::new(
                            1.0,
                            if can_act { p.accent_fill } else { p.hairline },
                        ))
                        .corner_radius(CornerRadius::same(6))
                        .min_size(Vec2::new(136.0, 32.0));
                        if ui.add_enabled(can_act, reclaim_btn).clicked() {
                            self.open_dry_run_modal();
                        }

                        // Secondary neutral button: Dry-Run Simulation
                        let dry_run_btn = egui::Button::new(bidi_text(
                            &self.t(s.dry_run_btn),
                            12.0,
                            if can_act { p.ink_primary } else { p.ink_muted },
                        ))
                        .fill(p.elevated)
                        .stroke(Stroke::new(
                            1.0,
                            if can_act { p.border_strong } else { p.hairline },
                        ))
                        .corner_radius(CornerRadius::same(6))
                        .min_size(Vec2::new(146.0, 32.0));
                        if ui.add_enabled(can_act, dry_run_btn).clicked() {
                            self.open_dry_run_modal();
                        }
                    });
                });
            });
    }

    fn render_hero_and_controls(&mut self, ui: &mut Ui) {
        let s = Strings::for_lang(self.lang);
        let p = *self.palette();

        let (safe_bytes, total_physical, shielded_count, total_items) =
            if let Some(report) = &self.scan_report {
                let shielded = report
                    .items
                    .iter()
                    .filter(|i| {
                        matches!(
                            i.safety,
                            SafetyClass::PinnedKeep | SafetyClass::LockedActive
                        )
                    })
                    .count();
                (
                    report.safe_stale_reclaimable_bytes,
                    report.total_physical_bytes,
                    shielded,
                    report.items.len(),
                )
            } else {
                (0, 0, 0, 0)
            };
        let selected_bytes = self.selected_reclaimable_bytes();
        let selected_count = self.selected_items().len();

        // Crisp, flat, hairline-separated summary metrics strip (zero neon left bars)
        let metrics = [
            (
                self.t(s.kpi_reclaimable_safe),
                format_bytes(safe_bytes),
                format!("{} {}", total_items, self.t(s.kpi_sub_items_scanned)),
                p.ink_primary,
            ),
            (
                self.t(s.kpi_total_physical),
                format_bytes(total_physical),
                self.t(s.kpi_sub_ntfs_physical),
                p.ink_primary,
            ),
            (
                self.t(s.kpi_selected_clean),
                format_bytes(selected_bytes),
                format!("{} {}", selected_count, self.t(s.kpi_sub_selected)),
                if selected_bytes > 0 {
                    p.accent
                } else {
                    p.ink_primary
                },
            ),
            (
                self.t(s.kpi_shielded_active),
                shielded_count.to_string(),
                self.t(s.kpi_sub_shielded),
                p.ink_primary,
            ),
        ];
        render_metrics_strip(ui, &p, &metrics);

        ui.add_space(6.0);

        // Calm Drive Free-Space Bar
        self.render_drive_space_bar(ui, selected_bytes);

        // Status / warning / progress / receipt banners
        if let Some(ref warn) = self.keep_list.warning {
            ui.add_space(5.0);
            let clean_warn = sanitize_for_display(warn);
            theme::tinted_frame(p.danger_soft, p.danger).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("!").strong().color(p.danger));
                    ui.label(
                        RichText::new(format!(
                            "keep_list.json is unreadable or corrupt — cleanup is disabled until fixed: {clean_warn}"
                        ))
                        .size(12.0)
                        .strong()
                        .color(p.danger),
                    );
                });
            });
        }
        if self.scanning {
            ui.add_space(5.0);
            self.render_scan_progress_banner(ui);
        }
        if self.executing {
            ui.add_space(5.0);
            self.render_exec_progress_banner(ui);
        }
        if let Some(receipt) = self.last_receipt.clone() {
            ui.add_space(5.0);
            self.render_receipt_banner(ui, &receipt);
        }
        if let Some(notice) = self.status_notice.clone() {
            ui.add_space(5.0);
            let clean_notice = sanitize_for_display(&notice);
            theme::tinted_frame(p.accent_soft, p.accent).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("•").strong().color(p.accent));
                    ui.label(RichText::new(clean_notice).size(12.0).color(p.ink_primary));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.small_button(self.t(s.dismiss_btn)).clicked() {
                            self.status_notice = None;
                        }
                    });
                });
            });
        }
        if let Some(err) = self.status_error.clone() {
            ui.add_space(5.0);
            let clean_err = sanitize_for_display(&err);
            theme::tinted_frame(p.danger_soft, p.danger).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("!").strong().color(p.danger));
                    ui.label(RichText::new(clean_err).size(12.0).color(p.ink_primary));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.small_button(self.t(s.dismiss_btn)).clicked() {
                            self.status_error = None;
                        }
                    });
                });
            });
        }

        ui.add_space(6.0);

        // Crisp Segmented Filter Bar
        theme::card_frame(&p)
            .inner_margin(Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let counts = self.tab_counts();
                    let tabs = [
                        (ActiveTab::All, s.tab_all, counts.0),
                        (ActiveTab::Projects, s.tab_projects, counts.1),
                        (ActiveTab::AiCaches, s.tab_ai_caches, counts.2),
                        (ActiveTab::Shielded, s.tab_shielded, counts.3),
                    ];

                    egui::Frame::new()
                        .fill(p.recessed)
                        .stroke(Stroke::new(1.0, p.hairline))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::same(3))
                        .show(ui, |ui| {
                            ui.spacing_mut().item_spacing.x = 3.0;
                            for (tab, label, count) in tabs {
                                let active = self.active_tab == tab;
                                let btn_text = format!("{} ({})", self.t(label), count);
                                let text_color = if active {
                                    p.ink_primary
                                } else {
                                    p.ink_secondary
                                };
                                let btn = egui::Button::new(bidi_text(&btn_text, 11.5, text_color))
                                    .fill(if active {
                                        p.elevated
                                    } else {
                                        Color32::TRANSPARENT
                                    })
                                    .stroke(if active {
                                        Stroke::new(1.0, p.border_strong)
                                    } else {
                                        Stroke::NONE
                                    })
                                    .corner_radius(CornerRadius::same(4))
                                    .min_size(Vec2::new(0.0, 24.0));
                                let resp = ui.add(btn);
                                if active {
                                    let underline = Rect::from_min_size(
                                        Pos2::new(resp.rect.min.x + 8.0, resp.rect.max.y - 2.0),
                                        Vec2::new((resp.rect.width() - 16.0).max(8.0), 2.0),
                                    );
                                    ui.painter().rect_filled(
                                        underline,
                                        CornerRadius::same(1),
                                        p.accent,
                                    );
                                }
                                if resp.clicked() {
                                    self.active_tab = tab;
                                    if tab == ActiveTab::Shielded {
                                        self.biggest_wins_only = false;
                                    }
                                }
                            }
                        });

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let clear_btn = egui::Button::new(bidi_text(
                            &self.t(s.clear_selection),
                            11.5,
                            p.ink_secondary,
                        ))
                        .fill(p.recessed)
                        .stroke(Stroke::new(1.0, p.hairline))
                        .corner_radius(CornerRadius::same(5))
                        .min_size(Vec2::new(0.0, 26.0));
                        if ui.add(clear_btn).clicked() {
                            self.selected_ids.clear();
                        }

                        let select_safe_btn = egui::Button::new(bidi_text(
                            &self.t(s.select_safe_stale),
                            11.5,
                            p.ink_primary,
                        ))
                        .fill(p.elevated)
                        .stroke(Stroke::new(1.0, p.border_strong))
                        .corner_radius(CornerRadius::same(5))
                        .min_size(Vec2::new(0.0, 26.0));
                        if ui.add(select_safe_btn).clicked() {
                            self.selected_ids.clear();
                            let visible = self.filtered_indices();
                            if let Some(report) = &self.scan_report {
                                for idx in visible {
                                    if let Some(item) = report.items.get(idx) {
                                        if item.safety == SafetyClass::SafeStale
                                            && !item.is_reparse_root
                                        {
                                            self.selected_ids.insert(item.id.clone());
                                        }
                                    }
                                }
                            }
                        }
                    });
                });

                ui.add_space(5.0);

                ui.horizontal(|ui| {
                    ui.label(bidi_text(
                        &self.t(s.filter_age_label),
                        11.5,
                        p.ink_secondary,
                    ));
                    egui::Frame::new()
                        .fill(p.recessed)
                        .stroke(Stroke::new(1.0, p.hairline))
                        .corner_radius(CornerRadius::same(5))
                        .inner_margin(Margin::same(2))
                        .show(ui, |ui| {
                            ui.spacing_mut().item_spacing.x = 2.0;
                            for age in [
                                AgeFilter::All,
                                AgeFilter::Days7,
                                AgeFilter::Days14,
                                AgeFilter::Days30,
                                AgeFilter::Days90,
                            ] {
                                let active = self.age_filter == age;
                                let btn = egui::Button::new(
                                    RichText::new(self.t(&age.label(s)))
                                        .size(11.0)
                                        .strong()
                                        .color(if active { p.accent } else { p.ink_secondary }),
                                )
                                .fill(if active {
                                    p.elevated
                                } else {
                                    Color32::TRANSPARENT
                                })
                                .stroke(if active {
                                    Stroke::new(1.0, p.accent)
                                } else {
                                    Stroke::NONE
                                })
                                .corner_radius(CornerRadius::same(4))
                                .min_size(Vec2::new(36.0, 22.0));
                                if ui.add(btn).clicked() {
                                    self.age_filter = age;
                                }
                            }
                        });

                    ui.add_space(4.0);
                    let wins_active = self.biggest_wins_only;
                    let wins_btn = egui::Button::new(bidi_text(
                        &self.t(s.biggest_wins_btn),
                        11.5,
                        if wins_active {
                            p.accent
                        } else {
                            p.ink_secondary
                        },
                    ))
                    .fill(if wins_active {
                        p.accent_soft
                    } else {
                        p.elevated
                    })
                    .stroke(Stroke::new(
                        1.0,
                        if wins_active { p.accent } else { p.hairline },
                    ))
                    .corner_radius(CornerRadius::same(5))
                    .min_size(Vec2::new(0.0, 24.0));
                    if ui
                        .add(wins_btn)
                        .on_hover_text(bidi_text(
                            &self.t(s.biggest_wins_tooltip),
                            11.5,
                            p.ink_primary,
                        ))
                        .clicked()
                    {
                        self.biggest_wins_only = !self.biggest_wins_only;
                        if self.biggest_wins_only && self.active_tab == ActiveTab::Shielded {
                            self.active_tab = ActiveTab::All;
                        }
                    }

                    ui.add_space(6.0);
                    let reserve_summary = if !self.scanning && self.scan_report.is_some() {
                        215.0
                    } else {
                        30.0
                    };
                    let search_w = (ui.available_width() - reserve_summary).clamp(150.0, 340.0);
                    let search_hint = bidi_text(&self.t(s.search_hint), 12.0, p.ink_muted);
                    ui.add(
                        egui::TextEdit::singleline(&mut self.search_query)
                            .hint_text(search_hint)
                            .background_color(p.recessed)
                            .text_color(p.ink_primary)
                            .desired_width(search_w),
                    );
                    if !self.search_query.is_empty() {
                        let clear_q = egui::Button::new(
                            RichText::new("×")
                                .size(13.0)
                                .strong()
                                .color(p.ink_secondary),
                        )
                        .fill(p.recessed)
                        .stroke(Stroke::new(1.0, p.hairline))
                        .corner_radius(CornerRadius::same(4))
                        .min_size(Vec2::new(22.0, 22.0));
                        if ui.add(clear_q).clicked() {
                            self.search_query.clear();
                        }
                    }

                    if let Some(report) = &self.scan_report {
                        if !self.scanning {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(bidi_text(
                                    &format!(
                                        "{}: {} dirs \u{2022} {} ms",
                                        self.t(s.scan_summary_done),
                                        report.dirs_visited,
                                        report.duration_ms
                                    ),
                                    11.0,
                                    p.ink_muted,
                                ));
                            });
                        }
                    }
                });
            });
    }

    fn tab_counts(&self) -> (usize, usize, usize, usize) {
        let Some(report) = &self.scan_report else {
            return (0, 0, 0, 0);
        };
        let all = report
            .items
            .iter()
            .filter(|i| matches!(i.safety, SafetyClass::SafeStale | SafetyClass::ReviewFirst))
            .count();
        let proj = report
            .items
            .iter()
            .filter(|i| {
                i.category == ArtifactCategory::ProjectArtifact
                    && matches!(i.safety, SafetyClass::SafeStale | SafetyClass::ReviewFirst)
            })
            .count();
        let ai = report
            .items
            .iter()
            .filter(|i| {
                matches!(
                    i.category,
                    ArtifactCategory::AiModelCache | ArtifactCategory::GlobalPackageCache
                )
            })
            .count();
        let shielded = report
            .items
            .iter()
            .filter(|i| {
                matches!(
                    i.safety,
                    SafetyClass::PinnedKeep | SafetyClass::LockedActive
                )
            })
            .count();
        (all, proj, ai, shielded)
    }

    fn render_drive_space_bar(&self, ui: &mut Ui, selected_reclaim: u64) {
        let s = Strings::for_lang(self.lang);
        let p = *self.palette();

        theme::card_frame(&p)
            .inner_margin(Margin::symmetric(14, 8))
            .show(ui, |ui| {
                let (drive_label, total, free_now) = if let Some(d) = &self.drive_info {
                    (
                        sanitize_path_for_display(&d.root),
                        d.total_bytes.max(1),
                        d.free_bytes.min(d.total_bytes),
                    )
                } else {
                    ("C:\\".to_string(), 100, 50)
                };

                let used_now = total.saturating_sub(free_now);
                let reclaim_capped = selected_reclaim.min(used_now);
                let used_after = used_now.saturating_sub(reclaim_capped);
                let free_after = free_now.saturating_add(reclaim_capped);

                ui.horizontal(|ui| {
                    if self.lang.is_arabic() {
                        render_drive_badge(ui, &p, &drive_label);
                        ui.label(bidi_text(&self.t(s.drive_space_title), 12.0, p.ink_primary));
                    } else {
                        ui.label(bidi_text(&self.t(s.drive_space_title), 12.0, p.ink_primary));
                        render_drive_badge(ui, &p, &drive_label);
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if self.drive_info.is_some() {
                            ui.label(bidi_text(
                                &format!(
                                    "{}: {}",
                                    self.t(s.drive_free_after),
                                    format_bytes(free_after)
                                ),
                                11.5,
                                p.ink_primary,
                            ));
                            ui.label(RichText::new("→").color(p.ink_muted));
                            ui.label(bidi_text(
                                &format!(
                                    "{}: {}",
                                    self.t(s.drive_free_now),
                                    format_bytes(free_now)
                                ),
                                11.5,
                                p.ink_secondary,
                            ));
                            ui.label(RichText::new("·").color(p.ink_muted));
                            ui.label(bidi_text(
                                &format!(
                                    "+{} {}",
                                    format_bytes(reclaim_capped),
                                    self.t(s.drive_reclaim_proj)
                                ),
                                11.5,
                                p.accent,
                            ));
                        } else {
                            ui.label(
                                RichText::new("Drive telemetry pending")
                                    .size(11.0)
                                    .color(p.ink_muted),
                            );
                        }
                    });
                });

                ui.add_space(5.0);

                let bar_w = ui.available_width().max(120.0);
                let bar_h = 8.0;
                let (rect, _) = ui.allocate_exact_size(Vec2::new(bar_w, bar_h), Sense::hover());
                let painter = ui.painter();
                painter.rect_filled(rect, CornerRadius::same(4), p.track_bg);

                let used_after_frac = (used_after as f32 / total as f32).clamp(0.0, 1.0);
                let reclaim_frac = (reclaim_capped as f32 / total as f32).clamp(0.0, 1.0);

                let used_w = rect.width() * used_after_frac;
                if used_w > 1.0 {
                    let used_rect = Rect::from_min_size(rect.min, Vec2::new(used_w, bar_h));
                    painter.rect_filled(used_rect, CornerRadius::same(4), p.used_bar);
                }
                let rec_w = rect.width() * reclaim_frac;
                if rec_w > 1.5 {
                    let rec_rect = Rect::from_min_size(
                        Pos2::new(rect.min.x + used_w, rect.min.y),
                        Vec2::new(rec_w.min(rect.width() - used_w), bar_h),
                    );
                    painter.rect_filled(rec_rect, CornerRadius::same(2), p.accent);
                }
                painter.rect_stroke(
                    rect,
                    CornerRadius::same(4),
                    Stroke::new(1.0, p.hairline),
                    StrokeKind::Inside,
                );
            });
    }

    fn render_scan_progress_banner(&self, ui: &mut Ui) {
        let s = Strings::for_lang(self.lang);
        let p = *self.palette();
        let prog = self.scan_progress.as_ref();
        let elapsed = self
            .scan_started_at
            .map(|t| t.elapsed().as_secs_f32())
            .unwrap_or(0.0);

        theme::tinted_frame(p.accent_soft, p.accent).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(self.t(s.scan_in_progress))
                        .size(12.0)
                        .strong()
                        .color(p.accent),
                );
                if let Some(pr) = prog {
                    ui.label(RichText::new("·").color(p.ink_muted));
                    ui.label(
                        RichText::new(format!(
                            "{}: {}   {}: {}   {}: {}",
                            self.t(s.scan_dirs),
                            pr.dirs_visited,
                            self.t(s.scan_matches),
                            pr.matches_found,
                            self.t(s.scan_found),
                            format_bytes(pr.reclaimable_bytes_so_far),
                        ))
                        .size(11.5)
                        .color(p.ink_primary),
                    );
                }
            });
            ui.add_space(4.0);
            let w = ui.available_width().max(100.0);
            let (rect, _) = ui.allocate_exact_size(Vec2::new(w, 4.0), Sense::hover());
            let painter = ui.painter();
            painter.rect_filled(rect, CornerRadius::same(2), p.track_bg);
            let phase = (elapsed * 0.9).fract();
            let seg_w = rect.width() * 0.28;
            let x = rect.min.x
                + (rect.width() - seg_w) * (0.5 - 0.5 * (phase * std::f32::consts::TAU).cos());
            let seg = Rect::from_min_size(Pos2::new(x, rect.min.y), Vec2::new(seg_w, 4.0));
            painter.rect_filled(seg, CornerRadius::same(2), p.accent);
            if let Some(pr) = prog {
                if !pr.current_path.is_empty() {
                    ui.label(
                        RichText::new(shorten_path_safe(&pr.current_path, 96))
                            .size(10.5)
                            .monospace()
                            .color(p.ink_secondary),
                    );
                }
            }
        });
    }

    fn render_exec_progress_banner(&self, ui: &mut Ui) {
        let s = Strings::for_lang(self.lang);
        let p = *self.palette();
        let (done, total, current) = self.exec_progress.clone().unwrap_or((0, 1, String::new()));
        let frac = if total == 0 {
            0.0
        } else {
            (done as f32 / total as f32).clamp(0.0, 1.0)
        };
        theme::tinted_frame(p.accent_soft, p.accent).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("{}  ({}/{})", self.t(s.exec_running), done, total))
                        .size(12.0)
                        .strong()
                        .color(p.accent),
                );
                if !current.is_empty() {
                    ui.label(
                        RichText::new(shorten_path_safe(&current, 68))
                            .size(11.0)
                            .monospace()
                            .color(p.ink_secondary),
                    );
                }
            });
            ui.add_space(4.0);
            let w = ui.available_width().max(100.0);
            let (rect, _) = ui.allocate_exact_size(Vec2::new(w, 4.0), Sense::hover());
            let painter = ui.painter();
            painter.rect_filled(rect, CornerRadius::same(2), p.track_bg);
            let fill = Rect::from_min_size(rect.min, Vec2::new(rect.width() * frac, 4.0));
            painter.rect_filled(fill, CornerRadius::same(2), p.accent);
        });
    }

    fn render_receipt_banner(&mut self, ui: &mut Ui, receipt: &CleanupReceipt) {
        let s = Strings::for_lang(self.lang);
        let p = *self.palette();
        let (fill, border, title_color) = if receipt.failed_count > 0 {
            (p.warn_soft, p.warn, p.warn)
        } else {
            (p.safe_soft, p.safe, p.safe)
        };
        theme::tinted_frame(fill, border).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(self.t(s.receipt_title))
                        .size(12.0)
                        .strong()
                        .color(title_color),
                );
                ui.label(
                    RichText::new(format!(
                        "{}: {}   {}: {}   {}: {}",
                        self.t(s.receipt_succeeded),
                        receipt.succeeded_count,
                        self.t(s.receipt_failed),
                        receipt.failed_count,
                        self.t(s.receipt_delta),
                        format_signed_bytes(receipt.actual_drive_free_delta_bytes),
                    ))
                    .size(11.5)
                    .color(p.ink_primary),
                );
                if let Some(rp) = &receipt.json_receipt_path {
                    let clean_rp = sanitize_path_for_display(rp);
                    ui.label(
                        RichText::new(format!(
                            "{} {}",
                            self.t(s.receipt_path),
                            shorten_path_safe(&clean_rp, 42)
                        ))
                        .size(10.5)
                        .monospace()
                        .color(p.ink_secondary),
                    );
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.small_button(self.t(s.dismiss_btn)).clicked() {
                        self.last_receipt = None;
                    }
                });
            });
        });
    }

    fn render_artifact_table(&mut self, ui: &mut Ui, filtered_indices: &[usize]) {
        let s = Strings::for_lang(self.lang);
        let p = *self.palette();

        theme::card_frame(&p)
            .inner_margin(Margin::symmetric(0, 0))
            .show(ui, |ui| {
                let outer_w = ui.available_width().max(544.0);
                ui.set_width(outer_w);
                let inner_w = (outer_w - 24.0).max(520.0);
                let gap = 8.0;
                let col_check = 26.0;
                let col_eco = 104.0;
                let col_age = 74.0;
                let col_size = 114.0;
                let col_safety = 98.0;
                let col_name = (inner_w
                    - (col_check + col_eco + col_age + col_size + col_safety + gap * 5.0))
                    .max(180.0);

                // Table column header bar
                egui::Frame::new()
                    .fill(p.recessed)
                    .corner_radius(CornerRadius {
                        nw: 6,
                        ne: 6,
                        sw: 0,
                        se: 0,
                    })
                    .inner_margin(Margin::symmetric(12, 8))
                    .show(ui, |ui| {
                        ui.set_width(inner_w);
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = gap;
                            ui.allocate_exact_size(Vec2::new(col_check, 16.0), Sense::hover());
                            ui.allocate_ui_with_layout(
                                Vec2::new(col_eco, 16.0),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.set_min_width(col_eco);
                                    ui.set_max_width(col_eco);
                                    ui.label(bidi_text(
                                        &self.t(s.col_ecosystem),
                                        11.0,
                                        p.ink_secondary,
                                    ));
                                },
                            );
                            ui.allocate_ui_with_layout(
                                Vec2::new(col_name, 16.0),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.set_min_width(col_name);
                                    ui.set_max_width(col_name);
                                    ui.label(bidi_text(
                                        &self.t(s.col_artifact),
                                        11.0,
                                        p.ink_secondary,
                                    ));
                                },
                            );
                            ui.allocate_ui_with_layout(
                                Vec2::new(col_age, 16.0),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.set_min_width(col_age);
                                    ui.set_max_width(col_age);
                                    ui.label(bidi_text(
                                        &self.t(s.col_last_active),
                                        11.0,
                                        p.ink_secondary,
                                    ));
                                },
                            );
                            ui.allocate_ui_with_layout(
                                Vec2::new(col_size, 16.0),
                                Layout::right_to_left(Align::Center),
                                |ui| {
                                    ui.set_min_width(col_size);
                                    ui.set_max_width(col_size);
                                    ui.label(bidi_text(
                                        &self.t(s.col_reclaimable),
                                        11.0,
                                        p.ink_secondary,
                                    ));
                                },
                            );
                            ui.allocate_ui_with_layout(
                                Vec2::new(col_safety, 16.0),
                                Layout::right_to_left(Align::Center),
                                |ui| {
                                    ui.set_min_width(col_safety);
                                    ui.set_max_width(col_safety);
                                    ui.label(bidi_text(
                                        &self.t(s.col_safety),
                                        11.0,
                                        p.ink_secondary,
                                    ));
                                },
                            );
                        });
                    });

                let (sep_rect, _) = ui.allocate_exact_size(Vec2::new(outer_w, 1.0), Sense::hover());
                ui.painter().line_segment(
                    [sep_rect.left_center(), sep_rect.right_center()],
                    Stroke::new(1.0, p.hairline),
                );

                let Some(report) = self.scan_report.clone() else {
                    ui.add_space(36.0);
                    ui.vertical_centered(|ui| {
                        ui.label(bidi_text(
                            &self.t(s.scan_in_progress),
                            12.5,
                            p.ink_secondary,
                        ));
                    });
                    ui.add_space(36.0);
                    return;
                };

                if filtered_indices.is_empty() {
                    ui.add_space(42.0);
                    ui.vertical_centered(|ui| {
                        ui.label(bidi_text(&self.t(s.empty_table), 12.5, p.ink_secondary));
                    });
                    ui.add_space(42.0);
                    return;
                }

                let pool_total_bytes = total_reclaimable_pool(&report.items);
                if self.biggest_wins_only {
                    let shown_bytes: u64 = filtered_indices
                        .iter()
                        .map(|&idx| report.items[idx].reclaimable_bytes)
                        .sum();
                    let shown_pct = format_share_pct(shown_bytes, pool_total_bytes);
                    let summary_line = format!(
                        "{} {} {} \u{2022} {} ({} {})",
                        self.t(s.biggest_wins_summary_prefix),
                        filtered_indices.len(),
                        self.t(s.biggest_wins_summary_suffix),
                        format_bytes(shown_bytes),
                        shown_pct,
                        self.t(s.biggest_wins_of_total),
                    );
                    egui::Frame::new()
                        .fill(p.recessed)
                        .stroke(Stroke::new(1.0, p.hairline))
                        .inner_margin(Margin::symmetric(12, 5))
                        .show(ui, |ui| {
                            ui.set_width(inner_w);
                            ui.label(bidi_text(&summary_line, 11.0, p.ink_secondary));
                        });
                }

                ScrollArea::vertical()
                    .id_salt("artifact_rows_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_width(outer_w);
                        for (pos, &idx) in filtered_indices.iter().enumerate() {
                            let item = &report.items[idx];
                            let is_inspected =
                                self.inspected_id.as_deref() == Some(item.id.as_str());
                            let locked_or_pinned = matches!(
                                item.safety,
                                SafetyClass::LockedActive | SafetyClass::PinnedKeep
                            ) || item.is_reparse_root;

                            let row_bg = if is_inspected {
                                p.selected_row
                            } else if pos % 2 == 1 {
                                p.row_alt
                            } else {
                                p.surface
                            };

                            let row_frame = egui::Frame::new()
                                .fill(row_bg)
                                .inner_margin(Margin::symmetric(12, 7));

                            let resp = row_frame
                                .show(ui, |ui| {
                                    ui.set_width(inner_w);
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = gap;

                                        // Checkbox or lock/pin glyph
                                        ui.allocate_ui_with_layout(
                                            Vec2::new(col_check, 32.0),
                                            Layout::left_to_right(Align::Center),
                                            |ui| {
                                                ui.set_min_width(col_check);
                                                ui.set_max_width(col_check);
                                                if locked_or_pinned {
                                                    let glyph_color =
                                                        if item.safety == SafetyClass::PinnedKeep {
                                                            p.accent
                                                        } else {
                                                            p.danger
                                                        };
                                                    let (icon_rect, _) = ui.allocate_exact_size(
                                                        Vec2::new(18.0, 18.0),
                                                        Sense::hover(),
                                                    );
                                                    draw_lock_icon(
                                                        ui.painter(),
                                                        icon_rect.center(),
                                                        glyph_color,
                                                    );
                                                } else {
                                                    let mut checked =
                                                        self.selected_ids.contains(&item.id);
                                                    if ui.checkbox(&mut checked, "").changed() {
                                                        if checked {
                                                            self.selected_ids
                                                                .insert(item.id.clone());
                                                        } else {
                                                            self.selected_ids.remove(&item.id);
                                                        }
                                                    }
                                                }
                                            },
                                        );

                                        // Restrained monochromatic neutral ecosystem tag
                                        ui.allocate_ui_with_layout(
                                            Vec2::new(col_eco, 32.0),
                                            Layout::left_to_right(Align::Center),
                                            |ui| {
                                                ui.set_min_width(col_eco);
                                                ui.set_max_width(col_eco);
                                                render_neutral_tag(
                                                    ui,
                                                    &p,
                                                    &truncate_chars_safe(&item.ecosystem, 12),
                                                );
                                            },
                                        );

                                        // Sanitized artifact name + parent path
                                        let clean_label = sanitize_for_display(&item.label);
                                        let full_path_clean = sanitize_path_for_display(&item.path);
                                        ui.allocate_ui_with_layout(
                                            Vec2::new(col_name, 32.0),
                                            Layout::top_down(Align::Min),
                                            |ui| {
                                                ui.set_min_width(col_name);
                                                ui.set_max_width(col_name);
                                                if self.biggest_wins_only {
                                                    ui.horizontal(|ui| {
                                                        ui.spacing_mut().item_spacing.x = 6.0;
                                                        render_rank_badge(ui, &p, pos + 1);
                                                        ui.add(
                                                            egui::Label::new(
                                                                RichText::new(&clean_label)
                                                                    .size(12.5)
                                                                    .strong()
                                                                    .color(p.ink_primary),
                                                            )
                                                            .truncate(),
                                                        );
                                                    });
                                                } else {
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(&clean_label)
                                                                .size(12.5)
                                                                .strong()
                                                                .color(p.ink_primary),
                                                        )
                                                        .truncate(),
                                                    );
                                                }
                                                let parent_str = item
                                                    .path
                                                    .parent()
                                                    .map(sanitize_path_for_display)
                                                    .unwrap_or_else(|| full_path_clean.clone());
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(shorten_path_safe(
                                                            &parent_str,
                                                            68,
                                                        ))
                                                        .size(10.5)
                                                        .color(p.ink_muted),
                                                    )
                                                    .truncate(),
                                                );
                                            },
                                        );

                                        // Last active age
                                        let age_text = if item.age_days == 0 {
                                            self.t(s.today_label)
                                        } else {
                                            format!("{}{}", item.age_days, self.t(s.ago_suffix))
                                        };
                                        ui.allocate_ui_with_layout(
                                            Vec2::new(col_age, 32.0),
                                            Layout::left_to_right(Align::Center),
                                            |ui| {
                                                ui.set_min_width(col_age);
                                                ui.set_max_width(col_age);
                                                ui.label(bidi_text(
                                                    &age_text,
                                                    11.5,
                                                    p.ink_secondary,
                                                ));
                                            },
                                        );

                                        // Tabular physical reclaimable bytes + quiet dedup tag
                                        ui.allocate_ui_with_layout(
                                            Vec2::new(col_size, 32.0),
                                            Layout::top_down(Align::Max),
                                            |ui| {
                                                ui.set_min_width(col_size);
                                                ui.set_max_width(col_size);
                                                ui.label(
                                                    RichText::new(format_bytes(
                                                        item.reclaimable_bytes,
                                                    ))
                                                    .size(12.0)
                                                    .strong()
                                                    .monospace()
                                                    .color(if item.reclaimable_bytes > 0 {
                                                        p.ink_primary
                                                    } else {
                                                        p.ink_muted
                                                    }),
                                                );
                                                if self.biggest_wins_only
                                                    && item.shared_hardlink_bytes > 0
                                                {
                                                    ui.horizontal(|ui| {
                                                        ui.spacing_mut().item_spacing.x = 4.0;
                                                        ui.label(
                                                            RichText::new(format_share_pct(
                                                                item.reclaimable_bytes,
                                                                pool_total_bytes,
                                                            ))
                                                            .size(10.0)
                                                            .monospace()
                                                            .color(p.ink_muted),
                                                        );
                                                        render_neutral_tag(
                                                            ui,
                                                            &p,
                                                            &format!(
                                                                "{} {}",
                                                                self.t(s.hardlink_dedup_pill),
                                                                format_bytes(
                                                                    item.shared_hardlink_bytes
                                                                )
                                                            ),
                                                        );
                                                    });
                                                } else if self.biggest_wins_only {
                                                    ui.label(
                                                        RichText::new(format_share_pct(
                                                            item.reclaimable_bytes,
                                                            pool_total_bytes,
                                                        ))
                                                        .size(10.0)
                                                        .monospace()
                                                        .color(p.ink_muted),
                                                    );
                                                } else if item.shared_hardlink_bytes > 0 {
                                                    render_neutral_tag(
                                                        ui,
                                                        &p,
                                                        &format!(
                                                            "{} {}",
                                                            self.t(s.hardlink_dedup_pill),
                                                            format_bytes(
                                                                item.shared_hardlink_bytes
                                                            )
                                                        ),
                                                    );
                                                }
                                            },
                                        );

                                        // Crisp semantic status indicator (dot + text, zero glowing boxes)
                                        let (badge_txt, dot_color, txt_color) =
                                            safety_status_style(item.safety, &p, s);
                                        ui.allocate_ui_with_layout(
                                            Vec2::new(col_safety, 32.0),
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                ui.set_min_width(col_safety);
                                                ui.set_max_width(col_safety);
                                                render_status_indicator(
                                                    ui,
                                                    dot_color,
                                                    txt_color,
                                                    &self.t(badge_txt),
                                                );
                                            },
                                        );
                                    });
                                })
                                .response;

                            if is_inspected {
                                ui.painter().rect_filled(
                                    Rect::from_min_size(
                                        resp.rect.min,
                                        Vec2::new(2.5, resp.rect.height()),
                                    ),
                                    CornerRadius::ZERO,
                                    p.accent,
                                );
                            }

                            let click_resp = resp.interact(Sense::click());
                            if click_resp.hovered() {
                                ui.painter().rect_stroke(
                                    resp.rect,
                                    CornerRadius::ZERO,
                                    Stroke::new(1.0, p.border_strong),
                                    StrokeKind::Inside,
                                );
                            }
                            if click_resp.clicked() {
                                self.inspected_id = Some(item.id.clone());
                            }

                            ui.painter().line_segment(
                                [
                                    Pos2::new(resp.rect.min.x, resp.rect.max.y),
                                    Pos2::new(resp.rect.max.x, resp.rect.max.y),
                                ],
                                Stroke::new(1.0, p.hairline),
                            );
                        }
                    });
            });
    }

    fn render_inspector_panel(&mut self, ui: &mut Ui) {
        let s = Strings::for_lang(self.lang);
        let p = *self.palette();
        let inspected: Option<CandidateItem> = self.scan_report.as_ref().and_then(|r| {
            self.inspected_id
                .as_deref()
                .and_then(|id| r.items.iter().find(|i| i.id == id).cloned())
        });

        egui::Panel::right("inspector_panel")
            .default_size(365.0)
            .min_size(300.0)
            .resizable(true)
            .frame(
                egui::Frame::new()
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0, p.hairline))
                    .inner_margin(Margin::symmetric(14, 12)),
            )
            .show(ui, |ui| {
                ui.label(bidi_text(&self.t(s.inspector_title), 13.0, p.ink_primary));
                ui.add_space(6.0);

                let Some(item) = inspected else {
                    theme::sub_card_frame(&p).show(ui, |ui| {
                        ui.label(bidi_text(&self.t(s.inspector_empty), 11.5, p.ink_secondary));
                    });
                    return;
                };

                ScrollArea::vertical()
                    .id_salt("inspector_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        // Neutral ecosystem tag + semantic dot-and-text status
                        let (badge_txt, dot_color, txt_color) =
                            safety_status_style(item.safety, &p, s);
                        ui.horizontal_wrapped(|ui| {
                            render_neutral_tag(ui, &p, &sanitize_for_display(&item.ecosystem));
                            render_status_indicator(ui, dot_color, txt_color, &self.t(badge_txt));
                        });
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(sanitize_for_display(&item.label))
                                .size(14.5)
                                .strong()
                                .color(p.ink_primary),
                        );

                        if item.is_reparse_root {
                            ui.add_space(4.0);
                            theme::tinted_frame(p.danger_soft, p.danger).show(ui, |ui| {
                                ui.label(bidi_text(&self.t(s.reparse_warning), 11.0, p.danger));
                            });
                        }

                        ui.add_space(8.0);

                        // 1. Exact Path with 1-click Copy
                        let path_clean = sanitize_path_for_display(&item.path);
                        theme::sub_card_frame(&p).show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(bidi_text(
                                    &self.t(s.inspector_full_path),
                                    10.5,
                                    p.ink_muted,
                                ));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    let copied = self.is_copied("exact_path");
                                    let btn_lbl = if copied {
                                        self.t(s.copied_btn)
                                    } else {
                                        self.t(s.copy_btn)
                                    };
                                    let btn = egui::Button::new(
                                        RichText::new(btn_lbl).size(10.5).color(if copied {
                                            p.safe
                                        } else {
                                            p.ink_primary
                                        }),
                                    )
                                    .fill(p.elevated)
                                    .stroke(Stroke::new(1.0, p.border_strong))
                                    .corner_radius(CornerRadius::same(4));
                                    if ui.add(btn).clicked() {
                                        self.copy_with_feedback(
                                            ui.ctx(),
                                            "exact_path",
                                            path_clean.clone(),
                                        );
                                    }
                                });
                            });
                            ui.add_space(3.0);
                            ui.label(
                                RichText::new(&path_clean)
                                    .size(11.0)
                                    .monospace()
                                    .color(p.ink_primary),
                            );
                        });

                        ui.add_space(8.0);

                        // 2. Safety Verification Proof
                        theme::sub_card_frame(&p).show(ui, |ui| {
                            ui.label(bidi_text(
                                &self.t(s.inspector_why_safe),
                                11.5,
                                p.ink_primary,
                            ));
                            ui.add_space(3.0);
                            ui.label(
                                RichText::new(sanitize_for_display(&item.safety_reason))
                                    .size(11.0)
                                    .color(p.ink_secondary),
                            );
                            ui.add_space(6.0);
                            inspector_kv(
                                ui,
                                &p,
                                &self.t(s.inspector_anchor_proof),
                                &sanitize_for_display(&item.anchor_proof),
                                p.ink_primary,
                                false,
                            );
                            inspector_kv(
                                ui,
                                &p,
                                &self.t(s.inspector_rule_id),
                                &sanitize_for_display(&item.rule_id),
                                p.accent,
                                true,
                            );
                            let last_str = format!(
                                "{}d (epoch {})",
                                item.age_days, item.last_active_epoch_secs
                            );
                            inspector_kv(
                                ui,
                                &p,
                                &self.t(s.inspector_last_active),
                                &last_str,
                                p.ink_secondary,
                                true,
                            );
                            if let Some(lock_detail) = &item.active_lock_detail {
                                ui.add_space(3.0);
                                inspector_kv(
                                    ui,
                                    &p,
                                    &self.t(s.inspector_lock_detail),
                                    &sanitize_for_display(lock_detail),
                                    p.danger,
                                    false,
                                );
                            }
                        });

                        ui.add_space(8.0);

                        // 3. NTFS Disk Accounting Table
                        theme::sub_card_frame(&p).show(ui, |ui| {
                            ui.label(bidi_text(
                                &self.t(s.inspector_ntfs_title),
                                11.5,
                                p.ink_primary,
                            ));
                            ui.add_space(4.0);
                            inspector_kv(
                                ui,
                                &p,
                                &self.t(s.inspector_logical),
                                &format_bytes(item.logical_bytes),
                                p.ink_secondary,
                                true,
                            );
                            inspector_kv(
                                ui,
                                &p,
                                &self.t(s.inspector_physical),
                                &format_bytes(item.physical_bytes),
                                p.ink_primary,
                                true,
                            );
                            inspector_kv(
                                ui,
                                &p,
                                &self.t(s.inspector_reclaimable),
                                &format_bytes(item.reclaimable_bytes),
                                p.ink_primary,
                                true,
                            );
                            inspector_kv(
                                ui,
                                &p,
                                &self.t(s.inspector_hardlinks),
                                &format!(
                                    "{} ({} files)",
                                    format_bytes(item.shared_hardlink_bytes),
                                    item.hardlinked_files
                                ),
                                if item.shared_hardlink_bytes > 0 {
                                    p.warn
                                } else {
                                    p.ink_secondary
                                },
                                true,
                            );
                            inspector_kv(
                                ui,
                                &p,
                                &self.t(s.inspector_files),
                                &item.file_count.to_string(),
                                p.ink_primary,
                                true,
                            );
                        });

                        ui.add_space(8.0);

                        // 4. Rebuild Command + Working 1-Click Copy
                        let safe_cmd = sanitize_rebuild_command(&item.rebuild_command);
                        theme::sub_card_frame(&p).show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(bidi_text(
                                    &self.t(s.inspector_rebuild_cmd),
                                    11.5,
                                    p.ink_primary,
                                ));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    let copied = self.is_copied("rebuild_cmd");
                                    let label = if copied {
                                        self.t(s.copied_btn)
                                    } else {
                                        self.t(s.copy_btn)
                                    };
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new(label).size(10.5).color(if copied {
                                                    p.safe
                                                } else {
                                                    p.ink_primary
                                                }),
                                            )
                                            .fill(p.elevated)
                                            .stroke(Stroke::new(1.0, p.border_strong))
                                            .corner_radius(CornerRadius::same(4)),
                                        )
                                        .clicked()
                                    {
                                        self.copy_with_feedback(
                                            ui.ctx(),
                                            "rebuild_cmd",
                                            safe_cmd.clone(),
                                        );
                                    }
                                });
                            });
                            ui.add_space(4.0);
                            egui::Frame::new()
                                .fill(p.surface)
                                .stroke(Stroke::new(1.0, p.hairline))
                                .corner_radius(CornerRadius::same(4))
                                .inner_margin(Margin::symmetric(8, 6))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(&safe_cmd)
                                            .size(11.0)
                                            .monospace()
                                            .color(p.ink_primary),
                                    );
                                });
                        });

                        ui.add_space(10.0);

                        // 5. Pin / Keep Toggle (Windows 11 secondary/accent button, zero purple neon)
                        let is_pinned = item.safety == SafetyClass::PinnedKeep;
                        let pin_text = if is_pinned {
                            self.t(s.unpin_keep_btn)
                        } else {
                            self.t(s.pin_keep_btn)
                        };
                        let pin_btn = egui::Button::new(bidi_text(
                            &pin_text,
                            12.0,
                            if is_pinned { p.accent } else { p.ink_primary },
                        ))
                        .fill(if is_pinned { p.accent_soft } else { p.elevated })
                        .stroke(Stroke::new(
                            1.0,
                            if is_pinned { p.accent } else { p.border_strong },
                        ))
                        .corner_radius(CornerRadius::same(5))
                        .min_size(Vec2::new(ui.available_width(), 30.0));
                        if ui.add(pin_btn).clicked() {
                            self.toggle_pin(&item);
                        }
                    });
            });
    }

    fn render_dry_run_modal(&mut self, ctx: &egui::Context) {
        if !self.show_dry_run_modal {
            return;
        }
        let Some(plan) = self.pending_plan.clone() else {
            self.show_dry_run_modal = false;
            return;
        };
        let s = Strings::for_lang(self.lang);
        let p = *self.palette();

        let modal = egui::Modal::new(egui::Id::unique("dry_run_modal"))
            .backdrop_color(p.backdrop)
            .frame(
                egui::Frame::new()
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0, p.border_strong))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(20)),
            );

        modal.show(ctx, |ui| {
            ui.set_min_width(640.0);
            ui.set_max_width(720.0);

            ui.horizontal(|ui| {
                draw_brand_logo(ui, &p, 30.0);
                ui.vertical(|ui| {
                    ui.label(bidi_text(&self.t(s.modal_title), 16.0, p.ink_primary));
                    ui.label(bidi_text(&self.t(s.modal_subtitle), 11.5, p.ink_secondary));
                });
            });

            ui.add_space(12.0);

            // Cryptographic SHA-256 Plan Hash box
            let clean_hash = sanitize_for_display(&plan.plan_sha256);
            theme::sub_card_frame(&p).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(bidi_text(
                        &self.t(s.modal_hash_label),
                        11.0,
                        p.ink_secondary,
                    ));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let copied = self.is_copied("plan_hash");
                        if ui
                            .small_button(if copied {
                                self.t(s.copied_btn)
                            } else {
                                self.t(s.copy_btn)
                            })
                            .clicked()
                        {
                            self.copy_with_feedback(ctx, "plan_hash", clean_hash.clone());
                        }
                    });
                });
                ui.add_space(4.0);
                let mut hash_ro = clean_hash;
                ui.add(
                    egui::TextEdit::singleline(&mut hash_ro)
                        .font(FontId::monospace(11.5))
                        .background_color(p.surface)
                        .text_color(p.ink_primary)
                        .desired_width(f32::INFINITY)
                        .interactive(true),
                );
            });

            ui.add_space(10.0);

            // Flat 3-column summary metrics strip (strictly bound to plan.mode_hint!)
            let mode_text = match plan.mode_hint {
                CleanupMode::RecycleBin => self.t(s.mode_recycle_bin),
                CleanupMode::FastPurge => self.t(s.mode_fast_purge),
            };
            let modal_metrics = [
                (
                    self.t(s.modal_items_label),
                    plan.entries.len().to_string(),
                    self.t(s.modal_sub_verified),
                    p.ink_primary,
                ),
                (
                    self.t(s.modal_total_label),
                    format_bytes(plan.total_expected_reclaimable_bytes),
                    self.t(s.modal_sub_physical),
                    p.accent,
                ),
                (
                    self.t(s.modal_mode_label),
                    mode_text,
                    self.t(s.modal_sub_reverified),
                    if plan.mode_hint == CleanupMode::RecycleBin {
                        p.safe
                    } else {
                        p.warn
                    },
                ),
            ];
            render_metrics_strip(ui, &p, &modal_metrics);

            ui.add_space(10.0);

            // Planned targets list displaying sanitized CANONICAL paths
            theme::sub_card_frame(&p).show(ui, |ui| {
                ScrollArea::vertical()
                    .id_salt("modal_entries_scroll")
                    .max_height(180.0)
                    .show(ui, |ui| {
                        for entry in &plan.entries {
                            let canonical_clean = canonical_display_path(&entry.path);
                            ui.horizontal(|ui| {
                                render_neutral_tag(
                                    ui,
                                    &p,
                                    &truncate_chars_safe(&entry.rule_id, 22),
                                );
                                ui.label(
                                    RichText::new(shorten_path_safe(&canonical_clean, 56))
                                        .size(11.0)
                                        .monospace()
                                        .color(p.ink_primary),
                                )
                                .on_hover_text(&canonical_clean);
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(
                                        RichText::new(format_bytes(
                                            entry.expected_reclaimable_bytes,
                                        ))
                                        .size(11.5)
                                        .strong()
                                        .monospace()
                                        .color(p.ink_primary),
                                    );
                                });
                            });
                        }
                        if plan.entries.is_empty() {
                            ui.label(
                                RichText::new("Dry-run plan ready (0 entries selected).")
                                    .size(11.5)
                                    .color(p.ink_secondary),
                            );
                        }
                    });
            });

            ui.add_space(10.0);

            // Calm Safety Guarantees checklist
            theme::tinted_frame(p.safe_soft, p.hairline).show(ui, |ui| {
                ui.label(bidi_text(&self.t(s.modal_checks_title), 11.5, p.safe));
                ui.add_space(3.0);
                for check in [
                    s.modal_check_reparse,
                    s.modal_check_blocklist,
                    s.modal_check_toctou,
                ] {
                    ui.horizontal(|ui| {
                        let (icon_rect, _) =
                            ui.allocate_exact_size(Vec2::new(14.0, 14.0), Sense::hover());
                        draw_check_icon(ui.painter(), icon_rect.center(), p.safe);
                        ui.label(bidi_text(&self.t(check), 11.5, p.ink_primary));
                    });
                }
            });

            ui.add_space(14.0);

            // Action buttons
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let confirm_btn = egui::Button::new(bidi_text(
                    &self.t(s.modal_confirm_execute),
                    12.5,
                    p.accent_on_fill,
                ))
                .fill(p.accent_fill)
                .stroke(Stroke::new(1.0, p.accent_fill))
                .corner_radius(CornerRadius::same(6))
                .min_size(Vec2::new(158.0, 32.0));
                if ui.add(confirm_btn).clicked() {
                    self.start_execute_plan();
                }

                let cancel_btn =
                    egui::Button::new(bidi_text(&self.t(s.modal_cancel), 12.0, p.ink_secondary))
                        .fill(p.elevated)
                        .stroke(Stroke::new(1.0, p.border_strong))
                        .corner_radius(CornerRadius::same(6))
                        .min_size(Vec2::new(96.0, 32.0));
                if ui.add(cancel_btn).clicked() {
                    self.show_dry_run_modal = false;
                }
            });
        });
    }
}

#[cfg(windows)]
impl eframe::App for BuildReapApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.render_ui(ui);
    }
}

// ───────────────────────────── Drawing Helpers ─────────────────────────────

fn draw_brand_logo(ui: &mut Ui, p: &ThemePalette, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(size, size), Sense::hover());
    let painter = ui.painter();
    let c = rect.center();
    let r = size * 0.46;

    painter.rect_filled(rect, CornerRadius::same(6), p.accent_soft);
    painter.rect_stroke(
        rect,
        CornerRadius::same(6),
        Stroke::new(1.0, p.hairline),
        StrokeKind::Inside,
    );

    let shield = vec![
        Pos2::new(c.x, c.y - r * 0.68),
        Pos2::new(c.x + r * 0.56, c.y - r * 0.38),
        Pos2::new(c.x + r * 0.48, c.y + r * 0.16),
        Pos2::new(c.x, c.y + r * 0.68),
        Pos2::new(c.x - r * 0.48, c.y + r * 0.16),
        Pos2::new(c.x - r * 0.56, c.y - r * 0.38),
    ];
    painter.add(egui::Shape::convex_polygon(
        shield,
        Color32::TRANSPARENT,
        Stroke::new(1.5, p.accent),
    ));

    painter.line_segment(
        [
            Pos2::new(c.x - r * 0.26, c.y + r * 0.20),
            Pos2::new(c.x + r * 0.28, c.y - r * 0.22),
        ],
        Stroke::new(1.9, p.accent),
    );
    painter.circle_filled(
        Pos2::new(c.x + r * 0.22, c.y - r * 0.16),
        r * 0.09,
        p.ink_primary,
    );
}

fn render_theme_toggle_button(
    ui: &mut Ui,
    p: &ThemePalette,
    current_mode: ThemeMode,
    label: &str,
) -> egui::Response {
    let btn_frame = egui::Frame::new()
        .fill(p.elevated)
        .stroke(Stroke::new(1.0, p.border_strong))
        .corner_radius(CornerRadius::same(5))
        .inner_margin(Margin::symmetric(9, 5));

    let inner = btn_frame.show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 5.0;
            let (icon_rect, _) = ui.allocate_exact_size(Vec2::new(13.0, 13.0), Sense::hover());
            draw_theme_icon(
                ui.painter(),
                icon_rect.center(),
                current_mode,
                p.ink_primary,
            );
            ui.label(bidi_text(label, 11.5, p.ink_primary));
        });
    });
    let resp = inner.response.interact(Sense::click());
    if resp.hovered() {
        ui.painter().rect_stroke(
            resp.rect,
            CornerRadius::same(5),
            Stroke::new(1.0, p.accent),
            StrokeKind::Inside,
        );
    }
    resp
}

fn draw_theme_icon(painter: &egui::Painter, center: Pos2, current_mode: ThemeMode, color: Color32) {
    if current_mode.is_dark() {
        // Vector sun icon (clicking switches to Light)
        painter.circle_stroke(center, 2.8, Stroke::new(1.3, color));
        for i in 0..8 {
            let angle = (i as f32) * std::f32::consts::FRAC_PI_4;
            let p1 = Pos2::new(center.x + angle.cos() * 4.2, center.y + angle.sin() * 4.2);
            let p2 = Pos2::new(center.x + angle.cos() * 5.6, center.y + angle.sin() * 5.6);
            painter.line_segment([p1, p2], Stroke::new(1.2, color));
        }
    } else {
        // Clean half-contrast circle glyph (clicking switches to Dark)
        painter.circle_stroke(center, 4.6, Stroke::new(1.3, color));
        painter.line_segment(
            [
                Pos2::new(center.x, center.y - 4.4),
                Pos2::new(center.x, center.y + 4.4),
            ],
            Stroke::new(1.2, color),
        );
        painter.circle_filled(Pos2::new(center.x + 1.8, center.y), 2.1, color);
    }
}

fn draw_lock_icon(painter: &egui::Painter, center: Pos2, color: Color32) {
    let body = Rect::from_center_size(Pos2::new(center.x, center.y + 2.0), Vec2::new(10.0, 8.0));
    painter.rect_filled(body, CornerRadius::same(2), color);
    painter.circle_stroke(
        Pos2::new(center.x, center.y - 3.0),
        3.2,
        Stroke::new(1.5, color),
    );
}

fn draw_check_icon(painter: &egui::Painter, center: Pos2, color: Color32) {
    let stroke = Stroke::new(1.8, color);
    let p1 = Pos2::new(center.x - 4.5, center.y + 0.2);
    let p2 = Pos2::new(center.x - 1.2, center.y + 3.6);
    let p3 = Pos2::new(center.x + 4.8, center.y - 3.4);
    painter.line_segment([p1, p2], stroke);
    painter.line_segment([p2, p3], stroke);
}

fn bidi_text(text: &str, size: f32, color: Color32) -> egui::text::LayoutJob {
    i18n::bidi_layout_job(text, FontId::proportional(size), color)
}

/// Restrained monochromatic rectangular tag (replaces rainbow ecosystem pills).
fn render_neutral_tag(ui: &mut Ui, p: &ThemePalette, text: &str) {
    egui::Frame::new()
        .fill(p.tag_bg)
        .stroke(Stroke::new(1.0, p.tag_border))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(bidi_text(text, 10.5, p.tag_fg));
        });
}

/// Crisp semantic status indicator: subtle vector dot + semantic text (zero glowing box).
fn render_status_indicator(ui: &mut Ui, dot_color: Color32, text_color: Color32, label: &str) {
    let is_rtl = label
        .chars()
        .any(|c| ('\u{0600}'..='\u{06FF}').contains(&c));
    let dir_layout = if is_rtl {
        Layout::right_to_left(Align::Center)
    } else {
        Layout::left_to_right(Align::Center)
    };
    egui::Frame::new().show(ui, |ui| {
        ui.with_layout(dir_layout, |ui| {
            ui.spacing_mut().item_spacing.x = 5.0;
            let (dot_rect, _) = ui.allocate_exact_size(Vec2::new(7.0, 12.0), Sense::hover());
            ui.painter()
                .circle_filled(dot_rect.center(), 2.8, dot_color);
            ui.label(bidi_text(label, 11.0, text_color));
        });
    });
}

fn render_mode_segment(
    ui: &mut Ui,
    p: &ThemePalette,
    label: &str,
    active: bool,
    dot_color: Color32,
) -> egui::Response {
    let frame = egui::Frame::new()
        .fill(if active {
            p.elevated
        } else {
            Color32::TRANSPARENT
        })
        .stroke(if active {
            Stroke::new(1.0, p.border_strong)
        } else {
            Stroke::NONE
        })
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(10, 5));

    let inner = frame.show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            let (dot_rect, _) = ui.allocate_exact_size(Vec2::new(7.0, 12.0), Sense::hover());
            ui.painter().circle_filled(
                dot_rect.center(),
                2.8,
                if active { dot_color } else { p.ink_muted },
            );
            ui.label(bidi_text(
                label,
                11.5,
                if active {
                    p.ink_primary
                } else {
                    p.ink_secondary
                },
            ));
        });
    });
    inner.response.interact(Sense::click())
}

fn render_drive_badge(ui: &mut Ui, p: &ThemePalette, drive_label: &str) {
    egui::Frame::new()
        .fill(p.recessed)
        .stroke(Stroke::new(1.0, p.hairline))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(6, 1))
        .show(ui, |ui| {
            ui.label(
                RichText::new(drive_label)
                    .size(11.0)
                    .monospace()
                    .color(p.ink_secondary),
            );
        });
}

fn render_rank_badge(ui: &mut Ui, p: &ThemePalette, rank: usize) {
    let is_top = rank <= 3;
    let (fg, bg, border) = if is_top {
        (p.accent, p.accent_soft, p.accent)
    } else {
        (p.ink_secondary, p.recessed, p.hairline)
    };
    egui::Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(5, 0))
        .show(ui, |ui| {
            ui.label(
                RichText::new(format!("#{rank}"))
                    .size(10.0)
                    .monospace()
                    .strong()
                    .color(fg),
            );
        });
}

/// Flat hairline-separated summary metrics strip (zero neon left bars).
fn render_metrics_strip(
    ui: &mut Ui,
    p: &ThemePalette,
    metrics: &[(String, String, String, Color32)],
) {
    if metrics.is_empty() {
        return;
    }
    theme::card_frame(p)
        .inner_margin(Margin::symmetric(0, 0))
        .show(ui, |ui| {
            let count = metrics.len();
            let mut col_rects = Vec::with_capacity(count);
            ui.columns(count, |cols| {
                for (i, (title, value, sub, val_color)) in metrics.iter().enumerate() {
                    let inner = egui::Frame::new()
                        .inner_margin(Margin::symmetric(16, 10))
                        .show(&mut cols[i], |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.label(bidi_text(title, 11.0, p.ink_secondary));
                            ui.add_space(2.0);
                            ui.label(bidi_text(value, 19.5, *val_color));
                            ui.add_space(1.0);
                            ui.label(bidi_text(sub, 10.5, p.ink_muted));
                        });
                    col_rects.push(inner.response.rect);
                }
            });
            for idx in 1..col_rects.len() {
                let x = (col_rects[idx - 1].max.x + col_rects[idx].min.x) * 0.5;
                let y0 = col_rects[idx].min.y + 8.0;
                let y1 = col_rects[idx].max.y - 8.0;
                ui.painter().line_segment(
                    [Pos2::new(x, y0), Pos2::new(x, y1)],
                    Stroke::new(1.0, p.hairline),
                );
            }
        });
}

fn inspector_kv(
    ui: &mut Ui,
    p: &ThemePalette,
    key: &str,
    val: &str,
    val_color: Color32,
    monospace_val: bool,
) {
    ui.horizontal(|ui| {
        ui.label(bidi_text(key, 11.0, p.ink_muted));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let truncated = truncate_chars_safe(val, 36);
            let mut rich = RichText::new(&truncated)
                .size(11.0)
                .strong()
                .color(val_color);
            if monospace_val {
                rich = rich.monospace();
            }
            let resp = ui.label(rich);
            if val.chars().count() > 36 {
                resp.on_hover_text(val);
            }
        });
    });
}

fn safety_status_style(
    safety: SafetyClass,
    p: &ThemePalette,
    s: &Strings,
) -> (&'static str, Color32, Color32) {
    match safety {
        SafetyClass::SafeStale => (s.badge_safe_stale, p.safe, p.safe),
        SafetyClass::ReviewFirst => (s.badge_review_first, p.warn, p.warn),
        SafetyClass::PinnedKeep => (s.badge_pinned, p.accent, p.accent),
        SafetyClass::LockedActive => (s.badge_locked, p.danger, p.danger),
    }
}

fn total_reclaimable_pool(items: &[CandidateItem]) -> u64 {
    items
        .iter()
        .filter(|i| {
            matches!(i.safety, SafetyClass::SafeStale | SafetyClass::ReviewFirst)
                && !i.is_reparse_root
        })
        .map(|i| i.reclaimable_bytes)
        .sum()
}

fn select_biggest_wins_indices(
    items: &[CandidateItem],
    candidate_indices: &[usize],
    limit: usize,
) -> Vec<usize> {
    let mut ranked: Vec<usize> = candidate_indices
        .iter()
        .copied()
        .filter(|&idx| {
            let item = &items[idx];
            item.reclaimable_bytes > 0
                && matches!(
                    item.safety,
                    SafetyClass::SafeStale | SafetyClass::ReviewFirst
                )
                && !item.is_reparse_root
        })
        .collect();

    ranked.sort_by(|&a, &b| {
        let ia = &items[a];
        let ib = &items[b];
        ib.reclaimable_bytes
            .cmp(&ia.reclaimable_bytes)
            .then_with(|| ib.physical_bytes.cmp(&ia.physical_bytes))
            .then_with(|| ib.age_days.cmp(&ia.age_days))
            .then_with(|| ia.id.cmp(&ib.id))
    });
    ranked.truncate(limit);
    ranked
}

fn format_share_pct(item_bytes: u64, total_bytes: u64) -> String {
    if total_bytes == 0 || item_bytes == 0 {
        return "0.0%".to_string();
    }
    let pct = (item_bytes as f64 / total_bytes as f64) * 100.0;
    if pct < 0.05 {
        "<0.1%".to_string()
    } else {
        format!("{pct:.1}%")
    }
}

fn format_signed_bytes(delta: i64) -> String {
    if delta >= 0 {
        format!("+{}", format_bytes(delta as u64))
    } else {
        format!("-{}", format_bytes(delta.unsigned_abs()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock_candidate(
        id: &str,
        reclaimable_bytes: u64,
        physical_bytes: u64,
        age_days: u64,
        safety: SafetyClass,
        is_reparse_root: bool,
    ) -> CandidateItem {
        CandidateItem {
            id: id.to_string(),
            path: PathBuf::from(format!("C:\\DevWorkspace\\{id}\\target")),
            project_root: Some(PathBuf::from(format!("C:\\DevWorkspace\\{id}"))),
            anchor_proof: "anchor: Cargo.toml".to_string(),
            rule_id: "rust-cargo-target".to_string(),
            ecosystem: "Rust".to_string(),
            label: format!("{id}/target"),
            category: ArtifactCategory::ProjectArtifact,
            safety,
            safety_reason: "Stale".to_string(),
            rebuild_command: "cargo build".to_string(),
            logical_bytes: physical_bytes,
            physical_bytes,
            reclaimable_bytes,
            shared_hardlink_bytes: 0,
            file_count: 10,
            hardlinked_files: 0,
            last_active_epoch_secs: 1_700_000_000,
            age_days,
            active_lock_detail: None,
            is_reparse_root,
        }
    }

    #[test]
    fn biggest_wins_filters_zero_and_shielded_and_sorts_strictly_desc() {
        let items = vec![
            mock_candidate("small", 100, 100, 90, SafetyClass::SafeStale, false),
            mock_candidate("zero", 0, 500, 30, SafetyClass::SafeStale, false),
            mock_candidate(
                "pinned_huge",
                9_999,
                9_999,
                60,
                SafetyClass::PinnedKeep,
                false,
            ),
            mock_candidate(
                "locked_huge",
                8_888,
                8_888,
                60,
                SafetyClass::LockedActive,
                false,
            ),
            mock_candidate(
                "reparse_huge",
                7_777,
                7_777,
                60,
                SafetyClass::SafeStale,
                true,
            ),
            mock_candidate("win1", 5_000, 5_000, 20, SafetyClass::SafeStale, false),
            mock_candidate("win2", 3_000, 3_500, 5, SafetyClass::ReviewFirst, false),
            mock_candidate(
                "win3_newer",
                2_000,
                2_000,
                10,
                SafetyClass::SafeStale,
                false,
            ),
            mock_candidate(
                "win3_older",
                2_000,
                2_000,
                45,
                SafetyClass::SafeStale,
                false,
            ),
        ];
        let all_idx: Vec<usize> = (0..items.len()).collect();

        let ranked = select_biggest_wins_indices(&items, &all_idx, 3);
        let ids: Vec<&str> = ranked.iter().map(|&i| items[i].id.as_str()).collect();
        assert_eq!(ids, vec!["win1", "win2", "win3_older"]);

        let pool = total_reclaimable_pool(&items);
        assert_eq!(pool, 5_000 + 3_000 + 2_000 + 2_000 + 100);
    }

    #[test]
    fn share_percentage_formats_quietly_and_handles_edge_cases() {
        assert_eq!(format_share_pct(0, 1000), "0.0%");
        assert_eq!(format_share_pct(500, 0), "0.0%");
        assert_eq!(format_share_pct(1, 100_000), "<0.1%");
        assert_eq!(format_share_pct(250, 1000), "25.0%");
        assert_eq!(format_share_pct(1000, 1000), "100.0%");
    }

    #[test]
    fn gui_headless_renders_light_dark_arabic_dryrun_and_sanitizes_adversarial_inputs() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let ws = tmp.path().join("workspace");
        let data_dir = tmp.path().join("data");
        std::fs::create_dir_all(&ws).expect("mkdir ws");
        std::fs::create_dir_all(&data_dir).expect("mkdir data");

        // Real Rust project fixture on disk so build_dry_run_plan & canonical_display_path succeed!
        let proj = ws.join("aurora-engine");
        let target = proj.join("target");
        std::fs::create_dir_all(target.join("debug").join(".fingerprint")).expect("mkdir target");
        std::fs::write(
            proj.join("Cargo.toml"),
            "[package]\nname = \"aurora-engine\"\nversion = \"0.1.0\"\n",
        )
        .expect("Cargo.toml");
        std::fs::write(
            target.join("CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55",
        )
        .expect("CACHEDIR.TAG");

        let mut spoofed = mock_candidate(
            "aurora",
            640 * 1024 * 1024,
            640 * 1024 * 1024,
            68,
            SafetyClass::SafeStale,
            false,
        );
        spoofed.path = target.clone();
        spoofed.project_root = Some(proj.clone());
        spoofed.label = "aurora-engine/\u{202E}fdp.exe\x1b]52;c;evil\x07target".to_string();
        spoofed.rebuild_command = "cargo build\r\ncalc.exe\u{202E}".to_string();

        let locked = mock_candidate(
            "locked",
            128 * 1024 * 1024,
            128 * 1024 * 1024,
            0,
            SafetyClass::LockedActive,
            false,
        );

        let report = ScanReport {
            scanned_roots: vec![ws.clone()],
            started_at_utc: "2026-12-29T12:00:00Z".to_string(),
            duration_ms: 24,
            dirs_visited: 42,
            total_logical_bytes: 768 * 1024 * 1024,
            total_physical_bytes: 768 * 1024 * 1024,
            total_reclaimable_bytes: 640 * 1024 * 1024,
            safe_stale_reclaimable_bytes: 640 * 1024 * 1024,
            items: vec![spoofed.clone(), locked],
            warnings: vec![],
        };

        let ctx = egui::Context::default();
        let mut app = BuildReapApp::new_with_report_for_test(
            &ctx,
            report,
            data_dir,
            ThemeMode::Light,
            Language::English,
        );

        // 1. Validate add_root_input rejects missing path and accepts valid folder
        app.add_root_input = tmp
            .path()
            .join("missing_folder")
            .to_string_lossy()
            .into_owned();
        assert!(!app.try_add_scan_root());
        assert!(app.status_error.is_some());

        let extra_dir = tmp.path().join("extra_projects");
        std::fs::create_dir_all(&extra_dir).expect("mkdir extra");
        app.add_root_input = extra_dir.to_string_lossy().into_owned();
        assert!(app.try_add_scan_root());
        assert!(app.status_error.is_none());
        assert!(app.roots.contains(&extra_dir));

        // 2. Validate clipboard sanitization on copy_with_feedback
        app.copy_with_feedback(&ctx, "rebuild_cmd", spoofed.rebuild_command.clone());
        assert!(app.is_copied("rebuild_cmd"));
        let copied = app.last_copied_text.as_deref().expect("copied text");
        assert!(!buildreap_core::contains_bidi_or_control(copied));
        assert!(!copied.contains('\n') && !copied.contains('\r'));

        // 3. Validate Dry-Run Modal builds signed plan & locks mode_hint
        app.cleanup_mode = CleanupMode::RecycleBin;
        app.open_dry_run_modal();
        assert!(app.show_dry_run_modal);
        assert_eq!(
            app.pending_plan.as_ref().map(|p| p.mode_hint),
            Some(CleanupMode::RecycleBin)
        );

        // 4. Headless render Light and Dark frames and verify canvas pixels match Aegis Native
        let mut renderer = HeadlessRenderer::new();
        app.show_dry_run_modal = false;
        app.set_theme_mode(&ctx, ThemeMode::Light);
        let (w_l, h_l, rgba_l) = renderer.render_frames(
            &ctx,
            1440.0,
            900.0,
            1.0,
            2,
            ThemePalette::LIGHT.canvas,
            |ui| app.render_ui(ui),
        );
        assert_eq!((w_l, h_l), (1440, 900));
        // Light mode average luminance must be bright (> 200)
        let avg_l: u64 = rgba_l
            .as_chunks::<4>()
            .0
            .iter()
            .map(|px| u64::from(px[0]) + u64::from(px[1]) + u64::from(px[2]))
            .sum::<u64>()
            / (u64::from(w_l) * u64::from(h_l) * 3);
        assert!(avg_l > 210, "expected bright Light mode frame, got {avg_l}");

        app.set_theme_mode(&ctx, ThemeMode::Dark);
        app.set_language(Language::Arabic);
        let (_, _, rgba_d) = renderer.render_frames(
            &ctx,
            1440.0,
            900.0,
            1.0,
            2,
            ThemePalette::DARK.canvas,
            |ui| app.render_ui(ui),
        );
        let avg_d: u64 = rgba_d
            .as_chunks::<4>()
            .0
            .iter()
            .map(|px| u64::from(px[0]) + u64::from(px[1]) + u64::from(px[2]))
            .sum::<u64>()
            / (u64::from(w_l) * u64::from(h_l) * 3);
        assert!(
            avg_d < 60,
            "expected calm Graphite Dark mode frame, got {avg_d}"
        );

        // 5. Pin / unpin roundtrip updates item safety & removes from selection
        app.toggle_pin(&spoofed);
        assert!(!app.selected_ids.contains(&spoofed.id));
        let pinned_now = app
            .scan_report
            .as_ref()
            .and_then(|r| r.items.iter().find(|i| i.id == spoofed.id))
            .cloned()
            .expect("item present");
        assert_eq!(pinned_now.safety, SafetyClass::PinnedKeep);
        app.toggle_pin(&pinned_now);
        assert!(!app.selected_ids.contains(&spoofed.id));
    }
}
