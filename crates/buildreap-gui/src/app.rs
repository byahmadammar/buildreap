use crate::i18n::{self, Language, Strings};
use crate::png_writer;
use crate::theme::{self, Palette};
use crate::GuiLaunchOptions;
use buildreap_core::{
    default_ai_and_global_cache_roots, default_scan_roots, format_bytes, query_drive_space,
    scan_with_progress, ArtifactCategory, CandidateItem, DriveSpaceInfo, SafetyClass, ScanOptions,
    ScanProgress, ScanReport,
};
use buildreap_engine::{
    add_keep_path, build_dry_run_plan, execute_cleanup_plan, is_path_pinned, load_keep_list,
    remove_keep_path, CleanupMode, CleanupPlan, CleanupReceipt, KeepList,
};
use egui::{
    Align, Color32, CornerRadius, FontId, Layout, Margin, Pos2, Rect, RichText, ScrollArea, Sense,
    Stroke, StrokeKind, Ui, Vec2, ViewportCommand,
};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

const BIGGEST_WINS_LIMIT: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    All,
    Projects,
    AiCaches,
    Shielded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AgeFilter {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TourStage {
    WaitScan,
    PrepareDashboard,
    WaitCaptureDashboard,
    PrepareAiModels,
    WaitCaptureAiModels,
    PrepareDryRunModal,
    WaitCaptureDryRunModal,
    PrepareArabic,
    WaitCaptureArabic,
    Done,
}

struct ScreenshotTour {
    dir: PathBuf,
    stage: TourStage,
    frames_waited: u32,
    pending_image: Arc<Mutex<Option<Arc<egui::ColorImage>>>>,
    current_filename: &'static str,
    awaiting_callback: bool,
    wait_ticks: u32,
}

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

    // Automated Sandbox Screenshot Tour
    tour: Option<ScreenshotTour>,
}

impl BuildReapApp {
    pub fn new(cc: &eframe::CreationContext<'_>, opts: GuiLaunchOptions) -> Self {
        theme::configure_theme(&cc.egui_ctx);

        let initial_roots = if !opts.initial_roots.is_empty() {
            opts.initial_roots
        } else {
            let mut defaults = default_scan_roots();
            defaults.extend(default_ai_and_global_cache_roots());
            defaults
        };
        let keep_list = load_keep_list(None);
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

        let tour = opts.screenshot_tour_dir.map(ScreenshotTour::new);

        let mut app = Self {
            lang,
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
            tour,
        };

        // Kick off initial scan immediately.
        app.start_scan();
        app
    }

    fn t(&self, text: &str) -> String {
        i18n::tr(self.lang, text)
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

        let pinned_keep_paths: Vec<PathBuf> = self
            .keep_list
            .entries
            .iter()
            .map(|e| e.path.clone())
            .collect();

        let opts = ScanOptions {
            roots: self.roots.clone(),
            min_age_secs: 14 * 86_400,
            include_ai_caches: true,
            include_global_caches: true,
            include_recent_as_review: true,
            pinned_keep_paths,
            max_depth: Some(12),
        };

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

    fn poll_background_tasks(&mut self, ctx: &egui::Context) {
        // Poll scan channel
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
                self.scanning = false;
                self.scan_rx = None;
                self.scan_progress = None;
                // Auto-select safe stale items and focus first interesting item.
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
                        .find(|i| i.safety == SafetyClass::SafeStale)
                        .or_else(|| report.items.first())
                        .map(|i| i.id.clone());
                }
                self.scan_report = Some(Arc::new(report));
                self.refresh_drive_info();
                if self.rescan_pending {
                    self.rescan_pending = false;
                    self.start_scan();
                    ctx.request_repaint();
                }
            } else {
                ctx.request_repaint();
            }
        }

        // Poll cleanup execution channel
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
                        self.status_error = Some(e);
                    }
                }
            } else {
                ctx.request_repaint();
            }
        }

        // Clear transient copy toast after 2s.
        if let Some((_, ts)) = &self.copied_marker {
            if ts.elapsed().as_secs_f32() > 2.0 {
                self.copied_marker = None;
            }
        }
    }

    fn selected_items(&self) -> Vec<CandidateItem> {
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

    fn selected_reclaimable_bytes(&self) -> u64 {
        self.selected_items()
            .iter()
            .map(|i| i.reclaimable_bytes)
            .sum()
    }

    fn open_dry_run_modal(&mut self) {
        if let Some(ref warn) = self.keep_list.warning {
            self.status_error = Some(format!(
                "Refusing cleanup while keep_list.json is unreadable or corrupt: {}",
                warn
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
                self.status_error = Some(e.to_string());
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
                warn
            ));
            return;
        }
        let Some(plan) = self.pending_plan.clone() else {
            return;
        };
        // Always execute strictly in the mode the plan was cryptographically signed for (`BR-C2`).
        let mode = plan.mode_hint;
        let require_safe_stale_only = plan
            .entries
            .iter()
            .all(|e| e.safety == SafetyClass::SafeStale);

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
                None,
                Some(&move |done: usize, total: usize, path: &Path| {
                    let _ = tx_prog.send(ExecMsg::Progress {
                        done,
                        total,
                        current: path.display().to_string(),
                    });
                }),
            )
            .map_err(|e| e.to_string());
            let _ = tx.send(ExecMsg::Finished(result));
        });
    }

    fn toggle_pin(&mut self, item: &CandidateItem) {
        let target = item.project_root.as_deref().unwrap_or(item.path.as_path());
        if item.safety == SafetyClass::PinnedKeep {
            let unpin_res = remove_keep_path(target, None).and_then(|updated| {
                if item.path.as_path() != target {
                    remove_keep_path(&item.path, None)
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
                        target.display()
                    ));
                    if self.scanning {
                        self.rescan_pending = true;
                    } else {
                        self.start_scan();
                    }
                }
                Err(e) => self.status_error = Some(e.to_string()),
            }
        } else {
            match add_keep_path(target, Some("Pinned from BuildReap GUI".to_string()), None) {
                Ok(updated) => {
                    self.keep_list = updated;
                    self.status_notice = Some(format!("Pinned: {}", target.display()));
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
                Err(e) => self.status_error = Some(e.to_string()),
            }
        }
    }

    fn filtered_indices(&self) -> Vec<usize> {
        let Some(report) = &self.scan_report else {
            return Vec::new();
        };
        let min_days = self.age_filter.min_days();
        let q = self.search_query.trim().to_ascii_lowercase();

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
                        item.label,
                        item.ecosystem,
                        item.rule_id,
                        item.path.display()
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

        // Sort largest true reclaimable first, then oldest.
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
        ctx.copy_text(text);
        self.copied_marker = Some((key.to_string(), Instant::now()));
    }

    fn is_copied(&self, key: &str) -> bool {
        self.copied_marker.as_ref().is_some_and(|(k, _)| k == key)
    }

    /// Drives the deterministic 4-shot Sandbox Screenshot Tour.
    fn advance_screenshot_tour(&mut self, ctx: &egui::Context) {
        let Some(tour) = self.tour.as_mut() else {
            return;
        };
        if tour.stage == TourStage::Done {
            return;
        }
        // Keep rendering continuously so animations and frame delays advance deterministically.
        ctx.request_repaint();

        // First drain any pending screenshot image written by the egui callback.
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
                    TourStage::WaitCaptureDashboard => TourStage::PrepareAiModels,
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

        // State machine transitions
        let stage = tour.stage;
        match stage {
            TourStage::WaitScan => {
                if !self.scanning && self.scan_report.is_some() {
                    tour.stage = TourStage::PrepareDashboard;
                    tour.frames_waited = 0;
                }
            }
            TourStage::PrepareDashboard => {
                self.lang = Language::English;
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
                        .filter(|i| {
                            matches!(i.safety, SafetyClass::SafeStale | SafetyClass::ReviewFirst)
                        })
                        .max_by_key(|i| i.reclaimable_bytes)
                        .or_else(|| report.items.first())
                        .map(|i| i.id.clone());
                }
                if let Some(t) = self.tour.as_mut() {
                    t.stage = TourStage::WaitCaptureDashboard;
                    t.frames_waited = 0;
                    t.current_filename = "buildreap-gui-dashboard.png";
                }
            }
            TourStage::PrepareAiModels => {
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
                self.lang = Language::English;
                self.active_tab = ActiveTab::All;
                // Build real cryptographic dry-run plan for selected items.
                let selected = self.selected_items();
                if !selected.is_empty() {
                    let allow_review = selected
                        .iter()
                        .any(|i| i.safety == SafetyClass::ReviewFirst);
                    if let Ok(plan) = build_dry_run_plan(&selected, self.cleanup_mode, allow_review)
                    {
                        self.pending_plan = Some(plan);
                        self.show_dry_run_modal = true;
                    }
                }
                if let Some(t) = self.tour.as_mut() {
                    t.stage = TourStage::WaitCaptureDryRunModal;
                    t.frames_waited = 0;
                    t.current_filename = "buildreap-gui-dryrun-modal.png";
                }
            }
            TourStage::PrepareArabic => {
                self.lang = Language::Arabic;
                self.active_tab = ActiveTab::All;
                self.show_dry_run_modal = false;
                if let Some(report) = &self.scan_report {
                    self.inspected_id = report
                        .items
                        .iter()
                        .filter(|i| {
                            matches!(i.safety, SafetyClass::SafeStale | SafetyClass::ReviewFirst)
                        })
                        .max_by_key(|i| i.reclaimable_bytes)
                        .or_else(|| report.items.first())
                        .map(|i| i.id.clone());
                }
                if let Some(t) = self.tour.as_mut() {
                    t.stage = TourStage::WaitCaptureArabic;
                    t.frames_waited = 0;
                    t.current_filename = "buildreap-gui-arabic.png";
                }
            }
            TourStage::WaitCaptureDashboard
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

    fn render_header(&mut self, ui: &mut Ui) {
        let s = Strings::for_lang(self.lang);

        egui::Panel::top("header_panel")
            .frame(
                egui::Frame::new()
                    .fill(Palette::PANEL_BG)
                    .stroke(Stroke::new(1.0, Palette::BORDER))
                    .inner_margin(Margin::symmetric(18, 12)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    // Geometric shield/blade logo badge
                    draw_brand_logo(ui, 38.0);
                    ui.add_space(6.0);

                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("BuildReap")
                                    .size(19.0)
                                    .strong()
                                    .color(Palette::TEXT),
                            );
                            render_pill(
                                ui,
                                concat!("v", env!("CARGO_PKG_VERSION")),
                                Palette::EMERALD_BRIGHT,
                                Palette::EMERALD_SOFT,
                                Palette::EMERALD,
                            );
                            if self.scanning {
                                render_pill(
                                    ui,
                                    &self.t(s.scanning_badge),
                                    Palette::AMBER,
                                    Palette::AMBER_SOFT,
                                    Palette::AMBER,
                                );
                            }
                        });
                        ui.label(bidi_text(
                            &self.t(s.app_subtitle),
                            11.5,
                            Palette::TEXT_MUTED,
                        ));
                    });

                    ui.add_space(16.0);

                    // Add scan root input + Add + Rescan
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        // Session reclaimed badge
                        egui::Frame::new()
                            .fill(Palette::EMERALD_SOFT)
                            .stroke(Stroke::new(1.0, Palette::EMERALD))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::symmetric(10, 5))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format_bytes(self.session_reclaimed_bytes))
                                            .size(13.0)
                                            .strong()
                                            .color(Palette::EMERALD_BRIGHT),
                                    );
                                    ui.label(bidi_text(
                                        &self.t(s.reclaimed_session),
                                        11.0,
                                        Palette::TEXT_MUTED,
                                    ));
                                });
                            });

                        // Language toggle pill
                        let lang_btn = egui::Button::new(
                            RichText::new(s.lang_toggle_label)
                                .size(12.0)
                                .strong()
                                .color(Palette::TEXT),
                        )
                        .fill(Palette::CARD_ALT)
                        .stroke(Stroke::new(1.0, Palette::BORDER_STRONG))
                        .corner_radius(CornerRadius::same(16))
                        .min_size(Vec2::new(76.0, 28.0));
                        if ui.add(lang_btn).clicked() {
                            self.lang = self.lang.toggle();
                        }

                        // Rescan button
                        let rescan_btn = egui::Button::new(
                            RichText::new(self.t(s.rescan_btn))
                                .size(12.0)
                                .strong()
                                .color(if self.scanning {
                                    Palette::TEXT_DIM
                                } else {
                                    Palette::CANVAS
                                }),
                        )
                        .fill(if self.scanning {
                            Palette::HOVER
                        } else {
                            Palette::EMERALD
                        })
                        .stroke(Stroke::NONE)
                        .corner_radius(CornerRadius::same(7))
                        .min_size(Vec2::new(76.0, 28.0));
                        if ui.add_enabled(!self.scanning, rescan_btn).clicked() {
                            self.start_scan();
                        }

                        // Add root button
                        let add_btn = egui::Button::new(
                            RichText::new(self.t(s.add_root_btn))
                                .size(12.0)
                                .color(Palette::TEXT),
                        )
                        .fill(Palette::CARD_ALT)
                        .stroke(Stroke::new(1.0, Palette::BORDER_STRONG))
                        .corner_radius(CornerRadius::same(7))
                        .min_size(Vec2::new(54.0, 28.0));
                        let add_clicked = ui.add(add_btn).clicked();

                        // Add root input field
                        let input_width = (ui.available_width() - 12.0).clamp(160.0, 280.0);
                        let add_hint =
                            bidi_text(&self.t(s.add_root_hint), 12.5, Palette::TEXT_MUTED);
                        let input_resp = ui.add(
                            egui::TextEdit::singleline(&mut self.add_root_input)
                                .hint_text(add_hint)
                                .background_color(Palette::CODE_BG)
                                .text_color(Palette::TEXT)
                                .desired_width(input_width),
                        );
                        let enter_pressed = input_resp.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter));

                        if add_clicked || enter_pressed {
                            let trimmed = self.add_root_input.trim();
                            if !trimmed.is_empty() {
                                let p = PathBuf::from(trimmed);
                                if !self.roots.contains(&p) {
                                    self.roots.push(p);
                                }
                                self.add_root_input.clear();
                                self.refresh_drive_info();
                                if self.scanning {
                                    self.rescan_pending = true;
                                } else {
                                    self.start_scan();
                                }
                            }
                        }
                    });
                });
            });
    }

    fn render_bottom_bar(&mut self, ui: &mut Ui) {
        let s = Strings::for_lang(self.lang);
        let selected_count = self.selected_items().len();
        let selected_bytes = self.selected_reclaimable_bytes();

        egui::Panel::bottom("action_bar")
            .frame(
                egui::Frame::new()
                    .fill(Palette::PANEL_BG)
                    .stroke(Stroke::new(1.0, Palette::BORDER))
                    .inner_margin(Margin::symmetric(18, 11)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    // Cleanup mode toggle pills
                    let is_recycle = self.cleanup_mode == CleanupMode::RecycleBin;
                    let rec_btn = egui::Button::new(
                        RichText::new(self.t(s.mode_recycle_bin))
                            .size(12.0)
                            .strong()
                            .color(if is_recycle {
                                Palette::EMERALD_BRIGHT
                            } else {
                                Palette::TEXT_MUTED
                            }),
                    )
                    .fill(if is_recycle {
                        Palette::EMERALD_SOFT
                    } else {
                        Palette::CARD
                    })
                    .stroke(Stroke::new(
                        1.0,
                        if is_recycle {
                            Palette::EMERALD
                        } else {
                            Palette::BORDER
                        },
                    ))
                    .corner_radius(CornerRadius::same(7))
                    .min_size(Vec2::new(128.0, 32.0));
                    if ui.add(rec_btn).clicked() {
                        self.cleanup_mode = CleanupMode::RecycleBin;
                    }

                    let purge_btn = egui::Button::new(
                        RichText::new(self.t(s.mode_fast_purge))
                            .size(12.0)
                            .strong()
                            .color(if !is_recycle {
                                Palette::AMBER
                            } else {
                                Palette::TEXT_MUTED
                            }),
                    )
                    .fill(if !is_recycle {
                        Palette::AMBER_SOFT
                    } else {
                        Palette::CARD
                    })
                    .stroke(Stroke::new(
                        1.0,
                        if !is_recycle {
                            Palette::AMBER
                        } else {
                            Palette::BORDER
                        },
                    ))
                    .corner_radius(CornerRadius::same(7))
                    .min_size(Vec2::new(136.0, 32.0));
                    if ui.add(purge_btn).clicked() {
                        self.cleanup_mode = CleanupMode::FastPurge;
                    }

                    ui.add_space(12.0);
                    ui.label(bidi_text(
                        &format!("{} {}", selected_count, self.t(s.selected_count_label)),
                        12.5,
                        Palette::TEXT_MUTED,
                    ));
                    ui.label(RichText::new("•").color(Palette::TEXT_DIM));
                    ui.label(
                        RichText::new(format_bytes(selected_bytes))
                            .size(13.5)
                            .strong()
                            .color(Palette::EMERALD_BRIGHT),
                    );

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let can_act = selected_count > 0
                            && !self.scanning
                            && !self.executing
                            && self.keep_list.warning.is_none();

                        let reclaim_btn = egui::Button::new(
                            RichText::new(self.t(s.reclaim_btn))
                                .size(13.0)
                                .strong()
                                .color(if can_act {
                                    Palette::CANVAS
                                } else {
                                    Palette::TEXT_DIM
                                }),
                        )
                        .fill(if can_act {
                            Palette::EMERALD
                        } else {
                            Palette::HOVER
                        })
                        .stroke(Stroke::NONE)
                        .corner_radius(CornerRadius::same(8))
                        .min_size(Vec2::new(136.0, 34.0));
                        if ui.add_enabled(can_act, reclaim_btn).clicked() {
                            self.open_dry_run_modal();
                        }

                        let dry_run_btn = egui::Button::new(
                            RichText::new(self.t(s.dry_run_btn))
                                .size(12.5)
                                .strong()
                                .color(if can_act {
                                    Palette::TEXT
                                } else {
                                    Palette::TEXT_DIM
                                }),
                        )
                        .fill(Palette::CARD_ALT)
                        .stroke(Stroke::new(
                            1.0,
                            if can_act {
                                Palette::BORDER_STRONG
                            } else {
                                Palette::BORDER
                            },
                        ))
                        .corner_radius(CornerRadius::same(8))
                        .min_size(Vec2::new(146.0, 34.0));
                        if ui.add_enabled(can_act, dry_run_btn).clicked() {
                            self.open_dry_run_modal();
                        }
                    });
                });
            });
    }

    fn render_hero_and_controls(&mut self, ui: &mut Ui) {
        let s = Strings::for_lang(self.lang);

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

        // 4 Hero KPI cards
        ui.columns(4, |cols| {
            render_kpi_card(
                &mut cols[0],
                &self.t(s.kpi_reclaimable_safe),
                &format_bytes(safe_bytes),
                &format!("{} {}", total_items, self.t(s.kpi_sub_items_scanned)),
                Palette::EMERALD,
            );
            render_kpi_card(
                &mut cols[1],
                &self.t(s.kpi_total_physical),
                &format_bytes(total_physical),
                &self.t(s.kpi_sub_ntfs_physical),
                Palette::SKY,
            );
            render_kpi_card(
                &mut cols[2],
                &self.t(s.kpi_selected_clean),
                &format_bytes(selected_bytes),
                &format!("{} {}", selected_count, self.t(s.kpi_sub_selected)),
                Palette::EMERALD_BRIGHT,
            );
            render_kpi_card(
                &mut cols[3],
                &self.t(s.kpi_shielded_active),
                &shielded_count.to_string(),
                &self.t(s.kpi_sub_shielded),
                Palette::CRIMSON,
            );
        });

        ui.add_space(6.0);

        // Full-width Drive Free-Space stacked bar
        self.render_drive_space_bar(ui, selected_bytes);

        // Live keep-list corruption / scan progress / execution / receipt / alert banners
        if let Some(ref warn) = self.keep_list.warning {
            ui.add_space(5.0);
            theme::tinted_frame(Palette::CRIMSON_SOFT, Palette::CRIMSON).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("!").strong().color(Palette::CRIMSON));
                    ui.label(
                        RichText::new(format!(
                            "keep_list.json is unreadable or corrupt — cleanup is disabled until fixed: {}",
                            warn
                        ))
                        .size(12.0)
                        .strong()
                        .color(Palette::CRIMSON),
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
            theme::tinted_frame(Palette::INDIGO_SOFT, Palette::INDIGO).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("•").strong().color(Palette::INDIGO));
                    ui.label(RichText::new(notice).size(12.0).color(Palette::TEXT));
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
            theme::tinted_frame(Palette::CRIMSON_SOFT, Palette::CRIMSON).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("!").strong().color(Palette::CRIMSON));
                    ui.label(RichText::new(err).size(12.0).color(Palette::TEXT));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.small_button(self.t(s.dismiss_btn)).clicked() {
                            self.status_error = None;
                        }
                    });
                });
            });
        }

        ui.add_space(6.0);

        // Filter tabs & age pills + search
        theme::card_frame()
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
                    for (tab, label, count) in tabs {
                        let active = self.active_tab == tab;
                        let btn_text = format!("{} ({})", self.t(label), count);
                        let btn_color = if active {
                            Palette::EMERALD_BRIGHT
                        } else {
                            Palette::TEXT_MUTED
                        };
                        let btn = egui::Button::new(bidi_text(&btn_text, 12.0, btn_color))
                            .fill(if active {
                                Palette::EMERALD_SOFT
                            } else {
                                Color32::TRANSPARENT
                            })
                            .stroke(Stroke::new(
                                1.0,
                                if active {
                                    Palette::EMERALD
                                } else {
                                    Palette::BORDER
                                },
                            ))
                            .corner_radius(CornerRadius::same(16))
                            .min_size(Vec2::new(0.0, 26.0));
                        if ui.add(btn).clicked() {
                            self.active_tab = tab;
                            if tab == ActiveTab::Shielded {
                                self.biggest_wins_only = false;
                            }
                        }
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let clear_btn = egui::Button::new(
                            RichText::new(self.t(s.clear_selection))
                                .size(11.5)
                                .color(Palette::TEXT_MUTED),
                        )
                        .fill(Palette::PANEL_BG)
                        .stroke(Stroke::new(1.0, Palette::BORDER))
                        .corner_radius(CornerRadius::same(6));
                        if ui.add(clear_btn).clicked() {
                            self.selected_ids.clear();
                        }

                        let select_safe_btn = egui::Button::new(
                            RichText::new(self.t(s.select_safe_stale))
                                .size(11.5)
                                .strong()
                                .color(Palette::EMERALD_BRIGHT),
                        )
                        .fill(Palette::EMERALD_SOFT)
                        .stroke(Stroke::new(1.0, Palette::EMERALD))
                        .corner_radius(CornerRadius::same(6));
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
                    ui.label(
                        RichText::new(self.t(s.filter_age_label))
                            .size(11.5)
                            .color(Palette::TEXT_MUTED),
                    );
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
                                .size(11.5)
                                .strong()
                                .color(if active {
                                    Palette::CANVAS
                                } else {
                                    Palette::TEXT_MUTED
                                }),
                        )
                        .fill(if active {
                            Palette::EMERALD
                        } else {
                            Palette::PANEL_BG
                        })
                        .stroke(Stroke::new(
                            1.0,
                            if active {
                                Palette::EMERALD
                            } else {
                                Palette::BORDER
                            },
                        ))
                        .corner_radius(CornerRadius::same(12))
                        .min_size(Vec2::new(38.0, 22.0));
                        if ui.add(btn).clicked() {
                            self.age_filter = age;
                        }
                    }

                    ui.add_space(4.0);
                    let wins_active = self.biggest_wins_only;
                    let wins_text_color = if wins_active {
                        Palette::EMERALD_BRIGHT
                    } else {
                        Palette::TEXT_MUTED
                    };
                    let wins_btn = egui::Button::new(bidi_text(
                        &self.t(s.biggest_wins_btn),
                        11.5,
                        wins_text_color,
                    ))
                    .fill(if wins_active {
                        Palette::EMERALD_SOFT
                    } else {
                        Palette::PANEL_BG
                    })
                    .stroke(Stroke::new(
                        1.0,
                        if wins_active {
                            Palette::EMERALD
                        } else {
                            Palette::BORDER
                        },
                    ))
                    .corner_radius(CornerRadius::same(12))
                    .min_size(Vec2::new(0.0, 22.0));
                    if ui
                        .add(wins_btn)
                        .on_hover_text(bidi_text(
                            &self.t(s.biggest_wins_tooltip),
                            11.5,
                            Palette::TEXT,
                        ))
                        .clicked()
                    {
                        self.biggest_wins_only = !self.biggest_wins_only;
                        if self.biggest_wins_only && self.active_tab == ActiveTab::Shielded {
                            self.active_tab = ActiveTab::All;
                        }
                    }

                    ui.add_space(8.0);
                    let reserve_summary = if !self.scanning && self.scan_report.is_some() {
                        190.0
                    } else {
                        0.0
                    };
                    let search_w = (ui.available_width() - reserve_summary).clamp(160.0, 360.0);
                    let search_hint = bidi_text(&self.t(s.search_hint), 12.5, Palette::TEXT_MUTED);
                    ui.add(
                        egui::TextEdit::singleline(&mut self.search_query)
                            .hint_text(search_hint)
                            .background_color(Palette::CODE_BG)
                            .text_color(Palette::TEXT)
                            .desired_width(search_w),
                    );
                    if let Some(report) = &self.scan_report {
                        if !self.scanning {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(bidi_text(
                                    &format!(
                                        "{}: {} dirs • {} ms",
                                        self.t(s.scan_summary_done),
                                        report.dirs_visited,
                                        report.duration_ms
                                    ),
                                    11.0,
                                    Palette::TEXT_DIM,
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

        theme::card_frame()
            .inner_margin(Margin::symmetric(14, 9))
            .show(ui, |ui| {
                let (drive_label, total, free_now) = if let Some(d) = &self.drive_info {
                    (
                        d.root.display().to_string(),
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
                        render_drive_badge(ui, &drive_label);
                        ui.label(bidi_text(&self.t(s.drive_space_title), 12.0, Palette::TEXT));
                    } else {
                        ui.label(bidi_text(&self.t(s.drive_space_title), 12.0, Palette::TEXT));
                        render_drive_badge(ui, &drive_label);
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
                                Palette::EMERALD_BRIGHT,
                            ));
                            ui.label(RichText::new("→").color(Palette::TEXT_DIM));
                            ui.label(bidi_text(
                                &format!(
                                    "{}: {}",
                                    self.t(s.drive_free_now),
                                    format_bytes(free_now)
                                ),
                                11.5,
                                Palette::TEXT_MUTED,
                            ));
                            ui.label(RichText::new("•").color(Palette::TEXT_DIM));
                            ui.label(bidi_text(
                                &format!(
                                    "+{} {}",
                                    format_bytes(reclaim_capped),
                                    self.t(s.drive_reclaim_proj)
                                ),
                                11.5,
                                Palette::EMERALD,
                            ));
                        } else {
                            ui.label(
                                RichText::new("Drive telemetry pending")
                                    .size(11.0)
                                    .color(Palette::TEXT_DIM),
                            );
                        }
                    });
                });

                ui.add_space(5.0);

                // Stacked bar geometry
                let bar_w = ui.available_width().max(120.0);
                let bar_h = 11.0;
                let (rect, _) = ui.allocate_exact_size(Vec2::new(bar_w, bar_h), Sense::hover());
                let painter = ui.painter();
                painter.rect_filled(rect, CornerRadius::same(6), Palette::TRACK_BG);

                let used_after_frac = (used_after as f32 / total as f32).clamp(0.0, 1.0);
                let reclaim_frac = (reclaim_capped as f32 / total as f32).clamp(0.0, 1.0);

                let used_w = rect.width() * used_after_frac;
                if used_w > 1.0 {
                    let used_rect = Rect::from_min_size(rect.min, Vec2::new(used_w, bar_h));
                    painter.rect_filled(
                        used_rect,
                        CornerRadius::same(6),
                        Color32::from_rgb(0x33, 0x41, 0x55),
                    );
                }
                let rec_w = rect.width() * reclaim_frac;
                if rec_w > 2.0 {
                    let rec_rect = Rect::from_min_size(
                        Pos2::new(rect.min.x + used_w, rect.min.y),
                        Vec2::new(rec_w.min(rect.width() - used_w), bar_h),
                    );
                    painter.rect_filled(rec_rect, CornerRadius::same(3), Palette::EMERALD);
                }
                painter.rect_stroke(
                    rect,
                    CornerRadius::same(6),
                    Stroke::new(1.0, Palette::BORDER_STRONG),
                    StrokeKind::Inside,
                );
            });
    }

    fn render_scan_progress_banner(&self, ui: &mut Ui) {
        let s = Strings::for_lang(self.lang);
        let prog = self.scan_progress.as_ref();
        let elapsed = self
            .scan_started_at
            .map(|t| t.elapsed().as_secs_f32())
            .unwrap_or(0.0);

        theme::tinted_frame(Palette::EMERALD_SOFT, Palette::EMERALD).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(self.t(s.scan_in_progress))
                        .size(12.0)
                        .strong()
                        .color(Palette::EMERALD_BRIGHT),
                );
                if let Some(p) = prog {
                    ui.label(RichText::new("•").color(Palette::TEXT_DIM));
                    ui.label(
                        RichText::new(format!(
                            "{}: {}   {}: {}   {}: {}",
                            self.t(s.scan_dirs),
                            p.dirs_visited,
                            self.t(s.scan_matches),
                            p.matches_found,
                            self.t(s.scan_found),
                            format_bytes(p.reclaimable_bytes_so_far),
                        ))
                        .size(11.5)
                        .color(Palette::TEXT),
                    );
                }
            });
            ui.add_space(4.0);
            // Animated sweeping pulse bar
            let w = ui.available_width().max(100.0);
            let (rect, _) = ui.allocate_exact_size(Vec2::new(w, 4.0), Sense::hover());
            let painter = ui.painter();
            painter.rect_filled(rect, CornerRadius::same(2), Palette::TRACK_BG);
            let phase = (elapsed * 0.9).fract();
            let seg_w = rect.width() * 0.28;
            let x = rect.min.x
                + (rect.width() - seg_w) * (0.5 - 0.5 * (phase * std::f32::consts::TAU).cos());
            let seg = Rect::from_min_size(Pos2::new(x, rect.min.y), Vec2::new(seg_w, 4.0));
            painter.rect_filled(seg, CornerRadius::same(2), Palette::EMERALD_BRIGHT);
            if let Some(p) = prog {
                if !p.current_path.is_empty() {
                    ui.label(
                        RichText::new(shorten_path(&p.current_path, 96))
                            .size(10.5)
                            .monospace()
                            .color(Palette::TEXT_MUTED),
                    );
                }
            }
        });
    }

    fn render_exec_progress_banner(&self, ui: &mut Ui) {
        let s = Strings::for_lang(self.lang);
        let (done, total, current) = self.exec_progress.clone().unwrap_or((0, 1, String::new()));
        let frac = if total == 0 {
            0.0
        } else {
            (done as f32 / total as f32).clamp(0.0, 1.0)
        };
        theme::tinted_frame(Palette::AMBER_SOFT, Palette::AMBER).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("{}  ({}/{})", self.t(s.exec_running), done, total))
                        .size(12.0)
                        .strong()
                        .color(Palette::AMBER),
                );
                if !current.is_empty() {
                    ui.label(
                        RichText::new(shorten_path(&current, 68))
                            .size(11.0)
                            .monospace()
                            .color(Palette::TEXT_MUTED),
                    );
                }
            });
            ui.add_space(4.0);
            let w = ui.available_width().max(100.0);
            let (rect, _) = ui.allocate_exact_size(Vec2::new(w, 5.0), Sense::hover());
            let painter = ui.painter();
            painter.rect_filled(rect, CornerRadius::same(2), Palette::TRACK_BG);
            let fill = Rect::from_min_size(rect.min, Vec2::new(rect.width() * frac, 5.0));
            painter.rect_filled(fill, CornerRadius::same(2), Palette::AMBER);
        });
    }

    fn render_receipt_banner(&mut self, ui: &mut Ui, receipt: &CleanupReceipt) {
        let s = Strings::for_lang(self.lang);
        let border = if receipt.failed_count > 0 {
            Palette::AMBER
        } else {
            Palette::EMERALD
        };
        let fill = if receipt.failed_count > 0 {
            Palette::AMBER_SOFT
        } else {
            Palette::EMERALD_SOFT
        };
        theme::tinted_frame(fill, border).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(self.t(s.receipt_title))
                        .size(12.5)
                        .strong()
                        .color(Palette::EMERALD_BRIGHT),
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
                    .color(Palette::TEXT),
                );
                if let Some(p) = &receipt.json_receipt_path {
                    ui.label(
                        RichText::new(format!(
                            "{} {}",
                            self.t(s.receipt_path),
                            shorten_path(&p.display().to_string(), 42)
                        ))
                        .size(10.5)
                        .monospace()
                        .color(Palette::TEXT_MUTED),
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

        theme::card_frame()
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
                let col_safety = 96.0;
                let col_name = (inner_w
                    - (col_check + col_eco + col_age + col_size + col_safety + gap * 5.0))
                    .max(180.0);

                // Table column header bar
                egui::Frame::new()
                    .fill(Palette::PANEL_BG)
                    .corner_radius(CornerRadius {
                        nw: 9,
                        ne: 9,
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
                                    ui.label(
                                        RichText::new(self.t(s.col_ecosystem))
                                            .size(11.0)
                                            .strong()
                                            .color(Palette::TEXT_DIM),
                                    );
                                },
                            );
                            ui.allocate_ui_with_layout(
                                Vec2::new(col_name, 16.0),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.set_min_width(col_name);
                                    ui.set_max_width(col_name);
                                    ui.label(
                                        RichText::new(self.t(s.col_artifact))
                                            .size(11.0)
                                            .strong()
                                            .color(Palette::TEXT_DIM),
                                    );
                                },
                            );
                            ui.allocate_ui_with_layout(
                                Vec2::new(col_age, 16.0),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.set_min_width(col_age);
                                    ui.set_max_width(col_age);
                                    ui.label(
                                        RichText::new(self.t(s.col_last_active))
                                            .size(11.0)
                                            .strong()
                                            .color(Palette::TEXT_DIM),
                                    );
                                },
                            );
                            ui.allocate_ui_with_layout(
                                Vec2::new(col_size, 16.0),
                                Layout::right_to_left(Align::Center),
                                |ui| {
                                    ui.set_min_width(col_size);
                                    ui.set_max_width(col_size);
                                    ui.label(
                                        RichText::new(self.t(s.col_reclaimable))
                                            .size(11.0)
                                            .strong()
                                            .color(Palette::TEXT_DIM),
                                    );
                                },
                            );
                            ui.allocate_ui_with_layout(
                                Vec2::new(col_safety, 16.0),
                                Layout::right_to_left(Align::Center),
                                |ui| {
                                    ui.set_min_width(col_safety);
                                    ui.set_max_width(col_safety);
                                    ui.label(
                                        RichText::new(self.t(s.col_safety))
                                            .size(11.0)
                                            .strong()
                                            .color(Palette::TEXT_DIM),
                                    );
                                },
                            );
                        });
                    });

                ui.separator();

                let Some(report) = self.scan_report.clone() else {
                    ui.add_space(36.0);
                    ui.vertical_centered(|ui| {
                        ui.label(
                            RichText::new(self.t(s.scan_in_progress))
                                .size(13.0)
                                .color(Palette::TEXT_MUTED),
                        );
                    });
                    ui.add_space(36.0);
                    return;
                };

                if filtered_indices.is_empty() {
                    ui.add_space(42.0);
                    ui.vertical_centered(|ui| {
                        ui.label(
                            RichText::new(self.t(s.empty_table))
                                .size(13.0)
                                .color(Palette::TEXT_MUTED),
                        );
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
                        "{} {} {} • {} ({} {})",
                        self.t(s.biggest_wins_summary_prefix),
                        filtered_indices.len(),
                        self.t(s.biggest_wins_summary_suffix),
                        format_bytes(shown_bytes),
                        shown_pct,
                        self.t(s.biggest_wins_of_total),
                    );
                    egui::Frame::new()
                        .fill(Palette::CODE_BG)
                        .stroke(Stroke::new(1.0, Palette::BORDER))
                        .inner_margin(Margin::symmetric(12, 5))
                        .show(ui, |ui| {
                            ui.set_width(inner_w);
                            ui.label(bidi_text(&summary_line, 11.0, Palette::TEXT_MUTED));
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
                                Palette::SELECTED_ROW
                            } else if pos % 2 == 1 {
                                Palette::CARD_ALT
                            } else {
                                Palette::CARD
                            };

                            let row_frame = egui::Frame::new()
                                .fill(row_bg)
                                .inner_margin(Margin::symmetric(12, 8));

                            let resp = row_frame
                                .show(ui, |ui| {
                                    ui.set_width(inner_w);
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = gap;

                                        // Checkbox or shield/lock glyph
                                        ui.allocate_ui_with_layout(
                                            Vec2::new(col_check, 34.0),
                                            Layout::left_to_right(Align::Center),
                                            |ui| {
                                                ui.set_min_width(col_check);
                                                ui.set_max_width(col_check);
                                                if locked_or_pinned {
                                                    let glyph_color =
                                                        if item.safety == SafetyClass::PinnedKeep {
                                                            Palette::INDIGO
                                                        } else {
                                                            Palette::CRIMSON
                                                        };
                                                    let (icon_rect, _) = ui.allocate_exact_size(
                                                        Vec2::new(20.0, 20.0),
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

                                        // Ecosystem pill
                                        let (eco_fg, eco_bg) =
                                            theme::ecosystem_colors(&item.ecosystem);
                                        ui.allocate_ui_with_layout(
                                            Vec2::new(col_eco, 34.0),
                                            Layout::left_to_right(Align::Center),
                                            |ui| {
                                                ui.set_min_width(col_eco);
                                                ui.set_max_width(col_eco);
                                                render_pill(
                                                    ui,
                                                    &truncate_str(&item.ecosystem, 12),
                                                    eco_fg,
                                                    eco_bg,
                                                    eco_fg.gamma_multiply(0.45),
                                                );
                                            },
                                        );

                                        // Name + shortened parent path (with quiet rank badge in Biggest Wins mode)
                                        ui.allocate_ui_with_layout(
                                            Vec2::new(col_name, 34.0),
                                            Layout::top_down(Align::Min),
                                            |ui| {
                                                ui.set_min_width(col_name);
                                                ui.set_max_width(col_name);
                                                if self.biggest_wins_only {
                                                    ui.horizontal(|ui| {
                                                        ui.spacing_mut().item_spacing.x = 6.0;
                                                        render_rank_badge(ui, pos + 1);
                                                        ui.add(
                                                            egui::Label::new(
                                                                RichText::new(&item.label)
                                                                    .size(12.5)
                                                                    .strong()
                                                                    .color(Palette::TEXT),
                                                            )
                                                            .truncate(),
                                                        );
                                                    });
                                                } else {
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(&item.label)
                                                                .size(12.5)
                                                                .strong()
                                                                .color(Palette::TEXT),
                                                        )
                                                        .truncate(),
                                                    );
                                                }
                                                let parent_str = item
                                                    .path
                                                    .parent()
                                                    .map(|p| p.display().to_string())
                                                    .unwrap_or_else(|| {
                                                        item.path.display().to_string()
                                                    });
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(shorten_path(
                                                            &parent_str,
                                                            72,
                                                        ))
                                                        .size(10.5)
                                                        .color(Palette::TEXT_DIM),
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
                                            Vec2::new(col_age, 34.0),
                                            Layout::left_to_right(Align::Center),
                                            |ui| {
                                                ui.set_min_width(col_age);
                                                ui.set_max_width(col_age);
                                                ui.label(bidi_text(
                                                    &age_text,
                                                    11.5,
                                                    Palette::TEXT_MUTED,
                                                ));
                                            },
                                        );

                                        // True physical reclaimable + share % / hardlink dedup pill
                                        ui.allocate_ui_with_layout(
                                            Vec2::new(col_size, 34.0),
                                            Layout::top_down(Align::Max),
                                            |ui| {
                                                ui.set_min_width(col_size);
                                                ui.set_max_width(col_size);
                                                ui.label(
                                                    RichText::new(format_bytes(
                                                        item.reclaimable_bytes,
                                                    ))
                                                    .size(12.5)
                                                    .strong()
                                                    .color(if item.reclaimable_bytes > 0 {
                                                        Palette::EMERALD_BRIGHT
                                                    } else {
                                                        Palette::TEXT_DIM
                                                    }),
                                                );
                                                if self.biggest_wins_only
                                                    && item.shared_hardlink_bytes > 0
                                                {
                                                    ui.horizontal(|ui| {
                                                        ui.spacing_mut().item_spacing.x = 5.0;
                                                        ui.label(
                                                            RichText::new(format_share_pct(
                                                                item.reclaimable_bytes,
                                                                pool_total_bytes,
                                                            ))
                                                            .size(10.0)
                                                            .monospace()
                                                            .color(Palette::TEXT_DIM),
                                                        );
                                                        render_pill(
                                                            ui,
                                                            &format!(
                                                                "{} {}",
                                                                self.t(s.hardlink_dedup_pill),
                                                                format_bytes(
                                                                    item.shared_hardlink_bytes
                                                                )
                                                            ),
                                                            Palette::SKY,
                                                            Color32::from_rgba_unmultiplied(
                                                                0x38, 0xBD, 0xF8, 0x20,
                                                            ),
                                                            Color32::from_rgba_unmultiplied(
                                                                0x38, 0xBD, 0xF8, 0x55,
                                                            ),
                                                        );
                                                    });
                                                } else if self.biggest_wins_only {
                                                    ui.label(
                                                        RichText::new(format_share_pct(
                                                            item.reclaimable_bytes,
                                                            pool_total_bytes,
                                                        ))
                                                        .size(10.5)
                                                        .monospace()
                                                        .color(Palette::TEXT_DIM),
                                                    );
                                                } else if item.shared_hardlink_bytes > 0 {
                                                    render_pill(
                                                        ui,
                                                        &format!(
                                                            "{} {}",
                                                            self.t(s.hardlink_dedup_pill),
                                                            format_bytes(
                                                                item.shared_hardlink_bytes
                                                            )
                                                        ),
                                                        Palette::SKY,
                                                        Color32::from_rgba_unmultiplied(
                                                            0x38, 0xBD, 0xF8, 0x20,
                                                        ),
                                                        Color32::from_rgba_unmultiplied(
                                                            0x38, 0xBD, 0xF8, 0x55,
                                                        ),
                                                    );
                                                }
                                            },
                                        );

                                        // Safety badge
                                        let (badge_txt, fg, bg, brd) =
                                            safety_badge_style(item.safety, s);
                                        ui.allocate_ui_with_layout(
                                            Vec2::new(col_safety, 34.0),
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                ui.set_min_width(col_safety);
                                                ui.set_max_width(col_safety);
                                                render_pill(ui, &self.t(badge_txt), fg, bg, brd);
                                            },
                                        );
                                    });
                                })
                                .response;

                            if is_inspected {
                                ui.painter().rect_filled(
                                    Rect::from_min_size(
                                        resp.rect.min,
                                        Vec2::new(3.0, resp.rect.height()),
                                    ),
                                    CornerRadius::ZERO,
                                    Palette::EMERALD_BRIGHT,
                                );
                            }

                            let click_resp = resp.interact(Sense::click());
                            if click_resp.hovered() {
                                ui.painter().rect_stroke(
                                    resp.rect,
                                    CornerRadius::ZERO,
                                    Stroke::new(1.0, Palette::BORDER_STRONG),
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
                                Stroke::new(
                                    1.0,
                                    Color32::from_rgba_unmultiplied(0x1F, 0x2D, 0x42, 0x99),
                                ),
                            );
                        }
                    });
            });
    }

    fn render_inspector_panel(&mut self, ui: &mut Ui) {
        let s = Strings::for_lang(self.lang);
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
                    .fill(Palette::PANEL_BG)
                    .stroke(Stroke::new(1.0, Palette::BORDER))
                    .inner_margin(Margin::symmetric(14, 12)),
            )
            .show(ui, |ui| {
                ui.label(
                    RichText::new(self.t(s.inspector_title))
                        .size(13.5)
                        .strong()
                        .color(Palette::TEXT),
                );
                ui.add_space(6.0);

                let Some(item) = inspected else {
                    theme::sub_card_frame().show(ui, |ui| {
                        ui.label(bidi_text(
                            &self.t(s.inspector_empty),
                            12.0,
                            Palette::TEXT_MUTED,
                        ));
                    });
                    return;
                };

                ScrollArea::vertical()
                    .id_salt("inspector_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        // Item heading + badges
                        let (eco_fg, eco_bg) = theme::ecosystem_colors(&item.ecosystem);
                        let (badge_txt, b_fg, b_bg, b_brd) = safety_badge_style(item.safety, s);
                        ui.horizontal_wrapped(|ui| {
                            render_pill(
                                ui,
                                &item.ecosystem,
                                eco_fg,
                                eco_bg,
                                eco_fg.gamma_multiply(0.45),
                            );
                            render_pill(ui, &self.t(badge_txt), b_fg, b_bg, b_brd);
                        });
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(&item.label)
                                .size(15.0)
                                .strong()
                                .color(Palette::TEXT),
                        );

                        if item.is_reparse_root {
                            ui.add_space(4.0);
                            theme::tinted_frame(Palette::CRIMSON_SOFT, Palette::CRIMSON).show(
                                ui,
                                |ui| {
                                    ui.label(
                                        RichText::new(self.t(s.reparse_warning))
                                            .size(11.0)
                                            .color(Palette::CRIMSON),
                                    );
                                },
                            );
                        }

                        ui.add_space(8.0);

                        // Exact Full Path box
                        theme::sub_card_frame().show(ui, |ui| {
                            ui.label(
                                RichText::new(self.t(s.inspector_full_path))
                                    .size(10.5)
                                    .strong()
                                    .color(Palette::TEXT_DIM),
                            );
                            ui.add_space(2.0);
                            let path_str = item.path.display().to_string();
                            ui.label(
                                RichText::new(&path_str)
                                    .size(11.0)
                                    .monospace()
                                    .color(Palette::TEXT),
                            );
                        });

                        ui.add_space(8.0);

                        // Why Safe? Proof Card
                        theme::sub_card_frame().show(ui, |ui| {
                            ui.label(
                                RichText::new(self.t(s.inspector_why_safe))
                                    .size(11.5)
                                    .strong()
                                    .color(Palette::EMERALD_BRIGHT),
                            );
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(&item.safety_reason)
                                    .size(11.5)
                                    .color(Palette::TEXT_MUTED),
                            );
                            ui.add_space(6.0);
                            inspector_kv(
                                ui,
                                &self.t(s.inspector_anchor_proof),
                                &item.anchor_proof,
                                Palette::TEXT,
                            );
                            inspector_kv(
                                ui,
                                &self.t(s.inspector_rule_id),
                                &item.rule_id,
                                Palette::SKY,
                            );
                            let last_str = format!(
                                "{}d (epoch {})",
                                item.age_days, item.last_active_epoch_secs
                            );
                            inspector_kv(
                                ui,
                                &self.t(s.inspector_last_active),
                                &last_str,
                                Palette::TEXT_MUTED,
                            );
                            if let Some(lock_detail) = &item.active_lock_detail {
                                ui.add_space(4.0);
                                inspector_kv(
                                    ui,
                                    &self.t(s.inspector_lock_detail),
                                    lock_detail,
                                    Palette::CRIMSON,
                                );
                            }
                        });

                        ui.add_space(8.0);

                        // NTFS Disk Accounting
                        theme::sub_card_frame().show(ui, |ui| {
                            ui.label(bidi_text(
                                &self.t(s.inspector_ntfs_title),
                                11.5,
                                Palette::TEXT,
                            ));
                            ui.add_space(4.0);
                            inspector_kv(
                                ui,
                                &self.t(s.inspector_logical),
                                &format_bytes(item.logical_bytes),
                                Palette::TEXT_MUTED,
                            );
                            inspector_kv(
                                ui,
                                &self.t(s.inspector_physical),
                                &format_bytes(item.physical_bytes),
                                Palette::SKY,
                            );
                            inspector_kv(
                                ui,
                                &self.t(s.inspector_reclaimable),
                                &format_bytes(item.reclaimable_bytes),
                                Palette::EMERALD_BRIGHT,
                            );
                            inspector_kv(
                                ui,
                                &self.t(s.inspector_hardlinks),
                                &format!(
                                    "{} ({} files)",
                                    format_bytes(item.shared_hardlink_bytes),
                                    item.hardlinked_files
                                ),
                                Palette::AMBER,
                            );
                            inspector_kv(
                                ui,
                                &self.t(s.inspector_files),
                                &item.file_count.to_string(),
                                Palette::TEXT,
                            );
                        });

                        ui.add_space(8.0);

                        // Rebuild Command code box + 1-click Copy
                        theme::sub_card_frame().show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(self.t(s.inspector_rebuild_cmd))
                                        .size(11.5)
                                        .strong()
                                        .color(Palette::TEXT),
                                );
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
                                                    Palette::EMERALD_BRIGHT
                                                } else {
                                                    Palette::TEXT
                                                }),
                                            )
                                            .fill(Palette::CARD_ALT)
                                            .stroke(Stroke::new(1.0, Palette::BORDER_STRONG)),
                                        )
                                        .clicked()
                                    {
                                        self.copy_with_feedback(
                                            ui.ctx(),
                                            "rebuild_cmd",
                                            item.rebuild_command.clone(),
                                        );
                                    }
                                });
                            });
                            ui.add_space(4.0);
                            egui::Frame::new()
                                .fill(Palette::CODE_BG)
                                .stroke(Stroke::new(1.0, Palette::BORDER))
                                .corner_radius(CornerRadius::same(6))
                                .inner_margin(Margin::symmetric(8, 6))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(&item.rebuild_command)
                                            .size(11.5)
                                            .monospace()
                                            .color(Palette::EMERALD_BRIGHT),
                                    );
                                });
                        });

                        ui.add_space(10.0);

                        // Pin / Keep persistent toggle button
                        let is_pinned = item.safety == SafetyClass::PinnedKeep;
                        let pin_text = if is_pinned {
                            self.t(s.unpin_keep_btn)
                        } else {
                            self.t(s.pin_keep_btn)
                        };
                        let pin_btn =
                            egui::Button::new(RichText::new(pin_text).size(12.5).strong().color(
                                if is_pinned {
                                    Palette::TEXT
                                } else {
                                    Palette::INDIGO
                                },
                            ))
                            .fill(if is_pinned {
                                Palette::INDIGO
                            } else {
                                Palette::INDIGO_SOFT
                            })
                            .stroke(Stroke::new(1.0, Palette::INDIGO))
                            .corner_radius(CornerRadius::same(7))
                            .min_size(Vec2::new(ui.available_width(), 32.0));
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

        let modal = egui::Modal::new(egui::Id::unique("dry_run_modal"))
            .backdrop_color(Color32::from_rgba_unmultiplied(0x04, 0x07, 0x0E, 0xC8))
            .frame(
                egui::Frame::new()
                    .fill(Palette::CARD)
                    .stroke(Stroke::new(1.5, Palette::EMERALD))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(20)),
            );

        modal.show(ctx, |ui| {
            ui.set_min_width(640.0);
            ui.set_max_width(720.0);

            ui.horizontal(|ui| {
                draw_brand_logo(ui, 30.0);
                ui.vertical(|ui| {
                    ui.label(bidi_text(&self.t(s.modal_title), 16.5, Palette::TEXT));
                    ui.label(bidi_text(
                        &self.t(s.modal_subtitle),
                        11.5,
                        Palette::TEXT_MUTED,
                    ));
                });
            });

            ui.add_space(12.0);

            // Cryptographic SHA-256 Plan Hash box
            theme::sub_card_frame().show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(bidi_text(
                        &self.t(s.modal_hash_label),
                        11.0,
                        Palette::EMERALD_BRIGHT,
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
                            self.copy_with_feedback(ctx, "plan_hash", plan.plan_sha256.clone());
                        }
                    });
                });
                ui.add_space(4.0);
                let mut hash_ro = plan.plan_sha256.clone();
                ui.add(
                    egui::TextEdit::singleline(&mut hash_ro)
                        .font(FontId::monospace(11.5))
                        .background_color(Palette::CODE_BG)
                        .text_color(Palette::EMERALD_BRIGHT)
                        .desired_width(f32::INFINITY)
                        .interactive(true),
                );
            });

            ui.add_space(10.0);

            // Summary metrics row
            let mode_text = match self.cleanup_mode {
                CleanupMode::RecycleBin => self.t(s.mode_recycle_bin),
                CleanupMode::FastPurge => self.t(s.mode_fast_purge),
            };
            ui.columns(3, |cols| {
                render_kpi_card(
                    &mut cols[0],
                    &self.t(s.modal_items_label),
                    &plan.entries.len().to_string(),
                    &self.t(s.modal_sub_verified),
                    Palette::SKY,
                );
                render_kpi_card(
                    &mut cols[1],
                    &self.t(s.modal_total_label),
                    &format_bytes(plan.total_expected_reclaimable_bytes),
                    &self.t(s.modal_sub_physical),
                    Palette::EMERALD,
                );
                render_kpi_card(
                    &mut cols[2],
                    &self.t(s.modal_mode_label),
                    &mode_text,
                    &self.t(s.modal_sub_reverified),
                    if self.cleanup_mode == CleanupMode::RecycleBin {
                        Palette::EMERALD_BRIGHT
                    } else {
                        Palette::AMBER
                    },
                );
            });

            ui.add_space(10.0);

            // Planned targets list preview
            theme::sub_card_frame().show(ui, |ui| {
                ScrollArea::vertical()
                    .id_salt("modal_entries_scroll")
                    .max_height(180.0)
                    .show(ui, |ui| {
                        for entry in &plan.entries {
                            ui.horizontal(|ui| {
                                render_pill(
                                    ui,
                                    &entry.rule_id,
                                    Palette::SKY,
                                    Color32::from_rgba_unmultiplied(0x38, 0xBD, 0xF8, 0x1E),
                                    Color32::from_rgba_unmultiplied(0x38, 0xBD, 0xF8, 0x45),
                                );
                                ui.label(
                                    RichText::new(shorten_path(
                                        &entry.path.display().to_string(),
                                        58,
                                    ))
                                    .size(11.0)
                                    .monospace()
                                    .color(Palette::TEXT),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(
                                        RichText::new(format_bytes(
                                            entry.expected_reclaimable_bytes,
                                        ))
                                        .size(11.5)
                                        .strong()
                                        .color(Palette::EMERALD_BRIGHT),
                                    );
                                });
                            });
                        }
                        if plan.entries.is_empty() {
                            ui.label(
                                RichText::new("Dry-run plan ready (0 entries selected).")
                                    .size(11.5)
                                    .color(Palette::TEXT_MUTED),
                            );
                        }
                    });
            });

            ui.add_space(10.0);

            // Safety checklist
            theme::tinted_frame(Palette::EMERALD_SOFT, Palette::EMERALD).show(ui, |ui| {
                ui.label(
                    RichText::new(self.t(s.modal_checks_title))
                        .size(11.5)
                        .strong()
                        .color(Palette::EMERALD_BRIGHT),
                );
                ui.add_space(3.0);
                for check in [
                    s.modal_check_reparse,
                    s.modal_check_blocklist,
                    s.modal_check_toctou,
                ] {
                    ui.horizontal(|ui| {
                        let (icon_rect, _) =
                            ui.allocate_exact_size(Vec2::new(14.0, 14.0), Sense::hover());
                        draw_check_icon(ui.painter(), icon_rect.center(), Palette::EMERALD_BRIGHT);
                        ui.label(bidi_text(&self.t(check), 11.5, Palette::TEXT));
                    });
                }
            });

            ui.add_space(14.0);

            // Action buttons
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let confirm_btn = egui::Button::new(
                    RichText::new(self.t(s.modal_confirm_execute))
                        .size(13.0)
                        .strong()
                        .color(Palette::CANVAS),
                )
                .fill(Palette::EMERALD)
                .stroke(Stroke::NONE)
                .corner_radius(CornerRadius::same(8))
                .min_size(Vec2::new(158.0, 34.0));
                if ui.add(confirm_btn).clicked() {
                    self.start_execute_plan();
                }

                let cancel_btn = egui::Button::new(
                    RichText::new(self.t(s.modal_cancel))
                        .size(12.5)
                        .color(Palette::TEXT_MUTED),
                )
                .fill(Palette::CARD_ALT)
                .stroke(Stroke::new(1.0, Palette::BORDER_STRONG))
                .corner_radius(CornerRadius::same(8))
                .min_size(Vec2::new(96.0, 34.0));
                if ui.add(cancel_btn).clicked() {
                    self.show_dry_run_modal = false;
                }
            });
        });
    }
}

impl eframe::App for BuildReapApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.poll_background_tasks(&ctx);

        self.render_header(ui);
        self.render_bottom_bar(ui);
        self.render_inspector_panel(ui);

        let filtered = self.filtered_indices();
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(Palette::CANVAS)
                    .inner_margin(Margin::symmetric(16, 12)),
            )
            .show(ui, |ui| {
                self.render_hero_and_controls(ui);
                ui.add_space(8.0);
                self.render_artifact_table(ui, &filtered);
            });

        self.render_dry_run_modal(&ctx);

        // Advance automated Sandbox Screenshot Tour if enabled.
        self.advance_screenshot_tour(&ctx);
    }
}

// ───────────────────────────── Drawing Helpers ─────────────────────────────

fn draw_brand_logo(ui: &mut Ui, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(size, size), Sense::hover());
    let p = ui.painter();
    let c = rect.center();
    let r = size * 0.48;

    // Rounded dark emerald background badge
    p.rect_filled(
        rect,
        CornerRadius::same((size * 0.24) as u8),
        Palette::EMERALD_SOFT,
    );
    p.rect_stroke(
        rect,
        CornerRadius::same((size * 0.24) as u8),
        Stroke::new(1.4, Palette::EMERALD),
        StrokeKind::Inside,
    );

    // Shield polygon
    let shield = vec![
        Pos2::new(c.x, c.y - r * 0.68),
        Pos2::new(c.x + r * 0.56, c.y - r * 0.38),
        Pos2::new(c.x + r * 0.48, c.y + r * 0.16),
        Pos2::new(c.x, c.y + r * 0.68),
        Pos2::new(c.x - r * 0.48, c.y + r * 0.16),
        Pos2::new(c.x - r * 0.56, c.y - r * 0.38),
    ];
    p.add(egui::Shape::convex_polygon(
        shield,
        Color32::from_rgba_unmultiplied(0x10, 0xB9, 0x81, 0x3A),
        Stroke::new(1.5, Palette::EMERALD_BRIGHT),
    ));

    // Geometric scythe/blade diagonal cut inside shield
    p.line_segment(
        [
            Pos2::new(c.x - r * 0.28, c.y + r * 0.22),
            Pos2::new(c.x + r * 0.30, c.y - r * 0.24),
        ],
        Stroke::new(2.2, Palette::EMERALD_BRIGHT),
    );
    p.circle_filled(
        Pos2::new(c.x + r * 0.24, c.y - r * 0.18),
        r * 0.10,
        Palette::TEXT,
    );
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
    let stroke = Stroke::new(1.9, color);
    let p1 = Pos2::new(center.x - 4.5, center.y + 0.2);
    let p2 = Pos2::new(center.x - 1.2, center.y + 3.6);
    let p3 = Pos2::new(center.x + 4.8, center.y - 3.4);
    painter.line_segment([p1, p2], stroke);
    painter.line_segment([p2, p3], stroke);
}

fn bidi_text(text: &str, size: f32, color: Color32) -> egui::text::LayoutJob {
    i18n::bidi_layout_job(text, FontId::proportional(size), color)
}

fn render_pill(ui: &mut Ui, text: &str, fg: Color32, bg: Color32, border: Color32) {
    egui::Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(7, 2))
        .show(ui, |ui| {
            ui.label(bidi_text(text, 10.5, fg));
        });
}

fn render_drive_badge(ui: &mut Ui, drive_label: &str) {
    egui::Frame::new()
        .fill(Palette::CODE_BG)
        .stroke(Stroke::new(1.0, Palette::BORDER))
        .corner_radius(CornerRadius::same(5))
        .inner_margin(Margin::symmetric(6, 1))
        .show(ui, |ui| {
            ui.label(
                RichText::new(drive_label)
                    .size(11.0)
                    .monospace()
                    .color(Palette::TEXT_MUTED),
            );
        });
}

fn render_rank_badge(ui: &mut Ui, rank: usize) {
    let is_podium = rank <= 3;
    let (fg, bg, border) = if is_podium {
        (
            Palette::EMERALD_BRIGHT,
            Palette::EMERALD_SOFT,
            Palette::EMERALD,
        )
    } else {
        (Palette::TEXT_MUTED, Palette::PANEL_BG, Palette::BORDER)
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

fn render_kpi_card(ui: &mut Ui, title: &str, value: &str, sub: &str, accent: Color32) {
    let resp = theme::card_frame()
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(bidi_text(title, 11.0, Palette::TEXT_MUTED));
            ui.add_space(2.0);
            ui.label(bidi_text(value, 20.0, Palette::TEXT));
            ui.add_space(1.0);
            ui.label(bidi_text(sub, 10.5, Palette::TEXT_DIM));
        })
        .response;

    // Accent strip along the left edge
    let strip = Rect::from_min_size(
        Pos2::new(resp.rect.min.x, resp.rect.min.y + 9.0),
        Vec2::new(3.0, (resp.rect.height() - 18.0).max(8.0)),
    );
    ui.painter()
        .rect_filled(strip, CornerRadius::same(2), accent);
}

fn inspector_kv(ui: &mut Ui, key: &str, val: &str, val_color: Color32) {
    ui.horizontal(|ui| {
        ui.label(bidi_text(key, 11.0, Palette::TEXT_DIM));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(
                RichText::new(truncate_str(val, 36))
                    .size(11.0)
                    .strong()
                    .color(val_color),
            );
        });
    });
}

fn safety_badge_style(
    safety: SafetyClass,
    s: &Strings,
) -> (&'static str, Color32, Color32, Color32) {
    match safety {
        SafetyClass::SafeStale => (
            s.badge_safe_stale,
            Palette::EMERALD_BRIGHT,
            Palette::EMERALD_SOFT,
            Palette::EMERALD,
        ),
        SafetyClass::ReviewFirst => (
            s.badge_review_first,
            Palette::AMBER,
            Palette::AMBER_SOFT,
            Palette::AMBER,
        ),
        SafetyClass::PinnedKeep => (
            s.badge_pinned,
            Palette::INDIGO,
            Palette::INDIGO_SOFT,
            Palette::INDIGO,
        ),
        SafetyClass::LockedActive => (
            s.badge_locked,
            Palette::CRIMSON,
            Palette::CRIMSON_SOFT,
            Palette::CRIMSON,
        ),
    }
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let taken: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{}…", taken)
    } else {
        taken
    }
}

fn shorten_path(path: &str, max_chars: usize) -> String {
    let count = path.chars().count();
    if count <= max_chars {
        return path.to_string();
    }
    let keep = max_chars.saturating_sub(3);
    let tail: String = path.chars().skip(count.saturating_sub(keep)).collect();
    format!("…{}", tail)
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
}
