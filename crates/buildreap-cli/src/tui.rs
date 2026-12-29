use buildreap_core::{
    format_bytes, query_drive_space, sanitize_for_display, sanitize_path_for_display,
    sanitize_rebuild_command, scan, shorten_path_safe, truncate_chars_safe, ArtifactCategory,
    CandidateItem, DriveSpaceInfo, SafetyClass, ScanOptions, ScanReport,
};
use buildreap_engine::{
    build_dry_run_plan, canonical_display_path, execute_cleanup_plan, load_keep_list, CleanupMode,
    CleanupPlan,
};
use crossterm::cursor::Show;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::{CrosstermBackend, TestBackend};
use ratatui::buffer::Buffer;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Clear, Gauge, List, ListItem, ListState, Paragraph, Tabs, Wrap,
};
use ratatui::{Frame, Terminal};
use std::collections::HashSet;
use std::fs;
use std::io::{self, Stdout, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

// Aegis Native Graphite Dark TUI palette (neutral graphite, calm hairlines, cobalt accent)
const BG_CANVAS: Color = Color::Rgb(0x11, 0x13, 0x18); // #111318
const BG_SURFACE: Color = Color::Rgb(0x18, 0x1B, 0x22); // #181B22
const BG_ELEVATED: Color = Color::Rgb(0x20, 0x24, 0x2E); // #20242E
const BG_SELECTED: Color = Color::Rgb(0x1C, 0x26, 0x36); // #1C2636
const BORDER_HAIRLINE: Color = Color::Rgb(0x2A, 0x30, 0x3C); // #2A303C
const ACCENT_COBALT: Color = Color::Rgb(0x3B, 0x82, 0xF6); // #3B82F6
const SEMANTIC_SAFE: Color = Color::Rgb(0x34, 0xD3, 0x99); // #34D399
const SEMANTIC_WARN: Color = Color::Rgb(0xFB, 0xBF, 0x24); // #FBBF24
const SEMANTIC_DANGER: Color = Color::Rgb(0xF8, 0x71, 0x71); // #F87171
const TEXT_PRIMARY: Color = Color::Rgb(0xF1, 0xF5, 0xF9); // #F1F5F9
const TEXT_SECONDARY: Color = Color::Rgb(0x94, 0xA3, 0xB8); // #94A3B8
const TEXT_MUTED: Color = Color::Rgb(0x7E, 0x8D, 0xA1); // #7E8DA1

static TERMINAL_ACTIVE: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiTab {
    Projects = 0,
    GlobalCaches = 1,
    AiModels = 2,
    Shielded = 3,
}

impl TuiTab {
    pub fn from_index(idx: usize) -> Self {
        match idx % 4 {
            0 => Self::Projects,
            1 => Self::GlobalCaches,
            2 => Self::AiModels,
            _ => Self::Shielded,
        }
    }

    pub fn next(self) -> Self {
        Self::from_index((self as usize) + 1)
    }

    pub fn prev(self) -> Self {
        Self::from_index((self as usize) + 3)
    }
}

#[derive(Debug, Clone)]
pub enum ActiveModal {
    None,
    DryRunPreview(CleanupPlan),
    ConfirmClean(CleanupPlan),
}

pub struct TuiState {
    pub scan_opts: ScanOptions,
    pub data_dir: PathBuf,
    pub report: ScanReport,
    pub drive_info: Option<DriveSpaceInfo>,
    pub active_tab: TuiTab,
    pub list_state: ListState,
    pub selected_ids: HashSet<String>,
    pub mode: CleanupMode,
    pub search_query: String,
    pub search_active: bool,
    pub modal: ActiveModal,
    pub keep_list_warning: Option<String>,
    pub status_toast: String,
    pub should_quit: bool,
}

impl TuiState {
    pub fn new(scan_opts: ScanOptions, data_dir: PathBuf) -> Self {
        let keep_list = load_keep_list(Some(&data_dir));
        let keep_list_warning = keep_list.warning.map(|w| sanitize_for_display(&w));
        let report = scan(&scan_opts);
        let drive_info = report
            .scanned_roots
            .first()
            .and_then(|p| query_drive_space(p))
            .or_else(|| {
                #[cfg(windows)]
                {
                    query_drive_space(Path::new("C:\\"))
                }
                #[cfg(not(windows))]
                {
                    query_drive_space(Path::new("/"))
                }
            });

        let initial_toast = if let Some(ref warn) = keep_list_warning {
            format!(
                "WARNING: keep_list.json unreadable/corrupt — cleanup blocked ({})",
                warn
            )
        } else {
            "Ready — Space toggle, a select SafeStale, d dry-run SHA-256, Enter clean".to_string()
        };

        let mut state = Self {
            scan_opts,
            data_dir,
            report,
            drive_info,
            active_tab: TuiTab::Projects,
            list_state: ListState::default(),
            selected_ids: HashSet::new(),
            mode: CleanupMode::RecycleBin,
            search_query: String::new(),
            search_active: false,
            modal: ActiveModal::None,
            keep_list_warning,
            status_toast: initial_toast,
            should_quit: false,
        };
        state.select_first_if_needed();
        state
    }

    pub fn visible_indices(&self) -> Vec<usize> {
        let query = sanitize_for_display(&self.search_query)
            .trim()
            .to_ascii_lowercase();
        self.report
            .items
            .iter()
            .enumerate()
            .filter(|(_, item)| {
                let matches_tab = match self.active_tab {
                    TuiTab::Projects => {
                        item.category == ArtifactCategory::ProjectArtifact
                            && !matches!(
                                item.safety,
                                SafetyClass::LockedActive | SafetyClass::PinnedKeep
                            )
                    }
                    TuiTab::GlobalCaches => {
                        item.category == ArtifactCategory::GlobalPackageCache
                            && !matches!(
                                item.safety,
                                SafetyClass::LockedActive | SafetyClass::PinnedKeep
                            )
                    }
                    TuiTab::AiModels => {
                        item.category == ArtifactCategory::AiModelCache
                            && !matches!(
                                item.safety,
                                SafetyClass::LockedActive | SafetyClass::PinnedKeep
                            )
                    }
                    TuiTab::Shielded => matches!(
                        item.safety,
                        SafetyClass::LockedActive | SafetyClass::PinnedKeep
                    ),
                };

                if !matches_tab {
                    return false;
                }

                if query.is_empty() {
                    return true;
                }

                sanitize_for_display(&item.label)
                    .to_ascii_lowercase()
                    .contains(&query)
                    || sanitize_for_display(&item.ecosystem)
                        .to_ascii_lowercase()
                        .contains(&query)
                    || sanitize_path_for_display(&item.path)
                        .to_ascii_lowercase()
                        .contains(&query)
                    || sanitize_for_display(&item.rule_id)
                        .to_ascii_lowercase()
                        .contains(&query)
            })
            .map(|(idx, _)| idx)
            .collect()
    }

    pub fn selected_candidate(&self) -> Option<&CandidateItem> {
        let visible = self.visible_indices();
        let pos = self.list_state.selected()?;
        let idx = *visible.get(pos)?;
        self.report.items.get(idx)
    }

    pub fn selected_reclaimable_bytes(&self) -> u64 {
        self.report
            .items
            .iter()
            .filter(|item| self.selected_ids.contains(&item.id))
            .map(|item| item.reclaimable_bytes)
            .sum()
    }

    pub fn select_all_safe_in_view(&mut self) {
        let visible = self.visible_indices();
        let mut added = 0usize;
        for idx in visible {
            if let Some(item) = self.report.items.get(idx) {
                if item.safety == SafetyClass::SafeStale
                    && !item.is_reparse_root
                    && self.selected_ids.insert(item.id.clone())
                {
                    added += 1;
                }
            }
        }
        self.status_toast = format!(
            "Selected {} SafeStale item(s) in current view ({} total selected).",
            added,
            self.selected_ids.len()
        );
    }

    pub fn clear_selection(&mut self) {
        self.selected_ids.clear();
        self.status_toast = "Selection cleared.".to_string();
    }

    pub fn toggle_current_selection(&mut self) {
        let visible = self.visible_indices();
        let Some(pos) = self.list_state.selected() else {
            return;
        };
        let Some(&idx) = visible.get(pos) else {
            return;
        };
        let item = &self.report.items[idx];
        let clean_label = sanitize_for_display(&item.label);
        match item.safety {
            SafetyClass::LockedActive => {
                self.status_toast = format!(
                    "Refused: '{}' is LOCKED by active project/process shield.",
                    clean_label
                );
            }
            SafetyClass::PinnedKeep => {
                self.status_toast =
                    format!("Refused: '{}' is PINNED in keep_list.json.", clean_label);
            }
            _ => {
                if item.is_reparse_root {
                    self.status_toast = format!(
                        "Refused: '{}' is a reparse point (junction/symlink).",
                        clean_label
                    );
                } else if self.selected_ids.remove(&item.id) {
                    self.status_toast = format!("Unselected '{}'.", clean_label);
                } else {
                    self.selected_ids.insert(item.id.clone());
                    self.status_toast = format!(
                        "Selected '{}' ({}).",
                        clean_label,
                        format_bytes(item.reclaimable_bytes)
                    );
                }
            }
        }
    }

    pub fn move_selection(&mut self, delta: isize) {
        let len = self.visible_indices().len();
        if len == 0 {
            self.list_state.select(None);
            return;
        }
        let current = self.list_state.selected().unwrap_or(0) as isize;
        let next = (current + delta).clamp(0, (len as isize) - 1) as usize;
        self.list_state.select(Some(next));
    }

    pub fn select_edge(&mut self, first: bool) {
        let len = self.visible_indices().len();
        if len == 0 {
            self.list_state.select(None);
        } else if first {
            self.list_state.select(Some(0));
        } else {
            self.list_state.select(Some(len - 1));
        }
    }

    pub fn switch_tab(&mut self, tab: TuiTab) {
        self.active_tab = tab;
        self.list_state.select(None);
        self.select_first_if_needed();
    }

    pub fn select_first_if_needed(&mut self) {
        let len = self.visible_indices().len();
        if len == 0 {
            self.list_state.select(None);
        } else if self.list_state.selected().map(|i| i >= len).unwrap_or(true) {
            self.list_state.select(Some(0));
        }
    }

    pub fn build_current_plan(&self) -> Result<CleanupPlan, String> {
        if let Some(ref warn) = self.keep_list_warning {
            return Err(format!(
                "Refusing cleanup while keep_list.json is unreadable or corrupt: {}",
                sanitize_for_display(warn)
            ));
        }
        let chosen: Vec<CandidateItem> = self
            .report
            .items
            .iter()
            .filter(|item| self.selected_ids.contains(&item.id))
            .cloned()
            .collect();
        if chosen.is_empty() {
            return Err(
                "No items selected. Press Space or 'a' to select SafeStale items.".to_string(),
            );
        }
        let allow_review = chosen
            .iter()
            .any(|item| item.safety == SafetyClass::ReviewFirst);
        build_dry_run_plan(&chosen, self.mode, allow_review)
            .map_err(|e| format!("Plan error: {}", sanitize_for_display(&e.to_string())))
    }

    pub fn rescan(&mut self) {
        let keep_list = load_keep_list(Some(&self.data_dir));
        self.keep_list_warning = keep_list.warning.map(|w| sanitize_for_display(&w));
        self.scan_opts.pinned_keep_paths = keep_list.entries.into_iter().map(|e| e.path).collect();
        self.report = scan(&self.scan_opts);
        let selectable_ids: HashSet<String> = self
            .report
            .items
            .iter()
            .filter(|i| {
                matches!(i.safety, SafetyClass::SafeStale | SafetyClass::ReviewFirst)
                    && !i.is_reparse_root
            })
            .map(|i| i.id.clone())
            .collect();
        self.selected_ids.retain(|id| selectable_ids.contains(id));
        if let Some(root) = self.report.scanned_roots.first() {
            self.drive_info = query_drive_space(root);
        }
        self.select_first_if_needed();
        if let Some(ref warn) = self.keep_list_warning {
            self.status_toast = format!(
                "WARNING: keep_list.json unreadable/corrupt — cleanup blocked ({})",
                warn
            );
        } else {
            self.status_toast = format!(
                "Rescanned {} item(s) in {} ms ({} safe reclaimable).",
                self.report.items.len(),
                self.report.duration_ms,
                format_bytes(self.report.safe_stale_reclaimable_bytes)
            );
        }
    }

    pub fn tab_counts(&self) -> [usize; 4] {
        let mut counts = [0usize; 4];
        for item in &self.report.items {
            if matches!(
                item.safety,
                SafetyClass::LockedActive | SafetyClass::PinnedKeep
            ) {
                counts[3] += 1;
            } else {
                match item.category {
                    ArtifactCategory::ProjectArtifact => counts[0] += 1,
                    ArtifactCategory::GlobalPackageCache => counts[1] += 1,
                    ArtifactCategory::AiModelCache => counts[2] += 1,
                }
            }
        }
        counts
    }
}

/// Idempotently restores raw mode, alternate screen, and cursor visibility.
fn restore_terminal_state() {
    if TERMINAL_ACTIVE.swap(false, Ordering::SeqCst) {
        let _ = disable_raw_mode();
        let mut stdout = io::stdout();
        let _ = execute!(stdout, LeaveAlternateScreen, Show);
        let _ = stdout.flush();
    }
}

/// RAII + panic-hook terminal guard ensuring raw mode and alternate screen are
/// restored on normal return, `?` error exit, unwind panic, AND `[profile.release]`
/// `panic = "abort"` (where panic hooks still execute before process abort).
struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> Result<(Self, Stdout), String> {
        enable_raw_mode()
            .map_err(|e| format!("cannot start interactive TUI (raw mode unavailable): {}", e))?;
        TERMINAL_ACTIVE.store(true, Ordering::SeqCst);

        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |panic_info| {
            restore_terminal_state();
            prev_hook(panic_info);
        }));

        let guard = Self;
        let mut stdout: Stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen)
            .map_err(|e| format!("failed to enter alternate screen: {}", e))?;
        Ok((guard, stdout))
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        restore_terminal_state();
    }
}

pub fn run_tui(
    scan_opts: ScanOptions,
    data_dir: PathBuf,
    render_ansi_snapshot: Option<PathBuf>,
) -> Result<(), String> {
    let mut state = TuiState::new(scan_opts, data_dir);

    // Non-interactive snapshot mode via ratatui TestBackend.
    if let Some(snapshot_path) = render_ansi_snapshot {
        state.select_all_safe_in_view();
        if state.active_tab == TuiTab::Projects && state.visible_indices().is_empty() {
            for tab in [TuiTab::AiModels, TuiTab::GlobalCaches, TuiTab::Shielded] {
                state.switch_tab(tab);
                if !state.visible_indices().is_empty() {
                    break;
                }
            }
        }
        let backend = TestBackend::new(124, 36);
        let mut terminal = Terminal::new(backend)
            .map_err(|e| format!("failed to initialize TestBackend: {}", e))?;
        terminal
            .draw(|f| render_tui_frame(f, &mut state))
            .map_err(|e| format!("failed to draw TUI snapshot frame: {}", e))?;
        let ansi = buffer_to_ansi(terminal.backend().buffer());
        if let Some(parent) = snapshot_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create snapshot directory: {}", e))?;
            }
        }
        fs::write(&snapshot_path, ansi.as_bytes()).map_err(|e| {
            format!(
                "failed to write ANSI snapshot '{}': {}",
                snapshot_path.display(),
                e
            )
        })?;
        return Ok(());
    }

    let (_guard, stdout) = TerminalGuard::enter()?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal =
        Terminal::new(backend).map_err(|e| format!("failed to create terminal: {}", e))?;

    loop {
        terminal
            .draw(|f| render_tui_frame(f, &mut state))
            .map_err(|e| format!("TUI draw error: {}", e))?;

        if state.should_quit {
            break;
        }

        if event::poll(Duration::from_millis(120))
            .map_err(|e| format!("TUI event poll error: {}", e))?
        {
            if let Event::Key(key) =
                event::read().map_err(|e| format!("TUI event read error: {}", e))?
            {
                if key.kind == KeyEventKind::Press {
                    handle_key_event(&mut state, key);
                }
            }
        }
    }

    Ok(())
}

fn handle_key_event(state: &mut TuiState, key: KeyEvent) {
    // Ctrl+C always exits cleanly.
    if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('c')) {
        state.should_quit = true;
        return;
    }

    // Modal handling takes priority.
    if !matches!(state.modal, ActiveModal::None) {
        match state.modal.clone() {
            ActiveModal::DryRunPreview(_) => match key.code {
                KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('d') | KeyCode::Enter => {
                    state.modal = ActiveModal::None;
                }
                _ => {}
            },
            ActiveModal::ConfirmClean(plan) => match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    state.modal = ActiveModal::None;
                    let allow_review = plan
                        .entries
                        .iter()
                        .any(|e| e.safety == SafetyClass::ReviewFirst);
                    let progress_noop: Option<&fn(usize, usize, &Path)> = None;
                    match execute_cleanup_plan(
                        &plan,
                        plan.mode_hint,
                        !allow_review,
                        Some(&state.data_dir),
                        progress_noop,
                    ) {
                        Ok(receipt) => {
                            state.status_toast = format!(
                                "Reclaimed {} succeeded, {} failed (disk Δ {}).",
                                receipt.succeeded_count,
                                receipt.failed_count,
                                format_signed_bytes(receipt.actual_drive_free_delta_bytes)
                            );
                            state.rescan();
                        }
                        Err(e) => {
                            state.status_toast = format!(
                                "Cleanup rejected/failed: {}",
                                sanitize_for_display(&e.to_string())
                            );
                        }
                    }
                }
                KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Char('q') => {
                    state.modal = ActiveModal::None;
                    state.status_toast = "Cleanup cancelled.".to_string();
                }
                _ => {}
            },
            ActiveModal::None => {}
        }
        return;
    }

    // Live search input bar mode (rejects BiDi Trojan-Source and control characters).
    if state.search_active {
        match key.code {
            KeyCode::Esc => {
                state.search_active = false;
                state.search_query.clear();
                state.select_first_if_needed();
            }
            KeyCode::Enter => {
                state.search_active = false;
                state.select_first_if_needed();
            }
            KeyCode::Backspace => {
                state.search_query.pop();
                state.select_first_if_needed();
            }
            KeyCode::Char(c) if !c.is_control() && !buildreap_core::is_bidi_control(c) => {
                state.search_query.push(c);
                state.select_first_if_needed();
            }
            _ => {}
        }
        return;
    }

    match key.code {
        KeyCode::Char('q') | KeyCode::Esc => state.should_quit = true,
        KeyCode::Tab => state.switch_tab(state.active_tab.next()),
        KeyCode::BackTab => state.switch_tab(state.active_tab.prev()),
        KeyCode::Char('1') => state.switch_tab(TuiTab::Projects),
        KeyCode::Char('2') => state.switch_tab(TuiTab::GlobalCaches),
        KeyCode::Char('3') => state.switch_tab(TuiTab::AiModels),
        KeyCode::Char('4') => state.switch_tab(TuiTab::Shielded),
        KeyCode::Up | KeyCode::Char('k') => state.move_selection(-1),
        KeyCode::Down | KeyCode::Char('j') => state.move_selection(1),
        KeyCode::PageUp => state.move_selection(-10),
        KeyCode::PageDown => state.move_selection(10),
        KeyCode::Home | KeyCode::Char('g') => state.select_edge(true),
        KeyCode::End | KeyCode::Char('G') => state.select_edge(false),
        KeyCode::Char(' ') => state.toggle_current_selection(),
        KeyCode::Char('a') => state.select_all_safe_in_view(),
        KeyCode::Char('c') => state.clear_selection(),
        KeyCode::Char('/') => {
            state.search_active = true;
            state.status_toast =
                "Search active — type to filter, Enter keep, Esc clear.".to_string();
        }
        KeyCode::Char('m') => {
            state.mode = match state.mode {
                CleanupMode::RecycleBin => CleanupMode::FastPurge,
                CleanupMode::FastPurge => CleanupMode::RecycleBin,
            };
            state.status_toast = format!("Mode switched to {}.", mode_label(state.mode));
        }
        KeyCode::Char('d') => match state.build_current_plan() {
            Ok(plan) => state.modal = ActiveModal::DryRunPreview(plan),
            Err(msg) => state.status_toast = msg,
        },
        KeyCode::Enter => match state.build_current_plan() {
            Ok(plan) => state.modal = ActiveModal::ConfirmClean(plan),
            Err(msg) => state.status_toast = msg,
        },
        KeyCode::Char('r') => state.rescan(),
        _ => {}
    }
}

pub fn render_tui_frame(f: &mut Frame, state: &mut TuiState) {
    let area = f.area();
    f.render_widget(Block::default().style(Style::default().bg(BG_CANVAS)), area);

    let root_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Header bar + gauge
            Constraint::Length(3), // Tabs + optional search
            Constraint::Min(10),   // Main split workspace (list + inspector)
            Constraint::Length(4), // Footer: 2 bordered interior rows (status toast + key hints)
        ])
        .split(area);

    render_header(f, state, root_chunks[0]);
    render_tabs_and_search(f, state, root_chunks[1]);

    let body_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(root_chunks[2]);

    render_item_list(f, state, body_chunks[0]);
    render_inspector(f, state, body_chunks[1]);
    render_footer(f, state, root_chunks[3]);

    match state.modal.clone() {
        ActiveModal::DryRunPreview(plan) => render_dryrun_modal(f, &plan, area),
        ActiveModal::ConfirmClean(plan) => render_confirm_modal(f, &plan, plan.mode_hint, area),
        ActiveModal::None => {}
    }
}

fn render_header(f: &mut Frame, state: &TuiState, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Length(24), // Brand
            Constraint::Min(20),    // Drive / recovery gauge
            Constraint::Length(18), // Mode indicator
        ])
        .split(area);

    let brand = Paragraph::new(Line::from(vec![
        Span::styled(
            " ▪ ",
            Style::default()
                .fg(ACCENT_COBALT)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "BUILDREAP",
            Style::default()
                .fg(TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(" v{}", env!("CARGO_PKG_VERSION")),
            Style::default().fg(TEXT_SECONDARY),
        ),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(BORDER_HAIRLINE))
            .style(Style::default().bg(BG_SURFACE)),
    );
    f.render_widget(brand, chunks[0]);

    let selected_bytes = state.selected_reclaimable_bytes();
    let (ratio, label) = if let Some(ref drv) = state.drive_info {
        let total = drv.total_bytes.max(1);
        let projected_free = drv.free_bytes.saturating_add(selected_bytes).min(total);
        let r = (projected_free as f64 / total as f64).clamp(0.0, 1.0);
        let lbl = format!(
            "{} free {} → {} (+{} selected)",
            sanitize_path_for_display(&drv.root),
            format_bytes(drv.free_bytes),
            format_bytes(projected_free),
            format_bytes(selected_bytes)
        );
        (r, lbl)
    } else {
        let safe_total = state.report.safe_stale_reclaimable_bytes.max(1);
        let r = (selected_bytes as f64 / safe_total as f64).clamp(0.0, 1.0);
        let lbl = format!(
            "Selected recovery: {} / {} SafeStale",
            format_bytes(selected_bytes),
            format_bytes(state.report.safe_stale_reclaimable_bytes)
        );
        (r, lbl)
    };

    let gauge = Gauge::default()
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(BORDER_HAIRLINE))
                .style(Style::default().bg(BG_SURFACE)),
        )
        .gauge_style(Style::default().fg(ACCENT_COBALT).bg(BG_ELEVATED))
        .ratio(ratio)
        .label(Span::styled(
            label,
            Style::default()
                .fg(TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        ));
    f.render_widget(gauge, chunks[1]);

    let mode_dot_color = match state.mode {
        CleanupMode::RecycleBin => ACCENT_COBALT,
        CleanupMode::FastPurge => SEMANTIC_WARN,
    };
    let mode_widget = Paragraph::new(Line::from(vec![
        Span::styled(" ● ", Style::default().fg(mode_dot_color)),
        Span::styled(
            mode_label(state.mode),
            Style::default()
                .fg(TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        ),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(BORDER_HAIRLINE))
            .style(Style::default().bg(BG_SURFACE)),
    );
    f.render_widget(mode_widget, chunks[2]);
}

fn render_tabs_and_search(f: &mut Frame, state: &TuiState, area: Rect) {
    let wide = area.width >= 120;
    let search_width = if wide { 30 } else { 22 };
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(44), Constraint::Length(search_width)])
        .split(area);

    let counts = state.tab_counts();
    let caches_label = if wide { "Global Caches" } else { "Caches" };
    let titles = [
        format!("[1] Projects ({})", counts[0]),
        format!("[2] {} ({})", caches_label, counts[1]),
        format!("[3] AI Models ({})", counts[2]),
        format!("[4] Shielded ({})", counts[3]),
    ]
    .into_iter()
    .map(Line::from)
    .collect::<Vec<_>>();

    let divider = if wide { " │ " } else { "│" };
    let tabs = Tabs::new(titles)
        .select(state.active_tab as usize)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(BORDER_HAIRLINE))
                .style(Style::default().bg(BG_SURFACE)),
        )
        .style(Style::default().fg(TEXT_SECONDARY))
        .highlight_style(
            Style::default()
                .fg(TEXT_PRIMARY)
                .bg(BG_ELEVATED)
                .add_modifier(Modifier::BOLD),
        )
        .divider(Span::styled(divider, Style::default().fg(BORDER_HAIRLINE)));
    f.render_widget(tabs, chunks[0]);

    let search_border = if state.search_active {
        ACCENT_COBALT
    } else {
        BORDER_HAIRLINE
    };
    let clean_query = sanitize_for_display(&state.search_query);
    let search_text = if state.search_active {
        format!("/ {}█", clean_query)
    } else if clean_query.is_empty() {
        if wide {
            "/ press '/' to filter".to_string()
        } else {
            "/ filter ('/')".to_string()
        }
    } else {
        format!("filter: {}", clean_query)
    };
    let search_color = if state.search_active || !clean_query.is_empty() {
        TEXT_PRIMARY
    } else {
        TEXT_MUTED
    };

    let search = Paragraph::new(Span::styled(search_text, Style::default().fg(search_color)))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(search_border))
                .style(Style::default().bg(BG_SURFACE)),
        );
    f.render_widget(search, chunks[1]);
}

fn render_item_list(f: &mut Frame, state: &mut TuiState, area: Rect) {
    let visible = state.visible_indices();
    let selected_bytes = state.selected_reclaimable_bytes();
    let items: Vec<ListItem> = if visible.is_empty() {
        vec![ListItem::new(Line::from(Span::styled(
            "  (no items match this tab/filter)",
            Style::default().fg(TEXT_SECONDARY),
        )))]
    } else {
        visible
            .iter()
            .map(|&idx| {
                let item = &state.report.items[idx];
                let checked = state.selected_ids.contains(&item.id);
                let (badge, dot_color) = match item.safety {
                    SafetyClass::SafeStale => ("SAFE  ", SEMANTIC_SAFE),
                    SafetyClass::ReviewFirst => ("REVIEW", SEMANTIC_WARN),
                    SafetyClass::PinnedKeep => ("PINNED", ACCENT_COBALT),
                    SafetyClass::LockedActive => ("LOCKED", SEMANTIC_DANGER),
                };
                let (mark, mark_style) = match item.safety {
                    SafetyClass::LockedActive | SafetyClass::PinnedKeep => {
                        (" · ", Style::default().fg(dot_color))
                    }
                    _ if item.is_reparse_root => (" · ", Style::default().fg(SEMANTIC_WARN)),
                    _ if checked => (
                        "[x]",
                        Style::default()
                            .fg(ACCENT_COBALT)
                            .add_modifier(Modifier::BOLD),
                    ),
                    _ => ("[ ]", Style::default().fg(TEXT_MUTED)),
                };
                let eco_col = format!("{:<12}", truncate_chars_safe(&item.ecosystem, 12));
                let clean_label = sanitize_for_display(&item.label);

                ListItem::new(Line::from(vec![
                    Span::styled(format!("{mark} "), mark_style),
                    Span::styled("● ", Style::default().fg(dot_color)),
                    Span::styled(format!("{badge} "), Style::default().fg(dot_color)),
                    Span::styled(
                        format!("{:>10} ", format_bytes(item.reclaimable_bytes)),
                        Style::default().fg(TEXT_PRIMARY),
                    ),
                    Span::styled(
                        format!("{:>4}d ", item.age_days),
                        Style::default().fg(TEXT_SECONDARY),
                    ),
                    Span::styled(format!("{eco_col} "), Style::default().fg(TEXT_SECONDARY)),
                    Span::styled(clean_label, Style::default().fg(TEXT_PRIMARY)),
                ]))
            })
            .collect()
    };

    let list = List::new(items)
        .block(
            Block::default()
                .title(Span::styled(
                    format!(
                        " Artifacts ({} shown · {} selected · {}) ",
                        visible.len(),
                        state.selected_ids.len(),
                        format_bytes(selected_bytes)
                    ),
                    Style::default()
                        .fg(TEXT_PRIMARY)
                        .add_modifier(Modifier::BOLD),
                ))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(BORDER_HAIRLINE))
                .style(Style::default().bg(BG_SURFACE)),
        )
        .highlight_style(
            Style::default()
                .bg(BG_SELECTED)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▸ ");

    f.render_stateful_widget(list, area, &mut state.list_state);
}

fn render_inspector(f: &mut Frame, state: &TuiState, area: Rect) {
    let block = Block::default()
        .title(Span::styled(
            " Inspector ",
            Style::default()
                .fg(TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(BORDER_HAIRLINE))
        .style(Style::default().bg(BG_SURFACE));

    let lines = if let Some(item) = state.selected_candidate() {
        let safety_color = match item.safety {
            SafetyClass::SafeStale => SEMANTIC_SAFE,
            SafetyClass::ReviewFirst => SEMANTIC_WARN,
            SafetyClass::PinnedKeep => ACCENT_COBALT,
            SafetyClass::LockedActive => SEMANTIC_DANGER,
        };

        let mut out = vec![
            Line::from(vec![
                Span::styled("Label:    ", Style::default().fg(TEXT_SECONDARY)),
                Span::styled(
                    sanitize_for_display(&item.label),
                    Style::default()
                        .fg(TEXT_PRIMARY)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("Safety:   ", Style::default().fg(TEXT_SECONDARY)),
                Span::styled("● ", Style::default().fg(safety_color)),
                Span::styled(
                    format!("{:?}", item.safety),
                    Style::default()
                        .fg(safety_color)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("Reason:   ", Style::default().fg(TEXT_SECONDARY)),
                Span::styled(
                    sanitize_for_display(&item.safety_reason),
                    Style::default().fg(TEXT_PRIMARY),
                ),
            ]),
            Line::from(""),
            Line::from(vec![
                Span::styled("Path:     ", Style::default().fg(TEXT_SECONDARY)),
                Span::styled(
                    sanitize_path_for_display(&item.path),
                    Style::default().fg(TEXT_PRIMARY),
                ),
            ]),
            Line::from(vec![
                Span::styled("Rule:     ", Style::default().fg(TEXT_SECONDARY)),
                Span::styled(
                    sanitize_for_display(&item.rule_id),
                    Style::default().fg(ACCENT_COBALT),
                ),
            ]),
            Line::from(vec![
                Span::styled("Proof:    ", Style::default().fg(TEXT_SECONDARY)),
                Span::styled(
                    sanitize_for_display(&item.anchor_proof),
                    Style::default().fg(TEXT_PRIMARY),
                ),
            ]),
            Line::from(""),
            Line::from(Span::styled(
                "Disk Accounting (Hardlink-Deduped)",
                Style::default()
                    .fg(TEXT_PRIMARY)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(vec![
                Span::styled("  Logical:     ", Style::default().fg(TEXT_SECONDARY)),
                Span::styled(
                    format_bytes(item.logical_bytes),
                    Style::default().fg(TEXT_PRIMARY),
                ),
            ]),
            Line::from(vec![
                Span::styled("  Physical:    ", Style::default().fg(TEXT_SECONDARY)),
                Span::styled(
                    format_bytes(item.physical_bytes),
                    Style::default().fg(TEXT_PRIMARY),
                ),
            ]),
            Line::from(vec![
                Span::styled("  Reclaimable: ", Style::default().fg(TEXT_SECONDARY)),
                Span::styled(
                    format_bytes(item.reclaimable_bytes),
                    Style::default()
                        .fg(TEXT_PRIMARY)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("  Shared HL:   ", Style::default().fg(TEXT_SECONDARY)),
                Span::styled(
                    format!(
                        "{} ({} files)",
                        format_bytes(item.shared_hardlink_bytes),
                        item.hardlinked_files
                    ),
                    Style::default().fg(if item.shared_hardlink_bytes > 0 {
                        SEMANTIC_WARN
                    } else {
                        TEXT_SECONDARY
                    }),
                ),
            ]),
            Line::from(""),
            Line::from(vec![
                Span::styled("Last active: ", Style::default().fg(TEXT_SECONDARY)),
                Span::styled(
                    format!("{} day(s) ago", item.age_days),
                    Style::default().fg(TEXT_PRIMARY),
                ),
            ]),
        ];

        if let Some(ref lock) = item.active_lock_detail {
            out.push(Line::from(vec![
                Span::styled("Lock detail: ", Style::default().fg(SEMANTIC_DANGER)),
                Span::styled(
                    sanitize_for_display(lock),
                    Style::default().fg(SEMANTIC_DANGER),
                ),
            ]));
        }

        out.push(Line::from(""));
        out.push(Line::from(Span::styled(
            "Rebuild Command:",
            Style::default().fg(TEXT_SECONDARY),
        )));
        out.push(Line::from(Span::styled(
            format!("  $ {}", sanitize_rebuild_command(&item.rebuild_command)),
            Style::default()
                .fg(TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        )));
        out
    } else {
        vec![Line::from(Span::styled(
            "Select an artifact row to inspect anchor proof, NTFS hardlink deduplication, lock status, and rebuild command.",
            Style::default().fg(TEXT_SECONDARY),
        ))]
    };

    let paragraph = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false });
    f.render_widget(paragraph, area);
}

fn render_footer(f: &mut Frame, state: &TuiState, area: Rect) {
    let inner_width = area.width.saturating_sub(2) as usize;
    let status_prefix = " ● ";
    let max_toast_chars = inner_width.saturating_sub(status_prefix.chars().count() + 1);
    let raw_status = if let Some(ref warn) = state.keep_list_warning {
        format!(
            "KEEP-LIST ERROR (cleanup blocked): {}",
            sanitize_for_display(warn)
        )
    } else {
        sanitize_for_display(&state.status_toast)
    };
    let toast_text = truncate_chars_safe(&raw_status, max_toast_chars);
    let (dot_color, text_color, border_color) = if state.keep_list_warning.is_some() {
        (SEMANTIC_DANGER, SEMANTIC_DANGER, SEMANTIC_DANGER)
    } else {
        (ACCENT_COBALT, TEXT_PRIMARY, BORDER_HAIRLINE)
    };

    let key_style = Style::default()
        .fg(TEXT_PRIMARY)
        .add_modifier(Modifier::BOLD);
    let label_style = Style::default().fg(TEXT_SECONDARY);

    let hints: [(&str, &str); 11] = [
        ("j/k", ":Move"),
        ("Tab", ":View"),
        ("Space", ":Toggle"),
        ("a", ":Safe"),
        ("c", ":Clear"),
        ("/", ":Find"),
        ("d", ":Plan"),
        ("m", ":Mode"),
        ("Enter", ":Clean"),
        ("r", ":Scan"),
        ("q", ":Quit"),
    ];
    let mut hint_spans = Vec::with_capacity(hints.len() * 3);
    hint_spans.push(Span::raw(" "));
    for (idx, (key, action)) in hints.iter().enumerate() {
        if idx > 0 {
            hint_spans.push(Span::raw(" "));
        }
        hint_spans.push(Span::styled(*key, key_style));
        hint_spans.push(Span::styled(*action, label_style));
    }

    let lines = vec![
        Line::from(vec![
            Span::styled(status_prefix, Style::default().fg(dot_color)),
            Span::styled(toast_text, Style::default().fg(text_color)),
        ]),
        Line::from(hint_spans),
    ];
    let footer = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(border_color))
            .style(Style::default().bg(BG_SURFACE)),
    );
    f.render_widget(footer, area);
}

fn render_dryrun_modal(f: &mut Frame, plan: &CleanupPlan, area: Rect) {
    let popup = centered_rect(76, 62, area);
    f.render_widget(Clear, popup);

    let mut lines = vec![
        Line::from(vec![
            Span::styled("Plan SHA-256: ", Style::default().fg(TEXT_SECONDARY)),
            Span::styled(
                sanitize_for_display(&plan.plan_sha256),
                Style::default()
                    .fg(TEXT_PRIMARY)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Mode / Items: ", Style::default().fg(TEXT_SECONDARY)),
            Span::styled(
                format!(
                    "{}  |  {} entries  |  Expected Reclaimable: {}",
                    mode_label(plan.mode_hint),
                    plan.entries.len(),
                    format_bytes(plan.total_expected_reclaimable_bytes)
                ),
                Style::default().fg(TEXT_PRIMARY),
            ),
        ]),
        Line::from(""),
    ];

    let path_budget = popup.width.saturating_sub(26) as usize;
    for entry in plan.entries.iter().take(12) {
        let canon = canonical_display_path(&entry.path);
        lines.push(Line::from(vec![
            Span::styled(
                format!("  [{:<11}] ", format!("{:?}", entry.safety)),
                Style::default().fg(SEMANTIC_SAFE),
            ),
            Span::styled(
                format!("{:>10}  ", format_bytes(entry.expected_reclaimable_bytes)),
                Style::default().fg(TEXT_PRIMARY),
            ),
            Span::styled(
                shorten_path_safe(&canon, path_budget.max(24)),
                Style::default().fg(TEXT_SECONDARY),
            ),
        ]));
    }
    if plan.entries.len() > 12 {
        lines.push(Line::from(Span::styled(
            format!("  … and {} more entries", plan.entries.len() - 12),
            Style::default().fg(TEXT_SECONDARY),
        )));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Read-only SHA-256 dry-run preview (canonical paths). Press Esc / Enter / d to close.",
        Style::default().fg(ACCENT_COBALT),
    )));

    let modal = Paragraph::new(lines)
        .block(
            Block::default()
                .title(Span::styled(
                    " Cryptographic Dry-Run Plan Preview ",
                    Style::default()
                        .fg(TEXT_PRIMARY)
                        .add_modifier(Modifier::BOLD),
                ))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(ACCENT_COBALT))
                .style(Style::default().bg(BG_SURFACE)),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(modal, popup);
}

fn render_confirm_modal(f: &mut Frame, plan: &CleanupPlan, mode: CleanupMode, area: Rect) {
    let popup = centered_rect(72, 56, area);
    f.render_widget(Clear, popup);

    let mode_color = match mode {
        CleanupMode::RecycleBin => ACCENT_COBALT,
        CleanupMode::FastPurge => SEMANTIC_WARN,
    };

    let mut lines = vec![
        Line::from(vec![
            Span::styled("Mode:         ", Style::default().fg(TEXT_SECONDARY)),
            Span::styled(
                mode_label(mode),
                Style::default().fg(mode_color).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Entries:      ", Style::default().fg(TEXT_SECONDARY)),
            Span::styled(
                format!(
                    "{}  |  Reclaimable: {}",
                    plan.entries.len(),
                    format_bytes(plan.total_expected_reclaimable_bytes)
                ),
                Style::default()
                    .fg(TEXT_PRIMARY)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Plan SHA-256: ", Style::default().fg(TEXT_SECONDARY)),
            Span::styled(
                sanitize_for_display(&plan.plan_sha256),
                Style::default().fg(TEXT_PRIMARY),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "Verified Canonical Targets:",
            Style::default()
                .fg(TEXT_SECONDARY)
                .add_modifier(Modifier::BOLD),
        )),
    ];

    let path_budget = popup.width.saturating_sub(18) as usize;
    for entry in plan.entries.iter().take(6) {
        let canon = canonical_display_path(&entry.path);
        lines.push(Line::from(vec![
            Span::styled(
                format!("  {:>10}  ", format_bytes(entry.expected_reclaimable_bytes)),
                Style::default().fg(TEXT_PRIMARY),
            ),
            Span::styled(
                shorten_path_safe(&canon, path_budget.max(24)),
                Style::default().fg(TEXT_SECONDARY),
            ),
        ]));
    }
    if plan.entries.len() > 6 {
        lines.push(Line::from(Span::styled(
            format!("  … and {} more verified target(s)", plan.entries.len() - 6),
            Style::default().fg(TEXT_MUTED),
        )));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Press [y] to execute this verified plan, or [Esc] / [n] to cancel.",
        Style::default()
            .fg(TEXT_PRIMARY)
            .add_modifier(Modifier::BOLD),
    )));

    let modal = Paragraph::new(lines)
        .block(
            Block::default()
                .title(Span::styled(
                    " Confirm Cleanup Execution ",
                    Style::default()
                        .fg(TEXT_PRIMARY)
                        .add_modifier(Modifier::BOLD),
                ))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(mode_color))
                .style(Style::default().bg(BG_SURFACE)),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(modal, popup);
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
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

fn buffer_to_ansi(buf: &Buffer) -> String {
    let mut out = String::with_capacity((buf.area.width as usize * buf.area.height as usize) * 8);
    let mut last_fg = Color::Reset;
    let mut last_bg = Color::Reset;
    let mut last_bold = false;

    for y in buf.area.top()..buf.area.bottom() {
        for x in buf.area.left()..buf.area.right() {
            let cell = &buf[(x, y)];
            let fg = cell.fg;
            let bg = cell.bg;
            let bold = cell.modifier.contains(Modifier::BOLD);

            if fg != last_fg || bg != last_bg || bold != last_bold {
                out.push_str("\x1b[0");
                if bold {
                    out.push_str(";1");
                }
                push_ansi_color(&mut out, fg, true);
                push_ansi_color(&mut out, bg, false);
                out.push('m');
                last_fg = fg;
                last_bg = bg;
                last_bold = bold;
            }
            let sym = sanitize_for_display(cell.symbol());
            if sym.is_empty() {
                out.push(' ');
            } else {
                out.push_str(&sym);
            }
        }
        out.push_str("\x1b[0m\n");
        last_fg = Color::Reset;
        last_bg = Color::Reset;
        last_bold = false;
    }
    out
}

fn push_ansi_color(out: &mut String, color: Color, is_fg: bool) {
    let code = if is_fg { 38 } else { 48 };
    match color {
        Color::Rgb(r, g, b) => out.push_str(&format!(";{};2;{};{};{}", code, r, g, b)),
        Color::Indexed(i) => out.push_str(&format!(";{};5;{}", code, i)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn buffer_row_text(buf: &Buffer, y: u16) -> String {
        let mut row = String::new();
        for x in buf.area.left()..buf.area.right() {
            row.push_str(buf[(x, y)].symbol());
        }
        row
    }

    fn buffer_all_text(buf: &Buffer) -> String {
        let mut all = String::new();
        for y in buf.area.top()..buf.area.bottom() {
            all.push_str(&buffer_row_text(buf, y));
            all.push('\n');
        }
        all
    }

    fn create_rust_fixture(root: &Path, name: &str, payload_bytes: usize) -> PathBuf {
        let proj = root.join(name);
        let target = proj.join("target");
        fs::create_dir_all(target.join("debug").join(".fingerprint")).unwrap();
        fs::write(
            proj.join("Cargo.toml"),
            format!("[package]\nname = \"{}\"\nversion = \"0.1.0\"\n", name),
        )
        .unwrap();
        fs::write(
            target.join("CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55",
        )
        .unwrap();
        fs::write(
            target.join("debug").join("artifact.rlib"),
            vec![0xAAu8; payload_bytes],
        )
        .unwrap();
        proj
    }

    fn build_test_tui_state() -> (tempfile::TempDir, TuiState) {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("workspace");
        let data_dir = tmp.path().join("data");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&data_dir).unwrap();

        create_rust_fixture(&ws, "proj_unique_alpha_91", 8192);
        create_rust_fixture(&ws, "proj_unique_beta_92", 4096);
        let pinned = create_rust_fixture(&ws, "proj_unique_gamma_93", 2048);

        let opts = ScanOptions {
            roots: vec![ws],
            min_age_secs: 0,
            include_ai_caches: false,
            include_global_caches: false,
            include_recent_as_review: true,
            pinned_keep_paths: vec![pinned],
            max_depth: Some(6),
        };
        let state = TuiState::new(opts, data_dir);
        (tmp, state)
    }

    #[test]
    fn tui_renders_cleanly_at_100x28_without_footer_clipping() {
        let (_tmp, mut state) = build_test_tui_state();
        state.status_toast = format!("Status: {}", "x".repeat(140));

        let backend = TestBackend::new(100, 28);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal
            .draw(|f| render_tui_frame(f, &mut state))
            .expect("draw 100x28");

        let buf = terminal.backend().buffer();
        let header_row = buffer_row_text(buf, 1);
        assert!(header_row.contains("BUILDREAP"), "header: {}", header_row);
        assert!(header_row.contains("RECYCLE BIN"), "header: {}", header_row);

        let tabs_row = buffer_row_text(buf, 4);
        assert!(tabs_row.contains("[1] Projects"), "tabs: {}", tabs_row);
        assert!(tabs_row.contains("[4] Shielded"), "tabs: {}", tabs_row);

        // Footer occupies rows 24..28: 24 top border, 25 toast, 26 keybindings, 27 bottom border
        let toast_row = buffer_row_text(buf, 25);
        assert!(toast_row.contains('●'), "toast row: {}", toast_row);
        assert!(toast_row.contains("Status:"), "toast row: {}", toast_row);
        assert!(
            toast_row.contains('…'),
            "long toast should truncate cleanly: {}",
            toast_row
        );

        let hints_row = buffer_row_text(buf, 26);
        for token in [
            "j/k:Move",
            "Tab:View",
            "Space:Toggle",
            "a:Safe",
            "c:Clear",
            "/:Find",
            "d:Plan",
            "m:Mode",
            "Enter:Clean",
            "r:Scan",
            "q:Quit",
        ] {
            assert!(
                hints_row.contains(token),
                "footer keybinding '{}' clipped at 100x28: '{}'",
                token,
                hints_row
            );
        }

        // Also ensure larger and compact viewports render without panicking.
        for (w, h) in [(124, 36), (80, 24)] {
            let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
            t.draw(|f| render_tui_frame(f, &mut state))
                .expect("draw alternate viewport");
        }
    }

    #[test]
    fn tui_keyboard_navigation_and_modals_workflow() {
        let (_tmp, mut state) = build_test_tui_state();

        assert_eq!(state.active_tab, TuiTab::Projects);
        assert_eq!(state.visible_indices().len(), 2);
        assert_eq!(state.list_state.selected(), Some(0));

        // j / k + Home / End navigation
        handle_key_event(&mut state, key(KeyCode::Char('j')));
        assert_eq!(state.list_state.selected(), Some(1));
        handle_key_event(&mut state, key(KeyCode::Home));
        assert_eq!(state.list_state.selected(), Some(0));
        handle_key_event(&mut state, key(KeyCode::End));
        assert_eq!(state.list_state.selected(), Some(1));
        handle_key_event(&mut state, key(KeyCode::Char('k')));
        assert_eq!(state.list_state.selected(), Some(0));

        // Space toggles current SafeStale selection on and off
        handle_key_event(&mut state, key(KeyCode::Char(' ')));
        assert_eq!(state.selected_ids.len(), 1);
        handle_key_event(&mut state, key(KeyCode::Char(' ')));
        assert_eq!(state.selected_ids.len(), 0);

        // 'a' selects all SafeStale items in view
        handle_key_event(&mut state, key(KeyCode::Char('a')));
        assert_eq!(state.selected_ids.len(), 2);

        // 'd' opens SHA-256 dry-run preview modal and renders cleanly at 100x28
        handle_key_event(&mut state, key(KeyCode::Char('d')));
        match &state.modal {
            ActiveModal::DryRunPreview(plan) => {
                assert_eq!(plan.entries.len(), 2);
                assert_eq!(plan.plan_sha256.len(), 64);
            }
            other => panic!("expected DryRunPreview modal, got {:?}", other),
        }
        let mut terminal = Terminal::new(TestBackend::new(100, 28)).unwrap();
        terminal
            .draw(|f| render_tui_frame(f, &mut state))
            .expect("draw dry-run modal");

        // Esc closes modal without quitting
        handle_key_event(&mut state, key(KeyCode::Esc));
        assert!(matches!(state.modal, ActiveModal::None));
        assert!(!state.should_quit);

        // Enter opens ConfirmClean modal displaying verified canonical target paths
        handle_key_event(&mut state, key(KeyCode::Enter));
        assert!(matches!(state.modal, ActiveModal::ConfirmClean(_)));
        terminal
            .draw(|f| render_tui_frame(f, &mut state))
            .expect("draw confirm modal");
        let confirm_text = buffer_all_text(terminal.backend().buffer());
        assert!(
            confirm_text.contains("Verified Canonical Targets:"),
            "confirm modal must show canonical target paths: {}",
            confirm_text
        );
        assert!(confirm_text.contains("proj_unique_alpha_91"));
        handle_key_event(&mut state, key(KeyCode::Char('n')));
        assert!(matches!(state.modal, ActiveModal::None));

        // 'c' clears selection
        handle_key_event(&mut state, key(KeyCode::Char('c')));
        assert!(state.selected_ids.is_empty());

        // Tab / BackTab cycle through all 4 views
        handle_key_event(&mut state, key(KeyCode::Tab));
        assert_eq!(state.active_tab, TuiTab::GlobalCaches);
        handle_key_event(&mut state, key(KeyCode::Tab));
        assert_eq!(state.active_tab, TuiTab::AiModels);
        handle_key_event(&mut state, key(KeyCode::Tab));
        assert_eq!(state.active_tab, TuiTab::Shielded);
        assert_eq!(state.visible_indices().len(), 1);

        handle_key_event(&mut state, key(KeyCode::BackTab));
        assert_eq!(state.active_tab, TuiTab::AiModels);
        handle_key_event(&mut state, key(KeyCode::BackTab));
        assert_eq!(state.active_tab, TuiTab::GlobalCaches);
        handle_key_event(&mut state, key(KeyCode::BackTab));
        assert_eq!(state.active_tab, TuiTab::Projects);

        // '/' enters live filter mode, rejects BiDi control input, filters to 1 project, Esc clears
        handle_key_event(&mut state, key(KeyCode::Char('/')));
        assert!(state.search_active);
        handle_key_event(&mut state, key(KeyCode::Char('\u{202E}')));
        assert!(state.search_query.is_empty());
        for ch in "alpha_91".chars() {
            handle_key_event(&mut state, key(KeyCode::Char(ch)));
        }
        assert_eq!(state.visible_indices().len(), 1);
        handle_key_event(&mut state, key(KeyCode::Esc));
        assert!(!state.search_active);
        assert!(state.search_query.is_empty());
        assert_eq!(state.visible_indices().len(), 2);

        // 'm' toggles mode; 'q' exits cleanly
        handle_key_event(&mut state, key(KeyCode::Char('m')));
        assert_eq!(state.mode, CleanupMode::FastPurge);
        handle_key_event(&mut state, key(KeyCode::Char('q')));
        assert!(state.should_quit);
    }

    #[test]
    fn tui_rescan_reloads_keep_list_and_prunes_pinned_from_selection() {
        let (_tmp, mut state) = build_test_tui_state();
        handle_key_event(&mut state, key(KeyCode::Char('a')));
        assert_eq!(state.selected_ids.len(), 2);

        let first_item = state
            .report
            .items
            .iter()
            .find(|i| state.selected_ids.contains(&i.id))
            .expect("at least one selected item")
            .clone();
        let pin_target = first_item
            .project_root
            .as_deref()
            .unwrap_or(first_item.path.as_path());
        buildreap_engine::add_keep_path(
            pin_target,
            Some("external pin".to_string()),
            Some(&state.data_dir),
        )
        .unwrap();

        state.rescan();
        assert!(
            !state.selected_ids.contains(&first_item.id),
            "newly pinned item must be pruned from selection after rescan"
        );
        let refreshed = state
            .report
            .items
            .iter()
            .find(|i| i.path == first_item.path)
            .expect("pinned item still listed");
        assert_eq!(refreshed.safety, SafetyClass::PinnedKeep);
    }

    #[test]
    fn tui_sanitizes_bidi_trojan_source_and_escape_sequences_in_rendered_buffer() {
        let (_tmp, mut state) = build_test_tui_state();
        state.report.items[0].label = "spoof\u{202E}fdp.exe\x1b]52;c;evil\x07_target".to_string();
        state.report.items[0].safety_reason = "Stale\x1b[2J\rFAKE_CLEAN\u{2066}".to_string();
        state.report.items[0].rebuild_command = "cargo build\r\nrm -rf /\u{202E}".to_string();
        state.status_toast = "Toast\u{202E}\x1b]0;HIJACK\x07_ok".to_string();

        let mut terminal = Terminal::new(TestBackend::new(124, 36)).unwrap();
        terminal
            .draw(|f| render_tui_frame(f, &mut state))
            .expect("draw adversarial TUI frame");

        let rendered = buffer_all_text(terminal.backend().buffer());
        for ch in rendered.chars() {
            assert!(
                !buildreap_core::is_bidi_control(ch),
                "leaked BiDi control U+{:04X} into TUI buffer",
                ch as u32
            );
            assert!(
                ch == '\n' || !ch.is_control(),
                "leaked control char U+{:04X} into TUI buffer",
                ch as u32
            );
        }
        assert!(rendered.contains("spooffdp.exe_target"));
        assert!(!rendered.contains("]52;c;evil"));
    }
}
