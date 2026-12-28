use buildreap_core::{
    format_bytes, query_drive_space, scan, ArtifactCategory, CandidateItem, DriveSpaceInfo,
    SafetyClass, ScanOptions, ScanReport,
};
use buildreap_engine::{
    build_dry_run_plan, execute_cleanup_plan, load_keep_list, CleanupMode, CleanupPlan,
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
use std::io::{self, Stdout};
use std::path::{Path, PathBuf};
use std::time::Duration;

// Dark slate / emerald cybersecurity palette
const BG_CANVAS: Color = Color::Rgb(11, 15, 23);
const BG_CARD: Color = Color::Rgb(17, 24, 39);
const BG_SELECTED: Color = Color::Rgb(22, 32, 50);
const BORDER_SUBTLE: Color = Color::Rgb(31, 45, 66);
const ACCENT_EMERALD: Color = Color::Rgb(16, 185, 129);
const ACCENT_EMERALD_BRIGHT: Color = Color::Rgb(52, 211, 153);
const ACCENT_AMBER: Color = Color::Rgb(245, 158, 11);
const ACCENT_CRIMSON: Color = Color::Rgb(239, 68, 68);
const ACCENT_INDIGO: Color = Color::Rgb(99, 102, 241);
const TEXT_PRIMARY: Color = Color::Rgb(241, 245, 249);
const TEXT_MUTED: Color = Color::Rgb(148, 163, 184);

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
        let keep_list_warning = keep_list.warning;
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
        let query = self.search_query.trim().to_ascii_lowercase();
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

                item.label.to_ascii_lowercase().contains(&query)
                    || item.ecosystem.to_ascii_lowercase().contains(&query)
                    || item
                        .path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&query)
                    || item.rule_id.to_ascii_lowercase().contains(&query)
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
        match item.safety {
            SafetyClass::LockedActive => {
                self.status_toast = format!(
                    "Refused: '{}' is LOCKED by active project/process shield.",
                    item.label
                );
            }
            SafetyClass::PinnedKeep => {
                self.status_toast =
                    format!("Refused: '{}' is PINNED in keep_list.json.", item.label);
            }
            _ => {
                if item.is_reparse_root {
                    self.status_toast = format!(
                        "Refused: '{}' is a reparse point (junction/symlink).",
                        item.label
                    );
                } else if self.selected_ids.remove(&item.id) {
                    self.status_toast = format!("Unselected '{}'.", item.label);
                } else {
                    self.selected_ids.insert(item.id.clone());
                    self.status_toast = format!(
                        "Selected '{}' ({}).",
                        item.label,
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
                warn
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
            .map_err(|e| format!("Plan error: {}", e))
    }

    pub fn rescan(&mut self) {
        let keep_list = load_keep_list(Some(&self.data_dir));
        self.keep_list_warning = keep_list.warning;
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

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let mut stdout = io::stdout();
        let _ = execute!(stdout, LeaveAlternateScreen, Show);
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

    enable_raw_mode()
        .map_err(|e| format!("cannot start interactive TUI (raw mode unavailable): {}", e))?;
    let _guard = TerminalGuard;

    let mut stdout: Stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)
        .map_err(|e| format!("failed to enter alternate screen: {}", e))?;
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
                            state.status_toast = format!("Cleanup rejected/failed: {}", e);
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

    // Live search input bar mode.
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
            KeyCode::Char(c) => {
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
    // Base canvas fill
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
            Constraint::Length(18), // Mode pill
        ])
        .split(area);

    let brand = Paragraph::new(Line::from(vec![
        Span::styled(
            " ◆ BUILDREAP ",
            Style::default()
                .fg(BG_CANVAS)
                .bg(ACCENT_EMERALD)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(" v{} ", env!("CARGO_PKG_VERSION")),
            Style::default().fg(TEXT_MUTED),
        ),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(BORDER_SUBTLE))
            .style(Style::default().bg(BG_CARD)),
    );
    f.render_widget(brand, chunks[0]);

    let selected_bytes = state.selected_reclaimable_bytes();
    let (ratio, label) = if let Some(ref drv) = state.drive_info {
        let total = drv.total_bytes.max(1);
        let projected_free = drv.free_bytes.saturating_add(selected_bytes).min(total);
        let r = (projected_free as f64 / total as f64).clamp(0.0, 1.0);
        let lbl = format!(
            "{} free {} → {} (+{} selected)",
            drv.root.display(),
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
                .border_style(Style::default().fg(BORDER_SUBTLE))
                .style(Style::default().bg(BG_CARD)),
        )
        .gauge_style(
            Style::default()
                .fg(ACCENT_EMERALD)
                .bg(Color::Rgb(24, 34, 52)),
        )
        .ratio(ratio)
        .label(Span::styled(
            label,
            Style::default()
                .fg(TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        ));
    f.render_widget(gauge, chunks[1]);

    let mode_color = match state.mode {
        CleanupMode::RecycleBin => ACCENT_EMERALD_BRIGHT,
        CleanupMode::FastPurge => ACCENT_AMBER,
    };
    let mode_widget = Paragraph::new(Line::from(Span::styled(
        format!(" ● {} ", mode_label(state.mode)),
        Style::default().fg(mode_color).add_modifier(Modifier::BOLD),
    )))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(mode_color))
            .style(Style::default().bg(BG_CARD)),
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
                .border_style(Style::default().fg(BORDER_SUBTLE))
                .style(Style::default().bg(BG_CARD)),
        )
        .style(Style::default().fg(TEXT_MUTED))
        .highlight_style(
            Style::default()
                .fg(ACCENT_EMERALD_BRIGHT)
                .add_modifier(Modifier::BOLD),
        )
        .divider(Span::styled(divider, Style::default().fg(BORDER_SUBTLE)));
    f.render_widget(tabs, chunks[0]);

    let search_border = if state.search_active {
        ACCENT_EMERALD
    } else {
        BORDER_SUBTLE
    };
    let search_text = if state.search_active {
        format!("/ {}█", state.search_query)
    } else if state.search_query.is_empty() {
        if wide {
            "/ press '/' to filter".to_string()
        } else {
            "/ filter ('/')".to_string()
        }
    } else {
        format!("filter: {}", state.search_query)
    };
    let search_color = if state.search_active || !state.search_query.is_empty() {
        TEXT_PRIMARY
    } else {
        TEXT_MUTED
    };

    let search = Paragraph::new(Span::styled(search_text, Style::default().fg(search_color)))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(search_border))
                .style(Style::default().bg(BG_CARD)),
        );
    f.render_widget(search, chunks[1]);
}

fn render_item_list(f: &mut Frame, state: &mut TuiState, area: Rect) {
    let visible = state.visible_indices();
    let items: Vec<ListItem> = if visible.is_empty() {
        vec![ListItem::new(Line::from(Span::styled(
            "  (no items match this tab/filter)",
            Style::default().fg(TEXT_MUTED),
        )))]
    } else {
        visible
            .iter()
            .map(|&idx| {
                let item = &state.report.items[idx];
                let checked = state.selected_ids.contains(&item.id);
                let (badge, badge_color) = match item.safety {
                    SafetyClass::SafeStale => ("SAFE  ", ACCENT_EMERALD),
                    SafetyClass::ReviewFirst => ("REVIEW", ACCENT_AMBER),
                    SafetyClass::PinnedKeep => ("PINNED", ACCENT_INDIGO),
                    SafetyClass::LockedActive => ("LOCKED", ACCENT_CRIMSON),
                };
                let mark = match item.safety {
                    SafetyClass::LockedActive | SafetyClass::PinnedKeep => "🔒",
                    _ if checked => "[x]",
                    _ => "[ ]",
                };
                ListItem::new(Line::from(vec![
                    Span::styled(format!("{} ", mark), Style::default().fg(badge_color)),
                    Span::styled(
                        format!("{} ", badge),
                        Style::default()
                            .fg(badge_color)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("{:>10} ", format_bytes(item.reclaimable_bytes)),
                        Style::default().fg(TEXT_PRIMARY),
                    ),
                    Span::styled(
                        format!("{:>4}d ", item.age_days),
                        Style::default().fg(TEXT_MUTED),
                    ),
                    Span::styled(
                        format!("[{}] ", item.ecosystem),
                        Style::default().fg(ACCENT_EMERALD_BRIGHT),
                    ),
                    Span::styled(item.label.clone(), Style::default().fg(TEXT_PRIMARY)),
                ]))
            })
            .collect()
    };

    let list = List::new(items)
        .block(
            Block::default()
                .title(Span::styled(
                    format!(
                        " Artifacts ({} shown, {} selected) ",
                        visible.len(),
                        state.selected_ids.len()
                    ),
                    Style::default()
                        .fg(TEXT_PRIMARY)
                        .add_modifier(Modifier::BOLD),
                ))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(BORDER_SUBTLE))
                .style(Style::default().bg(BG_CARD)),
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
        .border_style(Style::default().fg(BORDER_SUBTLE))
        .style(Style::default().bg(BG_CARD));

    let lines = if let Some(item) = state.selected_candidate() {
        let safety_color = match item.safety {
            SafetyClass::SafeStale => ACCENT_EMERALD,
            SafetyClass::ReviewFirst => ACCENT_AMBER,
            SafetyClass::PinnedKeep => ACCENT_INDIGO,
            SafetyClass::LockedActive => ACCENT_CRIMSON,
        };

        let mut out = vec![
            Line::from(vec![
                Span::styled("Label:    ", Style::default().fg(TEXT_MUTED)),
                Span::styled(
                    &item.label,
                    Style::default()
                        .fg(TEXT_PRIMARY)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("Safety:   ", Style::default().fg(TEXT_MUTED)),
                Span::styled(
                    format!("{:?}", item.safety),
                    Style::default()
                        .fg(safety_color)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("Reason:   ", Style::default().fg(TEXT_MUTED)),
                Span::styled(&item.safety_reason, Style::default().fg(TEXT_PRIMARY)),
            ]),
            Line::from(""),
            Line::from(vec![
                Span::styled("Path:     ", Style::default().fg(TEXT_MUTED)),
                Span::styled(
                    item.path.display().to_string(),
                    Style::default().fg(TEXT_PRIMARY),
                ),
            ]),
            Line::from(vec![
                Span::styled("Rule:     ", Style::default().fg(TEXT_MUTED)),
                Span::styled(&item.rule_id, Style::default().fg(ACCENT_EMERALD_BRIGHT)),
            ]),
            Line::from(vec![
                Span::styled("Proof:    ", Style::default().fg(TEXT_MUTED)),
                Span::styled(&item.anchor_proof, Style::default().fg(TEXT_PRIMARY)),
            ]),
            Line::from(""),
            Line::from(Span::styled(
                "Disk Accounting (Hardlink-Deduped)",
                Style::default()
                    .fg(ACCENT_EMERALD_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(vec![
                Span::styled("  Logical:     ", Style::default().fg(TEXT_MUTED)),
                Span::styled(
                    format_bytes(item.logical_bytes),
                    Style::default().fg(TEXT_PRIMARY),
                ),
            ]),
            Line::from(vec![
                Span::styled("  Physical:    ", Style::default().fg(TEXT_MUTED)),
                Span::styled(
                    format_bytes(item.physical_bytes),
                    Style::default().fg(TEXT_PRIMARY),
                ),
            ]),
            Line::from(vec![
                Span::styled("  Reclaimable: ", Style::default().fg(TEXT_MUTED)),
                Span::styled(
                    format_bytes(item.reclaimable_bytes),
                    Style::default()
                        .fg(ACCENT_EMERALD)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("  Shared HL:   ", Style::default().fg(TEXT_MUTED)),
                Span::styled(
                    format!(
                        "{} ({} files)",
                        format_bytes(item.shared_hardlink_bytes),
                        item.hardlinked_files
                    ),
                    Style::default().fg(if item.shared_hardlink_bytes > 0 {
                        ACCENT_AMBER
                    } else {
                        TEXT_MUTED
                    }),
                ),
            ]),
            Line::from(""),
            Line::from(vec![
                Span::styled("Last active: ", Style::default().fg(TEXT_MUTED)),
                Span::styled(
                    format!("{} day(s) ago", item.age_days),
                    Style::default().fg(TEXT_PRIMARY),
                ),
            ]),
        ];

        if let Some(ref lock) = item.active_lock_detail {
            out.push(Line::from(vec![
                Span::styled("Lock detail: ", Style::default().fg(ACCENT_CRIMSON)),
                Span::styled(lock, Style::default().fg(ACCENT_CRIMSON)),
            ]));
        }

        out.push(Line::from(""));
        out.push(Line::from(Span::styled(
            "Rebuild Command:",
            Style::default().fg(TEXT_MUTED),
        )));
        out.push(Line::from(Span::styled(
            format!("  $ {}", item.rebuild_command),
            Style::default()
                .fg(ACCENT_EMERALD_BRIGHT)
                .add_modifier(Modifier::BOLD),
        )));
        out
    } else {
        vec![Line::from(Span::styled(
            "Select an artifact row to inspect anchor proof, NTFS hardlink deduplication, lock status, and rebuild command.",
            Style::default().fg(TEXT_MUTED),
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
        format!("KEEP-LIST ERROR (cleanup blocked): {}", warn)
    } else {
        state.status_toast.clone()
    };
    let toast_text = truncate_chars(&raw_status, max_toast_chars);
    let (dot_color, text_color, border_color) = if state.keep_list_warning.is_some() {
        (ACCENT_CRIMSON, ACCENT_CRIMSON, ACCENT_CRIMSON)
    } else {
        (ACCENT_EMERALD, TEXT_PRIMARY, BORDER_SUBTLE)
    };

    let key_style = Style::default()
        .fg(ACCENT_EMERALD_BRIGHT)
        .add_modifier(Modifier::BOLD);
    let label_style = Style::default().fg(TEXT_MUTED);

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
            .style(Style::default().bg(BG_CARD)),
    );
    f.render_widget(footer, area);
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else if max_chars == 1 {
        "…".to_string()
    } else {
        let mut out: String = s.chars().take(max_chars - 1).collect();
        out.push('…');
        out
    }
}

fn render_dryrun_modal(f: &mut Frame, plan: &CleanupPlan, area: Rect) {
    let popup = centered_rect(76, 62, area);
    f.render_widget(Clear, popup);

    let mut lines = vec![
        Line::from(vec![
            Span::styled("Plan SHA-256: ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                &plan.plan_sha256,
                Style::default()
                    .fg(ACCENT_EMERALD_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Entries:      ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                format!(
                    "{}  |  Expected Reclaimable: {}",
                    plan.entries.len(),
                    format_bytes(plan.total_expected_reclaimable_bytes)
                ),
                Style::default().fg(TEXT_PRIMARY),
            ),
        ]),
        Line::from(""),
    ];

    for entry in plan.entries.iter().take(12) {
        lines.push(Line::from(vec![
            Span::styled(
                format!("  [{:<6}] ", format!("{:?}", entry.safety)),
                Style::default().fg(ACCENT_EMERALD),
            ),
            Span::styled(
                format!("{:>10}  ", format_bytes(entry.expected_reclaimable_bytes)),
                Style::default().fg(TEXT_PRIMARY),
            ),
            Span::styled(
                entry.path.display().to_string(),
                Style::default().fg(TEXT_MUTED),
            ),
        ]));
    }
    if plan.entries.len() > 12 {
        lines.push(Line::from(Span::styled(
            format!("  … and {} more entries", plan.entries.len() - 12),
            Style::default().fg(TEXT_MUTED),
        )));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Read-only SHA-256 dry-run preview. Press Esc / Enter / d to close.",
        Style::default().fg(ACCENT_AMBER),
    )));

    let modal = Paragraph::new(lines)
        .block(
            Block::default()
                .title(Span::styled(
                    " Cryptographic Dry-Run Plan Preview ",
                    Style::default()
                        .fg(ACCENT_EMERALD_BRIGHT)
                        .add_modifier(Modifier::BOLD),
                ))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(ACCENT_EMERALD))
                .style(Style::default().bg(BG_CARD)),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(modal, popup);
}

fn render_confirm_modal(f: &mut Frame, plan: &CleanupPlan, mode: CleanupMode, area: Rect) {
    let popup = centered_rect(68, 42, area);
    f.render_widget(Clear, popup);

    let mode_color = match mode {
        CleanupMode::RecycleBin => ACCENT_EMERALD_BRIGHT,
        CleanupMode::FastPurge => ACCENT_AMBER,
    };

    let lines = vec![
        Line::from(vec![
            Span::styled("Mode:         ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                mode_label(mode),
                Style::default().fg(mode_color).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Entries:      ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                plan.entries.len().to_string(),
                Style::default().fg(TEXT_PRIMARY),
            ),
        ]),
        Line::from(vec![
            Span::styled("Reclaimable:  ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                format_bytes(plan.total_expected_reclaimable_bytes),
                Style::default()
                    .fg(ACCENT_EMERALD)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Plan SHA-256: ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                &plan.plan_sha256,
                Style::default().fg(ACCENT_EMERALD_BRIGHT),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "Press [y] to execute this verified plan, or [Esc] / [n] to cancel.",
            Style::default()
                .fg(TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        )),
    ];

    let modal = Paragraph::new(lines)
        .block(
            Block::default()
                .title(Span::styled(
                    " Confirm Cleanup Execution ",
                    Style::default().fg(mode_color).add_modifier(Modifier::BOLD),
                ))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(mode_color))
                .style(Style::default().bg(BG_CARD)),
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
            out.push_str(cell.symbol());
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

        // j / k navigation
        handle_key_event(&mut state, key(KeyCode::Char('j')));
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

        // '/' enters live filter mode, filters to 1 project, Esc clears & exits filter
        handle_key_event(&mut state, key(KeyCode::Char('/')));
        assert!(state.search_active);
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
}
