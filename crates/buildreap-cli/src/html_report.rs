use buildreap_core::{
    builtin_rules, format_bytes, sanitize_for_display, sanitize_rebuild_command, CandidateItem,
    SafetyClass, ScanReport,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

/// Strict HTML entity escaping with pre-sanitization against BiDi Trojan-Source
/// overrides (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E..=U+200F`, `U+061C`),
/// ANSI/OSC escapes, and C0/C1 control characters.
pub fn html_escape(input: &str) -> String {
    let clean = sanitize_for_display(input);
    let mut out = String::with_capacity(clean.len() + 16);
    for ch in clean.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Mask user home directory prefixes (`C:\Users\<name>`, `/Users/<name>`, `/home/<name>`)
/// with `~` when `--redact-paths` is enabled.
pub fn redact_path_str(raw: &str, home_dir: Option<&Path>) -> String {
    buildreap_core::redact::redact_path_str(raw, home_dir)
}

fn current_home_dir() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
}

fn format_path(path: &Path, redact: bool, home: Option<&Path>) -> String {
    let clean = buildreap_core::sanitize_path_for_display(path);
    if redact {
        redact_path_str(&clean, home)
    } else {
        clean
    }
}

fn format_text(text: &str, redact: bool, home: Option<&Path>) -> String {
    let clean = sanitize_for_display(text);
    if redact {
        buildreap_core::redact::redact_text_for_sharing(&clean, home)
    } else {
        clean
    }
}

pub fn write_html_report(
    report: &ScanReport,
    out_path: &Path,
    redact_paths: bool,
) -> Result<(), String> {
    let html = render_html_report(report, redact_paths);
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed to create parent directory '{}': {}",
                    parent.display(),
                    e
                )
            })?;
        }
    }
    fs::write(out_path, html.as_bytes()).map_err(|e| {
        format!(
            "failed to write HTML report '{}': {}",
            out_path.display(),
            e
        )
    })
}

pub fn render_html_report(report: &ScanReport, redact_paths: bool) -> String {
    let home = current_home_dir();
    render_html_report_with_home(report, redact_paths, home.as_deref())
}

pub fn render_html_report_with_home(
    report: &ScanReport,
    redact_paths: bool,
    home: Option<&Path>,
) -> String {
    let version = env!("CARGO_PKG_VERSION");
    let rule_count = builtin_rules().len();

    let mut safe_count = 0usize;
    let mut review_count = 0usize;
    let mut shielded_count = 0usize;
    let mut shared_hardlink_total = 0u64;

    let mut by_ecosystem: BTreeMap<String, (usize, u64, u64)> = BTreeMap::new();
    for item in &report.items {
        match item.safety {
            SafetyClass::SafeStale => safe_count += 1,
            SafetyClass::ReviewFirst => review_count += 1,
            SafetyClass::PinnedKeep | SafetyClass::LockedActive => shielded_count += 1,
        }
        shared_hardlink_total = shared_hardlink_total.saturating_add(item.shared_hardlink_bytes);
        let eco_key = sanitize_for_display(&item.ecosystem);
        let entry = by_ecosystem.entry(eco_key).or_insert((0, 0, 0));
        entry.0 += 1;
        entry.1 = entry.1.saturating_add(item.physical_bytes);
        entry.2 = entry.2.saturating_add(item.reclaimable_bytes);
    }

    let mut eco_rows: Vec<(String, usize, u64, u64)> = by_ecosystem
        .into_iter()
        .map(|(eco, (cnt, phys, rec))| (eco, cnt, phys, rec))
        .collect();
    eco_rows.sort_by(|a, b| b.3.cmp(&a.3).then_with(|| a.0.cmp(&b.0)));

    let mut biggest_wins: Vec<&CandidateItem> = report
        .items
        .iter()
        .filter(|i| i.reclaimable_bytes > 0)
        .collect();
    biggest_wins.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| b.physical_bytes.cmp(&a.physical_bytes))
            .then_with(|| a.path.cmp(&b.path))
    });
    biggest_wins.truncate(8);
    let max_win_bytes = biggest_wins
        .first()
        .map(|i| i.reclaimable_bytes)
        .unwrap_or(1)
        .max(1);

    let roots_joined = if report.scanned_roots.is_empty() {
        "(none)".to_string()
    } else {
        report
            .scanned_roots
            .iter()
            .map(|p| format_path(p, redact_paths, home))
            .collect::<Vec<_>>()
            .join(", ")
    };

    let mut html = String::with_capacity(36 * 1024);
    let _ = writeln!(html, "<!DOCTYPE html>");
    let _ = writeln!(html, "<html lang=\"en\">");
    let _ = writeln!(html, "<head>");
    let _ = writeln!(html, "  <meta charset=\"utf-8\">");
    let _ = writeln!(
        html,
        "  <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:;\">"
    );
    let _ = writeln!(
        html,
        "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
    );
    let _ = writeln!(
        html,
        "  <title>BuildReap v{} — Disk Bloat &amp; AI Cache Audit Report</title>",
        html_escape(version)
    );
    html.push_str(REPORT_CSS);
    let _ = writeln!(html, "</head>");
    let _ = writeln!(html, "<body>");

    // Zero-JS pure-CSS theme selector inputs (`Auto` respects prefers-color-scheme, `Light`, `Dark`)
    let _ = writeln!(
        html,
        "  <input class=\"theme-radio\" type=\"radio\" name=\"aegis-theme\" id=\"theme-auto\" checked>"
    );
    let _ = writeln!(
        html,
        "  <input class=\"theme-radio\" type=\"radio\" name=\"aegis-theme\" id=\"theme-light\">"
    );
    let _ = writeln!(
        html,
        "  <input class=\"theme-radio\" type=\"radio\" name=\"aegis-theme\" id=\"theme-dark\">"
    );

    let _ = writeln!(html, "  <main class=\"page\">");

    // Header
    let _ = writeln!(html, "    <header class=\"topbar\">");
    let _ = writeln!(html, "      <div class=\"brand-group\">");
    let _ = writeln!(
        html,
        "        <div class=\"brand-mark\" aria-hidden=\"true\"><svg viewBox=\"0 0 24 24\" width=\"18\" height=\"18\" fill=\"none\"><path d=\"M12 2.5L20 6.5L18.8 14.2L12 21.5L5.2 14.2L4 6.5L12 2.5Z\" stroke=\"currentColor\" stroke-width=\"1.8\"/><path d=\"M8.4 15.2L16.1 8.2\" stroke=\"currentColor\" stroke-width=\"1.9\" stroke-linecap=\"round\"/><circle cx=\"15.3\" cy=\"9.0\" r=\"1.3\" fill=\"currentColor\"/></svg></div>"
    );
    let _ = writeln!(html, "        <div>");
    let _ = writeln!(
        html,
        "          <h1>BuildReap <span class=\"ver-tag\">v{}</span></h1>",
        html_escape(version)
    );
    let _ = writeln!(
        html,
        "          <p class=\"subtitle\">Developer Build Artifact &amp; AI Model Cache Audit ({} rules, NTFS hardlink-deduped)</p>",
        rule_count
    );
    let _ = writeln!(html, "        </div>");
    let _ = writeln!(html, "      </div>");

    let _ = writeln!(html, "      <div class=\"header-controls\">");
    let _ = writeln!(
        html,
        "        <div class=\"theme-switch\" role=\"group\" aria-label=\"Color theme\">"
    );
    let _ = writeln!(
        html,
        "          <label for=\"theme-auto\" class=\"ts-opt ts-auto\">Auto</label>"
    );
    let _ = writeln!(
        html,
        "          <label for=\"theme-light\" class=\"ts-opt ts-light\">Light</label>"
    );
    let _ = writeln!(
        html,
        "          <label for=\"theme-dark\" class=\"ts-opt ts-dark\">Dark</label>"
    );
    let _ = writeln!(html, "        </div>");
    let _ = writeln!(html, "        <div class=\"meta\">");
    let _ = writeln!(
        html,
        "          <div><span>Scanned UTC</span> <strong>{}</strong></div>",
        html_escape(&report.started_at_utc)
    );
    let _ = writeln!(
        html,
        "          <div><span>Duration</span> <strong>{} ms ({} dirs)</strong></div>",
        report.duration_ms, report.dirs_visited
    );
    if redact_paths {
        let _ = writeln!(
            html,
            "          <div><span class=\"privacy-tag\">Paths Redacted</span></div>"
        );
    }
    let _ = writeln!(html, "        </div>");
    let _ = writeln!(html, "      </div>");
    let _ = writeln!(html, "    </header>");

    let _ = writeln!(
        html,
        "    <div class=\"roots-bar\"><span>Scanned Roots:</span> <code>{}</code></div>",
        html_escape(&roots_joined)
    );

    // Flat hairline-separated Summary Metrics Strip (zero neon left bars)
    let _ = writeln!(html, "    <section class=\"metrics-strip\">");
    write_kpi_cell(
        &mut html,
        "Safe Reclaimable",
        &format_bytes(report.safe_stale_reclaimable_bytes),
        &format!("{} SafeStale artifact(s)", safe_count),
        "val-accent",
    );
    write_kpi_cell(
        &mut html,
        "Total Reclaimable",
        &format_bytes(report.total_reclaimable_bytes),
        &format!("+{} ReviewFirst item(s)", review_count),
        "",
    );
    write_kpi_cell(
        &mut html,
        "Physical Footprint",
        &format_bytes(report.total_physical_bytes),
        &format!("Logical: {}", format_bytes(report.total_logical_bytes)),
        "",
    );
    write_kpi_cell(
        &mut html,
        "Hardlink Protected",
        &format_bytes(shared_hardlink_total),
        "Shared external store blocks preserved",
        "",
    );
    write_kpi_cell(
        &mut html,
        "Shielded Items",
        &shielded_count.to_string(),
        "Active locks + pinned keep-list",
        "",
    );
    let _ = writeln!(html, "    </section>");

    // Two-column Biggest Wins + Ecosystem Breakdown
    let _ = writeln!(html, "    <section class=\"split-grid\">");

    let _ = writeln!(html, "      <div class=\"panel\">");
    let _ = writeln!(
        html,
        "        <div class=\"panel-head\"><h2>Biggest Wins (Top Physical Reclaim)</h2></div>"
    );
    if biggest_wins.is_empty() {
        let _ = writeln!(
            html,
            "        <p class=\"empty\">No reclaimable artifacts detected in this scan.</p>"
        );
    } else {
        let _ = writeln!(html, "        <div class=\"wins-list\">");
        for (idx, item) in biggest_wins.iter().enumerate() {
            let pct =
                ((item.reclaimable_bytes as f64 / max_win_bytes as f64) * 100.0).clamp(2.0, 100.0);
            let p_str = format_path(&item.path, redact_paths, home);
            let _ = writeln!(html, "          <div class=\"win-row\">");
            let _ = writeln!(html, "            <div class=\"win-head\">");
            let _ = writeln!(
                html,
                "              <span class=\"win-title\"><span class=\"rank\">#{}</span> <span class=\"neutral-tag\">{}</span> <strong>{}</strong></span>",
                idx + 1,
                html_escape(&item.ecosystem),
                html_escape(&item.label)
            );
            let _ = writeln!(
                html,
                "              <span class=\"win-size\">{}</span>",
                html_escape(&format_bytes(item.reclaimable_bytes))
            );
            let _ = writeln!(html, "            </div>");
            let _ = writeln!(
                html,
                "            <div class=\"bar-track\"><div class=\"bar-fill\" style=\"width:{:.1}%\"></div></div>",
                pct
            );
            let _ = writeln!(
                html,
                "            <div class=\"win-path\"><code>{}</code></div>",
                html_escape(&p_str)
            );
            let _ = writeln!(html, "          </div>");
        }
        let _ = writeln!(html, "        </div>");
    }
    let _ = writeln!(html, "      </div>");

    // Ecosystem summary table
    let _ = writeln!(html, "      <div class=\"panel\">");
    let _ = writeln!(
        html,
        "        <div class=\"panel-head\"><h2>Ecosystem Breakdown</h2></div>"
    );
    if eco_rows.is_empty() {
        let _ = writeln!(
            html,
            "        <p class=\"empty\">No ecosystems matched.</p>"
        );
    } else {
        let _ = writeln!(html, "        <div class=\"table-scroll\">");
        let _ = writeln!(html, "        <table class=\"data-table compact\">");
        let _ = writeln!(
            html,
            "          <thead><tr><th>Ecosystem</th><th class=\"num\">Items</th><th class=\"num\">Physical</th><th class=\"num\">Reclaimable</th></tr></thead>"
        );
        let _ = writeln!(html, "          <tbody>");
        for (eco, cnt, phys, rec) in &eco_rows {
            let _ = writeln!(
                html,
                "            <tr><td><span class=\"neutral-tag\">{}</span></td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num strong\">{}</td></tr>",
                html_escape(eco),
                cnt,
                html_escape(&format_bytes(*phys)),
                html_escape(&format_bytes(*rec))
            );
        }
        let _ = writeln!(html, "          </tbody>");
        let _ = writeln!(html, "        </table>");
        let _ = writeln!(html, "        </div>");
    }
    let _ = writeln!(html, "      </div>");
    let _ = writeln!(html, "    </section>");

    // Full Artifact Inventory Table
    let _ = writeln!(html, "    <section class=\"panel\">");
    let _ = writeln!(
        html,
        "      <div class=\"panel-head\"><h2>All Detected Artifacts ({})</h2></div>",
        report.items.len()
    );
    if report.items.is_empty() {
        let _ = writeln!(
            html,
            "      <p class=\"empty\">Zero developer artifacts or caches matched in the scanned roots.</p>"
        );
    } else {
        let _ = writeln!(html, "      <div class=\"table-scroll\">");
        let _ = writeln!(html, "        <table class=\"data-table\">");
        let _ = writeln!(
            html,
            "          <thead><tr><th>Safety</th><th>Ecosystem</th><th>Artifact &amp; Path</th><th class=\"num\">Age</th><th class=\"num\">Physical</th><th class=\"num\">Reclaimable</th><th>Verification Proof &amp; Rebuild</th></tr></thead>"
        );
        let _ = writeln!(html, "          <tbody>");
        for item in &report.items {
            let (status_cls, safety_name) = safety_status_meta(item.safety);
            let p_str = format_path(&item.path, redact_paths, home);
            let proof_str = format_text(&item.anchor_proof, redact_paths, home);
            let reason_str = format_text(&item.safety_reason, redact_paths, home);
            let rebuild_str = sanitize_rebuild_command(&item.rebuild_command);
            let shared_note = if item.shared_hardlink_bytes > 0 {
                format!(
                    "<div class=\"sub-note\">Preserves {} shared hardlinks</div>",
                    html_escape(&format_bytes(item.shared_hardlink_bytes))
                )
            } else {
                String::new()
            };
            let lock_note = if let Some(ref lock) = item.active_lock_detail {
                let lock_str = format_text(lock, redact_paths, home);
                format!(
                    "<div class=\"sub-note danger-note\">Lock: {}</div>",
                    html_escape(&lock_str)
                )
            } else {
                String::new()
            };
            let _ = writeln!(
                html,
                "            <tr>\
                <td><span class=\"status {}\"><span class=\"dot\"></span>{}</span></td>\
                <td><span class=\"neutral-tag\">{}</span></td>\
                <td><div class=\"item-label\">{}</div><code class=\"path\">{}</code></td>\
                <td class=\"num\">{}d</td>\
                <td class=\"num\">{}</td>\
                <td class=\"num strong\">{}{}</td>\
                <td><div class=\"proof\">{}</div><div class=\"reason\">{}</div>{}<code class=\"cmd\">{}</code></td>\
                </tr>",
                status_cls,
                safety_name,
                html_escape(&item.ecosystem),
                html_escape(&item.label),
                html_escape(&p_str),
                item.age_days,
                html_escape(&format_bytes(item.physical_bytes)),
                html_escape(&format_bytes(item.reclaimable_bytes)),
                shared_note,
                html_escape(&proof_str),
                html_escape(&reason_str),
                lock_note,
                html_escape(&rebuild_str),
            );
        }
        let _ = writeln!(html, "          </tbody>");
        let _ = writeln!(html, "        </table>");
        let _ = writeln!(html, "      </div>");
    }
    let _ = writeln!(html, "    </section>");

    if !report.warnings.is_empty() {
        let _ = writeln!(html, "    <section class=\"panel warn-panel\">");
        let _ = writeln!(
            html,
            "      <div class=\"panel-head\"><h2>Scan Warnings ({})</h2></div><ul>",
            report.warnings.len()
        );
        for w in &report.warnings {
            let formatted = format_text(w, redact_paths, home);
            let _ = writeln!(html, "        <li>{}</li>", html_escape(&formatted));
        }
        let _ = writeln!(html, "      </ul>");
        let _ = writeln!(html, "    </section>");
    }

    let _ = writeln!(
        html,
        "    <footer class=\"foot\">Generated offline by <strong>BuildReap v{}</strong> &middot; Zero external assets, zero scripts, zero network requests.</footer>",
        html_escape(version)
    );
    let _ = writeln!(html, "  </main>");
    let _ = writeln!(html, "</body>");
    let _ = writeln!(html, "</html>");
    html
}

fn write_kpi_cell(html: &mut String, label: &str, value: &str, sub: &str, val_class: &str) {
    let cls = if val_class.is_empty() {
        "metric-val".to_string()
    } else {
        format!("metric-val {}", val_class)
    };
    let _ = writeln!(
        html,
        "      <div class=\"metric-cell\"><div class=\"metric-label\">{}</div><div class=\"{}\">{}</div><div class=\"metric-sub\">{}</div></div>",
        html_escape(label),
        cls,
        html_escape(value),
        html_escape(sub)
    );
}

fn safety_status_meta(safety: SafetyClass) -> (&'static str, &'static str) {
    match safety {
        SafetyClass::SafeStale => ("st-safe", "SafeStale"),
        SafetyClass::ReviewFirst => ("st-review", "ReviewFirst"),
        SafetyClass::LockedActive => ("st-locked", "LockedActive"),
        SafetyClass::PinnedKeep => ("st-pinned", "PinnedKeep"),
    }
}

const REPORT_CSS: &str = r#"  <style>
    :root {
      color-scheme: light dark;
      --bg-canvas: #F6F8FB;
      --bg-surface: #FFFFFF;
      --bg-recessed: #EEF2F7;
      --bg-row-alt: #F9FAFC;
      --bg-hover: #F1F5FA;
      --hairline: #DCE3EC;
      --border-strong: #C3CEDC;
      --ink-primary: #0B1220;
      --ink-secondary: #475569;
      --ink-muted: #5B6B7F;
      --accent: #0067C0;
      --accent-soft: #E6F0FA;
      --safe: #107C41;
      --warn: #9A6700;
      --danger: #C42B1C;
      --tag-fg: #334155;
      --tag-bg: #F1F5F9;
      --tag-border: #DCE3EC;
      --track-bg: #E2E8F0;
    }

    @media (prefers-color-scheme: dark) {
      :root {
        --bg-canvas: #111318;
        --bg-surface: #181B22;
        --bg-recessed: #13161C;
        --bg-row-alt: #1B1F27;
        --bg-hover: #202530;
        --hairline: #2A303C;
        --border-strong: #3A4252;
        --ink-primary: #F1F5F9;
        --ink-secondary: #94A3B8;
        --ink-muted: #7E8DA1;
        --accent: #3B82F6;
        --accent-soft: #1A253A;
        --safe: #34D399;
        --warn: #FBBF24;
        --danger: #F87171;
        --tag-fg: #CBD5E1;
        --tag-bg: #20242E;
        --tag-border: #2A303C;
        --track-bg: #242934;
      }
    }

    html:has(#theme-light:checked) {
      color-scheme: light;
      --bg-canvas: #F6F8FB;
      --bg-surface: #FFFFFF;
      --bg-recessed: #EEF2F7;
      --bg-row-alt: #F9FAFC;
      --bg-hover: #F1F5FA;
      --hairline: #DCE3EC;
      --border-strong: #C3CEDC;
      --ink-primary: #0B1220;
      --ink-secondary: #475569;
      --ink-muted: #5B6B7F;
      --accent: #0067C0;
      --accent-soft: #E6F0FA;
      --safe: #107C41;
      --warn: #9A6700;
      --danger: #C42B1C;
      --tag-fg: #334155;
      --tag-bg: #F1F5F9;
      --tag-border: #DCE3EC;
      --track-bg: #E2E8F0;
    }

    html:has(#theme-dark:checked) {
      color-scheme: dark;
      --bg-canvas: #111318;
      --bg-surface: #181B22;
      --bg-recessed: #13161C;
      --bg-row-alt: #1B1F27;
      --bg-hover: #202530;
      --hairline: #2A303C;
      --border-strong: #3A4252;
      --ink-primary: #F1F5F9;
      --ink-secondary: #94A3B8;
      --ink-muted: #7E8DA1;
      --accent: #3B82F6;
      --accent-soft: #1A253A;
      --safe: #34D399;
      --warn: #FBBF24;
      --danger: #F87171;
      --tag-fg: #CBD5E1;
      --tag-bg: #20242E;
      --tag-border: #2A303C;
      --track-bg: #242934;
    }

    * { box-sizing: border-box; }
    .theme-radio { position: absolute; opacity: 0; pointer-events: none; width: 0; height: 0; }

    body {
      margin: 0;
      background: var(--bg-canvas);
      color: var(--ink-primary);
      font-family: "Segoe UI Variable Text", "Segoe UI", -apple-system, BlinkMacSystemFont, system-ui, sans-serif;
      font-size: 13.5px;
      line-height: 1.5;
      font-variant-numeric: tabular-nums;
      -webkit-font-smoothing: antialiased;
    }

    .page {
      max-width: 1360px;
      margin: 0 auto;
      padding: 24px 20px 44px;
    }

    code {
      font-family: "Cascadia Code", Consolas, ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 0.88em;
    }

    .topbar {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 16px;
      padding: 14px 18px;
      background: var(--bg-surface);
      border: 1px solid var(--hairline);
      border-radius: 6px;
      margin-bottom: 10px;
    }

    .brand-group { display: flex; align-items: center; gap: 12px; }
    .brand-mark {
      width: 34px;
      height: 34px;
      border-radius: 6px;
      background: var(--accent-soft);
      border: 1px solid var(--hairline);
      color: var(--accent);
      display: inline-flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }

    h1 {
      margin: 0;
      font-size: 18px;
      font-weight: 650;
      letter-spacing: -0.01em;
      display: flex;
      align-items: center;
      gap: 8px;
    }

    .ver-tag {
      font-size: 11px;
      font-weight: 600;
      padding: 1px 7px;
      border-radius: 4px;
      background: var(--tag-bg);
      color: var(--tag-fg);
      border: 1px solid var(--tag-border);
    }

    .subtitle { margin: 2px 0 0; color: var(--ink-secondary); font-size: 12px; }

    .header-controls {
      display: flex;
      align-items: center;
      gap: 16px;
      flex-wrap: wrap;
    }

    .theme-switch {
      display: inline-flex;
      background: var(--bg-recessed);
      border: 1px solid var(--hairline);
      border-radius: 5px;
      padding: 2px;
      gap: 2px;
    }
    .ts-opt {
      cursor: pointer;
      user-select: none;
      padding: 3px 10px;
      border-radius: 3px;
      font-size: 11.5px;
      font-weight: 550;
      color: var(--ink-secondary);
      border: 1px solid transparent;
    }
    #theme-auto:checked ~ .page .ts-auto,
    #theme-light:checked ~ .page .ts-light,
    #theme-dark:checked ~ .page .ts-dark {
      background: var(--bg-surface);
      color: var(--ink-primary);
      border-color: var(--border-strong);
    }

    .meta { text-align: right; font-size: 11.5px; color: var(--ink-secondary); }
    .meta span { color: var(--ink-muted); margin-right: 4px; }
    .meta strong { color: var(--ink-primary); font-weight: 600; }
    .privacy-tag {
      display: inline-block;
      margin-top: 2px;
      padding: 1px 7px;
      border-radius: 4px;
      background: var(--accent-soft);
      color: var(--accent);
      border: 1px solid var(--hairline);
      font-size: 10.5px;
      font-weight: 600;
    }

    .roots-bar {
      background: var(--bg-surface);
      border: 1px solid var(--hairline);
      border-radius: 6px;
      padding: 8px 14px;
      margin-bottom: 12px;
      font-size: 12px;
      color: var(--ink-secondary);
      word-break: break-all;
    }
    .roots-bar code { color: var(--ink-primary); }

    .metrics-strip {
      display: grid;
      grid-template-columns: repeat(5, minmax(0, 1fr));
      background: var(--bg-surface);
      border: 1px solid var(--hairline);
      border-radius: 6px;
      margin-bottom: 14px;
      overflow: hidden;
    }
    @media (max-width: 960px) {
      .metrics-strip { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    }
    .metric-cell {
      padding: 12px 16px;
      border-right: 1px solid var(--hairline);
    }
    .metric-cell:last-child { border-right: none; }
    .metric-label { font-size: 11.5px; color: var(--ink-secondary); font-weight: 500; }
    .metric-val {
      font-size: 20px;
      font-weight: 650;
      margin: 3px 0 2px;
      letter-spacing: -0.015em;
      color: var(--ink-primary);
    }
    .metric-val.val-accent { color: var(--accent); }
    .metric-sub { font-size: 11px; color: var(--ink-muted); }

    .split-grid {
      display: grid;
      grid-template-columns: 1.35fr 1fr;
      gap: 14px;
      margin-bottom: 14px;
    }
    @media (max-width: 960px) { .split-grid { grid-template-columns: 1fr; } }

    .panel {
      background: var(--bg-surface);
      border: 1px solid var(--hairline);
      border-radius: 6px;
      margin-bottom: 14px;
      overflow: hidden;
    }
    .panel-head {
      padding: 10px 16px;
      background: var(--bg-recessed);
      border-bottom: 1px solid var(--hairline);
    }
    .panel-head h2 {
      margin: 0;
      font-size: 13px;
      font-weight: 650;
      color: var(--ink-primary);
    }
    .warn-panel { border-color: var(--warn); }
    .warn-panel ul { margin: 10px 0 12px; padding-left: 32px; color: var(--ink-secondary); font-size: 12.5px; }

    .wins-list { padding: 12px 16px; display: flex; flex-direction: column; gap: 11px; }
    .win-head { display: flex; justify-content: space-between; align-items: baseline; gap: 8px; font-size: 12.5px; }
    .win-title { display: inline-flex; align-items: center; gap: 6px; flex-wrap: wrap; }
    .rank {
      font-family: "Cascadia Code", Consolas, ui-monospace, monospace;
      font-size: 11px;
      font-weight: 650;
      padding: 0 5px;
      border-radius: 3px;
      background: var(--bg-recessed);
      border: 1px solid var(--hairline);
      color: var(--ink-secondary);
    }
    .win-size {
      font-family: "Cascadia Code", Consolas, ui-monospace, monospace;
      font-weight: 650;
      color: var(--ink-primary);
      white-space: nowrap;
    }
    .bar-track {
      height: 6px;
      background: var(--track-bg);
      border-radius: 3px;
      overflow: hidden;
      margin: 5px 0 4px;
    }
    .bar-fill {
      height: 100%;
      background: var(--accent);
      border-radius: 3px;
    }
    .win-path { font-size: 11px; color: var(--ink-muted); word-break: break-all; }

    .neutral-tag {
      display: inline-block;
      padding: 1px 7px;
      border-radius: 4px;
      font-size: 11px;
      font-weight: 550;
      background: var(--tag-bg);
      color: var(--tag-fg);
      border: 1px solid var(--tag-border);
      white-space: nowrap;
    }

    .table-scroll { overflow-x: auto; }
    .data-table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
    .data-table th, .data-table td {
      padding: 8px 14px;
      border-bottom: 1px solid var(--hairline);
      text-align: left;
      vertical-align: top;
    }
    .data-table th {
      background: var(--bg-surface);
      color: var(--ink-secondary);
      font-size: 11px;
      font-weight: 600;
      white-space: nowrap;
    }
    .data-table tbody tr:nth-child(even) { background: var(--bg-row-alt); }
    .data-table tbody tr:hover { background: var(--bg-hover); }
    .data-table tbody tr:last-child td { border-bottom: none; }
    .data-table .num {
      text-align: right;
      white-space: nowrap;
      font-family: "Cascadia Code", Consolas, ui-monospace, monospace;
    }
    .data-table .strong { font-weight: 650; color: var(--ink-primary); }

    .status {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: 11.5px;
      font-weight: 600;
      white-space: nowrap;
    }
    .status .dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      flex-shrink: 0;
    }
    .st-safe { color: var(--safe); }
    .st-safe .dot { background: var(--safe); }
    .st-review { color: var(--warn); }
    .st-review .dot { background: var(--warn); }
    .st-locked { color: var(--danger); }
    .st-locked .dot { background: var(--danger); }
    .st-pinned { color: var(--accent); }
    .st-pinned .dot { background: var(--accent); }

    .item-label { font-weight: 600; color: var(--ink-primary); margin-bottom: 2px; }
    .path { color: var(--ink-muted); word-break: break-all; display: block; }
    .proof { color: var(--ink-primary); font-size: 11.5px; }
    .reason { color: var(--ink-secondary); font-size: 11px; margin-bottom: 4px; }
    .sub-note { color: var(--warn); font-size: 10.5px; margin-top: 2px; }
    .danger-note { color: var(--danger); }
    .cmd {
      display: inline-block;
      background: var(--bg-recessed);
      border: 1px solid var(--hairline);
      border-radius: 4px;
      padding: 1px 7px;
      color: var(--ink-primary);
    }
    .empty { color: var(--ink-secondary); font-size: 12.5px; margin: 0; padding: 16px; }
    .foot {
      margin-top: 18px;
      text-align: center;
      font-size: 11.5px;
      color: var(--ink-muted);
    }

    @media print {
      body { background: #FFFFFF; color: #0B1220; }
      .page { max-width: 100%; padding: 0; }
      .theme-switch { display: none; }
      .panel, .topbar, .roots-bar, .metrics-strip { break-inside: avoid; box-shadow: none; }
      .data-table tr { break-inside: avoid; }
    }
  </style>
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use buildreap_core::ArtifactCategory;

    fn make_item(
        eco: &str,
        label: &str,
        path: &str,
        safety: SafetyClass,
        phys: u64,
        rec: u64,
    ) -> CandidateItem {
        let shared = phys.saturating_sub(rec);
        CandidateItem {
            id: label.to_string(),
            path: PathBuf::from(path),
            project_root: None,
            anchor_proof: "Cargo.toml".to_string(),
            rule_id: "rust-cargo-target".to_string(),
            ecosystem: eco.to_string(),
            label: label.to_string(),
            category: ArtifactCategory::ProjectArtifact,
            safety,
            safety_reason: "stale > 14d".to_string(),
            rebuild_command: "cargo build".to_string(),
            logical_bytes: phys,
            physical_bytes: phys,
            reclaimable_bytes: rec,
            shared_hardlink_bytes: shared,
            file_count: 10,
            hardlinked_files: u64::from(shared > 0),
            last_active_epoch_secs: 0,
            age_days: 30,
            active_lock_detail: None,
            is_reparse_root: false,
        }
    }

    #[test]
    fn html_escape_neutralizes_xss_payloads_and_bidi_trojan_source() {
        let payload = r#"<script>alert("x'&y")</script>"#;
        let escaped = html_escape(payload);
        assert_eq!(
            escaped,
            "&lt;script&gt;alert(&quot;x&#x27;&amp;y&quot;)&lt;/script&gt;"
        );
        assert!(!escaped.contains('<'));
        assert!(!escaped.contains('>'));
        assert!(!escaped.contains('"'));
        assert!(!escaped.contains('\''));

        // BiDi Trojan-Source + OSC 52 escape neutralization
        let trojan = "aurora\u{202E}fdp.exe\x1b]52;c;evil\x07";
        let escaped_trojan = html_escape(trojan);
        assert_eq!(escaped_trojan, "aurorafdp.exe");
        assert!(!buildreap_core::contains_bidi_or_control(&escaped_trojan));
    }

    #[test]
    fn redacts_user_home_prefixes_safely() {
        let home = Path::new(r"C:\Users\secret_dev");
        assert_eq!(
            redact_path_str(r"C:\Users\secret_dev\code\app\target", Some(home)),
            r"~\code\app\target"
        );
        assert_eq!(
            redact_path_str(r"C:\Users\other_user\repo\node_modules", Some(home)),
            r"~\repo\node_modules"
        );
        assert_eq!(
            redact_path_str("/home/alice/projects/app/target", None),
            "~/projects/app/target"
        );
        assert_eq!(
            redact_path_str(r"D:\Workspace\app\target", Some(home)),
            r"D:\Workspace\app\target"
        );
    }

    #[test]
    fn generates_self_contained_html_report_with_csp_light_dark_kpis_and_escaping() {
        let xss = r#"<img src=x onerror="alert('xss')">"#;
        let mut item1 = make_item(
            "Rust",
            &format!("aurora {}\u{202E}fdp.exe", xss),
            r"C:\Users\secret_dev\code\aurora\target",
            SafetyClass::SafeStale,
            2 * 1024 * 1024,
            2 * 1024 * 1024,
        );
        item1.anchor_proof = format!("Cargo.toml {}", xss);

        let mut item2 = make_item(
            "Node.js",
            "nexus node_modules",
            r"C:\Users\secret_dev\code\nexus\node_modules",
            SafetyClass::ReviewFirst,
            1024 * 1024,
            512 * 1024,
        );
        item2.anchor_proof = "package.json + pnpm-lock.yaml".to_string();

        let mut item3 = make_item(
            "Python",
            "active venv",
            r"C:\Users\secret_dev\code\ml\.venv",
            SafetyClass::LockedActive,
            256 * 1024,
            256 * 1024,
        );
        item3.anchor_proof = "pyproject.toml".to_string();

        let item4 = make_item(
            "Rust",
            "pinned target",
            r"C:\Users\secret_dev\code\core\target",
            SafetyClass::PinnedKeep,
            128 * 1024,
            128 * 1024,
        );

        let items = vec![item1, item2, item3, item4];

        let report = ScanReport {
            scanned_roots: vec![PathBuf::from(r"C:\Users\secret_dev\code")],
            started_at_utc: "2026-12-24T12:00:00Z".to_string(),
            duration_ms: 42,
            dirs_visited: 120,
            total_logical_bytes: 3_543_040,
            total_physical_bytes: 3_538_944,
            total_reclaimable_bytes: 3_014_656,
            safe_stale_reclaimable_bytes: 2 * 1024 * 1024,
            items,
            warnings: vec![format!(
                "cannot scan C:\\Users\\secret_dev\\code\\private {}\u{202E}",
                xss
            )],
        };

        let home = Path::new(r"C:\Users\secret_dev");
        let html = render_html_report_with_home(&report, true, Some(home));

        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains(
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:;\">"
        ));
        assert!(html.contains("@media (prefers-color-scheme: dark)"));
        assert!(html.contains("#F6F8FB") && html.contains("#0067C0"));
        assert!(html.contains("#111318") && html.contains("#3B82F6"));
        assert!(!html.contains("<script"));
        assert!(!html.contains("<link "));
        assert!(!html.contains(xss));
        assert!(!html.contains('\u{202E}'));
        assert!(html.contains("&lt;img src=x onerror=&quot;alert(&#x27;xss&#x27;)&quot;&gt;"));
        assert!(html.contains("Biggest Wins (Top Physical Reclaim)"));
        assert!(html.contains("Ecosystem Breakdown"));
        assert!(html.contains("SafeStale"));
        assert!(html.contains("ReviewFirst"));
        assert!(html.contains("LockedActive"));
        assert!(html.contains("PinnedKeep"));
        assert!(html.contains(&format!("{} rules", builtin_rules().len())));
        assert!(html.contains(r"~\code\aurora\target"));
        assert!(
            !html.contains("secret_dev"),
            "redacted report must not leak username"
        );
    }
}
