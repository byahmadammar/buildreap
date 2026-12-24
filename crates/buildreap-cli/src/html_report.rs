use buildreap_core::{builtin_rules, format_bytes, CandidateItem, SafetyClass, ScanReport};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

/// Write a self-contained HTML disk-bloat report to `out_path`.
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
                    "failed to create HTML report directory '{}': {}",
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

/// Render a self-contained dark slate/emerald HTML disk-bloat report with zero external assets.
pub fn render_html_report(report: &ScanReport, redact_paths: bool) -> String {
    let home_dir = detect_home_dir();
    render_html_report_with_home(report, redact_paths, home_dir.as_deref())
}

/// Escape HTML special characters (`&`, `<`, `>`, `"`, `'`) to prevent XSS injection.
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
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

fn detect_home_dir() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn strip_path_prefix_ci<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    let clean_prefix = prefix.trim_end_matches(['\\', '/']);
    if clean_prefix.is_empty() || path.len() < clean_prefix.len() {
        return None;
    }
    let head = path.get(..clean_prefix.len())?;
    let matches = head.bytes().zip(clean_prefix.bytes()).all(|(a, b)| {
        let na = if a == b'/' {
            b'\\'
        } else {
            a.to_ascii_lowercase()
        };
        let nb = if b == b'/' {
            b'\\'
        } else {
            b.to_ascii_lowercase()
        };
        na == nb
    });
    if !matches {
        return None;
    }
    let rest = path.get(clean_prefix.len()..)?;
    if rest.is_empty() || rest.starts_with('\\') || rest.starts_with('/') {
        Some(rest)
    } else {
        None
    }
}

fn redact_path_str(raw: &str, home_dir: Option<&Path>) -> String {
    let candidate = raw.strip_prefix(r"\\?\").unwrap_or(raw);

    if let Some(home) = home_dir {
        let home_str = home.to_string_lossy();
        let home_clean = home_str.strip_prefix(r"\\?\").unwrap_or(&home_str);
        if let Some(rest) = strip_path_prefix_ci(candidate, home_clean) {
            return format!("~{}", rest);
        }
    }

    let bytes = candidate.as_bytes();
    if bytes.len() > 9
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        if let Some(after_users) = strip_path_prefix_ci(&candidate[3..], "Users") {
            if let Some(after_sep) = after_users.strip_prefix(['\\', '/']) {
                if let Some(sep_idx) = after_sep.find(['\\', '/']) {
                    return format!("~{}", &after_sep[sep_idx..]);
                } else if !after_sep.is_empty() {
                    return "~".to_string();
                }
            }
        }
    }

    for root_prefix in ["/Users/", "/home/"] {
        if let Some(after_root) = candidate.strip_prefix(root_prefix) {
            if let Some(sep_idx) = after_root.find('/') {
                return format!("~{}", &after_root[sep_idx..]);
            } else if !after_root.is_empty() {
                return "~".to_string();
            }
        }
    }

    raw.to_string()
}

fn redact_text_for_sharing(text: &str, home_dir: Option<&Path>) -> String {
    let prefix_redacted = redact_path_str(text, home_dir);
    let Some(home) = home_dir else {
        return prefix_redacted;
    };
    let home_raw = home.to_string_lossy();
    let home_clean = home_raw
        .strip_prefix(r"\\?\")
        .unwrap_or(&home_raw)
        .trim_end_matches(['\\', '/']);
    if home_clean.is_empty() {
        return prefix_redacted;
    }

    let mut out = String::with_capacity(prefix_redacted.len());
    let mut cursor = 0usize;
    while cursor < prefix_redacted.len() {
        let rest = &prefix_redacted[cursor..];
        if let Some(after) = strip_path_prefix_ci(rest, home_clean) {
            let matched_len = rest.len() - after.len();
            out.push('~');
            cursor += matched_len;
        } else if let Some(ch) = rest.chars().next() {
            out.push(ch);
            cursor += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn display_path(path: &Path, redact_paths: bool, home_dir: Option<&Path>) -> String {
    let raw = path.to_string_lossy();
    if redact_paths {
        redact_path_str(&raw, home_dir)
    } else {
        raw.into_owned()
    }
}

fn safety_badge(safety: SafetyClass) -> (&'static str, &'static str) {
    match safety {
        SafetyClass::SafeStale => ("SafeStale", "badge-safe"),
        SafetyClass::ReviewFirst => ("ReviewFirst", "badge-review"),
        SafetyClass::LockedActive => ("LockedActive", "badge-locked"),
        SafetyClass::PinnedKeep => ("PinnedKeep", "badge-pinned"),
    }
}

#[derive(Default)]
struct EcosystemStats {
    item_count: usize,
    safe_count: usize,
    physical_bytes: u64,
    reclaimable_bytes: u64,
    shared_hardlink_bytes: u64,
}

fn render_html_report_with_home(
    report: &ScanReport,
    redact_paths: bool,
    home_dir: Option<&Path>,
) -> String {
    let version = env!("CARGO_PKG_VERSION");
    let rule_count = builtin_rules().len();

    let mut safe_count = 0usize;
    let mut locked_count = 0usize;
    let mut pinned_count = 0usize;
    let mut shared_hardlink_bytes = 0u64;
    let mut hardlinked_files = 0u64;

    let mut eco_map: BTreeMap<&str, EcosystemStats> = BTreeMap::new();
    for item in &report.items {
        match item.safety {
            SafetyClass::SafeStale => safe_count += 1,
            SafetyClass::LockedActive => locked_count += 1,
            SafetyClass::PinnedKeep => pinned_count += 1,
            SafetyClass::ReviewFirst => {}
        }
        shared_hardlink_bytes = shared_hardlink_bytes.saturating_add(item.shared_hardlink_bytes);
        hardlinked_files = hardlinked_files.saturating_add(item.hardlinked_files);

        let entry = eco_map.entry(item.ecosystem.as_str()).or_default();
        entry.item_count += 1;
        if item.safety == SafetyClass::SafeStale {
            entry.safe_count += 1;
        }
        entry.physical_bytes = entry.physical_bytes.saturating_add(item.physical_bytes);
        entry.reclaimable_bytes = entry
            .reclaimable_bytes
            .saturating_add(item.reclaimable_bytes);
        entry.shared_hardlink_bytes = entry
            .shared_hardlink_bytes
            .saturating_add(item.shared_hardlink_bytes);
    }

    let shielded_count = locked_count + pinned_count;
    let intra_dedup_bytes = report
        .total_logical_bytes
        .saturating_sub(report.total_physical_bytes);
    let hardlink_dedup_savings = shared_hardlink_bytes.saturating_add(intra_dedup_bytes);

    let mut sorted_items: Vec<&CandidateItem> = report.items.iter().collect();
    sorted_items.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| b.physical_bytes.cmp(&a.physical_bytes))
            .then_with(|| a.path.cmp(&b.path))
    });

    let biggest_wins: Vec<&CandidateItem> = sorted_items
        .iter()
        .copied()
        .filter(|i| i.reclaimable_bytes > 0)
        .take(10)
        .collect();
    let max_win_bytes = biggest_wins
        .first()
        .map(|i| i.reclaimable_bytes)
        .unwrap_or(0)
        .max(1);

    let mut eco_rows: Vec<(&str, EcosystemStats)> = eco_map.into_iter().collect();
    eco_rows.sort_by(|a, b| {
        b.1.reclaimable_bytes
            .cmp(&a.1.reclaimable_bytes)
            .then_with(|| b.1.physical_bytes.cmp(&a.1.physical_bytes))
            .then_with(|| a.0.cmp(b.0))
    });

    let roots_summary = if report.scanned_roots.is_empty() {
        "(default workspace roots)".to_string()
    } else {
        report
            .scanned_roots
            .iter()
            .map(|r| display_path(r, redact_paths, home_dir))
            .collect::<Vec<_>>()
            .join(", ")
    };

    let mut html = String::with_capacity(16 * 1024);
    let _ = write!(
        html,
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BuildReap v{version} — Disk Bloat Report</title>
<style>
:root {{
  --bg: #0B0F17;
  --surface: #111827;
  --surface-alt: #162032;
  --border: #1F2D42;
  --text: #F1F5F9;
  --muted: #94A3B8;
  --emerald: #10B981;
  --emerald-soft: rgba(16, 185, 129, 0.14);
  --amber: #F59E0B;
  --amber-soft: rgba(245, 158, 11, 0.14);
  --crimson: #EF4444;
  --crimson-soft: rgba(239, 68, 68, 0.14);
  --indigo: #6366F1;
  --indigo-soft: rgba(99, 102, 241, 0.16);
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
  font-size: 14px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}}
.container {{
  max-width: 1240px;
  margin: 0 auto;
  padding: 28px 24px 48px;
}}
.header {{
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-end;
  gap: 16px;
  padding-bottom: 20px;
  border-bottom: 1px solid var(--border);
  margin-bottom: 24px;
}}
.brand {{
  display: flex;
  align-items: center;
  gap: 10px;
}}
.brand-mark {{
  display: inline-block;
  width: 10px;
  height: 10px;
  background: var(--emerald);
  transform: rotate(45deg);
}}
h1 {{
  margin: 0;
  font-size: 20px;
  font-weight: 600;
  letter-spacing: -0.01em;
}}
.subtitle {{
  margin: 4px 0 0;
  color: var(--muted);
  font-size: 13px;
}}
.meta {{
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  font-size: 12px;
  color: var(--muted);
  font-variant-numeric: tabular-nums;
}}
.pill {{
  display: inline-flex;
  align-items: center;
  padding: 3px 9px;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--muted);
  font-size: 12px;
}}
.pill-accent {{
  border-color: rgba(16, 185, 129, 0.35);
  color: var(--emerald);
  background: var(--emerald-soft);
}}
.kpi-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 14px;
  margin-bottom: 28px;
}}
.kpi-card {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 16px 18px;
}}
.kpi-label {{
  font-size: 12px;
  color: var(--muted);
  margin-bottom: 6px;
}}
.kpi-value {{
  font-size: 24px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
  letter-spacing: -0.02em;
}}
.kpi-value.emerald {{ color: var(--emerald); }}
.kpi-sub {{
  margin-top: 4px;
  font-size: 12px;
  color: var(--muted);
  font-variant-numeric: tabular-nums;
}}
.section {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 20px;
  margin-bottom: 22px;
}}
.section-header {{
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  gap: 12px;
  margin-bottom: 16px;
}}
h2 {{
  margin: 0;
  font-size: 15px;
  font-weight: 600;
}}
.section-note {{
  color: var(--muted);
  font-size: 12px;
}}
.win-row {{
  display: grid;
  grid-template-columns: 36px minmax(0, 1fr) 110px 64px;
  align-items: center;
  gap: 12px;
  padding: 9px 0;
  border-top: 1px solid var(--border);
}}
.win-row:first-of-type {{ border-top: 0; padding-top: 2px; }}
.win-rank {{
  color: var(--muted);
  font-size: 12px;
  font-variant-numeric: tabular-nums;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}}
.win-meta {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-bottom: 5px;
}}
.win-path {{
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
  color: var(--text);
  word-break: break-all;
}}
.bar-track {{
  width: 100%;
  height: 7px;
  background: var(--surface-alt);
  border-radius: 999px;
  overflow: hidden;
}}
.bar-fill {{
  height: 100%;
  background: var(--emerald);
  border-radius: 999px;
}}
.win-bytes {{
  text-align: right;
  font-weight: 600;
  color: var(--emerald);
  font-variant-numeric: tabular-nums;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 13px;
}}
.win-pct {{
  text-align: right;
  color: var(--muted);
  font-variant-numeric: tabular-nums;
  font-size: 12px;
}}
.table-wrap {{
  overflow-x: auto;
}}
table {{
  width: 100%;
  border-collapse: collapse;
  font-variant-numeric: tabular-nums;
}}
th {{
  text-align: left;
  padding: 9px 10px;
  border-bottom: 1px solid var(--border);
  color: var(--muted);
  font-weight: 500;
  font-size: 12px;
  white-space: nowrap;
}}
td {{
  padding: 10px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
  font-size: 13px;
}}
tr:last-child td {{ border-bottom: 0; }}
th.num, td.num {{
  text-align: right;
  white-space: nowrap;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
}}
.reclaim-cell {{
  color: var(--emerald);
  font-weight: 600;
}}
.badge {{
  display: inline-block;
  padding: 2px 8px;
  border-radius: 6px;
  font-size: 11px;
  font-weight: 600;
  white-space: nowrap;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}}
.badge-safe {{ background: var(--emerald-soft); color: var(--emerald); }}
.badge-review {{ background: var(--amber-soft); color: var(--amber); }}
.badge-locked {{ background: var(--crimson-soft); color: var(--crimson); }}
.badge-pinned {{ background: var(--indigo-soft); color: #A5B4FC; }}
.mono {{
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
}}
.path-line {{
  color: var(--muted);
  font-size: 12px;
  word-break: break-all;
  margin-top: 2px;
}}
.cmd-chip {{
  display: inline-block;
  margin-top: 4px;
  padding: 1px 6px;
  border-radius: 4px;
  background: var(--surface-alt);
  border: 1px solid var(--border);
  color: var(--muted);
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 11px;
}}
.proof-cell {{
  color: var(--muted);
  font-size: 12px;
  max-width: 300px;
  word-break: break-word;
}}
.empty {{
  color: var(--muted);
  font-size: 13px;
  padding: 8px 0;
}}
.warn-list {{
  margin: 0;
  padding-left: 18px;
  color: var(--amber);
  font-size: 12px;
}}
.footer {{
  margin-top: 24px;
  text-align: center;
  color: var(--muted);
  font-size: 12px;
}}
</style>
</head>
<body>
<div class="container">
  <header class="header">
    <div>
      <div class="brand">
        <span class="brand-mark" aria-hidden="true"></span>
        <h1>BuildReap Disk Bloat Report</h1>
        <span class="pill pill-accent">v{version} · {rule_count} rules</span>
"#,
        version = html_escape(version),
        rule_count = rule_count,
    );

    if redact_paths {
        html.push_str("        <span class=\"pill\">Paths Redacted</span>\n");
    }

    let _ = write!(
        html,
        r#"      </div>
      <p class="subtitle">Scanned roots: <span class="mono">{roots}</span></p>
    </div>
    <div class="meta">
      <span class="pill">UTC {started}</span>
      <span class="pill">{duration} ms · {dirs} dirs</span>
    </div>
  </header>

  <section class="kpi-grid" aria-label="Summary metrics">
    <div class="kpi-card">
      <div class="kpi-label">Reclaimable Safe</div>
      <div class="kpi-value emerald">{safe_bytes}</div>
      <div class="kpi-sub">{safe_count} SafeStale item(s) · {total_reclaim} total reclaimable</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Total Physical</div>
      <div class="kpi-value">{phys_bytes}</div>
      <div class="kpi-sub">{logical_bytes} logical across {item_count} item(s)</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Hardlink Dedup Savings</div>
      <div class="kpi-value">{dedup_bytes}</div>
      <div class="kpi-sub">{shared_bytes} external shared · {hl_files} hardlinked files</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Shielded Active</div>
      <div class="kpi-value">{shielded_count}</div>
      <div class="kpi-sub">{locked_count} locked · {pinned_count} pinned keep</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Rules Engine</div>
      <div class="kpi-value">v{version}</div>
      <div class="kpi-sub">{rule_count} verified anchor rules</div>
    </div>
  </section>

  <section class="section">
    <div class="section-header">
      <h2>Biggest Wins (Top Physical Reclaim)</h2>
      <span class="section-note">Ranked by hardlink-deduped reclaimable bytes</span>
    </div>
"#,
        roots = html_escape(&roots_summary),
        started = html_escape(&report.started_at_utc),
        duration = report.duration_ms,
        dirs = report.dirs_visited,
        safe_bytes = html_escape(&format_bytes(report.safe_stale_reclaimable_bytes)),
        safe_count = safe_count,
        total_reclaim = html_escape(&format_bytes(report.total_reclaimable_bytes)),
        phys_bytes = html_escape(&format_bytes(report.total_physical_bytes)),
        logical_bytes = html_escape(&format_bytes(report.total_logical_bytes)),
        item_count = report.items.len(),
        dedup_bytes = html_escape(&format_bytes(hardlink_dedup_savings)),
        shared_bytes = html_escape(&format_bytes(shared_hardlink_bytes)),
        hl_files = hardlinked_files,
        shielded_count = shielded_count,
        locked_count = locked_count,
        pinned_count = pinned_count,
        version = html_escape(version),
        rule_count = rule_count,
    );

    if biggest_wins.is_empty() {
        html.push_str(
            "    <div class=\"empty\">No reclaimable developer artifacts detected.</div>\n",
        );
    } else {
        let total_reclaim_denom = report.total_reclaimable_bytes.max(1) as f64;
        for (idx, item) in biggest_wins.iter().enumerate() {
            let (badge_label, badge_class) = safety_badge(item.safety);
            let bar_pct =
                ((item.reclaimable_bytes as f64 / max_win_bytes as f64) * 100.0).clamp(1.0, 100.0);
            let share_pct = (item.reclaimable_bytes as f64 / total_reclaim_denom) * 100.0;
            let shown_path = display_path(&item.path, redact_paths, home_dir);
            let _ = write!(
                html,
                r#"    <div class="win-row">
      <div class="win-rank">#{rank}</div>
      <div>
        <div class="win-meta">
          <span class="badge {badge_class}">{badge_label}</span>
          <span class="pill">{eco}</span>
          <span class="win-path">{path}</span>
        </div>
        <div class="bar-track"><div class="bar-fill" style="width: {bar_pct:.1}%"></div></div>
      </div>
      <div class="win-bytes">{reclaim}</div>
      <div class="win-pct">{share_pct:.1}%</div>
    </div>
"#,
                rank = idx + 1,
                badge_class = badge_class,
                badge_label = badge_label,
                eco = html_escape(&item.ecosystem),
                path = html_escape(&shown_path),
                bar_pct = bar_pct,
                reclaim = html_escape(&format_bytes(item.reclaimable_bytes)),
                share_pct = share_pct,
            );
        }
    }

    html.push_str(
        r#"  </section>

  <section class="section">
    <div class="section-header">
      <h2>Ecosystem Breakdown</h2>
      <span class="section-note">Physical vs. reclaimable space by toolchain</span>
    </div>
"#,
    );

    if eco_rows.is_empty() {
        html.push_str("    <div class=\"empty\">No ecosystems matched in this scan.</div>\n");
    } else {
        let total_reclaim_denom = report.total_reclaimable_bytes.max(1) as f64;
        html.push_str(
            r#"    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Ecosystem</th>
            <th class="num">Items</th>
            <th class="num">SafeStale</th>
            <th class="num">Physical</th>
            <th class="num">Reclaimable</th>
            <th class="num">Shared Hardlinks</th>
            <th class="num">Share</th>
          </tr>
        </thead>
        <tbody>
"#,
        );
        for (eco, stats) in &eco_rows {
            let share = (stats.reclaimable_bytes as f64 / total_reclaim_denom) * 100.0;
            let _ = write!(
                html,
                r#"          <tr>
            <td>{eco}</td>
            <td class="num">{items}</td>
            <td class="num">{safe}</td>
            <td class="num">{phys}</td>
            <td class="num reclaim-cell">{reclaim}</td>
            <td class="num">{shared}</td>
            <td class="num">{share:.1}%</td>
          </tr>
"#,
                eco = html_escape(eco),
                items = stats.item_count,
                safe = stats.safe_count,
                phys = html_escape(&format_bytes(stats.physical_bytes)),
                reclaim = html_escape(&format_bytes(stats.reclaimable_bytes)),
                shared = html_escape(&format_bytes(stats.shared_hardlink_bytes)),
                share = share,
            );
        }
        html.push_str("        </tbody>\n      </table>\n    </div>\n");
    }

    html.push_str(
        r#"  </section>

  <section class="section">
    <div class="section-header">
      <h2>All Scanned Candidates</h2>
      <span class="section-note">Anchor-verified artifacts with safety classification</span>
    </div>
"#,
    );

    if sorted_items.is_empty() {
        html.push_str("    <div class=\"empty\">No matching developer artifacts found.</div>\n");
    } else {
        html.push_str(
            r#"    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Safety</th>
            <th>Ecosystem</th>
            <th>Artifact &amp; Path</th>
            <th class="num">Age</th>
            <th class="num">Physical</th>
            <th class="num">Reclaimable</th>
            <th>Anchor Proof</th>
          </tr>
        </thead>
        <tbody>
"#,
        );
        for item in &sorted_items {
            let (badge_label, badge_class) = safety_badge(item.safety);
            let shown_path = display_path(&item.path, redact_paths, home_dir);
            let mut proof_text = item.anchor_proof.clone();
            if let Some(ref lock) = item.active_lock_detail {
                proof_text.push_str(" — ");
                proof_text.push_str(lock);
            } else if item.safety != SafetyClass::SafeStale && !item.safety_reason.is_empty() {
                proof_text.push_str(" — ");
                proof_text.push_str(&item.safety_reason);
            }
            if redact_paths {
                proof_text = redact_text_for_sharing(&proof_text, home_dir);
            }
            let _ = write!(
                html,
                r#"          <tr>
            <td><span class="badge {badge_class}">{badge_label}</span></td>
            <td>{eco}</td>
            <td>
              <div>{label}</div>
              <div class="mono path-line">{path}</div>
              <div class="cmd-chip">$ {rebuild}</div>
            </td>
            <td class="num">{age}d</td>
            <td class="num">{phys}</td>
            <td class="num reclaim-cell">{reclaim}</td>
            <td class="proof-cell">{proof}</td>
          </tr>
"#,
                badge_class = badge_class,
                badge_label = badge_label,
                eco = html_escape(&item.ecosystem),
                label = html_escape(&item.label),
                path = html_escape(&shown_path),
                rebuild = html_escape(&item.rebuild_command),
                age = item.age_days,
                phys = html_escape(&format_bytes(item.physical_bytes)),
                reclaim = html_escape(&format_bytes(item.reclaimable_bytes)),
                proof = html_escape(&proof_text),
            );
        }
        html.push_str("        </tbody>\n      </table>\n    </div>\n");
    }

    html.push_str("  </section>\n");

    if !report.warnings.is_empty() {
        html.push_str(
            r#"  <section class="section">
    <div class="section-header">
      <h2>Scanner Warnings</h2>
    </div>
    <ul class="warn-list">
"#,
        );
        for warning in &report.warnings {
            let shown_warn = if redact_paths {
                redact_text_for_sharing(warning, home_dir)
            } else {
                warning.clone()
            };
            let _ = writeln!(html, "      <li>{}</li>", html_escape(&shown_warn));
        }
        html.push_str("    </ul>\n  </section>\n");
    }

    let _ = write!(
        html,
        r#"  <footer class="footer">
    Generated locally by BuildReap v{version} · Zero external assets · Anchor-verified &amp; hardlink-deduped
  </footer>
</div>
</body>
</html>
"#,
        version = html_escape(version),
    );

    html
}

#[cfg(test)]
mod tests {
    use super::*;
    use buildreap_core::ArtifactCategory;

    fn make_item(
        ecosystem: &str,
        label: &str,
        path: &str,
        safety: SafetyClass,
        physical: u64,
        reclaimable: u64,
    ) -> CandidateItem {
        let shared = physical.saturating_sub(reclaimable);
        CandidateItem {
            id: path.to_string(),
            path: PathBuf::from(path),
            project_root: None,
            anchor_proof: "Cargo.toml".to_string(),
            rule_id: format!("{}-rule", ecosystem.to_ascii_lowercase()),
            ecosystem: ecosystem.to_string(),
            label: label.to_string(),
            category: ArtifactCategory::ProjectArtifact,
            safety,
            safety_reason: "test reason".to_string(),
            rebuild_command: "cargo build".to_string(),
            logical_bytes: physical + 1024,
            physical_bytes: physical,
            reclaimable_bytes: reclaimable,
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
    fn html_escape_neutralizes_xss_payloads() {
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
    fn generates_self_contained_html_report_with_kpis_biggest_wins_and_escaping() {
        let xss = r#"<img src=x onerror="alert('xss')">"#;
        let mut item1 = make_item(
            "Rust",
            &format!("aurora {}", xss),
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
                r"cannot scan C:\Users\secret_dev\code\private {}",
                xss
            )],
        };

        let home = Path::new(r"C:\Users\secret_dev");
        let html = render_html_report_with_home(&report, true, Some(home));

        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(!html.contains("<script"));
        assert!(!html.contains("<link "));
        assert!(!html.contains(xss));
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
