//! Cross-platform privacy path and text redaction helpers for `BuildReap`.
//!
//! Redacts user home directories (`USERPROFILE` / `HOME`) and generic Windows,
//! macOS, and Linux user-profile roots (`<drive>:\Users\<name>`, `/Users/<name>`,
//! `/home/<name>`) across standalone paths, embedded warnings/proofs, and full
//! [`ScanReport`] structures so `--redact-paths` works consistently across HTML,
//! JSON, CSV, table, and `doctor` diagnostics.

use std::path::{Path, PathBuf};

use crate::model::ScanReport;

fn normalize_sep(b: u8) -> u8 {
    if b == b'/' {
        b'\\'
    } else {
        b.to_ascii_lowercase()
    }
}

fn ascii_paths_eq_ci(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .all(|(x, y)| normalize_sep(x) == normalize_sep(y))
}

/// Strips `prefix` from `input` case-insensitively on ASCII bytes if matched on a
/// path separator boundary (or end-of-string / whitespace / punctuation).
/// `/` and `\` are treated as equivalent so mixed-separator Windows paths still redact.
fn strip_path_prefix_ci<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    let prefix_trimmed = prefix.trim_end_matches(['\\', '/']);
    if prefix_trimmed.is_empty() || input.len() < prefix_trimmed.len() {
        return None;
    }
    if !input.is_char_boundary(prefix_trimmed.len()) {
        return None;
    }
    let head = &input[..prefix_trimmed.len()];
    if !ascii_paths_eq_ci(head, prefix_trimmed) {
        return None;
    }
    let rest = &input[prefix_trimmed.len()..];
    if rest.is_empty()
        || rest.starts_with(['\\', '/'])
        || rest.starts_with(|c: char| {
            c.is_ascii_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}')
        })
    {
        Some(rest)
    } else {
        None
    }
}

/// Attempts to match a generic user-home prefix at byte offset 0 of `s`:
/// - `<drive>:\Users\<user>` or `<drive>:/Users/<user>`
/// - `/Users/<user>` or `/home/<user>`
///
/// Returns the byte length of the matched user-home root (excluding any trailing separator).
fn match_generic_user_home_root(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();

    // Windows `<drive>:\Users\<user>` or `<drive>:/Users/<user>`
    if bytes.len() > 9
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
        && s.is_char_boundary(8)
        && s[3..8].eq_ignore_ascii_case("users")
        && (bytes[8] == b'\\' || bytes[8] == b'/')
    {
        let seg_start = 9usize;
        let seg_end = scan_user_segment(s, seg_start);
        let seg = &s[seg_start..seg_end];
        if !seg.is_empty()
            && !seg.eq_ignore_ascii_case("public")
            && !seg.eq_ignore_ascii_case("default")
        {
            return Some(seg_end);
        }
    }

    // macOS `/Users/<user>` or Linux `/home/<user>`
    for root_prefix in ["/Users/", "/home/"] {
        if s.starts_with(root_prefix) {
            let seg_start = root_prefix.len();
            let seg_end = scan_user_segment(s, seg_start);
            let seg = &s[seg_start..seg_end];
            if !seg.is_empty() && !seg.eq_ignore_ascii_case("shared") {
                return Some(seg_end);
            }
        }
    }

    None
}

fn scan_user_segment(s: &str, start: usize) -> usize {
    let bytes = s.as_bytes();
    let mut end = start;
    while end < bytes.len() {
        let b = bytes[end];
        if b.is_ascii_whitespace()
            || matches!(
                b,
                b'\\' | b'/' | b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}' | b'>' | b'|'
            )
        {
            break;
        }
        end += 1;
    }
    end
}

/// Redacts a single filesystem path string by replacing `home_dir` (if provided) or
/// generic Windows/macOS/Linux user-home prefixes with `~`.
pub fn redact_path_str(raw: &str, home_dir: Option<&Path>) -> String {
    let candidate = raw.strip_prefix(r"\\?\").unwrap_or(raw);

    if let Some(home) = home_dir {
        let home_str = home.to_string_lossy();
        let home_clean = home_str.strip_prefix(r"\\?\").unwrap_or(&home_str);
        if let Some(rest) = strip_path_prefix_ci(candidate, home_clean) {
            return format!("~{}", rest);
        }
    }

    if let Some(matched_len) = match_generic_user_home_root(candidate) {
        return format!("~{}", &candidate[matched_len..]);
    }

    raw.to_string()
}

/// Redacts any user-home paths appearing at the start OR anywhere inside free-form text
/// (such as scan warnings, anchor proofs, safety reasons, or JSON snippets), regardless
/// of whether `home_dir` is `Some` or `None`.
pub fn redact_text_for_sharing(text: &str, home_dir: Option<&Path>) -> String {
    let home_clean: Option<String> = home_dir.and_then(|home| {
        let raw = home.to_string_lossy();
        let cleaned = raw
            .strip_prefix(r"\\?\")
            .unwrap_or(&raw)
            .trim_end_matches(['\\', '/'])
            .to_string();
        if cleaned.is_empty() {
            None
        } else {
            Some(cleaned)
        }
    });

    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;

    while cursor < bytes.len() {
        let rest = &text[cursor..];

        // Handle optional `\\?\` extended-length prefix immediately before a user path.
        let (effective_rest, ext_prefix_len) = if let Some(stripped) = rest.strip_prefix(r"\\?\") {
            (stripped, 4usize)
        } else {
            (rest, 0usize)
        };

        // 1. Explicit current-user home directory match.
        if let Some(ref home) = home_clean {
            if let Some(after) = strip_path_prefix_ci(effective_rest, home) {
                let matched_len = ext_prefix_len + (effective_rest.len() - after.len());
                out.push('~');
                cursor += matched_len;
                continue;
            }
        }

        // 2. Generic Windows/macOS/Linux user-home root at a non-word boundary (or after `\\?\`).
        let at_boundary = cursor == 0
            || ext_prefix_len > 0
            || !bytes[cursor - 1].is_ascii_alphanumeric()
                && bytes[cursor - 1] != b'_'
                && bytes[cursor - 1] != b'-';
        if at_boundary {
            if let Some(matched_len) = match_generic_user_home_root(effective_rest) {
                out.push('~');
                cursor += ext_prefix_len + matched_len;
                continue;
            }
        }

        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            cursor += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

/// Returns a cloned [`ScanReport`] with all user-home paths redacted across
/// `scanned_roots`, item paths, project roots, proofs, reasons, lock details, and warnings.
pub fn redact_scan_report(report: &ScanReport, home_dir: Option<&Path>) -> ScanReport {
    let mut out = report.clone();
    out.scanned_roots = out
        .scanned_roots
        .iter()
        .map(|p| PathBuf::from(redact_path_str(&p.to_string_lossy(), home_dir)))
        .collect();
    for item in &mut out.items {
        item.path = PathBuf::from(redact_path_str(&item.path.to_string_lossy(), home_dir));
        if let Some(ref root) = item.project_root {
            item.project_root = Some(PathBuf::from(redact_path_str(
                &root.to_string_lossy(),
                home_dir,
            )));
        }
        item.anchor_proof = redact_text_for_sharing(&item.anchor_proof, home_dir);
        item.safety_reason = redact_text_for_sharing(&item.safety_reason, home_dir);
        if let Some(ref detail) = item.active_lock_detail {
            item.active_lock_detail = Some(redact_text_for_sharing(detail, home_dir));
        }
    }
    out.warnings = out
        .warnings
        .iter()
        .map(|w| redact_text_for_sharing(w, home_dir))
        .collect();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ArtifactCategory, CandidateItem, SafetyClass};

    #[test]
    fn redacts_embedded_user_paths_even_without_home_dir_or_for_other_users() {
        let warning =
            r"Scan root does not exist: D:\Users\other_dev\Projects\app (and /home/linux_dev/work)";
        let redacted = redact_text_for_sharing(warning, None);
        assert_eq!(
            redacted,
            r"Scan root does not exist: ~\Projects\app (and ~/work)"
        );
        assert!(!redacted.contains("other_dev"));
        assert!(!redacted.contains("linux_dev"));

        let extended = r"Failed to open \\?\C:\Users\alice.dev\.cargo\registry";
        let redacted_ext = redact_text_for_sharing(extended, Some(Path::new(r"C:\Users\bob")));
        assert_eq!(redacted_ext, r"Failed to open ~\.cargo\registry");
        assert!(!redacted_ext.contains("alice.dev"));
    }

    #[test]
    fn redact_scan_report_scrubs_roots_items_and_warnings() {
        let report = ScanReport {
            scanned_roots: vec![PathBuf::from(r"C:\Users\synthetic_dev\Projects")],
            started_at_utc: "2026-12-26T00:00:00Z".to_string(),
            duration_ms: 12,
            dirs_visited: 5,
            total_logical_bytes: 100,
            total_physical_bytes: 100,
            total_reclaimable_bytes: 100,
            safe_stale_reclaimable_bytes: 100,
            items: vec![CandidateItem {
                id: "1".to_string(),
                path: PathBuf::from(r"C:\Users\synthetic_dev\Projects\demo\target"),
                project_root: Some(PathBuf::from(r"C:\Users\synthetic_dev\Projects\demo")),
                anchor_proof: r"Cargo.toml in C:\Users\synthetic_dev\Projects\demo".to_string(),
                rule_id: "rust-target".to_string(),
                ecosystem: "Rust".to_string(),
                label: "Rust target".to_string(),
                category: ArtifactCategory::ProjectArtifact,
                safety: SafetyClass::SafeStale,
                safety_reason: r"stale under C:\Users\synthetic_dev\Projects\demo".to_string(),
                rebuild_command: "cargo build".to_string(),
                logical_bytes: 100,
                physical_bytes: 100,
                reclaimable_bytes: 100,
                shared_hardlink_bytes: 0,
                file_count: 1,
                hardlinked_files: 0,
                last_active_epoch_secs: 0,
                age_days: 30,
                active_lock_detail: None,
                is_reparse_root: false,
            }],
            warnings: vec![r"Skipped C:\Users\synthetic_dev\Private".to_string()],
        };

        let scrubbed = redact_scan_report(&report, Some(Path::new(r"C:\Users\synthetic_dev")));
        let json = serde_json::to_string(&scrubbed).unwrap();
        assert!(!json.contains("synthetic_dev"));
        assert!(json.contains(r"~\\Projects"));
    }
}
