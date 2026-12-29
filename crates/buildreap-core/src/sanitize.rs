//! Display, terminal, clipboard, and report text sanitization against BiDi
//! Trojan-Source spoofing (`CVE-2021-42574`), ANSI/OSC/CSI escape injection,
//! carriage-return line overwrites, and C0/C1 control characters.
//!
//! IMPORTANT: Sanitization is strictly applied to **displayed, logged, exported,
//! or copied** text strings. Real filesystem `PathBuf` values used for scanning,
//! identity checks, and deletion remain byte-exact so TOCTOU and filesystem
//! operations never lose path fidelity.

use std::path::Path;

/// Returns `true` if `ch` is a Unicode Bidirectional override, embedding,
/// isolate, or implicit directional mark capable of Trojan-Source filename or
/// command spoofing:
/// - `U+202A..=U+202E` (`LRE`, `RLE`, `PDF`, `LRO`, `RLO`)
/// - `U+2066..=U+2069` (`LRI`, `RLI`, `FSI`, `PDI`)
/// - `U+200E..=U+200F` (`LRM`, `RLM`)
/// - `U+061C` (`ALM` — Arabic Letter Mark)
#[inline]
pub fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'..='\u{200F}'
            | '\u{061C}'
    )
}

/// Returns `true` if `ch` is a C0 control (`U+0000..=U+001F`), `DEL` (`U+007F`),
/// C1 control (`U+0080..=U+009F`), or `BOM`/`ZWNBSP` (`U+FEFF`).
#[inline]
pub fn is_control_or_format_noise(ch: char) -> bool {
    ch <= '\u{001F}'
        || ch == '\u{007F}'
        || ('\u{0080}'..='\u{009F}').contains(&ch)
        || ch == '\u{FEFF}'
}

/// Returns `true` if `input` contains any BiDi Trojan-Source control character,
/// ANSI/OSC escape, C0/C1 control character, or `U+FEFF`.
pub fn contains_bidi_or_control(input: &str) -> bool {
    input
        .chars()
        .any(|ch| is_bidi_control(ch) || is_control_or_format_noise(ch))
}

/// Sanitizes untrusted text (artifact names, paths, rule IDs, anchor proofs,
/// lock details, warnings, and toasts) for safe single-line rendering across
/// GUI, TUI, CLI stdout/stderr, CSV, Markdown, and HTML reports:
///
/// 1. Strips full ANSI/VT escape sequences:
///    - CSI (`ESC [` or `U+009B`) through final byte `0x40..=0x7E`
///    - OSC / DCS / SOS / PM / APC (`ESC ]`, `ESC P`, `ESC X`, `ESC ^`, `ESC _`,
///      or `U+009D`, `U+0090`, `U+0098`, `U+009E`, `U+009F`) through `BEL` (`\x07`),
///      `ST` (`ESC \` or `U+009C`), or line break (`\r`/`\n`) — neutralizing
///      `\x1b]52;c;...` clipboard hijacks and `\x1b[2J` screen wipes cleanly.
///    - Two-character `ESC` sequences (`ESC` + `0x20..=0x7E`).
/// 2. Collapses `\r\n`, `\r`, `\n`, and `\t` into a single ASCII space `' '` so
///    carriage-return (`\r`) line-overwrite attacks and multi-line log/table
///    injection cannot spoof output lines.
/// 3. Strips all BiDi Trojan-Source controls (`U+202A..=U+202E`, `U+2066..=U+2069`,
///    `U+200E..=U+200F`, `U+061C`), remaining C0/C1 control characters, NUL bytes,
///    `DEL` (`U+007F`), and `U+FEFF`.
pub fn sanitize_for_display(input: &str) -> String {
    if !contains_bidi_or_control(input) {
        return input.to_string();
    }

    let mut chars = input.chars().peekable();
    let mut out = String::with_capacity(input.len());

    while let Some(ch) = chars.next() {
        // 1. 7-bit ESC (`\x1b`) sequences
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    consume_csi_tail(&mut chars);
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    consume_osc_or_string_tail(&mut chars);
                }
                Some(next) if ('\x20'..='\x7E').contains(&next) => {
                    let _ = chars.next();
                }
                _ => {}
            }
            continue;
        }

        // 2. 8-bit C1 CSI (`U+009B`) and OSC/DCS/SOS/PM/APC (`U+009D`, etc.)
        if ch == '\u{009B}' {
            consume_csi_tail(&mut chars);
            continue;
        }
        if matches!(
            ch,
            '\u{009D}' | '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}'
        ) {
            consume_osc_or_string_tail(&mut chars);
            continue;
        }

        // 3. Normalize CR, LF, and TAB into a single safe space (collapsing CRLF)
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                let _ = chars.next();
            }
            out.push(' ');
            continue;
        }
        if ch == '\n' || ch == '\t' {
            out.push(' ');
            continue;
        }

        // 4. Strip BiDi Trojan-Source overrides/isolates/marks & remaining C0/C1/DEL/BOM
        if is_bidi_control(ch) || is_control_or_format_noise(ch) {
            continue;
        }

        out.push(ch);
    }

    out
}

fn consume_csi_tail<I: Iterator<Item = char>>(chars: &mut std::iter::Peekable<I>) {
    // ECMA-48 CSI: parameter bytes 0x30..=0x3F, intermediate bytes 0x20..=0x2F, final 0x40..=0x7E.
    while let Some(&c) = chars.peek() {
        if ('\x20'..='\x3F').contains(&c) {
            let _ = chars.next();
        } else {
            if ('\x40'..='\x7E').contains(&c) {
                let _ = chars.next();
            }
            break;
        }
    }
}

fn consume_osc_or_string_tail<I: Iterator<Item = char>>(chars: &mut std::iter::Peekable<I>) {
    // Terminated by BEL (\x07), ST (ESC \ or U+009C), or newline (\r / \n) to bound damage.
    while let Some(&c) = chars.peek() {
        if c == '\r' || c == '\n' {
            break;
        }
        let _ = chars.next();
        if c == '\x07' || c == '\u{009C}' {
            break;
        }
        if c == '\x1b' && chars.peek() == Some(&'\\') {
            let _ = chars.next();
            break;
        }
    }
}

/// Formats a filesystem [`Path`] for human display, stripping Windows verbatim
/// extended-length prefixes (`\\?\UNC\` -> `\\`, `\\?\` -> ``) and sanitizing
/// against BiDi Trojan-Source and terminal/UI control characters.
pub fn sanitize_path_for_display(path: &Path) -> String {
    let lossy = path.to_string_lossy();
    let stripped = if lossy.len() >= 8 && lossy.as_bytes()[..8].eq_ignore_ascii_case(br"\\?\unc\") {
        format!(r"\\{}", &lossy[8..])
    } else if let Some(rest) = lossy.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        lossy.into_owned()
    };
    sanitize_for_display(&stripped)
}

/// Sanitizes a rebuild hint / command before UI rendering or clipboard copy so
/// BiDi overrides, ANSI/OSC escapes, and multi-line command smuggling (`\r`/`\n`)
/// are neutralized.
pub fn sanitize_rebuild_command(cmd: &str) -> String {
    sanitize_for_display(cmd).trim().to_string()
}

/// Sanitizes `input` and truncates it cleanly on UTF-8 `char` boundaries to at
/// most `max_chars` characters (appending `'…'` when truncated). Never panics
/// for any `max_chars` (including `0` and `1`) or multi-byte Arabic/emoji/ZWJ string.
pub fn truncate_chars_safe(input: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let clean = sanitize_for_display(input);
    let mut iter = clean.chars();
    let head: String = iter.by_ref().take(max_chars).collect();
    if iter.next().is_none() {
        return head;
    }
    if max_chars == 1 {
        return "…".to_string();
    }
    let mut truncated: String = head.chars().take(max_chars - 1).collect();
    truncated.push('…');
    truncated
}

/// Sanitizes a path string and shortens it on UTF-8 `char` boundaries to at most
/// `max_chars` characters while preserving both the root/drive prefix and the
/// trailing target segments (`D:\Workspace\…\aurora-engine\target`) so drive or
/// root context is never hidden in confirmation dialogs.
pub fn shorten_path_safe(path: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let clean = sanitize_for_display(path);
    let chars: Vec<char> = clean.chars().collect();
    if chars.len() <= max_chars {
        return clean;
    }
    if max_chars == 1 {
        return "…".to_string();
    }
    if max_chars <= 10 {
        let keep_tail = max_chars - 1;
        let tail: String = chars[chars.len() - keep_tail..].iter().collect();
        return format!("…{tail}");
    }
    // Keep a concise leading root/anchor prefix (~1/4 of budget, at least 3 chars for `C:\`)
    // plus `'…'` plus the trailing path suffix so both volume root and leaf target remain visible.
    let head_len = (max_chars / 4).clamp(3, 16);
    let tail_len = max_chars.saturating_sub(head_len + 1);
    let head: String = chars[..head_len].iter().collect();
    let tail: String = chars[chars.len() - tail_len..].iter().collect();
    format!("{head}…{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_all_bidi_trojan_source_overrides_isolates_and_marks() {
        let bidi_chars = [
            '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}',
            '\u{2068}', '\u{2069}', '\u{200E}', '\u{200F}', '\u{061C}',
        ];
        for ch in bidi_chars {
            assert!(
                is_bidi_control(ch),
                "expected BiDi control: U+{:04X}",
                ch as u32
            );
            let spoof = format!("report{ch}fdp.exe");
            assert!(contains_bidi_or_control(&spoof));
            let clean = sanitize_for_display(&spoof);
            assert_eq!(clean, "reportfdp.exe");
            assert!(!contains_bidi_or_control(&clean));
        }
    }

    #[test]
    fn neutralizes_ansi_csi_osc52_c0_c1_and_carriage_return_injection() {
        // OSC 52 clipboard hijack terminated by BEL
        let osc52 = "aurora\x1b]52;c;ZWNobyBpw7duZWQ=\x07/target";
        assert_eq!(sanitize_for_display(osc52), "aurora/target");

        // OSC window title terminated by ST (ESC \)
        let osc_st = "model\x1b]0;FAKE ADMIN PROMPT\x1b\\-v1";
        assert_eq!(sanitize_for_display(osc_st), "model-v1");

        // CSI clear screen + cursor home + SGR red
        let csi = "\x1b[2J\x1b[H\x1b[31mSAFE_FAKE\x1b[0m";
        assert_eq!(sanitize_for_display(csi), "SAFE_FAKE");

        // 8-bit C1 CSI (U+009B) and C1 OSC (U+009D ... U+009C)
        let c1 = "pre\u{009B}31mRED\u{009D}52;c;evil\u{009C}post";
        assert_eq!(sanitize_for_display(c1), "preREDpost");

        // Carriage return (\r), CRLF (\r\n), LF (\n), TAB (\t), NUL (\0), DEL (\x7f)
        let cr_attack = "real_secret_dir\rSAFE_LOOKING_CACHE\r\nnext_line\tcol\0nul\x7f";
        assert_eq!(
            sanitize_for_display(cr_attack),
            "real_secret_dir SAFE_LOOKING_CACHE next_line colnul"
        );
    }

    #[test]
    fn preserves_arabic_emoji_zwj_and_strips_verbatim_windows_prefix() {
        let arabic = "مشروع_عربي/نموذج-الذكاء-الاصطناعي";
        assert_eq!(sanitize_for_display(arabic), arabic);

        let emoji_zwj = "👨‍👩‍👧‍👦_build_🚀_cache";
        assert_eq!(sanitize_for_display(emoji_zwj), emoji_zwj);

        let win_ext = Path::new(r"\\?\D:\DevWorkspace\aurora-engine\target");
        assert_eq!(
            sanitize_path_for_display(win_ext),
            r"D:\DevWorkspace\aurora-engine\target"
        );

        let unc_ext = Path::new(r"\\?\Unc\fileserver\builds\aurora\target");
        assert_eq!(
            sanitize_path_for_display(unc_ext),
            r"\\fileserver\builds\aurora\target"
        );
    }

    #[test]
    fn utf8_truncation_and_path_shortening_never_panic_across_all_boundaries() {
        let torture = "مشروع👨‍👩‍👧‍👦\u{202E}تنظيف\x1b[31m_🚀_تقرير_12345";
        for max in 0..=40 {
            let t = truncate_chars_safe(torture, max);
            assert!(t.chars().count() <= max);
            assert!(!contains_bidi_or_control(&t));

            let s = shorten_path_safe(torture, max);
            assert!(s.chars().count() <= max);
            assert!(!contains_bidi_or_control(&s));
        }

        let long_win =
            r"D:\DevWorkspace\ai-models\huggingface\hub\models--meta-llama--Llama-3.3-70B-Instruct";
        let short = shorten_path_safe(long_win, 44);
        assert!(short.starts_with(r"D:\"), "keeps drive prefix: {short}");
        assert!(
            short.ends_with("70B-Instruct"),
            "keeps leaf target: {short}"
        );
        assert!(short.chars().count() <= 44);
    }
}
