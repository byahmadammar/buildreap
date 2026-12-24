//! Bilingual English / العربية string table plus pure-Rust Arabic contextual
//! shaping (Unicode Presentation Forms-B) and visual BiDi reordering for `egui`.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    English,
    Arabic,
}

impl Language {
    pub fn is_arabic(self) -> bool {
        self == Language::Arabic
    }

    pub fn toggle(self) -> Self {
        match self {
            Language::English => Language::Arabic,
            Language::Arabic => Language::English,
        }
    }
}

/// Complete localized UI copy table.
pub struct Strings {
    pub app_subtitle: &'static str,
    pub lang_toggle_label: &'static str,
    pub add_root_hint: &'static str,
    pub add_root_btn: &'static str,
    pub rescan_btn: &'static str,
    pub scanning_badge: &'static str,
    pub reclaimed_session: &'static str,

    // KPI Cards
    pub kpi_reclaimable_safe: &'static str,
    pub kpi_total_physical: &'static str,
    pub kpi_selected_clean: &'static str,
    pub kpi_shielded_active: &'static str,
    pub kpi_sub_items_scanned: &'static str,
    pub kpi_sub_ntfs_physical: &'static str,
    pub kpi_sub_selected: &'static str,
    pub kpi_sub_shielded: &'static str,

    // Drive Bar
    pub drive_space_title: &'static str,
    pub drive_reclaim_proj: &'static str,
    pub drive_free_now: &'static str,
    pub drive_free_after: &'static str,

    // Scan progress banner
    pub scan_in_progress: &'static str,
    pub scan_dirs: &'static str,
    pub scan_matches: &'static str,
    pub scan_found: &'static str,
    pub scan_summary_done: &'static str,

    // Tabs
    pub tab_all: &'static str,
    pub tab_projects: &'static str,
    pub tab_ai_caches: &'static str,
    pub tab_shielded: &'static str,

    // Filters
    pub filter_age_label: &'static str,
    pub age_all: &'static str,
    pub biggest_wins_btn: &'static str,
    pub biggest_wins_tooltip: &'static str,
    pub biggest_wins_summary_prefix: &'static str,
    pub biggest_wins_summary_suffix: &'static str,
    pub biggest_wins_of_total: &'static str,
    pub search_hint: &'static str,
    pub select_safe_stale: &'static str,
    pub clear_selection: &'static str,

    // Table headers
    pub col_ecosystem: &'static str,
    pub col_artifact: &'static str,
    pub col_last_active: &'static str,
    pub col_reclaimable: &'static str,
    pub col_safety: &'static str,
    pub empty_table: &'static str,
    pub hardlink_dedup_pill: &'static str,
    pub ago_suffix: &'static str,
    pub today_label: &'static str,

    // Safety badges
    pub badge_safe_stale: &'static str,
    pub badge_review_first: &'static str,
    pub badge_pinned: &'static str,
    pub badge_locked: &'static str,

    // Inspector
    pub inspector_title: &'static str,
    pub inspector_empty: &'static str,
    pub inspector_full_path: &'static str,
    pub inspector_why_safe: &'static str,
    pub inspector_anchor_proof: &'static str,
    pub inspector_rule_id: &'static str,
    pub inspector_last_active: &'static str,
    pub inspector_lock_detail: &'static str,
    pub inspector_ntfs_title: &'static str,
    pub inspector_logical: &'static str,
    pub inspector_physical: &'static str,
    pub inspector_reclaimable: &'static str,
    pub inspector_hardlinks: &'static str,
    pub inspector_files: &'static str,
    pub inspector_rebuild_cmd: &'static str,
    pub copy_btn: &'static str,
    pub copied_btn: &'static str,
    pub pin_keep_btn: &'static str,
    pub unpin_keep_btn: &'static str,
    pub reparse_warning: &'static str,

    // Bottom bar
    pub mode_recycle_bin: &'static str,
    pub mode_fast_purge: &'static str,
    pub selected_count_label: &'static str,
    pub dry_run_btn: &'static str,
    pub reclaim_btn: &'static str,

    // Dry-run modal
    pub modal_title: &'static str,
    pub modal_subtitle: &'static str,
    pub modal_hash_label: &'static str,
    pub modal_items_label: &'static str,
    pub modal_total_label: &'static str,
    pub modal_mode_label: &'static str,
    pub modal_sub_verified: &'static str,
    pub modal_sub_physical: &'static str,
    pub modal_sub_reverified: &'static str,
    pub modal_checks_title: &'static str,
    pub modal_check_reparse: &'static str,
    pub modal_check_blocklist: &'static str,
    pub modal_check_toctou: &'static str,
    pub modal_cancel: &'static str,
    pub modal_confirm_execute: &'static str,

    // Execution & receipt
    pub exec_running: &'static str,
    pub receipt_title: &'static str,
    pub receipt_succeeded: &'static str,
    pub receipt_failed: &'static str,
    pub receipt_delta: &'static str,
    pub receipt_path: &'static str,
    pub dismiss_btn: &'static str,
}

impl Strings {
    pub fn for_lang(lang: Language) -> &'static Self {
        match lang {
            Language::English => &EN,
            Language::Arabic => &AR,
        }
    }
}

pub static EN: Strings = Strings {
    app_subtitle: "Developer Build & AI Bloat Reclaimer",
    lang_toggle_label: "العربية",
    add_root_hint: "Add scan folder path (e.g. D:\\Projects)...",
    add_root_btn: "Add",
    rescan_btn: "Rescan",
    scanning_badge: "Scanning",
    reclaimed_session: "Session Reclaimed",

    kpi_reclaimable_safe: "Reclaimable Safe",
    kpi_total_physical: "Total Physical Found",
    kpi_selected_clean: "Selected to Clean",
    kpi_shielded_active: "Shielded / Active",
    kpi_sub_items_scanned: "items scanned",
    kpi_sub_ntfs_physical: "NTFS physical size",
    kpi_sub_selected: "selected",
    kpi_sub_shielded: "Pinned / locked protected",

    drive_space_title: "Drive Free Space Projection",
    drive_reclaim_proj: "Selected Reclaim",
    drive_free_now: "Free Now",
    drive_free_after: "Projected Free After",

    scan_in_progress: "Scanning directories for verified artifacts & AI model caches...",
    scan_dirs: "Dirs",
    scan_matches: "Matches",
    scan_found: "Found",
    scan_summary_done: "Scan complete",

    tab_all: "All Reclaimable",
    tab_projects: "Stale Projects",
    tab_ai_caches: "AI Models & Caches",
    tab_shielded: "Pinned / Active Shielded",

    filter_age_label: "Age:",
    age_all: "All",
    biggest_wins_btn: "Biggest Wins",
    biggest_wins_tooltip: "Focus top physical reclaimable artifacts ranked by share of total space",
    biggest_wins_summary_prefix: "Top",
    biggest_wins_summary_suffix: "by physical bytes",
    biggest_wins_of_total: "of reclaimable",
    search_hint: "Search project, ecosystem, model, path...",
    select_safe_stale: "Select Safe Stale",
    clear_selection: "Clear",

    col_ecosystem: "Ecosystem",
    col_artifact: "Artifact / Parent Path",
    col_last_active: "Last Active",
    col_reclaimable: "Reclaimable",
    col_safety: "Safety",
    empty_table: "No artifacts match the current filter.",
    hardlink_dedup_pill: "Dedup",
    ago_suffix: "d ago",
    today_label: "Today",

    badge_safe_stale: "Safe Stale",
    badge_review_first: "Review First",
    badge_pinned: "Pinned",
    badge_locked: "Locked",

    inspector_title: "Row Inspector",
    inspector_empty:
        "Select any artifact row to inspect NTFS accounting, proof anchors, and rebuild commands.",
    inspector_full_path: "Exact Path",
    inspector_why_safe: "Why Safe? Verification Proof",
    inspector_anchor_proof: "Anchor Proof",
    inspector_rule_id: "Rule ID",
    inspector_last_active: "Last Active",
    inspector_lock_detail: "Active Lock Detail",
    inspector_ntfs_title: "NTFS Disk Accounting",
    inspector_logical: "Logical Size",
    inspector_physical: "Physical On Disk",
    inspector_reclaimable: "True Reclaimable",
    inspector_hardlinks: "Shared Hardlinks",
    inspector_files: "File Count",
    inspector_rebuild_cmd: "Rebuild Command",
    copy_btn: "Copy",
    copied_btn: "Copied",
    pin_keep_btn: "Pin / Keep",
    unpin_keep_btn: "Unpin",
    reparse_warning: "Reparse point root detected — purge blocked by safety shield.",

    mode_recycle_bin: "Safe Recycle Bin",
    mode_fast_purge: "Fast Parallel Purge",
    selected_count_label: "selected",
    dry_run_btn: "Dry-Run Simulation",
    reclaim_btn: "Reclaim Space",

    modal_title: "Cryptographic Dry-Run Simulation",
    modal_subtitle: "Signed SHA-256 cleanup manifest verified before any file operation.",
    modal_hash_label: "Plan SHA-256",
    modal_items_label: "Planned Targets",
    modal_total_label: "Expected Reclaim",
    modal_mode_label: "Execution Mode",
    modal_sub_verified: "verified entries",
    modal_sub_physical: "true physical bytes",
    modal_sub_reverified: "re-verified before delete",
    modal_checks_title: "Active Safety Guarantees",
    modal_check_reparse: "NTFS Junction & Symlink Escape Immunity",
    modal_check_blocklist: "Immutable OS / Source / .git / Lockfile Blocklist",
    modal_check_toctou: "TOCTOU File-ID & Modification Timestamp Lock",
    modal_cancel: "Cancel",
    modal_confirm_execute: "Confirm & Execute",

    exec_running: "Executing verified cleanup plan...",
    receipt_title: "Cleanup Receipt",
    receipt_succeeded: "Succeeded",
    receipt_failed: "Failed",
    receipt_delta: "Real Drive Free Delta",
    receipt_path: "Receipt File",
    dismiss_btn: "Dismiss",
};

pub static AR: Strings = Strings {
    app_subtitle: "منظف مخلفات البناء ونماذج الذكاء الاصطناعي",
    lang_toggle_label: "English",
    add_root_hint: "أضف مسار مجلد للفحص (مثال: D:\\Projects)...",
    add_root_btn: "إضافة",
    rescan_btn: "إعادة الفحص",
    scanning_badge: "جاري الفحص",
    reclaimed_session: "المسترد بالجلسة",

    kpi_reclaimable_safe: "قابل للاسترداد الآمن",
    kpi_total_physical: "إجمالي الحجم الفعلي",
    kpi_selected_clean: "محدد للتنظيف",
    kpi_shielded_active: "محمي / نشط",
    kpi_sub_items_scanned: "عنصر مفحوص",
    kpi_sub_ntfs_physical: "الحجم الفعلي NTFS",
    kpi_sub_selected: "محدد",
    kpi_sub_shielded: "مثبت / مقفل ومحمي",

    drive_space_title: "توقعات المساحة الحرة على القرص",
    drive_reclaim_proj: "المحدد للاسترداد",
    drive_free_now: "الحرة الآن",
    drive_free_after: "المتوقعة بعد التنظيف",

    scan_in_progress: "جاري فحص المجلدات للتحقق من المخلفات وكاش النماذج...",
    scan_dirs: "مجلدات",
    scan_matches: "مطابقات",
    scan_found: "المكتشف",
    scan_summary_done: "اكتمل الفحص",

    tab_all: "الكل القابل للاسترداد",
    tab_projects: "المشاريع القديمة",
    tab_ai_caches: "نماذج AI والكاش",
    tab_shielded: "مثبت / محمي نشط",

    filter_age_label: "العمر:",
    age_all: "الكل",
    biggest_wins_btn: "أكبر المكاسب",
    biggest_wins_tooltip:
        "عرض أكبر العناصر حجماً فعلياً مرتبة حسب نسبتها من إجمالي المساحة القابلة للاسترداد",
    biggest_wins_summary_prefix: "أكبر",
    biggest_wins_summary_suffix: "حسب الحجم الفعلي",
    biggest_wins_of_total: "من القابل للاسترداد",
    search_hint: "بحث بالمشروع أو البيئة أو النموذج أو المسار...",
    select_safe_stale: "تحديد الآمن القديم",
    clear_selection: "مسح التحديد",

    col_ecosystem: "البيئة",
    col_artifact: "المخلفات / المسار الأب",
    col_last_active: "آخر نشاط",
    col_reclaimable: "المسترد الفعلي",
    col_safety: "الأمان",
    empty_table: "لا توجد عناصر مطابقة للفلتر الحالي.",
    hardlink_dedup_pill: "مخصوم",
    ago_suffix: " يوم",
    today_label: "اليوم",

    badge_safe_stale: "آمن قديم",
    badge_review_first: "راجع أولاً",
    badge_pinned: "مثبت",
    badge_locked: "مقفل",

    inspector_title: "فاحص العنصر",
    inspector_empty: "اختر أي عنصر لعرض حسابات NTFS وإثبات الأمان وأمر إعادة البناء.",
    inspector_full_path: "المسار الكامل",
    inspector_why_safe: "لماذا هو آمن؟ إثبات التحقق",
    inspector_anchor_proof: "دليل المرساة",
    inspector_rule_id: "معرف القاعدة",
    inspector_last_active: "آخر نشاط",
    inspector_lock_detail: "تفاصيل القفل النشط",
    inspector_ntfs_title: "حسابات قرص NTFS",
    inspector_logical: "الحجم المنطقي",
    inspector_physical: "الفعلي على القرص",
    inspector_reclaimable: "المسترد الحقيقي",
    inspector_hardlinks: "روابط صلبة مشتركة",
    inspector_files: "عدد الملفات",
    inspector_rebuild_cmd: "أمر إعادة البناء",
    copy_btn: "نسخ",
    copied_btn: "تم النسخ",
    pin_keep_btn: "تثبيت / إبقاء",
    unpin_keep_btn: "إلغاء التثبيت",
    reparse_warning: "تم رصد نقطة إعادة توجيه — تم منع الحذف تلقائياً.",

    mode_recycle_bin: "سلة المحذوفات الآمنة",
    mode_fast_purge: "حذف متوازي سريع",
    selected_count_label: "محدد",
    dry_run_btn: "محاكاة جافة",
    reclaim_btn: "استرداد المساحة",

    modal_title: "محاكاة التنظيف الموقعة رقمياً",
    modal_subtitle: "خطة تنظيف موثقة ببصمة SHA-256 قبل تنفيذ أي عملية حذف.",
    modal_hash_label: "بصمة SHA-256 للخطة",
    modal_items_label: "الأهداف المخططة",
    modal_total_label: "الاسترداد المتوقع",
    modal_mode_label: "وضع التنفيذ",
    modal_sub_verified: "أهداف موثقة",
    modal_sub_physical: "بايتات فعلية حقيقية",
    modal_sub_reverified: "يعاد التحقق قبل الحذف",
    modal_checks_title: "ضمانات الأمان المفعلة",
    modal_check_reparse: "حماية كاملة ضد وصلات NTFS والروابط الرمزية",
    modal_check_blocklist: "قائمة حظر ثابتة للنظام والمصدر ومجلد .git",
    modal_check_toctou: "قفل TOCTOU بمعرف الملف ووقت التعديل",
    modal_cancel: "إلغاء",
    modal_confirm_execute: "تأكيد وتنفيذ",

    exec_running: "جاري تنفيذ خطة التنظيف الموثقة...",
    receipt_title: "إيصال التنظيف",
    receipt_succeeded: "نجح",
    receipt_failed: "فشل",
    receipt_delta: "الفرق الفعلي للمساحة الحرة",
    receipt_path: "ملف الإيصال",
    dismiss_btn: "إغلاق",
};

/// Returns the logical UTF-8 UI string for `egui 0.38` (`epaint` / `harfrust`),
/// which performs native Arabic contextual shaping and BiDi ordering directly.
///
/// The standalone pure-Rust [`shape_arabic_logical`] and [`shape_arabic_visual`]
/// helpers remain available for environments without HarfBuzz/HarfRust shaping
/// and for unit tests.
pub fn tr(_lang: Language, text: &str) -> String {
    text.to_string()
}

/// Splits a single line containing Arabic text into visually ordered
/// `(RunKind, String)` segments WITHOUT altering Arabic codepoints so
/// `epaint 0.38` / `harfrust 0.15` shapes each Arabic run natively RTL and
/// each embedded ASCII/digit/path run natively LTR (preventing digit and
/// technical-token reversal inside mixed Arabic labels).
pub fn split_visual_bidi_sections(line: &str) -> Vec<String> {
    if line.is_empty() || !contains_arabic(line) {
        return vec![line.to_string()];
    }

    let chars: Vec<char> = line.chars().collect();
    let mut runs: Vec<(RunKind, String)> = Vec::new();
    let mut i = 0usize;

    while i < chars.len() {
        let ch = chars[i];
        let starts_signed_num =
            matches!(ch, '+' | '-') && chars.get(i + 1).is_some_and(|c| c.is_ascii_digit());
        let starts_dot_token =
            ch == '.' && chars.get(i + 1).is_some_and(|c| c.is_ascii_alphanumeric());
        let starts_hash_num = ch == '#' && chars.get(i + 1).is_some_and(|c| c.is_ascii_digit());
        let starts_path_prefix = matches!(ch, '/' | '\\')
            && chars
                .get(i + 1)
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '\\');

        let kind = if is_arabic_char(ch) {
            RunKind::Rtl
        } else if ch.is_ascii_alphanumeric()
            || starts_signed_num
            || starts_dot_token
            || starts_hash_num
            || starts_path_prefix
        {
            RunKind::Ltr
        } else {
            RunKind::Neutral
        };

        let mut buf = String::new();
        buf.push(ch);
        i += 1;

        match kind {
            RunKind::Rtl => {
                while i < chars.len() {
                    let c = chars[i];
                    if is_arabic_char(c) || is_arabic_diacritic(c) {
                        buf.push(c);
                        i += 1;
                    } else if c == ' ' {
                        // Absorb spaces between consecutive Arabic words so harfrust
                        // shapes the whole Arabic phrase smoothly as one RTL run.
                        let mut k = i;
                        while k < chars.len() && chars[k] == ' ' {
                            k += 1;
                        }
                        if k < chars.len() && is_arabic_char(chars[k]) {
                            while i < k {
                                buf.push(chars[i]);
                                i += 1;
                            }
                        } else {
                            break;
                        }
                    } else {
                        break;
                    }
                }
            }
            RunKind::Ltr => {
                while i < chars.len() {
                    let next = chars[i];
                    if is_ltr_token_char(next) {
                        if matches!(next, '.' | ':' | '-') {
                            let after = chars.get(i + 1).copied();
                            let continues = after.is_some_and(|a| {
                                a.is_ascii_alphanumeric() || matches!(a, '\\' | '/' | '_' | '.')
                            });
                            let is_drive_colon = next == ':'
                                && buf.len() == 1
                                && buf.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                                && after.is_none_or(|a| {
                                    matches!(a, '\\' | '/' | ')' | ']') || a.is_whitespace()
                                });
                            if !continues && !is_drive_colon {
                                break;
                            }
                        } else if next == '/' {
                            let after = chars.get(i + 1).copied();
                            let continues = after.is_some_and(|a| {
                                a.is_ascii_alphanumeric()
                                    || matches!(a, '\\' | '/' | '_' | '.' | '-')
                            });
                            let trailing_slash =
                                after.is_none_or(|a| a.is_whitespace() || matches!(a, ')' | ']'));
                            if !continues && !trailing_slash {
                                break;
                            }
                        } else if next == '\\' {
                            let after = chars.get(i + 1).copied();
                            let keep = after.is_none_or(|a| {
                                a.is_ascii_alphanumeric()
                                    || matches!(a, '\\' | '/' | '_' | '.' | ')' | ']')
                                    || a.is_whitespace()
                            });
                            if !keep {
                                break;
                            }
                        }
                        buf.push(next);
                        i += 1;
                    } else if next == ' ' || next == '\u{2022}' {
                        // Keep multi-word LTR phrases like "77.04 GiB" or "32 dirs • 18 ms"
                        // inside a single LTR section when no Arabic intervenes.
                        let mut k = i;
                        while k < chars.len() && (chars[k] == ' ' || chars[k] == '\u{2022}') {
                            k += 1;
                        }
                        let next_starts_ltr = k < chars.len()
                            && (chars[k].is_ascii_alphanumeric()
                                || (matches!(chars[k], '+' | '-')
                                    && chars.get(k + 1).is_some_and(|c| c.is_ascii_digit()))
                                || (chars[k] == '.'
                                    && chars
                                        .get(k + 1)
                                        .is_some_and(|c| c.is_ascii_alphanumeric())));
                        if next_starts_ltr {
                            while i < k {
                                buf.push(chars[i]);
                                i += 1;
                            }
                        } else {
                            break;
                        }
                    } else {
                        break;
                    }
                }
            }
            RunKind::Neutral => {
                while i < chars.len() {
                    let c = chars[i];
                    let next_signed = matches!(c, '+' | '-')
                        && chars.get(i + 1).is_some_and(|n| n.is_ascii_digit());
                    let next_dot =
                        c == '.' && chars.get(i + 1).is_some_and(|n| n.is_ascii_alphanumeric());
                    let next_hash =
                        c == '#' && chars.get(i + 1).is_some_and(|n| n.is_ascii_digit());
                    let next_path = matches!(c, '/' | '\\')
                        && chars
                            .get(i + 1)
                            .is_some_and(|n| n.is_ascii_alphanumeric() || *n == '\\');
                    if is_arabic_char(c)
                        || c.is_ascii_alphanumeric()
                        || next_signed
                        || next_dot
                        || next_hash
                        || next_path
                    {
                        break;
                    }
                    buf.push(c);
                    i += 1;
                }
            }
        }
        runs.push((kind, buf));
    }

    runs.into_iter()
        .rev()
        .map(|(kind, text)| match kind {
            RunKind::Rtl | RunKind::Ltr => text,
            RunKind::Neutral => text.chars().rev().map(mirror_bracket).collect(),
        })
        .collect()
}

/// Builds an [`egui::text::LayoutJob`] that isolates Arabic RTL runs from
/// embedded ASCII/numeric LTR runs as independent, **unmerged** sections so
/// `harfrust` shapes Arabic natively RTL without reversing numbers or
/// technical tokens.
///
/// NOTE: pushes directly to `job.sections` rather than calling
/// `LayoutJob::append`, because `epaint 0.38`'s `append` silently merges
/// adjacent sections that share the same `TextFormat` and `leading_space == 0.0`.
pub fn bidi_layout_job(
    text: &str,
    font_id: egui::FontId,
    color: egui::Color32,
) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::default();
    let fmt = egui::TextFormat {
        font_id,
        color,
        ..Default::default()
    };
    if !contains_arabic(text) {
        push_unmerged_section(&mut job, text, fmt);
        return job;
    }
    let mut first_line = true;
    for line in text.split('\n') {
        if !first_line {
            push_unmerged_section(&mut job, "\n", fmt.clone());
        }
        first_line = false;
        for section in split_visual_bidi_sections(line) {
            if !section.is_empty() {
                push_unmerged_section(&mut job, &section, fmt.clone());
            }
        }
    }
    job
}

fn push_unmerged_section(job: &mut egui::text::LayoutJob, text: &str, format: egui::TextFormat) {
    let start = job.text.len();
    job.text.push_str(text);
    let range = egui::text::ByteIndex(start)..egui::text::ByteIndex(job.text.len());
    job.sections
        .push(egui::text::LayoutSection::new(range, format));
}

#[allow(dead_code)]
#[derive(Clone, Copy)]
struct Forms {
    isolated: char,
    final_form: char,
    initial: Option<char>,
    medial: Option<char>,
}

/// Maps base Arabic letters (`U+0621..U+064A`) to Unicode Presentation Forms-B.
#[allow(dead_code)]
fn arabic_forms(ch: char) -> Option<Forms> {
    let f = match ch {
        '\u{0621}' => Forms {
            isolated: '\u{FE80}',
            final_form: '\u{FE80}',
            initial: None,
            medial: None,
        }, // ء
        '\u{0622}' => Forms {
            isolated: '\u{FE81}',
            final_form: '\u{FE82}',
            initial: None,
            medial: None,
        }, // آ
        '\u{0623}' => Forms {
            isolated: '\u{FE83}',
            final_form: '\u{FE84}',
            initial: None,
            medial: None,
        }, // أ
        '\u{0624}' => Forms {
            isolated: '\u{FE85}',
            final_form: '\u{FE86}',
            initial: None,
            medial: None,
        }, // ؤ
        '\u{0625}' => Forms {
            isolated: '\u{FE87}',
            final_form: '\u{FE88}',
            initial: None,
            medial: None,
        }, // إ
        '\u{0626}' => Forms {
            isolated: '\u{FE89}',
            final_form: '\u{FE8A}',
            initial: Some('\u{FE8B}'),
            medial: Some('\u{FE8C}'),
        }, // ئ
        '\u{0627}' => Forms {
            isolated: '\u{FE8D}',
            final_form: '\u{FE8E}',
            initial: None,
            medial: None,
        }, // ا
        '\u{0628}' => Forms {
            isolated: '\u{FE8F}',
            final_form: '\u{FE90}',
            initial: Some('\u{FE91}'),
            medial: Some('\u{FE92}'),
        }, // ب
        '\u{0629}' => Forms {
            isolated: '\u{FE93}',
            final_form: '\u{FE94}',
            initial: None,
            medial: None,
        }, // ة
        '\u{062A}' => Forms {
            isolated: '\u{FE95}',
            final_form: '\u{FE96}',
            initial: Some('\u{FE97}'),
            medial: Some('\u{FE98}'),
        }, // ت
        '\u{062B}' => Forms {
            isolated: '\u{FE99}',
            final_form: '\u{FE9A}',
            initial: Some('\u{FE9B}'),
            medial: Some('\u{FE9C}'),
        }, // ث
        '\u{062C}' => Forms {
            isolated: '\u{FE9D}',
            final_form: '\u{FE9E}',
            initial: Some('\u{FE9F}'),
            medial: Some('\u{FEA0}'),
        }, // ج
        '\u{062D}' => Forms {
            isolated: '\u{FEA1}',
            final_form: '\u{FEA2}',
            initial: Some('\u{FEA3}'),
            medial: Some('\u{FEA4}'),
        }, // ح
        '\u{062E}' => Forms {
            isolated: '\u{FEA5}',
            final_form: '\u{FEA6}',
            initial: Some('\u{FEA7}'),
            medial: Some('\u{FEA8}'),
        }, // خ
        '\u{062F}' => Forms {
            isolated: '\u{FEA9}',
            final_form: '\u{FEAA}',
            initial: None,
            medial: None,
        }, // د
        '\u{0630}' => Forms {
            isolated: '\u{FEAB}',
            final_form: '\u{FEAC}',
            initial: None,
            medial: None,
        }, // ذ
        '\u{0631}' => Forms {
            isolated: '\u{FEAD}',
            final_form: '\u{FEAE}',
            initial: None,
            medial: None,
        }, // ر
        '\u{0632}' => Forms {
            isolated: '\u{FEAF}',
            final_form: '\u{FEB0}',
            initial: None,
            medial: None,
        }, // ز
        '\u{0633}' => Forms {
            isolated: '\u{FEB1}',
            final_form: '\u{FEB2}',
            initial: Some('\u{FEB3}'),
            medial: Some('\u{FEB4}'),
        }, // س
        '\u{0634}' => Forms {
            isolated: '\u{FEB5}',
            final_form: '\u{FEB6}',
            initial: Some('\u{FEB7}'),
            medial: Some('\u{FEB8}'),
        }, // ش
        '\u{0635}' => Forms {
            isolated: '\u{FEB9}',
            final_form: '\u{FEBA}',
            initial: Some('\u{FEBB}'),
            medial: Some('\u{FEBC}'),
        }, // ص
        '\u{0636}' => Forms {
            isolated: '\u{FEBD}',
            final_form: '\u{FEBE}',
            initial: Some('\u{FEBF}'),
            medial: Some('\u{FEC0}'),
        }, // ض
        '\u{0637}' => Forms {
            isolated: '\u{FEC1}',
            final_form: '\u{FEC2}',
            initial: Some('\u{FEC3}'),
            medial: Some('\u{FEC4}'),
        }, // ط
        '\u{0638}' => Forms {
            isolated: '\u{FEC5}',
            final_form: '\u{FEC6}',
            initial: Some('\u{FEC7}'),
            medial: Some('\u{FEC8}'),
        }, // ظ
        '\u{0639}' => Forms {
            isolated: '\u{FEC9}',
            final_form: '\u{FECA}',
            initial: Some('\u{FECB}'),
            medial: Some('\u{FECC}'),
        }, // ع
        '\u{063A}' => Forms {
            isolated: '\u{FECD}',
            final_form: '\u{FECE}',
            initial: Some('\u{FECF}'),
            medial: Some('\u{FED0}'),
        }, // غ
        '\u{0641}' => Forms {
            isolated: '\u{FED1}',
            final_form: '\u{FED2}',
            initial: Some('\u{FED3}'),
            medial: Some('\u{FED4}'),
        }, // ف
        '\u{0642}' => Forms {
            isolated: '\u{FED5}',
            final_form: '\u{FED6}',
            initial: Some('\u{FED7}'),
            medial: Some('\u{FED8}'),
        }, // ق
        '\u{0643}' => Forms {
            isolated: '\u{FED9}',
            final_form: '\u{FEDA}',
            initial: Some('\u{FEDB}'),
            medial: Some('\u{FEDC}'),
        }, // ك
        '\u{0644}' => Forms {
            isolated: '\u{FEDD}',
            final_form: '\u{FEDE}',
            initial: Some('\u{FEDF}'),
            medial: Some('\u{FEE0}'),
        }, // ل
        '\u{0645}' => Forms {
            isolated: '\u{FEE1}',
            final_form: '\u{FEE2}',
            initial: Some('\u{FEE3}'),
            medial: Some('\u{FEE4}'),
        }, // م
        '\u{0646}' => Forms {
            isolated: '\u{FEE5}',
            final_form: '\u{FEE6}',
            initial: Some('\u{FEE7}'),
            medial: Some('\u{FEE8}'),
        }, // ن
        '\u{0647}' => Forms {
            isolated: '\u{FEE9}',
            final_form: '\u{FEEA}',
            initial: Some('\u{FEEB}'),
            medial: Some('\u{FEEC}'),
        }, // ه
        '\u{0648}' => Forms {
            isolated: '\u{FEED}',
            final_form: '\u{FEEE}',
            initial: None,
            medial: None,
        }, // و
        '\u{0649}' => Forms {
            isolated: '\u{FEEF}',
            final_form: '\u{FEF0}',
            initial: None,
            medial: None,
        }, // ى
        '\u{064A}' => Forms {
            isolated: '\u{FEF1}',
            final_form: '\u{FEF2}',
            initial: Some('\u{FEF3}'),
            medial: Some('\u{FEF4}'),
        }, // ي
        _ => return None,
    };
    Some(f)
}

#[allow(dead_code)]
fn is_arabic_diacritic(ch: char) -> bool {
    matches!(ch, '\u{064B}'..='\u{065F}' | '\u{0670}')
}

#[allow(dead_code)]
fn is_arabic_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{0600}'..='\u{06FF}'
            | '\u{0750}'..='\u{077F}'
            | '\u{08A0}'..='\u{08FF}'
            | '\u{FB50}'..='\u{FDFF}'
            | '\u{FE70}'..='\u{FEFF}'
    )
}

#[allow(dead_code)]
fn can_connect_next(ch: char) -> bool {
    arabic_forms(ch).is_some_and(|f| f.initial.is_some())
}

#[allow(dead_code)]
fn can_connect_prev(ch: char) -> bool {
    arabic_forms(ch).is_some()
}

#[allow(dead_code)]
fn lam_alef_ligature(alef: char, prev_connects: bool) -> Option<char> {
    match alef {
        '\u{0622}' => Some(if prev_connects {
            '\u{FEF6}'
        } else {
            '\u{FEF5}'
        }), // لآ
        '\u{0623}' => Some(if prev_connects {
            '\u{FEF8}'
        } else {
            '\u{FEF7}'
        }), // لأ
        '\u{0625}' => Some(if prev_connects {
            '\u{FEFA}'
        } else {
            '\u{FEF9}'
        }), // لإ
        '\u{0627}' => Some(if prev_connects {
            '\u{FEFC}'
        } else {
            '\u{FEFB}'
        }), // لا
        _ => None,
    }
}

#[allow(dead_code)]
fn mirror_bracket(ch: char) -> char {
    match ch {
        '(' => ')',
        ')' => '(',
        '[' => ']',
        ']' => '[',
        '{' => '}',
        '}' => '{',
        '<' => '>',
        '>' => '<',
        _ => ch,
    }
}

/// Applies contextual Arabic shaping (Presentation Forms-B + Lam-Alef ligatures)
/// without reversing direction. Useful for testing and pre-BiDi inspection.
#[allow(dead_code)]
pub fn shape_arabic_logical(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len() + 8);

    // Track last non-diacritic character index so diacritics don't break joining.
    let find_prev_letter = |idx: usize| -> Option<char> {
        let mut j = idx;
        while j > 0 {
            j -= 1;
            let c = chars[j];
            if is_arabic_diacritic(c) {
                continue;
            }
            return Some(c);
        }
        None
    };
    let find_next_letter = |idx: usize| -> Option<(usize, char)> {
        let mut j = idx + 1;
        while j < chars.len() {
            let c = chars[j];
            if is_arabic_diacritic(c) {
                j += 1;
                continue;
            }
            return Some((j, c));
        }
        None
    };

    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\u{0640}' {
            // Tatweel stays as-is
            out.push(ch);
            i += 1;
            continue;
        }
        if let Some(forms) = arabic_forms(ch) {
            let prev_connects = find_prev_letter(i).is_some_and(can_connect_next);

            // Mandatory Lam-Alef ligatures
            if ch == '\u{0644}' {
                if let Some((next_idx, next_ch)) = find_next_letter(i) {
                    if let Some(lig) = lam_alef_ligature(next_ch, prev_connects) {
                        out.push(lig);
                        i = next_idx + 1;
                        continue;
                    }
                }
            }

            let next_connects = find_next_letter(i).is_some_and(|(_, nc)| can_connect_prev(nc));
            let shaped = match (prev_connects, next_connects) {
                (true, true) => forms.medial.unwrap_or(forms.final_form),
                (true, false) => forms.final_form,
                (false, true) => forms.initial.unwrap_or(forms.isolated),
                (false, false) => forms.isolated,
            };
            out.push(shaped);
        } else {
            out.push(ch);
        }
        i += 1;
    }

    out
}

/// Checks whether a string contains any Arabic script characters.
#[allow(dead_code)]
pub fn contains_arabic(s: &str) -> bool {
    s.chars().any(is_arabic_char)
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunKind {
    Rtl,
    Ltr,
    Neutral,
}

#[allow(dead_code)]
fn is_ltr_token_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric()
        || matches!(
            ch,
            '_' | '-' | '.' | '/' | '\\' | ':' | '+' | '@' | '#' | '%' | '~'
        )
}

/// Shapes Arabic text and reorders RTL/LTR runs into visual order for `egui`.
///
/// Embedded LTR technical tokens (`SHA-256`, `GiB`, `D:\Projects`, `target/`,
/// `v1.0.0`, `AI`, numbers) stay in strict left-to-right reading order inside
/// right-to-left Arabic sentences.
#[allow(dead_code)]
pub fn shape_arabic_visual(input: &str) -> String {
    if input.is_empty() || !contains_arabic(input) {
        return input.to_string();
    }

    // Handle multi-line strings line by line so line breaks never scramble paragraphs.
    input
        .split('\n')
        .map(shape_single_line_visual)
        .collect::<Vec<_>>()
        .join("\n")
}

#[allow(dead_code)]
fn shape_single_line_visual(line: &str) -> String {
    if line.is_empty() || !contains_arabic(line) {
        return line.to_string();
    }

    let shaped = shape_arabic_logical(line);
    let chars: Vec<char> = shaped.chars().collect();

    // Segment into typed runs: Rtl (Arabic + Presentation Forms), Ltr (ASCII/technical tokens), Neutral (spaces/punct).
    let mut runs: Vec<(RunKind, String)> = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        let kind = if is_arabic_char(ch) {
            RunKind::Rtl
        } else if ch.is_ascii_alphanumeric() {
            RunKind::Ltr
        } else {
            RunKind::Neutral
        };

        let mut buf = String::new();
        buf.push(ch);
        i += 1;

        match kind {
            RunKind::Rtl => {
                while i < chars.len() && (is_arabic_char(chars[i]) || is_arabic_diacritic(chars[i]))
                {
                    buf.push(chars[i]);
                    i += 1;
                }
            }
            RunKind::Ltr => {
                while i < chars.len() {
                    let next = chars[i];
                    if is_ltr_token_char(next) {
                        // Do not swallow trailing sentence punctuation like `.` or `:` followed by space/EOL/Arabic.
                        if matches!(next, '.' | ':' | '-' | '/') {
                            let after = chars.get(i + 1).copied();
                            let continues_ltr = after.is_some_and(|a| {
                                a.is_ascii_alphanumeric() || matches!(a, '\\' | '/' | '_' | '.')
                            });
                            let is_drive_colon = next == ':'
                                && buf.len() == 1
                                && buf.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                                && after.is_none_or(|a| {
                                    matches!(a, '\\' | '/' | ')' | ']') || a.is_whitespace()
                                });
                            let trailing_slash = next == '/'
                                && after
                                    .is_none_or(|a| a.is_whitespace() || matches!(a, ')' | ']'));
                            if !continues_ltr && !is_drive_colon && !trailing_slash {
                                break;
                            }
                        }
                        buf.push(next);
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            RunKind::Neutral => {
                while i < chars.len()
                    && !is_arabic_char(chars[i])
                    && !chars[i].is_ascii_alphanumeric()
                {
                    buf.push(chars[i]);
                    i += 1;
                }
            }
        }
        runs.push((kind, buf));
    }

    // Reverse run order for RTL base direction; inside RTL runs reverse char order;
    // mirror directional brackets inside Neutral runs; preserve LTR runs verbatim.
    let mut out = String::with_capacity(shaped.len());
    for (kind, text) in runs.into_iter().rev() {
        match kind {
            RunKind::Rtl => {
                for c in text.chars().rev() {
                    out.push(c);
                }
            }
            RunKind::Ltr => {
                out.push_str(&text);
            }
            RunKind::Neutral => {
                for c in text.chars().rev() {
                    out.push(mirror_bracket(c));
                }
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_empty_and_english_strings() {
        assert_eq!(shape_arabic_visual(""), "");
        assert_eq!(shape_arabic_logical(""), "");
        assert_eq!(shape_arabic_visual("BuildReap v1.0.0"), "BuildReap v1.0.0");
    }

    #[test]
    fn shapes_connected_presentation_forms_b() {
        // "مرحبا" should map to connected Presentation Forms-B glyphs (U+FE70..U+FEFC)
        let shaped = shape_arabic_logical("مرحبا");
        assert!(shaped
            .chars()
            .all(|c| ('\u{FE70}'..='\u{FEFC}').contains(&c)));
        // Initial meem = U+FEE3, Final ra = U+FEAE, Isolated haa = U+FEA3, Initial baa = U+FE91, Final alef = U+FE8E
        let chars: Vec<char> = shaped.chars().collect();
        assert_eq!(chars[0], '\u{FEE3}'); // مـ
        assert_eq!(chars[1], '\u{FEAE}'); // ـر
        assert_eq!(chars[2], '\u{FEA3}'); // حـ
        assert_eq!(chars[3], '\u{FE92}'); // ـبـ
        assert_eq!(chars[4], '\u{FE8E}'); // ـا
    }

    #[test]
    fn shapes_mandatory_lam_alef_ligatures() {
        assert_eq!(shape_arabic_logical("لا"), "\u{FEFB}");
        assert_eq!(shape_arabic_logical("لأ"), "\u{FEF7}");
        assert_eq!(shape_arabic_logical("لإ"), "\u{FEF9}");
        assert_eq!(shape_arabic_logical("لآ"), "\u{FEF5}");
        // Connected preceding letter (e.g. "بلا") -> connected Lam-Alef final form U+FEFC
        let bala = shape_arabic_logical("بلا");
        assert_eq!(bala.chars().nth(1), Some('\u{FEFC}'));
    }

    #[test]
    fn preserves_embedded_ltr_tokens_in_visual_bidi() {
        let mixed = "بصمة SHA-256 للخطة";
        let visual = shape_arabic_visual(mixed);
        assert!(visual.contains("SHA-256"));
        assert!(!visual.contains("652-AHS"));

        let path_mixed = "أضف مسار (مثال: D:\\Projects)";
        let path_visual = shape_arabic_visual(path_mixed);
        assert!(path_visual.contains("D:\\Projects"));
    }

    #[test]
    fn shapes_all_arabic_table_strings_without_panic() {
        for sample in [
            AR.app_subtitle,
            AR.kpi_reclaimable_safe,
            AR.tab_ai_caches,
            AR.modal_title,
            AR.modal_subtitle,
            AR.modal_check_blocklist,
            AR.modal_check_toctou,
            AR.add_root_hint,
        ] {
            let v = shape_arabic_visual(sample);
            assert!(!v.is_empty());
        }
    }

    #[test]
    fn bidi_sections_keep_numbers_and_ltr_tokens_intact() {
        assert_eq!(
            split_visual_bidi_sections("English only 123"),
            vec!["English only 123"]
        );

        let age = split_visual_bidi_sections("68 يوم");
        assert!(age.iter().any(|s| s == "68"), "got {age:?}");
        assert!(age.iter().any(|s| s == "يوم"), "got {age:?}");

        let free = split_visual_bidi_sections("المتوقعة بعد التنظيف: 77.04 GiB");
        assert!(free.iter().any(|s| s == "77.04 GiB"), "got {free:?}");
        assert_eq!(free.first().map(String::as_str), Some("77.04 GiB"));

        let tab = split_visual_bidi_sections("الكل القابل للاسترداد (13)");
        assert!(tab.iter().any(|s| s == "13"), "got {tab:?}");

        let ntfs = split_visual_bidi_sections("حسابات قرص NTFS");
        assert!(ntfs.iter().any(|s| s == "NTFS"), "got {ntfs:?}");

        let scan = split_visual_bidi_sections("اكتمل الفحص: 32 dirs \u{2022} 18 ms");
        assert!(
            scan.iter().any(|s| s == "32 dirs \u{2022} 18 ms"),
            "got {scan:?}"
        );

        let hint = split_visual_bidi_sections("أضف مسار مجلد للفحص (مثال: D:\\Projects)...");
        assert!(hint.iter().any(|s| s == "D:\\Projects"), "got {hint:?}");

        let reclaim = split_visual_bidi_sections("+88.25 MiB المحدد للاسترداد");
        assert!(reclaim.iter().any(|s| s == "+88.25 MiB"), "got {reclaim:?}");

        let drive = split_visual_bidi_sections("توقعات المساحة الحرة على القرص  (C:\\)");
        assert!(drive.iter().any(|s| s == "C:\\"), "got {drive:?}");

        let git = split_visual_bidi_sections("قائمة حظر ثابتة للنظام والمصدر ومجلد .git");
        assert!(git.iter().any(|s| s == ".git"), "got {git:?}");

        let modal_check = split_visual_bidi_sections("حماية كاملة ضد وصلات NTFS والروابط الرمزية");
        assert!(
            modal_check.iter().any(|s| s == "NTFS"),
            "got {modal_check:?}"
        );
    }

    #[test]
    fn bidi_layout_job_keeps_sections_unmerged() {
        let font = egui::FontId::proportional(12.0);
        let color = egui::Color32::WHITE;

        let age_job = bidi_layout_job("68 يوم", font.clone(), color);
        assert_eq!(age_job.sections.len(), 3, "expected [يوم, ' ', 68]");
        let age_slices: Vec<&str> = age_job
            .sections
            .iter()
            .map(|s| &age_job.text[s.byte_range.start.0..s.byte_range.end.0])
            .collect();
        assert_eq!(age_slices, vec!["يوم", " ", "68"]);

        let ntfs_job = bidi_layout_job("حسابات قرص NTFS", font, color);
        assert_eq!(
            ntfs_job.sections.len(),
            3,
            "expected [NTFS, ' ', حسابات قرص]"
        );
        let ntfs_slices: Vec<&str> = ntfs_job
            .sections
            .iter()
            .map(|s| &ntfs_job.text[s.byte_range.start.0..s.byte_range.end.0])
            .collect();
        assert_eq!(ntfs_slices, vec!["NTFS", " ", "حسابات قرص"]);
    }

    #[test]
    fn bidi_preserves_windows_drive_labels_in_arabic_rtl() {
        let font = egui::FontId::proportional(12.0);
        let color = egui::Color32::WHITE;

        for drive in ["C:\\", "D:\\", "E:\\", "C:"] {
            let input = format!("توقعات المساحة الحرة على القرص ({drive})");
            let sections = split_visual_bidi_sections(&input);
            assert!(
                sections.iter().any(|s| s == drive),
                "expected intact LTR section {drive:?} in {sections:?}"
            );

            let joined: String = sections.concat();
            let expected_wrapped = format!("({drive})");
            assert!(
                joined.contains(&expected_wrapped),
                "expected {expected_wrapped:?} in joined visual text {joined:?}"
            );
            assert!(
                !joined.contains(":\\C") && !joined.contains("(:\\C)") && !joined.contains("(:C)"),
                "drive punctuation flipped in {joined:?}"
            );

            let job = bidi_layout_job(&input, font.clone(), color);
            let job_slices: Vec<&str> = job
                .sections
                .iter()
                .map(|s| &job.text[s.byte_range.start.0..s.byte_range.end.0])
                .collect();
            assert!(
                job_slices.contains(&drive),
                "expected isolated LayoutSection {drive:?} in {job_slices:?}"
            );
            assert!(
                job.text.contains(&expected_wrapped),
                "expected {expected_wrapped:?} in LayoutJob text {:?}",
                job.text
            );

            let visual = shape_arabic_visual(&input);
            assert!(
                visual.contains(&expected_wrapped),
                "expected {expected_wrapped:?} in shape_arabic_visual output {visual:?}"
            );
            assert!(
                !visual.contains(":\\C") && !visual.contains("(:\\C)") && !visual.contains("(:C)"),
                "drive punctuation flipped in fallback shaper output {visual:?}"
            );
        }

        // Verify rank badges (#1) and Biggest Wins summary stay properly ordered in Arabic.
        let summary = split_visual_bidi_sections(
            "أكبر 10 حسب الحجم الفعلي • 88.25 MiB (100.0% من القابل للاسترداد)",
        );
        assert!(summary.iter().any(|s| s == "10"), "got {summary:?}");
        assert!(summary.iter().any(|s| s == "88.25 MiB"), "got {summary:?}");
        assert!(summary.iter().any(|s| s == "100.0%"), "got {summary:?}");

        let rank = split_visual_bidi_sections("العنصر #1 للتنظيف");
        assert!(rank.iter().any(|s| s == "#1"), "got {rank:?}");
    }
}
