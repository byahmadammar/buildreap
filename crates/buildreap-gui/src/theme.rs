use egui::{
    Color32, Context, CornerRadius, FontData, FontDefinitions, FontFamily, Margin, Stroke,
    TextStyle, Theme, ThemePreference, Visuals,
};
use std::path::PathBuf;
use std::sync::Arc;

/// User-selectable Aegis Native Windows 11 Fluent Light or Graphite Dark theme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemeMode {
    #[default]
    Light,
    Dark,
}

impl ThemeMode {
    pub fn is_dark(self) -> bool {
        self == ThemeMode::Dark
    }

    pub fn toggle(self) -> Self {
        match self {
            ThemeMode::Light => ThemeMode::Dark,
            ThemeMode::Dark => ThemeMode::Light,
        }
    }
}

/// Calm, precision-engineering Aegis Native palette tokens (WCAG AA/AAA verified,
/// zero neon rainbow pills or dark-navy glow).
#[derive(Debug, Clone, Copy)]
pub struct ThemePalette {
    pub dark_mode: bool,
    pub canvas: Color32,
    pub surface: Color32,
    pub recessed: Color32,
    pub elevated: Color32,
    pub row_alt: Color32,
    pub hover: Color32,
    pub selected_row: Color32,
    pub hairline: Color32,
    pub border_strong: Color32,

    pub ink_primary: Color32,
    pub ink_secondary: Color32,
    pub ink_muted: Color32,

    pub accent: Color32,
    pub accent_fill: Color32,
    pub accent_on_fill: Color32,
    pub accent_soft: Color32,

    pub safe: Color32,
    pub safe_soft: Color32,
    pub warn: Color32,
    pub warn_soft: Color32,
    pub danger: Color32,
    pub danger_soft: Color32,

    pub tag_fg: Color32,
    pub tag_bg: Color32,
    pub tag_border: Color32,

    pub track_bg: Color32,
    pub used_bar: Color32,
    pub backdrop: Color32,
}

impl ThemePalette {
    /// Windows 11 Fluent Precision Light palette (`#F6F8FB` / `#FFFFFF` / `#0067C0`).
    pub const LIGHT: Self = Self {
        dark_mode: false,
        canvas: Color32::from_rgb(0xF6, 0xF8, 0xFB), // #F6F8FB
        surface: Color32::from_rgb(0xFF, 0xFF, 0xFF), // #FFFFFF
        recessed: Color32::from_rgb(0xEE, 0xF2, 0xF7), // #EEF2F7
        elevated: Color32::from_rgb(0xFF, 0xFF, 0xFF), // #FFFFFF
        row_alt: Color32::from_rgb(0xF9, 0xFA, 0xFC), // #F9FAFC
        hover: Color32::from_rgb(0xE6, 0xEC, 0xF4),  // #E6ECF4
        selected_row: Color32::from_rgb(0xEA, 0xF2, 0xFC), // #EAF2FC
        hairline: Color32::from_rgb(0xDC, 0xE3, 0xEC), // #DCE3EC
        border_strong: Color32::from_rgb(0xC3, 0xCE, 0xDC), // #C3CEDC

        ink_primary: Color32::from_rgb(0x0B, 0x12, 0x20), // #0B1220 (18.8:1 on #FFFFFF)
        ink_secondary: Color32::from_rgb(0x47, 0x55, 0x69), // #475569 (7.58:1 on #FFFFFF)
        ink_muted: Color32::from_rgb(0x5B, 0x6B, 0x7F),   // #5B6B7F (5.54:1 on #FFFFFF)

        accent: Color32::from_rgb(0x00, 0x67, 0xC0), // #0067C0 (5.66:1 on #FFFFFF)
        accent_fill: Color32::from_rgb(0x00, 0x67, 0xC0), // #0067C0
        accent_on_fill: Color32::from_rgb(0xFF, 0xFF, 0xFF), // #FFFFFF (5.66:1 on #0067C0)
        accent_soft: Color32::from_rgb(0xE6, 0xF0, 0xFA), // #E6F0FA

        safe: Color32::from_rgb(0x10, 0x7C, 0x41), // #107C41 (5.29:1 on #FFFFFF)
        safe_soft: Color32::from_rgb(0xEA, 0xF5, 0xEE), // #EAF5EE
        warn: Color32::from_rgb(0x9A, 0x67, 0x00), // #9A6700 (4.87:1 on #FFFFFF)
        warn_soft: Color32::from_rgb(0xFD, 0xF6, 0xE7), // #FDF6E7
        danger: Color32::from_rgb(0xC4, 0x2B, 0x1C), // #C42B1C (5.64:1 on #FFFFFF)
        danger_soft: Color32::from_rgb(0xFC, 0xEC, 0xEB), // #FCECEB

        tag_fg: Color32::from_rgb(0x33, 0x41, 0x55), // #334155 (10.3:1)
        tag_bg: Color32::from_rgb(0xF1, 0xF5, 0xF9), // #F1F5F9
        tag_border: Color32::from_rgb(0xDC, 0xE3, 0xEC), // #DCE3EC

        track_bg: Color32::from_rgb(0xE2, 0xE8, 0xF0), // #E2E8F0
        used_bar: Color32::from_rgb(0x94, 0xA3, 0xB8), // #94A3B8
        backdrop: Color32::from_rgba_premultiplied(0x05, 0x08, 0x0E, 0x70),
    };

    /// Aegis Neutral Graphite Dark palette (`#111318` / `#181B22` / `#3B82F6`).
    pub const DARK: Self = Self {
        dark_mode: true,
        canvas: Color32::from_rgb(0x11, 0x13, 0x18), // #111318
        surface: Color32::from_rgb(0x18, 0x1B, 0x22), // #181B22
        recessed: Color32::from_rgb(0x13, 0x16, 0x1C), // #13161C
        elevated: Color32::from_rgb(0x20, 0x24, 0x2E), // #20242E
        row_alt: Color32::from_rgb(0x1B, 0x1F, 0x27), // #1B1F27
        hover: Color32::from_rgb(0x26, 0x2B, 0x37),  // #262B37
        selected_row: Color32::from_rgb(0x1C, 0x26, 0x36), // #1C2636
        hairline: Color32::from_rgb(0x2A, 0x30, 0x3C), // #2A303C
        border_strong: Color32::from_rgb(0x3A, 0x42, 0x52), // #3A4252

        ink_primary: Color32::from_rgb(0xF1, 0xF5, 0xF9), // #F1F5F9 (15.8:1 on #181B22)
        ink_secondary: Color32::from_rgb(0x94, 0xA3, 0xB8), // #94A3B8 (6.78:1 on #181B22)
        ink_muted: Color32::from_rgb(0x7E, 0x8D, 0xA1),   // #7E8DA1 (5.08:1 on #181B22)

        accent: Color32::from_rgb(0x3B, 0x82, 0xF6), // #3B82F6 (4.79:1 on #181B22)
        accent_fill: Color32::from_rgb(0x25, 0x63, 0xEB), // #2563EB (5.17:1 with #FFFFFF)
        accent_on_fill: Color32::from_rgb(0xFF, 0xFF, 0xFF), // #FFFFFF
        accent_soft: Color32::from_rgb(0x1A, 0x25, 0x3A), // #1A253A

        safe: Color32::from_rgb(0x34, 0xD3, 0x99), // #34D399 (9.52:1 on #181B22)
        safe_soft: Color32::from_rgb(0x14, 0x29, 0x22), // #142922
        warn: Color32::from_rgb(0xFB, 0xBF, 0x24), // #FBBF24 (10.6:1 on #181B22)
        warn_soft: Color32::from_rgb(0x2B, 0x23, 0x13), // #2B2313
        danger: Color32::from_rgb(0xF8, 0x71, 0x71), // #F87171 (6.01:1 on #181B22)
        danger_soft: Color32::from_rgb(0x2D, 0x19, 0x1B), // #2D191B

        tag_fg: Color32::from_rgb(0xCB, 0xD5, 0xE1), // #CBD5E1 (11.4:1)
        tag_bg: Color32::from_rgb(0x20, 0x24, 0x2E), // #20242E
        tag_border: Color32::from_rgb(0x2A, 0x30, 0x3C), // #2A303C

        track_bg: Color32::from_rgb(0x24, 0x29, 0x34), // #242934
        used_bar: Color32::from_rgb(0x4B, 0x55, 0x63), // #4B5563
        backdrop: Color32::from_rgba_premultiplied(0x05, 0x06, 0x09, 0xB8),
    };

    pub const fn for_mode(mode: ThemeMode) -> &'static Self {
        match mode {
            ThemeMode::Light => &Self::LIGHT,
            ThemeMode::Dark => &Self::DARK,
        }
    }
}

/// Initializes system fonts once and applies the selected [`ThemeMode`].
pub fn configure_theme(ctx: &Context, mode: ThemeMode) {
    load_system_fonts(ctx);
    apply_theme(ctx, mode);
}

/// Applies the [`ThemeMode`] visuals to both `Theme::Light` and `Theme::Dark`
/// slots on `ctx` so host OS theme notifications never overwrite BuildReap's
/// controlled Aegis Native widget styling.
pub fn apply_theme(ctx: &Context, mode: ThemeMode) {
    let p = ThemePalette::for_mode(mode);

    ctx.set_theme(if p.dark_mode {
        ThemePreference::Dark
    } else {
        ThemePreference::Light
    });

    let mut visuals = if p.dark_mode {
        Visuals::dark()
    } else {
        Visuals::light()
    };
    visuals.dark_mode = p.dark_mode;
    visuals.panel_fill = p.canvas;
    visuals.window_fill = p.surface;
    visuals.faint_bg_color = p.row_alt;
    visuals.extreme_bg_color = p.recessed;
    visuals.text_edit_bg_color = Some(p.recessed);
    visuals.override_text_color = Some(p.ink_primary);
    visuals.weak_text_color = Some(p.ink_secondary);

    visuals.window_stroke = Stroke::new(1.0, p.border_strong);
    visuals.window_corner_radius = CornerRadius::same(8);

    visuals.widgets.noninteractive.bg_fill = p.surface;
    visuals.widgets.noninteractive.weak_bg_fill = p.surface;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.hairline);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.ink_primary);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(6);

    visuals.widgets.inactive.bg_fill = p.elevated;
    visuals.widgets.inactive.weak_bg_fill = p.elevated;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, p.hairline);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, p.ink_primary);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(5);

    visuals.widgets.hovered.bg_fill = p.hover;
    visuals.widgets.hovered.weak_bg_fill = p.hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, p.accent);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, p.ink_primary);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(5);

    visuals.widgets.active.bg_fill = p.selected_row;
    visuals.widgets.active.weak_bg_fill = p.selected_row;
    visuals.widgets.active.bg_stroke = Stroke::new(1.2, p.accent);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, p.accent);
    visuals.widgets.active.corner_radius = CornerRadius::same(5);

    visuals.selection.bg_fill = p.accent_soft;
    visuals.selection.stroke = Stroke::new(1.2, p.accent);
    visuals.hyperlink_color = p.accent;

    let base_slot = if p.dark_mode {
        Theme::Dark
    } else {
        Theme::Light
    };
    let mut style = (*ctx.style_of(base_slot)).clone();
    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.window_margin = Margin::same(14);
    style.spacing.interact_size = egui::vec2(36.0, 26.0);
    style.spacing.scroll.bar_width = 7.0;

    style.text_styles.insert(
        TextStyle::Heading,
        egui::FontId::new(17.5, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Body,
        egui::FontId::new(12.5, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Button,
        egui::FontId::new(12.0, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Small,
        egui::FontId::new(11.0, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Monospace,
        egui::FontId::new(11.5, FontFamily::Monospace),
    );

    // Populate both slots identically so OS theme events never leak stock visuals.
    ctx.set_style_of(Theme::Dark, style.clone());
    ctx.set_style_of(Theme::Light, style);
}

/// Returns a crisp Windows 11 Fluent surface frame with 1px hairline border.
pub fn card_frame(p: &ThemePalette) -> egui::Frame {
    egui::Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.hairline))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(12, 10))
}

/// Returns a recessed container frame used inside the Inspector and code boxes.
pub fn sub_card_frame(p: &ThemePalette) -> egui::Frame {
    egui::Frame::new()
        .fill(p.recessed)
        .stroke(Stroke::new(1.0, p.hairline))
        .corner_radius(CornerRadius::same(5))
        .inner_margin(Margin::symmetric(10, 8))
}

/// Returns a restrained semantic banner frame for notices and alerts.
pub fn tinted_frame(fill: Color32, border: Color32) -> egui::Frame {
    egui::Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(12, 8))
}

/// Computes the WCAG 2.1 relative luminance contrast ratio (`1.0..=21.0`) between two colors.
pub fn contrast_ratio(a: Color32, b: Color32) -> f64 {
    fn rel_lum(c: Color32) -> f64 {
        fn channel(v: u8) -> f64 {
            let s = f64::from(v) / 255.0;
            if s <= 0.03928 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * channel(c.r()) + 0.7152 * channel(c.g()) + 0.0722 * channel(c.b())
    }
    let la = rel_lum(a);
    let lb = rel_lum(b);
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

/// Dynamically loads system fonts from `%SystemRoot%\Fonts` on Windows (or standard
/// `/usr/share/fonts` DejaVu/Liberation Latin+Arabic fonts on Linux) with zero
/// hardcoded usernames or user-profile paths.
fn load_system_fonts(ctx: &Context) {
    let mut fonts = FontDefinitions::default();

    let win_dir = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from);

    if let Some(root) = win_dir {
        let fonts_dir = root.join("Fonts");
        let candidates: &[(&str, &str)] = &[
            ("win_segoeui", "segoeui.ttf"),
            ("win_tahoma", "tahoma.ttf"),
            ("win_arial", "arial.ttf"),
        ];

        let mut loaded_names: Vec<String> = Vec::new();
        for (name, file_name) in candidates {
            let path = fonts_dir.join(file_name);
            if let Ok(bytes) = std::fs::read(&path) {
                fonts
                    .font_data
                    .insert((*name).to_string(), Arc::new(FontData::from_owned(bytes)));
                loaded_names.push((*name).to_string());
            }
        }

        if !loaded_names.is_empty() {
            if let Some(prop) = fonts.families.get_mut(&FontFamily::Proportional) {
                let mut ordered = Vec::new();
                for preferred in ["win_segoeui", "win_tahoma", "win_arial"] {
                    if loaded_names.iter().any(|n| n == preferred) {
                        ordered.push(preferred.to_string());
                    }
                }
                ordered.append(prop);
                *prop = ordered;
            }
            if let Some(mono) = fonts.families.get_mut(&FontFamily::Monospace) {
                for preferred in ["win_segoeui", "win_tahoma"] {
                    if loaded_names.iter().any(|n| n == preferred) {
                        mono.push(preferred.to_string());
                    }
                }
            }
        }

        let consolas_path = fonts_dir.join("consola.ttf");
        if let Ok(bytes) = std::fs::read(&consolas_path) {
            fonts.font_data.insert(
                "win_consolas".to_string(),
                Arc::new(FontData::from_owned(bytes)),
            );
            if let Some(mono) = fonts.families.get_mut(&FontFamily::Monospace) {
                mono.insert(0, "win_consolas".to_string());
            }
        }

        ctx.set_fonts(fonts);
        return;
    }

    // Non-Windows fallback: load system DejaVu Sans (full Latin + Arabic shaping) if installed.
    let unix_prop = PathBuf::from("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf");
    if let Ok(bytes) = std::fs::read(&unix_prop) {
        fonts.font_data.insert(
            "sys_dejavu_sans".to_string(),
            Arc::new(FontData::from_owned(bytes)),
        );
        if let Some(prop) = fonts.families.get_mut(&FontFamily::Proportional) {
            prop.insert(0, "sys_dejavu_sans".to_string());
        }
        if let Some(mono) = fonts.families.get_mut(&FontFamily::Monospace) {
            mono.push("sys_dejavu_sans".to_string());
        }
    }
    let unix_mono = PathBuf::from("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf");
    if let Ok(bytes) = std::fs::read(&unix_mono) {
        fonts.font_data.insert(
            "sys_dejavu_mono".to_string(),
            Arc::new(FontData::from_owned(bytes)),
        );
        if let Some(mono) = fonts.families.get_mut(&FontFamily::Monospace) {
            mono.insert(0, "sys_dejavu_mono".to_string());
        }
    }

    ctx.set_fonts(fonts);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configure_and_toggle_theme_synchronizes_both_egui_slots() {
        let ctx = Context::default();

        // Light mode
        configure_theme(&ctx, ThemeMode::Light);
        assert_eq!(ctx.theme(), Theme::Light);
        for slot in [Theme::Light, Theme::Dark] {
            let style = ctx.style_of(slot);
            let v = &style.visuals;
            assert!(!v.dark_mode);
            assert_eq!(v.panel_fill, ThemePalette::LIGHT.canvas);
            assert_eq!(v.window_fill, ThemePalette::LIGHT.surface);
            assert_eq!(v.text_edit_bg_color(), ThemePalette::LIGHT.recessed);
            assert_eq!(v.override_text_color, Some(ThemePalette::LIGHT.ink_primary));
            assert_eq!(v.selection.stroke.color, ThemePalette::LIGHT.accent);
        }

        // Switch live to Dark mode
        apply_theme(&ctx, ThemeMode::Dark);
        assert_eq!(ctx.theme(), Theme::Dark);
        for slot in [Theme::Light, Theme::Dark] {
            let style = ctx.style_of(slot);
            let v = &style.visuals;
            assert!(v.dark_mode);
            assert_eq!(v.panel_fill, ThemePalette::DARK.canvas);
            assert_eq!(v.window_fill, ThemePalette::DARK.surface);
            assert_eq!(v.text_edit_bg_color(), ThemePalette::DARK.recessed);
            assert_eq!(v.override_text_color, Some(ThemePalette::DARK.ink_primary));
            assert_eq!(v.selection.stroke.color, ThemePalette::DARK.accent);
        }
    }

    #[test]
    fn both_light_and_dark_palettes_meet_wcag_aa_and_aaa_contrast_invariants() {
        for (name, p) in [
            ("Light", &ThemePalette::LIGHT),
            ("Dark", &ThemePalette::DARK),
        ] {
            let primary_on_surface = contrast_ratio(p.ink_primary, p.surface);
            assert!(
                primary_on_surface >= 14.0,
                "{name} primary ink contrast too low: {primary_on_surface:.2}"
            );
            let primary_on_canvas = contrast_ratio(p.ink_primary, p.canvas);
            assert!(
                primary_on_canvas >= 14.0,
                "{name} primary ink on canvas contrast too low: {primary_on_canvas:.2}"
            );
            let secondary_on_surface = contrast_ratio(p.ink_secondary, p.surface);
            assert!(
                secondary_on_surface >= 6.0,
                "{name} secondary ink contrast too low: {secondary_on_surface:.2}"
            );
            let muted_on_surface = contrast_ratio(p.ink_muted, p.surface);
            assert!(
                muted_on_surface >= 4.5,
                "{name} muted ink contrast below WCAG AA 4.5:1: {muted_on_surface:.2}"
            );
            let tag_contrast = contrast_ratio(p.tag_fg, p.tag_bg);
            assert!(
                tag_contrast >= 7.0,
                "{name} neutral tag contrast too low: {tag_contrast:.2}"
            );
            let btn_contrast = contrast_ratio(p.accent_on_fill, p.accent_fill);
            assert!(
                btn_contrast >= 4.5,
                "{name} primary button contrast below WCAG AA: {btn_contrast:.2}"
            );
            for (sem_name, sem_color) in [
                ("accent", p.accent),
                ("safe", p.safe),
                ("warn", p.warn),
                ("danger", p.danger),
            ] {
                let c = contrast_ratio(sem_color, p.surface);
                assert!(
                    c >= 4.5,
                    "{name} semantic '{sem_name}' contrast on surface below WCAG AA 4.5:1: {c:.2}"
                );
            }
        }
    }
}
