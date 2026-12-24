use egui::{
    Color32, Context, CornerRadius, FontData, FontDefinitions, FontFamily, Margin, Stroke,
    TextStyle, Theme, ThemePreference, Visuals,
};
use std::path::PathBuf;
use std::sync::Arc;

/// Modern dark slate / emerald cybersecurity palette for BuildReap.
pub struct Palette;

impl Palette {
    pub const CANVAS: Color32 = Color32::from_rgb(0x0B, 0x0F, 0x17); // #0B0F17
    pub const PANEL_BG: Color32 = Color32::from_rgb(0x0E, 0x14, 0x1F); // #0E141F
    pub const CARD: Color32 = Color32::from_rgb(0x11, 0x18, 0x27); // #111827
    pub const CARD_ALT: Color32 = Color32::from_rgb(0x13, 0x1C, 0x2C); // #131C2C
    pub const HOVER: Color32 = Color32::from_rgb(0x16, 0x20, 0x32); // #162032
    pub const SELECTED_ROW: Color32 = Color32::from_rgb(0x13, 0x27, 0x2B); // subtle emerald-tinted slate
    pub const BORDER: Color32 = Color32::from_rgb(0x1F, 0x2D, 0x42); // #1F2D42
    pub const BORDER_STRONG: Color32 = Color32::from_rgb(0x2D, 0x40, 0x5C);

    pub const EMERALD: Color32 = Color32::from_rgb(0x10, 0xB9, 0x81); // #10B981
    pub const EMERALD_BRIGHT: Color32 = Color32::from_rgb(0x34, 0xD3, 0x99); // #34D399
    pub const EMERALD_SOFT: Color32 = Color32::from_rgba_premultiplied(0x06, 0x2C, 0x22, 0xD0);

    pub const AMBER: Color32 = Color32::from_rgb(0xF5, 0x9E, 0x0B); // #F59E0B
    pub const AMBER_SOFT: Color32 = Color32::from_rgba_premultiplied(0x36, 0x24, 0x07, 0xD0);

    pub const INDIGO: Color32 = Color32::from_rgb(0x81, 0x8C, 0xF8); // #818CF8
    pub const INDIGO_SOFT: Color32 = Color32::from_rgba_premultiplied(0x1C, 0x1F, 0x3B, 0xD0);

    pub const CRIMSON: Color32 = Color32::from_rgb(0xEF, 0x44, 0x44); // #EF4444
    pub const CRIMSON_SOFT: Color32 = Color32::from_rgba_premultiplied(0x38, 0x12, 0x14, 0xD0);

    pub const SKY: Color32 = Color32::from_rgb(0x38, 0xBD, 0xF8); // #38BDF8
    pub const VIOLET: Color32 = Color32::from_rgb(0xA7, 0x8B, 0xFA); // #A78BFA

    pub const TEXT: Color32 = Color32::from_rgb(0xF1, 0xF5, 0xF9); // #F1F5F9
    pub const TEXT_MUTED: Color32 = Color32::from_rgb(0x94, 0xA3, 0xB8); // #94A3B8
    pub const TEXT_DIM: Color32 = Color32::from_rgb(0x64, 0x74, 0x8B); // #64748B

    pub const CODE_BG: Color32 = Color32::from_rgb(0x07, 0x0B, 0x12);
    pub const TRACK_BG: Color32 = Color32::from_rgb(0x1A, 0x24, 0x36);
}

/// Applies the dark slate/emerald cybersecurity theme and loads Windows Arabic-capable fonts dynamically.
pub fn configure_theme(ctx: &Context) {
    load_system_fonts(ctx);

    // Lock egui to dark mode so Windows OS Light Mode can never switch active
    // widget styles back to stock `Visuals::light()` (which turned `TextEdit`
    // fills solid `#FFFFFF` white).
    ctx.set_theme(ThemePreference::Dark);

    let mut visuals = Visuals::dark();
    visuals.dark_mode = true;
    visuals.panel_fill = Palette::CANVAS;
    visuals.window_fill = Palette::CARD;
    visuals.faint_bg_color = Palette::PANEL_BG;
    visuals.extreme_bg_color = Palette::CODE_BG;
    visuals.text_edit_bg_color = Some(Palette::CODE_BG);
    visuals.override_text_color = Some(Palette::TEXT);
    visuals.weak_text_color = Some(Palette::TEXT_MUTED);

    visuals.window_stroke = Stroke::new(1.0, Palette::BORDER_STRONG);
    visuals.window_corner_radius = CornerRadius::same(10);

    visuals.widgets.noninteractive.bg_fill = Palette::CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, Palette::BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, Palette::TEXT);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(8);

    visuals.widgets.inactive.bg_fill = Palette::CARD_ALT;
    visuals.widgets.inactive.weak_bg_fill = Palette::CARD_ALT;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, Palette::BORDER);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, Palette::TEXT);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(7);

    visuals.widgets.hovered.bg_fill = Palette::HOVER;
    visuals.widgets.hovered.weak_bg_fill = Palette::HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, Palette::EMERALD);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, Palette::TEXT);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(7);

    visuals.widgets.active.bg_fill = Palette::SELECTED_ROW;
    visuals.widgets.active.weak_bg_fill = Palette::SELECTED_ROW;
    visuals.widgets.active.bg_stroke = Stroke::new(1.2, Palette::EMERALD_BRIGHT);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, Palette::EMERALD_BRIGHT);
    visuals.widgets.active.corner_radius = CornerRadius::same(7);

    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(0x10, 0xB9, 0x81, 0x45);
    visuals.selection.stroke = Stroke::new(1.2, Palette::EMERALD);
    visuals.hyperlink_color = Palette::EMERALD_BRIGHT;

    let mut style = (*ctx.style_of(Theme::Dark)).clone();
    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.window_margin = Margin::same(14);
    style.spacing.interact_size = egui::vec2(36.0, 26.0);
    style.spacing.scroll.bar_width = 7.0;

    style.text_styles.insert(
        TextStyle::Heading,
        egui::FontId::new(18.0, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Body,
        egui::FontId::new(13.0, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Button,
        egui::FontId::new(12.5, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Small,
        egui::FontId::new(11.0, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Monospace,
        egui::FontId::new(12.0, FontFamily::Monospace),
    );

    // Apply identical dark style to both theme slots so OS theme transitions can
    // never expose stock light widgets.
    ctx.set_style_of(Theme::Dark, style.clone());
    ctx.set_style_of(Theme::Light, style);
}

/// Returns a standard rounded elevated card frame.
pub fn card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(Palette::CARD)
        .stroke(Stroke::new(1.0, Palette::BORDER))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(12, 10))
}

/// Returns a tighter card frame used for nested proof/inspector boxes.
pub fn sub_card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(Palette::PANEL_BG)
        .stroke(Stroke::new(1.0, Palette::BORDER))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(10, 8))
}

/// Returns a tinted frame for status banners and notices.
pub fn tinted_frame(fill: Color32, border: Color32) -> egui::Frame {
    egui::Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(12, 8))
}

/// Returns a subtle badge color pair `(fg, bg)` for ecosystems.
pub fn ecosystem_colors(eco: &str) -> (Color32, Color32) {
    let lower = eco.to_ascii_lowercase();
    if lower.contains("rust") || lower.contains("cargo") {
        (
            Color32::from_rgb(0xFB, 0x92, 0x3C),
            Color32::from_rgba_unmultiplied(0xFB, 0x92, 0x3C, 0x26),
        )
    } else if lower.contains("hugging")
        || lower.contains("ollama")
        || lower.contains("lm studio")
        || lower.contains("ai")
        || lower.contains("pytorch")
        || lower.contains("whisper")
        || lower.contains("torch")
    {
        (
            Palette::VIOLET,
            Color32::from_rgba_unmultiplied(0xA7, 0x8B, 0xFA, 0x28),
        )
    } else if lower.contains("next")
        || lower.contains("node")
        || lower.contains("js")
        || lower.contains("ts")
        || lower.contains("npm")
        || lower.contains("pnpm")
        || lower.contains("yarn")
        || lower.contains("bun")
        || lower.contains("vite")
    {
        (
            Palette::EMERALD_BRIGHT,
            Color32::from_rgba_unmultiplied(0x10, 0xB9, 0x81, 0x26),
        )
    } else if lower.contains("python") || lower.contains("uv") || lower.contains("pip") {
        (
            Palette::SKY,
            Color32::from_rgba_unmultiplied(0x38, 0xBD, 0xF8, 0x26),
        )
    } else if lower.contains("net") || lower.contains("csharp") || lower.contains("dotnet") {
        (
            Palette::INDIGO,
            Color32::from_rgba_unmultiplied(0x81, 0x8C, 0xF8, 0x26),
        )
    } else if lower.contains("unity") || lower.contains("unreal") || lower.contains("godot") {
        (
            Color32::from_rgb(0xF4, 0x72, 0xB6),
            Color32::from_rgba_unmultiplied(0xF4, 0x72, 0xB6, 0x24),
        )
    } else if lower.contains("gradle")
        || lower.contains("maven")
        || lower.contains("jvm")
        || lower.contains("java")
    {
        (
            Palette::AMBER,
            Color32::from_rgba_unmultiplied(0xF5, 0x9E, 0x0B, 0x24),
        )
    } else {
        (
            Palette::TEXT_MUTED,
            Color32::from_rgba_unmultiplied(0x94, 0xA3, 0xB8, 0x22),
        )
    }
}

/// Dynamically loads system fonts from `%SystemRoot%\Fonts` or `%WINDIR%\Fonts`
/// with zero literal usernames or absolute user paths.
fn load_system_fonts(ctx: &Context) {
    let mut fonts = FontDefinitions::default();

    let win_dir = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from);

    let Some(root) = win_dir else {
        ctx.set_fonts(fonts);
        return;
    };
    let fonts_dir = root.join("Fonts");

    // Load Segoe UI (Latin + Arabic Presentation Forms-B support on Windows 10/11)
    // with Tahoma as reliable Arabic Presentation Forms fallback.
    let candidates: &[(&str, &str)] = &[
        ("win_segoeui", "segoeui.ttf"),
        ("win_tahoma", "tahoma.ttf"),
        ("win_arial", "arial.ttf"),
        ("win_segoeuib", "segoeuib.ttf"),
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
        // Prefer Segoe UI first (crisp Latin & Arabic), then Tahoma fallback, then egui defaults.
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
        // Keep monospace first for code, add Arabic-capable fallback at the end.
        if let Some(mono) = fonts.families.get_mut(&FontFamily::Monospace) {
            for preferred in ["win_segoeui", "win_tahoma"] {
                if loaded_names.iter().any(|n| n == preferred) {
                    mono.push(preferred.to_string());
                }
            }
        }
    }

    // Also try Consolas for crisp code boxes.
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configure_theme_locks_dark_text_edit_visuals_for_both_slots() {
        let ctx = Context::default();
        configure_theme(&ctx);

        assert_eq!(ctx.theme(), Theme::Dark);
        for theme in [Theme::Dark, Theme::Light] {
            let style = ctx.style_of(theme);
            let v = &style.visuals;
            assert!(v.dark_mode, "expected dark_mode on {theme:?}");
            assert_eq!(v.text_edit_bg_color(), Palette::CODE_BG);
            assert_ne!(v.text_edit_bg_color(), Color32::WHITE);
            assert_eq!(v.extreme_bg_color, Palette::CODE_BG);
            assert_eq!(v.override_text_color, Some(Palette::TEXT));
            assert_eq!(v.weak_text_color(), Palette::TEXT_MUTED);
            assert_eq!(v.widgets.inactive.bg_stroke.color, Palette::BORDER);
            assert_eq!(v.selection.stroke.color, Palette::EMERALD);
        }
    }
}
