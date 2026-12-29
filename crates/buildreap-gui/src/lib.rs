mod app;
pub mod i18n;
pub mod png_writer;
pub mod software_render;
pub mod theme;

pub use app::BuildReapApp;
pub use i18n::Language;
pub use theme::{ThemeMode, ThemePalette};

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct GuiLaunchOptions {
    pub initial_roots: Vec<PathBuf>,
    pub initial_lang_arabic: bool,
    pub initial_dark_mode: bool,
    pub screenshot_tour_dir: Option<PathBuf>,
}

pub fn run_gui(opts: GuiLaunchOptions) -> Result<(), String> {
    #[cfg(windows)]
    {
        let viewport = egui::ViewportBuilder::default()
            .with_title(concat!(
                "BuildReap v",
                env!("CARGO_PKG_VERSION"),
                " — Developer Build & AI Bloat Reclaimer"
            ))
            .with_inner_size([1440.0, 900.0])
            .with_min_inner_size([1024.0, 680.0]);

        let native_options = eframe::NativeOptions {
            viewport,
            ..Default::default()
        };

        eframe::run_native(
            "BuildReap",
            native_options,
            Box::new(move |cc| {
                Ok(Box::new(app::BuildReapApp::new_from_ctx(
                    &cc.egui_ctx,
                    opts,
                )))
            }),
        )
        .map_err(|e| format!("GUI launch error: {}", e))
    }

    #[cfg(not(windows))]
    {
        if let Some(tour_dir) = opts.screenshot_tour_dir.clone() {
            return render_headless_screenshot_tour(opts, &tour_dir);
        }
        Err(
            "Interactive native window requires Windows (use `buildreap tui` or `buildreap gui --screenshot-tour <DIR>` on headless Linux)"
                .to_string(),
        )
    }
}

/// Renders the deterministic Aegis Native GUI screenshot suite (Light, Dark,
/// AI Models, Cryptographic Dry-Run Modal, and Arabic RTL) via the pure-Rust
/// headless `egui` software rasterizer.
pub fn render_headless_screenshot_tour(
    mut opts: GuiLaunchOptions,
    out_dir: &Path,
) -> Result<(), String> {
    opts.screenshot_tour_dir = None;
    let ctx = egui::Context::default();
    let mut app = app::BuildReapApp::new_synchronous(&ctx, opts);
    app.capture_headless_tour(&ctx, out_dir)
}
