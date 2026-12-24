mod app;
mod i18n;
mod png_writer;
mod theme;

use std::path::PathBuf;

#[derive(Debug, Clone, Default)]
pub struct GuiLaunchOptions {
    pub initial_roots: Vec<PathBuf>,
    pub initial_lang_arabic: bool,
    pub screenshot_tour_dir: Option<PathBuf>,
}

pub fn run_gui(opts: GuiLaunchOptions) -> Result<(), String> {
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
        Box::new(move |cc| Ok(Box::new(app::BuildReapApp::new(cc, opts)))),
    )
    .map_err(|e| format!("GUI launch error: {}", e))
}
