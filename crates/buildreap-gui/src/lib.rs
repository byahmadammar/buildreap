use std::path::PathBuf;

#[derive(Debug, Clone, Default)]
pub struct GuiLaunchOptions {
    pub initial_roots: Vec<PathBuf>,
    pub initial_lang_arabic: bool,
    pub screenshot_tour_dir: Option<PathBuf>,
}

pub fn run_gui(_opts: GuiLaunchOptions) -> Result<(), String> {
    Err("buildreap-gui stub".to_string())
}
