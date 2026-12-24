mod commands;
mod html_report;
mod tui;

use buildreap_gui::{run_gui, GuiLaunchOptions};
use clap::Parser;
use commands::Cli;

#[cfg(windows)]
fn detach_console_if_launched_directly() {
    // When double-clicked in Explorer, Windows spawns a dedicated console solely
    // for this process (process count == 1). Free it so only the GPU desktop GUI opens.
    let mut pids = [0u32; 2];
    // SAFETY: `pids` is a valid writable buffer of length 2.
    unsafe {
        let count =
            windows_sys::Win32::System::Console::GetConsoleProcessList(pids.as_mut_ptr(), 2);
        if count == 1 {
            let _ = windows_sys::Win32::System::Console::FreeConsole();
        }
    }
}

fn main() {
    let result = if std::env::args_os().len() == 1 {
        #[cfg(windows)]
        detach_console_if_launched_directly();
        run_gui(GuiLaunchOptions::default())
    } else {
        let cli = Cli::parse();
        commands::run_cli(cli)
    };

    if let Err(err) = result {
        eprintln!("buildreap error: {}", err);
        std::process::exit(1);
    }
}
