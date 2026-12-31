#![cfg_attr(windows, windows_subsystem = "windows")]
mod core;
#[cfg(windows)]
mod native;
#[cfg(windows)]
mod ui;
fn main() {
    #[cfg(windows)]
    ui::run();
    #[cfg(not(windows))]
    eprintln!("FRACTURE Setup requires Windows.");
}
