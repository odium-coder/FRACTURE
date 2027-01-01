#![cfg_attr(windows, windows_subsystem = "windows")]
mod core;
#[cfg(windows)]
mod native;
mod prior_releases;
#[cfg(windows)]
mod ui;
fn main() {
    #[cfg(windows)]
    ui::run();
    #[cfg(not(windows))]
    eprintln!("FRACTURE Setup requires Windows.");
}
