#![cfg_attr(windows, windows_subsystem = "windows")]
mod core;
#[allow(dead_code)] // exact shared parser also contains updater-only operations
mod signed_update;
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
