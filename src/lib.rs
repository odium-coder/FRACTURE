#![deny(unsafe_code)]
pub mod analysis;
pub mod disasm;
pub mod av;
pub mod lab;
pub mod locale;
pub mod paths;
pub mod reputation;

#[allow(unsafe_code)] // fixed WinHTTP HTTPS lookup module; no sample execution
pub mod vt_api;

pub mod signatures;
pub mod updates;

pub mod desktop;
pub mod debian_provision;

pub mod windows_guest_plan;
pub mod readiness_text;
pub mod lab_host_bridge;
pub mod download_intent;
#[cfg(test)]
mod windows_guest_plan_tests;
#[cfg(test)]
mod windows_guest_bridge_tests;
pub mod signed_update;

#[cfg(feature="windows-guest-admin")]
pub mod clean_windows_guest;
