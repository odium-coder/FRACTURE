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
