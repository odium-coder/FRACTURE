#![deny(unsafe_code)]
#[cfg(all(feature="private-gui-acceptance",any(feature="desktop-qa",feature="managed-update-qa",feature="windows-guest-admin",feature="qemu-windows-clean-dev",feature="qemu-windows-clean-qa",feature="debian-whpx-ingress-qa",feature="debian-whpx-live-menu-qa")))]
compile_error!("Private normal GUI acceptance cannot include fixed QA/debug CLI or administrative/legacy Windows guest launch.");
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
pub mod desktop_optical_gate;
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

pub mod windows_guest_resources;

pub mod windows_media_ux;

pub mod windows_iso_preflight;

pub mod windows_source_choices;

pub mod windows_iso_download;

pub mod windows_mini_access;
pub mod qemu_windows_clean;

pub mod desktop_verify;

pub mod guest_ingress;

pub mod ui_labels;

#[cfg(feature="qemu-windows-clean-dev")]
pub mod qa_frame_export;

pub mod desktop_viewer_policy;

/// Review-only fixed official Debian package provisioning policy.
/// No network/native adapter is enabled.
pub mod debian_package_broker;
pub mod debian_offline_package;

#[cfg(any(feature="qemu-windows-clean-qa",feature="windows-uefi-clean-prototype"))]
pub mod windows_optical_diag;

#[cfg(feature="qemu-windows-clean-qa")]
pub mod windows_optical_prompt;

#[cfg(feature="debian-whpx-ingress-qa")]
pub mod debian_whpx_ingress_qa;

#[cfg(feature="debian-whpx-live-menu-qa")]
pub mod debian_live_menu_prompt;

/// Isolated, non-dispatched UEFI clean-install design; never migrates legacy.
#[cfg(feature="windows-uefi-clean-prototype")]
pub mod windows_uefi_clean;

/// Disabled UEFI native runner interaction/transport proposal. No route.
#[cfg(feature="windows-uefi-clean-prototype")]
pub mod windows_uefi_runner_policy;
#[cfg(feature="windows-uefi-manager-prototype")]
pub mod windows_uefi_manager;
