//! Adapter for the existing read-only lab::HostEvidence, without new Win32
//! calls, process launch, service changes, feature enablement or UAC.
//! The lab query reports status only, not permission to create a Gen2 VM.
use super::lab::{HostEvidence as Probe, HyperVService, NativeArchitecture, Whp};
use super::windows_guest_plan::{BackendObservation, Evidence, HostEvidence};

pub fn from_readonly_lab(probe:&Probe)->HostEvidence {
 let mut h=HostEvidence::default();
 h.os_x64=match probe.native_architecture{
  NativeArchitecture::X64=>Evidence::Confirmed,
  NativeArchitecture::Arm64|NativeArchitecture::X86=>Evidence::Refuted,
  _=>Evidence::Unknown,
 };
 // Existing Win32 documentation explicitly says false does not prove absent.
 h.slat=if probe.slat_reported{Evidence::Confirmed}else{Evidence::Unknown};
 h.hardware_virtualization=if probe.firmware_virtualization_reported{Evidence::Confirmed}else{Evidence::Unknown};
 h.vmms_running=match probe.hyper_v_service{
  HyperVService::Running=>Evidence::Confirmed,
  HyperVService::NotInstalled|HyperVService::MarkedForRemoval|HyperVService::Stopped|HyperVService::Paused|HyperVService::Transitioning(_)=>Evidence::Refuted,
  HyperVService::AccessDenied(_)=>Evidence::AccessDenied,
  _=>Evidence::Unknown,
 };
 let access_denied=matches!(probe.whp,Whp::CapabilityQueryFailed(x) if x==0x80070005_u32 as i32)
  || matches!(probe.whp,Whp::LibraryLoadFailed(5)|Whp::ExportLookupFailed(5)|Whp::SystemDirectoryQueryFailed(5));
 h.hypervisor_running=if access_denied {Evidence::AccessDenied} else {match probe.whp{
   Whp::HypervisorReported=>Evidence::Confirmed,Whp::HypervisorNotReported=>Evidence::Refuted,_=>Evidence::Unknown
 }};
 h.backend=if access_denied{BackendObservation::WhpAccessDenied}
 else {match probe.whp{
  Whp::HypervisorReported|Whp::HypervisorNotReported|Whp::CapabilityUnsupported|Whp::CapabilityQueryFailed(_)|Whp::InvalidResponse{..}|Whp::ExportUnavailable(_)|Whp::ExportLookupFailed(_)=>BackendObservation::WhpDllOnly,
  _ if probe.hyper_v_service==HyperVService::NotInstalled =>BackendObservation::HyperVMissing,
  _=>BackendObservation::Unknown
 }};
 // DO NOT infer Gen2 readiness from any combination of these existing probes.
 // Full optional feature installation, edition, supported CPU model, actual
 // management API authorization, RAM/storage and independent data-root proof
 // have not been collected by this adapter and intentionally remain Unknown.
 h
}
