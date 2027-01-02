//! FRACTURE source-only Windows guest readiness policy. No I/O or execution.
//! Inputs must be genuine read-only observations from an independently reviewed
//! adapter; a user click must never manufacture successful technical evidence.
//! This module is neither a VM controller nor a security attestation.

pub const MS_ISO_LANDING: &str = "https://www.microsoft.com/en-us/software-download/windows11";
pub const MS_WIN10_ISO_LANDING: &str = "https://www.microsoft.com/en-us/software-download/windows10ISO";
pub const MS_WIN10_LIFECYCLE: &str = "https://learn.microsoft.com/en-us/lifecycle/products/windows-10-home-and-pro";
pub const MS_WIN10_ESU: &str = "https://www.microsoft.com/en-us/windows/extended-security-updates";
pub const MS_EVAL_LANDING: &str = "https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise";
pub const MS_HYPERV_GUIDE: &str = "https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/get-started/Install-Hyper-V";
pub const MS_GUEST_REQUIREMENTS: &str = "https://learn.microsoft.com/en-us/windows/whats-new/windows-11-requirements";
pub const CATALOG_REVIEWED_ON: &str = "2027-01-01";
pub const GIB: u64 = 1024*1024*1024;
use crate::windows_guest_resources::Resources;
const DOWNLOAD_RESERVE: u64 = 2*GIB;
const HOST_RAM_RESERVE: u64 = 2048;
const MAX_APPROVAL_SECONDS: u64 = 86_400;

#[derive(Clone,Copy,Debug,Default,Eq,PartialEq)]
pub enum Evidence { #[default] Unknown, Confirmed, Refuted, AccessDenied }
impl Evidence { pub const fn yes(self)->bool { matches!(self,Self::Confirmed) } }
#[derive(Clone,Copy,Debug,Default,Eq,PartialEq)]
pub enum HostEdition { #[default] Unknown, Windows11Pro, Windows11Enterprise, Other }
#[derive(Clone,Copy,Debug,Default,Eq,PartialEq)]
pub enum BackendObservation { #[default] Unknown, HyperVMissing, WhpDllOnly, WhpAccessDenied, TcgSoftware, HyperVGeneration2Verified }
#[derive(Clone,Debug,Default,Eq,PartialEq)]
pub struct HostEvidence {
 pub edition: HostEdition,
 pub os_x64: Evidence,
 pub supported_cpu: Evidence,
 pub slat: Evidence,
 pub hardware_virtualization: Evidence,
 pub hyper_v_feature: Evidence,
 pub hypervisor_running: Evidence,
 pub vmms_running: Evidence,
 pub native_management_access: Evidence,
 pub backend: BackendObservation,
 pub available_ram_mib: Option<u64>,
 pub logical_processor_count: Option<u32>,
 /// Free bytes on the actual independent local data volume, not disk capacity.
 pub available_system_data_bytes: Option<u64>,
 pub independent_data_root: Evidence,
 /// Only changes explanation; never invokes elevation/restart.
 pub user_permits_admin_flow: bool,
}

#[derive(Clone,Copy,Debug,Default,Eq,PartialEq)]
pub enum MediaKey { #[default] NotChosen, RetailWin10RuX64, RetailWin10EnUsX64, RetailWin10EnInternationalX64, Retail26H2RuX64, Retail26H2EnUsX64, Retail26H2EnInternationalX64, EnterpriseEvaluationNeedsReview, OtherOfficialMediaNeedsReview }
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct MediaReference {
 pub key: MediaKey, pub sku: &'static str, pub release: &'static str, pub language: &'static str,
 pub architecture: &'static str, pub sha256: &'static str, pub landing_page: &'static str, pub reviewed_on: &'static str,
}
impl MediaKey {
 pub const fn is_win10(self)->bool{matches!(self,Self::RetailWin10RuX64|Self::RetailWin10EnUsX64|Self::RetailWin10EnInternationalX64)}
 /// Stable private backend keys; preserve the prior Win11 language-only CLI contract.
 pub const fn backend_token(self)->Option<&'static str>{match self{
  Self::RetailWin10RuX64=>Some("win10-ru-RU"),Self::RetailWin10EnUsX64=>Some("win10-en-US"),Self::RetailWin10EnInternationalX64=>Some("win10-en-International"),
  Self::Retail26H2RuX64=>Some("ru-RU"),Self::Retail26H2EnUsX64=>Some("en-US"),Self::Retail26H2EnInternationalX64=>Some("en-International"),_=>None}}
 pub fn from_backend_token(token:&str)->Option<Self>{match token{
  "win10-ru-RU"=>Some(Self::RetailWin10RuX64),"win10-en-US"=>Some(Self::RetailWin10EnUsX64),"win10-en-International"=>Some(Self::RetailWin10EnInternationalX64),
  "ru-RU"=>Some(Self::Retail26H2RuX64),"en-US"=>Some(Self::Retail26H2EnUsX64),"en-International"=>Some(Self::Retail26H2EnInternationalX64),_=>None}}
}
/// Microsoft's public SHA tables reviewed 2027-01-01. No transient link,
/// guessed size, product key, or unreviewed Evaluation pin. 22H2 and 26H2
/// are separate reviewed media identities and consent scopes.
pub const fn reviewed_reference(key:MediaKey)->Option<MediaReference> {
 let (language,sha256)=match key {
  MediaKey::RetailWin10RuX64=>("ru-RU","2a7c440c984eb018f513901e8ed96405213d237938c410c5089c0fac7ba01898"),
  MediaKey::RetailWin10EnUsX64=>("en-US","a6f470ca6d331eb353b815c043e327a347f594f37ff525f17764738fe812852e"),
  MediaKey::RetailWin10EnInternationalX64=>("en-International","edc53c5c5fe6926dea23fc3e884fbcf78cc2b9e76364be968f806fc6d42b59d2"),
  MediaKey::Retail26H2RuX64=>("ru-RU","3dd71e8f84bfdc0054e1c4383db2eac921d21952ac03b2231cb6e9610a2f7423"),
  MediaKey::Retail26H2EnUsX64=>("en-US","bd4307df32bc8af33b39ccecb1174aeb345386630f89a2b86c7a4e36b55ea650"),
  MediaKey::Retail26H2EnInternationalX64=>("en-International","7e3f373bd3c2321b5d5125dfcf718dfbf1a0abc50a267118669951890df98a5d"),
  _=>return None,
 };
 let (sku,release,landing_page)=if key.is_win10(){("Windows 10 multi-edition x64 (separate Windows 10 Pro guest entitlement)","22H2",MS_WIN10_ISO_LANDING)}else{("Windows 11 multi-edition x64 (separate Pro guest entitlement)","26H2",MS_ISO_LANDING)};
 Some(MediaReference{key,sku,release,language,architecture:"x64",sha256,landing_page,reviewed_on:CATALOG_REVIEWED_ON})
}

#[derive(Clone,Debug,Default,Eq,PartialEq)]
pub struct OfficialSelectionEvidence {
 pub official_selection: Evidence, pub catalog_current_match: Evidence,
 /// Observed exact response size. Link/token itself never retained.
 pub exact_bytes: Option<u64>, pub expires_unix: Option<u64>,
 pub selected_key: MediaKey, pub reviewed_sha256: String,
}
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct LocalIsoEvidence {
 pub selected_key: MediaKey, pub official_origin: Evidence,
 pub is_regular_file: Evidence, pub no_reparse_point: Evidence,
 pub independent_data_root: Evidence, pub whole_file_hash_fresh: Evidence,
 pub byte_count: u64, pub sha256: String,
}
#[derive(Clone,Debug,Default,Eq,PartialEq)]
pub struct MediaEvidence {
 pub key: MediaKey, pub selection: OfficialSelectionEvidence,
 pub local_iso: Option<LocalIsoEvidence>,
}
#[derive(Clone,Debug,Default,Eq,PartialEq)]
pub enum LicenseEvidence {
 #[default] Unknown,
 HostOemOrHostOnly,
 /// Separate permitted Pro guest use, reviewed; no product key/account details.
 SeparateProGuestEntitlement { reviewed: Evidence, user_confirmed: Evidence, valid_until_unix: Option<u64> },
 /// Separate Windows 10 Pro guest entitlement, not inferred from a Windows 11 entitlement.
 SeparateWin10ProGuestEntitlement { reviewed: Evidence, user_confirmed: Evidence, valid_until_unix: Option<u64> },
 /// Not universally free. Exact Evaluation SKU/hash not reviewed in this catalog.
 EnterpriseEvaluation { eligibility_reviewed: Evidence, terms_accepted: Evidence, evaluation_purpose: Evidence, valid_until_unix:u64 },
}
#[derive(Clone,Copy,Debug,Default,Eq,PartialEq)]
pub enum NetworkPlan { #[default] Unknown, Offline, CleanSetupOnly, GeneralNetwork }
#[derive(Clone,Debug,Default,Eq,PartialEq)]
pub struct GuestPlan {
 pub generation:u8, pub secure_boot:Evidence, pub virtual_tpm_2:Evidence,
 pub vcpus:u32, pub ram_mib:u64, pub disk_bytes:u64,
 /// Opaque app-owned independent data slot ID, not a path or arbitrary URL.
 pub data_slot:String,
 pub no_shared_host_folders:Evidence, pub no_host_drives_or_devices:Evidence,
 pub no_host_clipboard:Evidence, pub no_unknown_samples:Evidence,
 pub network:NetworkPlan,
}
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct DownloadConsent {
 pub key:MediaKey, pub sha256:String, pub exact_bytes:u64, pub data_slot:String,
 pub issued_unix:u64, pub valid_until_unix:u64, pub approved:Evidence,
}
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct CleanInstallConsent {
 pub key:MediaKey, pub sha256:String, pub plan:GuestPlan,
 pub issued_unix:u64, pub valid_until_unix:u64, pub approved:Evidence,
 pub accepted_clean_setup_network:Evidence,
}
#[derive(Clone,Debug,Default,Eq,PartialEq)]
pub struct Consent { pub acquire:Option<DownloadConsent>, pub request_clean_install:Option<CleanInstallConsent> }
#[derive(Clone,Debug,Default,Eq,PartialEq)]
pub struct IsolationEvidence {
 pub independent_security_review:Evidence, pub boundary_tests_on_separate_stand:Evidence,
 pub base_image_and_discard_validation:Evidence,
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Blocker {
 OfficialSkuNotSelected,ExactMediaNotReviewed,LicenseUnavailable,
 OfficialSelectionUnverified,OfficialSelectionExpired,ExactByteCountMissingOrInvalid,CatalogHashMismatch,
 DownloadConsentMissing,LocalIsoMissing,LocalIsoUnverified,LocalIsoHashMismatch,LocalIsoSizeMismatch,
 UnsupportedOrUnknownHost,UnsupportedOrUnknownCpu,HardwareVirtualizationUnverified,
 HyperVFeatureMissingOrUnverified,HyperVServiceOrAccessUnverified,SupportedBackendUnverified,
 IndependentDataRootUnverified,InsufficientHostRam,InsufficientHostCpu,InsufficientStorage,
 GuestGenerationInvalid,SecureBootUnverified,VirtualTpmUnverified,GuestCpuRamDiskInvalid,DataSlotInvalid,
 SharingOrUnknownSamplesUnverified,NetworkModeUnverified,CleanSetupNetworkConsentMissing,CleanInstallConsentMissing,
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Readiness {
 ChooseOfficialSku,ReviewExactMedia,ReviewLicense,ReviewOfficialSelection,ApproveOfficialDownload,
 ReadyForDataOnlyAcquisition,VerifyExistingIso,HostOrPlanBlocked,ApproveCleanInstallRequest,ReadyToRequestCleanInstallOnly,
}
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct GuestAssessment {
 pub readiness:Readiness, pub official_landing_page:&'static str, pub media_reference:Option<MediaReference>,
 pub host_blockers:Vec<Blocker>, pub media_blockers:Vec<Blocker>,
 pub download_blockers:Vec<Blocker>, pub clean_install_blockers:Vec<Blocker>,
 pub local_official_iso_verified:bool, pub user_admin_action_required:bool, pub user_admin_flow_permitted:bool,
 pub may_stage_official_media:bool, pub may_request_clean_install:bool,
 /// Permanent capability gates in this source-only build; not consent flags.
 pub may_enable_host_features:bool, pub may_restart_host:bool, pub malware_execution_enabled:bool,
 pub independent_isolation_evidence_present:bool,
}

fn same_hash(s:&str,expected:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit())&&s.eq_ignore_ascii_case(expected)}
fn normal_iso_size(n:u64)->bool{(GIB..=20*GIB).contains(&n)}
fn valid_slot(s:&str)->bool{(1..=64).contains(&s.len())&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
fn time_valid(issued:u64,until:u64,now:u64)->bool{
 issued!=0&&issued<=now&&now<until&&matches!(until.checked_sub(issued),Some(x) if x<=MAX_APPROVAL_SECONDS)
}
fn enough_storage(free:Option<u64>,req:Option<u64>)->bool{matches!((free,req),(Some(f),Some(r)) if f>=r)}
fn valid_pro_license(license:&LicenseEvidence,key:MediaKey,now:u64)->bool{
 let (reviewed,user_confirmed,until)=match license {
  LicenseEvidence::SeparateProGuestEntitlement{reviewed,user_confirmed,valid_until_unix} if !key.is_win10()=>(*reviewed,*user_confirmed,*valid_until_unix),
  LicenseEvidence::SeparateWin10ProGuestEntitlement{reviewed,user_confirmed,valid_until_unix} if key.is_win10()=>(*reviewed,*user_confirmed,*valid_until_unix),
  _=>return false
 };
 reviewed.yes()&&user_confirmed.yes()&&now!=0&&until.map_or(true,|t|now<t)
}
fn local_blockers(media:&MediaEvidence,reference:Option<MediaReference>)->Vec<Blocker>{
 use Blocker::*;
 let mut b=Vec::new();
 match (reference,&media.local_iso) {
  (_,None)=>b.push(LocalIsoMissing),
  (None,Some(_))=>b.push(LocalIsoUnverified),
  (Some(r),Some(l))=>{
   if l.selected_key!=r.key||!l.official_origin.yes()||!l.is_regular_file.yes()||!l.no_reparse_point.yes()||!l.independent_data_root.yes()||!l.whole_file_hash_fresh.yes(){b.push(LocalIsoUnverified);}
   // A previously acquired exact ISO may outlive a temporary link, but the
   // official release/hash catalog still requires genuine current review.
   if !media.selection.catalog_current_match.yes(){b.push(OfficialSelectionUnverified);}
   if !same_hash(&l.sha256,r.sha256){b.push(LocalIsoHashMismatch);}
   if !normal_iso_size(l.byte_count)||(media.selection.official_selection.yes()&&media.selection.selected_key==r.key&&media.selection.exact_bytes.map_or(false,|n|n!=l.byte_count)){b.push(LocalIsoSizeMismatch);}
  }
 }
 b
}
/// Pure decision: true request flags never perform a download or VM creation.
pub fn assess_guest(host:&HostEvidence,media:&MediaEvidence,license:&LicenseEvidence,
 plan:&GuestPlan,consent:&Consent,isolation:&IsolationEvidence,now_unix:u64)->GuestAssessment{
 use Blocker::*;
 let reference=reviewed_reference(media.key);
 let landing=if media.key==MediaKey::EnterpriseEvaluationNeedsReview{MS_EVAL_LANDING}else{reference.map(|r|r.landing_page).unwrap_or(MS_WIN10_ISO_LANDING)};
 let licensed=valid_pro_license(license,media.key,now_unix);
 let mut m=Vec::new();
 if media.key==MediaKey::NotChosen{m.push(OfficialSkuNotSelected);}else if reference.is_none(){m.push(ExactMediaNotReviewed);}
 if !licensed{m.push(LicenseUnavailable);}
 let local=local_blockers(media,reference);let local_verified=local.is_empty();
 let mut d=m.clone();let mut valid_selection=false;let amount=media.selection.exact_bytes;
 if let Some(r)=reference{
  let s=&media.selection;
  if !s.official_selection.yes()||s.selected_key!=r.key||!s.catalog_current_match.yes(){d.push(OfficialSelectionUnverified);}
  if !matches!(s.expires_unix,Some(x) if now_unix!=0&&now_unix<x&&x-now_unix<=MAX_APPROVAL_SECONDS){d.push(OfficialSelectionExpired);}
  if !same_hash(&s.reviewed_sha256,r.sha256){d.push(CatalogHashMismatch);}
  if !amount.map_or(false,normal_iso_size){d.push(ExactByteCountMissingOrInvalid);}
  valid_selection=!d.iter().any(|b|matches!(b,OfficialSelectionUnverified|OfficialSelectionExpired|CatalogHashMismatch|ExactByteCountMissingOrInvalid));
  if !matches!(consent.acquire.as_ref(),Some(c) if c.approved.yes()&&c.key==r.key&&same_hash(&c.sha256,r.sha256)&&Some(c.exact_bytes)==amount&&valid_slot(&c.data_slot)&&c.data_slot==plan.data_slot&&time_valid(c.issued_unix,c.valid_until_unix,now_unix)){d.push(DownloadConsentMissing);}
 }
 if !host.independent_data_root.yes(){d.push(IndependentDataRootUnverified);}
 if !valid_slot(&plan.data_slot){d.push(DataSlotInvalid);}
 if !enough_storage(host.available_system_data_bytes,amount.and_then(|n|n.checked_add(DOWNLOAD_RESERVE))){d.push(InsufficientStorage);}
 let may_stage=media.local_iso.is_none()&&d.is_empty()&&reference.is_some()&&valid_selection;
 let mut h=Vec::new();
 if !matches!(host.edition,HostEdition::Windows11Pro|HostEdition::Windows11Enterprise)||!host.os_x64.yes(){h.push(UnsupportedOrUnknownHost);}
 if !host.supported_cpu.yes()||!host.slat.yes(){h.push(UnsupportedOrUnknownCpu);}
 if !host.hardware_virtualization.yes(){h.push(HardwareVirtualizationUnverified);}
 if !host.hyper_v_feature.yes(){h.push(HyperVFeatureMissingOrUnverified);}
 if !host.hypervisor_running.yes()||!host.vmms_running.yes()||!host.native_management_access.yes(){h.push(HyperVServiceOrAccessUnverified);}
 if host.backend!=BackendObservation::HyperVGeneration2Verified{h.push(SupportedBackendUnverified);}
 if !host.independent_data_root.yes(){h.push(IndependentDataRootUnverified);}
 if !matches!((host.available_ram_mib,plan.ram_mib.checked_add(HOST_RAM_RESERVE)),(Some(f),Some(r)) if f>=r){h.push(InsufficientHostRam);}
 if !matches!(host.logical_processor_count,Some(n) if plan.vcpus<=n){h.push(InsufficientHostCpu);}
 let profile=if plan.disk_bytes%GIB==0 {u32::try_from(plan.disk_bytes/GIB).ok().zip(u32::try_from(plan.ram_mib).ok()).and_then(|(disk_gib,ram_mib)|Resources{disk_gib,ram_mib}.checked())}else{None};
 let exact_iso=media.local_iso.as_ref().map(|l|l.byte_count).or(media.selection.exact_bytes).unwrap_or(GIB);
 // Virtual cap is not physical allocation. This is only a conservative
 // preparation budget; no statement that a clean installation fits.
 if !enough_storage(host.available_system_data_bytes,profile.and_then(|p|p.create_minimum(exact_iso))){h.push(InsufficientStorage);}
 let admin=!host.hyper_v_feature.yes()||!host.hypervisor_running.yes()||!host.vmms_running.yes()||!host.native_management_access.yes()||host.backend!=BackendObservation::HyperVGeneration2Verified;
 let mut c=m.clone();c.extend(local.iter().copied());c.extend(h.iter().copied());
 if plan.generation!=2{c.push(GuestGenerationInvalid);}
 if !plan.secure_boot.yes(){c.push(SecureBootUnverified);}
 if !plan.virtual_tpm_2.yes(){c.push(VirtualTpmUnverified);}
 if !(2..=32).contains(&plan.vcpus)||profile.is_none(){c.push(GuestCpuRamDiskInvalid);}
 if !valid_slot(&plan.data_slot){c.push(DataSlotInvalid);}
 if !plan.no_shared_host_folders.yes()||!plan.no_host_drives_or_devices.yes()||!plan.no_host_clipboard.yes()||!plan.no_unknown_samples.yes(){c.push(SharingOrUnknownSamplesUnverified);}
 match plan.network{
  NetworkPlan::Offline=>{},
  NetworkPlan::CleanSetupOnly=>if !consent.request_clean_install.as_ref().map_or(false,|x|x.accepted_clean_setup_network.yes()){c.push(CleanSetupNetworkConsentMissing);},
  _=>c.push(NetworkModeUnverified),
 }
 if !matches!((reference,consent.request_clean_install.as_ref()),(Some(r),Some(a)) if a.approved.yes()&&a.key==r.key&&same_hash(&a.sha256,r.sha256)&&a.plan==*plan&&time_valid(a.issued_unix,a.valid_until_unix,now_unix)){c.push(CleanInstallConsentMissing);}
 let may_request=reference.is_some()&&c.is_empty();
 let readiness=if media.key==MediaKey::NotChosen{Readiness::ChooseOfficialSku}
 else if reference.is_none(){Readiness::ReviewExactMedia}
 else if !licensed{Readiness::ReviewLicense}
 else if local_verified{if may_request{Readiness::ReadyToRequestCleanInstallOnly}else if c.iter().all(|b|matches!(b,CleanInstallConsentMissing|CleanSetupNetworkConsentMissing)){Readiness::ApproveCleanInstallRequest}else{Readiness::HostOrPlanBlocked}}
 else if media.local_iso.is_some(){Readiness::VerifyExistingIso}
 else if !valid_selection{Readiness::ReviewOfficialSelection}
 else if may_stage{Readiness::ReadyForDataOnlyAcquisition}
 else if d.iter().all(|b|*b==DownloadConsentMissing){Readiness::ApproveOfficialDownload}
 else{Readiness::HostOrPlanBlocked};
 GuestAssessment{readiness,official_landing_page:landing,media_reference:reference,host_blockers:h,
 media_blockers:m.into_iter().chain(local).collect(),download_blockers:d,clean_install_blockers:c,
 local_official_iso_verified:local_verified,user_admin_action_required:admin,user_admin_flow_permitted:host.user_permits_admin_flow,
 may_stage_official_media:may_stage,may_request_clean_install:may_request, may_enable_host_features:false,may_restart_host:false,malware_execution_enabled:false,
 independent_isolation_evidence_present:isolation.independent_security_review.yes()&&isolation.boundary_tests_on_separate_stand.yes()&&isolation.base_image_and_discard_validation.yes()}
}
