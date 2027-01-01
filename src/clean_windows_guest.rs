//! Explicit clean Windows guest management CLI contract. A Windows guest is
//! persistent setup/desktop testing only, NEVER a sandbox for suspicious files.
//! No feature enablement, reboot, elevation, account operation or download here.
use crate::windows_guest_plan::{MediaKey,reviewed_reference,GIB};
use serde::{Deserialize,Serialize};
use std::{ffi::OsString,io,path::PathBuf};

pub const DISK_GIB:u64=64;
pub const RAM_MIB:u64=4096;
pub const CPU_COUNT:u32=2;
pub const RESERVE_GIB:u64=8;
pub const VM_NAME:&str="FRACTURE-Windows-Clean-Preview";
pub const ROOT_COMPONENT:&str="FRACTURE-Windows-Guest-Preview-v1";
pub const LICENSE_CONSENT:&str="--separately-licensed-clean-guest";
pub const CLEAN_CONSENT:&str="--clean-guest-only";
pub const EJECT_CONSENT:&str="--eject-clean-installer";
pub const OFF_CONSENT:&str="--confirm-poweroff-data-loss";
pub const BACKEND_SCRIPT:&str=include_str!("../scripts/hyperv-clean-guest-admin.ps1");

#[derive(Clone,Copy,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum Action { Check, Create, Start, Console, Eject, Poweroff }
impl Action {
 pub const fn name(self)->&'static str {match self {
 Self::Check=>"check",Self::Create=>"create",Self::Start=>"start",
 Self::Console=>"console",Self::Eject=>"eject",Self::Poweroff=>"poweroff"}}
}
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct Request {
 pub action:Action,pub volume:char,pub report:PathBuf,
 pub media:Option<MediaKey>,pub source_iso:Option<PathBuf>,
}
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidInput,
 "Expected a fixed-volume clean guest command; use --windows-guest help")}
pub const HELP:&str="--windows-guest check <D> <new.json>\n\
 --windows-guest create <D> <new.json> <ru-RU|en-US|en-International> <official-local.iso> --separately-licensed-clean-guest\n\
 --windows-guest start <D> <new.json> --clean-guest-only\n\
 --windows-guest console <D> <new.json> --clean-guest-only\n\
 --windows-guest eject <D> <new.json> --eject-clean-installer\n\
 --windows-guest poweroff <D> <new.json> --confirm-poweroff-data-loss\n\
 Requires existing authorized, elevated administrator session. Check is read-only except the new report. No UAC invocation, no download, no malware execution.";
pub fn parse(args:&[OsString])->io::Result<Request>{
 let action=match args.first().and_then(|s|s.to_str()){
 Some("check")=>Action::Check,Some("create")=>Action::Create,
 Some("start")=>Action::Start,Some("console")=>Action::Console,
 Some("eject")=>Action::Eject,Some("poweroff")=>Action::Poweroff,_=>return Err(bad())};
 let drive=args.get(1).and_then(|s|s.to_str()).ok_or_else(bad)?;
 // No UNC, alternate stream, drive relative path or escape from the fixed root.
 if drive.len()!=1||!drive.as_bytes()[0].is_ascii_alphabetic(){return Err(bad())}
 let volume=drive.as_bytes()[0].to_ascii_uppercase()as char;
 let report=PathBuf::from(args.get(2).ok_or_else(bad)?);
 if !report.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.to_ascii_lowercase().ends_with(".json")&&!s.chars().any(char::is_control)){return Err(bad())}
 let mut media=None;let mut source_iso=None;
 match action {
 Action::Check if args.len()==3=>{},
 Action::Create if args.len()==6&&args[5]==LICENSE_CONSENT=>{
 media=Some(match args[3].to_str(){Some("ru-RU")=>MediaKey::Retail26H2RuX64,Some("en-US")=>MediaKey::Retail26H2EnUsX64,Some("en-International")=>MediaKey::Retail26H2EnInternationalX64,_=>return Err(bad())});
 let path=PathBuf::from(&args[4]);
 if !path.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.to_ascii_lowercase().ends_with(".iso")&&!s.chars().any(char::is_control)){return Err(bad())}
 source_iso=Some(path);},
 Action::Start|Action::Console if args.len()==4&&args[3]==CLEAN_CONSENT=>{},
 Action::Eject if args.len()==4&&args[3]==EJECT_CONSENT=>{},
 Action::Poweroff if args.len()==4&&args[3]==OFF_CONSENT=>{},
 _=>return Err(bad())
 }
 Ok(Request{action,volume,report,media,source_iso})
}
pub fn pinned_hash(key:MediaKey)->Option<&'static str>{reviewed_reference(key).map(|r|r.sha256)}
pub fn required_free_bytes(iso_size:u64)->Option<u64>{
 if !(GIB..=20*GIB).contains(&iso_size){return None}
 (DISK_GIB+RESERVE_GIB).checked_mul(GIB)?.checked_add(iso_size)
}

#[derive(Clone,Debug,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Observation {
 pub schema:u8,pub action:Action,pub ok:bool,pub reason:String,
 pub state:String,pub vm_id:String,pub host_free_bytes:u64,pub host_free_ram_mib:u64,
 pub network_adapters:i32,pub enabled_integrations:i32,pub enhanced_session_disabled:bool,
 pub installed_os_verified:bool,pub isolation_attested:bool,pub malware_execution_enabled:bool,pub session_discard:bool,
}
impl Observation {
 pub fn blocked(action:Action,reason:&str)->Self{Self{schema:1,action,ok:false,
 reason:reason.into(),state:"unknown".into(),vm_id:String::new(),host_free_bytes:0,host_free_ram_mib:0,
 network_adapters:-1,enabled_integrations:-1,enhanced_session_disabled:false,
 installed_os_verified:false,isolation_attested:false,malware_execution_enabled:false,session_discard:false}}
 pub fn validate(self,expected:Action)->io::Result<Self>{
 let invalid=||io::Error::new(io::ErrorKind::InvalidData,"Untrusted or inconsistent clean guest report");
 if self.schema!=1||self.action!=expected||self.installed_os_verified||self.isolation_attested||self.malware_execution_enabled||self.session_discard||
 self.reason.is_empty()||self.reason.len()>500||self.reason.chars().any(char::is_control)||self.state.len()>80||self.state.chars().any(char::is_control)||
 !( -1..=1024).contains(&self.network_adapters)||!(-1..=1024).contains(&self.enabled_integrations)||
 (!self.vm_id.is_empty()&&!valid_id(&self.vm_id)){return Err(invalid())}
 if self.ok {
   match expected {
    Action::Check=>{
     if !self.enhanced_session_disabled||!matches!(self.state.as_str(),"not_created"|"off"|"running"){return Err(invalid())}
     if self.state!="not_created"&&(self.vm_id.is_empty()||self.network_adapters!=0||self.enabled_integrations!=0){return Err(invalid())}
     if self.state=="not_created"&&(!self.vm_id.is_empty()||self.network_adapters!=-1||self.enabled_integrations!=-1){return Err(invalid())}
    },
    Action::Poweroff=>if self.vm_id.is_empty()||self.state!="off"{return Err(invalid())},
    action=>{
    if self.vm_id.is_empty()||!self.enhanced_session_disabled||self.network_adapters!=0||self.enabled_integrations!=0||
    (matches!(action,Action::Create|Action::Eject)&&self.state!="off")||
    (matches!(action,Action::Start|Action::Console)&&self.state!="running"){return Err(invalid())}
    }
   }
 }
 Ok(self)
 }
}
fn valid_id(s:&str)->bool{s.len()==36&&s.bytes().enumerate().all(|(i,b)|if [8,13,18,23].contains(&i){b==b'-'}else{b.is_ascii_hexdigit()})&&s!="00000000-0000-0000-0000-000000000000"}
pub fn decode_report(raw:&[u8],expected:Action)->io::Result<Observation>{
 if raw.len()>4096{return Err(bad())}
 serde_json::from_slice::<Observation>(raw).map_err(io::Error::other)?.validate(expected)
}

#[cfg(test)]
mod tests {
 use super::*;
 fn request(v:&[&str])->io::Result<Request>{parse(&v.iter().map(OsString::from).collect::<Vec<_>>())}
 #[test]fn read_only_and_explicit_mutations(){
 assert_eq!(request(&["check","d","report.json"]).unwrap().volume,'D');
 for (op,yes) in [("start",CLEAN_CONSENT),("console",CLEAN_CONSENT),("eject",EJECT_CONSENT),("poweroff",OFF_CONSENT)]{
 assert!(request(&[op,"D","x.json"]).is_err());assert!(request(&[op,"D","x.json","--yes"]).is_err());assert!(request(&[op,"D","x.json",yes]).is_ok())}
 assert!(request(&["create","D","x.json","ru-RU","D:\\Win11.iso",LICENSE_CONSENT]).is_ok());
 }
 #[test]fn rejects_unreviewed_media_or_input(){
 for lang in ["evaluation","Enterprise","en-CA","latest","custom",""]{assert!(request(&["create","D","x.json",lang,"official.iso",LICENSE_CONSENT]).is_err())}
 for drive in ["D:","D:\\","\\\\server","../D","C;","2","é"]{assert!(request(&["check",drive,"x.json"]).is_err())}
 for op in ["scan","upload","import","net","delete","reset","enable","reboot","download","execute"]{assert!(request(&[op,"D","x.json"]).is_err())}
 assert!(request(&["create","D","x.json","ru-RU","sample.exe",LICENSE_CONSENT]).is_err());
 assert!(request(&["create","D","x.json","ru-RU","guest.iso","--yes"]).is_err());
 }
 #[test]fn exact_reviewed_pin_and_storage(){
 for key in [MediaKey::Retail26H2RuX64,MediaKey::Retail26H2EnUsX64,MediaKey::Retail26H2EnInternationalX64]{assert_eq!(pinned_hash(key).unwrap().len(),64)}
 assert!(pinned_hash(MediaKey::EnterpriseEvaluationNeedsReview).is_none());
 assert!(required_free_bytes(0).is_none());assert!(required_free_bytes(u64::MAX).is_none());
 assert_eq!(required_free_bytes(6*GIB),Some(78*GIB));assert!(46*GIB<required_free_bytes(6*GIB).unwrap());
 }
 fn success(action:Action,state:&str)->Observation{let mut o=Observation::blocked(action,"measured");o.ok=true;o.state=state.into();o.vm_id="93ecd130-834b-4de1-8a4b-cf51881aa53c".into();o.network_adapters=0;o.enabled_integrations=0;o.enhanced_session_disabled=true;o}
 #[test]fn reject_forged_or_unbounded_success(){
 let b=success(Action::Start,"running");assert!(b.clone().validate(Action::Start).is_ok());
 for which in 0..10{let mut a=b.clone();match which {0=>a.network_adapters=1,1=>a.enabled_integrations=1,2=>a.enhanced_session_disabled=false,3=>a.malware_execution_enabled=true,4=>a.isolation_attested=true,5=>a.installed_os_verified=true,6=>a.session_discard=true,7=>a.vm_id="oops".into(),8=>a.state="off".into(),_=>a.schema=9};assert!(a.validate(Action::Start).is_err())}
 assert!(b.validate(Action::Check).is_err());assert!(decode_report(&vec![b'x';4097],Action::Check).is_err())
 }
 #[test]fn report_roundtrip_and_blocked_not_success(){
 let o=Observation::blocked(Action::Create,"needs_storage");
 assert_eq!(decode_report(&serde_json::to_vec(&o).unwrap(),Action::Create).unwrap(),o);
 let mut s=serde_json::to_value(o).unwrap();s["extra"]=serde_json::json!(true);
 assert!(decode_report(&serde_json::to_vec(&s).unwrap(),Action::Create).is_err());
 let mut check=success(Action::Check,"not_created");check.vm_id.clear();check.network_adapters=-1;check.enabled_integrations=-1;
 assert!(check.validate(Action::Check).is_ok())
 }
}
