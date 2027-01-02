//! Resource selection and conservative budget math for a clean, persistent
//! Windows preview. These are policy limits, NOT a hard physical disk quota.
//! No I/O, VM operations, unknown files or sandbox attestation.
use serde::{Deserialize,Serialize};
pub const GIB:u64=1024*1024*1024;
pub const MIB:u64=1024*1024;
pub const MIN_DISK_GIB:u32=64;
pub const MAX_DISK_GIB:u32=256;
pub const MIN_RAM_MIB:u32=4096;
pub const MAX_RAM_MIB:u32=16384;
pub const HOST_RESERVE_GIB:u64=8;
pub const WATCHDOG_MARGIN_GIB:u64=2;
/// Planning budget, not a Microsoft-promised clean install size.
pub const INSTALL_WORK_BUDGET_GIB:u64=30;
pub const MIN_RESUME_BUDGET_GIB:u64=2;
pub const DYNAMIC_BLOCK_BYTES:u64=MIB;
pub const MAX_NORMALIZED_IOPS:u64=512;
pub const POLL_MS:u64=250;
pub const SETTINGS_FILENAME:&str="windows-clean-resources-v1.txt";
pub const BUDGET_LABEL_RU:&str="Виртуальный диск — предел внутри гостя. Реальный VHDX растёт по мере записи. Пауза при малом месте — программная мера, не гарантия физической квоты.";
pub const BUDGET_LABEL_EN:&str="Virtual disk is the guest capacity limit. The host VHDX grows as data is written. Low-space pause is a best-effort measure, not a hard physical quota.";

#[derive(Clone,Copy,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resources{pub disk_gib:u32,pub ram_mib:u32}
impl Default for Resources{fn default()->Self{Self{disk_gib:MIN_DISK_GIB,ram_mib:MIN_RAM_MIB}}}
impl Resources{
 pub const fn valid(self)->bool{self.disk_gib>=MIN_DISK_GIB&&self.disk_gib<=MAX_DISK_GIB&&self.ram_mib>=MIN_RAM_MIB&&self.ram_mib<=MAX_RAM_MIB&&self.ram_mib%1024==0}
 pub fn checked(self)->Option<Self>{self.valid().then_some(self)}
 pub fn virtual_bytes(self)->Option<u64>{self.checked().map(|r|u64::from(r.disk_gib)*GIB)}
 pub fn ram_bytes(self)->Option<u64>{self.checked().map(|r|u64::from(r.ram_mib)*MIB)}
 /// Includes a reserve for Hyper-V state/host memory, not just VHDX growth.
 pub fn pause_floor(self)->Option<u64>{self.ram_bytes()?.checked_add((HOST_RESERVE_GIB+WATCHDOG_MARGIN_GIB)*GIB)}
 pub fn create_minimum(self,iso_bytes:u64)->Option<u64>{
  if !(GIB..=20*GIB).contains(&iso_bytes){return None}
  self.pause_floor()?.checked_add(INSTALL_WORK_BUDGET_GIB*GIB)?.checked_add(iso_bytes)
 }
 pub fn create_lower_bound(self)->Option<u64>{self.create_minimum(GIB)}
 pub fn start_minimum(self)->Option<u64>{self.pause_floor()?.checked_add(MIN_RESUME_BUDGET_GIB*GIB)}
 pub fn required_free_ram_mib(self)->Option<u64>{self.checked().map(|r|u64::from(r.ram_mib)+2048)}
}
/// Fixed-size canonical record. No arbitrary paths, numeric overflow or
/// future schema accepted. Missing file is default; malformed file is error.
pub fn encode(p:Resources)->Option<Vec<u8>>{
 p.checked().map(|r|format!("FRACTURE_CLEAN_GUEST_RESOURCES_V1={:03},{:05}\n",r.disk_gib,r.ram_mib).into_bytes())
}
pub fn decode(bytes:&[u8])->Option<Resources>{
 let s=std::str::from_utf8(bytes).ok()?;
 let t=s.strip_prefix("FRACTURE_CLEAN_GUEST_RESOURCES_V1=")?.strip_suffix('\n')?;
 let (d,r)=t.split_once(',')?;
 if d.len()!=3||r.len()!=5||!d.bytes().all(|b|b.is_ascii_digit())||!r.bytes().all(|b|b.is_ascii_digit()){return None}
 let resources=Resources{disk_gib:d.parse().ok()?,ram_mib:r.parse().ok()?}.checked()?;
 (encode(resources)?.as_slice()==bytes).then_some(resources)
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum ResizePolicy{NoChange,RamOnly,ExpandDisk,ExpandAndRam,Blocked}
pub fn resize(current:Resources,wanted:Resources,stopped:bool)->ResizePolicy{
 use ResizePolicy::*;
 if !stopped||!current.valid()||!wanted.valid()||wanted.disk_gib<current.disk_gib{return Blocked}
 match (wanted.disk_gib>current.disk_gib,wanted.ram_mib!=current.ram_mib){(false,false)=>NoChange,(false,true)=>RamOnly,(true,false)=>ExpandDisk,(true,true)=>ExpandAndRam}
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct Budget{pub pause_floor_bytes:u64,pub initial_file_bytes:u64,pub growth_budget_bytes:u64,pub max_observed_file_bytes:u64}
pub fn start_budget(p:Resources,physical_free:u64,system_free:u64,initial_file:u64)->Option<Budget>{
 if system_free<HOST_RESERVE_GIB*GIB||physical_free<p.start_minimum()?||initial_file>p.virtual_bytes()?.checked_add(2*GIB)?{return None}
 let floor=p.pause_floor()?;
 // Do not spend headroom not observed at this session start. A growing host
 // free count never raises this session budget. Disk VHDX metadata is bounded
 // separately for policy; actual allocation still requires native validation.
 let by_free=physical_free.checked_sub(floor)?;
 let by_cap=p.virtual_bytes()?.checked_add(2*GIB)?.checked_sub(initial_file)?;
 let growth=by_free.min(by_cap);
 Some(Budget{pause_floor_bytes:floor,initial_file_bytes:initial_file,growth_budget_bytes:growth,max_observed_file_bytes:initial_file.checked_add(growth)?})
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum GuardDecision{Continue,PauseStorage,PauseBudget,PauseSystem,PauseUnknown,PauseConfiguration}
pub fn guard(b:Budget,target_free:Option<u64>,system_free:Option<u64>,vhdx_bytes:Option<u64>,config_unchanged:Option<bool>)->GuardDecision{
 use GuardDecision::*;
 let (Some(free),Some(system),Some(file),Some(same))=(target_free,system_free,vhdx_bytes,config_unchanged)else{return PauseUnknown};
 if !same||file<b.initial_file_bytes{return PauseConfiguration}
 if system<=HOST_RESERVE_GIB*GIB{return PauseSystem}
 if free<=b.pause_floor_bytes{return PauseStorage}
 if file>b.max_observed_file_bytes||(file==b.max_observed_file_bytes&&b.growth_budget_bytes>0){return PauseBudget}
 Continue
}
/// Informational lease only, not guest authorization or isolation evidence.
/// Partially written and stale records are rejected.
#[derive(Clone,Debug,Eq,PartialEq,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardLease {pub schema:u8,pub id:String,pub at:u64,pub samples:u64,pub available:u64,pub file_bytes:u64,pub growth_budget:u64}
impl GuardLease{
 pub fn parse(bytes:&[u8],now:u64)->Option<Self>{
  if bytes.is_empty()||bytes.len()>1024{return None}
  let x:Self=serde_json::from_slice(bytes).ok()?;
  let uuid=x.id.len()==36&&x.id.bytes().enumerate().all(|(i,c)|if [8,13,18,23].contains(&i){c==b'-'}else{c.is_ascii_hexdigit()})&&x.id!="00000000-0000-0000-0000-000000000000";
  if x.schema!=1||!uuid||x.at==0||x.at>now||now-x.at>5||x.file_bytes>(u64::from(MAX_DISK_GIB)+2)*GIB||x.growth_budget>(u64::from(MAX_DISK_GIB)+2)*GIB{return None}
  Some(x)
 }
}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn exact_limits_and_canonical_storage(){let d=Resources::default();assert!(d.valid());assert_eq!(decode(&encode(d).unwrap()),Some(d));for disk in [0,32,63,257,u32::MAX]{assert!(!Resources{disk_gib:disk,ram_mib:4096}.valid())}for ram in [0,3072,4095,4097,16385,u32::MAX]{assert!(!Resources{disk_gib:64,ram_mib:ram}.valid())}assert!(decode(b"FRACTURE_CLEAN_GUEST_RESOURCES_V1=064,04096\nX").is_none());assert!(decode(b"FRACTURE_CLEAN_GUEST_RESOURCES_V1=063,04096\n").is_none());assert!(decode(b"FRACTURE_CLEAN_GUEST_RESOURCES_V1=064,00001\n").is_none());assert_eq!(encode(Resources{disk_gib:256,ram_mib:16384}).unwrap().len(),encode(d).unwrap().len())}
 #[test]fn disk_virtual_not_allocated(){let a=Resources::default();let b=Resources{disk_gib:256,ram_mib:4096};assert_eq!(a.create_minimum(6*GIB),Some(50*GIB));assert_eq!(a.create_minimum(6*GIB),b.create_minimum(6*GIB));assert_eq!(a.virtual_bytes(),Some(64*GIB));assert_eq!(b.virtual_bytes(),Some(256*GIB));assert!(43*GIB<a.create_minimum(6*GIB).unwrap());assert!(60*GIB>=a.create_minimum(6*GIB).unwrap());assert!(a.create_minimum(0).is_none());assert!(a.create_minimum(u64::MAX).is_none())}
 #[test]fn fresh_lease_only_informational(){
 let good=br#"{"schema":1,"id":"93ecd130-834b-4de1-8a4b-cf51881aa53c","at":100,"samples":15,"available":123456,"file_bytes":100,"growth_budget":234567}"#;
 assert_eq!(GuardLease::parse(good,105).unwrap().samples,15);
 assert!(GuardLease::parse(good,106).is_none());assert!(GuardLease::parse(good,99).is_none());
 assert!(GuardLease::parse(&good[..good.len()-1],105).is_none());assert!(GuardLease::parse(&vec![b' ';1025],105).is_none());
 let mut v:serde_json::Value=serde_json::from_slice(good).unwrap();v["id"]=serde_json::json!("not-guid");
 assert!(GuardLease::parse(&serde_json::to_vec(&v).unwrap(),105).is_none())
 }
 #[test]fn stopped_expand_only(){let d=Resources::default();let big=Resources{disk_gib:80,ram_mib:8192};assert_eq!(resize(d,big,true),ResizePolicy::ExpandAndRam);assert_eq!(resize(big,d,true),ResizePolicy::Blocked);assert_eq!(resize(d,big,false),ResizePolicy::Blocked);assert_eq!(resize(d,Resources{disk_gib:64,ram_mib:8192},true),ResizePolicy::RamOnly);assert_eq!(resize(d,Resources{disk_gib:80,ram_mib:4096},true),ResizePolicy::ExpandDisk)}
 #[test]fn budget_floors_and_unknown(){let p=Resources::default();let b=start_budget(p,42*GIB,19*GIB,GIB).unwrap();assert_eq!(b.pause_floor_bytes,14*GIB);assert_eq!(b.growth_budget_bytes,28*GIB);assert_eq!(guard(b,Some(41*GIB),Some(19*GIB),Some(2*GIB),Some(true)),GuardDecision::Continue);assert_eq!(guard(b,Some(14*GIB),Some(19*GIB),Some(2*GIB),Some(true)),GuardDecision::PauseStorage);assert_eq!(guard(b,Some(42*GIB),Some(8*GIB),Some(2*GIB),Some(true)),GuardDecision::PauseSystem);assert_eq!(guard(b,Some(42*GIB),Some(19*GIB),Some(29*GIB),Some(true)),GuardDecision::PauseBudget);assert_eq!(guard(b,None,Some(19*GIB),Some(GIB),Some(true)),GuardDecision::PauseUnknown);assert_eq!(guard(b,Some(42*GIB),Some(19*GIB),Some(GIB),Some(false)),GuardDecision::PauseConfiguration);assert!(start_budget(p,15*GIB,19*GIB,GIB).is_none());assert!(start_budget(p,42*GIB,7*GIB,GIB).is_none())}
}
