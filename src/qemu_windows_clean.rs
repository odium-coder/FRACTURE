//! Closed command/data policy for a private, CLEAN Windows 10 setup and
//! disposable desktop preview. Not a malware sandbox or isolation proof.
//! This module is portable; the Windows adapter must verify real local paths,
//! signed/pinned runtime leaf bytes, host WHPX and user consent before use.
use crate::{desktop,windows_guest_plan::{MediaKey,reviewed_reference},windows_guest_resources::{self as r,Resources,GIB}};
use serde::{Deserialize,Serialize};
use serde_json::{json,Value};
use std::{io::{self,Read,Seek,SeekFrom},path::{Path,PathBuf}};

pub const SLOT_DIR:&str="FRACTURE-QEMU-Win10-v1";
pub const PARENT:&str="parent.qcow2";
pub const CHILD:&str="child.qcow2";
pub const WINDOWS_DISK_DEVICE:&str="fracture-windows-disk";
pub const WINDOWS_INSTALL_DEVICE:&str="fracture-windows-install";
pub const OWNER:&str="owner.json";
pub const SEALED:&str="sealed.json";
pub const OP_LOCK:&str="operation.lock";
pub const TOOL_DIR:&str="qemu-image-util-msys2-ucrt64-11.2.0-1";
pub const TOOL_EXE:&str="qemu-img.exe";
pub const TOOL_SIZE:u64=1_993_121;
pub const TOOL_SHA256:&str="b103d2168160bb9acedb681d8ff958628f28d4f803b2a9a133c1228ae41f6774";
pub const TOOL_PACKAGE:&str="mingw-w64-ucrt-x86_64-qemu-image-util-11.2.0-1-any.pkg.tar.zst";
pub const TOOL_PACKAGE_SHA256:&str="310e9ca84d22f90e8b47e43ed8c7e8eb9977955d15affdfbb99a9fad3269f8f2";
pub const TOOL_PACKAGE_SIZE:u64=882_756;
pub const TOOL_SIGNATURE_SIZE:u64=566;
pub const TOOL_SIGNATURE_SHA256:&str="faf11873890720b793531d3455cf63a2f82c9cc3558413bc0b355fea81f42fa6";
pub const TOOL_SIGNER:&str="5F944B027F7FE2091985AA2EFA11531AA0AA7F57";
pub const TOOL_HOST:&str="repo.msys2.org";
pub const TOOL_REQUEST:&str="/mingw/ucrt64/mingw-w64-ucrt-x86_64-qemu-image-util-11.2.0-1-any.pkg.tar.zst";
pub const TOOL_SIG_REQUEST:&str="/mingw/ucrt64/mingw-w64-ucrt-x86_64-qemu-image-util-11.2.0-1-any.pkg.tar.zst.sig";
pub const TOOL_URL:&str="https://repo.msys2.org/mingw/ucrt64/mingw-w64-ucrt-x86_64-qemu-image-util-11.2.0-1-any.pkg.tar.zst";
pub const TOOL_LEAF:&str="ucrt64/bin/qemu-img.exe";
/// Package and detached-signature identities were verified against the
/// independently pinned MSYS2 signer during development. Runtime download
/// must reproduce these exact bytes; this is not a fresh GPG revocation check.
pub fn pinned_bytes(bytes:&[u8],size:u64,expected:&str)->bool{
 use sha2::{Sha256,Digest};bytes.len()as u64==size&&hex(expected)&&format!("{:x}",Sha256::digest(bytes))==expected
}
/// A small, exact official MSYS2 HTTP response. No redirects, duplicate
/// content lengths, compressed transfer, ranges or ambiguous framing.
pub fn component_response(status:u32,headers:&str,expected:u64)->bool{
 if status!=200||headers.len()>32768||!matches!(expected,TOOL_PACKAGE_SIZE|TOOL_SIGNATURE_SIZE){return false}
 let mut length=None;let mut encoding=false;
 for line in headers.split("\r\n").skip(1){
  if line.is_empty(){continue}
  let Some((name,value))=line.split_once(':')else{return false};let name=name.to_ascii_lowercase();let value=value.trim();
  match name.as_str(){
   "content-length"=>{if length.is_some()||value.is_empty()||!value.bytes().all(|b|b.is_ascii_digit()){return false}let Ok(v)=value.parse::<u64>()else{return false};length=Some(v);},
   "content-encoding"=>{if encoding||!value.eq_ignore_ascii_case("identity"){return false}encoding=true;},
   "transfer-encoding"|"content-range"|"location"=>return false,
   _=>{}
  }
 }
 length==Some(expected)
}

pub const RUNTIME_ID:&str="qemu-msys2-ucrt64-11.2.0-1";
pub const MAX_CORES:u32=8;
pub const MAX_RECORD:usize=2048;
fn bad(s:&str)->io::Error {desktop::bad(s)}
#[derive(Clone,Copy,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {pub resources:Resources,pub cores:u32}
impl Profile {
 pub fn valid(self)->bool{self.resources.valid()&&(1..=MAX_CORES).contains(&self.cores)}
 pub fn host_ok(self,available_ram:u64,logical_cpus:u32)->bool{
   self.valid()&&self.resources.required_free_ram_mib().is_some_and(|n|available_ram>=n)&&logical_cpus>=2&&self.cores<=logical_cpus-1
 }
 pub fn virtual_bytes(self)->Option<u64>{if self.valid(){self.resources.virtual_bytes()}else{None}}
}
impl Default for Profile{fn default()->Self{Self{resources:Resources::default(),cores:2}}}
/// Read-only, UI-only storage hints. Never authorizes any disk operation.
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum SlotHint{Empty,Unfinished(MediaKey),Sealed,Unconfirmed}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct VolumeHint{pub volume:char,pub free_bytes:u64,pub slot:SlotHint}
fn valid_choices(choices:&[VolumeHint])->bool{
 if choices.len()>26{return false}
 let mut mask=0u32;
 for d in choices{if !d.volume.is_ascii_uppercase(){return false}let bit=1u32<<(d.volume as u8-b'A');if mask&bit!=0{return false}mask|=bit;}
 true
}
fn best_empty(choices:&[VolumeHint],preferred:Option<char>,minimum:u64)->Option<char>{
 let suitable=|d:&&VolumeHint|d.slot==SlotHint::Empty&&d.free_bytes>=minimum;
 if let Some(v)=preferred{if choices.iter().filter(suitable).any(|d|d.volume==v){return Some(v)}}
 choices.iter().filter(suitable).max_by(|a,b|a.free_bytes.cmp(&b.free_bytes).then_with(||b.volume.cmp(&a.volume))).map(|d|d.volume)
}
/// A single independently owned slot is a useful default. Multiple existing
/// slots require a user choice. The largest confirmed empty volume is only
/// a suggestion for a new slot; a blocked/unconfirmed slot is never selected
/// automatically. A manual selection is retained even if preflight fails.
pub fn recommended_manager_volume(choices:&[VolumeHint],explicit:Option<char>)->Option<char>{
 if !valid_choices(choices){return None}
 if let Some(v)=explicit{return choices.iter().any(|d|d.volume==v).then_some(v)}
 let mut owned=choices.iter().filter(|d|matches!(d.slot,SlotHint::Unfinished(_)|SlotHint::Sealed));
 if let Some(d)=owned.next(){return owned.next().is_none().then_some(d.volume)}
 best_empty(choices,None,0)
}
/// When an actual ISO was chosen, propose a unique same-media unfinished
/// slot, or an empty NTFS target with the required *post-ISO* free space.
pub fn recommended_setup_volume(choices:&[VolumeHint],media:MediaKey,iso_volume:Option<char>,explicit:Option<char>,resources:Resources)->Option<char>{
 if !valid_choices(choices)||!media.is_win10(){return None}
 let minimum=install_minimum(resources)?;
 if let Some(v)=explicit{return choices.iter().any(|d|d.volume==v).then_some(v)}
 let mut resumable=choices.iter().filter(|d|d.slot==SlotHint::Unfinished(media));
 if let Some(d)=resumable.next(){return resumable.next().is_none().then_some(d.volume)}
 // If no drive meets the planning budget, still show a real empty volume
 // and its deficit. Runtime and independent preflight remain decisive.
 best_empty(choices,iso_volume,minimum).or_else(||best_empty(choices,None,0))
}

/// A failed qemu-img transaction can undo only its newly created,
/// still-uncommitted file after the exact writer process is confirmed exited.
pub const fn failed_creation_cleanup_allowed(uncommitted_reservation:bool,writer_exit_confirmed:bool)->bool{uncommitted_reservation&&writer_exit_confirmed}
/// Child stderr and QMP error descriptions may include private absolute
/// paths, account names, or arbitrary text. Report only fixed category
/// hints and presence, not excerpts; keywords are not a proven root cause.
#[derive(Debug,Clone,Eq,PartialEq,Serialize,Default)]
pub struct OwnedQemuDiagnostic{pub observed:bool,pub categories:Vec<&'static str>,pub raw_text_included:bool}
pub fn classify_owned_diagnostic(input:&str)->OwnedQemuDiagnostic{
 // The caller's private tail is bounded; cap arbitrary direct input too.
 let t=input.chars().take(PROCESS_DIAGNOSTIC_BYTES).collect::<String>().to_ascii_lowercase();
 let observed=!t.trim().is_empty();let mut categories=Vec::new();
 let fault=t.contains("failed")||t.contains("error")||t.contains("could not")||t.contains("cannot");
 if t.contains("whpx")&&fault{
  if t.contains("mmio")&&t.contains("emulat"){categories.push("whpx-mmio-emulation-error")}
  else if t.contains("virtual processor")||t.contains("vcpu")||t.contains("whvrunvirtualprocessor"){categories.push("whpx-vcpu-execution-error")}
  else{categories.push("whpx-other-error")}
 }
 if fault&&(t.contains("pflash")||t.contains("firmware")||t.contains("edk2")||t.contains("ovmf")){categories.push("firmware-initialization-hint")}
 if t.contains("permission denied")||t.contains("sharing violation")||t.contains("access is denied")||t.contains("could not open")||t.contains("failed to open"){categories.push("file-open-or-sharing-hint")}
 if t.contains("not enough memory")||t.contains("out of memory")||t.contains("cannot allocate memory"){categories.push("memory-resource-hint")}
 if fault&&(t.contains("sdl")||t.contains("display")){categories.push("display-initialization-hint")}
 if t.contains("no space left")||t.contains("disk full")||t.contains("not enough space"){categories.push("storage-space-hint")}
 if observed&&categories.is_empty(){categories.push("unclassified-owned-diagnostic")}
 OwnedQemuDiagnostic{observed,categories,raw_text_included:false}
}
/// Only constants can leave this boundary, including unrecognized QMP
/// operation/error classes. Never interpolate child-supplied descriptions.
pub fn safe_qmp_error(op:&str,error:&Value)->String{
 let op=match op{
  "qmp_capabilities"=>"qmp_capabilities","query-status"=>"query-status","query-memory-size-summary"=>"query-memory-size-summary",
  "query-accelerators"=>"query-accelerators","query-named-block-nodes"=>"query-named-block-nodes","query-block"=>"query-block","query-rx-filter"=>"query-rx-filter",
  "cont"=>"cont","system_powerdown"=>"system_powerdown","stop"=>"stop","quit"=>"quit","blockdev-change-medium"=>"blockdev-change-medium",
  "screendump"=>"screendump","send-key"=>"send-key",_=>"fixed action",
 };
 let class=match error["class"].as_str(){
  Some("GenericError")=>"GenericError",Some("CommandNotFound")=>"CommandNotFound",Some("DeviceNotActive")=>"DeviceNotActive",
  Some("DeviceNotFound")=>"DeviceNotFound",Some("KVMMissingCap")=>"KVMMissingCap",Some("PermissionDenied")=>"PermissionDenied",
  Some("InvalidParameter")=>"InvalidParameter",Some("InvalidParameterType")=>"InvalidParameterType",_=>"unclassified error",
 };
 let summary=classify_owned_diagnostic(error["desc"].as_str().unwrap_or(""));
 if summary.observed{format!("QMP {op}: {class}; diagnostic hints: {} (raw text withheld)",summary.categories.join(", "))}
 else{format!("QMP {op}: {class} (no diagnostic text)")}
}
/// Bounded, private diagnostic tail for owned-process stderr. No raw child
/// content leaves this in-memory buffer or is saved to a report.
pub const PROCESS_DIAGNOSTIC_BYTES:usize=8192;
#[derive(Default)]
pub struct DiagnosticTail{bytes:std::collections::VecDeque<u8>,omitted:bool}
impl DiagnosticTail{
 pub fn push(&mut self,data:&[u8]){
  if data.len()>=PROCESS_DIAGNOSTIC_BYTES{
   self.omitted|=!self.bytes.is_empty()||data.len()>PROCESS_DIAGNOSTIC_BYTES;
   self.bytes.clear();self.bytes.extend(&data[data.len()-PROCESS_DIAGNOSTIC_BYTES..]);return
  }
  let extra=(self.bytes.len()+data.len()).saturating_sub(PROCESS_DIAGNOSTIC_BYTES);
  if extra>0{self.bytes.drain(..extra);self.omitted=true}
  self.bytes.extend(data);
 }
 pub fn evidence(&self)->OwnedQemuDiagnostic{
  let bytes=self.bytes.iter().copied().collect::<Vec<_>>();
  classify_owned_diagnostic(&String::from_utf8_lossy(&bytes))
 }
}
impl OwnedQemuDiagnostic{
 pub fn display(&self)->String{
  if self.observed{format!("Diagnostic hints: {} (raw text withheld)",self.categories.join(", "))}else{String::new()}
 }
}
/// Existing ISO is read in place, never copied. Unlike Hyper-V import, its
/// already allocated bytes are not counted twice in new-image budget.
pub fn install_minimum(resources:Resources)->Option<u64>{setup_minimum(resources,None)}
/// Credit only host-measured allocation in the independently verified, owned,
/// unsealed parent's qcow2. Do not credit logical/sparse file length, virtual
/// capacity, a user-entered amount or another disk. Always reserve at least
/// the existing resume headroom, guest RAM and watchdog/system reserves.
pub fn setup_minimum(resources:Resources,owned_allocation:Option<u64>)->Option<u64>{
 let limit=resources.virtual_bytes()?.checked_add(2*GIB)?;
 let allocation=owned_allocation.unwrap_or(0);
 if allocation>limit{return None}
 let remaining=(r::INSTALL_WORK_BUDGET_GIB*GIB).saturating_sub(allocation);
 resources.pause_floor()?.checked_add(remaining.max(r::MIN_RESUME_BUDGET_GIB*GIB))
}
pub fn install_space(resources:Resources,space:crate::windows_iso_preflight::Space)->bool{
 setup_space(resources,space,None)
}
pub fn setup_space(resources:Resources,space:crate::windows_iso_preflight::Space,owned_allocation:Option<u64>)->bool{
 setup_minimum(resources,owned_allocation).is_some_and(|f|space.free>=f)&&space.system_free>=r::HOST_RESERVE_GIB*GIB&&resources.required_free_ram_mib().is_some_and(|m|space.available_ram_mib>=m)
}
pub fn slot(volume:char)->Option<PathBuf>{volume.is_ascii_uppercase().then(||PathBuf::from(format!("{volume}:\\{SLOT_DIR}")))}
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|matches!(b,b'0'..=b'9'|b'a'..=b'f'))}
fn token(s:&str)->bool{s.len()==32&&s.bytes().all(|b|matches!(b,b'0'..=b'9'|b'a'..=b'f'))&&s.bytes().any(|b|b!=b'0')}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ownership {
 schema:u8,pub id:String,pub volume:char,pub media_token:String,pub iso_sha256:String,pub profile:Profile,
 runtime:String,image_tool:String,
}
impl Ownership{
 pub fn new(id:String,volume:char,media:MediaKey,profile:Profile)->Option<Self>{
  let pin=reviewed_reference(media)?;
  let record=Self{schema:1,id,volume,media_token:media.backend_token()?.into(),iso_sha256:pin.sha256.into(),profile,runtime:RUNTIME_ID.into(),image_tool:TOOL_SHA256.into()};
  record.valid().then_some(record)
 }
 pub fn media(&self)->Option<MediaKey>{let k=MediaKey::from_backend_token(&self.media_token)?;k.is_win10().then_some(k)}
 pub fn valid(&self)->bool{self.schema==1&&token(&self.id)&&self.volume.is_ascii_uppercase()&&self.profile.valid()&&self.runtime==RUNTIME_ID&&self.image_tool==TOOL_SHA256&&self.media().and_then(reviewed_reference).is_some_and(|p|p.sha256==self.iso_sha256)}
 pub fn encode(&self)->Option<Vec<u8>>{self.valid().then(||serde_json::to_vec(self).ok()).flatten()}
 pub fn parse(b:&[u8])->Option<Self>{if b.len()>MAX_RECORD{return None}let r:Self=serde_json::from_slice(b).ok()?;(r.encode()?.as_slice()==b).then_some(r)}
}
#[derive(Clone,Copy,Debug,Default,Eq,PartialEq)]
pub struct ShutdownEvidence{pub guest_shutdown_event:bool,pub stopped_status:bool,pub process_exited_cleanly:bool,pub guard_intervened:bool}
impl ShutdownEvidence{pub fn complete(self)->bool{self.guest_shutdown_event&&self.stopped_status&&self.process_exited_cleanly&&!self.guard_intervened}}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sealed {
 schema:u8,pub id:String,pub parent_size:u64,pub parent_sha256:String,
 pub install_confirmed_by_user:bool,
}
impl Sealed{
 /// Record is possible only after observed shutdown (not mere process exit),
 /// separately confirmed completed setup and exact whole-parent hash.
 pub fn new(o:&Ownership,witness:ShutdownEvidence,completed:bool,size:u64,sha256:String)->Option<Self>{
   if !witness.complete()||!completed{return None}
   let s=Self{schema:1,id:o.id.clone(),parent_size:size,parent_sha256:sha256,install_confirmed_by_user:true};
   s.valid(o).then_some(s)
 }
 fn valid(&self,o:&Ownership)->bool{
   o.valid()&&self.schema==1&&self.id==o.id&&self.install_confirmed_by_user&&self.parent_size>=65536&&o.profile.virtual_bytes().is_some_and(|v|self.parent_size<=v+2*GIB)&&hex(&self.parent_sha256)
 }
 pub fn encode(&self,o:&Ownership)->Option<Vec<u8>>{self.valid(o).then(||serde_json::to_vec(self).ok()).flatten()}
 pub fn parse(b:&[u8],o:&Ownership)->Option<Self>{if b.len()>MAX_RECORD{return None}let s:Self=serde_json::from_slice(b).ok()?;(s.encode(o)?.as_slice()==b).then_some(s)}
}

/// This is a constrained header sanity/chain check, not a full qcow2 parser.
/// QEMU receives explicit format, named block nodes and trusted backing path.
pub fn qcow2_header(mut file:impl Read+Seek,length:u64,capacity:u64,expected_backing:Option<&str>)->io::Result<()>{
 if length<65536||length>capacity.checked_add(2*GIB).ok_or_else(||bad("capacity"))?{return Err(bad("qcow size bound"))}
 let mut h=[0u8;104];file.seek(SeekFrom::Start(0))?;file.read_exact(&mut h)?;
 let u32at=|o|u32::from_be_bytes(h[o..o+4].try_into().unwrap());
 let u64at=|o|u64::from_be_bytes(h[o..o+8].try_into().unwrap());
 let off=u64at(8);let bytes=u32at(16)as u64;let bits=u32at(20);let hdr=u32at(100)as u64;
 if &h[..4]!=b"QFI\xfb"||u32at(4)!=3||!(9..=21).contains(&bits)||u64at(24)!=capacity||u32at(32)!=0||u32at(60)!=0||u64at(64)!=0||u64at(72)!=0||hdr<104||hdr>1u64<<bits{return Err(bad("qcow header not clean fixed v3"))}
 let cluster=1u64<<bits;
 match expected_backing{
  None=>if off!=0||bytes!=0{return Err(bad("unexpected backing file"))},
  Some(path)=>{
   if path.is_empty()||bytes!=path.len()as u64||bytes>4096||off<hdr||off.checked_add(bytes).is_none_or(|e|e>cluster||e>length){return Err(bad("backing header boundary"))}
   let mut actual=vec![0u8;bytes as usize];file.seek(SeekFrom::Start(off))?;file.read_exact(&mut actual)?;
   if actual!=path.as_bytes(){return Err(bad("backing path mismatch"))}
  }
 }
 Ok(())
}
fn text(path:&Path)->io::Result<&str>{
 path.to_str().filter(|s|path.is_absolute()&&!s.is_empty()&&!s.contains(['\0','\r','\n'])).ok_or_else(||bad("absolute local Unicode path required"))
}
fn named(path:&Path,name:&str)->io::Result<String>{if path.file_name().and_then(|x|x.to_str())!=Some(name){return Err(bad("unexpected managed filename"))}Ok(text(path)?.to_owned())}
fn disk_size(profile:Profile)->io::Result<u64>{profile.virtual_bytes().ok_or_else(||bad("resource profile"))}
pub enum ImageCreate<'a>{Parent{target:&'a Path},Child{parent:&'a Path,target:&'a Path}}
/// Arguments exclude the executable. Native caller obtains exact approved
/// qemu-img.exe and confirms new destination, parent identity, no overwrite.
pub fn image_create_args(profile:Profile,kind:ImageCreate<'_>)->io::Result<Vec<String>>{
 let size=disk_size(profile)?;
 let mut a=["create","-f","qcow2","-o","compat=1.1,preallocation=off"].map(str::to_owned).to_vec();
 match kind{
  ImageCreate::Parent{target}=>{a.push(named(target,PARENT)?);a.push(size.to_string());}
  ImageCreate::Child{parent,target}=>{
   if parent==target{return Err(bad("child must be separate"))}
   a.extend(["-F".into(),"qcow2".into(),"-b".into(),named(parent,PARENT)?,named(target,CHILD)?]);
  }
 }
 Ok(a)
}
pub enum Boot<'a>{Setup{iso:&'a Path,parent:&'a Path,first:bool},Disposable{parent:&'a Path,child:&'a Path}}
fn block(a:&mut Vec<String>,v:Value){a.push("-blockdev".into());a.push(v.to_string());}
fn file(a:&mut Vec<String>,name:&str,path:&Path,ro:bool)->io::Result<()>{
 block(a,json!({"driver":"file","node-name":name,"filename":text(path)?,"read-only":ro}));Ok(())
}
fn format(a:&mut Vec<String>,kind:&str,name:&str,file:&str,ro:bool,backing:Option<&str>){
 let mut v=json!({"driver":kind,"node-name":name,"file":file,"read-only":ro});
 if kind=="qcow2"{v["backing"]=backing.map(Value::from).unwrap_or(Value::Null);}
 block(a,v);
}
/// Fixed hardware. Windows 10's built-in BIOS/IDE storage and standard VGA
/// avoid VirtIO drivers for this development preview. WHPX only, NO automatic
/// software fallback. No network, guest agent, USB controller/passthrough,
/// shared filesystem, clipboard, audio, VNC/SPICE or arbitrary QMP endpoint.
pub fn windows_args(runtime:&Path,profile:Profile,boot:Boot<'_>)->io::Result<Vec<String>>{
 disk_size(profile)?;
 let path=|r:&str|text(&runtime.join(r)).map(str::to_owned);
 let mut a=vec![path(desktop::RUNTIME_EXE)?];
 a.extend(["-no-user-config","-nodefaults","-machine","pc,usb=off","-accel","whpx","-cpu","host","-smp"].map(str::to_owned));
 a.push(format!("cores={},sockets=1,threads=1",profile.cores));a.push("-m".into());a.push(format!("{}M",profile.resources.ram_mib));
 a.extend(["-nic","none","-serial","none","-parallel","none","-monitor","none","-qmp","stdio","-display","sdl,gl=off","-S","-no-shutdown","-device"].map(str::to_owned));
 a.push(format!("VGA,romfile={}",path(desktop::VIDEO_BIOS)?.replace(',',",,")));
 a.extend(["-bios".into(),path(desktop::BIOS)?,"-L".into(),path(desktop::RUNTIME_DIR)?]);
 match boot{
  Boot::Setup{iso,parent,first}=>{
    if iso.extension().and_then(|v|v.to_str()).is_none_or(|v|!v.eq_ignore_ascii_case("iso")){return Err(bad("ISO path"))}
    named(parent,PARENT)?;
    file(&mut a,"install-file",iso,true)?;format(&mut a,"raw","install-media","install-file",true,None);
    file(&mut a,"disk-file",parent,false)?;format(&mut a,"qcow2","win-disk","disk-file",false,None);
    a.extend(["-device".into(),format!("ide-hd,id={WINDOWS_DISK_DEVICE},drive=win-disk,bus=ide.0,unit=0"),"-device".into(),format!("ide-cd,id={WINDOWS_INSTALL_DEVICE},drive=install-media,bus=ide.1,unit=0"),"-boot".into(),if first{"once=d,order=c,menu=on"}else{"order=cd,menu=on"}.into()]);
  }
  Boot::Disposable{parent,child}=>{
    if parent==child{return Err(bad("separate writable child required"))}
    named(parent,PARENT)?;named(child,CHILD)?;
    file(&mut a,"parent-file",parent,true)?;format(&mut a,"qcow2","win-parent","parent-file",true,None);
    file(&mut a,"child-file",child,false)?;format(&mut a,"qcow2","win-disk","child-file",false,Some("win-parent"));
    a.extend(["-device".into(),format!("ide-hd,id={WINDOWS_DISK_DEVICE},drive=win-disk,bus=ide.0,unit=0"),"-boot".into(),"order=c,menu=off".into()]);
    a.extend(crate::guest_ingress::drive_args()); // empty read-only optical slot, clean disposable demo only
  }
 }
 Ok(a)
}
/// Independent observation from query-named-block-nodes. Reject unexpected
/// named user disk nodes, wrong driver and any parent/ISO writable bit.
pub fn block_nodes_ok(v:&Value,setup:bool)->bool{
 let expected=if setup{[("install-file","file",true),("install-media","raw",true),("disk-file","file",false),("win-disk","qcow2",false)]}
 else{[("parent-file","file",true),("win-parent","qcow2",true),("child-file","file",false),("win-disk","qcow2",false)]};
 let Some(nodes)=v.as_array()else{return false};
 if nodes.len()!=expected.len(){return false}
 expected.iter().all(|(name,driver,ro)|nodes.iter().filter(|v|v.get("node-name").and_then(Value::as_str)==Some(*name)&&v.get("drv").and_then(Value::as_str)==Some(*driver)&&v.get("ro").and_then(Value::as_bool)==Some(*ro)).count()==1)
}
/// Actual named graph identity expected after the caller pins the official
/// ISO and managed disk handles. File-node logical length can change while
/// QCOW2 allocates clusters; its bounded size is not physical free-space
/// evidence. The sealed backing's file length is independently pinned.
#[derive(Clone,Copy,Debug)]
pub enum BlockGraph<'a>{
 Setup{iso:&'a str,iso_bytes:u64,parent:&'a str,capacity:u64},
 Disposable{parent:&'a str,parent_file_bytes:u64,child:&'a str,capacity:u64},
}
fn graph_path(p:&str)->bool{!p.is_empty()&&p.len()<=32760*4&&!p.contains(['\0','\r','\n'])}
fn graph_capacity(cap:u64)->bool{(u64::from(r::MIN_DISK_GIB)*GIB..=u64::from(r::MAX_DISK_GIB)*GIB).contains(&cap)&&cap%GIB==0}
fn file_capacity(n:u64,cap:u64)->bool{(65536..=cap.saturating_add(2*GIB)).contains(&n)}
fn absent(v:&Value,k:&str)->bool{v.get(k).is_none_or(Value::is_null)}
fn exact_node(node:&Value,name:&str,driver:&str,readonly:bool,path:&str,depth:u64,bytes:impl Fn(u64)->bool)->bool{
 node["node-name"].as_str()==Some(name)&&node["drv"].as_str()==Some(driver)&&node["ro"].as_bool()==Some(readonly)&&
 node["backing_file_depth"].as_u64()==Some(depth)&&node["file"].as_str()==Some(path)&&
 node["image"]["filename"].as_str()==Some(path)&&node["image"]["format"].as_str()==Some(driver)&&
 node["image"]["virtual-size"].as_u64().is_some_and(bytes)&&
 (depth!=0||(absent(node,"backing_file")&&absent(&node["image"],"backing-filename")&&absent(&node["image"],"full-backing-filename")&&absent(&node["image"],"backing-image")))
}
fn observed_backing(node:&Value,parent:&str,cap:u64)->bool{
 let im=&node["image"];let backing=&im["backing-image"];
 node["backing_file"].as_str()==Some(parent)&&im["backing-filename"].as_str()==Some(parent)&&im["full-backing-filename"].as_str()==Some(parent)&&im["backing-filename-format"].as_str()==Some("qcow2")&&
 backing["filename"].as_str()==Some(parent)&&backing["virtual-size"].as_u64()==Some(cap)&&backing["format"].as_str()==Some("qcow2")&&absent(backing,"backing-image")&&absent(backing,"backing-filename")&&absent(backing,"full-backing-filename")
}
pub fn block_graph_ok(v:&Value,expected:BlockGraph<'_>)->bool{
 let Some(nodes)=v.as_array()else{return false};
 if nodes.len()!=4{return false}
 let setup=matches!(expected,BlockGraph::Setup{..});
 if !block_nodes_ok(v,setup){return false}
 let node=|name:&str|nodes.iter().find(|x|x["node-name"].as_str()==Some(name)).unwrap_or(&Value::Null);
 match expected{
  BlockGraph::Setup{iso,iso_bytes,parent,capacity}=>{
   graph_path(iso)&&graph_path(parent)&&iso!=parent&&iso_bytes>0&&iso_bytes<=crate::windows_iso_preflight::MAX_ISO&&graph_capacity(capacity)&&
   exact_node(node("install-file"),"install-file","file",true,iso,0,|n|n==iso_bytes)&&
   exact_node(node("install-media"),"install-media","raw",true,iso,0,|n|n==iso_bytes)&&
   exact_node(node("disk-file"),"disk-file","file",false,parent,0,|n|file_capacity(n,capacity))&&
   exact_node(node("win-disk"),"win-disk","qcow2",false,parent,0,|n|n==capacity)
  },
  BlockGraph::Disposable{parent,parent_file_bytes,child,capacity}=>{
   graph_path(parent)&&graph_path(child)&&parent!=child&&graph_capacity(capacity)&&file_capacity(parent_file_bytes,capacity)&&
   exact_node(node("parent-file"),"parent-file","file",true,parent,0,|n|n==parent_file_bytes)&&
   exact_node(node("win-parent"),"win-parent","qcow2",true,parent,0,|n|n==capacity)&&
   exact_node(node("child-file"),"child-file","file",false,child,0,|n|file_capacity(n,capacity))&&
   exact_node(node("win-disk"),"win-disk","qcow2",false,child,1,|n|n==capacity)&&observed_backing(node("win-disk"),parent,capacity)
  }
 }
}
/// Second independent QMP observation: named nodes alone do not prove
/// the actual configured IDE attachment roles. Exactly one writable disk and
/// exactly one read-only setup CD OR empty inbound drive are required.
fn qdev_is(v:&Value,id:&str)->bool{
 v["qdev"].as_str().is_some_and(|s|s==id||s.strip_prefix("/machine/peripheral/")==Some(id))
}
pub fn block_attachments_ok(v:&Value,expected:BlockGraph<'_>)->bool{
 let Some(entries)=v.as_array()else{return false};
 if entries.len()!=2{return false}
 let mut disks=entries.iter().filter(|v|qdev_is(v,WINDOWS_DISK_DEVICE));
 let Some(disk)=disks.next()else{return false};
 if disks.next().is_some()||disk["device"].as_str()!=Some("")||disk["removable"].as_bool()!=Some(false){return false}
 let inserted=&disk["inserted"];
 match expected{
  BlockGraph::Setup{iso,iso_bytes,parent,capacity}=>{
   if !graph_capacity(capacity)||!graph_path(iso)||!graph_path(parent)||iso==parent||iso_bytes==0||iso_bytes>crate::windows_iso_preflight::MAX_ISO{return false}
   let mut cds=entries.iter().filter(|v|qdev_is(v,WINDOWS_INSTALL_DEVICE));
   let Some(cd)=cds.next()else{return false};
   cds.next().is_none()&&cd["device"].as_str()==Some("")&&cd["removable"].as_bool()==Some(true)&&cd["tray_open"].as_bool()==Some(false)&&
   exact_node(inserted,"win-disk","qcow2",false,parent,0,|n|n==capacity)&&
   exact_node(&cd["inserted"],"install-media","raw",true,iso,0,|n|n==iso_bytes)
  },
  BlockGraph::Disposable{parent,parent_file_bytes,child,capacity}=>{
   use crate::guest_ingress as i;
   if !graph_capacity(capacity)||!graph_path(parent)||!graph_path(child)||parent==child||!file_capacity(parent_file_bytes,capacity){return false}
   let mut cds=entries.iter().filter(|v|qdev_is(v,i::DEVICE));
   let Some(cd)=cds.next()else{return false};
   cds.next().is_none()&&cd["device"].as_str()==Some(i::DRIVE)&&cd["removable"].as_bool()==Some(true)&&cd.get("inserted").is_none()&&
   exact_node(inserted,"win-disk","qcow2",false,child,1,|n|n==capacity)&&observed_backing(inserted,parent,capacity)
  }
 }
}
pub fn whpx_memory_network_ok(accel:&Value,memory:&Value,network:&Value,profile:Profile)->bool{
 profile.valid()&&desktop::whpx_accelerator_active(accel)&&memory["base-memory"].as_u64()==profile.resources.ram_bytes()&&memory["plugged-memory"].as_u64()==Some(0)&&network.as_array().is_some_and(|a|a.is_empty())
}

#[cfg(test)]mod tests{
 use super::*;
 use std::io::Cursor;
 #[test]fn safe_volume_defaults_have_no_hardcoded_drive_and_require_choice_for_ambiguity(){
  let ru=MediaKey::RetailWin10RuX64;let en=MediaKey::RetailWin10EnUsX64;let p=Resources::default();
  let c=VolumeHint{volume:'C',free_bytes:60*GIB,slot:SlotHint::Empty};let d=VolumeHint{volume:'D',free_bytes:43*GIB,slot:SlotHint::Empty};
  assert_eq!(recommended_manager_volume(&[c],None),Some('C'));
  assert_eq!(recommended_setup_volume(&[c,d],ru,Some('D'),None,p),Some('C')); // ISO volume cannot meet new budget
  assert_eq!(recommended_setup_volume(&[c,d],ru,Some('D'),Some('D'),p),Some('D')); // never silently override a user's explicit choice
  let e=VolumeHint{volume:'E',free_bytes:18*GIB,slot:SlotHint::Unfinished(ru)};
  assert_eq!(recommended_setup_volume(&[c,d,e],ru,Some('C'),None,p),Some('E'));
  assert_eq!(recommended_setup_volume(&[c,d,e],en,Some('C'),None,p),Some('C'));
  assert_eq!(recommended_manager_volume(&[c,d,e],None),Some('E'));
  let f=VolumeHint{volume:'F',free_bytes:90*GIB,slot:SlotHint::Sealed};
  assert_eq!(recommended_manager_volume(&[c,e,f],None),None);
  assert_eq!(recommended_manager_volume(&[c,e,f],Some('F')),Some('F'));
  assert_eq!(recommended_setup_volume(&[f],ru,None,None,p),None);
  assert_eq!(recommended_manager_volume(&[c,c],None),None);
  assert_eq!(recommended_manager_volume(&[VolumeHint{slot:SlotHint::Unconfirmed,..c}],None),None);
  assert_eq!(recommended_setup_volume(&[d],ru,None,None,p),Some('D')); // shows precise deficit, no launch authorization
 }
 #[test]fn partial_image_retry_cleanup_never_applies_to_reopened_or_live_image(){
 for new in [false,true]{for exited in [false,true]{assert_eq!(failed_creation_cleanup_allowed(new,exited),new&&exited);}}
 }
 #[test]fn diagnostics_keep_only_bounded_private_tail_and_fixed_output(){
  let mut b=DiagnosticTail::default();assert!(!b.evidence().observed);assert!(b.evidence().display().is_empty());
  b.push(&vec![b'a';PROCESS_DIAGNOSTIC_BYTES+50]);assert_eq!(b.bytes.len(),PROCESS_DIAGNOSTIC_BYTES);assert!(b.omitted);
  b.push(b"\r\nWHPX failed to open C:\\Users\\Private User\\secret.iso\x00; sharing violation; account@example.test");
  assert_eq!(b.bytes.len(),PROCESS_DIAGNOSTIC_BYTES);
  let evidence=b.evidence();let text=evidence.display();let report=serde_json::to_string(&evidence).unwrap();
  assert!(evidence.observed&&!evidence.raw_text_included);
  assert!(text.contains("whpx-other-error")&&text.contains("file-open-or-sharing-hint")&&text.contains("raw text withheld"));
  for s in [&text,&report]{for raw in ["Private User","secret.iso","Users","account@example.test","C:", "sharing violation"]{assert!(!s.contains(raw),"{raw}")}}
  assert!(!text.contains('\0')&&!text.contains('\r')&&!text.contains('\n'));assert!(text.chars().count()<=480);
  let desc="WHPX MMIO emulation error: C:\\Users\\SecretUser\\private.iso; /home/myname/file; \\\\server\\share\\secret, token=hidden";
  let v=json!({"class":"GenericError","desc":desc});let msg=safe_qmp_error("query-block",&v);
  assert!(msg.contains("QMP query-block: GenericError")&&msg.contains("whpx-mmio-emulation-error"));
  for raw in ["SecretUser","private.iso","/home/myname","server","token=hidden"]{assert!(!msg.contains(raw))}
  let arbitrary=safe_qmp_error("/private/command",&json!({"class":"C:\\Users\\Unknown","desc":"private unclassified text"}));
  assert_eq!(arbitrary,"QMP fixed action: unclassified error; diagnostic hints: unclassified-owned-diagnostic (raw text withheld)");
  assert_eq!(classify_owned_diagnostic("  ").observed,false);
  assert_eq!(classify_owned_diagnostic("out of memory; no space left; SDL display failed").categories,vec!["memory-resource-hint","display-initialization-hint","storage-space-hint"]);
 }
 // Private native-evidence fixture is not distributed in the public preview.
 #[cfg(any())]
 #[test]fn exact_graph_matches_real_benign_fixture_and_rejects_mutations(){
  let fixture:Value=serde_json::from_str(include_str!("../whpx-qa/benign-qcow-lifecycle-proof.json")).unwrap();
  let setup=&fixture["setup_paused_block_observation"]["nodes"];
  let disposable=&fixture["disposable_guest_shutdown_observation"]["nodes"];
  let setup_path=|name:&str|setup.as_array().unwrap().iter().find(|v|v["node-name"]==name).unwrap()["file"].as_str().unwrap();
  let disp_path=|name:&str|disposable.as_array().unwrap().iter().find(|v|v["node-name"]==name).unwrap()["file"].as_str().unwrap();
  let iso=setup_path("install-file");let parent=setup_path("disk-file");let cap=64*GIB;
  let sg=BlockGraph::Setup{iso,iso_bytes:40960,parent,capacity:cap};
  let dg=BlockGraph::Disposable{parent:disp_path("parent-file"),parent_file_bytes:393216,child:disp_path("child-file"),capacity:cap};
  assert!(block_graph_ok(setup,sg));assert!(block_graph_ok(disposable,dg));
  for (v,g) in [(setup,sg),(disposable,dg)]{
   for i in 0..4{
    for field in ["file","drv","node-name"]{let mut m=v.clone();m[i][field]="unexpected".into();assert!(!block_graph_ok(&m,g));}
    for field in ["filename","format"]{let mut m=v.clone();m[i]["image"][field]="unexpected".into();assert!(!block_graph_ok(&m,g));}
    let mut m=v.clone();m[i]["ro"]=(!m[i]["ro"].as_bool().unwrap()).into();assert!(!block_graph_ok(&m,g));
    let mut m=v.clone();m[i]["backing_file_depth"]=9.into();assert!(!block_graph_ok(&m,g));
    let mut m=v.clone();m[i]["image"]["virtual-size"]=0.into();assert!(!block_graph_ok(&m,g));
   }
   let mut m=v.clone();m.as_array_mut().unwrap().push(json!({"node-name":"extra"}));assert!(!block_graph_ok(&m,g));
  }
  let mut bad_chain=disposable.clone();let index=bad_chain.as_array().unwrap().iter().position(|v|v["node-name"]=="win-disk").unwrap();bad_chain[index]["image"]["backing-image"]["filename"]="wrong parent".into();assert!(!block_graph_ok(&bad_chain,dg));
 }
 // Private native-evidence fixture is not distributed in the public preview.
 #[cfg(any())]
 #[test]fn exact_attachment_roles_and_empty_ingress_are_independent(){
  // Real query-block and named-node results from an authenticated Linux
  // QEMU, inert newly generated media, paused TCG throughout. No native
  // Windows OS/firmware/WHPX execution is implied.
  let fixture:Value=serde_json::from_str(include_str!("../whpx-qa/windows-clean-paused-attachments-linux.json")).unwrap();
  assert_eq!(fixture["unchanged"],true);let cap=fixture["capacity"].as_u64().unwrap();
  let a=&fixture["setup"];let b=&fixture["disposable"];
  let node=|v:&Value,n:&str|v["nodes"].as_array().unwrap().iter().find(|x|x["node-name"].as_str()==Some(n)).unwrap().clone();
  let sd=node(a,"win-disk");let si=node(a,"install-media");let dd=node(b,"win-disk");let dp=node(b,"parent-file");
  let sg=BlockGraph::Setup{iso:si["file"].as_str().unwrap(),iso_bytes:fixture["iso_bytes"].as_u64().unwrap(),parent:sd["file"].as_str().unwrap(),capacity:cap};
  let dg=BlockGraph::Disposable{parent:dp["file"].as_str().unwrap(),parent_file_bytes:fixture["parent_file_bytes"].as_u64().unwrap(),child:dd["file"].as_str().unwrap(),capacity:cap};
  for (v,g) in [(a,sg),(b,dg)]{
   assert_eq!(v["status"]["running"],false);assert_eq!(v["net"],json!([]));assert_eq!(v["owned_process_exit"],true);assert_eq!(v["resumed"],false);
   assert!(block_graph_ok(&v["nodes"],g));assert!(block_attachments_ok(&v["blocks"],g));
  }
  // Keep mutation indexing predictable while testing order independence.
  let ordered=|v:&Value|{let mut v=v["blocks"].clone();v.as_array_mut().unwrap().sort_by_key(|x|!qdev_is(x,WINDOWS_DISK_DEVICE));v};
  let setup=ordered(a);let disposable=ordered(b);
  assert!(!block_attachments_ok(&setup,dg));assert!(!block_attachments_ok(&disposable,sg));
  for (a,g) in [(&setup,sg),(&disposable,dg)]{
   let mut reversed=a.clone();reversed.as_array_mut().unwrap().reverse();assert!(block_attachments_ok(&reversed,g));
   let mut full=a.clone();for node in full.as_array_mut().unwrap(){node["qdev"]=format!("/machine/peripheral/{}",node["qdev"].as_str().unwrap()).into()}assert!(block_attachments_ok(&full,g));
   let mut extra=a.clone();extra.as_array_mut().unwrap().push(a[0].clone());assert!(!block_attachments_ok(&extra,g));
   let mut missing=a.clone();missing.as_array_mut().unwrap().pop();assert!(!block_attachments_ok(&missing,g));
   for i in 0..2{for key in ["device","qdev","removable"]{let mut m=a.clone();m[i][key]=json!("wrong");assert!(!block_attachments_ok(&m,g));}}
   let mut duplicate=a.clone();duplicate[1]=a[0].clone();assert!(!block_attachments_ok(&duplicate,g));
   let mut wrong_disk=a.clone();wrong_disk[0]["inserted"]["ro"]=true.into();assert!(!block_attachments_ok(&wrong_disk,g));
   for key in ["file","node-name","drv"]{let mut m=a.clone();m[0]["inserted"][key]="wrong".into();assert!(!block_attachments_ok(&m,g));}
   let mut wrong_disk=a.clone();wrong_disk[0]["inserted"]["image"]["virtual-size"]=0.into();assert!(!block_attachments_ok(&wrong_disk,g));
  }
  let mut open_tray=setup.clone();open_tray[1]["tray_open"]=true.into();assert!(!block_attachments_ok(&open_tray,sg));
  let mut writable_cd=setup.clone();writable_cd[1]["inserted"]["ro"]=false.into();assert!(!block_attachments_ok(&writable_cd,sg));
  let mut wrong_cd=setup.clone();wrong_cd[1]["inserted"]["file"]="wrong.iso".into();assert!(!block_attachments_ok(&wrong_cd,sg));
  let mut injected=disposable.clone();injected[1]["inserted"]=si.clone();assert!(!block_attachments_ok(&injected,dg));
  injected[1]["inserted"]=Value::Null;assert!(!block_attachments_ok(&injected,dg)); // fail closed on unexpected field
  let mut wrong_parent=disposable.clone();wrong_parent[0]["inserted"]["backing_file"]="wrong".into();assert!(!block_attachments_ok(&wrong_parent,dg));
 }
 #[test]fn actual_acceleration_memory_and_no_network_must_match(){
  let p=Profile::default();let accel=json!({"enabled":"whpx","present":["tcg","whpx"]});let memory=json!({"base-memory":p.resources.ram_bytes().unwrap(),"plugged-memory":0});let net=json!([]);
  assert!(whpx_memory_network_ok(&accel,&memory,&net,p));assert!(!whpx_memory_network_ok(&json!({"enabled":"tcg","present":["whpx","tcg"]}),&memory,&net,p));
  assert!(!whpx_memory_network_ok(&accel,&json!({"base-memory":p.resources.ram_bytes().unwrap(),"plugged-memory":1}),&net,p));
  assert!(!whpx_memory_network_ok(&accel,&memory,&json!([{"unexpected":true}]),p));
 }

 fn own()->Ownership{Ownership::new("1".repeat(32),'D',MediaKey::RetailWin10RuX64,Profile::default()).unwrap()}
 #[test]fn consent_and_shutdown_must_be_distinct(){
 let o=own();let prior=o.encode().unwrap();assert_eq!(Ownership::parse(&prior),Some(o.clone()));
 assert!(Ownership::new("1".repeat(32),'D',MediaKey::Retail26H2RuX64,Profile::default()).is_none());
 for n in 0..32 {let w=ShutdownEvidence{guest_shutdown_event:n&1!=0,stopped_status:n&2!=0,process_exited_cleanly:n&4!=0,guard_intervened:n&8!=0};
 let sealed=Sealed::new(&o,w,n&16!=0,65536,"a".repeat(64));assert_eq!(sealed.is_some(),n==23);
 if let Some(s)=sealed{assert_eq!(Sealed::parse(&s.encode(&o).unwrap(),&o),Some(s));}}
 }
 #[test]fn resume_credit_requires_headroom_and_is_bounded(){
 let p=Resources::default();
 assert_eq!(setup_minimum(p,None),Some(44*GIB));
 assert_eq!(setup_minimum(p,Some(0)),Some(44*GIB));
 assert_eq!(setup_minimum(p,Some(10*GIB)),Some(34*GIB));
 assert_eq!(setup_minimum(p,Some(30*GIB)),Some(16*GIB));
 assert_eq!(setup_minimum(p,Some(64*GIB)),Some(16*GIB));
 assert_eq!(setup_minimum(p,Some(66*GIB+1)),None);
 let s=crate::windows_iso_preflight::Space{free:34*GIB,system_free:8*GIB,available_ram_mib:6144};
 assert!(setup_space(p,s,Some(10*GIB)));
 assert!(!setup_space(p,s,None));
 for bad in [crate::windows_iso_preflight::Space{free:s.free-1,..s},crate::windows_iso_preflight::Space{system_free:s.system_free-1,..s},crate::windows_iso_preflight::Space{available_ram_mib:s.available_ram_mib-1,..s}]{assert!(!setup_space(p,bad,Some(10*GIB)))}
 assert!(!setup_space(p,s,Some(u64::MAX)));
 }
 #[test]fn records_and_resources_fail_closed(){
 let o=own();let b=o.encode().unwrap();assert!(Ownership::parse(&[b.as_slice(),b"\n"].concat()).is_none());
 for cores in [0,9,u32::MAX]{assert!(!Profile{cores,..Profile::default()}.valid())}
 assert!(Profile::default().host_ok(6144,4));assert!(!Profile::default().host_ok(6143,4));assert!(!Profile::default().host_ok(6144,2));
 assert_eq!(install_minimum(Resources::default()),Some(44*GIB));
 let s=crate::windows_iso_preflight::Space{free:44*GIB,system_free:8*GIB,available_ram_mib:6144};assert!(install_space(Resources::default(),s));assert!(!install_space(Resources::default(),crate::windows_iso_preflight::Space{free:s.free-1,..s}));
 }
 fn header(cap:u64,backing:Option<&str>)->Vec<u8>{
 let mut a=vec![0u8;65536];a[..4].copy_from_slice(b"QFI\xfb");a[4..8].copy_from_slice(&3u32.to_be_bytes());a[20..24].copy_from_slice(&16u32.to_be_bytes());a[24..32].copy_from_slice(&cap.to_be_bytes());a[100..104].copy_from_slice(&104u32.to_be_bytes());
 if let Some(b)=backing{a[8..16].copy_from_slice(&256u64.to_be_bytes());a[16..20].copy_from_slice(&(b.len()as u32).to_be_bytes());a[256..256+b.len()].copy_from_slice(b.as_bytes());}a
 }
 #[test]fn header_shape_and_chain(){
 let c=64*GIB;let parent="/known/parent.qcow2";let p=header(c,None);let b=header(c,Some(parent));
 assert!(qcow2_header(Cursor::new(&p),p.len()as u64,c,None).is_ok());
 assert!(qcow2_header(Cursor::new(&b),b.len()as u64,c,Some(parent)).is_ok());
 assert!(qcow2_header(Cursor::new(&b),b.len()as u64,c,None).is_err());
 assert!(qcow2_header(Cursor::new(&b),b.len()as u64,c,Some("/other/parent.qcow2")).is_err());
 for (i,val) in [(0,0),(7,2),(23,0xff),(35,1),(63,1),(79,1),(103,0)]{let mut x=p.clone();x[i]=val;assert!(qcow2_header(Cursor::new(&x),x.len()as u64,c,None).is_err(),"offset {i}");}
 }
 #[cfg(unix)]#[test]fn closed_args_and_explicit_chain(){
 let p=Path::new("/known/parent.qcow2");let c=Path::new("/known/session/child.qcow2");let iso=Path::new("/known/official.iso");let rt=Path::new("/known/qemu");let profile=Profile::default();
 for (a,setup) in [(windows_args(rt,profile,Boot::Setup{iso,parent:p,first:true}).unwrap(),true),(windows_args(rt,profile,Boot::Disposable{parent:p,child:c}).unwrap(),false)]{
  let get=|k:&str|a[a.iter().position(|v|v==k).unwrap()+1].as_str();
  assert_eq!(get("-accel"),"whpx");assert_eq!(get("-machine"),"pc,usb=off");assert_eq!(get("-nic"),"none");assert_eq!(get("-monitor"),"none");assert_eq!(get("-qmp"),"stdio");assert_eq!(get("-display"),"sdl,gl=off");assert!(a.iter().any(|v|v=="-S"));
  for f in ["-netdev","-virtfs","-spice","-vnc","-chardev","-usbdevice","-usb","-snapshot","-incoming"]{assert!(!a.iter().any(|x|x==f))}
  let nodes=a.windows(2).filter(|pair|pair[0]=="-blockdev").map(|pair|serde_json::from_str::<Value>(&pair[1]).unwrap()).collect::<Vec<_>>();
  assert_eq!(nodes.len(),4);let v=nodes.iter().find(|n|n["node-name"]=="win-disk").unwrap();
  assert_eq!(v["backing"],if setup{Value::Null}else{json!("win-parent")});
  assert_eq!(v["read-only"],false);assert!(nodes.iter().any(|n|n["node-name"]==if setup{"install-media"}else{"win-parent"}&&n["read-only"]==true));
  let hd=format!("ide-hd,id={WINDOWS_DISK_DEVICE},drive=win-disk,bus=ide.0,unit=0");let cd=format!("ide-cd,id={WINDOWS_INSTALL_DEVICE},drive=install-media,bus=ide.1,unit=0");
  assert!(a.windows(2).any(|v|v[0]=="-device"&&v[1]==hd));assert_eq!(a.windows(2).any(|v|v[0]=="-device"&&v[1]==cd),setup);
 }
 let a=image_create_args(profile,ImageCreate::Child{parent:p,target:c}).unwrap();assert!(a.windows(2).any(|v|v==["-F","qcow2"]));assert_eq!(a.last().unwrap(),c.to_str().unwrap());
 assert!(windows_args(rt,profile,Boot::Setup{iso:Path::new("/spam.exe"),parent:p,first:true}).is_err());
 }
 #[test]fn bounded_component_identity_checks(){
 let h="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
 assert!(pinned_bytes(b"abc",3,h));assert!(!pinned_bytes(b"abc!",3,h));assert!(!pinned_bytes(b"abd",3,h));assert!(!pinned_bytes(b"abc",3,&h.to_uppercase()));
 assert_eq!(TOOL_URL,format!("https://{}{}",TOOL_HOST,TOOL_REQUEST));assert_eq!(TOOL_SIG_REQUEST,format!("{}.sig",TOOL_REQUEST));
 let base="HTTP/1.1 200 OK\r\nContent-Length: 882756\r\n";
 assert!(component_response(200,base,TOOL_PACKAGE_SIZE));assert!(!component_response(302,base,TOOL_PACKAGE_SIZE));assert!(!component_response(200,base,TOOL_SIGNATURE_SIZE));
 for suffix in ["Content-Length: 882756\r\n","Transfer-Encoding: chunked\r\n","Content-Range: bytes 0-1/2\r\n","Content-Encoding: gzip\r\n","Location: https://unknown.example\r\n"]{assert!(!component_response(200,&format!("{base}{suffix}"),TOOL_PACKAGE_SIZE));}
 assert!(component_response(200,&format!("{base}Content-Encoding: identity\r\n"),TOOL_PACKAGE_SIZE));
 }
 #[test]fn independent_block_observation(){
 let v=json!([{"node-name":"parent-file","drv":"file","ro":true},{"node-name":"win-parent","drv":"qcow2","ro":true},{"node-name":"child-file","drv":"file","ro":false},{"node-name":"win-disk","drv":"qcow2","ro":false}]);
 assert!(block_nodes_ok(&v,false));assert!(!block_nodes_ok(&v,true));
 let mut x=v.clone();x[1]["ro"]=json!(false);assert!(!block_nodes_ok(&x,false));assert!(!block_nodes_ok(&json!([]),false));
 }
}

/// Separate fixed QA profile, not an installer, guest OS or sample runner.
/// A tiny synthetic real-mode sector performs only benign ACPI poweroff.
#[cfg(feature="qemu-windows-clean-qa")]
pub const QA_BIOS_NAME:&str="fixed-bios-acpi-stop.img";
#[cfg(feature="qemu-windows-clean-qa")]
pub const QA_BIOS_SIZE:u64=1_474_560;
#[cfg(feature="qemu-windows-clean-qa")]
pub const QA_BIOS_SHA:&str="84a55acfad288797dc908959b82291f885d4e56d1f59a2a2b886f87cf3b433b1";
#[cfg(feature="qemu-windows-clean-qa")]
pub fn qa_bios_bytes()->Vec<u8>{
 let mut b=vec![0u8;QA_BIOS_SIZE as usize];
 // mov dx, 0x604; mov ax, 0x2000; out dx, ax; cli; hlt; jmp halt.
 b[..11].copy_from_slice(&[0xba,0x04,0x06,0xb8,0x00,0x20,0xef,0xfa,0xf4,0xeb,0xfc]);
 b[510..512].copy_from_slice(&[0x55,0xaa]);b
}
#[cfg(feature="qemu-windows-clean-qa")]
pub fn qa_bios_args(runtime:&Path,fixture:&Path)->io::Result<Vec<String>>{
 named(fixture,QA_BIOS_NAME)?;
 let path=|r:&str|text(&runtime.join(r)).map(str::to_owned);
 let mut a=vec![path(desktop::RUNTIME_EXE)?];
 a.extend(["-no-user-config","-nodefaults","-machine","pc,usb=off","-accel","whpx","-cpu","host","-smp","1","-m","128M","-nic","none","-serial","none","-parallel","none","-monitor","none","-qmp","stdio","-display","none","-S","-no-shutdown","-device"].map(str::to_owned));
 a.push(format!("VGA,romfile={}",path(desktop::VIDEO_BIOS)?.replace(',',",,")));
 a.extend(["-bios".into(),path(desktop::BIOS)?,"-L".into(),path(desktop::RUNTIME_DIR)?]);
 file(&mut a,"fixture-file",fixture,true)?;format(&mut a,"raw","fixture-media","fixture-file",true,None);
 a.extend(["-device","floppy,drive=fixture-media,unit=0","-boot","a"].map(str::to_owned));Ok(a)
}
#[cfg(feature="qemu-windows-clean-qa")]
pub fn qa_ingress_bios_args(runtime:&Path,fixture:&Path)->io::Result<Vec<String>>{
 let mut a=qa_bios_args(runtime,fixture)?;a.extend(crate::guest_ingress::drive_args());Ok(a)
}
#[cfg(feature="qemu-windows-clean-qa")]
pub fn qa_nodes_ok(v:&Value)->bool{
 let Some(a)=v.as_array()else{return false};if a.len()!=2{return false}
 [("fixture-file","file"),("fixture-media","raw")].iter().all(|(n,d)|a.iter().filter(|v|v["node-name"]==*n&&v["drv"]==*d&&v["ro"]==true&&v["image"]["virtual-size"].as_u64()==Some(QA_BIOS_SIZE)).count()==1)
}
#[cfg(all(test,feature="qemu-windows-clean-qa"))]
#[test]fn synthetic_bios_fixture_is_fixed_and_hash_verified(){
 assert!(pinned_bytes(&qa_bios_bytes(),QA_BIOS_SIZE,QA_BIOS_SHA));
 #[cfg(unix)]{
 let a=qa_bios_args(Path::new("/fixed/runtime"),Path::new("/fixed/fixed-bios-acpi-stop.img")).unwrap();
 for (k,v) in [("-accel","whpx"),("-m","128M"),("-smp","1"),("-nic","none"),("-display","none"),("-boot","a")]{assert!(a.windows(2).any(|x|x==[k,v]))}
 let n=a.windows(2).filter(|x|x[0]=="-blockdev").map(|x|serde_json::from_str::<Value>(&x[1]).unwrap()).collect::<Vec<_>>();assert_eq!(n.len(),2);assert!(n.iter().all(|v|v["read-only"]==true));
 }
}

/// Private QA only: boot the exact reviewed Microsoft installation optical
/// medium with NO writable guest disk. This is not installation, license
/// acceptance, an activation path or malware-analysis capability.
#[cfg(feature="qemu-windows-clean-qa")]
pub const QA_WIN10_RAM_MIB:u32=4096;
#[cfg(feature="qemu-windows-clean-qa")]
pub const QA_WIN10_CORES:u32=2;
#[cfg(feature="qemu-windows-clean-qa")]
pub const QA_WIN10_WINDOW_SECONDS:u64=180;
#[cfg(feature="qemu-windows-clean-qa")]
pub fn qa_iso_probe_args(runtime:&Path,iso:&Path)->io::Result<Vec<String>>{
 if iso.extension().and_then(|v|v.to_str()).is_none_or(|v|!v.eq_ignore_ascii_case("iso")){return Err(bad("Official .iso path required"))}
 let path=|r:&str|text(&runtime.join(r)).map(str::to_owned);
 let mut a=vec![path(desktop::RUNTIME_EXE)?];
 a.extend(["-no-user-config","-nodefaults","-machine","pc,usb=off","-accel","whpx","-cpu","host","-smp"].map(str::to_owned));
 a.push(format!("cores={},sockets=1,threads=1",QA_WIN10_CORES));
 a.extend(["-m".into(),format!("{}M",QA_WIN10_RAM_MIB)]);
 a.extend(["-nic","none","-serial","none","-parallel","none","-monitor","none","-qmp","stdio","-display","sdl,gl=off","-S","-no-shutdown","-device"].map(str::to_owned));
 a.push(format!("VGA,romfile={}",path(desktop::VIDEO_BIOS)?.replace(',',",,")));
 a.extend(["-bios".into(),path(desktop::BIOS)?,"-L".into(),path(desktop::RUNTIME_DIR)?]);
 file(&mut a,"install-file",iso,true)?;format(&mut a,"raw","install-media","install-file",true,None);
 a.extend(["-device","ide-cd,id=qa-optical,drive=install-media,bus=ide.1,unit=0","-boot","order=d,menu=off"].map(str::to_owned));
 Ok(a)
}
/// Explicit independent optical UEFI candidate. A fresh exact NVRAM copy is
/// the only writable block role, not a guest disk. The Windows host adapter
/// must retain its verified identity and remove only that copy after exit.
#[cfg(feature="qemu-windows-clean-qa")]
pub fn qa_iso_uefi_probe_args(runtime:&Path,iso:&Path,vars:&Path)->io::Result<Vec<String>>{
 use crate::windows_optical_diag as u;
 if iso.extension().and_then(|v|v.to_str()).is_none_or(|v|!v.eq_ignore_ascii_case("iso"))||!u::owned_vars_path(vars)||iso==vars{return Err(bad("Exact ISO and one owned UEFI variables path required"))}
 let code=u::code_path(runtime);
 if code==vars||code==iso{return Err(bad("Optical firmware paths overlap"))}
 let path=|r:&str|text(&runtime.join(r)).map(str::to_owned);
 let mut a=vec![path(desktop::RUNTIME_EXE)?];
 a.extend(["-no-user-config","-nodefaults","-machine","q35,usb=off,pflash0=uefi-code,pflash1=uefi-vars","-accel","whpx","-cpu","host","-smp"].map(str::to_owned));
 a.push(format!("cores={},sockets=1,threads=1",QA_WIN10_CORES));a.extend(["-m".into(),format!("{}M",QA_WIN10_RAM_MIB)]);
 a.extend(["-nic","none","-serial","none","-parallel","none","-monitor","none","-qmp","stdio","-display","sdl,gl=off","-S","-no-shutdown","-device","VGA,romfile="].map(str::to_owned));
 a.extend(["-L".into(),path(desktop::RUNTIME_DIR)?]);
 file(&mut a,"uefi-code-file",&code,true)?;format(&mut a,"raw","uefi-code","uefi-code-file",true,None);
 file(&mut a,"uefi-vars-file",vars,false)?;format(&mut a,"raw","uefi-vars","uefi-vars-file",false,None);
 file(&mut a,"install-file",iso,true)?;format(&mut a,"raw","install-media","install-file",true,None);
 // Use explicit bootindex; do not mix firmware device indexes with -boot order=.
 a.extend(["-device","ide-cd,id=qa-optical,drive=install-media,bus=ide.0,bootindex=1","-boot","strict=on,menu=on"].map(str::to_owned));Ok(a)
}

/// Explicit headless optical-only prompt variant. Same exact reviewed UEFI
/// hardware and closed block graph; suppress the host-facing display window.
/// No key is sent here; the private runtime must validate the live template.
#[cfg(feature="qemu-windows-clean-qa")]
pub fn qa_iso_uefi_prompt_probe_args(runtime:&Path,iso:&Path,vars:&Path)->io::Result<Vec<String>>{
 use crate::windows_optical_prompt as p;
 if !vars.parent().and_then(Path::file_name).and_then(|v|v.to_str()).is_some_and(|s|s.starts_with(p::STAGE_PREFIX)){return Err(bad("Explicit owned optical prompt stage required"))}
 let mut a=qa_iso_uefi_probe_args(runtime,iso,vars)?;
 let mut indexes=a.iter().enumerate().filter_map(|(i,v)|(v=="-display").then_some(i));let i=indexes.next().ok_or_else(||bad("Missing fixed optical display"))?;
 if indexes.next().is_some()||a.get(i+1).map(String::as_str)!=Some("sdl,gl=off"){return Err(bad("Unexpected optical display policy"))}
 a[i+1]="none".into();Ok(a)
}

#[cfg(feature="qemu-windows-clean-qa")]
pub fn qa_iso_nodes_ok(v:&Value,path:&str,bytes:u64)->bool{
 if path.is_empty()||!(crate::windows_iso_preflight::MIN_ISO..=crate::windows_iso_preflight::MAX_ISO).contains(&bytes){return false}
 let Some(a)=v.as_array()else{return false};if a.len()!=2{return false}
 [("install-file","file"),("install-media","raw")].iter().all(|(n,d)|a.iter().filter(|v|v["node-name"]==*n&&v["drv"]==*d&&v["ro"]==true&&v["backing_file_depth"].as_u64()==Some(0)&&v["file"].as_str()==Some(path)&&v["image"]["filename"].as_str()==Some(path)&&v["image"]["virtual-size"].as_u64()==Some(bytes)).count()==1)
}
#[cfg(all(test,feature="qemu-windows-clean-qa"))]
#[test]fn official_optical_probe_has_no_writable_storage_and_rejects_extra_nodes(){
 let size=4*GIB;let path="/known/windows.iso";
 let a=json!([{"node-name":"install-file","drv":"file","ro":true,"file":path,"backing_file_depth":0,"image":{"filename":path,"virtual-size":size}},{"node-name":"install-media","drv":"raw","ro":true,"file":path,"backing_file_depth":0,"image":{"filename":path,"virtual-size":size}}]);
 assert!(qa_iso_nodes_ok(&a,path,size));
 for index in [0usize,1]{let mut b=a.clone();b[index]["ro"]=false.into();assert!(!qa_iso_nodes_ok(&b,path,size));let mut b=a.clone();b[index]["image"]["virtual-size"]=(size+1).into();assert!(!qa_iso_nodes_ok(&b,path,size));let mut b=a.clone();b[index]["backing_file_depth"]=1.into();assert!(!qa_iso_nodes_ok(&b,path,size));let mut b=a.clone();b[index]["file"]="/wrong.iso".into();assert!(!qa_iso_nodes_ok(&b,path,size));let mut b=a.clone();b[index]["image"]["filename"]="/wrong.iso".into();assert!(!qa_iso_nodes_ok(&b,path,size));}
 let mut extra=a.clone();extra.as_array_mut().unwrap().push(json!({"node-name":"unexpected","drv":"qcow2","ro":false}));assert!(!qa_iso_nodes_ok(&extra,path,size));assert!(!qa_iso_nodes_ok(&a,path,0));assert!(!qa_iso_nodes_ok(&a,"",size));
 #[cfg(unix)]{
 let a=qa_iso_probe_args(Path::new("/known/runtime"),Path::new("/known/windows.iso")).unwrap();
 for (key,value) in [("-accel","whpx"),("-m","4096M"),("-nic","none"),("-qmp","stdio"),("-display","sdl,gl=off"),("-boot","order=d,menu=off")]{assert!(a.windows(2).any(|p|p==[key,value]));}
 let nodes=a.windows(2).filter(|p|p[0]=="-blockdev").map(|p|serde_json::from_str::<Value>(&p[1]).unwrap()).collect::<Vec<_>>();assert_eq!(nodes.len(),2);assert!(nodes.iter().all(|n|n["read-only"]==true));assert!(!a.iter().any(|a|a.contains("ide-hd")||a=="-netdev"||a=="-virtfs"||a=="-usbdevice"||a=="-chardev"||a=="-spice"||a=="-vnc"));
 assert!(qa_iso_probe_args(Path::new("/known/runtime"),Path::new("/known/windows.qcow2")).is_err());
 }
}

#[cfg(all(test,unix,feature="qemu-windows-clean-qa"))]
#[test]fn uefi_optical_only_exact_vars_and_no_disk(){
 let runtime=Path::new("/known/runtime");let iso=Path::new("/known/windows.iso");
 let vars=Path::new("/owned/FRACTURE/Systems/qa/whpx-win10-uefi-boot-v1-0123456789abcdef0123456789abcdef/win10-uefi-vars.fd");
 let args=qa_iso_uefi_probe_args(runtime,iso,vars).unwrap();
 assert!(args.windows(2).any(|p|p==["-machine","q35,usb=off,pflash0=uefi-code,pflash1=uefi-vars"]));
 assert!(args.windows(2).any(|p|p==["-accel","whpx"])&&args.windows(2).any(|p|p==["-nic","none"])&&args.iter().any(|p|p=="-S"));
 assert!(args.windows(2).any(|p|p==["-boot","strict=on,menu=on"]));
 assert!(args.iter().all(|v|!v.contains("ide-hd")&&!v.contains("order=d")&&!matches!(v.as_str(),"-netdev"|"-virtfs"|"-usbdevice"|"-chardev"|"-spice"|"-vnc"|"-bios")));
 let nodes=args.windows(2).filter(|p|p[0]=="-blockdev").map(|v|serde_json::from_str::<Value>(&v[1]).unwrap()).collect::<Vec<_>>();assert_eq!(nodes.len(),6);
 let writes=nodes.iter().filter(|v|v["read-only"]==false).collect::<Vec<_>>();assert_eq!(writes.len(),2);assert!(writes.iter().any(|v|v["node-name"]=="uefi-vars-file"&&v["filename"].as_str()==vars.to_str()));assert!(writes.iter().any(|v|v["node-name"]=="uefi-vars"&&v["file"]=="uefi-vars-file"));
 assert!(qa_iso_uefi_probe_args(runtime,iso,Path::new("/outside/win10-uefi-vars.fd")).is_err());assert!(qa_iso_uefi_probe_args(runtime,iso,&vars.with_file_name("parent.qcow2")).is_err());
}

#[cfg(all(test,unix,feature="qemu-windows-clean-qa"))]
#[test]fn prompt_args_change_display_only_and_reject_wrong_stage(){
 let runtime=Path::new("/known/runtime");let iso=Path::new("/known/windows.iso");let vars=Path::new("/owned/FRACTURE/Systems/qa/whpx-win10-uefi-prompt-v1-0123456789abcdef0123456789abcdef/win10-uefi-vars.fd");
 let old=qa_iso_uefi_probe_args(runtime,iso,vars).unwrap();let new=qa_iso_uefi_prompt_probe_args(runtime,iso,vars).unwrap();assert_eq!(old.len(),new.len());let diff=old.iter().zip(&new).filter(|(a,b)|a!=b).collect::<Vec<_>>();assert_eq!(diff,vec![(&"sdl,gl=off".to_owned(),&"none".to_owned())]);
 assert!(new.windows(2).any(|p|p==["-display","none"])&&new.windows(2).any(|p|p==["-nic","none"])&&new.iter().any(|p|p=="-S"));
 assert!(qa_iso_uefi_prompt_probe_args(runtime,iso,Path::new("/owned/FRACTURE/Systems/qa/whpx-win10-uefi-boot-v1-0123456789abcdef0123456789abcdef/win10-uefi-vars.fd")).is_err());
 assert!(qa_iso_uefi_prompt_probe_args(runtime,iso,Path::new("/outside/win10-uefi-vars.fd")).is_err());
}
#[cfg(all(test,feature="qemu-windows-clean-qa"))]
#[test]fn send_key_qmp_error_is_fixed_category_no_raw(){let e=json!({"class":"GenericError","desc":r"C:\Users\private-name\hidden path with secret contents"});let s=safe_qmp_error("send-key",&e);assert!(s.contains("QMP send-key")&&s.contains("raw text withheld"));assert!(!s.contains("Users")&&!s.contains("private-name")&&!s.contains("secret"));}
