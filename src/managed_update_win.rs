//! Managed, signed, same-volume update transaction. Only the stable installed
//! identity may use this path. No downloaded shell/archive or elevation.
//! Feature is deliberately private until real Windows transaction QA passes.
use crate::{platform::{self,wide},update_win};
use odium_fileguard::{paths,updates::{self,SignedAssets},signed_update::{self as su,SignedRelease,ManagedMarker,ReleaseVersion}};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use std::{fs::{self,File},io::{self,Read,Write,Seek,SeekFrom},path::{Path,PathBuf},ptr::{null_mut},process::{self,Command,Child},sync::OnceLock,time::{Duration,Instant}};
use windows_sys::Win32::{
 Foundation::*,Security::Cryptography::{BCryptGenRandom,BCRYPT_USE_SYSTEM_PREFERRED_RNG},
 Storage::FileSystem::{GetFileVersionInfoSizeW,GetFileVersionInfoW,VerQueryValueW,VS_FIXEDFILEINFO},
 System::{Registry::*,Threading::{OpenProcess,QueryFullProcessImageNameW,WaitForSingleObject,PROCESS_QUERY_LIMITED_INFORMATION,PROCESS_SYNCHRONIZE}},
 UI::Shell::FOLDERID_LocalAppData,
};
const MAIN:&str="FRACTURE.exe";
const MANIFEST:&str="installation.json";
const HELPER:&str="apply.exe";
const TARGET:&str="new.payload";
const BACKUP:&str="old.payload";
const FAILED:&str="failed.payload";
const SIGNED:&str="release.bin";
const PRIOR:&str="prior-record.bin";
const RECORD_NEW:&str="record.pending";
const RECORD_BACKUP:&str="record.replaced";
const RECORD_RESTORE:&str="record.restore";
const RECORD_FAILED:&str="record.failed";
const HEALTH:&str="health.json";
const DONE:&str="finished.json";
const READY:&str="helper-ready.json";
const RECOVER_READY:&str="recovery-ready.json";
const MAX_RECEIPT:u64=65536;
const EXPECTED:&[&str]=&[MAIN,"Uninstall.exe","README.md","LICENSE","installed-language.txt","ClamAV-Download.ps1","CLAMAV-SETUP.md",su::MARKER];
fn bad(s:&str)->io::Error{io::Error::new(io::ErrorKind::InvalidData,s)}
fn same(a:&Path,b:&Path)->bool{a.to_str().zip(b.to_str()).is_some_and(|(x,y)|x.eq_ignore_ascii_case(y))}
fn local()->io::Result<PathBuf>{platform::known(&FOLDERID_LocalAppData)}
fn bounded(path:&Path,cap:u64)->io::Result<Vec<u8>>{let f=paths::open_local_file(path)?;bytes(f,cap)}
fn bytes(mut r:impl Read,cap:u64)->io::Result<Vec<u8>>{let mut b=vec![];r.by_ref().take(cap+1).read_to_end(&mut b)?;if b.len()as u64>cap{return Err(bad("File outside updater bound"))}Ok(b)}
fn exists(p:&Path)->io::Result<bool>{match fs::symlink_metadata(p){Ok(_)=>Ok(true),Err(e)if e.kind()==io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(e)}}
fn hash(p:&Path)->io::Result<(u64,String)>{
 let f=paths::open_local_file(p)?;let size=f.metadata()?.len();if size==0||size>su::MAX_APP{return Err(bad("Unexpected file size"))}
 let mut h=Sha256::new();let n=io::copy(&mut (&f).take(size+1),&mut h)?;if n!=size{return Err(bad("File length changed"))}Ok((size,format!("{:x}",h.finalize())))
}
/// Validate AMD64 executable PE and exact numeric Windows file version while
/// an authenticated regular-file handle remains pinned.
fn pe_version(path:&Path,mut file:&File,v:ReleaseVersion)->io::Result<()> {
 file.seek(SeekFrom::Start(0))?;
 let mut dos=[0u8;64];file.read_exact(&mut dos)?;
 if &dos[..2]!=b"MZ"{return Err(bad("Payload is not PE"))}
 let off=u32::from_le_bytes(dos[60..64].try_into().unwrap())as u64;
 if off<64||off>1024*1024||off+26>file.metadata()?.len(){return Err(bad("PE header offset"))}
 file.seek(SeekFrom::Start(off))?;let mut pe=[0u8;26];file.read_exact(&mut pe)?;
 if &pe[..4]!=b"PE\0\0"||u16::from_le_bytes([pe[4],pe[5]])!=0x8664||
    u16::from_le_bytes([pe[22],pe[23]])&0x2000!=0||u16::from_le_bytes([pe[22],pe[23]])&0x0002==0||
    u16::from_le_bytes([pe[24],pe[25]])!=0x20b{return Err(bad("Payload is not an AMD64 executable"))}
 let mut ignored=0;
 let n=unsafe{GetFileVersionInfoSizeW(wide(path).as_ptr(),&mut ignored)};
 if n==0||n>1024*1024{return Err(bad("Numeric PE version resource unavailable"))}
 let mut buf=vec![0u64;(n as usize).div_ceil(8)];
 if unsafe{GetFileVersionInfoW(wide(path).as_ptr(),0,n,buf.as_mut_ptr().cast())}==0{return Err(bad("PE version unavailable"))}
 let mut q=null_mut();let mut len=0;
 if unsafe{VerQueryValueW(buf.as_ptr().cast(),wide("\\").as_ptr(),&mut q,&mut len)}==0||q.is_null()||len<(std::mem::size_of::<VS_FIXEDFILEINFO>() as u32){return Err(bad("PE fixed version unavailable"))}
 let base=buf.as_ptr()as usize;let pos=q as usize;
 if pos<base||pos-base>n as usize||std::mem::size_of::<VS_FIXEDFILEINFO>()>n as usize-(pos-base){return Err(bad("PE version pointer invalid"))}
 let f=unsafe{std::ptr::read_unaligned(q.cast::<VS_FIXEDFILEINFO>())};
 let actual=ReleaseVersion([(f.dwFileVersionMS>>16)as u16,f.dwFileVersionMS as u16,(f.dwFileVersionLS>>16)as u16,f.dwFileVersionLS as u16]);
 if f.dwSignature!=0xfeef04bd||actual!=v{return Err(bad("Signed payload numeric PE version mismatch"))}Ok(())
}
fn put(path:&Path,b:&[u8])->io::Result<()>{paths::create_verified_local(path,|f|f.write_all(b))}
fn remove_exact(path:&Path,b:&[u8])->io::Result<()>{
 if !exists(path)?{return Ok(())}
 paths::delete_verified_local(path,|f|if bytes(f,b.len()as u64)?==b{Ok(())}else{Err(bad("Cleanup identity mismatch"))})
}
fn remove_payload(path:&Path,size:u64,sha:&str)->io::Result<()>{
 if !exists(path)?{return Ok(())}
 paths::delete_verified_local(path,|f|su::hash_reader(f,size,sha,io::sink()).map_err(io::Error::other))
}
fn bounded_read(p:&Path,cap:u64)->io::Result<Option<Vec<u8>>>{if exists(p)?{Ok(Some(bounded(p,cap)?))}else{Ok(None)}}
fn record(path:&Path)->io::Result<Option<SignedRelease>>{
 bounded_read(path,(su::MAX_MANIFEST+68)as u64)?.map(|b|SignedRelease::from_envelope(&b).map_err(io::Error::other)).transpose()
}
fn nonce()->io::Result<String>{
 let mut b=[0u8;32];
 if unsafe{BCryptGenRandom(null_mut(),b.as_mut_ptr(),b.len()as u32,BCRYPT_USE_SYSTEM_PREFERRED_RNG)}<0{return Err(bad("System RNG unavailable"))}
 Ok(b.iter().map(|v|format!("{v:02x}")).collect())
}
fn reg(name:&str)->io::Result<String>{
 let mut b=vec![0u16;32768];let mut len=(b.len()*2)as u32;let mut ty=0;
 let r=unsafe{RegGetValueW(HKEY_CURRENT_USER,wide(su::STABLE_KEY).as_ptr(),wide(name).as_ptr(),RRF_RT_REG_SZ,&mut ty,b.as_mut_ptr().cast(),&mut len)};
 if r!=ERROR_SUCCESS||ty!=REG_SZ||len<2||len%2!=0||len as usize>b.len()*2{return Err(bad("Managed registry string unavailable"))}
 let v=&b[..len as usize/2];if v.last()!=Some(&0)||v[..v.len()-1].contains(&0){return Err(bad("Invalid registry string"))}
 String::from_utf16(&v[..v.len()-1]).map_err(|_|bad("Registry Unicode"))
}
fn set_version(v:ReleaseVersion)->io::Result<()>{
 let mut key=std::ptr::null_mut();let r=unsafe{RegOpenKeyExW(HKEY_CURRENT_USER,wide(su::STABLE_KEY).as_ptr(),0,KEY_SET_VALUE,&mut key)};
 if r!=ERROR_SUCCESS{return Err(bad("Registered managed install not writable"))}
 let w=wide(v.to_string());let r=unsafe{RegSetValueExW(key,wide("DisplayVersion").as_ptr(),0,REG_SZ,w.as_ptr().cast(),(w.len()*2)as u32)};
 unsafe{RegCloseKey(key)};if r!=ERROR_SUCCESS||reg("DisplayVersion")?!=v.to_string(){return Err(bad("DisplayVersion not persisted"))}Ok(())
}
fn lock()->io::Result<File>{
 let p=local()?;let f=p.join("FRACTURE");let m=f.join("ManagedUpdater");
 let _g=paths::guard_directory(&p)?;
 for folder in [&f,&m]{let _guard=paths::guard_directory(folder.parent().ok_or_else(||bad("Updater lock path"))?)?;match fs::create_dir(folder){Ok(())=>{},Err(e)if e.kind()==io::ErrorKind::AlreadyExists=>{},Err(e)=>return Err(e)}paths::guard_directory(folder)?;}
 let p=m.join("operation.lock");
 let mut file=match paths::open_managed_lock(&p,false){
  Ok(f)=>{if bytes(&f,64)?!=su::LOCK_CONTENT{return Err(bad("Updater operation lock invalid"))}return Ok(f)}
  Err(e)if e.kind()==io::ErrorKind::NotFound=>paths::open_managed_lock(&p,true)?,
  Err(e)=>return Err(e)
 };
 file.write_all(su::LOCK_CONTENT)?;file.sync_all()?;Ok(file)
}
fn lock_retry()->io::Result<File>{
 for i in 0..40 {
  match lock(){
   Err(e) if i<39&&e.raw_os_error().is_some_and(|n|n==ERROR_SHARING_VIOLATION as i32||n==ERROR_LOCK_VIOLATION as i32)=>std::thread::sleep(Duration::from_millis(250)),
   result=>return result,
  }
 }Err(bad("Managed operation lock busy"))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Owned{ name:String,sha256:String }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt{product:String,version:String,lang:String,desktop:bool,start:bool,files:Vec<Owned>}
struct Root {path:PathBuf,marker:ManagedMarker,mutation:bool,_guard:paths::DirectoryGuard}
fn root(path:&Path)->io::Result<Root>{root_mode(path,false)}
fn mutation_root(path:&Path)->io::Result<Root>{root_mode(path,true)}
fn root_mode(path:&Path,mutation:bool)->io::Result<Root>{
 if !path.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.eq_ignore_ascii_case(su::STABLE_LEAF)){return Err(bad("Update requires stable managed installation"))}
 if exists(&local()?.join("FRACTURE-managed-v1-recovery.log"))?{return Err(bad("Setup recovery pending"))}
 let guard=if mutation{paths::guard_managed_update_directory(path)?}else{paths::guard_directory(path)?};
 let registered=reg("InstallLocation")?;
 if !same(Path::new(&registered),path)||reg("DisplayName")?!="FRACTURE Desktop"||reg("Publisher")?!="Odium"||
    !reg("UninstallString")?.eq_ignore_ascii_case(&format!("\"{}\\Uninstall.exe\" --uninstall",registered)){return Err(bad("Managed registration mismatch"))}
 let marker=ManagedMarker::parse(&bounded(&path.join(su::MARKER),4096)?).map_err(io::Error::other)?;
 let receipt:Receipt=serde_json::from_slice(&bounded(&path.join(MANIFEST),MAX_RECEIPT)?).map_err(io::Error::other)?;
 if receipt.product!="FRACTURE"||receipt.version!=marker.initial_version||!matches!(receipt.lang.as_str(),"ru"|"en")||receipt.files.len()!=EXPECTED.len(){return Err(bad("Initial ownership receipt mismatch"))}
 let _=(receipt.desktop,receipt.start);
 let mut seen=std::collections::BTreeSet::new();
 for f in receipt.files{
  if !EXPECTED.contains(&f.name.as_str())||!seen.insert(f.name.clone())||!su::valid_digest(&f.sha256){return Err(bad("Unexpected owned file"))}
  if f.name==MAIN {if f.sha256!=marker.initial_sha256{return Err(bad("Initial app pin mismatch"))}}
  else if hash(&path.join(&f.name))?.1!=f.sha256{return Err(bad("Initial owned file differs"))}
 }
 // Do not launch from a directory containing manually added executables,
 // DLLs, or reparse-point entries. Ordinary unrelated data are preserved.
 for e in fs::read_dir(path)?{
  let e=e?;let name=e.file_name();let Some(n)=name.to_str()else{return Err(bad("Unknown installed filename"))};
  if EXPECTED.contains(&n)||n==MANIFEST||n==su::CURRENT_RECORD||n==su::STAGE_DIR{continue}
  let kind=e.file_type()?;
  if kind.is_symlink()||n.rsplit_once('.').is_some_and(|(_,x)|matches!(x.to_ascii_lowercase().as_str(),"dll"|"exe"|"ocx"|"sys"|"com")){return Err(bad("Unexpected executable or link in managed root; preserved"))}
 }
 Ok(Root{path:path.to_path_buf(),marker,mutation,_guard:guard})
}
fn initial(r:&Root)->io::Result<Identity>{Ok(Identity{version:ReleaseVersion::parse(&r.marker.initial_version).ok_or_else(||bad("Initial version"))?,size:r.marker.initial_size,sha:r.marker.initial_sha256.clone()})}
#[derive(Clone,Debug,Eq,PartialEq)]
struct Identity{version:ReleaseVersion,size:u64,sha:String}
fn signed_identity(s:&SignedRelease)->Identity{Identity{version:s.version(),size:s.size(),sha:s.sha256().to_owned()}}
fn current(r:&Root)->io::Result<(Identity,Option<Vec<u8>>)>{
 let init=initial(r)?;
 let b=bounded_read(&r.path.join(su::CURRENT_RECORD),(su::MAX_MANIFEST+68)as u64)?;
 let id=if let Some(b)=&b{let s=SignedRelease::from_envelope(b).map_err(io::Error::other)?;s.require_newer(init.version,init.version).map_err(io::Error::other)?;signed_identity(&s)}else{init};
 if hash(&r.path.join(MAIN))? !=(id.size,id.sha.clone())||reg("DisplayVersion")?!=id.version.to_string(){return Err(bad("Current app/registration not verified"))}
 Ok((id,b))
}
fn app_version()->ReleaseVersion{ReleaseVersion(updates::APP_VERSION.0)}
fn actual_root()->io::Result<Root>{
 let exe=std::env::current_exe()?;
 if !exe.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.eq_ignore_ascii_case(MAIN)){return Err(bad("Portable app is not a managed install"))}
 root(exe.parent().ok_or_else(||bad("Application folder"))?)
}
pub fn eligible()->bool{
 if !cfg!(feature="managed-update-native"){return false}
 actual_root().and_then(|r|{
  if exists(&r.path.join(su::STAGE_DIR))?{return Err(bad("Update recovery pending"))}
  let(id,_)=current(&r)?;if id.version!=app_version(){return Err(bad("Running build differs"))}Ok(())
 }).is_ok()
}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal{schema:u8,nonce:String,parent_pid:u32,old_version:String,old_size:u64,old_sha:String,new_version:String}
struct Txn{r:Root,dir:PathBuf,j:Journal,old:Identity,release:SignedRelease,prior:Option<Vec<u8>>,_guard:paths::DirectoryGuard}
impl Txn {
 fn load(r:Root)->io::Result<Self>{
  let dir=r.path.join(su::STAGE_DIR);let guard=if r.mutation{paths::guard_managed_update_directory(&dir)?}else{paths::guard_directory(&dir)?};
  let j:Journal=serde_json::from_slice(&bounded(&dir.join(su::STAGE_JOURNAL),4096)?).map_err(io::Error::other)?;
  let prior=bounded_read(&dir.join(PRIOR),(su::MAX_MANIFEST+68)as u64)?;
  let release=record(&dir.join(SIGNED))?.ok_or_else(||bad("Missing signed release"))?;
  let txn=Self::auth(r,dir,guard,j,release,prior)?;
  let names=[HELPER,TARGET,BACKUP,FAILED,SIGNED,PRIOR,RECORD_NEW,RECORD_BACKUP,RECORD_RESTORE,RECORD_FAILED,HEALTH,DONE,READY,RECOVER_READY,su::STAGE_JOURNAL];
  for e in fs::read_dir(&txn.dir)?{let e=e?;if !names.contains(&e.file_name().to_str().unwrap_or(""))||!e.file_type()?.is_file()||e.file_type()?.is_symlink(){return Err(bad("Unexpected transaction object"))}}

  if hash(&txn.dir.join(HELPER))?!=(txn.old.size,txn.old.sha.clone()){return Err(bad("Helper is not exact former app"))}
  Ok(txn)
 }
 fn auth(r:Root,dir:PathBuf,guard:paths::DirectoryGuard,j:Journal,release:SignedRelease,prior:Option<Vec<u8>>)->io::Result<Self>{
  if j.schema!=1||j.parent_pid==0||!su::valid_digest(&j.nonce)||!su::valid_digest(&j.old_sha){return Err(bad("Transaction journal malformed"))}
  let init=initial(&r)?;
  let old=if let Some(b)=&prior{let t=SignedRelease::from_envelope(b).map_err(io::Error::other)?;t.require_newer(init.version,init.version).map_err(io::Error::other)?;signed_identity(&t)}else{init};
  if old.version.to_string()!=j.old_version||old.sha!=j.old_sha||old.size!=j.old_size{return Err(bad("Old app identity not authenticated"))}
  release.require_newer(old.version,old.version).map_err(io::Error::other)?;
  if release.version_text()!=j.new_version{return Err(bad("Target version mismatch"))}
  Ok(Self{r,dir,j,old,release,prior,_guard:guard})
 }
 fn main_is(&self,id:&Identity)->bool{hash(&self.r.path.join(MAIN)).is_ok_and(|(n,h)|n==id.size&&h==id.sha)}
 fn old_backup(&self)->bool{hash(&self.dir.join(BACKUP)).is_ok_and(|(n,h)|n==self.old.size&&h==self.old.sha)}
 fn new_payload(&self)->bool{let p=self.dir.join(TARGET);paths::open_local_file(&p).ok().is_some_and(|f|self.release.verify_payload(&f).is_ok()&&pe_version(&p,&f,self.release.version()).is_ok())}
 fn record_bytes(&self)->io::Result<Option<Vec<u8>>>{bounded_read(&self.r.path.join(su::CURRENT_RECORD),(su::MAX_MANIFEST+68)as u64)}
 fn record_old(&self)->bool{self.record_bytes().is_ok_and(|v|v==self.prior)}
 fn record_new(&self)->bool{self.record_bytes().is_ok_and(|v|v.as_deref()==Some(self.release.envelope().as_slice()))}
}
fn fetch_small(a:&SignedAssets,kind:u8,cap:u64)->io::Result<Vec<u8>>{
 let mut out=Vec::new();update_win::signed_asset(a,kind,|r|{
  out=bytes(r,cap).map_err(|_|updates::Error::Invalid)?;
  if out.len()as u64!=cap{return Err(updates::Error::Invalid)}Ok(())
 }).map_err(|_|bad("Signed asset download rejected"))?;Ok(out)
}
/// Explicit user action. Download and authenticate before requesting parent
/// exit; the only launched helper is an exact verified copy of the old app.
pub fn prepare_and_start(a:&SignedAssets)->io::Result<()>{
 if !cfg!(feature="managed-update-native"){return Err(bad("Native managed-update feature not enabled"))}
 let _lock=lock()?;let r=actual_root()?;let(old,prior)=current(&r)?;
 if old.version!=app_version(){return Err(bad("Running build differs"))}
 let m=fetch_small(a,0,a.manifest_size())?;let s=fetch_small(a,1,64)?;
 let release=SignedRelease::from_manifest(&m,&s).map_err(io::Error::other)?;
 if release.version().0!=a.version().0||release.size()!=a.app_size(){return Err(bad("Signed release and catalog disagree"))}
 prepare_authenticated(r,old,prior,&release,|f|update_win::signed_asset(a,2,|rd|release.copy_payload(rd,f).map_err(|_|updates::Error::Invalid)).map_err(|_|bad("Signed payload download rejected")))
}
#[cfg(feature="managed-update-qa")]
pub fn prepare_qa_local()->io::Result<()>{
 // Fixed private .1 -> .2 test only. Same production public key/app and
 // helper path, but no HTTP and no user-supplied paths. Never distributed.
 let _lock=lock()?;let r=actual_root()?;let(old,prior)=current(&r)?;
 if old.version!=ReleaseVersion([0,6,5,1])||app_version()!=old.version||initial(&r)?.version!=old.version||prior.is_some(){return Err(bad("QA requires untouched private managed .1 baseline"))}
 let dir=local()?.join("FRACTURE").join("ManagedUpdater").join("qa-fixture");
 let _guard=paths::guard_directory(&dir)?;
 let m=bounded(&dir.join("FRACTURE-v0.6.5.2-Update.manifest"),su::MAX_MANIFEST as u64)?;
 let sig=bounded(&dir.join("FRACTURE-v0.6.5.2-Update.sig"),64)?;
 let release=SignedRelease::from_manifest(&m,&sig).map_err(io::Error::other)?;
 if release.version()!=ReleaseVersion([0,6,5,2]){return Err(bad("Wrong private QA target"))}
 let payload=paths::open_local_file(&dir.join("FRACTURE-v0.6.5.2-App-x64.exe"))?;
 prepare_authenticated(r,old,prior,&release,|f|release.copy_payload(payload,f).map_err(io::Error::other))
}
fn prepare_authenticated(r:Root,old:Identity,prior:Option<Vec<u8>>,release:&SignedRelease,copy:impl FnOnce(&mut File)->io::Result<()>)->io::Result<()>{
 release.require_newer(old.version,old.version).map_err(io::Error::other)?;
 let dir=r.path.join(su::STAGE_DIR);
 if exists(&dir)?{return Err(bad("Existing transaction; recover first"))}
 fs::create_dir(&dir)?;let _stage=paths::guard_directory(&dir)?;
 let result=(||{
  paths::create_verified_local(&dir.join(TARGET),copy)?;
  let payload=paths::open_local_file(&dir.join(TARGET))?;
  release.verify_payload(&payload).map_err(io::Error::other)?;
  pe_version(&dir.join(TARGET),&payload,release.version())?;drop(payload);
  paths::create_verified_local(&dir.join(HELPER),|f|su::hash_reader(paths::open_local_file(&r.path.join(MAIN))?,old.size,&old.sha,f).map_err(io::Error::other))?;
  put(&dir.join(SIGNED),&release.envelope())?;
  if let Some(b)=&prior{put(&dir.join(PRIOR),b)?}
  let j=Journal{schema:1,nonce:nonce()?,parent_pid:process::id(),old_version:old.version.to_string(),old_size:old.size,old_sha:old.sha.clone(),new_version:release.version_text()};
  put(&dir.join(su::STAGE_JOURNAL),&serde_json::to_vec(&j).map_err(io::Error::other)?)?;
  // Child is known local helper; it validates root, journal and its own hash.
  spawn_verified_helper(&dir,&r.path,&j,&old,false,j.parent_pid)?;
  Ok(())
 })();
 if result.is_err(){
  // Only exact known staged files may be removed. A journal after successful
  // prepare remains recoverable if helper creation failed; never wipe a tree.
  if !exists(&dir.join(su::STAGE_JOURNAL)).unwrap_or(true){
   let _=remove_payload(&dir.join(TARGET),release.size(),release.sha256());
   let _=remove_payload(&dir.join(HELPER),old.size,&old.sha);
   let _=remove_exact(&dir.join(SIGNED),&release.envelope());
   if let Some(b)=prior{let _=remove_exact(&dir.join(PRIOR),&b);}
  }
 }
 drop(_stage);
 if result.is_err()&&!exists(&dir.join(su::STAGE_JOURNAL)).unwrap_or(true){let _=fs::remove_dir(&dir);}
 result
}
#[derive(Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Ready{schema:u8,nonce:String,helper_pid:u32,parent_pid:u32,recovery:bool}
fn ready_name(recover:bool)->&'static str{if recover{RECOVER_READY}else{READY}}
fn ready_value(j:&Journal,helper_pid:u32,parent_pid:u32,recover:bool)->Ready{Ready{schema:1,nonce:j.nonce.clone(),helper_pid,parent_pid,recovery:recover}}
fn read_ready(p:&Path)->io::Result<Ready>{serde_json::from_slice(&bounded(p,4096)?).map_err(io::Error::other)}
fn spawn_verified_helper(dir:&Path,root:&Path,j:&Journal,old:&Identity,recover:bool,pid:u32)->io::Result<()> {
 let ready=dir.join(ready_name(recover));
 if exists(&ready)?{
  let b=bounded(&ready,4096)?;let old_ack:Ready=serde_json::from_slice(&b).map_err(io::Error::other)?;
  if old_ack.schema!=1||old_ack.nonce!=j.nonce||old_ack.recovery!=recover||old_ack.helper_pid==0||old_ack.parent_pid==0{return Err(bad("Unexpected helper acknowledgement"))}
  remove_exact(&ready,&b)?;
 }
 // Hold the independently verified local helper open without write/delete
 // sharing through process creation, never execute unverified network bytes.
 let helper_file=paths::open_local_file(&dir.join(HELPER))?;
 su::hash_reader(&helper_file,old.size,&old.sha,io::sink()).map_err(io::Error::other)?;
 pe_version(&dir.join(HELPER),&helper_file,old.version)?;
 let mut child=Command::new(dir.join(HELPER)).arg(if recover{"--managed-update-recover"}else{"--managed-update-helper"}).arg(&j.nonce).arg(pid.to_string()).current_dir(root).spawn()?;
 drop(helper_file);
 let until=Instant::now()+Duration::from_secs(15);
 loop {
  if child.try_wait()?.is_some(){return Err(bad("Helper exited before acknowledgement"))}
  if read_ready(&ready).is_ok_and(|v|v==ready_value(j,child.id(),pid,recover)){return Ok(())}
  if Instant::now()>=until{let _=child.kill();let _=child.wait();return Err(bad("Helper readiness timeout"))}
  std::thread::sleep(Duration::from_millis(100));
 }
}
fn wait_parent(pid:u32,main:&Path)->io::Result<()>{
 if pid==0||pid==process::id(){return Err(bad("Parent PID"))}
 let h=unsafe{OpenProcess(PROCESS_SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,0,pid)};
 if h.is_null(){if unsafe{GetLastError()}==ERROR_INVALID_PARAMETER{return Ok(())}return Err(bad("Cannot validate parent process"))}
 let r=(||{
  let mut b=vec![0u16;32768];let mut n=b.len()as u32;
  if unsafe{QueryFullProcessImageNameW(h,0,b.as_mut_ptr(),&mut n)}==0||n as usize>=b.len(){return Err(bad("Parent image unknown"))}
  let s=String::from_utf16(&b[..n as usize]).map_err(|_|bad("Parent Unicode"))?;
  if !same(Path::new(&s),main){return Err(bad("Parent PID image mismatch"))}
  if unsafe{WaitForSingleObject(h,60000)}!=WAIT_OBJECT_0{return Err(bad("Old app did not close"))}Ok(())
 })();unsafe{CloseHandle(h)};r
}
fn identity_pin(id:&Identity)->paths::UpdateFilePin{paths::UpdateFilePin{size:id.size,sha256:id.sha.clone()}}
fn bytes_pin(b:&[u8])->paths::UpdateFilePin{paths::UpdateFilePin{size:b.len()as u64,sha256:format!("{:x}",Sha256::digest(b))}}
fn replace(target:&Path,new:&Path,backup:&Path,old:&paths::UpdateFilePin,next:&paths::UpdateFilePin)->io::Result<()>{
 paths::replace_verified_update(target,new,backup,old,next)
}
fn move_new(from:&Path,to:&Path,pin:&paths::UpdateFilePin)->io::Result<()>{
 paths::move_verified_update(from,to,pin)
}
/// Preserve the precise native failure even after a clean rollback deletes
/// the transaction stage. Fixed nonce-derived file, never append/overwrite
/// unknown user files. The existing managed operation lock is held.
fn persist_failure(t:&Txn,phase:&str,error:&io::Error){
 if !su::valid_digest(&t.j.nonce){return}
 let phase=match phase{"swap"=>"swap","launch"=>"launch","health_commit"=>"health_commit","rollback"=>"rollback","preflight"=>"preflight",_=>"other"};
 let Ok(base)=local()else{return};
 let dir=base.join("FRACTURE").join("ManagedUpdater");
 let Ok(_guard)=paths::guard_directory(&dir)else{return};
 let msg=format!("FRACTURE managed update failure\nversion={} -> {}\nphase={}\nerror={}\nraw_win32={}\nPrevious verified installation is retained or recoverable; no automatic bypass.\n",
  t.old.version,t.release.version_text(),phase,error,error.raw_os_error().map_or_else(||"n/a".to_owned(),|v|v.to_string()));
 let _=put(&dir.join(format!("failure-{}-{phase}.txt",t.j.nonce)),msg.as_bytes());
}
pub fn previous_failure()->Option<String>{
 let me=std::env::current_exe().ok()?;
 if !me.parent()?.file_name()?.to_str()?.eq_ignore_ascii_case(su::STABLE_LEAF){return None}
 let dir=local().ok()?.join("FRACTURE").join("ManagedUpdater");
 let _g=paths::guard_directory(&dir).ok()?;
 let mut newest=None;
 for e in fs::read_dir(&dir).ok()?.take(256){
  let Ok(e)=e else{continue};let n=e.file_name();let Some(n)=n.to_str()else{continue};
  let Some(body)=n.strip_prefix("failure-").and_then(|s|s.strip_suffix(".txt"))else{continue};
  let Some((id,phase))=body.split_once('-')else{continue};
  if !su::valid_digest(id)||!matches!(phase,"swap"|"launch"|"health_commit"|"rollback"|"preflight"|"other"){continue}
  let Ok(stamp)=e.metadata().and_then(|m|m.modified())else{continue};
  if newest.as_ref().is_none_or(|(old,_)|stamp>*old){
   if let Ok(b)=bounded(&e.path(),4096){if let Ok(t)=String::from_utf8(b){newest=Some((stamp,t));}}
  }
 }
 newest.map(|(_,t)|t)
}
#[derive(Clone,Serialize,Deserialize,Debug,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
struct Health{schema:u8,nonce:String,pid:u32,version:String,sha:String}
fn ack(t:&Txn,pid:u32)->Health{Health{schema:1,nonce:t.j.nonce.clone(),pid,version:t.release.version_text(),sha:t.release.sha256().into()}}
fn ack_valid(t:&Txn,pid:u32)->bool{bounded(&t.dir.join(HEALTH),4096).ok().and_then(|b|serde_json::from_slice::<Health>(&b).ok()).is_some_and(|h|h==ack(t,pid))}
fn any_health(t:&Txn)->bool{bounded(&t.dir.join(HEALTH),4096).ok().and_then(|b|serde_json::from_slice::<Health>(&b).ok()).is_some_and(|h|h.pid!=0&&h==ack(t,h.pid))}
fn launch(t:&Txn,health:bool)->io::Result<Child>{
 let path=t.r.path.join(MAIN);
 let id=if health{signed_identity(&t.release)}else if t.main_is(&t.old){t.old.clone()}else if t.record_new(){signed_identity(&t.release)}else{return Err(bad("Launch identity ambiguous"))};
 let f=paths::open_local_file(&path)?;
 su::hash_reader(&f,id.size,&id.sha,io::sink()).map_err(io::Error::other)?;
 pe_version(&path,&f,id.version)?;
 let mut c=Command::new(&path);c.current_dir(&t.r.path);
 if health{c.arg("--managed-update-health").arg(&t.j.nonce);}
 let child=c.spawn();drop(f);child
}
fn await_health(t:&Txn,c:&mut Child)->io::Result<()>{
 let end=Instant::now()+Duration::from_secs(45);
 loop{
  if c.try_wait()?.is_some(){return Err(bad("New app exited before health"))}
  if ack_valid(t,c.id())&&t.main_is(&signed_identity(&t.release)){return Ok(())}
  if Instant::now()>=end{return Err(bad("New app health timeout"))}
  std::thread::sleep(Duration::from_millis(150));
 }
}
fn commit_record(t:&Txn)->io::Result<()>{
 if !t.record_old(){return Err(bad("Previous signed ownership record differs"))}
 let b=t.release.envelope();put(&t.dir.join(RECORD_NEW),&b)?;
 let dest=t.r.path.join(su::CURRENT_RECORD);
 if let Some(prior)=&t.prior{replace(&dest,&t.dir.join(RECORD_NEW),&t.dir.join(RECORD_BACKUP),&bytes_pin(prior),&bytes_pin(&b))?}
 else{move_new(&t.dir.join(RECORD_NEW),&dest,&bytes_pin(&b))?}
 if !t.record_new(){return Err(bad("Committed signed ownership mismatch"))}
 set_version(t.release.version())?;
 if !t.main_is(&signed_identity(&t.release))||!t.record_new()||reg("DisplayVersion")?!=t.release.version_text(){return Err(bad("Commit not durable/consistent"))}Ok(())
}
fn restore_record(t:&Txn)->io::Result<()>{
 if t.record_old(){return set_version(t.old.version)}
 let dest=t.r.path.join(su::CURRENT_RECORD);
 let new_present=t.record_new();
 let absent=!exists(&dest)?;
 if !new_present&&!absent{return Err(bad("Signed ownership recovery ambiguous"))}
 if let Some(b)=&t.prior{
  let p=t.dir.join(RECORD_RESTORE);
  if exists(&p)?{if bounded(&p,b.len()as u64)?!=*b{return Err(bad("Previous record staging differs"))}}else{put(&p,b)?}
  if absent{move_new(&p,&dest,&bytes_pin(b))?;}else{replace(&dest,&p,&t.dir.join(RECORD_FAILED),&bytes_pin(&t.release.envelope()),&bytes_pin(b))?}
 }else if new_present{remove_exact(&dest,&t.release.envelope())?}
 if !t.record_old(){return Err(bad("Previous record not restored"))}
 set_version(t.old.version)
}
/// Self-contained finish proof allows idempotent cleanup even if the process
/// crashes after removing individual stage files. Current signed release and
/// previous signed/initial ownership are still independently verified.
#[derive(Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
struct Finished{schema:u8,nonce:String,committed:bool,journal:Journal,release:Vec<u8>,prior:Option<Vec<u8>>,health:Option<Health>}
fn mark_finished(t:&Txn,committed:bool)->io::Result<()>{
 let health=bounded_read(&t.dir.join(HEALTH),4096)?.map(|b|serde_json::from_slice::<Health>(&b).map_err(io::Error::other)).transpose()?;
 if committed&&!health.as_ref().is_some_and(|h|h.pid!=0&&*h==ack(t,h.pid)){return Err(bad("Commit lacks authenticated GUI readiness"))}
 let f=Finished{schema:1,nonce:t.j.nonce.clone(),committed,journal:t.j.clone(),release:t.release.envelope(),prior:t.prior.clone(),health};
 put(&t.dir.join(DONE),&serde_json::to_vec(&f).map_err(io::Error::other)?)
}
fn rollback(t:&Txn)->io::Result<()>{
 let new=signed_identity(&t.release);
 if t.main_is(&new)&&t.old_backup(){
  replace(&t.r.path.join(MAIN),&t.dir.join(BACKUP),&t.dir.join(FAILED),&identity_pin(&new),&identity_pin(&t.old))?;
 }else if !exists(&t.r.path.join(MAIN))?&&t.old_backup(){
  move_new(&t.dir.join(BACKUP),&t.r.path.join(MAIN),&identity_pin(&t.old))?;
 }else if !t.main_is(&t.old){return Err(bad("Ambiguous application state; preserve backup"))}
 if !t.main_is(&t.old){return Err(bad("Old app restoration not verified"))}
 restore_record(t)?;
 // If an interrupted native operation left a distinct redundant verified
 // backup while the old main is restored, clean only that authorized copy.
 if t.old_backup()&&t.main_is(&t.old){
   if let Err(e)=remove_payload(&t.dir.join(BACKUP),t.old.size,&t.old.sha){persist_failure(t,"rollback",&e);}
   if !t.main_is(&t.old){return Err(bad("Restored app not verified after redundant backup cleanup"))}
 }
 mark_finished(t,false)
}
fn helper_txn(n:&str,pid:u32,recover:bool)->io::Result<()>{
 if !cfg!(feature="managed-update-native"){return Err(bad("Native updater disabled"))}
 let me=std::env::current_exe()?;
 if me.file_name().and_then(|s|s.to_str())!=Some(HELPER){return Err(bad("Invalid updater helper executable"))}
 let dir=me.parent().ok_or_else(||bad("No stage folder"))?;
 if dir.file_name().and_then(|s|s.to_str())!=Some(su::STAGE_DIR){return Err(bad("Unexpected helper directory"))}
 let root_path=dir.parent().ok_or_else(||bad("No managed root"))?.to_path_buf();
 // Parent retains the mutually exclusive lock until acknowledgement. Helper
 // first verifies immutable prepared state and its actual local identity,
 // acknowledges, waits for old process exit, then takes lock and revalidates.
 let pre=Txn::load(root(&root_path)?)?;
 if n!=pre.j.nonce||(!recover&&pid!=pre.j.parent_pid){return Err(bad("Helper nonce/PID mismatch"))}
 put(&pre.dir.join(ready_name(recover)),&serde_json::to_vec(&ready_value(&pre.j,process::id(),pid,recover)).map_err(io::Error::other)?)?;
 wait_parent(pid,&pre.r.path.join(MAIN))?;drop(pre);
 let _lock=lock_retry()?;let t=Txn::load(mutation_root(&root_path)?)?;
 if n!=t.j.nonce||(!recover&&pid!=t.j.parent_pid){return Err(bad("Revalidation failed"))}
 if recover {
  if t.main_is(&signed_identity(&t.release))&&t.old_backup()&&t.record_new()&&any_health(&t)&&reg("DisplayVersion")?==t.release.version_text(){
   if !exists(&t.dir.join(DONE))?{mark_finished(&t,true)?;}
   let _=launch(&t,false)?;return Ok(())
  }
  rollback(&t)?;let _=launch(&t,false)?;return Ok(())
 }
 if !t.main_is(&t.old)||!t.record_old()||reg("DisplayVersion")?!=t.old.version.to_string()||!t.new_payload(){
  if t.main_is(&t.old)&&t.record_old(){let _=launch(&t,false);}
  return Err(bad("Pre-swap ownership check failed"))
 }
 if let Err(e)=replace(&t.r.path.join(MAIN),&t.dir.join(TARGET),&t.dir.join(BACKUP),&identity_pin(&t.old),&identity_pin(&signed_identity(&t.release))){
  persist_failure(&t,"swap",&e);
  if let Err(r)=rollback(&t){persist_failure(&t,"rollback",&r);return Err(r)}
  let _=launch(&t,false)?;return Ok(())
 }
 if !t.old_backup()||!t.main_is(&signed_identity(&t.release)){return Err(bad("Swap identity ambiguous; preserve backup"))}
 let mut child=match launch(&t,true){Ok(c)=>c,Err(e)=>{persist_failure(&t,"launch",&e);if let Err(r)=rollback(&t){persist_failure(&t,"rollback",&r);return Err(r)}let _=launch(&t,false)?;return Ok(())}};
 let commit=await_health(&t,&mut child).and_then(|_|{
  // Require actual live process after initial GUI handshake, again after
  // committing its signed ownership and version record.
  std::thread::sleep(Duration::from_millis(750));
  if child.try_wait()?.is_some()||!ack_valid(&t,child.id()){return Err(bad("New app lost health"))}
  commit_record(&t)?;
  if child.try_wait()?.is_some()||!ack_valid(&t,child.id()){return Err(bad("New app exited during commit"))}
  mark_finished(&t,true)
 });
 if let Err(e)=commit{
  persist_failure(&t,"health_commit",&e);
  // Kill only the exact newly created process, never any process found by
  // name or arbitrary PID; old backup retained if any recovery check fails.
  if child.try_wait()?.is_none(){child.kill()?;child.wait()?;}
  if let Err(r)=rollback(&t){persist_failure(&t,"rollback",&r);return Err(r)}
  let _=launch(&t,false)?;
 }
 Ok(())
}
pub fn helper(n:&str,pid:u32,recover:bool)->io::Result<()>{
 let result=helper_txn(n,pid,recover);
 if let Err(e)=&result{
  if cfg!(feature="managed-update-native"){
   let text=format!("FRACTURE update stopped. Verified backups are preserved; do not remove the transaction folder.\n\n{}",e);
   unsafe{windows_sys::Win32::UI::WindowsAndMessaging::MessageBoxW(null_mut(),wide(text).as_ptr(),wide("FRACTURE · recovery").as_ptr(),windows_sys::Win32::UI::WindowsAndMessaging::MB_OK|windows_sys::Win32::UI::WindowsAndMessaging::MB_ICONWARNING);}
  }
 }result
}
/// User must explicitly request recovery. The known local helper rechecks
/// everything, waits for the actual current app PID, then resumes/rolls back.
pub fn recover_start()->io::Result<()>{
 if !cfg!(feature="managed-update-native"){return Err(bad("Native updater disabled"))}
 let _lock=lock()?;let t=Txn::load(actual_root()?)?;
 if !t.main_is(&t.old)&&!t.main_is(&signed_identity(&t.release)){return Err(bad("Application identity unknown"))}
 spawn_verified_helper(&t.dir,&t.r.path,&t.j,&t.old,true,process::id())
}
fn quick_dir()->Option<PathBuf>{
 let me=std::env::current_exe().ok()?;
 if !me.file_name()?.to_str()?.eq_ignore_ascii_case(MAIN){return None}
 let p=me.parent()?;
 if !p.file_name()?.to_str()?.eq_ignore_ascii_case(su::STABLE_LEAF){return None}
 Some(p.join(su::STAGE_DIR))
}
pub fn recovery_pending()->bool{cfg!(feature="managed-update-native")&&quick_dir().is_some_and(|p|exists(&p).unwrap_or(true))}
pub fn cleanup_pending()->bool{recovery_pending()&&quick_dir().is_some_and(|p|exists(&p.join(DONE)).unwrap_or(false)||fs::read_dir(p).ok().is_some_and(|mut i|i.next().is_none()))}
static HEALTH_NONCE:OnceLock<String>=OnceLock::new();
pub fn is_health_entry()->bool{HEALTH_NONCE.get().is_some()}
pub fn health_pending()->bool{is_health_entry()&&recovery_pending()&&!cleanup_pending()}
pub fn health_entry(n:&str)->io::Result<()>{
 if !cfg!(feature="managed-update-native"){return Err(bad("Native updater disabled"))}
 let t=Txn::load(actual_root()?)?;
 if t.j.nonce!=n||t.release.version()!=app_version()||!t.main_is(&signed_identity(&t.release))||!t.old_backup(){return Err(bad("Health process not exact authorized target"))}
 HEALTH_NONCE.set(n.into()).map_err(|_|bad("Health already initialized"))
}
/// Called only after the native main window, actual controls and painting
/// have successfully initialized. A timer/process launch is NOT health.
pub fn gui_ready()->io::Result<()>{
 let Some(n)=HEALTH_NONCE.get()else{return Ok(())};
 let t=Txn::load(actual_root()?)?;
 if t.j.nonce!=*n||t.release.version()!=app_version()||!t.main_is(&signed_identity(&t.release)){return Err(bad("Health identity changed"))}
 let a=ack(&t,process::id());
 put(&t.dir.join(HEALTH),&serde_json::to_vec(&a).map_err(io::Error::other)?)
}
/// End-state cleanup runs only when old helper has exited and the operation
/// lock can be reacquired. Every deletion is by validated file handle.
pub fn cleanup_finished()->io::Result<()>{
 if !cleanup_pending(){return Ok(())}
 let _lock=lock()?;
 let r=actual_root()?;
 let dir=r.path.join(su::STAGE_DIR);
 let guard=paths::guard_directory(&dir)?;
 if !exists(&dir.join(DONE))?{
  if fs::read_dir(&dir)?.next().is_some(){return Err(bad("Unrecognized incomplete transaction"))}
  current(&r)?;drop(guard);drop(r);return fs::remove_dir(dir)
 }
 let done_bytes=bounded(&dir.join(DONE),16384)?;
 let done:Finished=serde_json::from_slice(&done_bytes).map_err(io::Error::other)?;
 let signed=SignedRelease::from_envelope(&done.release).map_err(io::Error::other)?;
 let t=Txn::auth(r,dir,guard,done.journal.clone(),signed,done.prior.clone())?;
 if done.schema!=1||done.nonce!=t.j.nonce{return Err(bad("Finish record mismatch"))}
 if done.committed{
  if !t.main_is(&signed_identity(&t.release))||!t.record_new()||reg("DisplayVersion")?!=t.release.version_text()||
     !done.health.as_ref().is_some_and(|h|h.pid!=0&&*h==ack(&t,h.pid)){return Err(bad("Commit not verified"))}
 }else if !t.main_is(&t.old)||!t.record_old()||reg("DisplayVersion")?!=t.old.version.to_string(){return Err(bad("Rollback not verified"))}
 let known=[HELPER,TARGET,BACKUP,FAILED,SIGNED,PRIOR,RECORD_NEW,RECORD_BACKUP,RECORD_RESTORE,RECORD_FAILED,HEALTH,DONE,READY,RECOVER_READY,su::STAGE_JOURNAL];
 for e in fs::read_dir(&t.dir)?{let e=e?;if !known.contains(&e.file_name().to_str().unwrap_or("")){return Err(bad("Unrecognized stage object; preserved"))}}
 remove_payload(&t.dir.join(BACKUP),t.old.size,&t.old.sha)?;
 for n in [TARGET,FAILED]{remove_payload(&t.dir.join(n),t.release.size(),t.release.sha256())?}
 for n in [RECORD_NEW,RECORD_FAILED]{remove_exact(&t.dir.join(n),&t.release.envelope())?}
 if let Some(b)=&t.prior{for n in [PRIOR,RECORD_BACKUP,RECORD_RESTORE]{remove_exact(&t.dir.join(n),b)?}}
 else if [PRIOR,RECORD_BACKUP,RECORD_RESTORE].iter().any(|n|exists(&t.dir.join(n)).unwrap_or(true)){return Err(bad("Unexpected prior record"))}
 if exists(&t.dir.join(HEALTH))?{
  let b=bounded(&t.dir.join(HEALTH),4096)?;
  let h:Health=serde_json::from_slice(&b).map_err(io::Error::other)?;
  if done.health.as_ref()!=Some(&h)||h.pid==0||h!=ack(&t,h.pid){return Err(bad("Unknown health file"))}
  remove_exact(&t.dir.join(HEALTH),&b)?;
 }
 for(k,recover)in [(READY,false),(RECOVER_READY,true)]{
  if exists(&t.dir.join(k))?{let b=bounded(&t.dir.join(k),4096)?;let v:Ready=serde_json::from_slice(&b).map_err(io::Error::other)?;
   if v.schema!=1||v.nonce!=t.j.nonce||v.recovery!=recover||v.helper_pid==0||v.parent_pid==0{return Err(bad("Unknown helper readiness file"))}
   remove_exact(&t.dir.join(k),&b)?;
  }
 }
 remove_exact(&t.dir.join(SIGNED),&t.release.envelope())?;
 remove_payload(&t.dir.join(HELPER),t.old.size,&t.old.sha)?;
 remove_exact(&t.dir.join(su::STAGE_JOURNAL),&serde_json::to_vec(&t.j).map_err(io::Error::other)?)?;
 // The self-contained proof is always removed last. An empty abandoned
 // directory is handled separately under the same lock on the next tick.
 remove_exact(&t.dir.join(DONE),&done_bytes)?;
 let dir=t.dir.clone();drop(t);fs::remove_dir(dir)?;Ok(())
}


/// Explicit recovery entry for a rare interrupted OS replacement where the
/// stable main executable is absent. No arbitrary path/PID is accepted;
/// recover only the signed/initial verified old backup to the absent name.
pub fn recover_offline()->io::Result<()>{
 if !cfg!(feature="managed-update-native"){return Err(bad("Native updater disabled"))}
 let me=std::env::current_exe()?;
 if me.file_name().and_then(|s|s.to_str())!=Some(HELPER){return Err(bad("Invalid recovery helper"))}
 let dir=me.parent().ok_or_else(||bad("No transaction folder"))?;
 if dir.file_name().and_then(|s|s.to_str())!=Some(su::STAGE_DIR){return Err(bad("Wrong recovery folder"))}
 let _lock=lock()?;let t=Txn::load(mutation_root(dir.parent().ok_or_else(||bad("No managed root"))?)?)?;
 if exists(&t.r.path.join(MAIN))?||!t.old_backup(){return Err(bad("Offline recovery requires absent main and exact old backup"))}
 rollback(&t)?;let _=launch(&t,false)?;Ok(())
}

#[cfg(test)]
mod native_transaction_fixtures{
 use super::*;
 #[test]
 fn fixture_actual_replace_backup_and_rollback(){
  let d=tempfile::tempdir().unwrap();let p=d.path().join(su::STABLE_LEAF);fs::create_dir(&p).unwrap();let old=p.join("old.data");let new=p.join("new.data");let backup=p.join("backup.data");let failed=p.join("failed.data");let foreign=p.join("foreign.data");
  put(&old,b"verified old fixture").unwrap();put(&new,b"verified new fixture").unwrap();put(&foreign,b"unrelated").unwrap();
  let _guard=paths::guard_managed_update_directory(&p).unwrap();
  assert!(replace(&old,&new,&backup,&bytes_pin(b"verified old fixture"),&bytes_pin(b"wrong signed identity")).is_err());
  assert_eq!(bounded(&old,32).unwrap(),b"verified old fixture");assert_eq!(bounded(&new,32).unwrap(),b"verified new fixture");assert!(!backup.exists());
  replace(&old,&new,&backup,&bytes_pin(b"verified old fixture"),&bytes_pin(b"verified new fixture")).unwrap();
  assert_eq!(bounded(&old,32).unwrap(),b"verified new fixture");assert_eq!(bounded(&backup,32).unwrap(),b"verified old fixture");assert!(!new.exists());
  put(&new,b"unrelated stage").unwrap();assert!(replace(&old,&new,&backup,&bytes_pin(b"verified new fixture"),&bytes_pin(b"unrelated stage")).is_err());assert_eq!(bounded(&backup,32).unwrap(),b"verified old fixture");
  replace(&old,&backup,&failed,&bytes_pin(b"verified new fixture"),&bytes_pin(b"verified old fixture")).unwrap();assert_eq!(bounded(&old,32).unwrap(),b"verified old fixture");assert_eq!(bounded(&failed,32).unwrap(),b"verified new fixture");
  assert!(move_new(&new,&old,&bytes_pin(b"unrelated stage")).is_err());
  assert!(remove_exact(&foreign,b"wrong identity").is_err());assert_eq!(bounded(&foreign,32).unwrap(),b"unrelated");
  remove_exact(&failed,b"verified new fixture").unwrap();assert!(!failed.exists());
  let fresh=p.join("fresh.data");move_new(&new,&fresh,&bytes_pin(b"unrelated stage")).unwrap();assert!(!new.exists());assert_eq!(bounded(&fresh,32).unwrap(),b"unrelated stage");
 }
 #[test]
 fn fixture_owned_partial_and_exclusive_operation_lock(){
  let d=tempfile::tempdir().unwrap();let p=d.path();let file=p.join("temporary.data");
  let result=paths::create_verified_local(&file,|f|{f.write_all(b"partial fixture")?;Err(bad("synthetic interruption"))});
  assert!(result.is_err());assert!(!file.exists());
  let l=p.join("operation.lock");
  let mut a=paths::open_managed_lock(&l,true).unwrap();a.write_all(su::LOCK_CONTENT).unwrap();a.sync_all().unwrap();
  assert!(paths::open_managed_lock(&l,false).is_err());drop(a);
  let b=paths::open_managed_lock(&l,false).unwrap();assert_eq!(bytes(&b,64).unwrap(),su::LOCK_CONTENT);drop(b);
 }
}
