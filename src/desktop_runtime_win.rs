//! Private Windows transport. Only a compile-time approved, complete runtime can launch.
use odium_fileguard::{desktop::{self as d,Command,Memory,Frame,RuntimeManifest},paths};
use std::{collections::{BTreeSet,BTreeMap},ffi::OsString,fs::{self,File},io::{self,BufReader,Write},os::windows::{ffi::OsStringExt,io::FromRawHandle},path::{Path,PathBuf},ptr::{null,null_mut},sync::mpsc::{self,Receiver,RecvTimeoutError},thread,time::{Duration,Instant}};
use windows_sys::Win32::{Foundation::*,Security::SECURITY_ATTRIBUTES,Storage::FileSystem::*,System::{SystemInformation::{GlobalMemoryStatusEx,MEMORYSTATUSEX,GetSystemDirectoryW},Com::CoTaskMemFree,JobObjects::*,Pipes::CreatePipe,Threading::*},UI::Shell::{SHGetKnownFolderPath,FOLDERID_LocalAppData}};
use crate::platform::wide;
fn err()->io::Error{io::Error::last_os_error()}
pub fn root()->io::Result<PathBuf>{
 let mut p=null_mut();let hr=unsafe{SHGetKnownFolderPath(&FOLDERID_LocalAppData,0,null_mut(),&mut p)};
 if hr<0||p.is_null(){return Err(d::bad("LocalAppData unavailable"))}
 let mut n=0;while n<4096&&unsafe{*p.add(n)}!=0{n+=1}
 let result=if n<4096{Ok(PathBuf::from(OsString::from_wide(unsafe{std::slice::from_raw_parts(p,n)})).join("FRACTURE").join("Systems"))}else{Err(d::bad("data directory path"))};
 unsafe{CoTaskMemFree(p.cast())};result
}
pub fn memory()->Option<Memory>{let mut m:MEMORYSTATUSEX=unsafe{std::mem::zeroed()};m.dwLength=std::mem::size_of::<MEMORYSTATUSEX>()as u32;if unsafe{GlobalMemoryStatusEx(&mut m)}==0{return None}Some(Memory{total_mib:m.ullTotalPhys/1048576,available_mib:m.ullAvailPhys/1048576})}
#[derive(Clone,Copy,Eq,PartialEq)]
pub enum Profile {Desktop,Package,#[cfg(feature="desktop-qa")] FixedQa}
pub struct Approved {
 pub profile:Profile,
 pub runtime_file_count:usize,
 pub runtime:PathBuf,
 pub exe:PathBuf,
 pub media:PathBuf,
 pub companion:Option<PathBuf>,
 _files:Vec<File>,
 _dirs:Vec<paths::DirectoryGuard>,
}
fn runtime_manifest()->io::Result<RuntimeManifest>{d::RuntimeManifest::parse(d::RUNTIME.ok_or_else(||d::bad("No independently verified Windows QEMU runtime is enabled"))?)}
use odium_fileguard::desktop_verify::{self as dv,Check,Phase};
use std::sync::atomic::AtomicBool;
fn verify_tree(runtime:&Path)->io::Result<(Vec<File>,Vec<paths::DirectoryGuard>)>{
 let cancel=AtomicBool::new(false);let mut check=Check::new(&cancel,|_|{});verify_tree_checked(runtime,&mut check)
}
fn verify_tree_checked(runtime:&Path,check:&mut Check<'_,impl FnMut(dv::Progress)>)->io::Result<(Vec<File>,Vec<paths::DirectoryGuard>)>{
 let m=runtime_manifest()?;
 let total=m.files.iter().map(|f|f.size).sum::<u64>();let mut offset=0;check.phase(Phase::Runtime,total)?;
 // Every file in the complete runtime tree must match one pinned identity.
 let listed:BTreeMap<_,_>=m.files.iter().map(|p|(p.path.to_ascii_lowercase(),p)).collect();
 let mut folders=BTreeSet::new();for p in &m.files {let mut cur=Path::new(&p.path).parent();while let Some(q)=cur {if !q.as_os_str().is_empty(){folders.insert(q.to_string_lossy().replace('\\',"/").to_ascii_lowercase());}cur=q.parent()}}
 let mut stack=vec![runtime.to_path_buf()];let mut seen=BTreeSet::new();let mut files=Vec::new();let mut guards=Vec::new();
 while let Some(dir)=stack.pop(){
  check.ok()?;guards.push(paths::guard_directory(&dir)?);
  for entry in fs::read_dir(&dir)? {
   check.ok()?;let ent=entry?;let path=ent.path();let name=path.strip_prefix(runtime).map_err(|_|d::bad("runtime path"))?.to_str().ok_or_else(||d::bad("runtime Unicode"))?.replace('\\',"/").to_ascii_lowercase();
   if !d::safe_relative(&format!("{name}/file"))&&name!="ucrt64" {return Err(d::bad("unexpected runtime name"))}
   let kind=ent.file_type()?;if kind.is_symlink(){return Err(d::bad("runtime link"))}
   if kind.is_dir(){if !folders.contains(&name){return Err(d::bad("unexpected runtime directory"))}stack.push(path);if stack.len()+guards.len()>4096{return Err(d::bad("runtime tree bound"))}continue}
   if !kind.is_file()||!seen.insert(name.clone()){return Err(d::bad("unexpected runtime object"))}
   let pin=listed.get(&name).ok_or_else(||d::bad("unexpected runtime file"))?;
   let f=paths::open_local_file(&path)?;if f.metadata()?.len()!=pin.size{return Err(d::bad("Runtime file length"))}check.sha256(&f,pin.size,&pin.sha256,Phase::Runtime,offset,total)?;offset+=pin.size;files.push(f);
  }
 }
 if seen.len()!=listed.len(){return Err(d::bad("runtime files missing"))}Ok((files,guards))
}
fn verify_companion(folder:&Path,check:&mut Check<'_,impl FnMut(dv::Progress)>)->io::Result<(PathBuf,File)>{
 for (name,len,sha) in d::COMPANIONS {
  check.ok()?;
  let path=folder.join(name);
  let f=match paths::open_local_file(&path){Ok(f)=>f,Err(e) if e.kind()==io::ErrorKind::NotFound=>continue,Err(e)=>return Err(e)};
  if f.metadata()?.len()!=*len{return Err(d::bad("Companion CD length"))}check.phase(Phase::Companion,*len)?;
  check.sha256(&f,*len,sha,Phase::Companion,0,*len)?;return Ok((path,f))
 }
 Err(d::bad("Verified Field Edition companion CD missing"))
}
/// The caller holds the exact verified ISO handle and its directory throughout
/// this read-only step. No duplicate full ISO digest, no cached launch trust.
pub(in crate::win) fn readiness_after_image(root:&Path,check:&mut Check<'_,impl FnMut(dv::Progress)>)->io::Result<d::Readiness>{
 use d::Readiness::*;
 let runtime=root.join("runtime").join("qemu-msys2-ucrt64-11.2.0-1");
 let (_files,_guards)=match verify_tree_checked(&runtime,check){
  Ok(v)=>v,Err(_)=>{check.ok()?;return Ok(RuntimeUnavailable)}
 };
 let _companion=match verify_companion(&root.join("desktop"),check){
  Ok(v)=>v,Err(_)=>{check.ok()?;return Ok(MediaUnavailable)}
 };
 check.phase(Phase::Memory,0)?;check.ok()?;
 Ok(if memory().is_none_or(|m|m.choices().is_empty()){RamUnavailable}else{Ready})
}
pub fn readiness()->d::Readiness{
 use d::Readiness::*;
 let Ok(r)=root()else{return RuntimeUnavailable};let folder=r.join("desktop");
 let Ok(_dir)=paths::guard_directory(&folder)else{return MediaUnavailable};
 let Ok(f)=paths::open_local_file(&folder.join(d::ISO))else{return MediaUnavailable};
 let cancel=AtomicBool::new(false);let mut check=Check::new(&cancel,|_|{});
 if f.metadata().map_or(true,|m|m.len()!=d::ISO_SIZE)||check.sha512(&f,d::ISO_SIZE,d::ISO_SHA512,Phase::Image).is_err(){return MediaUnavailable}
 readiness_after_image(&r,&mut check).unwrap_or(MediaUnavailable)
}
pub(super) fn approve_checked(ram:u32,profile:Profile,check:&mut Check<'_,impl FnMut(dv::Progress)>)->io::Result<Approved>{
 if memory().is_none_or(|m|!m.permits(ram)){return Err(d::bad("Insufficient memory"))}
 let r=root()?;let runtime=r.join("runtime").join("qemu-msys2-ucrt64-11.2.0-1");
 // Keep the exact media handles/identity locked through entire approval.
 let (media,f,guard)=match profile{
 Profile::Desktop|Profile::Package=>{let folder=r.join("desktop");let guard=paths::guard_directory(&folder)?;let media=folder.join(d::ISO);let f=paths::open_local_file(&media)?;
 if f.metadata()?.len()!=d::ISO_SIZE{return Err(d::bad("Debian ISO length"))}check.sha512(&f,d::ISO_SIZE,d::ISO_SHA512,Phase::Image)?;(media,f,guard)},
 #[cfg(feature="desktop-qa")]
 Profile::FixedQa=>{let folder=r.join("qa");let guard=paths::guard_directory(&folder)?;let path=folder.join(d::QA_IMAGE);let f=paths::open_local_file(&path)?;check.phase(Phase::Image,d::QA_SIZE)?;check.sha256(&f,d::QA_SIZE,d::QA_HASH,Phase::Image,0,d::QA_SIZE)?;(path,f,guard)}
 };
 let (mut files,mut guards)=verify_tree_checked(&runtime,check)?;let runtime_file_count=files.len();
 files.push(f);guards.push(guard);
 let companion=match profile{
 Profile::Desktop|Profile::Package=>{let (p,f)=verify_companion(&r.join("desktop"),check)?;files.push(f);Some(p)},
 #[cfg(feature="desktop-qa")]
 Profile::FixedQa=>None
 };
 check.phase(Phase::Memory,0)?;check.ok()?;
 if memory().is_none_or(|m|!m.permits(ram)){return Err(d::bad("Available memory changed"))}
 Ok(Approved{profile,runtime_file_count,exe:runtime.join(d::RUNTIME_EXE),runtime,media,companion,_files:files,_dirs:guards})
}
#[cfg(feature="desktop-qa")]
pub fn approve(ram:u32,profile:Profile)->io::Result<Approved>{
 let c=AtomicBool::new(false);approve_checked(ram,profile,&mut Check::new(&c,|_|{}))
}
struct Handle(HANDLE);
impl Handle{fn new(v:HANDLE)->io::Result<Self>{if v.is_null()||v==INVALID_HANDLE_VALUE{Err(err())}else{Ok(Self(v))}}fn into_file(self)->File{let h=self.0;std::mem::forget(self);unsafe{File::from_raw_handle(h.cast())}}}
impl Drop for Handle{fn drop(&mut self){unsafe{CloseHandle(self.0)};}}
fn pipe()->io::Result<(Handle,Handle)>{let mut r=null_mut();let mut w=null_mut();let sa=SECURITY_ATTRIBUTES{nLength:std::mem::size_of::<SECURITY_ATTRIBUTES>()as u32,lpSecurityDescriptor:null_mut(),bInheritHandle:1};if unsafe{CreatePipe(&mut r,&mut w,&sa,65536)}==0{return Err(err())}Ok((Handle::new(r)?,Handle::new(w)?))}
fn no_inherit(h:&Handle)->io::Result<()>{if unsafe{SetHandleInformation(h.0,HANDLE_FLAG_INHERIT,0)}==0{Err(err())}else{Ok(())}}
struct Attributes{_storage:Vec<usize>,ptr:LPPROC_THREAD_ATTRIBUTE_LIST}
impl Attributes{fn new(handles:&[HANDLE])->io::Result<Self>{let mut size=0;unsafe{InitializeProcThreadAttributeList(null_mut(),1,0,&mut size)};if size==0||size>65536{return Err(d::bad("attribute list"))}let mut storage=vec![0usize;size.div_ceil(std::mem::size_of::<usize>())];let ptr=storage.as_mut_ptr().cast();if unsafe{InitializeProcThreadAttributeList(ptr,1,0,&mut size)}==0{return Err(err())}let a=Self{_storage:storage,ptr};if unsafe{UpdateProcThreadAttribute(a.ptr,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,handles.as_ptr().cast(),std::mem::size_of_val(handles),null_mut(),null_mut())}==0{return Err(err())}Ok(a)}}
impl Drop for Attributes{fn drop(&mut self){unsafe{DeleteProcThreadAttributeList(self.ptr)}}}
struct Process{job:Handle,process:Handle}
impl Process{fn running(&self)->bool{(unsafe{WaitForSingleObject(self.process.0,0)})==WAIT_TIMEOUT}}
impl Drop for Process{fn drop(&mut self){unsafe{TerminateJobObject(self.job.0,1);WaitForSingleObject(self.process.0,3000);}}}
fn system32()->io::Result<String>{let mut b=[0u16;4096];let n=unsafe{GetSystemDirectoryW(b.as_mut_ptr(),b.len()as u32)}as usize;if n==0||n>=b.len(){return Err(err())}String::from_utf16(&b[..n]).map_err(|_|d::bad("Windows system directory"))}
fn start_direct(a:&Approved,ram:u32,tmp:&Path,accel:d::DesktopAccel)->io::Result<(Process,File,File)>{
 let (in_child,in_parent)=pipe()?;no_inherit(&in_parent)?;
 let (out_parent,out_child)=pipe()?;no_inherit(&out_parent)?;
 // Redirect stderr to local NUL. Never parse human error text as QMP.
 let sa=SECURITY_ATTRIBUTES{nLength:std::mem::size_of::<SECURITY_ATTRIBUTES>()as u32,lpSecurityDescriptor:null_mut(),bInheritHandle:1};
 let nul=Handle::new(unsafe{CreateFileW(wide("NUL").as_ptr(),GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,&sa,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,null_mut())})?;
 let list=[in_child.0,out_child.0,nul.0];let attrs=Attributes::new(&list)?;
 let mut startup:STARTUPINFOEXW=unsafe{std::mem::zeroed()};startup.StartupInfo.cb=std::mem::size_of::<STARTUPINFOEXW>()as u32;startup.StartupInfo.dwFlags=STARTF_USESTDHANDLES;startup.StartupInfo.hStdInput=in_child.0;startup.StartupInfo.hStdOutput=out_child.0;startup.StartupInfo.hStdError=nul.0;startup.lpAttributeList=attrs.ptr;
 let job=Handle::new(unsafe{CreateJobObjectW(null(),null())})?;
 let mut limits:JOBOBJECT_EXTENDED_LIMIT_INFORMATION=unsafe{std::mem::zeroed()};limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|JOB_OBJECT_LIMIT_ACTIVE_PROCESS;limits.BasicLimitInformation.ActiveProcessLimit=1;
 if unsafe{SetInformationJobObject(job.0,JobObjectExtendedLimitInformation,(&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),std::mem::size_of_val(&limits)as u32)}==0{return Err(err())}
 let args=match a.profile{
 Profile::Desktop|Profile::Package=>{
  let companion=a.companion.as_ref().ok_or_else(||d::bad("verified companion missing"))?;
  match accel{
   d::DesktopAccel::Tcg=>d::tcg_desktop_paused_args(&a.runtime,&a.media,companion,ram)?,
   d::DesktopAccel::WhpxCandidate=>{
    #[cfg(feature="debian-whpx-qa")]{d::whpx_desktop_candidate_args(&a.runtime,&a.media,companion,ram)?}
    #[cfg(not(feature="debian-whpx-qa"))]{return Err(d::bad("Private Debian WHPX QA is disabled"))}
   }
  }
 },
 #[cfg(feature="desktop-qa")] Profile::FixedQa=>{if accel!=d::DesktopAccel::Tcg{return Err(d::bad("Fixed TCG fixture accelerator cannot change"))}d::fixed_qa_args(&a.runtime,&a.media,ram)?},
 };
 let mut line=wide(args.iter().map(|a|d::quote_arg(a)).collect::<io::Result<Vec<_>>>()?.join(" "));
 let sys=system32()?;let bin=a.exe.parent().ok_or_else(||d::bad("runtime bin"))?;
 let cwd=d::private_cwd(tmp);
 let cwd_w=wide(&cwd);
 // Explicit absolute exe, BIOS and firmware still resolve in the verified package.
 // Cwd, cache and profile paths now resolve ONLY under this private session.
 let mut env:Vec<u16>=Vec::new();for e in d::session_environment(tmp,bin,Path::new(&sys))?{env.extend(e.encode_utf16());env.push(0)}env.push(0);
 let mut pi:PROCESS_INFORMATION=unsafe{std::mem::zeroed()};
 if memory().is_none_or(|m|!m.permits(ram)){return Err(d::bad("Available memory changed"))}
 let ok=unsafe{CreateProcessW(wide(&a.exe).as_ptr(),line.as_mut_ptr(),null(),null(),1,CREATE_SUSPENDED|CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT|EXTENDED_STARTUPINFO_PRESENT,env.as_ptr().cast(),cwd_w.as_ptr(),&startup.StartupInfo,&mut pi)};
 if ok==0{return Err(err())}
 let process=Handle::new(pi.hProcess)?;let main=Handle::new(pi.hThread)?;
 if unsafe{AssignProcessToJobObject(job.0,process.0)}==0{unsafe{TerminateProcess(process.0,1);WaitForSingleObject(process.0,3000);}return Err(d::bad("VM process could not be contained in its owned job"))}
 let process=Process{job,process};if unsafe{ResumeThread(main.0)}==u32::MAX{return Err(err())};
 drop((in_child,out_child,nul,main));
 Ok((process,in_parent.into_file(),out_parent.into_file()))
}
#[derive(Debug)]
pub struct StopEvidence {pub runtime_before:usize,pub runtime_after:usize,pub private_cache_files:usize}
fn private_file_count(root:&Path)->io::Result<usize>{
 use std::os::windows::fs::MetadataExt;
 let mut stack=vec![root.to_path_buf()];let mut files=0usize;let mut count=0usize;
 while let Some(p)=stack.pop(){
   let m=fs::symlink_metadata(&p)?;
   if m.file_attributes()&FILE_ATTRIBUTE_REPARSE_POINT!=0{return Err(d::bad("unexpected reparse object in private cache"))}
   if m.is_dir(){for e in fs::read_dir(p)?{stack.push(e?.path());count+=1;if count>4096{return Err(d::bad("private cache count bound"))}}}
   else if m.is_file(){files+=1;}else{return Err(d::bad("unexpected private cache object"))}
 }Ok(files)
}

// Ordinary viewer retains its existing TempDir lifecycle. The private
// fixed QA owns a fresh separate stage and NEVER recursively deletes it,
// even on startup error; only exact verified fixture/media leaves may be
// removed after proven process exit.
enum SessionFolder {
 Ordinary(tempfile::TempDir),
 #[cfg(feature="debian-whpx-ingress-qa")]
 RetainedQa(PathBuf),
}
impl SessionFolder {
 fn path(&self)->&Path{match self{Self::Ordinary(p)=>p.path(),#[cfg(feature="debian-whpx-ingress-qa")] Self::RetainedQa(p)=>p}}
 fn retain(&mut self){match self{Self::Ordinary(p)=>p.disable_cleanup(true),#[cfg(feature="debian-whpx-ingress-qa")] Self::RetainedQa(_)=>{}}}
}
pub struct Guest{process:Process,tx:File,rx:Receiver<io::Result<serde_json::Value>>,serial:u64,pub actual_ram_mib:u32,pub actual_accel:d::DesktopAccel,frame:PathBuf,ingress:Option<IngressMedium>,package_gate:Option<odium_fileguard::debian_package_broker::SessionGate>,private_retained:bool,_folder:SessionFolder,_approved:Approved,
 #[cfg(feature="debian-whpx-ingress-qa")]
 qa_startup:Option<(odium_fileguard::debian_whpx_ingress_qa::Witness,odium_fileguard::debian_whpx_ingress_qa::Witness)>,
 // Also tracked in ordinary GUI full snapshots, not only fixed QA.
 qa_guest_shutdown_observed:bool,
 ordinary_cleanup_authorized:bool,runtime_exit_verified:bool,original_exit_verified:bool,
}
impl Guest {
 #[cfg(feature="desktop-qa")]
 pub fn start(a:Approved,ram:u32)->io::Result<Self>{Self::start_with_accel(a,ram,d::DesktopAccel::Tcg,&AtomicBool::new(false))}
 pub(super) fn start_with_accel(a:Approved,ram:u32,accel:d::DesktopAccel,cancel:&AtomicBool)->io::Result<Self>{
  Self::start_with_accel_core(a,ram,accel,cancel,None)
 }
 #[cfg(feature="debian-whpx-ingress-qa")]
 fn start_fixed_ingress_qa(a:Approved,folder:PathBuf,cancel:&AtomicBool)->io::Result<Self>{
  use odium_fileguard::debian_whpx_ingress_qa as q;
  if a.profile!=Profile::Desktop||a.runtime_file_count!=361||a.companion.as_ref().is_none_or(|p|!q::fixed_companion(p))||!q::owned_session(&folder){return Err(d::bad("Exact private Debian QA profile required"))}
  Self::start_with_accel_core(a,q::RAM_MIB,d::DesktopAccel::WhpxCandidate,cancel,Some(folder))
 }
 fn start_with_accel_core(a:Approved,ram:u32,accel:d::DesktopAccel,cancel:&AtomicBool,qa_folder:Option<PathBuf>)->io::Result<Self>{
  use std::sync::atomic::Ordering;
  #[cfg(not(feature="debian-whpx-ingress-qa"))]
  if qa_folder.is_some(){return Err(d::bad("Private Debian ingress QA disabled"))}
  #[cfg(feature="debian-whpx-ingress-qa")]
  let is_fixed_qa=qa_folder.is_some();
  if cancel.load(Ordering::Acquire){return Err(io::ErrorKind::Interrupted.into())}
  if matches!(a.profile,Profile::Desktop|Profile::Package){
   if crate::win::windows_media_ui::token_elevated()!=Some(false){return Err(d::bad("Use the ordinary non-elevated Desktop session"))}
   if crate::lab_win::check_host().native_architecture!=odium_fileguard::lab::NativeArchitecture::X64{return Err(d::bad("Native x64 Desktop host unavailable"))}
  }
  if accel==d::DesktopAccel::WhpxCandidate{
   if !cfg!(feature="debian-whpx-qa")||!matches!(a.profile,Profile::Desktop|Profile::Package){return Err(d::bad("Private WHPX Debian candidate disabled"))}
   let host=crate::lab_win::check_host();
   if host.native_architecture!=odium_fileguard::lab::NativeArchitecture::X64||host.whp!=odium_fileguard::lab::Whp::HypervisorReported{return Err(d::bad("WHPX host capability not confirmed; no fallback"))}
   if cancel.load(Ordering::Acquire){return Err(io::ErrorKind::Interrupted.into())}
  }
  if a.profile==Profile::Package&&(!cfg!(feature="debian-offline-package-dev")||!odium_fileguard::debian_offline_package::available()){return Err(d::bad("Verified Debian package provenance not pinned"))}
  let package_gate=(a.profile==Profile::Package).then(odium_fileguard::debian_package_broker::SessionGate::default);
  // No arbitrary file path accepted. Same-user tampering is not a security boundary.
  let mut folder=match qa_folder{
   #[cfg(feature="debian-whpx-ingress-qa")]
   Some(p)=>{
    let guard=paths::guard_debian_ingress_qa_namespace(&p)?;guard.revalidate()?;
    if fs::read_dir(&p)?.next().is_some(){return Err(d::bad("Private QA guest directory must be fresh and empty"))}
    SessionFolder::RetainedQa(p)
   }
   #[cfg(not(feature="debian-whpx-ingress-qa"))]
   Some(_)=>return Err(d::bad("Private Debian ingress QA disabled")),
   None=>SessionFolder::Ordinary(tempfile::Builder::new().prefix("fracture-known-desktop-").tempdir()?),
  };
  let _guard=paths::guard_directory(folder.path())?;drop(_guard);
  for sub in d::SESSION_DIRS{
       let dir=d::session_subpath(folder.path(),sub)?;
       fs::create_dir(&dir)?;
       // Refuse reparse/alias filesystem paths. Do not hold write-sharing
       // locks on private directories because this child may write its own cache.
       drop(paths::guard_directory(&dir)?);
  }
  let frame=folder.path().join("frame.ppm");let (process,tx,rx)=match start_direct(&a,ram,folder.path(),accel){
   Ok(v)=>v,
   Err(e)=>{folder.retain();return Err(io::Error::new(e.kind(),"Desktop process startup failed; fresh private session retained for review"))},
  };
  let (sender,receiver)=mpsc::sync_channel(16);
  thread::spawn(move||{let mut r=BufReader::new(rx);loop{let value=d::line(&mut r);let stop=value.is_err();if sender.send(value).is_err()||stop{break}}});
  let mut g=Self{process,tx,rx:receiver,serial:0,actual_ram_mib:0,actual_accel:d::DesktopAccel::Tcg,frame,ingress:None,package_gate,private_retained:false,_folder:folder,_approved:a,
   #[cfg(feature="debian-whpx-ingress-qa")]
   qa_startup:None,
   qa_guest_shutdown_observed:false,ordinary_cleanup_authorized:false,runtime_exit_verified:false,original_exit_verified:false,
  };
  let startup=(||->io::Result<()>{
  if g.receive(Duration::from_secs(15))?.get("QMP").is_none(){return Err(d::bad("missing QMP greeting"))}
  use serde_json::json;
  g.call(Command::Capabilities,&mut |_|{})?;
  #[cfg(feature="debian-whpx-ingress-qa")]
  let ordinary_desktop=!is_fixed_qa&&matches!(g._approved.profile,Profile::Desktop|Profile::Package);
  #[cfg(not(feature="debian-whpx-ingress-qa"))]
  let ordinary_desktop=matches!(g._approved.profile,Profile::Desktop|Profile::Package);
  if ordinary_desktop{
   use odium_fileguard::desktop_optical_gate as gate;
   g.observe_desktop_graph(gate::State::Paused,ram,accel,None,&mut |_|{})?;
   if cancel.load(Ordering::Acquire){return Err(io::ErrorKind::Interrupted.into())}
   let ack=g.exchange(json!({"execute":"cont"}),4,&mut |_|{})?;
   if !ack.as_object().is_some_and(serde_json::Map::is_empty){return Err(d::bad("Desktop resume ack not confirmed"))}
   g.observe_desktop_graph(gate::State::Running,ram,accel,None,&mut |_|{})?;
   if cancel.load(Ordering::Acquire){return Err(io::ErrorKind::Interrupted.into())}
   return Ok(())
  }
  let status=g.call(Command::Status,&mut |_|{})?;
  let memory=g.call(Command::Memory,&mut |_|{})?;
  let network=g.exchange(json!({"execute":"query-rx-filter"}),4,&mut |_|{})?;
  if memory.get("base-memory").and_then(serde_json::Value::as_u64)!=Some(u64::from(ram)*1048576){return Err(d::bad("QMP RAM mismatch"))}
  if !network.as_array().is_some_and(|a|a.is_empty()){return Err(d::bad("Unexpected NIC evidence"))}
  match accel{
   d::DesktopAccel::Tcg=>{
    if status.get("running").and_then(serde_json::Value::as_bool)!=Some(true){return Err(d::bad("guest is not running"))}
   },
   d::DesktopAccel::WhpxCandidate=>{
    // WHPX is not assumed merely from host capability or CLI arguments.
    // Continue exactly once only after actual paused runtime/accelerator,
    // RAM, two readonly optical roles, empty ingress and no NIC observation.
    let accelerators=g.exchange(json!({"execute":"query-accelerators"}),4,&mut |_|{})?;
    let blocks=g.exchange(json!({"execute":"query-block"}),4,&mut |_|{})?;
    let nodes=g.exchange(json!({"execute":"query-named-block-nodes"}),4,&mut |_|{})?;
    let media=g._approved.media.to_str().ok_or_else(||d::bad("Debian media Unicode"))?;
    let companion=g._approved.companion.as_ref().ok_or_else(||d::bad("Missing companion media"))?;
    let (_,len,_)=d::COMPANIONS.iter().find(|(name,_,_)|companion.file_name().and_then(|n|n.to_str())==Some(*name)).ok_or_else(||d::bad("Unrecognized companion media"))?;
    let companion=companion.to_str().ok_or_else(||d::bad("Companion media Unicode"))?;
    if !d::whpx_accelerator_active(&accelerators){return Err(d::bad("QMP enabled accelerator is not WHPX; no fallback"))}
    if status.get("running").and_then(serde_json::Value::as_bool)!=Some(false)||!matches!(status.get("status").and_then(serde_json::Value::as_str),Some("prelaunch"|"paused")){return Err(d::bad("WHPX pre-resume state is not paused; refusing"))}
    if memory.get("plugged-memory").and_then(serde_json::Value::as_u64)!=Some(0){return Err(d::bad("WHPX unexpected memory observation; refusing"))}
    if !d::readonly_desktop_optical_roles(&blocks,&nodes,(media,d::ISO_SIZE),(companion,*len)){return Err(d::bad("WHPX expected two exact readonly CDs and one empty slot not confirmed"))}
    if !d::whpx_paused_desktop_gate(&accelerators,&status,&memory,&network,&blocks,&nodes,ram,(media,d::ISO_SIZE),(companion,*len)){return Err(d::bad("WHPX paused policy observation mismatch; no fallback"))}
    #[cfg(feature="debian-whpx-ingress-qa")]
    let qa_paused=if is_fixed_qa{Some(g.qa_observe(odium_fileguard::debian_whpx_ingress_qa::RunState::Paused,None)?)}else{None};
    if cancel.load(Ordering::Acquire){return Err(io::ErrorKind::Interrupted.into())}
    // Private QA has the same resume path, but retains and requires the
    // full fresh three-role snapshot before and after this one continuation.
    g.exchange(json!({"execute":"cont"}),4,&mut |_|{})?;
    if g.call(Command::Status,&mut |_|{})?.get("running").and_then(serde_json::Value::as_bool)!=Some(true)||
       !d::whpx_accelerator_active(&g.exchange(json!({"execute":"query-accelerators"}),4,&mut |_|{})?)||
       !g.exchange(json!({"execute":"query-rx-filter"}),4,&mut |_|{})?.as_array().is_some_and(|a|a.is_empty()){
      return Err(d::bad("WHPX resume observation mismatch; no fallback"))
    }
    #[cfg(feature="debian-whpx-ingress-qa")]
    if let Some(paused)=qa_paused{
     let running=g.qa_observe(odium_fileguard::debian_whpx_ingress_qa::RunState::Running,None)?;
     g.qa_startup=Some((paused,running));
    }
   }
  }
  Ok(())})();
  if let Err(e)=startup{
   unsafe{TerminateJobObject(g.process.job.0,1)};
   if !g.wait_for_exit(Duration::from_secs(5)){
    g.retain_private();
    return Err(io::Error::new(e.kind(),format!("{e}; owned startup process exit not confirmed; private directory retained")))
   }
   if matches!(g._approved.profile,Profile::Desktop|Profile::Package){
    g.retain_private();
    return Err(io::Error::new(e.kind(),format!("{e}; startup private directory retained")))
   }
   return Err(e)
  }
  g.actual_ram_mib=ram;g.actual_accel=accel;Ok(g)
 }
 fn receive(&self,t:Duration)->io::Result<serde_json::Value>{self.rx.recv_timeout(t).map_err(|e|match e{RecvTimeoutError::Timeout=>io::Error::new(io::ErrorKind::TimedOut,"guest response timed out"),RecvTimeoutError::Disconnected=>io::ErrorKind::UnexpectedEof.into()})?}
 pub fn call(&mut self,c:Command,events:&mut impl FnMut(d::Event))->io::Result<serde_json::Value>{
  let id=self.serial.checked_add(1).ok_or_else(||d::bad("Request counter"))?;
  let request=c.value(id,&self.frame)?;
  self.exchange(request,if c==Command::Frame{8}else{4},events)
 }
 fn exchange(&mut self,mut request:serde_json::Value,secs:u64,events:&mut impl FnMut(d::Event))->io::Result<serde_json::Value>{
  self.serial=self.serial.checked_add(1).ok_or_else(||d::bad("Request counter"))?;
  request["id"]=self.serial.into();
  let mut data=serde_json::to_vec(&request).map_err(|_|d::bad("QMP encoding"))?;data.push(b'\n');
  if data.len()>8192{return Err(d::bad("Request too large"))}
  self.tx.write_all(&data)?;self.tx.flush()?;
  let end=Instant::now()+Duration::from_secs(secs);
  for _ in 0..128 {let timeout=end.checked_duration_since(Instant::now()).ok_or_else(||io::Error::new(io::ErrorKind::TimedOut,"Guest response timed out"))?;let v=self.receive(timeout)?;
    if let Some(e)=d::event(&v){
      if matches!(e,d::Event::GuestShutdown|d::Event::ShuttingDown|d::Event::HostStop){self.qa_guest_shutdown_observed=true;}
      events(e)
    }
    if v.get("id").and_then(serde_json::Value::as_u64)==Some(self.serial){if v.get("error").is_some(){return Err(d::bad("Guest rejected allowed action"))}return v.get("return").cloned().ok_or_else(||d::bad("QMP reply"))}
  }Err(d::bad("Unexpected event volume"))
 }
 /// Exact closed Desktop host-session guard. The private QA variant
 /// has its own namespace; neither route accepts user-chosen paths.
 fn desktop_scope_guard(&self)->io::Result<paths::DirectoryGuard>{
  let path=self._folder.path();
  if odium_fileguard::desktop_optical_gate::owns_ordinary_session(path){return paths::guard_desktop_session_namespace(path)}
  #[cfg(feature="debian-whpx-ingress-qa")]
  if odium_fileguard::debian_whpx_ingress_qa::owned_session(path){return paths::guard_debian_ingress_qa_namespace(path)}
  Err(d::bad("Unrecognized owned Desktop optical session"))
 }
 /// Shared live graph: exact readonly raw/file pairs (no hidden backing,
 /// duplicates or extra nodes), actual selected accelerator and RAM, zero
 /// hotplug and NIC, guarded paths and freshly observed process status.
 /// No semantic XFCE/Desktop or isolation classification.
 fn observe_desktop_graph(&mut self,state:odium_fileguard::desktop_optical_gate::State,ram:u32,accel:d::DesktopAccel,inbound:Option<(PathBuf,u64)>,events:&mut impl FnMut(d::Event))->io::Result<()>{
  use odium_fileguard::{desktop_optical_gate as gate,guest_ingress as i,debian_package_broker as b};
  use serde_json::json;
  if !matches!(self._approved.profile,Profile::Desktop|Profile::Package)||self._approved.runtime_file_count!=361{return Err(d::bad("Unrecognized verified Desktop session profile"))}
  let session=self._folder.path().to_path_buf();let guard=self.desktop_scope_guard()?;guard.revalidate()?;
  let media=self._approved.media.clone();let kit=self._approved.companion.clone().ok_or_else(||d::bad("Known companion CD missing"))?;
  let (_,size,_)=d::COMPANIONS.iter().find(|(n,_,_)|kit.file_name().and_then(|v|v.to_str())==Some(*n)).ok_or_else(||d::bad("Unexpected companion CD identity"))?;
  if media.file_name().and_then(|v|v.to_str())!=Some(d::ISO){return Err(d::bad("Unexpected live ISO identity"))}
  if let Some((path,bytes))=&inbound{
   let leaf=if self._approved.profile==Profile::Package{b::PACKAGE_MEDIA_FILENAME}else{i::MEDIUM};
   if path!=&session.join(leaf)||self.ingress.as_ref().is_none_or(|m|m.path!=*path||m.size!=*bytes||m.file.is_none()){return Err(d::bad("Unexpected owned readonly inbound medium"))}
  }
  let mstr=media.to_str().ok_or_else(||d::bad("Live ISO path Unicode"))?;
  let cstr=kit.to_str().ok_or_else(||d::bad("Companion CD path Unicode"))?;
  let inbound_graph=match &inbound{Some((p,n))=>Some((p.to_str().ok_or_else(||d::bad("Inbound CD path Unicode"))?,*n)),None=>None};
  let graph=gate::Graph{media:(mstr,d::ISO_SIZE),companion:(cstr,*size),inbound:inbound_graph};
  let status=self.call(Command::Status,events)?;
  let mem=self.call(Command::Memory,events)?;
  let acc=self.exchange(json!({"execute":"query-accelerators"}),4,events)?;
  let net=self.exchange(json!({"execute":"query-rx-filter"}),4,events)?;
  let blocks=self.exchange(json!({"execute":"query-block"}),4,events)?;
  let nodes=self.exchange(json!({"execute":"query-named-block-nodes"}),4,events)?;
  guard.revalidate()?;for dir in &self._approved._dirs{dir.revalidate()?;}
  if !memory().is_some_and(|m|m.available_mib>=d::HOST_RAM_RESERVE_MIB&&m.available_mib<=m.total_mib){return Err(d::bad("Host memory reserve unavailable"))}
  let last=self.call(Command::Status,events)?;
  if !gate::desktop_snapshot(&acc,&status,&last,&mem,&net,&blocks,&nodes,state,ram,accel,graph,self.running(),!self.qa_guest_shutdown_observed){return Err(d::bad("Actual accelerator/RAM/closed readonly optical graph/no-NIC verification failed; no fallback"))}
  Ok(())
 }
 pub(super) fn verify_live_desktop_graph(&mut self,events:&mut impl FnMut(d::Event))->io::Result<()>{
  let media=self.ingress.as_ref().map(|m|(m.path.clone(),m.size));
  self.observe_desktop_graph(odium_fileguard::desktop_optical_gate::State::Running,self.actual_ram_mib,self.actual_accel,media,events)
 }
 pub(super) fn prepare_ingress(&self,sources:&[PathBuf],cancel:&AtomicBool)->io::Result<IngressMedium>{
  if self._approved.profile!=Profile::Desktop||self.ingress.is_some(){return Err(d::bad("Only one clean desktop ingress per session"))}
  if sources.iter().any(|p|!odium_fileguard::desktop_optical_gate::original_source_outside_session(self._folder.path(),p)){return Err(d::bad("Original files must be outside disposable private Desktop scratch"))}
  IngressMedium::prepare(self._folder.path(),sources,cancel)
 }
 pub(super) fn prepare_large_ingress(&self,sources:&[PathBuf],cancel:&AtomicBool,progress:impl FnMut(u8,odium_fileguard::guest_ingress::streaming::Progress))->io::Result<IngressMedium>{
  if !cfg!(feature="desktop-large-ingress-dev")||self._approved.profile!=Profile::Desktop||self.ingress.is_some(){return Err(d::bad("Only one clean desktop ingress per session"))}
  if sources.iter().any(|p|!odium_fileguard::desktop_optical_gate::original_source_outside_session(self._folder.path(),p)){return Err(d::bad("Original files must be outside disposable private Desktop scratch"))}
  IngressMedium::prepare_streaming(self._folder.path(),sources,cancel,progress)
 }
 /// No delete/overwrite by path. Retry only when the exact guarded private
 /// directory still exists and the dedicated CD path is genuinely absent.
 pub(super) fn ingress_stage_absent(&self)->bool{
  let Ok(g)=paths::guard_directory(self._folder.path())else{return false};
  g.revalidate().is_ok()&&matches!(fs::symlink_metadata(self._folder.path().join(odium_fileguard::guest_ingress::MEDIUM)),Err(e) if e.kind()==io::ErrorKind::NotFound)
 }
 pub(super) fn mount_ingress(&mut self,medium:IngressMedium,stop:&AtomicBool,events:&mut impl FnMut(d::Event))->io::Result<()>{
  use odium_fileguard::{guest_ingress as i,desktop_optical_gate as gate};use serde_json::json;
  use std::sync::atomic::Ordering;
  if self._approved.profile!=Profile::Desktop||self.ingress.is_some(){self.retain_private();return Err(d::bad("Only one clean desktop ingress per session"))}
  let path=medium.path.clone();let size=medium.size;
  // Take ownership BEFORE any possible error/uncertain mount. Exact
  // prepared, attached or uncertain CD remains ours until observed exit.
  self.ingress=Some(medium);
  let session=self._folder.path().to_path_buf();
  self.ingress.as_ref().ok_or_else(||d::bad("Owned inbound CD missing"))?.verify_owned(&session)?;
  self.observe_desktop_graph(gate::State::Running,self.actual_ram_mib,self.actual_accel,None,events)?;
  let args=i::insert_arguments(&path)?;
  if stop.load(Ordering::Acquire){return Err(io::ErrorKind::Interrupted.into())}
  let ack=self.exchange(json!({"execute":"blockdev-change-medium","arguments":args}),8,events)?;
  if !ack.as_object().is_some_and(serde_json::Map::is_empty){return Err(d::bad("Inbound optical mount acknowledgement refused"))}
  self.observe_desktop_graph(gate::State::Running,self.actual_ram_mib,self.actual_accel,Some((path,size)),events)
 }
 /// The UI cancelled before the mount commitment. Verify actual empty
 /// slot and retain ownership if even that observation is uncertain.
 pub(super) fn discard_unattached_ingress(&mut self,medium:IngressMedium,events:&mut impl FnMut(d::Event))->io::Result<()>{
  use odium_fileguard::desktop_optical_gate as gate;
  if self.ingress.is_some()||self._approved.profile!=Profile::Desktop{self.retain_private();return Err(d::bad("Unattached medium ownership uncertain"))}
  if let Err(e)=self.observe_desktop_graph(gate::State::Running,self.actual_ram_mib,self.actual_accel,None,events){
   self.ingress=Some(medium);self.retain_private();return Err(e)
  }
  let session=self._folder.path().to_path_buf();
  if let Err(e)=medium.cleanup_owned(&session){self.retain_private();return Err(e)}
  if !self.ingress_stage_absent(){self.retain_private();return Err(d::bad("Inbound stage remains after cancellation"))}
  Ok(())
 }
 pub(super) fn has_ingress(&self)->bool{self.ingress.is_some()}
 /// Preserve a private session if the exact exit/cleanup evidence is not
 /// established. Do not let the TempDir destructor contradict the UI.
 pub(super) fn retain_private(&mut self){self.private_retained=true;self._folder.retain();}
 pub(super) fn private_retained(&self)->bool{self.private_retained}
 pub(super) fn wait_for_exit(&self,timeout:Duration)->bool{
  (unsafe{WaitForSingleObject(self.process.process.0,timeout.as_millis().min(5000)as u32)})==WAIT_OBJECT_0
 }
 /// Private fresh package-only profile. Exact reviewed bytes, one fixed
 /// optical slot, no generic file import, no NIC and no package execution.
 pub(super) fn attach_fixed_package(&mut self,package:odium_fileguard::debian_offline_package::ReviewedHello,stop:&AtomicBool,commit:impl FnOnce()->bool,events:&mut impl FnMut(d::Event))->io::Result<()>{
  use odium_fileguard::{debian_package_broker as b,debian_offline_package as p,desktop_optical_gate as gate};
  use serde_json::json;
  use std::sync::atomic::Ordering;
  if stop.load(Ordering::Acquire){return Err(io::ErrorKind::Interrupted.into())}
  if self._approved.profile!=Profile::Package||self.ingress.is_some()||!p::available(){return Err(d::bad("Fresh reviewed package profile required"))}
  self.observe_desktop_graph(gate::State::Running,self.actual_ram_mib,self.actual_accel,None,events)?;
  // Immutable verified Approved holds runtime/media handles; this Guest is
  // created only in a new owned temp session/job with closed no-NIC/no-share
  // command line. Profile selected before boot, generic ingress code rejects it.
  let facts=b::Facts{profile:b::Profile::PinnedDebianDesktop,runtime_hashes_verified:true,image_hash_verified:true,stopped_before_fresh_boot:true,disposable_clean_session:true,no_host_shares:true,no_existing_nic:true,no_prior_generic_ingress:true,no_unknown_samples:true,official_repository_chain_verified:p::available()};
  let gate=self.package_gate.as_mut().ok_or_else(||d::bad("Missing fresh package policy"))?;
  let permit=gate.reserve_trusted_media(facts,b::Consent::SeparateExplicitPackageApproval).map_err(|_|d::bad("Package-only reservation refused"))?;
  let medium=package.into_medium(permit)?;
  if stop.load(Ordering::Acquire){return Err(io::ErrorKind::Interrupted.into())}
  let path=self._folder.path().join(b::PACKAGE_MEDIA_FILENAME);
  let guard=paths::guard_directory(self._folder.path())?;guard.revalidate()?;
  let bytes=medium.bytes();let size=bytes.len()as u64;let sha=medium.sha256();
  // Fresh owned file only, documented exact immutable reviewed media.
  let prepared=paths::create_verified_local(&path,|f|{
   use std::io::{Seek,SeekFrom};f.write_all(bytes)?;f.sync_all()?;f.seek(SeekFrom::Start(0))?;d::verify_sha256(&*f,size,&sha)
  }).and_then(|_|{
   let file=paths::open_local_file(&path)?;d::verify_sha256(&file,size,&sha)?;guard.revalidate()?;
   Ok(IngressMedium{path:path.clone(),count:3,payload:b::PACKAGE_SIZE,size,sha,file:Some(file)})
  });
  let owned=match prepared{Ok(v)=>v,Err(e)=>{self.retain_private();return Err(e)}};
  // Drop the ancestor guard after exact stage reopen/hash/revalidation, so
  // QEMU can access private caches as in generic ingress. The exact readonly
  // medium handle stays pinned. Any pre-commit stop leaves it unmounted and
  // still owned for the same verified process-exit cleanup.
  drop(guard);
  self.ingress=Some(owned);
  let session=self._folder.path().to_path_buf();
  self.ingress.as_ref().ok_or_else(||d::bad("Owned reviewed package CD missing"))?.verify_owned(&session)?;
  self.observe_desktop_graph(gate::State::Running,self.actual_ram_mib,self.actual_accel,None,events)?;
  let arguments=p::fixed_package_insert_path(&path,&session)?;
  if !commit()||stop.load(Ordering::Acquire){return Err(io::ErrorKind::Interrupted.into())}
  let ack=self.exchange(json!({"execute":"blockdev-change-medium","arguments":arguments}),8,events)?;
  if !ack.as_object().is_some_and(serde_json::Map::is_empty){return Err(d::bad("Package CD mount acknowledgement refused"))}
  self.observe_desktop_graph(gate::State::Running,self.actual_ram_mib,self.actual_accel,Some((path,size)),events)
 }
 pub(super) fn finish_ingress(&mut self)->io::Result<()>{
  if !self.wait_for_exit(Duration::ZERO)||!self.runtime_exit_verified||!self.original_exit_verified{self.retain_private();return Err(d::bad("Owned exit and original pins not confirmed; inbound media retained"))}
  let session=self._folder.path().to_path_buf();
  if let Some(m)=self.ingress.take(){if let Err(e)=m.cleanup_owned(&session){self.retain_private();return Err(e)}}Ok(())
 }
 /// Native GUI verifies the exact originally approved optical media after
 /// confirmed owned exit, before any attached CD cleanup. No host file,
 /// source path or application update is changed by the rehash.
 pub(super) fn verify_original_optical_after_exit(&mut self)->io::Result<()>{
  use std::io::{Seek,SeekFrom};
  if !matches!(self._approved.profile,Profile::Desktop|Profile::Package){return Ok(())}
  let result=(||{
   if !self.wait_for_exit(Duration::ZERO){return Err(d::bad("Owned Desktop exit not confirmed"))}
   let a=&self._approved;
   if a.runtime_file_count!=361||a._files.len()!=363{return Err(d::bad("Expected original pinned Desktop optical handles"))}
   for dir in &a._dirs{dir.revalidate()?;}
   let kit=a.companion.as_ref().ok_or_else(||d::bad("Original companion CD unavailable"))?;
   let (_,size,sha)=d::COMPANIONS.iter().find(|(name,_,_)|kit.file_name().and_then(|p|p.to_str())==Some(*name)).ok_or_else(||d::bad("Original companion pin unavailable"))?;
   let mut media=&a._files[a.runtime_file_count];let mut companion=&a._files[a.runtime_file_count+1];
   if media.metadata()?.len()!=d::ISO_SIZE||companion.metadata()?.len()!=*size{return Err(d::bad("Original optical media length changed"))}
   media.seek(SeekFrom::Start(0))?;let cancel=AtomicBool::new(false);let mut check=Check::new(&cancel,|_|{});check.sha512(media,d::ISO_SIZE,d::ISO_SHA512,Phase::Image)?;
   companion.seek(SeekFrom::Start(0))?;check.phase(Phase::Companion,*size)?;check.sha256(companion,*size,sha,Phase::Companion,0,*size)?;
   for dir in &a._dirs{dir.revalidate()?;}Ok(())
  })();if result.is_err(){self.retain_private()}else{self.original_exit_verified=true}result
 }
 /// Explicitly authorize the ordinary fresh TempDir cleanup only after
 /// independently observed exit + original/runtime evidence + exact
 /// generated media absence. On unwind/failure no mark is made.
 pub(super) fn authorize_ordinary_cleanup(&mut self)->io::Result<()>{
  if !matches!(self._approved.profile,Profile::Desktop|Profile::Package){return Ok(())}
  let result=(||{
   let session=self._folder.path();let guard=self.desktop_scope_guard()?;
   guard.revalidate()?;
   let absent=self.ingress.is_none()&&[odium_fileguard::guest_ingress::MEDIUM,odium_fileguard::debian_package_broker::PACKAGE_MEDIA_FILENAME].iter().all(|name|matches!(fs::symlink_metadata(session.join(name)),Err(e) if e.kind()==io::ErrorKind::NotFound));
   guard.revalidate()?;
   if !odium_fileguard::desktop_optical_gate::teardown_authorized(self.wait_for_exit(Duration::ZERO),self.runtime_exit_verified,self.original_exit_verified,absent,self.private_retained){return Err(d::bad("Private Desktop cleanup evidence incomplete"))}
   Ok(())
  })();if result.is_err(){self.retain_private()}else{self.ordinary_cleanup_authorized=true}result
 }
 pub fn frame(&mut self,events:&mut impl FnMut(d::Event))->io::Result<Frame>{
  self.call(Command::Frame,events)?;let f=paths::open_local_file(&self.frame)?;if f.metadata()?.len()>(d::MAX_FRAME+100)as u64{return Err(d::bad("frame size"))}d::ppm(BufReader::new(f))
 }
 pub fn running(&self)->bool{self.process.running()}
 pub fn stop(&mut self,events:&mut impl FnMut(d::Event)){if self.running(){let _=self.call(Command::Quit,events);}}
 pub fn stopped_and_runtime_verified(&mut self)->io::Result<StopEvidence>{
   let result=(||{let mut stopped=(unsafe{WaitForSingleObject(self.process.process.0,3500)})==WAIT_OBJECT_0;
   if !stopped {unsafe{TerminateJobObject(self.process.job.0,1)};stopped=(unsafe{WaitForSingleObject(self.process.process.0,3500)})==WAIT_OBJECT_0;}
   if !stopped{return Err(d::bad("owned runtime process did not exit"))}
   // Still holding original runtime handles. Every pinned file is hashed
   // again and EVERY new entry is refused. No cleanup inside runtime.
   let (files,_guards)=verify_tree(&self._approved.runtime)?;
   let private_cache_files=private_file_count(&self._folder.path().join("drive").join("ProgramData"))?.checked_add(private_file_count(&self._folder.path().join("cache"))?).ok_or_else(||d::bad("cache count"))?;
   Ok(StopEvidence{runtime_before:self._approved.runtime_file_count,runtime_after:files.len(),private_cache_files})})();if result.is_err(){self.retain_private()}else if result.as_ref().is_ok_and(|e|e.runtime_before==361&&e.runtime_after==361){self.runtime_exit_verified=true}result
 }
}

// Retain the fresh private namespace on any unexpected error/unwind until
// this exact owned process is observed exited and no CD remains pending.
// Do not recursively clean a possibly attached or identity-uncertain CD.
impl Drop for Guest{
 fn drop(&mut self){
  if !self.wait_for_exit(Duration::ZERO){
   unsafe{TerminateJobObject(self.process.job.0,1)};
   if !self.wait_for_exit(Duration::from_secs(5)){self.retain_private()}
  }
  if self.ingress.is_some()||matches!(self._approved.profile,Profile::Desktop|Profile::Package)&&!self.ordinary_cleanup_authorized{self.retain_private()}
 }
}

#[cfg(feature="desktop-qa")]
pub fn fixed_selftest()->io::Result<()>{
 use serde_json::json;use sha2::{Sha256,Digest};
 let r=root()?;
 // New fixed report, never overwrite anything and never accept an output path.
 let mut out=paths::create_local_file(&r.join("qa").join("native-fixed-desktop-qa.json"))?;
 let ram=d::DEFAULT_RAM;let mut stage="runtime and fixed image verification";
 let mut run=||->io::Result<serde_json::Value>{
    let a=approve(ram,Profile::FixedQa)?;
    stage="process and QMP handshake";let mut g=Guest::start(a,ram)?;
    stage="real frame and key navigation";let mut observed=Vec::new();let mut event=|e|{if observed.len()<32{observed.push(format!("{e:?}"))}};
    // Wait for real output from the immutable BIOS fixture. QMP cannot read any guest files.
    let initial=g.frame(&mut event)?;
    thread::sleep(Duration::from_secs(4));
    let before=g.frame(&mut event)?;
    let frame_hash=|f:&Frame|format!("{:x}",Sha256::digest(&f.rgb));
    let before_hash=frame_hash(&before);
    // Two known benign navigation keys in the original fixture, not a command shell.
    g.call(Command::Key{code:"t",down:true},&mut event)?;thread::sleep(Duration::from_millis(100));g.call(Command::Key{code:"t",down:false},&mut event)?;
    thread::sleep(Duration::from_secs(1));let text=g.frame(&mut event)?;
    g.call(Command::Key{code:"g",down:true},&mut event)?;thread::sleep(Duration::from_millis(100));g.call(Command::Key{code:"g",down:false},&mut event)?;
    thread::sleep(Duration::from_secs(1));let graphics=g.frame(&mut event)?;
    stage="owned-process shutdown and exact runtime revalidation";let ram_actual=g.actual_ram_mib;g.stop(&mut event);let evidence=g.stopped_and_runtime_verified()?;let stopped=true;
    let changed=frame_hash(&text)!=frame_hash(&graphics);
    Ok(json!({"schema":1,"qa_only":true,"mode":"fixed BIOS fixture; not Debian or Windows guest","pin_sha256":d::QA_HASH,"qmp_handshake":true,"ram_requested_mib":ram,"ram_qmp_mib":ram_actual,"dimensions_initial":[initial.width,initial.height],"dimensions":[graphics.width,graphics.height],"frame_sha256_initial":frame_hash(&initial),"frame_sha256_before":before_hash,"frame_sha256_text":frame_hash(&text),"frame_sha256_graphics":frame_hash(&graphics),"guest_key_navigation_changed_frame":changed,"qemu_process_exited":stopped,"runtime_tree_after_exit_verified":stopped,"runtime_file_count_before":evidence.runtime_before,"runtime_file_count_after":evidence.runtime_after,"child_cwd_kind":"private session/work","private_cache_files":evidence.private_cache_files,"runtime_manifest_sha256":"c216e03f2bd20edd51afc631101f09e7f053a3dba855d69f9a7e692ac474e170","guest_shutdown_claimed":false,"events":observed,"passed":changed&&stopped}))
 };
 let result=run();
 let report=match result{Ok(doc)=>doc,Err(ref e)=>json!({"schema":1,"qa_only":true,"mode":"fixed BIOS fixture only","passed":false,"stage":stage,"error":e.to_string(),"guest_shutdown_claimed":false})};
 serde_json::to_writer_pretty(&mut out,&report).map_err(io::Error::other)?;out.write_all(b"\n")?;out.sync_all()?;
 if report["passed"].as_bool()!=Some(true){return Err(d::bad("native fixed guest smoke did not pass; see report"))}Ok(())
}

/// Private CLEAN Windows path: keep the exact established desktop runtime
/// fully pinned and separate from one independently signed image-tool leaf.
/// Existing Debian approval and launcher above are unchanged.
#[cfg(feature="qemu-windows-clean-dev")]
pub(in crate::win) struct CleanWinRuntime{
 pub runtime:PathBuf,img:PathBuf,
 _files:Vec<File>,_dirs:Vec<paths::DirectoryGuard>,
}
#[cfg(feature="qemu-windows-clean-dev")]
impl CleanWinRuntime{
 fn tool()->io::Result<(PathBuf,File,paths::DirectoryGuard)>{
   use odium_fileguard::qemu_windows_clean as w;
   let supplement=root()?.join("runtime").join(w::TOOL_DIR);
   let guard=paths::guard_directory(&supplement).map_err(|_|d::bad("Separate verified qemu-img component not installed or invalid"))?;
   let entries=fs::read_dir(&supplement)?.collect::<io::Result<Vec<_>>>()?;
   if entries.len()!=1||entries[0].file_name()!=w::TOOL_EXE||!entries[0].file_type()?.is_file(){return Err(d::bad("Exact separately verified qemu-img supplement required"))}
   let img=supplement.join(w::TOOL_EXE);let file=paths::open_local_file(&img)?;d::verify_sha256(&file,w::TOOL_SIZE,w::TOOL_SHA256)?;Ok((img,file,guard))
 }
 pub(in crate::win) fn tool_ready()->bool{Self::tool().is_ok()}
 pub(in crate::win) fn attach_verified_leaf(source:&Path,cancel:&std::sync::atomic::AtomicBool)->io::Result<()>{
   use odium_fileguard::qemu_windows_clean as w;
   use std::sync::atomic::Ordering;
   use std::io::{Read,Seek,SeekFrom};
   let cancelled=||cancel.load(Ordering::Acquire);
   if source.file_name().and_then(|v|v.to_str()).is_none_or(|v|!v.eq_ignore_ascii_case(w::TOOL_EXE))||cancelled(){return Err(d::bad("Select the exact qemu-img.exe leaf from the reviewed MSYS2 package"))}
   let file=paths::open_local_file(source)?;d::verify_sha256(&file,w::TOOL_SIZE,w::TOOL_SHA256)?;
   // The existing Debian runtime must be the exact independently reviewed
   // tree; never add a file inside it or provision unknown runtime modules.
   let parent=root()?.join("runtime");
   {let (_files,_dirs)=verify_tree(&parent.join(w::RUNTIME_ID))?;}
   // No code loads from the base during this inert copy; launch will verify
   // it again. Release strict base-directory handles before creating sibling.
   if cancelled(){return Err(d::bad("Component preparation cancelled"))}
   let supplement=parent.join(w::TOOL_DIR);let _parent=paths::guard_qemu_component_namespace(&parent)?;_parent.revalidate()?;
   match fs::symlink_metadata(&supplement){
     Ok(_)=>return Self::tool().map(|_|()).map_err(|_|d::bad("Existing supplement did not match; no overwrite or removal")),
     Err(e)if e.kind()==io::ErrorKind::NotFound=>fs::create_dir(&supplement)?,Err(e)=>return Err(e)
   }
   let guard=paths::guard_qemu_component_namespace(&supplement)?;guard.revalidate()?;
   paths::create_verified_local(&supplement.join(w::TOOL_EXE),|f|{
     if cancelled(){return Err(d::bad("Component preparation cancelled"))}
     let mut original=&file;original.seek(SeekFrom::Start(0))?;
     let n=io::copy(&mut original.take(w::TOOL_SIZE+1),f)?;
     if n!=w::TOOL_SIZE||cancelled(){return Err(d::bad("Component copy not confirmed"))}
     f.flush()?;f.seek(SeekFrom::Start(0))?;d::verify_sha256(&*f,w::TOOL_SIZE,w::TOOL_SHA256)?;
     if cancelled(){return Err(d::bad("Component preparation cancelled"))}Ok(())
   })?;
   Self::tool().map(|_|())
 }
 pub(in crate::win) fn approve_checked(check:&mut Check<'_,impl FnMut(dv::Progress)>)->io::Result<Self>{
   use odium_fileguard::qemu_windows_clean as w;
   // Fail quickly if optional leaf was not prepared, rather than hashing
   // the large base runtime only to fail a missing 2 MB component.
   check.ok()?;let (img,f,guard)=Self::tool()?;check.ok()?;
   let root=root()?;let runtime=root.join("runtime").join(w::RUNTIME_ID);
   let (mut files,mut dirs)=verify_tree_checked(&runtime,check).map_err(|e|if e.kind()==io::ErrorKind::Interrupted||e.kind()==io::ErrorKind::TimedOut{e}else{io::Error::new(e.kind(),format!("Exact independently verified base QEMU runtime required: {}",odium_fileguard::analysis::sanitize_display(&e.to_string(),220)))})?;
   check.ok()?;files.push(f);dirs.push(guard);Ok(Self{runtime,img,_files:files,_dirs:dirs})
 }
 pub(in crate::win) fn revalidate_checked(&self,check:&mut Check<'_,impl FnMut(dv::Progress)>)->io::Result<()>{
   let (_files,_dirs)=verify_tree_checked(&self.runtime,check)?;let (p,_file,_guard)=Self::tool()?;
   if p!=self.img{return Err(d::bad("QEMU supplement location changed"))}check.ok()
 }
 pub(in crate::win) fn image(&self,p:odium_fileguard::qemu_windows_clean::Profile,kind:odium_fileguard::qemu_windows_clean::ImageCreate<'_>,tmp:&Path)->io::Result<(CleanProcess,File,File)>{
   let mut args=vec![self.img.to_str().ok_or_else(||d::bad("Image tool Unicode path"))?.to_owned()];
   args.extend(odium_fileguard::qemu_windows_clean::image_create_args(p,kind)?);
   spawn_clean_owned(&self.img,&self.runtime.join("ucrt64").join("bin"),&args,tmp)
 }
 pub(in crate::win) fn vm(&self,p:odium_fileguard::qemu_windows_clean::Profile,boot:odium_fileguard::qemu_windows_clean::Boot<'_>,tmp:&Path)->io::Result<(CleanProcess,File,File)>{
   let args=odium_fileguard::qemu_windows_clean::windows_args(&self.runtime,p,boot)?;
   spawn_clean_owned(&self.runtime.join(d::RUNTIME_EXE),&self.runtime.join("ucrt64").join("bin"),&args,tmp)
 }
}
#[cfg(feature="qemu-windows-clean-dev")]
pub(in crate::win) struct CleanProcess(Process,std::sync::Arc<std::sync::Mutex<odium_fileguard::qemu_windows_clean::DiagnosticTail>>,std::sync::Arc<AtomicBool>);
#[cfg(feature="qemu-windows-clean-dev")]
impl CleanProcess{
 pub(in crate::win) fn running(&self)->bool{self.0.running()}
 pub(in crate::win) fn exit_code(&self,ms:u32)->io::Result<Option<u32>>{
  let r=unsafe{WaitForSingleObject(self.0.process.0,ms)};
  if r==WAIT_TIMEOUT{return Ok(None)}
  if r!=WAIT_OBJECT_0{return Err(err())}
  let mut code=0;if unsafe{GetExitCodeProcess(self.0.process.0,&mut code)}==0{return Err(err())}Ok(Some(code))
 }
 /// Continuously drained, bounded local stderr from this owned process.
 /// Never waits for a running process or exposes an unbounded transcript.
 pub(in crate::win) fn diagnostic_evidence(&self)->odium_fileguard::qemu_windows_clean::OwnedQemuDiagnostic{
  if !self.running(){
   for _ in 0..10{if self.2.load(std::sync::atomic::Ordering::Acquire){break}thread::sleep(Duration::from_millis(10));}
  }
  self.1.lock().map(|s|s.evidence()).unwrap_or_default()
 }
 pub(in crate::win) fn diagnostic_summary(&self)->String{self.diagnostic_evidence().display()}
 pub(in crate::win) fn stop_owned(&self)->io::Result<()>{
  if self.running()&&unsafe{TerminateJobObject(self.0.job.0,1)}==0{return Err(err())}
  if self.exit_code(5000)?.is_none(){return Err(d::bad("Owned QEMU job did not stop"))}
  Ok(())
 }
}
/// Only the private runtime's closed image/VM builders invoke this helper.
/// Application name is fixed/absolute; no shell, inherited environment,
/// unbounded handles or descendant processes.
#[cfg(feature="qemu-windows-clean-dev")]
fn spawn_clean_owned(exe:&Path,bin:&Path,args:&[String],tmp:&Path)->io::Result<(CleanProcess,File,File)>{
 if args.first().and_then(|a|a.as_str().strip_suffix(".exe")).is_none()||args.first().map(Path::new)!=Some(exe){return Err(d::bad("Fixed executable mismatch"))}
 let (in_child,in_parent)=pipe()?;no_inherit(&in_parent)?;
 let (out_parent,out_child)=pipe()?;no_inherit(&out_parent)?;
 // Keep stderr separate from the binary/QMP stdout protocol. Drain it for
 // the whole process lifetime, retaining only the fixed diagnostic tail.
 let (err_parent,err_child)=pipe()?;no_inherit(&err_parent)?;
 let list=[in_child.0,out_child.0,err_child.0];let attrs=Attributes::new(&list)?;
 let mut startup:STARTUPINFOEXW=unsafe{std::mem::zeroed()};startup.StartupInfo.cb=std::mem::size_of::<STARTUPINFOEXW>()as u32;startup.StartupInfo.dwFlags=STARTF_USESTDHANDLES;startup.StartupInfo.hStdInput=in_child.0;startup.StartupInfo.hStdOutput=out_child.0;startup.StartupInfo.hStdError=err_child.0;startup.lpAttributeList=attrs.ptr;
 let job=Handle::new(unsafe{CreateJobObjectW(null(),null())})?;
 let mut limits:JOBOBJECT_EXTENDED_LIMIT_INFORMATION=unsafe{std::mem::zeroed()};limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|JOB_OBJECT_LIMIT_ACTIVE_PROCESS;limits.BasicLimitInformation.ActiveProcessLimit=1;
 if unsafe{SetInformationJobObject(job.0,JobObjectExtendedLimitInformation,(&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),std::mem::size_of_val(&limits)as u32)}==0{return Err(err())}
 let mut line=wide(args.iter().map(|a|d::quote_arg(a)).collect::<io::Result<Vec<_>>>()?.join(" "));
 if line.len()>32760{return Err(d::bad("Windows command length bound"))}
 let sys=system32()?;let cwd_w=wide(d::private_cwd(tmp));
 let mut env=Vec::<u16>::new();for e in d::session_environment(tmp,bin,Path::new(&sys))?{env.extend(e.encode_utf16());env.push(0)}env.push(0);
 let mut pi:PROCESS_INFORMATION=unsafe{std::mem::zeroed()};
 let ok=unsafe{CreateProcessW(wide(exe).as_ptr(),line.as_mut_ptr(),null(),null(),1,CREATE_SUSPENDED|CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT|EXTENDED_STARTUPINFO_PRESENT,env.as_ptr().cast(),cwd_w.as_ptr(),&startup.StartupInfo,&mut pi)};
 if ok==0{return Err(err())}
 let process=Handle::new(pi.hProcess)?;let main=Handle::new(pi.hThread)?;
 if unsafe{AssignProcessToJobObject(job.0,process.0)}==0{unsafe{TerminateProcess(process.0,1);WaitForSingleObject(process.0,3000);}return Err(d::bad("Owned QEMU job assignment failed"))}
 let process=Process{job,process};if unsafe{ResumeThread(main.0)}==u32::MAX{return Err(err())}
 drop((in_child,out_child,err_child,main));
 let tail=std::sync::Arc::new(std::sync::Mutex::new(odium_fileguard::qemu_windows_clean::DiagnosticTail::default()));
 let finished=std::sync::Arc::new(AtomicBool::new(false));
 let (tail_worker,finished_worker)=(tail.clone(),finished.clone());let mut read=err_parent.into_file();
 thread::Builder::new().name("fracture-owned-qemu-stderr".into()).spawn(move||{
  use std::io::Read;
  let mut buf=[0u8;4096];
  loop{match read.read(&mut buf){Ok(0)=>break,Ok(n)=>{if let Ok(mut t)=tail_worker.lock(){t.push(&buf[..n]);}},Err(e)if e.kind()==io::ErrorKind::Interrupted=>continue,Err(_)=>break}}
  finished_worker.store(true,std::sync::atomic::Ordering::Release);
 })?;
 Ok((CleanProcess(process,tail,finished),in_parent.into_file(),out_parent.into_file()))
}

#[cfg(feature="qemu-windows-clean-dev")]
pub(in crate::win) fn extract_known_tool_leaf(archive:&Path,tmp:&Path)->io::Result<(CleanProcess,File,File,File)>{
 use odium_fileguard::{av,qemu_windows_clean as w};
 if archive.file_name().and_then(|v|v.to_str())!=Some(w::TOOL_PACKAGE){return Err(d::bad("Unexpected QEMU package filename"))}
 let sys=PathBuf::from(system32()?);let exe=sys.join("tar.exe");
 let trusted=paths::open_local_file(&exe).map_err(|_|d::bad("Official Windows tar.exe unavailable; use exact local leaf"))?;
 if !av::scanner_executable_header(&trusted)?||!crate::platform::publisher_trusted(&exe,&trusted,av::Publisher::Microsoft){return Err(d::bad("Windows tar publisher unconfirmed; use exact local leaf"))}
 let args=vec![exe.to_str().ok_or_else(||d::bad("System tar path"))?.into(),"-xOf".into(),archive.to_str().ok_or_else(||d::bad("Package Unicode path"))?.into(),w::TOOL_LEAF.into()];
 let (p,tx,rx)=spawn_clean_owned(&exe,&sys,&args,tmp)?;
 Ok((p,tx,rx,trusted))
}

#[cfg(feature="qemu-windows-clean-qa")]
pub(in crate::win) struct FixedWhpxRuntime{runtime:PathBuf,_files:Vec<File>,_dirs:Vec<paths::DirectoryGuard>}
#[cfg(feature="qemu-windows-clean-qa")]
impl FixedWhpxRuntime{
 pub(in crate::win) fn approve()->io::Result<Self>{
  let runtime=root()?.join("runtime").join(odium_fileguard::qemu_windows_clean::RUNTIME_ID);
  let (files,dirs)=verify_tree(&runtime)?;Ok(Self{runtime,_files:files,_dirs:dirs})
 }
 pub(in crate::win) fn start(&self,fixture:&Path,tmp:&Path)->io::Result<(CleanProcess,File,File)>{
  let args=odium_fileguard::qemu_windows_clean::qa_bios_args(&self.runtime,fixture)?;
  spawn_clean_owned(&self.runtime.join(d::RUNTIME_EXE),&self.runtime.join("ucrt64").join("bin"),&args,tmp)
 }
 pub(in crate::win) fn start_ingress(&self,fixture:&Path,tmp:&Path)->io::Result<(CleanProcess,File,File)>{
  let args=odium_fileguard::qemu_windows_clean::qa_ingress_bios_args(&self.runtime,fixture)?;
  spawn_clean_owned(&self.runtime.join(d::RUNTIME_EXE),&self.runtime.join("ucrt64").join("bin"),&args,tmp)
 }
 pub(in crate::win) fn optical_uefi_code(&self)->PathBuf{odium_fileguard::windows_optical_diag::code_path(&self.runtime)}
 pub(in crate::win) fn prepare_optical_uefi_vars(&self,stage:&Path)->io::Result<paths::OpticalQaVars>{
  use odium_fileguard::windows_optical_diag as u;
  let manifest=d::RuntimeManifest::parse(d::RUNTIME.ok_or_else(||d::bad("Missing reviewed runtime manifest"))?)?;
  if !u::pinned_pair(&manifest)||!u::owned_uefi_stage(stage){return Err(d::bad("Reviewed UEFI pair or private stage missing"))}
  let code=paths::open_local_file(&self.optical_uefi_code())?;d::verify_sha256(&code,u::CODE_BYTES,u::CODE_SHA)?;
  let template=paths::open_local_file(&u::vars_template_path(&self.runtime))?;
  paths::OpticalQaVars::create(&stage.join(u::VARS_LEAF),&template)
 }
 pub(in crate::win) fn start_official_iso_probe(&self,iso:&Path,tmp:&Path,firmware:odium_fileguard::windows_optical_diag::Firmware,mode:odium_fileguard::windows_optical_prompt::Mode,vars:Option<&paths::OpticalQaVars>)->io::Result<(CleanProcess,File,File)>{
  use odium_fileguard::{qemu_windows_clean as q,windows_optical_diag::Firmware,windows_optical_prompt::Mode};
  let args=match(firmware,mode,vars){
   (Firmware::LegacyBios,Mode::ObserveOnly,None)=>q::qa_iso_probe_args(&self.runtime,iso)?,
   (Firmware::Edk2Uefi,mode,Some(v))=>{v.revalidate()?;if v.path().parent()!=Some(tmp){return Err(d::bad("Private vars stage mismatch"))}if mode.enabled(){q::qa_iso_uefi_prompt_probe_args(&self.runtime,iso,v.path())?}else{q::qa_iso_uefi_probe_args(&self.runtime,iso,v.path())?}},
   _=>return Err(d::bad("Unexpected optical firmware/variable profile"))};
  spawn_clean_owned(&self.runtime.join(d::RUNTIME_EXE),&self.runtime.join("ucrt64").join("bin"),&args,tmp)
 }
 pub(in crate::win) fn revalidate(&self)->io::Result<usize>{let (files,_dirs)=verify_tree(&self.runtime)?;Ok(files.len())}
}

// Read-only data ISO. Only the fixed clean viewer creates it; guest never
// supplies a path. Keep the host-side file lock until owned QEMU exits.
pub(in crate::win) struct IngressMedium{
 pub path:PathBuf,pub count:usize,pub payload:usize,
 size:u64,sha:String,file:Option<File>,
}
impl IngressMedium{
 pub(in crate::win) fn prepare(session:&Path,sources:&[PathBuf],cancel:&AtomicBool)->io::Result<Self>{
  use odium_fileguard::guest_ingress as i;use sha2::{Sha256,Digest};use std::sync::atomic::Ordering;
  if sources.is_empty()||sources.len()>i::MAX_FILES{return Err(d::bad("Select 1–8 verified benign text files"))}
  let _dir=paths::guard_directory(session)?;_dir.revalidate()?;
  let mut data=vec![];let mut remaining=i::MAX_BYTES;
  let mut seen=BTreeSet::new();
  for (n,source) in sources.iter().enumerate(){
    if cancel.load(Ordering::Acquire){return Err(io::ErrorKind::Interrupted.into())}
    if source.extension().and_then(|v|v.to_str()).is_none_or(|v|!v.eq_ignore_ascii_case("txt"))||!seen.insert(source.to_string_lossy().to_ascii_lowercase()){return Err(d::bad("Only distinct user-confirmed benign .txt files"))}
    let f=paths::open_local_file(source)?;let len=f.metadata()?.len();
    if len==0||len>remaining as u64{return Err(d::bad("Text file data limit"))}
    let content=i::text_payload(&f,remaining)?;
    if len!=content.len()as u64||f.metadata()?.len()!=len{return Err(d::bad("File length changed during copy"))}
    remaining-=content.len();
    // Fixed guest-safe names; no host path/name disclosed to the guest.
    data.push(i::Entry{filename:format!("FILE{:04}.TXT",n+1),content});
  }
  if cancel.load(Ordering::Acquire){return Err(io::ErrorKind::Interrupted.into())}
  let medium=i::build(data)?;let size=medium.bytes.len()as u64;let sha=format!("{:x}",Sha256::digest(&medium.bytes));
  let path=session.join(i::MEDIUM);
  paths::create_verified_local(&path,|f|{
    use std::io::{Seek,SeekFrom};f.write_all(&medium.bytes)?;f.sync_all()?;f.seek(SeekFrom::Start(0))?;d::verify_sha256(&*f,size,&sha)
  })?;
  let file=paths::open_local_file(&path)?;d::verify_sha256(&file,size,&sha)?;
  _dir.revalidate()?;Ok(Self{path,count:medium.entries,payload:medium.total_payload,size,sha,file:Some(file)})
 }

 /// Separate, explicitly consented clean-data workflow; the original
 /// small UTF-8 path remains unchanged. Native Windows end-to-end QA
 /// required before public release.
 pub(in crate::win) fn prepare_streaming(session:&Path,sources:&[PathBuf],cancel:&AtomicBool,mut progress:impl FnMut(u8,odium_fileguard::guest_ingress::streaming::Progress))->io::Result<Self>{
  use odium_fileguard::guest_ingress::{self as i,streaming as stream};
  use std::{io::{Read,Seek,SeekFrom},sync::atomic::Ordering};
  if sources.is_empty()||sources.len()>i::MAX_FILES{return Err(d::bad("Select 1–8 known-benign data files"))}
  let guard=paths::guard_directory(session)?;guard.revalidate()?;
  let mut seen=BTreeSet::new();let mut files=Vec::with_capacity(sources.len());let mut spec=Vec::with_capacity(sources.len());
  for source in sources{
   if cancel.load(Ordering::Acquire){return Err(io::ErrorKind::Interrupted.into())}
   let ext=source.extension().and_then(|s|s.to_str()).and_then(stream::Kind::from_extension).ok_or_else(||d::bad("Unsupported benign data type"))?;
   if !seen.insert(source.to_string_lossy().to_ascii_lowercase()){return Err(d::bad("Duplicate input path"))}
   let f=paths::open_local_file(source)?;spec.push(stream::FileSpec{size:f.metadata()?.len(),kind:ext});files.push(f);
  }
  let plan=stream::Plan::new(&spec)?;let path=session.join(i::MEDIUM);
  let space=||->io::Result<u64>{let mut available=0u64;if unsafe{GetDiskFreeSpaceExW(wide(session).as_ptr(),&mut available,null_mut(),null_mut())}==0{return Err(err())}Ok(available)};
  if !plan.space_ok(space()?){return Err(d::bad("Insufficient disk for read-only CD plus 2 GiB host reserve"))}
  let mut proof=None;
  paths::create_verified_local(&path,|out|{
   let mut readers:Vec<&mut dyn Read>=files.iter_mut().map(|f|f as &mut dyn Read).collect();
   let evidence=plan.write(&mut readers,out,cancel,space,|p|progress(0,p))?;
   drop(readers);
   for (f,pin) in files.iter().zip(&spec){if f.metadata()?.len()!=pin.size{return Err(d::bad("Ingress input changed"))}}
   out.sync_all()?;out.seek(SeekFrom::Start(0))?;stream::verify(&*out,&evidence,cancel,|p|progress(1,p))?;
   proof=Some(evidence);Ok(())
  })?;
  let proof=proof.ok_or_else(||d::bad("Missing streamed medium proof"))?;
  let file=match paths::open_local_file(&path){Ok(f)=>f,Err(e)=>return Err(e)}; // uncertain identity: do not delete
  let verified=stream::verify(&file,&proof,cancel,|p|progress(2,p)).and_then(|_|guard.revalidate());
  if let Err(e)=verified{
   // This CD was never attached. Delete only the exact original retained
   // single-link file identity and digest, or retain an uncertain stage.
   let owned=Self{path,count:proof.entries,payload:proof.payload as usize,size:proof.media_bytes,sha:proof.media_sha256,file:Some(file)};
   let _=owned.cleanup_owned(session);return Err(e)
  }
  Ok(Self{path,count:proof.entries,payload:proof.payload as usize,size:proof.media_bytes,sha:proof.media_sha256,file:Some(file)})
 }
 fn verify_owned(&self,session:&Path)->io::Result<()>{
  let pin=self.file.as_ref().ok_or_else(||d::bad("Owned inbound CD pin missing"))?;
  if odium_fileguard::desktop_optical_gate::owns_ordinary_session(session){return paths::verify_owned_desktop_media_pin(session,&self.path,pin,self.size,&self.sha)}
  #[cfg(feature="debian-whpx-ingress-qa")]
  if odium_fileguard::debian_whpx_ingress_qa::owned_session(session){return paths::verify_debian_ingress_qa_pin(&self.path,pin)}
  Err(d::bad("Unrecognized owned Desktop medium pin"))
 }
 fn cleanup_owned(mut self,session:&Path)->io::Result<()>{
  let pin=self.file.take().ok_or_else(||d::bad("Exact owned inbound CD pin missing"))?;
  if odium_fileguard::desktop_optical_gate::owns_ordinary_session(session){return paths::delete_owned_desktop_media_exact(session,&self.path,pin,self.size,&self.sha)}
  #[cfg(feature="debian-whpx-ingress-qa")]
  if odium_fileguard::debian_whpx_ingress_qa::owned_session(session){return paths::delete_debian_ingress_qa_exact(&self.path,pin)}
  Err(d::bad("Unrecognized exact owned inbound CD removal scope"))
 }
 pub(in crate::win) fn cleanup_after_exit(mut self)->io::Result<()>{
  drop(self.file.take());paths::delete_verified_local(&self.path,|f|d::verify_sha256(f,self.size,&self.sha))
 }
}

#[cfg(feature="debian-whpx-ingress-qa")]
#[path="desktop_whpx_ingress_qa_win.rs"]
mod fixed_ingress_qa;
#[cfg(feature="debian-whpx-ingress-qa")]
pub(in crate::win) use fixed_ingress_qa::run as fixed_debian_whpx_ingress_qa;

#[cfg(feature="debian-whpx-live-menu-qa")]
pub(in crate::win) use fixed_ingress_qa::run_live_menu as fixed_debian_whpx_live_menu_qa;
