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
pub enum Profile {Desktop,#[cfg(feature="desktop-qa")] FixedQa}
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
fn verify_tree(runtime:&Path)->io::Result<(Vec<File>,Vec<paths::DirectoryGuard>)>{
 let m=runtime_manifest()?;
 // Every file in the complete runtime tree must match one pinned identity.
 let listed:BTreeMap<_,_>=m.files.iter().map(|p|(p.path.to_ascii_lowercase(),p)).collect();
 let mut folders=BTreeSet::new();for p in &m.files {let mut cur=Path::new(&p.path).parent();while let Some(q)=cur {if !q.as_os_str().is_empty(){folders.insert(q.to_string_lossy().replace('\\',"/").to_ascii_lowercase());}cur=q.parent()}}
 let mut stack=vec![runtime.to_path_buf()];let mut seen=BTreeSet::new();let mut files=Vec::new();let mut guards=Vec::new();
 while let Some(dir)=stack.pop(){
  guards.push(paths::guard_directory(&dir)?);
  for entry in fs::read_dir(&dir)? {
   let ent=entry?;let path=ent.path();let name=path.strip_prefix(runtime).map_err(|_|d::bad("runtime path"))?.to_str().ok_or_else(||d::bad("runtime Unicode"))?.replace('\\',"/").to_ascii_lowercase();
   if !d::safe_relative(&format!("{name}/file"))&&name!="ucrt64" {return Err(d::bad("unexpected runtime name"))}
   let kind=ent.file_type()?;if kind.is_symlink(){return Err(d::bad("runtime link"))}
   if kind.is_dir(){if !folders.contains(&name){return Err(d::bad("unexpected runtime directory"))}stack.push(path);if stack.len()+guards.len()>4096{return Err(d::bad("runtime tree bound"))}continue}
   if !kind.is_file()||!seen.insert(name.clone()){return Err(d::bad("unexpected runtime object"))}
   let pin=listed.get(&name).ok_or_else(||d::bad("unexpected runtime file"))?;
   let f=paths::open_local_file(&path)?;d::verify_sha256(&f,pin.size,&pin.sha256)?;files.push(f);
  }
 }
 if seen.len()!=listed.len(){return Err(d::bad("runtime files missing"))}Ok((files,guards))
}
fn verify_media(root:&Path)->io::Result<(PathBuf,Option<PathBuf>,Vec<File>,paths::DirectoryGuard)>{
 let folder=root.join("desktop");let guard=paths::guard_directory(&folder)?;
 let media=folder.join(d::ISO);let f=paths::open_local_file(&media)?;d::verify_iso(&f)?;let mut files=vec![f];let mut second=None;
 for (name,len,sha) in d::COMPANIONS {
  let path=folder.join(name);
  let f=match paths::open_local_file(&path){Ok(f)=>f,Err(e) if e.kind()==io::ErrorKind::NotFound=>continue,Err(e)=>return Err(e)};
  d::verify_sha256(&f,*len,sha)?;second=Some(path);files.push(f);break
 }
 if second.is_none(){return Err(d::bad("verified Field Edition companion CD is missing"))}
 Ok((media,second,files,guard))
}
pub fn readiness()->d::Readiness{
 use d::Readiness::*;
 let Ok(r)=root() else{return RuntimeUnavailable};
 let runtime=r.join("runtime").join("qemu-msys2-ucrt64-11.2.0-1");
 if verify_tree(&runtime).is_err(){return RuntimeUnavailable}
 if verify_media(&r).is_err(){return MediaUnavailable}
 if memory().is_none_or(|m|m.choices().is_empty()){return RamUnavailable}Ready
}
pub fn approve(ram:u32,profile:Profile)->io::Result<Approved>{
 if memory().is_none_or(|m|!m.permits(ram)){return Err(d::bad("Insufficient memory"))}
 let r=root()?;let runtime=r.join("runtime").join("qemu-msys2-ucrt64-11.2.0-1");let (mut files,mut guards)=verify_tree(&runtime)?;let runtime_file_count=files.len();
 let (media,companion,mut media_files,guard)=match profile{
 Profile::Desktop=>verify_media(&r)?,
 #[cfg(feature="desktop-qa")]
 Profile::FixedQa=>{let folder=r.join("qa");let guard=paths::guard_directory(&folder)?;let path=folder.join(d::QA_IMAGE);let f=paths::open_local_file(&path)?;d::verify_sha256(&f,d::QA_SIZE,d::QA_HASH)?;(path,None,vec![f],guard)}
 };files.append(&mut media_files);guards.push(guard);
 if memory().is_none_or(|m|!m.permits(ram)){return Err(d::bad("Available memory changed"))}
 Ok(Approved{profile,runtime_file_count,exe:runtime.join(d::RUNTIME_EXE),runtime,media,companion,_files:files,_dirs:guards})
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
fn start_direct(a:&Approved,ram:u32,tmp:&Path)->io::Result<(Process,File,File)>{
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
 Profile::Desktop=>d::desktop_args(&a.runtime,&a.media,a.companion.as_ref().ok_or_else(||d::bad("verified companion missing"))?,ram)?,
 #[cfg(feature="desktop-qa")] Profile::FixedQa=>d::fixed_qa_args(&a.runtime,&a.media,ram)?,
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
pub struct Guest{process:Process,tx:File,rx:Receiver<io::Result<serde_json::Value>>,serial:u64,pub actual_ram_mib:u32,frame:PathBuf,_folder:tempfile::TempDir,_approved:Approved}
impl Guest {
 pub fn start(a:Approved,ram:u32)->io::Result<Self>{
  // No arbitrary file path accepted. Same-user tampering is not a security boundary.
  let folder=tempfile::Builder::new().prefix("fracture-known-desktop-").tempdir()?;let _guard=paths::guard_directory(folder.path())?;drop(_guard);
  for sub in d::SESSION_DIRS{
       let dir=d::session_subpath(folder.path(),sub)?;
       fs::create_dir(&dir)?;
       // Refuse reparse/alias filesystem paths. Do not hold write-sharing
       // locks on private directories because this child may write its own cache.
       drop(paths::guard_directory(&dir)?);
  }
  let frame=folder.path().join("frame.ppm");let (process,tx,rx)=start_direct(&a,ram,folder.path())?;
  let (sender,receiver)=mpsc::sync_channel(16);
  thread::spawn(move||{let mut r=BufReader::new(rx);loop{let value=d::line(&mut r);let stop=value.is_err();if sender.send(value).is_err()||stop{break}}});
  let mut g=Self{process,tx,rx:receiver,serial:0,actual_ram_mib:0,frame,_folder:folder,_approved:a};
  if g.receive(Duration::from_secs(15))?.get("QMP").is_none(){return Err(d::bad("missing QMP greeting"))}
  g.call(Command::Capabilities,&mut |_|{})?;if g.call(Command::Status,&mut |_|{})?.get("running").and_then(serde_json::Value::as_bool)!=Some(true){return Err(d::bad("guest is not running"))}let bytes=g.call(Command::Memory,&mut |_|{})?.get("base-memory").and_then(serde_json::Value::as_u64);if bytes!=Some(u64::from(ram)*1048576){return Err(d::bad("QMP RAM mismatch"))}g.actual_ram_mib=ram;Ok(g)
 }
 fn receive(&self,t:Duration)->io::Result<serde_json::Value>{self.rx.recv_timeout(t).map_err(|e|match e{RecvTimeoutError::Timeout=>io::Error::new(io::ErrorKind::TimedOut,"guest response timed out"),RecvTimeoutError::Disconnected=>io::ErrorKind::UnexpectedEof.into()})?}
 pub fn call(&mut self,c:Command,events:&mut impl FnMut(d::Event))->io::Result<serde_json::Value>{
  self.serial=self.serial.checked_add(1).ok_or_else(||d::bad("request counter"))?;
  let mut data=serde_json::to_vec(&c.value(self.serial,&self.frame)?).map_err(|_|d::bad("QMP encoding"))?;data.push(b'\n');
  if data.len()>8192{return Err(d::bad("request too large"))}
  self.tx.write_all(&data)?;self.tx.flush()?;
  let end=Instant::now()+Duration::from_secs(if c==Command::Frame{8}else{4});
  for _ in 0..128 {let timeout=end.checked_duration_since(Instant::now()).ok_or_else(||io::Error::new(io::ErrorKind::TimedOut,"guest response timed out"))?;let v=self.receive(timeout)?;
    if let Some(e)=d::event(&v){events(e)}
    if v.get("id").and_then(serde_json::Value::as_u64)==Some(self.serial){if v.get("error").is_some(){return Err(d::bad("guest rejected an allowed action"))}return v.get("return").cloned().ok_or_else(||d::bad("QMP reply"))}
  }Err(d::bad("unexpected event volume"))
 }
 pub fn frame(&mut self,events:&mut impl FnMut(d::Event))->io::Result<Frame>{
  self.call(Command::Frame,events)?;let f=paths::open_local_file(&self.frame)?;if f.metadata()?.len()>(d::MAX_FRAME+100)as u64{return Err(d::bad("frame size"))}d::ppm(BufReader::new(f))
 }
 pub fn running(&self)->bool{self.process.running()}
 pub fn stop(&mut self,events:&mut impl FnMut(d::Event)){if self.running(){let _=self.call(Command::Quit,events);}}
 pub fn stopped_and_runtime_verified(&self)->io::Result<StopEvidence>{
   let mut stopped=(unsafe{WaitForSingleObject(self.process.process.0,3500)})==WAIT_OBJECT_0;
   if !stopped {unsafe{TerminateJobObject(self.process.job.0,1)};stopped=(unsafe{WaitForSingleObject(self.process.process.0,3500)})==WAIT_OBJECT_0;}
   if !stopped{return Err(d::bad("owned runtime process did not exit"))}
   // Still holding original runtime handles. Every pinned file is hashed
   // again and EVERY new entry is refused. No cleanup inside runtime.
   let (files,_guards)=verify_tree(&self._approved.runtime)?;
   let private_cache_files=private_file_count(&self._folder.path().join("drive").join("ProgramData"))?.checked_add(private_file_count(&self._folder.path().join("cache"))?).ok_or_else(||d::bad("cache count"))?;
   Ok(StopEvidence{runtime_before:self._approved.runtime_file_count,runtime_after:files.len(),private_cache_files})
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
