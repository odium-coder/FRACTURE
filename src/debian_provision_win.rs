//! Fixed official Debian mirror transport and guarded image publication.
//! No sample execution, downloaded installer, shell, arbitrary URL, or fallback.
use odium_fileguard::{desktop as d, paths, debian_provision::{self as p,Fault,Local,TOTAL,Progress}};
use std::{ffi::c_void,ptr::{null,null_mut},io::{self,Read},path::{Path,PathBuf},sync::atomic::{AtomicBool,Ordering},time::{Instant,Duration}};
use windows_sys::Win32::{Networking::WinHttp::*,Storage::FileSystem::GetDiskFreeSpaceExW};
use crate::platform::wide;
use super::desktop_win;
use odium_fileguard::desktop_verify::{self as dv,Check,Phase};
struct Handle(*mut c_void);
impl Handle {
 fn new(v:*mut c_void)->Result<Self,Fault>{if v.is_null(){Err(Fault::Network)}else{Ok(Self(v))}}
 fn set(&self,k:u32,v:u32)->Result<(),Fault>{if unsafe{WinHttpSetOption(self.0,k,(&v as *const u32).cast(),4)}==0{Err(Fault::Network)}else{Ok(())}}
}
impl Drop for Handle{fn drop(&mut self){unsafe{WinHttpCloseHandle(self.0);}}}
struct Body<'a>{req:&'a Handle,deadline:Instant}
impl Read for Body<'_>{fn read(&mut self,b:&mut[u8])->io::Result<usize>{
 if Instant::now()>=self.deadline{return Err(io::ErrorKind::TimedOut.into())}
 let mut n=0;let cap=b.len().min(1024*1024);
 if unsafe{WinHttpReadData(self.req.0,b.as_mut_ptr().cast(),cap as u32,&mut n)}==0{return Err(io::Error::last_os_error())}
 if n as usize>cap{return Err(io::Error::other("Invalid response length"))}Ok(n as usize)
}}
fn folder()->Result<PathBuf,Fault>{Ok(desktop_win::systems_root().map_err(|_|Fault::Local)?.join("desktop"))}
fn verification_fault(e:&io::Error,fallback:Fault)->Fault{
 match e.kind(){io::ErrorKind::Interrupted=>Fault::CheckCancelled,io::ErrorKind::TimedOut=>Fault::CheckTimeout,_=>fallback}
}
pub(super) fn probe(cancel:&AtomicBool,notify:impl FnMut(dv::Progress))->Local{
 let mut check=Check::new(cancel,notify);let Ok(dir)=folder()else{return Local::Failed(Fault::Local)};
 let path=dir.join(d::ISO);
 match std::fs::symlink_metadata(&path){
  Err(e) if e.kind()==io::ErrorKind::NotFound=>return Local::Missing,
  Err(_)=>return Local::Failed(Fault::Local),_=>{}
 }
 let Ok(_dir)=paths::guard_directory(&dir)else{return Local::Failed(Fault::Locked)};
 let Ok(file)=paths::open_local_file(&path)else{return Local::Failed(Fault::Locked)};
 if file.metadata().map_or(true,|m|m.len()!=TOTAL){return Local::Failed(Fault::Existing)}
 if let Err(e)=check.sha512(&file,TOTAL,d::ISO_SHA512,Phase::Image){return Local::Failed(verification_fault(&e,Fault::Existing))}
 let Some(root)=dir.parent()else{return Local::Failed(Fault::Local)};
 match desktop_win::rt::readiness_after_image(root,&mut check){
  Ok(r)=>Local::Image(r),Err(e)=>Local::Failed(verification_fault(&e,Fault::Local))
 }
}
fn create_folder(dir:&Path)->Result<paths::DirectoryGuard,Fault>{
 let root=desktop_win::systems_root().map_err(|_|Fault::Local)?;
 let fracture=root.parent().ok_or(Fault::Local)?;
 let local=fracture.parent().ok_or(Fault::Local)?;
 let _guard=paths::guard_directory(local).map_err(|_|Fault::Local)?;
 for next in [fracture,root.as_path(),dir]{
  let _p=paths::guard_directory(next.parent().ok_or(Fault::Local)?).map_err(|_|Fault::Local)?;
  match std::fs::create_dir(next){Ok(())=>{},Err(e)if e.kind()==io::ErrorKind::AlreadyExists=>{},Err(_)=>return Err(Fault::Local)}
  paths::guard_directory(next).map_err(|_|Fault::Local)?;
 }
 paths::guard_directory(dir).map_err(|_|Fault::Local)
}
fn request(cancel:&AtomicBool,mut run:impl FnMut(Body<'_>)->Result<(),Fault>)->Result<(),Fault>{
 let session=Handle::new(unsafe{WinHttpOpen(wide("FRACTURE-Debian-Installer/1.0").as_ptr(),WINHTTP_ACCESS_TYPE_NO_PROXY,null(),null(),0)})?;
 session.set(WINHTTP_OPTION_SECURE_PROTOCOLS,WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2|WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3)?;
 session.set(WINHTTP_OPTION_CONNECT_RETRIES,1)?;
 session.set(WINHTTP_OPTION_TLS_PROTOCOL_INSECURE_FALLBACK,0)?;
 if unsafe{WinHttpSetTimeouts(session.0,5000,5000,5000,10000)}==0{return Err(Fault::Network)}
 let conn=Handle::new(unsafe{WinHttpConnect(session.0,wide(p::HOST).as_ptr(),443,0)})?;
 let req=Handle::new(unsafe{WinHttpOpenRequest(conn.0,wide("GET").as_ptr(),wide(p::REQUEST).as_ptr(),null(),null(),null(),WINHTTP_FLAG_SECURE)})?;
 req.set(WINHTTP_OPTION_DISABLE_FEATURE,WINHTTP_DISABLE_REDIRECTS|WINHTTP_DISABLE_COOKIES|WINHTTP_DISABLE_AUTHENTICATION|WINHTTP_DISABLE_KEEP_ALIVE)?;
 req.set(WINHTTP_OPTION_REDIRECT_POLICY,WINHTTP_OPTION_REDIRECT_POLICY_NEVER)?;
 req.set(WINHTTP_OPTION_AUTOLOGON_POLICY,WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH)?;
 req.set(WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE,32768)?;
 let headers=wide("Accept-Encoding: identity\r\n");
 if cancel.load(Ordering::Acquire){return Err(Fault::Cancelled)}
 if unsafe{WinHttpSendRequest(req.0,headers.as_ptr(),(headers.len()-1)as u32,null(),0,0,0)}==0||unsafe{WinHttpReceiveResponse(req.0,null_mut())}==0{return Err(Fault::Network)}
 if cancel.load(Ordering::Acquire){return Err(Fault::Cancelled)}
 let mut status=0u32;let mut len=4;
 if unsafe{WinHttpQueryHeaders(req.0,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,null(),(&mut status as *mut u32).cast(),&mut len,null_mut())}==0||len!=4{return Err(Fault::Response)}
 if status==404||status==410{return Err(Fault::SourceGone)}
 if status!=200{return Err(Fault::Response)}
 let mut hdr=vec![0u16;16384];let mut bytes=(hdr.len()*2)as u32;
 if unsafe{WinHttpQueryHeaders(req.0,WINHTTP_QUERY_RAW_HEADERS_CRLF,null(),hdr.as_mut_ptr().cast(),&mut bytes,null_mut())}==0||bytes%2!=0||bytes as usize>hdr.len()*2{return Err(Fault::Response)}
 let h=String::from_utf16(&hdr[..bytes as usize/2]).map_err(|_|Fault::Response)?;
 p::response(status,h.trim_end_matches('\0'),TOTAL)?;
 run(Body{req:&req,deadline:Instant::now()+Duration::from_secs(6*3600)})
}
pub(super) fn download(cancel:&AtomicBool,mut progress:impl FnMut(Progress),mut verifying:impl FnMut(),mut committed:impl FnMut(),mut check_progress:impl FnMut(dv::Progress))->Local{
 let outcome=(||->Result<d::Readiness,Fault>{
  let dir=folder()?;drop(create_folder(&dir)?);
  match std::fs::symlink_metadata(dir.join(d::ISO)){
   Ok(_)=>return Err(Fault::Existing),Err(e) if e.kind()==io::ErrorKind::NotFound=>{},Err(_)=>return Err(Fault::Local)
  }
  let mut free=0u64;
  if unsafe{GetDiskFreeSpaceExW(wide(&dir).as_ptr(),&mut free,null_mut(),null_mut())}==0{return Err(Fault::Local)}
  if free<p::REQUIRED_FREE{return Err(Fault::Disk)}
  if cancel.load(Ordering::Acquire){return Err(Fault::Cancelled)}
  let mut stage=paths::DebianStage::create(&dir).map_err(|_|Fault::Locked)?;
  let start=Instant::now();let mut last=start;let mut sent=0;
  let result=(|| {
   request(cancel,|body|p::stream(body,stage.file(),TOTAL,d::ISO_SHA512,||cancel.load(Ordering::Acquire),|n|{
    if n==TOTAL||last.elapsed()>=Duration::from_millis(250){last=Instant::now();sent=n;progress(Progress::new(n,start.elapsed()))}
   }))?;
   if sent!=TOTAL{progress(Progress::new(TOTAL,start.elapsed()))}
   verifying();
   if cancel.load(Ordering::Acquire){return Err(Fault::Cancelled)}
   stage.commit_with_progress(cancel,&mut check_progress).map_err(|e|verification_fault(&e,Fault::Integrity))
  })();
  if let Err(e)=result{stage.cleanup().map_err(|_|Fault::Cleanup)?;return Err(if cancel.load(Ordering::Acquire){Fault::Cancelled}else{e})}
  // The exact published image still has its verified, exclusive handle.
  // The callback marks the mutation phase complete; the remaining work only
  // reads QEMU/CD evidence. No additional 3.85GB ISO digest is required here.
  committed();let Some(root)=dir.parent()else{return Err(Fault::Local)};
  let mut check=Check::new(cancel,check_progress);
  desktop_win::rt::readiness_after_image(root,&mut check).map_err(|e|verification_fault(&e,Fault::Local))
 })();
 match outcome {Ok(r)=>Local::Image(r),Err(e)=>Local::Failed(e)}
}
