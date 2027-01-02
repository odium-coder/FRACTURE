//! Data-only native WinHTTP worker for user-provided, strict official CDN
//! HTTPS URLs. No browser automation, URL generation, proxy/bot/region bypass,
//! redirect, credential, upload, file execution, guest or host configuration.
//! Output remains data, and only exact SHA-256/size is published atomically.
use crate::platform::wide;
use odium_fileguard::{paths,windows_iso_download as p,windows_guest_plan::MediaKey};
use std::{ffi::c_void,io::{self,Read},path::{Path,PathBuf},ptr::{null,null_mut},sync::atomic::{AtomicBool,AtomicU64,Ordering},time::{Instant,Duration}};
use windows_sys::Win32::{Networking::WinHttp::*,Storage::FileSystem::{GetDiskFreeSpaceExW,GetDriveTypeW,GetVolumeInformationW,GetVolumeNameForVolumeMountPointW},System::SystemInformation::GetSystemDirectoryW};
struct Handle(*mut c_void);
impl Handle{
 fn new(v:*mut c_void)->Result<Self,p::Fault>{if v.is_null(){Err(p::Fault::Network)}else{Ok(Self(v))}}
 fn set(&self,k:u32,v:u32)->Result<(),p::Fault>{if unsafe{WinHttpSetOption(self.0,k,(&v as *const u32).cast(),4)}==0{Err(p::Fault::Network)}else{Ok(())}}
}
impl Drop for Handle{fn drop(&mut self){unsafe{WinHttpCloseHandle(self.0);}}}
struct Body<'a>{req:&'a Handle,deadline:Instant,cancel:&'a AtomicBool}
impl Read for Body<'_>{fn read(&mut self,b:&mut[u8])->io::Result<usize>{
  if self.cancel.load(Ordering::Acquire){return Err(io::ErrorKind::Interrupted.into())}
  if Instant::now()>=self.deadline{return Err(io::ErrorKind::TimedOut.into())}
  let cap=b.len().min(1<<20);let mut n=0u32;
  if unsafe{WinHttpReadData(self.req.0,b.as_mut_ptr().cast(),cap as u32,&mut n)}==0{return Err(io::Error::last_os_error())}
  if n as usize>cap{return Err(io::Error::other("Invalid response length"))}Ok(n as usize)
}}
fn request<R>(link:&p::OfficialLink,head:bool,expected:Option<u64>,cancel:&AtomicBool,run:impl FnOnce(u64,Body<'_>)->Result<R,p::Fault>)->Result<R,p::Fault>{
 if cancel.load(Ordering::Acquire){return Err(p::Fault::Cancelled)}
 // Fixed public Microsoft origin, native Windows TLS validation, standard app
 // user-agent. No browser spoofing, proxy fallback, cookies, or auth headers.
 let session=Handle::new(unsafe{WinHttpOpen(wide("FRACTURE-Official-ISO/1.0").as_ptr(),WINHTTP_ACCESS_TYPE_NO_PROXY,null(),null(),0)})?;
 session.set(WINHTTP_OPTION_SECURE_PROTOCOLS,WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2|WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3)?;
 session.set(WINHTTP_OPTION_CONNECT_RETRIES,1)?;session.set(WINHTTP_OPTION_TLS_PROTOCOL_INSECURE_FALLBACK,0)?;session.set(WINHTTP_OPTION_DISABLE_SECURE_PROTOCOL_FALLBACK,1)?;session.set(WINHTTP_OPTION_USE_GLOBAL_SERVER_CREDENTIALS,0)?;
 if unsafe{WinHttpSetTimeouts(session.0,5000,5000,5000,10000)}==0{return Err(p::Fault::Network)}
 let conn=Handle::new(unsafe{WinHttpConnect(session.0,wide(p::HOST).as_ptr(),443,0)})?;
 // The pure parser bound this ASCII URL path/query to the single host and
 // selected Win10 media. No arbitrary passed host, fragment, or escaped path.
 let mut object=wide(link.request_path());
 let ptr=unsafe{WinHttpOpenRequest(conn.0,wide(if head{"HEAD"}else{"GET"}).as_ptr(),object.as_ptr(),null(),null(),null(),WINHTTP_FLAG_SECURE|WINHTTP_FLAG_ESCAPE_DISABLE|WINHTTP_FLAG_ESCAPE_DISABLE_QUERY)};
 object.fill(0);let req=Handle::new(ptr)?;
 req.set(WINHTTP_OPTION_DISABLE_FEATURE,WINHTTP_DISABLE_REDIRECTS|WINHTTP_DISABLE_COOKIES|WINHTTP_DISABLE_AUTHENTICATION|WINHTTP_DISABLE_KEEP_ALIVE)?;
 req.set(WINHTTP_OPTION_REDIRECT_POLICY,WINHTTP_OPTION_REDIRECT_POLICY_NEVER)?;req.set(WINHTTP_OPTION_REJECT_USERPWD_IN_URL,1)?;req.set(WINHTTP_OPTION_ENABLE_FEATURE,WINHTTP_ENABLE_SSL_REVOCATION)?;
 req.set(WINHTTP_OPTION_AUTOLOGON_POLICY,WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH)?;req.set(WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE,32768)?;
 let headers=wide("Accept: application/octet-stream, application/x-iso9660-image, application/iso, application/x-iso-image, binary/octet-stream\r\nAccept-Encoding: identity\r\n");
 if cancel.load(Ordering::Acquire){return Err(p::Fault::Cancelled)}
 if unsafe{WinHttpSendRequest(req.0,headers.as_ptr(),(headers.len()-1)as u32,null(),0,0,0)}==0||unsafe{WinHttpReceiveResponse(req.0,null_mut())}==0{return Err(if cancel.load(Ordering::Acquire){p::Fault::Cancelled}else{p::Fault::Network})}
 if cancel.load(Ordering::Acquire){return Err(p::Fault::Cancelled)}
 let(mut status,mut len)=(0u32,4u32);
 if unsafe{WinHttpQueryHeaders(req.0,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,null(),(&mut status as *mut u32).cast(),&mut len,null_mut())}==0||len!=4{return Err(p::Fault::Response)}
 // Reject redirect/denial immediately; never examine, follow or expose its URL.
 if matches!(status,401|403|404|410|429|451){return Err(p::Fault::Unavailable)}if status!=200{return Err(p::Fault::Response)}
 // Independent final URI observation, never printed. Exact equality is
 // deliberately strict: any unexpected normalization/redirect fails closed.
 let mut final_uri=vec![0u16;p::MAX_LINK_BYTES+128];let mut uri_bytes=(final_uri.len()*2)as u32;
 let ok=unsafe{WinHttpQueryOption(req.0,WINHTTP_OPTION_URL,final_uri.as_mut_ptr().cast(),&mut uri_bytes)}!=0;
 let mut canonical:Vec<u16>="https://".encode_utf16().chain(p::HOST.encode_utf16()).chain(link.request_path().encode_utf16()).chain([0]).collect();
 let mut with_port:Vec<u16>="https://".encode_utf16().chain(p::HOST.encode_utf16()).chain(":443".encode_utf16()).chain(link.request_path().encode_utf16()).chain([0]).collect();
 let found=ok&&uri_bytes%2==0&&(uri_bytes as usize)<=final_uri.len()*2&&
  final_uri.iter().position(|n|*n==0).is_some_and(|n|(n+1==canonical.len()&&final_uri[..n]==canonical[..n])||(n+1==with_port.len()&&final_uri[..n]==with_port[..n]));
 final_uri.fill(0);canonical.fill(0);with_port.fill(0);if !found{return Err(p::Fault::Response)}
 let mut hdr=vec![0u16;16384];let mut bytes=(hdr.len()*2)as u32;
 if unsafe{WinHttpQueryHeaders(req.0,WINHTTP_QUERY_RAW_HEADERS_CRLF,null(),hdr.as_mut_ptr().cast(),&mut bytes,null_mut())}==0||bytes%2!=0||bytes as usize>hdr.len()*2{return Err(p::Fault::Response)}
 let h=String::from_utf16(&hdr[..bytes as usize/2]).map_err(|_|p::Fault::Response)?;
 let size=p::response(status,h.trim_end_matches('\0'),expected)?;
 run(size,Body{req:&req,deadline:Instant::now()+Duration::from_secs(6*3600),cancel})
}
#[derive(Clone,Copy)]pub(super) struct Space{pub target:u64,pub system:u64,pub same_volume:bool}
impl Space{pub fn enough(self,remaining:u64)->bool{p::enough_space(remaining,Some(self.target),Some(self.system),self.same_volume)}}
#[derive(Clone)]struct Volumes{target:[u16;4],system:[u16;4],target_id:String,system_id:String,same_volume:bool}
fn root(path:&Path)->Option<[u16;4]>{let s=path.to_str()?;let b=s.as_bytes();if b.len()<3||!b[0].is_ascii_alphabetic()||b[1]!=b':'||b[2]!=b'\\'{return None}Some([u16::from(b[0].to_ascii_uppercase()),b':' as u16,b'\\' as u16,0])}
fn sysroot()->Option<[u16;4]>{let mut b=[0u16;32768];let n=unsafe{GetSystemDirectoryW(b.as_mut_ptr(),b.len()as u32)}as usize;if n<3||n>=b.len(){return None}root(Path::new(&String::from_utf16(&b[..n]).ok()?))}
fn volume_name(root:&[u16])->Option<String>{
 if unsafe{GetDriveTypeW(root.as_ptr())}!=3{return None}let mut name=[0u16;128];if unsafe{GetVolumeNameForVolumeMountPointW(root.as_ptr(),name.as_mut_ptr(),name.len()as u32)}==0{return None}
 let end=name.iter().position(|n|*n==0)?;let name=String::from_utf16(&name[..end]).ok()?;if !name.starts_with("\\\\?\\Volume{")||!name.ends_with("}\\"){return None}Some(name)
}
fn ntfs(r:&[u16])->bool{let mut fs=[0u16;16];if unsafe{GetVolumeInformationW(r.as_ptr(),null_mut(),0,null_mut(),null_mut(),null_mut(),fs.as_mut_ptr(),fs.len()as u32)}==0{return false}let Some(n)=fs.iter().position(|u|*u==0)else{return false};String::from_utf16(&fs[..n]).is_ok_and(|s|s.eq_ignore_ascii_case("NTFS"))}
fn free(root:&[u16])->Option<u64>{let(mut a,mut t,mut f)=(0,0,0);if unsafe{GetDiskFreeSpaceExW(root.as_ptr(),&mut a,&mut t,&mut f)}==0{return None}Some(a.min(f))}
impl Volumes{fn measure(&self)->Option<Space>{if !volume_name(&self.target)?.eq_ignore_ascii_case(&self.target_id)||!volume_name(&self.system)?.eq_ignore_ascii_case(&self.system_id){return None}Some(Space{target:free(&self.target)?,system:free(&self.system)?,same_volume:self.same_volume})}}
fn absent(path:&Path)->Result<(),p::Fault>{match std::fs::symlink_metadata(path){Ok(_)=>Err(p::Fault::Existing),Err(e)if e.kind()==io::ErrorKind::NotFound=>Ok(()),Err(_)=>Err(p::Fault::Local)}}
fn validate_destination(path:&Path,key:MediaKey)->Result<Volumes,p::Fault>{
 let name=p::suggested_name(key).ok_or(p::Fault::Unsupported)?;if path.file_name().and_then(|s|s.to_str())!=Some(name){return Err(p::Fault::Local)}
 let parent=path.parent().ok_or(p::Fault::Local)?;let _guard=paths::guard_directory(parent).map_err(|_|p::Fault::Local)?;_guard.revalidate().map_err(|_|p::Fault::Local)?;
 absent(path)?;absent(&parent.join(format!("{name}.fracture.partial")))?;
 let target=root(path).ok_or(p::Fault::Local)?;let system=sysroot().ok_or(p::Fault::Local)?;if !ntfs(&target){return Err(p::Fault::Local)}
 let t=volume_name(&target).ok_or(p::Fault::Local)?;let s=volume_name(&system).ok_or(p::Fault::Local)?;Ok(Volumes{target,system,same_volume:t.eq_ignore_ascii_case(&s),target_id:t,system_id:s})
}
/// This ticket lives only in the dialog/worker's memory; it is neither a saved
/// URL, licensing attestation, nor permission to transfer. GET repeats checks.
pub(super) struct Ticket{link:p::OfficialLink,target:PathBuf,bytes:u64,space:Space,observed:Instant}
impl Ticket{pub fn key(&self)->MediaKey{self.link.key()}pub fn target(&self)->&Path{&self.target}pub fn bytes(&self)->u64{self.bytes}pub fn space(&self)->Space{self.space}pub fn elapsed(&self)->Duration{self.observed.elapsed()}}
pub(super) fn probe(link:p::OfficialLink,target:PathBuf,cancel:&AtomicBool)->Result<Ticket,p::Fault>{
 if super::windows_media_ui::token_elevated()!=Some(false){return Err(p::Fault::Consent)}
 let volumes=validate_destination(&target,link.key())?;
 let bytes=request(&link,true,None,cancel,|n,_|Ok(n))?;let space=volumes.measure().ok_or(p::Fault::Disk)?;
 if cancel.load(Ordering::Acquire){return Err(p::Fault::Cancelled)}
 Ok(Ticket{link,target,bytes,space,observed:Instant::now()})
}
pub(super) fn transfer(ticket:Ticket,explicit_approval:bool,cancel:&AtomicBool,progress:&AtomicU64)->Result<PathBuf,p::Fault>{
 if super::windows_media_ui::token_elevated()!=Some(false){return Err(p::Fault::Consent)}
 let size=p::confirmed_size(ticket.bytes,ticket.observed.elapsed(),explicit_approval)?;let key=ticket.key();
 let volumes=validate_destination(&ticket.target,key)?;
 let allowed=||volumes.measure().is_some_and(|s|s.enough(size));if !allowed(){return Err(p::Fault::Disk)}
 let path=ticket.target.clone();
 let outcome=request(&ticket.link,false,Some(size),cancel,|_,body|{
  if !allowed(){return Err(p::Fault::Disk)}if cancel.load(Ordering::Acquire){return Err(p::Fault::Cancelled)}
  let mut stage=paths::WindowsIsoStage::create(&path,key).map_err(|e|if e.kind()==io::ErrorKind::AlreadyExists{p::Fault::Existing}else{p::Fault::Local})?;
  progress.store(p::pack_progress(p::VisibleProgress::Transfer,0),Ordering::Release);
  p::execute_iso_transaction(body,size,key,&mut stage,cancel,|remaining|volumes.measure().is_some_and(|s|s.enough(remaining)),|phase,n|{
   let flag=match phase{p::TransferPhase::Transfer=>p::VisibleProgress::Transfer,p::TransferPhase::Verify=>p::VisibleProgress::Verify};progress.store(p::pack_progress(flag,n),Ordering::Release);
  })?;
  Ok(())
 });
 match outcome{Ok(())=>Ok(path),Err(e)=>Err(e)}
}
