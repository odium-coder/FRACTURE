// Windows boundary for the explicit Update Center. No polling, downloaded
// scripts, browser credentials, sample bytes or shell command construction.
use crate::platform::wide;
use odium_fileguard::updates::{self, Catalog, Component, Error, Installed, Version};
use std::{ffi::c_void,ptr::{null,null_mut},time::{Duration,Instant}};
use windows_sys::Win32::{Foundation::*,Networking::WinHttp::*,Storage::Packaging::Appx::*};
struct Handle(*mut c_void);
impl Handle{
 fn new(v:*mut c_void)->Result<Self,Error>{if v.is_null(){Err(net_error())}else{Ok(Self(v))}}
 fn set(&self,k:u32,v:u32)->Result<(),Error>{if unsafe{WinHttpSetOption(self.0,k,(&v as *const u32).cast(),4)}==0{Err(Error::Network)}else{Ok(())}}}
impl Drop for Handle{fn drop(&mut self){unsafe{WinHttpCloseHandle(self.0);}}}
fn net_error()->Error{if unsafe{GetLastError()}==12002{Error::Timeout}else{Error::Network}}
pub fn fetch(c:Component)->Result<Catalog,Error>{
 let deadline=Instant::now()+Duration::from_secs(22);
 let session=Handle::new(unsafe{WinHttpOpen(wide("FRACTURE-Update-Center/1.0").as_ptr(),WINHTTP_ACCESS_TYPE_NO_PROXY,null(),null(),0)})?;
 session.set(WINHTTP_OPTION_SECURE_PROTOCOLS,WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2|WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3)?;
 session.set(WINHTTP_OPTION_CONNECT_RETRIES,1)?;
 session.set(WINHTTP_OPTION_TLS_PROTOCOL_INSECURE_FALLBACK,0)?;
 if unsafe{WinHttpSetTimeouts(session.0,4000,4000,4000,4000)}==0{return Err(net_error())}
 let conn=Handle::new(unsafe{WinHttpConnect(session.0,wide("api.github.com").as_ptr(),443,0)})?;
 let req=Handle::new(unsafe{WinHttpOpenRequest(conn.0,wide("GET").as_ptr(),wide(updates::API_PATH).as_ptr(),null(),null(),null(),WINHTTP_FLAG_SECURE)})?;
 req.set(WINHTTP_OPTION_DISABLE_FEATURE,WINHTTP_DISABLE_REDIRECTS|WINHTTP_DISABLE_COOKIES|WINHTTP_DISABLE_AUTHENTICATION|WINHTTP_DISABLE_KEEP_ALIVE)?;
 req.set(WINHTTP_OPTION_REDIRECT_POLICY,WINHTTP_OPTION_REDIRECT_POLICY_NEVER)?;
 req.set(WINHTTP_OPTION_AUTOLOGON_POLICY,WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH)?;
 req.set(WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE,32768)?;
 let headers=wide("Accept: application/vnd.github+json\r\nX-GitHub-Api-Version: 2022-11-28\r\n");
 if unsafe{WinHttpSendRequest(req.0,headers.as_ptr(),(headers.len()-1) as u32,null(),0,0,0)}==0||unsafe{WinHttpReceiveResponse(req.0,null_mut())}==0{return Err(net_error())}
 let mut status=0u32;let mut len=4;
 if unsafe{WinHttpQueryHeaders(req.0,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,null(),(&mut status as *mut u32).cast(),&mut len,null_mut())}==0||len!=4{return Err(net_error())}
 match status{200=>{},300..=399=>return Err(Error::Redirect),403|429=>return Err(Error::Rate),n=>return Err(Error::Http(n))}
 let mut body=Vec::new();let mut block=[0u8;8192];
 for _ in 0..2048{let left=deadline.saturating_duration_since(Instant::now()).as_millis().min(4000)as u32;if left==0{return Err(Error::Timeout)}req.set(WINHTTP_OPTION_RECEIVE_TIMEOUT,left)?;
 let cap=block.len().min(updates::MAX_BODY-body.len()+1);let mut n=0;
 if unsafe{WinHttpReadData(req.0,block.as_mut_ptr().cast(),cap as u32,&mut n)}==0{return Err(net_error())}
 if Instant::now()>=deadline{return Err(Error::Timeout)}
 if n==0{return updates::parse(&body,c)}
 if n as usize>cap||n as usize>updates::MAX_BODY-body.len(){return Err(Error::Limit)}
 body.extend_from_slice(&block[..n as usize])}Err(Error::Limit)}
fn family(c:Component,publisher:&str)->Option<Vec<u16>>{
 let mut name=wide(c.identity());let mut pubname=wide(publisher);let mut res=wide("");
 let mut id:PACKAGE_ID=unsafe{std::mem::zeroed()};id.name=name.as_mut_ptr();id.publisher=pubname.as_mut_ptr();id.resourceId=res.as_mut_ptr();id.processorArchitecture=9;
 let mut buf=vec![0;256];let mut n=buf.len() as u32;
 if unsafe{PackageFamilyNameFromId(&id,&mut n,buf.as_mut_ptr())}!=ERROR_SUCCESS||n==0||n as usize>buf.len(){return None}buf.truncate(n as usize);Some(buf)
}
fn installed_package(c:Component,publisher:&str)->Installed{
 let Some(fam)=family(c,publisher)else{return Installed::Unknown};
 let mut count=0;let mut len=0;
 let res=unsafe{GetPackagesByPackageFamily(fam.as_ptr(),&mut count,null_mut(),&mut len,null_mut())};
 if res==ERROR_SUCCESS&&count==0{return Installed::NotInstalled}
 if res!=ERROR_INSUFFICIENT_BUFFER||count==0||count>32||len==0||len>16384{return Installed::Unknown}
 let mut names=vec![null_mut();count as usize];let mut buf=vec![0u16;len as usize];
 if unsafe{GetPackagesByPackageFamily(fam.as_ptr(),&mut count,names.as_mut_ptr(),&mut len,buf.as_mut_ptr())}!=ERROR_SUCCESS||count as usize>names.len()||len as usize>buf.len(){return Installed::Unknown}
 let mut highest=None;
 for p in names.iter().take(count as usize){let Some(offset)=(*p as usize).checked_sub(buf.as_ptr()as usize)else{return Installed::Unknown};if offset%2!=0||offset/2>=len as usize{return Installed::Unknown}
 let span=&buf[offset/2..len as usize];let Some(end)=span.iter().position(|&x|x==0)else{return Installed::Unknown};let Ok(s)=String::from_utf16(&span[..end])else{return Installed::Unknown};let parts:Vec<_>=s.split('_').collect();
 if parts.len()!=5||parts[0]!=c.identity()||parts[2]!="x64"||!parts[3].is_empty(){continue}let Some(v)=Version::parse(parts[1])else{return Installed::Unknown};highest=Some(highest.map_or(v,|old:Version|old.max(v)));
 }
 highest.map(Installed::Version).unwrap_or(Installed::Unknown)
}
pub fn installed(c:Component)->Installed{
 if c==Component::App{let known=updates::publisher().map(|s|installed_package(c,s));return match known{Some(Installed::Version(v))=>Installed::Version(v.max(updates::APP_VERSION)),Some(Installed::Unknown)=>Installed::Unknown,_=>Installed::Version(updates::APP_VERSION)}}
 updates::publisher().map(|v|installed_package(c,v)).unwrap_or(Installed::Unknown)}
// No ShellExecute, PowerShell, or deployment fallback. Enabling install
// requires a tested, package-identity-bound Windows deployment transaction
// with immutable input and verification of final registration. This preview
// intentionally exposes metadata discovery only, even if a publisher is pinned.

/// One explicit portable ZIP data download. Metadata and byte digest are
/// retrieved from the repository over HTTPS; the output is inert .stage data,
/// not a signed installation. No archive extraction, launch, shell or UAC.
pub fn stage(package:&updates::Portable)->Result<std::path::PathBuf,Error>{
 use odium_fileguard::paths;
 use std::{io::{self,Read},path::PathBuf};
 use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
 fn request(session:&Handle,host:&str,path:&str)->Result<(Handle,Handle,u32),Error>{
  let conn=Handle::new(unsafe{WinHttpConnect(session.0,wide(host).as_ptr(),443,0)})?;
  let req=Handle::new(unsafe{WinHttpOpenRequest(conn.0,wide("GET").as_ptr(),wide(path).as_ptr(),null(),null(),null(),WINHTTP_FLAG_SECURE)})?;
  req.set(WINHTTP_OPTION_DISABLE_FEATURE,WINHTTP_DISABLE_REDIRECTS|WINHTTP_DISABLE_COOKIES|WINHTTP_DISABLE_AUTHENTICATION|WINHTTP_DISABLE_KEEP_ALIVE)?;
  req.set(WINHTTP_OPTION_REDIRECT_POLICY,WINHTTP_OPTION_REDIRECT_POLICY_NEVER)?;
  req.set(WINHTTP_OPTION_AUTOLOGON_POLICY,WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH)?;
  req.set(WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE,32768)?;
  let hdr=wide("Accept-Encoding: identity\r\n");
  if unsafe{WinHttpSendRequest(req.0,hdr.as_ptr(),(hdr.len()-1)as u32,null(),0,0,0)}==0||unsafe{WinHttpReceiveResponse(req.0,null_mut())}==0{return Err(net_error())}
  let mut status=0u32;let mut len=4;
  if unsafe{WinHttpQueryHeaders(req.0,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,null(),(&mut status as *mut u32).cast(),&mut len,null_mut())}==0||len!=4{return Err(net_error())}
  Ok((conn,req,status))
 }
 fn header(req:&Handle,kind:u32)->Result<String,Error>{
  let mut buf=vec![0u16;16384];let mut bytes=(buf.len()*2)as u32;
  if unsafe{WinHttpQueryHeaders(req.0,kind,null(),buf.as_mut_ptr().cast(),&mut bytes,null_mut())}==0||bytes%2!=0||bytes as usize>buf.len()*2{return Err(Error::Invalid)}
  String::from_utf16(&buf[..bytes as usize/2]).map(|s|s.trim_end_matches('\0').to_string()).map_err(|_|Error::Invalid)
 }
 struct Body<'a>{req:&'a Handle,deadline:Instant}
 impl Read for Body<'_>{fn read(&mut self,b:&mut[u8])->io::Result<usize>{
  let left=self.deadline.saturating_duration_since(Instant::now()).as_millis().min(5000)as u32;
  if left==0{return Err(io::ErrorKind::TimedOut.into())}
  self.req.set(WINHTTP_OPTION_RECEIVE_TIMEOUT,left).map_err(|_|io::Error::other("receive timeout"))?;
  let mut n=0;let cap=b.len().min(65536);
  if unsafe{WinHttpReadData(self.req.0,b.as_mut_ptr().cast(),cap as u32,&mut n)}==0||n as usize>cap{return Err(io::Error::last_os_error())}
  Ok(n as usize)
 }}
 // This per-user app data directory is not the program installation.
 let(home,_guard)=crate::platform::guarded_home().map_err(|_|Error::Local)?;
 let dir=home.join("updates-stage");
 match std::fs::create_dir(&dir){Ok(())=>{},Err(e)if e.kind()==io::ErrorKind::AlreadyExists=>{},Err(_)=>return Err(Error::Local)}
 let _dir_guard=paths::guard_directory(&dir).map_err(|_|Error::Local)?;
 let target=dir.join(package.stage_name());
 // An older download can be reused only after rechecking exact identity.
 match std::fs::symlink_metadata(&target){
  Ok(_)=>{
   let f=paths::open_local_file(&target).map_err(|_|Error::Local)?;
   package.verify(f,io::sink())?;return Ok(target)
  }
  Err(e)if e.kind()==io::ErrorKind::NotFound=>{},Err(_)=>return Err(Error::Local),
 }
 let mut free=0u64;
 if unsafe{GetDiskFreeSpaceExW(wide(&dir).as_ptr(),&mut free,null_mut(),null_mut())}==0||free<package.size()+32*1024*1024{return Err(Error::Local)}
 let mut stage=paths::UpdateStage::create(&dir,package).map_err(|_|Error::Local)?;
 let result=(||->Result<PathBuf,Error>{
  let session=Handle::new(unsafe{WinHttpOpen(wide("FRACTURE-Update-Center/1.1").as_ptr(),WINHTTP_ACCESS_TYPE_NO_PROXY,null(),null(),0)})?;
  session.set(WINHTTP_OPTION_SECURE_PROTOCOLS,WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2|WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3)?;
  session.set(WINHTTP_OPTION_CONNECT_RETRIES,1)?;
  session.set(WINHTTP_OPTION_TLS_PROTOCOL_INSECURE_FALLBACK,0)?;
  if unsafe{WinHttpSetTimeouts(session.0,5000,5000,5000,5000)}==0{return Err(net_error())}
  let deadline=Instant::now()+Duration::from_secs(180);
  let(_first_conn,first,status)=request(&session,"github.com",&package.path())?;
  if status==200{
   updates::zip_http_response(status,&header(&first,WINHTTP_QUERY_RAW_HEADERS_CRLF)?,package.size())?;
   package.verify(Body{req:&first,deadline},stage.file())?;
  }else if status==302||status==307{
   let loc=header(&first,WINHTTP_QUERY_LOCATION)?;
   let path=updates::cdn_path(&loc)?;
   let(_cdn_conn,cdn,status)=request(&session,updates::CDN_HOST,path)?;
   updates::zip_http_response(status,&header(&cdn,WINHTTP_QUERY_RAW_HEADERS_CRLF)?,package.size())?;
   package.verify(Body{req:&cdn,deadline},stage.file())?;
  }else{return Err(Error::Redirect)}
  stage.commit(package).map_err(|_|Error::Local)
 })();
 if result.is_err(){stage.cleanup().map_err(|_|Error::Local)?;}
 result
}

/// Fetch exactly one release asset selected by immutable canonical paths, into
/// a caller's bounded verifier. No arbitrary URL from user inputs, no shell.
pub(crate) fn signed_asset(
 asset:&updates::SignedAssets,kind:u8,consume:impl FnOnce(&mut dyn std::io::Read)->Result<(),Error>
)->Result<(),Error>{
 use std::io::{self,Read};
 let(path,size)=match kind{
  0=>(asset.manifest_path(),asset.manifest_size()),
  1=>(asset.signature_path(),64),
  2=>(asset.app_path(),asset.app_size()),
  _=>return Err(Error::Invalid)
 };
 fn header(req:&Handle,kind:u32)->Result<String,Error>{
  let mut b=vec![0u16;16384];let mut len=(b.len()*2)as u32;
  if unsafe{WinHttpQueryHeaders(req.0,kind,null(),b.as_mut_ptr().cast(),&mut len,null_mut())}==0||len%2!=0||len as usize>b.len()*2{return Err(Error::Invalid)}
  String::from_utf16(&b[..len as usize/2]).map(|s|s.trim_end_matches('\0').to_owned()).map_err(|_|Error::Invalid)
 }
 fn get(s:&Handle,host:&str,path:&str)->Result<(Handle,Handle,u32),Error>{
  let c=Handle::new(unsafe{WinHttpConnect(s.0,wide(host).as_ptr(),443,0)})?;
  let q=Handle::new(unsafe{WinHttpOpenRequest(c.0,wide("GET").as_ptr(),wide(path).as_ptr(),null(),null(),null(),WINHTTP_FLAG_SECURE)})?;
  q.set(WINHTTP_OPTION_DISABLE_FEATURE,WINHTTP_DISABLE_REDIRECTS|WINHTTP_DISABLE_COOKIES|WINHTTP_DISABLE_AUTHENTICATION|WINHTTP_DISABLE_KEEP_ALIVE)?;
  q.set(WINHTTP_OPTION_REDIRECT_POLICY,WINHTTP_OPTION_REDIRECT_POLICY_NEVER)?;
  q.set(WINHTTP_OPTION_AUTOLOGON_POLICY,WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH)?;
  q.set(WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE,32768)?;
  let hdr=wide("Accept-Encoding: identity\r\n");
  if unsafe{WinHttpSendRequest(q.0,hdr.as_ptr(),(hdr.len()-1)as u32,null(),0,0,0)}==0||unsafe{WinHttpReceiveResponse(q.0,null_mut())}==0{return Err(net_error())}
  let mut n=0u32;let mut len=4;
  if unsafe{WinHttpQueryHeaders(q.0,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,null(),(&mut n as *mut u32).cast(),&mut len,null_mut())}==0||len!=4{return Err(Error::Network)}
  Ok((c,q,n))
 }
 struct Body<'a>{req:&'a Handle,deadline:Instant}
 impl Read for Body<'_>{fn read(&mut self,b:&mut[u8])->io::Result<usize>{
  let left=self.deadline.saturating_duration_since(Instant::now()).as_millis().min(5000)as u32;
  if left==0{return Err(io::ErrorKind::TimedOut.into())}
  self.req.set(WINHTTP_OPTION_RECEIVE_TIMEOUT,left).map_err(|_|io::Error::other("timeout"))?;
  let mut n=0;let cap=b.len().min(65536);
  if unsafe{WinHttpReadData(self.req.0,b.as_mut_ptr().cast(),cap as u32,&mut n)}==0||n as usize>cap{return Err(io::Error::last_os_error())}Ok(n as usize)
 }}
 let s=Handle::new(unsafe{WinHttpOpen(wide("FRACTURE-Signed-Update/1.0").as_ptr(),WINHTTP_ACCESS_TYPE_NO_PROXY,null(),null(),0)})?;
 s.set(WINHTTP_OPTION_SECURE_PROTOCOLS,WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2|WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3)?;
 s.set(WINHTTP_OPTION_CONNECT_RETRIES,1)?;s.set(WINHTTP_OPTION_TLS_PROTOCOL_INSECURE_FALLBACK,0)?;
 if unsafe{WinHttpSetTimeouts(s.0,5000,5000,5000,5000)}==0{return Err(net_error())}
 let deadline=Instant::now()+Duration::from_secs(180);
 let(_c,q,status)=get(&s,"github.com",&path)?;
 let cdn;
 let req=if status==200{&q}else if status==302||status==307{
  let loc=header(&q,WINHTTP_QUERY_LOCATION)?;
  let p=updates::cdn_path(&loc)?;
  cdn=get(&s,updates::CDN_HOST,p)?;
  if cdn.2!=200{return Err(Error::Http(cdn.2))}&cdn.1
 }else{return Err(Error::Http(status))};
 updates::zip_http_response(200,&header(req,WINHTTP_QUERY_RAW_HEADERS_CRLF)?,size)?;
 let mut body=Body{req,deadline};
 consume(&mut body)
}
