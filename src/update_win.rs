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
