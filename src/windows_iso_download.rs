//! Narrow, consent-bound data-only transport policy for public Microsoft
//! Windows 10 22H2 x64 retail ISO links. Obtain the transient link yourself
//! through the official Microsoft page; never generate, guess, bypass regional
//! access, automate an undocumented endpoint or follow an external redirect.
//! The endpoint/path syntax is deliberately conservative, not a Microsoft API
//! availability promise. Unknown syntax fails closed; offline import remains.
use crate::{windows_guest_plan::{MediaKey,reviewed_reference},windows_iso_preflight::{MIN_ISO,MAX_ISO},windows_guest_resources::GIB,locale::Lang};
use std::{io::{self,Read,Write},time::Duration};
use sha2::{Digest,Sha256};
pub const HOST:&str="software.download.prss.microsoft.com";
const PREFIX:&str="https://software.download.prss.microsoft.com/dbazure/";
pub const MAX_LINK_BYTES:usize=4096;
pub const MAX_WAIT_AFTER_PROBE:Duration=Duration::from_secs(5*60);
pub const TARGET_RESERVE:u64=2*GIB;
pub const SYSTEM_RESERVE:u64=8*GIB;
/// No Debug/Clone/serialization: the transient query is a capability-like
/// string and must not appear in logs, persistent preferences, or errors.
pub struct OfficialLink{key:MediaKey,request:Vec<u8>}
impl Drop for OfficialLink{fn drop(&mut self){self.request.fill(0);}}
impl OfficialLink{
 pub fn key(&self)->MediaKey{self.key}
 pub fn request_path(&self)->&str{std::str::from_utf8(&self.request).expect("validated ASCII")}
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]pub enum Fault{Link,Unsupported,Consent,Expired,Response,Unavailable,Network,Cancelled,Disk,Local,Existing,Integrity,Cleanup}
impl Fault{pub fn text(self,l:Lang)->&'static str{match self{
 Self::Link=>l.t("Ссылка не соответствует разрешённому формату официального Microsoft ISO. Откройте сайт Microsoft или выберите локальный образ.","Link is not the allowed official Microsoft ISO format. Use the Microsoft site or a local ISO."),
 Self::Unsupported=>l.t("Для этой версии прямой транспорт не реализован.","Direct transport is not implemented for this version."),
 Self::Consent=>l.t("Не подтверждено явное разрешение на выбранную ссылку, размер и файл.","Explicit approval for the selected link, size and file is missing."),
 Self::Expired=>l.t("Проверка ссылки устарела. Получите свежую официальную ссылку и повторите проверку.","Link check expired. Obtain a fresh official link and check again."),
 Self::Response=>l.t("Неожиданные заголовки, размер или перенаправление. Передача заблокирована.","Unexpected headers, size or redirect. Transfer blocked."),
 Self::Unavailable=>l.t("Microsoft не выдал файл: ссылка истекла, недоступна или отказано в доступе. Обходов нет.","Microsoft did not provide the file: link expired, unavailable or access denied. No bypass."),
 Self::Network=>l.t("Нет подтверждённого соединения HTTPS или истекло ожидание. Воспользуйтесь официальным сайтом или локальным ISO.","Confirmed HTTPS connection unavailable or timed out. Use the official site or local ISO."),
 Self::Cancelled=>l.t("Отменено. Готовый ISO не создан.","Cancelled. No final ISO was created."),
 Self::Disk=>l.t("Недостаточно подтверждённого свободного места либо ошибка записи.","Insufficient confirmed free space or a write error."),
 Self::Local=>l.t("Нужен новый файл .iso в обычной локальной папке NTFS без ссылок.","A new .iso in an ordinary local NTFS folder without links is required."),
 Self::Existing=>l.t("Целевой либо временный файл уже существует. Ничего не заменено.","Target or temporary file already exists. Nothing replaced."),
 Self::Integrity=>l.t("Размер или SHA-256 не совпал. ISO не принят.","Size or SHA-256 mismatched. ISO rejected."),
 Self::Cleanup=>l.t("Не удалось очистить принадлежащий сеансу временный .partial. Готовый ISO не создан; не запускайте временный файл.","Could not clean this session's own .partial. No final ISO created; do not run the temporary file."),
 }}}
fn hex(b:u8)->Option<u8>{match b{b'0'..=b'9'=>Some(b-b'0'),b'a'..=b'f'=>Some(b-b'a'+10),b'A'..=b'F'=>Some(b-b'A'+10),_=>None}}
fn safe_query(q:&str)->bool{
 if q.is_empty()||q.len()>MAX_LINK_BYTES{return false}
 let b=q.as_bytes();let mut i=0;
 while i<b.len(){match b[i]{
  b'%'=>{if i+2>=b.len(){return false}let Some(h)=hex(b[i+1])else{return false};let Some(l)=hex(b[i+2])else{return false};let d=h*16+l;if d<0x20||d==0x7F||d==b'\\'||d==b'#'||d==b'%'||!d.is_ascii(){return false}i+=3},
  b if b.is_ascii_alphanumeric()||b"-._~=&+/:".contains(&b)=>i+=1,_=>return false,
 }}
 // Do not parse, manufacture or infer Microsoft's signed token semantics.
 // It is opaque data for this exact HTTPS request. The server checks expiry.
 q.contains('=')
}
fn filename_matches(filename:&str,k:MediaKey)->bool{
 let prefix=match k{
  MediaKey::RetailWin10RuX64=>"Win10_22H2_Russian_x64",MediaKey::RetailWin10EnUsX64=>"Win10_22H2_English_x64",MediaKey::RetailWin10EnInternationalX64=>"Win10_22H2_EnglishInternational_x64",_=>return false};
 let Some(v)=filename.strip_prefix(prefix).and_then(|x|x.strip_suffix(".iso"))else{return false};
 if v.is_empty(){return true}let Some(n)=v.strip_prefix('v').or_else(||v.strip_prefix("_v"))else{return false};(1..=3).contains(&n.len())&&n.bytes().all(|b|b.is_ascii_digit())
}
/// Accept only a user-provided fresh direct Microsoft CDN HTTPS link in a
/// tightly constrained current Win10 x64 file-name shape. No percent-escaped
/// path, URL user info, port, domain suffix, IP literal, fragment, whitespace,
/// alternate host, or HTTP. Full SHA is still authoritative for binary identity.
pub fn parse_link(url:&str,key:MediaKey)->Result<OfficialLink,Fault>{
 if !key.is_win10()||reviewed_reference(key).is_none(){return Err(Fault::Unsupported)}
 if !(PREFIX.len()+8..=MAX_LINK_BYTES).contains(&url.len())||!url.is_ascii(){return Err(Fault::Link)}
 let rest=url.strip_prefix(PREFIX).ok_or(Fault::Link)?;let (filename,query)=rest.split_once('?').ok_or(Fault::Link)?;
 if !filename_matches(filename,key)||!safe_query(query){return Err(Fault::Link)}
 let mut request=Vec::with_capacity(rest.len()+9);request.extend_from_slice(b"/dbazure/");request.extend_from_slice(rest.as_bytes());
 Ok(OfficialLink{key,request})
}
pub fn suggested_name(key:MediaKey)->Option<&'static str>{match key{
 MediaKey::RetailWin10RuX64=>Some("Windows10-22H2-ru-RU-x64.iso"),MediaKey::RetailWin10EnUsX64=>Some("Windows10-22H2-en-US-x64.iso"),MediaKey::RetailWin10EnInternationalX64=>Some("Windows10-22H2-en-International-x64.iso"),_=>None}}
/// Strict single-object HEAD/GET response. Content length accepted only within
/// pinned policy; optional content type may be an opaque binary type, never HTML.
/// No duplicate length/encoding/type, transfer encoding, range or redirects.
pub fn response(status:u32,headers:&str,expected:Option<u64>)->Result<u64,Fault>{
 if matches!(status,401|403|404|410|429|451){return Err(Fault::Unavailable)}
 if status!=200||headers.len()>32768{return Err(Fault::Response)}
 let mut lines=headers.lines();let first=lines.next().ok_or(Fault::Response)?;let mut words=first.split_ascii_whitespace();if !matches!(words.next(),Some("HTTP/1.0"|"HTTP/1.1"|"HTTP/2"|"HTTP/2.0"))||words.next()!=Some("200"){return Err(Fault::Response)}
 let mut len=None;let mut content_encoding=false;let mut content_type=false;
 for line in lines{if line.is_empty(){continue}if line.starts_with([' ','\t'])||line.chars().any(|c|c.is_control()&&c!='\t'){return Err(Fault::Response)}
  let (name,value)=line.split_once(':').ok_or(Fault::Response)?;
  if name.is_empty()||!name.bytes().all(|b|b.is_ascii_alphanumeric()||b"!#$%&'*+-.^_`|~".contains(&b)){return Err(Fault::Response)}let value=value.trim_matches([' ','\t']);
  if name.eq_ignore_ascii_case("content-length"){if len.is_some()||value.is_empty()||!value.bytes().all(|b|b.is_ascii_digit()){return Err(Fault::Response)}len=Some(value.parse::<u64>().map_err(|_|Fault::Response)?)}
  else if name.eq_ignore_ascii_case("content-encoding"){if content_encoding||!value.eq_ignore_ascii_case("identity"){return Err(Fault::Response)}content_encoding=true;}
  else if name.eq_ignore_ascii_case("transfer-encoding")||name.eq_ignore_ascii_case("content-range")||name.eq_ignore_ascii_case("location"){return Err(Fault::Response)}
  else if name.eq_ignore_ascii_case("content-type"){if content_type{return Err(Fault::Response)}let token=value.split(';').next().unwrap_or("").trim();if !["application/octet-stream","application/x-iso9660-image","application/iso","application/x-iso-image","binary/octet-stream"].iter().any(|x|token.eq_ignore_ascii_case(x)){return Err(Fault::Response)}content_type=true;}
 }
 let n=len.ok_or(Fault::Response)?;if !(MIN_ISO..=MAX_ISO).contains(&n)||expected.is_some_and(|s|s!=n){return Err(Fault::Response)}Ok(n)
}
/// Actual free bytes must cover the whole remainder and reserve. If target is
/// system volume, preserve the larger system reserve after transfer. Unknown
/// measurements fail closed. This is a current local capacity check, not quota.
pub fn enough_space(remaining:u64,target_free:Option<u64>,system_free:Option<u64>,same_volume:bool)->bool{
 if remaining>MAX_ISO{return false}let reserve=if same_volume{SYSTEM_RESERVE}else{TARGET_RESERVE};
 matches!((target_free,system_free,remaining.checked_add(reserve)),(Some(t),Some(s),Some(required)) if t>=required&&s>=SYSTEM_RESERVE&&(!same_volume||s>=required))
}
/// A fresh HEAD is only a measurement; exact transfer authorization is separate.
pub fn confirmed_size(checked:u64,observed:Duration,explicit_approval:bool)->Result<u64,Fault>{
 if !explicit_approval{return Err(Fault::Consent)}if observed>MAX_WAIT_AFTER_PROBE{return Err(Fault::Expired)}if !(MIN_ISO..=MAX_ISO).contains(&checked){return Err(Fault::Response)}Ok(checked)
}
fn write_stream(mut input:impl Read,mut output:impl Write,size:u64,pin:&str,mut cancelled:impl FnMut()->bool,mut prewrite:impl FnMut(u64)->bool,mut progress:impl FnMut(u64))->Result<(),Fault>{
 if size==0||size>MAX_ISO{return Err(Fault::Response)}
 let mut h=Sha256::new();let mut count=0u64;let mut buf=vec![0;1<<20];
 loop{if cancelled(){return Err(Fault::Cancelled)}let cap=(size-count+1).min(buf.len()as u64)as usize;let n=match input.read(&mut buf[..cap]){Ok(n)=>n,Err(e)if e.kind()==io::ErrorKind::Interrupted=>continue,Err(_)=>return Err(Fault::Network)};
 if cancelled(){return Err(Fault::Cancelled)}if n==0{break}if n as u64>size-count{return Err(Fault::Integrity)}
 if !prewrite(size-count){return Err(Fault::Disk)}
 output.write_all(&buf[..n]).map_err(|_|Fault::Disk)?;h.update(&buf[..n]);count+=n as u64;progress(count);
 }
 if cancelled(){return Err(Fault::Cancelled)}if count!=size||format!("{:x}",h.finalize())!=pin{return Err(Fault::Integrity)}output.flush().map_err(|_|Fault::Disk)?;if cancelled(){return Err(Fault::Cancelled)}Ok(())
}
pub fn stream_iso(input:impl Read,output:impl Write,size:u64,key:MediaKey,cancelled:impl FnMut()->bool,prewrite:impl FnMut(u64)->bool,progress:impl FnMut(u64))->Result<(),Fault>{
 let pin=reviewed_reference(key).filter(|r|r.key.is_win10()).ok_or(Fault::Unsupported)?.sha256;if !(MIN_ISO..=MAX_ISO).contains(&size){return Err(Fault::Response)}write_stream(input,output,size,pin,cancelled,prewrite,progress)
}
/// Same transaction ordering for the production handle-owned stage and the
/// inert mocked stages in tests. This is data integrity, never isolation.
#[derive(Clone,Copy,Debug,Eq,PartialEq)]pub enum TransferPhase{Transfer,Verify}
pub trait TransactionStage{
 fn writer(&mut self)->&mut dyn Write;
 fn verify_and_publish(&mut self,bytes:u64,cancel:&std::sync::atomic::AtomicBool,progress:&mut dyn FnMut(u64))->Result<(),Fault>;
 fn cleanup_owned(&mut self)->Result<(),Fault>;
}
fn run_transaction<S:TransactionStage>(input:impl Read,size:u64,pin:&str,stage:&mut S,cancel:&std::sync::atomic::AtomicBool,mut budget:impl FnMut(u64)->bool,mut progress:impl FnMut(TransferPhase,u64))->Result<(),Fault>{
 use std::sync::atomic::Ordering;
 let result=(||{
  progress(TransferPhase::Transfer,0);
  write_stream(input,stage.writer(),size,pin,||cancel.load(Ordering::Acquire),&mut budget,|n|progress(TransferPhase::Transfer,n))?;
  if !budget(0){return Err(Fault::Disk)}if cancel.load(Ordering::Acquire){return Err(Fault::Cancelled)}
  progress(TransferPhase::Verify,0);
  // This implementation owns publication and must repeat the full pinned
  // verification before the atomic non-replacing rename. The portable
  // driver never publishes based on the first stream alone.
  stage.verify_and_publish(size,cancel,&mut |n|progress(TransferPhase::Verify,n))
 })();
 if result.is_err(){stage.cleanup_owned().map_err(|_|Fault::Cleanup)?;}
 result
}
/// Production entry uses only immutable catalog identity; arbitrary digests
/// are not exposed by this transaction API.
pub fn execute_iso_transaction<S:TransactionStage>(input:impl Read,size:u64,key:MediaKey,stage:&mut S,cancel:&std::sync::atomic::AtomicBool,budget:impl FnMut(u64)->bool,progress:impl FnMut(TransferPhase,u64))->Result<(),Fault>{
 let valid=reviewed_reference(key).filter(|r|r.key.is_win10()).filter(|_|(MIN_ISO..=MAX_ISO).contains(&size));
 let Some(reference)=valid else{stage.cleanup_owned().map_err(|_|Fault::Cleanup)?;return Err(if !key.is_win10(){Fault::Unsupported}else{Fault::Response})};
 run_transaction(input,size,reference.sha256,stage,cancel,budget,progress)
}
/// Single source of truth for native button enablement. Readiness never
/// grants transfer or a previously saved output after intent is changed.
#[derive(Clone,Copy,Debug,Eq,PartialEq)]pub enum UiPhase{Idle,Checking,Ready{fresh:bool,enough_space:bool},Downloading,Saved}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]pub struct Controls{pub prepare:bool,pub probe:bool,pub download:bool,pub use_iso:bool,pub cancel_active:bool}
pub fn controls(phase:UiPhase,link_present:bool,target_present:bool,declared:bool)->Controls{
 let prepare=matches!(phase,UiPhase::Idle|UiPhase::Ready{..});
 Controls{prepare,probe:prepare&&link_present&&target_present&&declared,download:matches!(phase,UiPhase::Ready{fresh:true,enough_space:true})&&declared&&target_present&&!link_present,use_iso:phase==UiPhase::Saved,cancel_active:matches!(phase,UiPhase::Checking|UiPhase::Downloading)}
}

/// One atomic word keeps the stage label and its byte counter consistent.
#[derive(Clone,Copy,Debug,Eq,PartialEq)]pub enum VisibleProgress{Connecting,Transfer,Verify}
pub fn pack_progress(stage:VisibleProgress,bytes:u64)->u64{let tag=match stage{VisibleProgress::Connecting=>0,VisibleProgress::Transfer=>1,VisibleProgress::Verify=>2};(tag<<62)|bytes.min(MAX_ISO)}
pub fn unpack_progress(word:u64)->Option<(VisibleProgress,u64)>{let stage=match word>>62{0=>VisibleProgress::Connecting,1=>VisibleProgress::Transfer,2=>VisibleProgress::Verify,_=>return None};let bytes=word&((1u64<<62)-1);if bytes>MAX_ISO||(stage==VisibleProgress::Connecting&&bytes!=0){return None}Some((stage,bytes))}
/// Estimate only the current measured phase. A reset from transfer to hash
/// verification must reset the baseline; never estimate a connection or
/// guess speed before a meaningful amount/time has actually been observed.
pub fn remaining_phase_seconds(stage:VisibleProgress,baseline_stage:VisibleProgress,total:u64,baseline:u64,current:u64,elapsed:Duration)->Option<u64>{
 if stage==VisibleProgress::Connecting||stage!=baseline_stage||total==0||total>MAX_ISO||baseline>current||current>=total||current-baseline<1024*1024||elapsed<Duration::from_secs(2){return None}
 let ms=elapsed.as_millis().min(u64::MAX as u128);
 let remaining=(u128::from(total-current)*ms).div_ceil(u128::from(current-baseline)*1000);
 Some(remaining.min(999*3600)as u64)
}
pub fn progress_permille(current:u64,total:u64)->u32{if total==0{0}else{((u128::from(current.min(total))*1000)/u128::from(total))as u32}}


#[cfg(test)]mod tests{
 use super::*;
 const K:MediaKey=MediaKey::RetailWin10RuX64;
 #[test]fn measured_phase_eta_and_byte_bar_never_fake_progress(){
 let t=4*GIB;let phase=VisibleProgress::Transfer;
 assert_eq!(remaining_phase_seconds(phase,phase,t,0,GIB,Duration::from_secs(20)),Some(60));
 assert_eq!(remaining_phase_seconds(VisibleProgress::Verify,phase,t,0,GIB,Duration::from_secs(20)),None);
 assert_eq!(remaining_phase_seconds(VisibleProgress::Connecting,VisibleProgress::Connecting,t,0,GIB,Duration::from_secs(20)),None);
 assert_eq!(remaining_phase_seconds(phase,phase,t,0,1024,Duration::from_secs(20)),None);
 assert_eq!(remaining_phase_seconds(phase,phase,t,0,GIB,Duration::from_millis(500)),None);
 assert_eq!(remaining_phase_seconds(phase,phase,t,0,t,Duration::from_secs(20)),None);
 assert_eq!(remaining_phase_seconds(phase,phase,t,2*GIB,GIB,Duration::from_secs(20)),None);
 assert_eq!(remaining_phase_seconds(phase,phase,u64::MAX,0,GIB,Duration::MAX),None);
 assert_eq!(progress_permille(0,t),0);assert_eq!(progress_permille(GIB,t),250);assert_eq!(progress_permille(t+1,t),1000);assert_eq!(progress_permille(u64::MAX,0),0);
 }
 #[test]fn strict_url_policy(){let r="https://software.download.prss.microsoft.com/dbazure/Win10_22H2_Russian_x64v1.iso?t=SyntheticToken&e=fixture&h=A%2BB%3D";let x=parse_link(r,K).unwrap();assert_eq!(x.key(),K);assert!(x.request_path().starts_with("/dbazure/Win10_22H2_Russian_x64v1.iso?"));
  assert!(parse_link(&r.replace("Russian","English"),MediaKey::RetailWin10EnUsX64).is_ok());assert!(parse_link(&r.replace("Russian","EnglishInternational"),MediaKey::RetailWin10EnInternationalX64).is_ok());
  for y in [r.replace("https:","http:"),r.replace(HOST,&format!("{HOST}.evil.example")),r.replace(HOST,&format!("{HOST}@evil.example")),r.replace(HOST,"127.0.0.1"),r.replace(HOST,&format!("{HOST}:443")),r.replace("/dbazure/","/dbazure/../"),r.replace("/dbazure/","/dbazure%2f"),r.replace("Russian","English"),r.replace("x64","x86"),r.replace("22H2","21H2"),format!("{r}#fragment"),format!("{r}%0d%0aX"),format!("{r}%250d"),format!("{r}%zz"),format!("{r}\\"),format!("{r}\n"),r.split('?').next().unwrap().into(),format!("{r}{}","x".repeat(MAX_LINK_BYTES))]{assert!(parse_link(&y,K).is_err());}
  assert!(matches!(parse_link(r,MediaKey::Retail26H2RuX64),Err(Fault::Unsupported)));assert!(matches!(parse_link(r,MediaKey::NotChosen),Err(Fault::Unsupported)));
 }
 #[test]fn exact_header_policy(){let n=5*GIB;let g=format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\nContent-Type: application/octet-stream\r\n");assert_eq!(response(200,&g,None),Ok(n));assert_eq!(response(200,&g,Some(n)),Ok(n));assert_eq!(response(200,&g,Some(n+1)),Err(Fault::Response));for x in [format!("{g}Content-Length: {n}\r\n"),format!("{g}Transfer-Encoding: chunked\r\n"),format!("{g}Content-Range: bytes 1-2/3\r\n"),format!("{g}Location: https://example.org/\r\n"),format!("{g}Content-Encoding: gzip\r\n"),g.replace("application/octet-stream","text/html"),g.replace(&n.to_string(),"7"),g.replace(&n.to_string(),&(MAX_ISO+1).to_string()),g.replace("Content-Length:"," content-length:")]{assert_eq!(response(200,&x,None),Err(Fault::Response));}for s in [206,301,302,307,308,500]{assert_eq!(response(s,&g,None),Err(Fault::Response))}for s in [401,403,404,410,429,451]{assert_eq!(response(s,&g,None),Err(Fault::Unavailable))}}
 #[test]fn storage_and_confirm_exact(){let n=5*GIB;assert!(enough_space(n,Some(n+TARGET_RESERVE),Some(SYSTEM_RESERVE),false));assert!(!enough_space(n,Some(n+TARGET_RESERVE-1),Some(SYSTEM_RESERVE),false));assert!(!enough_space(n,Some(n+TARGET_RESERVE),Some(SYSTEM_RESERVE-1),false));assert!(!enough_space(n,None,Some(SYSTEM_RESERVE),false));assert!(!enough_space(n,Some(n+TARGET_RESERVE),Some(n+SYSTEM_RESERVE),true));assert!(enough_space(n,Some(n+SYSTEM_RESERVE),Some(n+SYSTEM_RESERVE),true));assert_eq!(confirmed_size(n,MAX_WAIT_AFTER_PROBE,true),Ok(n));assert_eq!(confirmed_size(n,MAX_WAIT_AFTER_PROBE+Duration::from_secs(1),true),Err(Fault::Expired));assert_eq!(confirmed_size(n,Duration::ZERO,false),Err(Fault::Consent));}
 #[test]fn bounded_stream_and_true_hash(){let b=vec![0x6e;2*(1<<20)+17];let n=b.len()as u64;let p=format!("{:x}",Sha256::digest(&b));let mut progress=Vec::new();let mut observed=Vec::new();let mut out=Vec::new();assert_eq!(write_stream(&b[..],&mut out,n,&p,||false,|left|{observed.push(left);true},|bytes|progress.push(bytes)),Ok(()));assert_eq!(out,b);assert_eq!(progress,[1<<20,2<<20,n]);assert_eq!(observed,[n,n-(1<<20),17]);
  for (data,len,pin) in [(&b[..n as usize-1],n,p.as_str()),(&b[..],n-1,p.as_str()),(&b[..],n,"wrong")]{assert_eq!(write_stream(data,io::sink(),len,pin,||false,|_|true,|_|{}),Err(Fault::Integrity));}
  let cancel=std::cell::Cell::new(false);assert_eq!(write_stream(&b[..],io::sink(),n,&p,||cancel.get(),|_|true,|_|cancel.set(true)),Err(Fault::Cancelled));assert_eq!(write_stream(&b[..],io::sink(),n,&p,||false,|_|false,|_|panic!()),Err(Fault::Disk));
  assert_eq!(stream_iso(b.as_slice(),io::sink(),n,K,||false,|_|true,|_|{}),Err(Fault::Response));
 }
}
#[cfg(test)]
#[path="windows_iso_download_transaction_tests.rs"]
mod transaction_harness;
