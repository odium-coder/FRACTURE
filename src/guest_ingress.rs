//! One-way *data* ingress for explicitly clean desktop sessions, not an
//! execution queue. ISO9660 level-1, no boot record, autorun, shared directory,
//! device pass-through, clipboard, or guest supplied path. Initially text only.
use std::{io::{self,Read},path::Path};
use serde_json::{Value,json};
pub const MAX_FILES:usize=8;
pub const MAX_BYTES:usize=4*1024*1024;
pub const DEVICE:&str="fracture-ingress";
pub const DRIVE:&str="fracture-inbound";
pub const MEDIUM:&str="fracture-inbound.iso";
const SECTOR:usize=2048;
const ROOT_SECTOR:usize=20;
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum NetworkState{Offline}
impl NetworkState{
 pub fn enabled(self)->bool{false}
 pub fn label(self,l:crate::locale::Lang)->&'static str{l.t("Интернет: выключен","Internet: off")}
 // The approved runtime currently proves no NIC/bridge; it has no independent
 // proxy/firewall preventing access to host/LAN. Never convert user consent to
 // an unrestricted NIC or pretend a request enabled Internet.
 pub fn request(self,_enable:bool,_explicit_clean_mode:bool)->Self{Self::Offline}
}
pub fn accepted_name(name:&str)->bool{
 let Some((stem,ext))=name.rsplit_once('.')else{return false};
 !stem.is_empty()&&stem.len()<=8&&stem.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_')&&ext.eq_ignore_ascii_case("txt")&&
 !matches!(stem.to_ascii_uppercase().as_str(),"CON"|"PRN"|"AUX"|"NUL"|"COM1"|"COM2"|"COM3"|"COM4"|"COM5"|"COM6"|"COM7"|"COM8"|"COM9"|"LPT1"|"LPT2"|"LPT3"|"LPT4"|"LPT5"|"LPT6"|"LPT7"|"LPT8"|"LPT9")
}
fn bad(s:&str)->io::Error{io::Error::new(io::ErrorKind::InvalidInput,s)}
pub fn text_payload(mut r:impl Read,remaining:usize)->io::Result<Vec<u8>>{
 if remaining==0||remaining>MAX_BYTES{return Err(bad("Ingress limit"))}
 let mut v=Vec::new();r.by_ref().take(remaining as u64+1).read_to_end(&mut v)?;
 if v.is_empty()||v.len()>remaining{return Err(bad("Text file empty or exceeds ingress limit"))}
 let t=std::str::from_utf8(&v).map_err(|_|bad("Only UTF-8 text files may be transferred"))?;
 if t.chars().any(|c|c.is_control()&&!matches!(c,'\r'|'\n'|'\t'))||t.contains('\u{202E}')||t.contains('\u{202D}'){
  return Err(bad("Binary or unsupported text control characters"))
 }
 Ok(v)
}
#[derive(Clone,Debug)]
pub struct Entry{pub filename:String,pub content:Vec<u8>}
pub struct Medium{pub bytes:Vec<u8>,pub entries:usize,pub total_payload:usize}
fn both16(target:&mut[u8],x:u16){target[..2].copy_from_slice(&x.to_le_bytes());target[2..4].copy_from_slice(&x.to_be_bytes())}
fn both32(target:&mut[u8],x:u32){target[..4].copy_from_slice(&x.to_le_bytes());target[4..8].copy_from_slice(&x.to_be_bytes())}
fn record(block:u32,len:u32,dir:bool,name:&[u8])->Vec<u8>{
 let n=33+name.len()+usize::from(name.len()%2==0);let mut v=vec![0;n];
 v[0]=n as u8;both32(&mut v[2..10],block);both32(&mut v[10..18],len);
 v[18..25].copy_from_slice(&[127,1,1,0,0,0,0]);v[25]=if dir{2}else{0};
 both16(&mut v[28..32],1);v[32]=name.len()as u8;v[33..33+name.len()].copy_from_slice(name);v
}
pub fn build(mut entries:Vec<Entry>)->io::Result<Medium>{
 if entries.is_empty()||entries.len()>MAX_FILES{return Err(bad("Select one to eight text files"))}
 let mut names=std::collections::BTreeSet::new();let mut total=0usize;let mut blocks=ROOT_SECTOR+1;
 for e in &entries {
   if !accepted_name(&e.filename)||!names.insert(e.filename.to_ascii_uppercase())||e.content.is_empty(){return Err(bad("Only distinct short ASCII .txt names (8 characters maximum)"))}
   // Validate at the ISO builder boundary too, even if a different caller
   // supplied a Vec directly rather than using the host file reader.
   text_payload(e.content.as_slice(),MAX_BYTES-total)?;
   total=total.checked_add(e.content.len()).filter(|n|*n<=MAX_BYTES).ok_or_else(||bad("Total ingress limit"))?;
   blocks+=e.content.len().div_ceil(SECTOR);
 }
 let content_blocks=blocks;blocks=blocks.max(32);entries.sort_by_key(|e|e.filename.to_ascii_uppercase());let count=entries.len();let mut out=vec![0u8;blocks*SECTOR];
 // Primary volume descriptor, terminator, path tables, directory, data.
 let p=&mut out[16*SECTOR..17*SECTOR];p[0]=1;p[1..6].copy_from_slice(b"CD001");p[6]=1;
 p[8..72].fill(b' ');p[8..16].copy_from_slice(b"FRACTURE");p[40..56].copy_from_slice(b"FRACTURE_INBOUND");
 both32(&mut p[80..88],blocks as u32);both16(&mut p[120..124],1);both16(&mut p[124..128],1);both16(&mut p[128..132],SECTOR as u16);both32(&mut p[132..140],10);
 p[140..144].copy_from_slice(&18u32.to_le_bytes());p[148..152].copy_from_slice(&19u32.to_be_bytes());
 p[156..190].copy_from_slice(&record(ROOT_SECTOR as u32,SECTOR as u32,true,&[0]));
 p[190..813].fill(b' ');for at in [813,830,847,864]{p[at..at+16].copy_from_slice(b"2027010100000000");}p[881]=1;
 let t=&mut out[17*SECTOR..18*SECTOR];t[0]=255;t[1..6].copy_from_slice(b"CD001");t[6]=1;
 let le=&mut out[18*SECTOR..18*SECTOR+10];le[0]=1;le[2..6].copy_from_slice(&(ROOT_SECTOR as u32).to_le_bytes());le[6..8].copy_from_slice(&1u16.to_le_bytes());
 let be=&mut out[19*SECTOR..19*SECTOR+10];be[0]=1;be[2..6].copy_from_slice(&(ROOT_SECTOR as u32).to_be_bytes());be[6..8].copy_from_slice(&1u16.to_be_bytes());
 let mut root=record(ROOT_SECTOR as u32,SECTOR as u32,true,&[0]);root.extend(record(ROOT_SECTOR as u32,SECTOR as u32,true,&[1]));
 let mut sector=ROOT_SECTOR+1;
 for e in entries {
  let name=format!("{};1",e.filename.to_ascii_uppercase());
  root.extend(record(sector as u32,e.content.len()as u32,false,name.as_bytes()));
  out[sector*SECTOR..sector*SECTOR+e.content.len()].copy_from_slice(&e.content);
  sector+=e.content.len().div_ceil(SECTOR);
 }
 if root.len()>SECTOR||sector!=content_blocks{return Err(bad("ISO directory bounds"))}
 out[ROOT_SECTOR*SECTOR..ROOT_SECTOR*SECTOR+root.len()].copy_from_slice(&root);
 Ok(Medium{bytes:out,entries:count,total_payload:total})
}
/// Extra optical slot, no direct host filesystem, no auto medium.
pub fn drive_args()->[String;4]{
 ["-drive".into(),format!("if=none,id={DRIVE},media=cdrom,readonly=on"),"-device".into(),format!("ide-cd,id={DEVICE},drive={DRIVE},bus=ide.0,unit=1")]
}
pub fn insert_arguments(path:&Path)->io::Result<Value>{
 let name=path.to_str().filter(|p|path.is_absolute()&&!p.contains(['\0','\r','\n'])&&path.file_name().and_then(|v|v.to_str())==Some(MEDIUM)).ok_or_else(||bad("Only a generated owned inbound medium"))?;
 Ok(json!({"id":DEVICE,"filename":name,"format":"raw","force":false,"read-only-mode":"read-only"}))
}
pub fn inserted_readonly(blocks:&Value,path:&Path)->bool{
 let Some(nodes)=blocks.as_array()else{return false};let Some(path)=path.to_str()else{return false};
 let mut entry=nodes.iter().filter(|v|v.get("device").and_then(Value::as_str)==Some(DRIVE)&&v.get("qdev").and_then(Value::as_str).is_some_and(|p|p==DEVICE||p==format!("/machine/peripheral/{DEVICE}")));
 let Some(device)=entry.next()else{return false};if entry.next().is_some()||device.get("removable").and_then(Value::as_bool)!=Some(true){return false}
 device.get("inserted").is_some_and(|i|i.get("drv").and_then(Value::as_str)==Some("raw")&&i.get("ro").and_then(Value::as_bool)==Some(true)&&i.get("file").and_then(Value::as_str)==Some(path))
}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn media_exact_inert_data_and_bounds(){
  let bytes=b"Harmless ingress example\n";let m=build(vec![Entry{filename:"NOTE.txt".into(),content:bytes.to_vec()}]).unwrap();
  assert_eq!(m.entries,1);assert_eq!(m.total_payload,bytes.len());assert_eq!(&m.bytes[16*SECTOR+1..16*SECTOR+6],b"CD001");assert!(m.bytes[..16*SECTOR].iter().all(|x|*x==0));assert_eq!(&m.bytes[21*SECTOR..21*SECTOR+bytes.len()],bytes);
  for n in ["../note.txt","evil.exe","a.txt.exe","AUTORUN.INF","CON.txt","LongerThan8.txt","A B.txt","a:../.txt","a\0.txt"]{assert!(!accepted_name(n),"{n}");}
  assert!(build(vec![Entry{filename:"NOTE.txt".into(),content:vec![0,0xff]}]).is_err());
  assert!(build(vec![Entry{filename:"A.txt".into(),content:vec![b'a';MAX_BYTES]},Entry{filename:"B.txt".into(),content:vec![b'b']}]).is_err());
  assert!(build(vec![Entry{filename:"A.txt".into(),content:vec![b'a']},Entry{filename:"a.TXT".into(),content:vec![b'b']}]).is_err());
 }
 #[test]fn no_direct_network_or_writable_media(){
  for e in [false,true]{for c in [false,true]{assert!(!NetworkState::Offline.request(e,c).enabled())}}
  let path=if cfg!(windows){std::path::PathBuf::from(r"C:\owned").join(MEDIUM)}else{Path::new("/owned").join(MEDIUM)};
  let a=insert_arguments(&path).unwrap();assert_eq!(a["id"],DEVICE);assert_eq!(a["read-only-mode"],"read-only");assert_eq!(a["filename"],path.to_str().unwrap());
  let good=json!([{"device":DRIVE,"qdev":format!("/machine/peripheral/{DEVICE}"),"removable":true,"inserted":{"drv":"raw","ro":true,"file":path.to_str().unwrap()}}]);assert!(inserted_readonly(&good,&path));
  let mut bad=good.clone();bad[0]["inserted"]["ro"]=json!(false);assert!(!inserted_readonly(&bad,&path));bad=good.clone();bad[0]["inserted"]["file"]=json!("other");assert!(!inserted_readonly(&bad,&path));assert!(!inserted_readonly(&json!([good[0],good[0]]),&path));
  assert!(insert_arguments(Path::new("x.txt")).is_err());
 }
}

/// Experimental streamed benign-data writer. Not wired to the released text
/// ingress. The native owner must use a fresh guarded path and a no-NIC
/// clean session with separate explicit consent.
#[path="guest_ingress_stream.rs"]
pub mod streaming;
