//! Product policy and wire protocol for the single benign FRACTURE Desktop.
//! This is not authorization to execute a user-supplied image or suspicious file.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};
use std::{io::{self,Read,BufRead}, path::{Path,PathBuf}, collections::BTreeSet};

#[cfg(feature="desktop-qa")]
pub const QA_IMAGE:&str="fms-graphics.img";
#[cfg(feature="desktop-qa")]
pub const QA_HASH:&str="6288962653f742d6011ed39da5614ae731ada25d46c8665b4c2b17226d07ab1e";
#[cfg(feature="desktop-qa")]
pub const QA_SIZE:u64=1_474_560;
pub const ISO: &str = "debian-live-13.8.0-amd64-xfce.iso";
pub const ISO_SIZE: u64 = 3_847_454_720;
pub const ISO_SHA512: &str="71e9088e8ed73828d77c28a2f6da8b0d1885c0fe669ef359beb1aa92316358786e1cf15cfa9fe2fc84f1746dc38275acbe56f1aad67496b8e6be73c716fcbd45";
pub const COMPANIONS: &[(&str,u64,&str)] = &[
 ("fracture-desktop-kit-0.3.iso",1_210_368,"97f2c6cce418064a6562dd14486de95a5d72f78a2fb279f4ded0648aef9bf94c"),
 ("fracture-desktop-kit-0.2.iso",1_191_936,"453641e6c913f69e21d07a5f570d8eea7368449b0cbcfa4730e1c840bc0c43ff")];
pub const MIN_RAM: u32=2048;
pub const DEFAULT_RAM:u32=2304;
pub const HOST_RAM_RESERVE_MIB:u64=2048+768;
pub const MAX_RAM:u32=8192;
pub const STEP:u32=256;
pub const MAX_MSG: usize=256*1024;
pub const MAX_WIDTH:u32=4096;
pub const MAX_HEIGHT:u32=2160;
pub const MAX_FRAME:usize=(MAX_WIDTH as usize)*(MAX_HEIGHT as usize)*3;
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Readiness { RuntimeUnavailable, MediaUnavailable, RamUnavailable, Ready }
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct Memory { pub total_mib:u64,pub available_mib:u64 }
impl Memory {
 pub fn cap(self)->u32 { if self.total_mib==0 || self.available_mib>self.total_mib {return 0}
 let m=self.total_mib.min(self.available_mib).saturating_sub(HOST_RAM_RESERVE_MIB).min(MAX_RAM as u64);
 (m as u32/STEP)*STEP }
 pub fn choices(self)->Vec<u32> { let c=self.cap();(MIN_RAM..=c).step_by(STEP as usize).collect() }
 pub fn permits(self,ram:u32)->bool { ram>=MIN_RAM&&ram<=self.cap()&&ram%STEP==0 }
 pub fn default(self,pref:u32)->Option<u32> {let c=self.cap();if c<MIN_RAM{return None}Some(if (MIN_RAM..=MAX_RAM).contains(&pref)&&pref%STEP==0 {pref.min(c)}else{DEFAULT_RAM.min(c)}) }
}
#[derive(Debug,Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RamPreference { pub schema:u8,pub ram_mib:u32 }
impl RamPreference {pub fn parse(bytes:&[u8])->Option<Self> {if bytes.len()>1024{return None}let p:Self=serde_json::from_slice(bytes).ok()?; (p.schema==1&& (MIN_RAM..=MAX_RAM).contains(&p.ram_mib)&&p.ram_mib%STEP==0).then_some(p)}}
pub fn verify_sha256(mut r:impl Read,size:u64,pin:&str)->io::Result<()> {let mut hash=Sha256::new();let count=io::copy(&mut r.by_ref().take(size.saturating_add(1)), &mut hash)?;if count!=size||format!("{:x}",hash.finalize())!=pin{return Err(bad("SHA-256 or size mismatch"))}Ok(())}
pub fn verify_iso(mut r:impl Read)->io::Result<()> {let mut hash=Sha512::new();let count=io::copy(&mut r.by_ref().take(ISO_SIZE+1), &mut hash)?;if count!=ISO_SIZE||format!("{:x}",hash.finalize())!=ISO_SHA512{return Err(bad("official Debian ISO failed SHA-512/length verification"))}Ok(())}
pub fn bad(s:&str)->io::Error {io::Error::new(io::ErrorKind::InvalidData,s)}
#[derive(Clone,Debug,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinFile {pub path:String,pub size:u64,pub sha256:String}
#[derive(Clone,Debug,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeManifest { pub schema:u8,pub product:String,pub files:Vec<PinFile> }
// Read-only package identity compiled into source by a reviewer. No runtime user manifest.
pub const RUNTIME: Option<&str> = Some(include_str!("desktop-runtime-manifest.json"));
pub const RUNTIME_EXE: &str="ucrt64/bin/qemu-system-x86_64.exe";
pub const RUNTIME_DIR: &str="ucrt64/share/qemu";
pub const BIOS: &str="ucrt64/share/qemu/bios-256k.bin";
pub const VIDEO_BIOS: &str="ucrt64/share/qemu/vgabios-stdvga.bin";
pub fn safe_relative(p:&str)->bool {
 p.len()<=200 && p.starts_with("ucrt64/") && p.split('/').all(|part|!part.is_empty()&&part!="."&&part!=".."&&!part.ends_with('.')&&part.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-+,".contains(&b))) &&
 !p.split('/').any(|part|matches!(part.split('.').next().unwrap_or("").to_ascii_uppercase().as_str(),"CON"|"PRN"|"AUX"|"NUL"|"COM1"|"COM2"|"COM3"|"COM4"|"COM5"|"COM6"|"COM7"|"COM8"|"COM9"|"LPT1"|"LPT2"|"LPT3"|"LPT4"|"LPT5"|"LPT6"|"LPT7"|"LPT8"|"LPT9"))
}
impl RuntimeManifest {
 pub fn parse(bytes:&str)->io::Result<Self> {
  if bytes.len()>2*1024*1024{return Err(bad("runtime manifest too large"))}
  let m:Self=serde_json::from_str(bytes).map_err(|_|bad("runtime manifest"))?;
  if m.schema!=1||m.product!="qemu-msys2-ucrt64-11.2.0-1"||m.files.is_empty()||m.files.len()>4096{return Err(bad("unsupported runtime product"))}
  let mut seen=BTreeSet::new(); let mut size=0u64;
  for f in &m.files {
   if !safe_relative(&f.path)||f.size==0||f.size>512*1024*1024||f.sha256.len()!=64||!f.sha256.bytes().all(|b|b.is_ascii_digit()||b'a'<=b&&b<=b'f')||!seen.insert(f.path.to_ascii_lowercase()){return Err(bad("unsafe runtime file identity"))}
   size=size.checked_add(f.size).ok_or_else(||bad("runtime total size"))?;
  }
  if size>2*1024*1024*1024 || [RUNTIME_EXE,BIOS,VIDEO_BIOS].iter().any(|v|!seen.contains(*v))||!m.files.iter().any(|f|f.path.to_ascii_lowercase().ends_with(".dll")){return Err(bad("incomplete runtime manifest"))}Ok(m)
 }
 pub fn files_at(&self,root:&Path)->Vec<(PathBuf,&PinFile)> {self.files.iter().map(|f|(root.join(&f.path),f)).collect()}
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum MouseButton{Left,Right,Middle}
#[derive(Clone,Debug,PartialEq)]
pub enum Command { Capabilities, Status, Memory, Frame, Key{code:&'static str,down:bool},Pointer{x:u16,y:u16},Button{button:MouseButton,down:bool},PointerButton{x:u16,y:u16,button:MouseButton,down:bool},Wheel{up:bool},Power,Quit }
const KEYS:&[&str]=&["a","b","c","d","e","f","g","h","i","j","k","l","m","n","o","p","q","r","s","t","u","v","w","x","y","z","0","1","2","3","4","5","6","7","8","9","ret","esc","spc","tab","backspace","delete","home","end","pgup","pgdn","left","right","up","down","shift","ctrl","alt","meta_l","minus","equal","bracket_left","bracket_right","semicolon","apostrophe","grave","backslash","comma","dot","slash","caps_lock","insert","f1","f2","f3","f4","f5","f6","f7","f8","f9","f10"];
impl Command {
 pub fn value(&self,id:u64,frame:&Path)->io::Result<Value> {
  let input=|events:Value|json!({"execute":"input-send-event","arguments":{"events":events},"id":id});
  Ok(match self {
    Self::Capabilities=>json!({"execute":"qmp_capabilities","id":id}),
    Self::Status=>json!({"execute":"query-status","id":id}),
    Self::Memory=>json!({"execute":"query-memory-size-summary","id":id}),
    Self::Frame=>json!({"execute":"screendump","arguments":{"filename":frame.to_str().ok_or_else(||bad("local screenshot path"))?},"id":id}),
    Self::Power=>json!({"execute":"system_powerdown","id":id}),
    Self::Quit=>json!({"execute":"quit","id":id}),
    Self::Key{code,down} if KEYS.contains(code)=>input(json!([{"type":"key","data":{"down":down,"key":{"type":"qcode","data":code}}}])),
    Self::Key{..}=>return Err(bad("unsupported guest key")),
    Self::Pointer{x,y}=>input(json!([{"type":"abs","data":{"axis":"x","value":(*x).min(32767)}},{"type":"abs","data":{"axis":"y","value":(*y).min(32767)}}])),
    Self::Wheel{up}=>{let name=if *up{"wheel-up"}else{"wheel-down"};input(json!([{"type":"btn","data":{"button":name,"down":true}},{"type":"btn","data":{"button":name,"down":false}}]))},
    Self::Button{button,down}=>input(json!([{"type":"btn","data":{"button":match button {MouseButton::Left=>"left",MouseButton::Right=>"right",MouseButton::Middle=>"middle"},"down":down}}])),
    Self::PointerButton{x,y,button,down}=>input(json!([{"type":"abs","data":{"axis":"x","value":(*x).min(32767)}},{"type":"abs","data":{"axis":"y","value":(*y).min(32767)}},{"type":"btn","data":{"button":match button {MouseButton::Left=>"left",MouseButton::Right=>"right",MouseButton::Middle=>"middle"},"down":down}}]))
  })
 }
}
pub fn line(r:&mut impl BufRead)->io::Result<Value> {let mut b=Vec::with_capacity(512);let n=r.take((MAX_MSG+1)as u64).read_until(b'\n',&mut b)?;if n==0{return Err(io::ErrorKind::UnexpectedEof.into())}if n>MAX_MSG||b.last()!=Some(&b'\n'){return Err(bad("QMP line bound"))}serde_json::from_slice(&b).map_err(|_|bad("QMP JSON"))}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Event { Power, Stopped, Resumed, ShuttingDown, GuestShutdown, HostStop, Reset }
pub fn event(v:&Value)->Option<Event> {Some(match v.get("event")?.as_str()? {
 "POWERDOWN"=>Event::Power,"STOP"=>Event::Stopped,"RESUME"=>Event::Resumed,"RESET"=>Event::Reset,
  "SHUTDOWN"=>match v.get("data").map(|d|(d.get("reason").and_then(Value::as_str),d.get("guest").and_then(Value::as_bool))){
  Some((Some("guest-shutdown"),Some(true)))=>Event::GuestShutdown,
  Some((Some("host-qmp-quit"),g)) if g!=Some(true)=>Event::HostStop,
  _=>Event::ShuttingDown
 },
 _=>return None})}
#[derive(Clone,Debug)]
pub struct Frame {pub width:u32,pub height:u32,pub rgb:Vec<u8>}
pub fn ppm(mut r:impl BufRead)->io::Result<Frame> {
 fn l(r:&mut impl BufRead,n:usize)->io::Result<Vec<u8>>{let mut b=Vec::new();r.take((n+1)as u64).read_until(b'\n',&mut b)?;if b.len()>n||b.last()!=Some(&b'\n'){return Err(bad("PPM header"))}Ok(b)}
 if l(&mut r,8)?!=b"P6\n"{return Err(bad("PPM format"))}let d=l(&mut r,50)?;let d=std::str::from_utf8(&d).map_err(|_|bad("PPM dimensions"))?;
 let mut ds=d.split_ascii_whitespace();let w:u32=ds.next().and_then(|s|s.parse().ok()).ok_or_else(||bad("PPM width"))?;let h:u32=ds.next().and_then(|s|s.parse().ok()).ok_or_else(||bad("PPM height"))?;
 if !(1..=MAX_WIDTH).contains(&w)||!(1..=MAX_HEIGHT).contains(&h)||ds.next().is_some()||l(&mut r,8)?!=b"255\n"{return Err(bad("PPM dimensions"))}
 let length=w as usize*h as usize*3;let mut rgb=Vec::with_capacity(length);r.take((length+1)as u64).read_to_end(&mut rgb)?;if rgb.len()!=length{return Err(bad("PPM length"))}Ok(Frame{width:w,height:h,rgb})
}
/// Quote a single Win32 command argument with CRT backslash/quote semantics.
pub fn quote_arg(s:&str)->io::Result<String>{if s.contains('\0') {return Err(bad("arg contains NUL"))}
 let mut o=String::from("\"");let mut n=0;for c in s.chars(){if c=='\\'{n+=1;continue}if c=='"'{o.extend(std::iter::repeat_n('\\',n*2+1))}else{o.extend(std::iter::repeat_n('\\',n))}n=0;o.push(c)}o.extend(std::iter::repeat_n('\\',n*2));o.push('"');Ok(o)}
pub fn drive(path:&Path,index:u8)->io::Result<String>{if !matches!(index,2|3){return Err(bad("CD slot"))}let s=path.to_str().ok_or_else(||bad("CD path Unicode"))?;if s.contains(['\r','\n','\0']){return Err(bad("CD path controls"))}Ok(format!("file={},if=ide,index={index},media=cdrom,format=raw,readonly=on",s.replace(',',",,")))}
/// Child-only environment policy. The OS directory and trusted package bin
/// remain real; all application writable paths are under one private session.
pub const SESSION_DIRS:&[&str]=&["work","temp","home","roaming","local","drive","drive/ProgramData","cache","config","data","runtime"];
pub fn session_subpath(session:&Path,sub:&str)->io::Result<PathBuf>{
 if !SESSION_DIRS.contains(&sub){return Err(bad("unknown private session directory"))}
 // PathBuf::join("drive/ProgramData") can preserve '/' on Windows.
 // Join one canonical DOS component at a time; the strict guard rejects aliases.
 Ok(sub.split('/').fold(session.to_path_buf(),|p,c|p.join(c)))
}
pub fn session_environment(session:&Path,bin:&Path,system32:&Path)->io::Result<Vec<String>>{
 fn t(p:&Path)->io::Result<&str>{p.to_str().filter(|s|!s.contains(['\0','\r','\n'])).ok_or_else(||bad("session path Unicode or controls"))}
 if !session.is_absolute()||!bin.is_absolute()||!system32.is_absolute(){return Err(bad("session paths must be absolute"))}
 // An inherited PATH or shell environment is never used. Reject delimiters
 // in both entries rather than quietly creating another DLL search directory.
 if t(bin)?.contains(';')||t(system32)?.contains(';'){return Err(bad("unsafe runtime or system search path"))}
 if session.starts_with(bin)||bin.starts_with(session)||session.starts_with(system32)||system32.starts_with(session){return Err(bad("private session and trusted installation must be separate"))}
 let windows=system32.parent().ok_or_else(||bad("Windows directory"))?;
 let value=|name:&str,sub:&str|->io::Result<String>{Ok(format!("{name}={}",t(&session_subpath(session,sub)?)?))};
 let mut env=vec![
   format!("PATH={};{}",t(bin)?,t(system32)?),format!("SystemRoot={}",t(windows)?),format!("WINDIR={}",t(windows)?),
   value("TEMP","temp")?,value("TMP","temp")?,value("HOME","home")?,value("USERPROFILE","home")?,
   value("APPDATA","roaming")?,value("LOCALAPPDATA","local")?,
   // Windows library/registry cache expansion of %SystemDrive% must resolve
   // to PRIVATE scratch, never to the actual OS ProgramData or trusted bin.
   // This intentionally acts as a child-only path prefix, not a real drive.
   value("SystemDrive","drive")?,value("ProgramData","drive/ProgramData")?,value("ALLUSERSPROFILE","drive/ProgramData")?,
   value("XDG_CACHE_HOME","cache")?,value("XDG_CONFIG_HOME","config")?,value("XDG_DATA_HOME","data")?,value("XDG_RUNTIME_DIR","runtime")?
 ];
 env.sort_by_key(|s|s.split_once('=').map(|(k,_)|k.to_ascii_lowercase()).unwrap_or_default());Ok(env)
}
pub fn private_cwd(session:&Path)->PathBuf {session.join("work")}
/// Build closed QEMU argument policy. The Windows caller separately verifies and
/// locks paths in complete pinned media/runtime trees before invoking this.
pub fn desktop_args(runtime:&Path,media:&Path,companion:&Path,ram:u32)->io::Result<Vec<String>> {
 if !(MIN_RAM..=MAX_RAM).contains(&ram)||ram%STEP!=0{return Err(bad("RAM profile"))}
 if media.file_name().and_then(|s|s.to_str())!=Some(ISO)||!COMPANIONS.iter().any(|(name,_,_)|companion.file_name().and_then(|s|s.to_str())==Some(*name)){return Err(bad("fixed image names"))}
 let mut args=fixed_common(runtime,ram)?;
 args.extend(["-drive".into(),drive(media,2)?,"-drive".into(),drive(companion,3)?,"-boot".into(),"d".into(),"-no-reboot".into()]);args.extend(crate::guest_ingress::drive_args());Ok(args)
}
/// Ordinary Desktop TCG now also starts paused, before any guest code,
/// for the same exact actual closed-graph/RAM/no-NIC verification used by
/// the WHPX path. The historical fixed BIOS QA builder remains separate.
pub fn tcg_desktop_paused_args(runtime:&Path,media:&Path,companion:&Path,ram:u32)->io::Result<Vec<String>>{
 let mut a=desktop_args(runtime,media,companion,ram)?;
 if a.iter().any(|v|v=="-S"){return Err(bad("Unexpected baseline paused flag"))}
 a.push("-S".into());Ok(a)
}
/// Explicit WHPX selection. Existing desktop_args remains the baseline
/// TCG argument recipe; the native Desktop chooses one paused plan.
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum DesktopAccel{Tcg,WhpxCandidate}
impl DesktopAccel{pub fn label(self)->&'static str{match self{Self::Tcg=>"TCG",Self::WhpxCandidate=>"WHPX"}}}
#[cfg(feature="debian-whpx-qa")]
pub fn whpx_desktop_candidate_args(runtime:&Path,media:&Path,companion:&Path,ram:u32)->io::Result<Vec<String>>{
 let mut a=desktop_args(runtime,media,companion,ram)?;
 let accel=a.iter().position(|v|v=="-accel").ok_or_else(||bad("Missing baseline accelerator"))?+1;
 let cpu=a.iter().position(|v|v=="-cpu").ok_or_else(||bad("Missing baseline CPU"))?+1;
 if a.get(accel).map(String::as_str)!=Some("tcg,thread=multi")||a.get(cpu).map(String::as_str)!=Some("max")||a.iter().filter(|v|v.as_str()=="-accel").count()!=1{return Err(bad("Unexpected baseline desktop arguments"))}
 a[accel]="whpx".into();a[cpu]="host".into();a.push("-S".into());Ok(a)
}
/// Observe only the exact closed desktop media roles. Linux real paused
/// optical-QMP fixture independently confirmed these shapes. Strict mismatch
/// fails closed on Windows; this is not a claim WHPX/Linux is verified.
pub fn readonly_desktop_optical_roles(blocks:&Value,nodes:&Value,media:(&str,u64),companion:(&str,u64))->bool{
 crate::desktop_optical_gate::closed_graph(blocks,nodes,crate::desktop_optical_gate::Graph{media,companion,inbound:None})
}
pub fn whpx_accelerator_active(v:&Value)->bool{
 crate::desktop_optical_gate::accelerator_active(v,DesktopAccel::WhpxCandidate)
}
pub fn whpx_paused_desktop_gate(accels:&Value,status:&Value,memory:&Value,network:&Value,blocks:&Value,nodes:&Value,ram:u32,media:(&str,u64),companion:(&str,u64))->bool{
 (MIN_RAM..=MAX_RAM).contains(&ram)&&ram%STEP==0&&whpx_accelerator_active(accels)&&
 status.get("running").and_then(Value::as_bool)==Some(false)&&matches!(status.get("status").and_then(Value::as_str),Some("prelaunch"|"paused"))&&
 memory.get("base-memory").and_then(Value::as_u64)==Some(u64::from(ram)*1048576)&&memory.get("plugged-memory").and_then(Value::as_u64)==Some(0)&&
 network.as_array().is_some_and(|a|a.is_empty())&&readonly_desktop_optical_roles(blocks,nodes,media,companion)
}
fn fixed_common(runtime:&Path,ram:u32)->io::Result<Vec<String>> {
 fn text(p:PathBuf)->io::Result<String>{p.into_os_string().into_string().map_err(|_|bad("local path Unicode"))}
 let mut args=vec![text(runtime.join(RUNTIME_EXE))?];
 args.extend(["-no-user-config","-nodefaults","-machine","pc","-accel","tcg,thread=multi","-cpu","max","-smp","2","-m"].map(str::to_owned));args.push(format!("{ram}M"));
 args.extend(["-nic","none","-serial","none","-parallel","none","-monitor","none","-qmp","stdio","-display","none","-device","piix3-usb-uhci,id=usb","-device","usb-tablet,bus=usb.0","-device"].map(str::to_owned));
 args.push(format!("VGA,romfile={}",text(runtime.join(VIDEO_BIOS))?.replace(',',",,")));
 args.push("-bios".into());args.push(text(runtime.join(BIOS))?);args.push("-L".into());args.push(text(runtime.join(RUNTIME_DIR))?);Ok(args)
}
#[cfg(feature="desktop-qa")]
pub fn fixed_qa_args(runtime:&Path,media:&Path,ram:u32)->io::Result<Vec<String>>{
 if !(MIN_RAM..=MAX_RAM).contains(&ram)||ram%STEP!=0||media.file_name().and_then(|v|v.to_str())!=Some(QA_IMAGE){return Err(bad("fixed QA profile"))}
 let s=media.to_str().ok_or_else(||bad("QA image Unicode"))?;if s.contains(['\r','\n','\0']){return Err(bad("QA path"))}
 let mut args=fixed_common(runtime,ram)?;args.extend(["-drive".into(),format!("file={},if=floppy,index=0,format=raw,readonly=on",s.replace(',',",,")),"-boot".into(),"a".into(),"-no-reboot".into()]);Ok(args)
}
#[cfg(test)]
mod tests {
 use super::*;use std::io::Cursor;
 #[test]fn ram_bounds(){assert_eq!(Memory{total_mib:16384,available_mib:12000}.cap(),8192);let m=Memory{total_mib:8192,available_mib:6000};assert_eq!(m.choices(),[2048,2304,2560,2816,3072]);assert!(!m.permits(4096));assert!(!m.permits(2049));assert_eq!(m.default(8192),Some(3072));assert_eq!(Memory{total_mib:4096,available_mib:4096}.default(2304),None);}
 #[test]fn settings(){for bad in [r#"{"schema":2,"ram_mib":2304}"#,r#"{"schema":1,"ram_mib":2148}"#,r#"{"schema":1,"ram_mib":8193}"#,r#"{"schema":1,"ram_mib":2304,"extra":true}"#]{assert!(RamPreference::parse(bad.as_bytes()).is_none())}assert_eq!(RamPreference::parse(br#"{"schema":1,"ram_mib":3072}"#).unwrap().ram_mib,3072)}
 #[test]fn paths(){for p in ["ucrt64/../qemu.exe","ucrt64/","usr/bin/qemu","ucrt64/bin/CON.txt","ucrt64/bin/a:b","ucrt64/bin/a..","ucrt64/bin/a b","ucrt64/bin/..","ucrt64\\bin\\x"]{assert!(!safe_relative(p),"{p}")}assert!(safe_relative(RUNTIME_EXE))}
 #[test]fn pointer_button_contains_position_and_one_edge(){let val=Command::PointerButton{x:12000,y:23000,button:MouseButton::Left,down:true}.value(8,Path::new("frame")).unwrap();let e=val["arguments"]["events"].as_array().unwrap();assert_eq!(e.len(),3);assert_eq!(e[0]["data"]["value"],12000);assert_eq!(e[1]["data"]["value"],23000);assert_eq!(e[2]["data"]["button"],"left");assert_eq!(e[2]["data"]["down"],true);assert_eq!(val["execute"],"input-send-event");}
 #[test]fn commands(){assert!(Command::Key{code:"loadvm",down:true}.value(1,Path::new("a")).is_err());assert_eq!(Command::Status.value(9,Path::new("a")).unwrap()["execute"],"query-status");assert_eq!(Command::Memory.value(1,Path::new("a")).unwrap()["execute"],"query-memory-size-summary");assert_eq!(Command::Pointer{x:65535,y:0}.value(1,Path::new("a")).unwrap()["arguments"]["events"][0]["data"]["value"],32767);assert_eq!(Command::Power.value(7,Path::new("a")).unwrap()["execute"],"system_powerdown")}
 #[test]fn lines(){assert_eq!(line(&mut Cursor::new(b"{\"id\":1,\"return\":{}}\n")).unwrap()["id"],1);assert!(line(&mut Cursor::new(vec![b'a';MAX_MSG+4])).is_err());assert!(line(&mut Cursor::new(b"{}")).is_err())}
 #[test]fn frame_bounds(){assert_eq!(ppm(Cursor::new(b"P6\n1 1\n255\nabc")).unwrap().rgb,b"abc");for input in [b"P6\n9000 2\n255\nabc".as_slice(),b"P5\n1 1\n255\nabc",b"P6\n1 1\n255\nabcd",b"P6\n1 1\n255\nab",b"P6\n0 1\n255\n"]{assert!(ppm(Cursor::new(input)).is_err())}}
 #[test]fn quote_cd(){assert_eq!(quote_arg("x y").unwrap(),"\"x y\"");assert_eq!(quote_arg("C:\\x\\").unwrap(),"\"C:\\x\\\\\"");assert_eq!(drive(Path::new(r"C:\a,b\iso"),2).unwrap(),r"file=C:\a,,b\iso,if=ide,index=2,media=cdrom,format=raw,readonly=on");}
 #[test]fn manifest_requires_complete_identity(){
  let build=|files:Vec<&str>|serde_json::json!({"schema":1,"product":"qemu-msys2-ucrt64-11.2.0-1","files":files.into_iter().map(|p|json!({"path":p,"size":1,"sha256":"a".repeat(64)})).collect::<Vec<_>>()}).to_string();
  let base=vec![RUNTIME_EXE,BIOS,VIDEO_BIOS,"ucrt64/bin/lib.dll"];
  assert!(RuntimeManifest::parse(&build(base.clone())).is_ok());
  for bad in [vec![RUNTIME_EXE,BIOS,VIDEO_BIOS],vec![RUNTIME_EXE,BIOS,"ucrt64/bin/lib.dll"],vec![RUNTIME_EXE,BIOS,VIDEO_BIOS,"ucrt64/bin/lib.dll","ucrt64/bin/LIB.dll"],vec![RUNTIME_EXE,BIOS,VIDEO_BIOS,"ucrt64/bin/../bad.dll"]] {assert!(RuntimeManifest::parse(&build(bad)).is_err());}
  if let Some(p)=RUNTIME{assert_eq!(format!("{:x}",Sha256::digest(p.as_bytes())),"c216e03f2bd20edd51afc631101f09e7f053a3dba855d69f9a7e692ac474e170");let m=RuntimeManifest::parse(p).unwrap();assert_eq!(m.files.len(),361);assert_eq!(m.files.iter().map(|f|f.size).sum::<u64>(),540450871);}
 }
 #[test]fn guest_shutdown_requires_actual_literal_guest_witness(){
  use serde_json::json;
  assert_eq!(event(&json!({"event":"SHUTDOWN","data":{"reason":"guest-shutdown","guest":true}})),Some(Event::GuestShutdown));
  for data in [json!({"reason":"guest-shutdown"}),json!({"reason":"guest-shutdown","guest":false}),json!({"reason":"guest-shutdown","guest":"true"}),json!({"reason":"host-qmp-quit","guest":true}),json!({"guest":true})]{assert_eq!(event(&json!({"event":"SHUTDOWN","data":data})),Some(Event::ShuttingDown))}
  assert_eq!(event(&json!({"event":"SHUTDOWN","data":{"reason":"host-qmp-quit","guest":false}})),Some(Event::HostStop));
 }
 #[test]fn events_do_not_expose_guest_payloads(){assert_eq!(event(&json!({"event":"SHUTDOWN","data":{"reason":"host-qmp-quit","unknown":"anything"}})),Some(Event::HostStop));assert_eq!(event(&json!({"event":"UNKNOWN","data":{"reason":"guest-shutdown"}})),None);let v=Command::Wheel{up:true}.value(3,Path::new("x")).unwrap();assert_eq!(v["arguments"]["events"][0]["data"]["button"],"wheel-up");assert_eq!(v["arguments"]["events"][1]["data"]["down"],false)}
 #[test]fn memory_changed(){let a=Memory{total_mib:10000,available_mib:8000};let b=Memory{total_mib:10000,available_mib:6000};assert!(a.permits(4096));assert!(!b.permits(4096));}
 #[test]fn closed_desktop_plan(){
 let root=Path::new("trusted");let media=Path::new(ISO);let companion=Path::new(COMPANIONS[0].0);
 let a=desktop_args(root,media,companion,2304).unwrap();
 for flag in ["-nic","-serial","-parallel","-monitor","-display"]{assert_eq!(a[a.iter().position(|s|s==flag).unwrap()+1],"none")}
 assert_eq!(a[a.iter().position(|s|s=="-qmp").unwrap()+1],"stdio");
 for flag in ["-netdev","-virtfs","-fsdev","-spice","-vnc","-kernel","-incoming","-device-add"]{assert!(!a.iter().any(|s|s==flag))}
 assert_eq!(a.iter().filter(|s|s.contains("media=cdrom,format=raw,readonly=on")).count(),2);
 assert!(desktop_args(root,Path::new("other.iso"),companion,2304).is_err());
 assert!(desktop_args(root,media,Path::new("arbitrary.iso"),2304).is_err());
 assert!(desktop_args(root,media,companion,2000).is_err());
 }
 #[test]fn ordinary_tcg_desktop_starts_paused_without_other_changes(){
  let root=Path::new("trusted");let media=Path::new(ISO);let kit=Path::new(COMPANIONS[0].0);
  let base=desktop_args(root,media,kit,2304).unwrap();
  let paused=tcg_desktop_paused_args(root,media,kit,2304).unwrap();
  assert_eq!(&paused[..base.len()],&base);
  assert_eq!(paused.iter().filter(|v|v.as_str()=="-S").count(),1);
  assert_eq!(paused.last().unwrap(),"-S");
 }
 #[test]fn whpx_candidate_changes_only_accelerator_cpu_and_paused_start(){
  // Structural design proof only; Debian WHPX has not booted on Windows.
  let baseline=desktop_args(Path::new("trusted"),Path::new(ISO),Path::new(COMPANIONS[0].0),2304).unwrap();
  let mut proposed=baseline.clone();
  let accel=proposed.iter().position(|v|v=="-accel").unwrap()+1;let cpu=proposed.iter().position(|v|v=="-cpu").unwrap()+1;
  assert_eq!(baseline[accel],"tcg,thread=multi");assert_eq!(baseline[cpu],"max");
  proposed[accel]="whpx".into();proposed[cpu]="host".into();proposed.push("-S".into());
  assert_eq!(proposed.iter().filter(|a|a.as_str()=="-accel").count(),1);
  assert!(proposed.windows(2).any(|v|v==["-nic","none"]));assert!(!proposed.iter().any(|v|v.contains("hostfwd")||v.contains("guestfwd")||v=="-virtfs"||v=="-netdev"));
  // Every media, device, runtime path and other flag is strictly identical.
  for (n,v) in baseline.iter().enumerate(){if n!=accel&&n!=cpu{assert_eq!(v,&proposed[n])}}
  assert_eq!(proposed.last().unwrap(),"-S");
 }
 // Private native-evidence fixture is not distributed in the public preview.
 #[cfg(any())]
 #[test]fn actual_paused_linux_shape_accepts_only_expected_readonly_roles(){
  let shape:Value=serde_json::from_str(include_str!("../whpx-qa/debian-whpx-paused-linux-optical-shape.json")).unwrap();
  let blocks=&shape["query_block"];let nodes=&shape["named_nodes"];let b=blocks.as_array().unwrap();
  let a=(b[0]["inserted"]["file"].as_str().unwrap(),65536);let c=(b[1]["inserted"]["file"].as_str().unwrap(),32768);
  assert!(readonly_desktop_optical_roles(blocks,nodes,a,c));
  // Only the optical observations were real under paused Linux TCG;
  // this synthetic WHPX accelerator and RAM fixture checks the policy.
  let accel=json!({"enabled":"whpx","present":["whpx","tcg"]});let status=json!({"running":false,"status":"prelaunch"});let ram=json!({"base-memory":2304u64*1048576,"plugged-memory":0});let no_nic=json!([]);
  let gate=|acc:&Value,st:&Value,m:&Value,nic:&Value,bl:&Value,no:&Value|whpx_paused_desktop_gate(acc,st,m,nic,bl,no,2304,a,c);
  assert!(gate(&accel,&status,&ram,&no_nic,blocks,nodes));
  assert!(!gate(&json!({"enabled":"tcg","present":["whpx","tcg"]}),&status,&ram,&no_nic,blocks,nodes));
  assert!(!gate(&json!({"enabled":"whpx","present":["tcg"]}),&status,&ram,&no_nic,blocks,nodes));
  assert!(!gate(&accel,&json!({"running":true,"status":"running"}),&ram,&no_nic,blocks,nodes));
  assert!(!gate(&accel,&status,&json!({"base-memory":2304u64*1048576,"plugged-memory":1}),&no_nic,blocks,nodes));
  assert!(!gate(&accel,&status,&ram,&json!([{"name":"nic"}]),blocks,nodes));
  let mut bl=blocks.clone();bl[0]["inserted"]["ro"]=false.into();assert!(!gate(&accel,&status,&ram,&no_nic,&bl,nodes));
  let mut bl=blocks.clone();bl[2]["inserted"]=json!({});assert!(!gate(&accel,&status,&ram,&no_nic,&bl,nodes));
  let mut no=nodes.clone();no[0]["file"]="different.iso".into();assert!(!gate(&accel,&status,&ram,&no_nic,blocks,&no));
  let mut no=nodes.clone();let extra=no[0].clone();no.as_array_mut().unwrap().push(extra);assert!(!gate(&accel,&status,&ram,&no_nic,blocks,&no));
 }
 #[cfg(feature="debian-whpx-qa")]
 #[test]fn actual_candidate_builder_preserves_all_roles(){
  let baseline=desktop_args(Path::new("trusted"),Path::new(ISO),Path::new(COMPANIONS[0].0),2304).unwrap();
  let args=whpx_desktop_candidate_args(Path::new("trusted"),Path::new(ISO),Path::new(COMPANIONS[0].0),2304).unwrap();
  let accel=baseline.iter().position(|v|v=="-accel").unwrap()+1;let cpu=baseline.iter().position(|v|v=="-cpu").unwrap()+1;
  assert_eq!(args[accel],"whpx");assert_eq!(args[cpu],"host");assert_eq!(args.last().unwrap(),"-S");
  for (i,arg) in baseline.iter().enumerate(){if i!=accel&&i!=cpu{assert_eq!(&args[i],arg)}}
  assert_eq!(args.len(),baseline.len()+1);
 }
 #[cfg(feature="desktop-qa")]
 #[test]fn only_fixed_qa_name(){let a=fixed_qa_args(Path::new("trusted"),Path::new(QA_IMAGE),2304).unwrap();assert!(a.iter().any(|v|v.contains("if=floppy,index=0,format=raw,readonly=on")));assert!(fixed_qa_args(Path::new("trusted"),Path::new("other.img"),2304).is_err());}
 #[test]fn session_environment_does_not_write_runtime(){
 let root=if cfg!(windows){PathBuf::from(r"C:\")}else{PathBuf::from("/")};
 let session=root.join("scratch").join("private-session");let bin=root.join("trusted").join("runtime").join("ucrt64").join("bin");let sys=root.join("windows").join("System32");
 let (session,bin,sys)=(session.as_path(),bin.as_path(),sys.as_path());
 let env=session_environment(session,bin,sys).unwrap();let entries:std::collections::BTreeMap<_,_>=env.iter().map(|v|v.split_once('=').unwrap()).collect();
 assert_eq!(private_cwd(session),session.join("work"));
 assert_eq!(entries["PATH"],format!("{};{}",bin.display(),sys.display()));
 assert_eq!(entries["SystemRoot"],sys.parent().unwrap().to_str().unwrap());assert_eq!(entries["WINDIR"],sys.parent().unwrap().to_str().unwrap());
 for key in ["TEMP","TMP","USERPROFILE","HOME","APPDATA","LOCALAPPDATA","SystemDrive","ProgramData","ALLUSERSPROFILE","XDG_CACHE_HOME","XDG_CONFIG_HOME","XDG_DATA_HOME","XDG_RUNTIME_DIR"]{assert!(Path::new(entries[key]).starts_with(session),"{key}");assert!(!Path::new(entries[key]).starts_with(bin),"{key}");}
 assert_eq!(Path::new(entries["SystemDrive"]).join("ProgramData"),Path::new(entries["ProgramData"]));
 assert!(session_environment(bin,bin,sys).is_err());assert!(session_environment(&bin.join("session"),bin,sys).is_err());
 assert!(session_environment(session,&root.join("trusted").join("bin;unknown"),sys).is_err());assert!(session_environment(Path::new("relative"),bin,sys).is_err());
 assert!(SESSION_DIRS.contains(&"work")&&SESSION_DIRS.contains(&"drive/ProgramData"));
 assert_eq!(session_subpath(session,"drive/ProgramData").unwrap(),session.join("drive").join("ProgramData"));
 assert!(session_subpath(session,"drive/../outside").is_err());
 if cfg!(windows){assert!(!session_subpath(session,"drive/ProgramData").unwrap().to_string_lossy().contains('/'));assert!(!entries["ProgramData"].contains('/'));}
 }
 #[test]fn sha(){assert!(verify_sha256(Cursor::new(b"abc"),3,"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad").is_ok());assert!(verify_sha256(Cursor::new(b"abc"),2,"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad").is_err())}
}
