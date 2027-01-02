//! Common closed live-desktop optical graph policy. Uses the complete
//! strict three-attachment/four-or-six-node validator previously proven
//! by actual native fixed WHPX QA. No private QA command/fixture routes.
use crate::{desktop as d,guest_ingress as i};
use serde_json::Value;
use std::{collections::BTreeSet,path::Path};

#[derive(Clone,Copy,Debug)]
pub struct Graph<'a>{pub media:(&'a str,u64),pub companion:(&'a str,u64),pub inbound:Option<(&'a str,u64)>}
fn string<'a>(v:&'a Value,k:&str)->Option<&'a str>{v.get(k).and_then(Value::as_str)}
fn number(v:&Value,k:&str)->Option<u64>{v.get(k).and_then(Value::as_u64)}
fn yes(v:&Value,k:&str)->bool{v.get(k).and_then(Value::as_bool)==Some(true)}
fn no_backing(v:&Value,keys:&[&str])->bool{keys.iter().all(|k|v.get(*k).is_none_or(Value::is_null))}
fn exact_node(n:&Value,driver:&str,path:&str,size:u64)->bool{
 string(n,"drv")==Some(driver)&&yes(n,"ro")&&yes(n,"active")&&
 number(n,"backing_file_depth")==Some(0)&&string(n,"file")==Some(path)&&no_backing(n,&["backing_file","backing-filename","full-backing-filename","backing-image"])&&
 n.get("image").is_some_and(|im|string(im,"filename")==Some(path)&&string(im,"format")==Some(driver)&&number(im,"virtual-size")==Some(size)&&no_backing(im,&["backing_file","backing-filename","full-backing-filename","backing-image"]))&&
 string(n,"node-name").is_some_and(|s|!s.is_empty()&&s.len()<=128)
}
/// Every actual QMP BlockBackend has exactly the expected optical role; the
/// complete named-node set is exactly one active readonly raw/file pair
/// per fixed input. No arbitrary or duplicated node/path/attachment.
pub fn closed_graph(blocks:&Value,nodes:&Value,g:Graph<'_>)->bool{
 let roles=[("ide1-cd0",Some(g.media)),("ide1-cd1",Some(g.companion)),(i::DRIVE,g.inbound)];
 let mut paths=BTreeSet::new();for (_,p) in roles.iter(){if let Some((s,n))=p{if s.is_empty()||*n==0||!paths.insert(*s){return false}}}
 let Some(b)=blocks.as_array()else{return false};let Some(n)=nodes.as_array()else{return false};
 if b.len()!=3||n.len()!=2*paths.len(){return false}
 let mut node_ids=BTreeSet::new();let mut qdevs=BTreeSet::new();
 if n.iter().any(|x|string(x,"node-name").is_none_or(|s|!node_ids.insert(s))){return false}
 for (role,expected) in roles {
  let mut matches=b.iter().filter(|v|string(v,"device")==Some(role));let Some(entry)=matches.next()else{return false};
  if matches.next().is_some()||!yes(entry,"removable")||entry.get("tray_open").and_then(Value::as_bool)!=Some(false)||string(entry,"qdev").is_none_or(|s|s.is_empty()||s.len()>256||!qdevs.insert(s)){return false}
  if role==i::DRIVE&&!string(entry,"qdev").is_some_and(|s|s==i::DEVICE||s==format!("/machine/peripheral/{}",i::DEVICE)){return false}
  if let Some((path,size))=expected {
   let Some(ins)=entry.get("inserted")else{return false};
   if !exact_node(ins,"raw",path,size){return false}
   for driver in ["raw","file"]{
    let mut exact=n.iter().filter(|x|exact_node(x,driver,path,size));
    let Some(x)=exact.next()else{return false};
    if exact.next().is_some()||driver=="raw"&&string(x,"node-name")!=string(ins,"node-name"){return false}
   }
  }else if entry.get("inserted").is_some(){return false}
 }
 true
}

#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum State { Paused, Running }
pub fn owns_ordinary_session(session:&Path)->bool{
 session.is_absolute()&&session.file_name().and_then(|n|n.to_str()).and_then(|n|n.strip_prefix("fracture-known-desktop-")).is_some_and(|id|(6..=32).contains(&id.len())&&id.bytes().all(|b|b.is_ascii_alphanumeric()))
}
/// Ordinary generated media only. Selected original user paths are never
/// deletion candidates. Fixed official package uses its reviewed size/SHA;
/// ordinary data-CD uses the exact prepared proof from a pinned file handle.
pub fn owned_media_shape(session:&Path,path:&Path,size:u64,sha:&str)->bool{
 if !owns_ordinary_session(session)||sha.len()!=64||!sha.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return false}
 if path==session.join(i::MEDIUM){(65536..=i::streaming::LIMIT+65536).contains(&size)&&size%2048==0}
 else if path==session.join(crate::debian_package_broker::PACKAGE_MEDIA_FILENAME){crate::debian_offline_package::reviewed_medium_pin().is_some_and(|(n,h)|size==n&&sha==h)}
 else{false}
}
/// Explicit teardown authorization for the ordinary host-owned scratch.
 /// A confirmed process exit alone does not authorize recursive cleanup.
pub fn teardown_authorized(exited:bool,runtime:bool,original_media:bool,owned_cd_absent:bool,retained:bool)->bool{
 exited&&runtime&&original_media&&owned_cd_absent&&!retained
}
/// The guarded Windows opener accepts only exact canonical DOS paths,
/// with ASCII-only case differences. Never accept a source within the
/// current disposable scratch namespace, even if case differs.
pub fn original_source_outside_session(session:&Path,source:&Path)->bool{
 match (session.to_str(),source.to_str()){
  (Some(dir),Some(p)) if session.is_absolute()&&source.is_absolute()=>{
   let dir=dir.to_ascii_lowercase();let p=p.to_ascii_lowercase();
   p!=dir&&!p.starts_with(&format!("{dir}{}",std::path::MAIN_SEPARATOR))
  },_=>false
 }
}
pub fn accelerator_active(accels:&Value,expected:d::DesktopAccel)->bool{
 let name=match expected{d::DesktopAccel::Tcg=>"tcg",d::DesktopAccel::WhpxCandidate=>"whpx"};
 string(accels,"enabled")==Some(name)&&accels.get("present").and_then(Value::as_array).is_some_and(|a|a.len()<=16&&a.iter().all(Value::is_string)&&a.iter().filter(|v|v.as_str()==Some(name)).count()==1)
}
fn exact_run_state(v:&Value,expected:State)->bool{
 match expected{
  State::Paused=>v.get("running").and_then(Value::as_bool)==Some(false)&&matches!(string(v,"status"),Some("prelaunch"|"paused")),
  State::Running=>yes(v,"running")&&string(v,"status")==Some("running"),
 }
}
/// Both actual enabled accelerator variants (no silent fallback), RAM,
/// no hotplug/NIC, complete actual block roles, refreshed status, and
/// exact owned-process/no-shutdown observation are mandatory.
pub fn desktop_snapshot(accels:&Value,status:&Value,final_status:&Value,memory:&Value,net:&Value,blocks:&Value,nodes:&Value,expected:State,ram:u32,accel:d::DesktopAccel,graph:Graph<'_>,owned_alive:bool,no_shutdown:bool)->bool{
 (d::MIN_RAM..=d::MAX_RAM).contains(&ram)&&ram%d::STEP==0&&accelerator_active(accels,accel)&&
 exact_run_state(status,expected)&&exact_run_state(final_status,expected)&&number(memory,"base-memory")==Some(u64::from(ram)*1048576)&&number(memory,"plugged-memory")==Some(0)&&
 net.as_array().is_some_and(Vec::is_empty)&&closed_graph(blocks,nodes,graph)&&owned_alive&&no_shutdown
}
#[cfg(test)]
mod tests{
 use super::*;use serde_json::json;
 // Private native-evidence fixture is not distributed in the public preview.
 #[cfg(any())]
 #[test]fn both_explicit_accelerators_require_full_actual_graph_and_fresh_state(){
  // Actual paused inert Linux QMP shape, synthetic selected accelerator
  // witnesses. Native WHPX proved these roles independently; no current GUI
  // boot is claimed by this pure test.
  let f:Value=serde_json::from_str(include_str!("../whpx-qa/debian-large-ingress-paused-linux-shape.json")).unwrap();
  let empty=Graph{media:("/fixture/media.iso",65536),companion:("/fixture/companion.iso",32768),inbound:None};
  let inserted=Graph{inbound:Some(("/fixture/fracture-inbound.iso",98304)),..empty};let ram=2304;
  let mem=json!({"base-memory":u64::from(ram)*1048576,"plugged-memory":0});let nic=json!([]);let paused=json!({"running":false,"status":"prelaunch"});let running=json!({"running":true,"status":"running"});
  for (acc,name) in [(d::DesktopAccel::Tcg,"tcg"),(d::DesktopAccel::WhpxCandidate,"whpx")]{
   let good=json!({"present":["whpx","tcg"],"enabled":name});
   assert!(desktop_snapshot(&good,&paused,&paused,&mem,&nic,&f["query_block"],&f["named_nodes"],State::Paused,ram,acc,empty,true,true));
   assert!(desktop_snapshot(&good,&running,&running,&mem,&nic,&f["post_query_block"],&f["post_named_nodes"],State::Running,ram,acc,inserted,true,true));
   let gate=|a:&Value,st:&Value,last:&Value,m:&Value,n:&Value,b:&Value,no:&Value,alive:bool,nostop:bool|desktop_snapshot(a,st,last,m,n,b,no,State::Running,ram,acc,inserted,alive,nostop);
   let other=json!({"present":["tcg","whpx"],"enabled":if name=="tcg"{"whpx"}else{"tcg"}});
   let b=&f["post_query_block"];let n=&f["post_named_nodes"];
   assert!(!gate(&other,&running,&running,&mem,&nic,b,n,true,true));
   assert!(!gate(&good,&running,&paused,&mem,&nic,b,n,true,true));
   assert!(!gate(&good,&running,&running,&json!({"base-memory":u64::from(ram)*1048576,"plugged-memory":1}),&nic,b,n,true,true));
   assert!(!gate(&good,&running,&running,&mem,&json!([{}]),b,n,true,true));
   assert!(!gate(&good,&running,&running,&mem,&nic,b,n,false,true));assert!(!gate(&good,&running,&running,&mem,&nic,b,n,true,false));
   let mut wrong=b.clone();wrong[2]["inserted"]["ro"]=false.into();assert!(!gate(&good,&running,&running,&mem,&nic,&wrong,n,true,true));
   let mut wrong=n.clone();wrong[0]["image"]["backing-filename"]="other".into();assert!(!gate(&good,&running,&running,&mem,&nic,b,&wrong,true,true));
   let mut wrong=b.clone();wrong[2]["tray_open"]=true.into();assert!(!gate(&good,&running,&running,&mem,&nic,&wrong,n,true,true));
   let mut wrong=n.clone();wrong[0]["image"]["virtual-size"]=1.into();assert!(!gate(&good,&running,&running,&mem,&nic,b,&wrong,true,true));
  }
 }
 #[test]fn teardown_requires_every_witness_and_original_sources_outside_scratch(){
   assert!(teardown_authorized(true,true,true,true,false));
   for n in 0..5{let mut v=[true,true,true,true,false];v[n]=!v[n];assert!(!teardown_authorized(v[0],v[1],v[2],v[3],v[4]));}
   let root=if cfg!(windows){std::path::PathBuf::from(r"C:\private")}else{std::path::PathBuf::from("/private")};
   let s=root.join("fracture-known-desktop-ab123Z");
   assert!(!original_source_outside_session(&s,&s.join("data.txt")));
   assert!(!original_source_outside_session(&s,&root.join("FRACTURE-KNOWN-DESKTOP-AB123z").join("other").join("file.dat")));
   assert!(!original_source_outside_session(&s,&s));
   assert!(original_source_outside_session(&s,&root.join("original.dat")));
   assert!(original_source_outside_session(&s,&root.join("fracture-known-desktop-ab123Z-extra").join("original.dat")));
   assert!(!original_source_outside_session(&s,Path::new("relative.dat")));
 }
 #[test]fn only_exact_owned_gui_cd_leaves_and_bounded_pin(){
  let root=if cfg!(windows){std::path::PathBuf::from(r"C:\private")}else{std::path::PathBuf::from("/private")};
  let s=root.join("fracture-known-desktop-aB123z");let digest="a".repeat(64);
  assert!(owns_ordinary_session(&s));assert!(!owns_ordinary_session(&root.join("fracture-known-desktop-")));
  assert!(owned_media_shape(&s,&s.join(i::MEDIUM),65536,&digest));assert!(owned_media_shape(&s,&s.join(i::MEDIUM),1073786880,&digest));
  assert!(!owned_media_shape(&s,&root.join(i::MEDIUM),65536,&digest));assert!(!owned_media_shape(&s,&s.join("user-file.dat"),65536,&digest));
  assert!(!owned_media_shape(&s,&s.join(i::MEDIUM),0,&digest));assert!(!owned_media_shape(&s,&s.join(i::MEDIUM),65537,&digest));
  assert!(!owned_media_shape(&s,&s.join(i::MEDIUM),i::streaming::LIMIT+65536+2048,&digest));assert!(!owned_media_shape(&s,&s.join(i::MEDIUM),65536,&"A".repeat(64)));
  let (size,sha)=crate::debian_offline_package::reviewed_medium_pin().unwrap();
  assert!(owned_media_shape(&s,&s.join(crate::debian_package_broker::PACKAGE_MEDIA_FILENAME),size,sha));
  assert!(!owned_media_shape(&s,&s.join(crate::debian_package_broker::PACKAGE_MEDIA_FILENAME),size,&digest));
 }
}
