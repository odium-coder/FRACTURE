//! Read-only ISO stream verification for the user's existing lawful local media.
//! No format parser, download, image mount/copy, activation or VM invocation.
use crate::{windows_guest_plan::{MediaKey,reviewed_reference},windows_guest_resources::{Resources,GIB}};
use sha2::{Digest,Sha256};
use std::io::{self,Read};
pub const MIN_ISO:u64=GIB;
pub const MAX_ISO:u64=20*GIB;
/// Default choices are Windows 10 x64; older Win11 identities remain explicitly selectable.
pub const LANGUAGES:[MediaKey;6]=[MediaKey::RetailWin10RuX64,MediaKey::RetailWin10EnUsX64,MediaKey::RetailWin10EnInternationalX64,MediaKey::Retail26H2RuX64,MediaKey::Retail26H2EnUsX64,MediaKey::Retail26H2EnInternationalX64];
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Error{Size,Read,Changed,Cancelled,Unreviewed,Path}
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct IsoHash{pub size:u64,pub actual_sha256:String,pub expected_sha256:&'static str,pub language:&'static str,pub matches:bool}
fn stream(mut file:impl Read,expected:u64,limit:u64,mut cancelled:impl FnMut()->bool,mut progress:impl FnMut(u64))->Result<String,Error>{
 if expected==0||expected>limit{return Err(Error::Size)}
 let mut h=Sha256::new();let mut n=0u64;let mut buf=vec![0;1<<20];
 loop{
  if cancelled(){return Err(Error::Cancelled)}
  let cap=usize::try_from((expected-n+1).min(buf.len()as u64)).map_err(|_|Error::Size)?;
  let read=match file.read(&mut buf[..cap]){Ok(n)=>n,Err(e)if e.kind()==io::ErrorKind::Interrupted=>continue,Err(_)=>return Err(Error::Read)};
  if read==0{break}
  if read as u64>expected-n{return Err(Error::Changed)}
  h.update(&buf[..read]);n+=read as u64;progress(n);
 }
 if cancelled(){return Err(Error::Cancelled)}
 if n!=expected{return Err(Error::Changed)}
 Ok(format!("{:x}",h.finalize()))
}
pub fn verify(file:impl Read,bytes:u64,media:MediaKey,cancelled:impl FnMut()->bool,progress:impl FnMut(u64))->Result<IsoHash,Error>{
 let reference=reviewed_reference(media).ok_or(Error::Unreviewed)?;
 if !(MIN_ISO..=MAX_ISO).contains(&bytes){return Err(Error::Size)}
 let actual=stream(file,bytes,MAX_ISO,cancelled,progress)?;
 Ok(IsoHash{size:bytes,matches:actual==reference.sha256,actual_sha256:actual,expected_sha256:reference.sha256,language:reference.language})
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct Space{pub free:u64,pub system_free:u64,pub available_ram_mib:u64}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct StoragePreflight{pub required:u64,pub enough_target:bool,pub enough_system:bool,pub enough_ram:bool}
pub fn storage(profile:Resources,size:u64,space:Space)->Option<StoragePreflight>{
 let required=profile.create_minimum(size)?;
 Some(StoragePreflight{required,enough_target:space.free>=required,enough_system:space.system_free>=8*GIB,enough_ram:space.available_ram_mib>=profile.required_free_ram_mib()?})
}
impl StoragePreflight{pub fn passes(self)->bool{self.enough_target&&self.enough_system&&self.enough_ram}}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn stream_true_hash_progress_and_change(){
  let b=b"abc";let mut progress=Vec::new();
  assert_eq!(stream(&b[..],3,5,||false,|n|progress.push(n)).unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");assert_eq!(progress,[3]);
  assert_eq!(stream(&b[..],2,5,||false,|_|{}),Err(Error::Changed));
  assert_eq!(stream(&b[..],4,5,||false,|_|{}),Err(Error::Changed));
  assert_eq!(stream(&b[..],3,2,||false,|_|{}),Err(Error::Size));
  assert_eq!(stream(&b[..],3,5,||true,|_|{}),Err(Error::Cancelled));
 }
 #[test]fn progress_and_midstream_cancel_are_real(){
  use std::cell::Cell;
  let b=vec![0x5a;2*(1<<20)+17];let total=b.len()as u64;let cancelled=Cell::new(false);let mut observed=Vec::new();
  assert_eq!(stream(&b[..],total,total,||cancelled.get(),|n|{observed.push(n);cancelled.set(true)}),Err(Error::Cancelled));
  assert_eq!(observed,vec![1<<20]);
  observed.clear();let full=stream(&b[..],total,total,||false,|n|observed.push(n)).unwrap();
  assert_eq!(observed,vec![1<<20,2<<20,total]);assert_eq!(full,format!("{:x}",Sha256::digest(&b)));
 }
 #[test]fn reviewed_pin_and_size_bound(){
  for k in LANGUAGES{let r=reviewed_reference(k).unwrap();assert_eq!(r.sha256.len(),64);assert_eq!(verify(&b"abc"[..],3,k,||false,|_|{}),Err(Error::Size));}
  assert_eq!(verify(&b"abc"[..],GIB,MediaKey::EnterpriseEvaluationNeedsReview,||false,|_|{}),Err(Error::Unreviewed));
  assert_eq!(verify(&b""[..],GIB,LANGUAGES[0],||false,|_|{}),Err(Error::Changed));
  assert_eq!(verify(&b""[..],20*GIB+1,LANGUAGES[0],||false,|_|{}),Err(Error::Size));
 }
 #[test]fn preflight_checks_both_volumes_and_memory(){
  let p=Resources::default();let s=Space{free:50*GIB,system_free:8*GIB,available_ram_mib:6144};
  assert_eq!(storage(p,6*GIB,s).unwrap().required,50*GIB);assert!(storage(p,6*GIB,s).unwrap().passes());
  for q in [Space{free:s.free-1,..s},Space{system_free:s.system_free-1,..s},Space{available_ram_mib:s.available_ram_mib-1,..s}]{assert!(!storage(p,6*GIB,q).unwrap().passes())}
  assert!(storage(p,0,s).is_none());
 }
}
