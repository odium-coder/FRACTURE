//! Canonical release format and pinned independent Ed25519 verification.
//! Shared with the stable Setup/uninstaller; no filesystem or network code.
//! A GitHub checksum is NOT a signing authority.
use ed25519_dalek::{Signature,VerifyingKey};
use sha2::{Digest,Sha256};
use std::{fmt,io::{self,Read,Write}};
pub const PUBLIC_KEY:[u8;32]=[0x29,0x7e,0x62,0x2d,0x05,0x3e,0x76,0xf3,0x07,0x13,0x4d,0x43,0x4a,0x64,0x71,0x12,0x3c,0xea,0x5e,0x26,0x1a,0x7f,0x8f,0xfa,0x0e,0xb9,0x5e,0x37,0xd6,0xb3,0x41,0xa4];
pub const MAX_MANIFEST:usize=1024;
pub const MAX_APP:u64=128*1024*1024;
pub const CURRENT_RECORD:&str="update-current-v1.bin";
pub const MARKER:&str="managed-install-v1.json";
pub const STABLE_LEAF:&str="FRACTURE-managed-v1";
pub const STABLE_KEY:&str=r"Software\Microsoft\Windows\CurrentVersion\Uninstall\OdiumFRACTURE-managed-v1";
pub const LOCK_CONTENT:&[u8]=b"FRACTURE managed operation lock v1\n";
pub const STAGE_DIR:&str=".fracture-update-v1";
pub const STAGE_JOURNAL:&str="journal.json";
#[derive(Clone,Copy,Debug,Eq,PartialEq,Ord,PartialOrd)]
pub struct ReleaseVersion(pub [u16;4]);
impl ReleaseVersion{
 pub fn parse(s:&str)->Option<Self>{
  let mut v=[0;4];let mut n=0;
  for x in s.split('.') {
   if n==4||x.is_empty()||x.len()>5||(x.len()>1&&x.starts_with('0'))||!x.bytes().all(|b|b.is_ascii_digit()){return None}
   v[n]=x.parse().ok()?;n+=1
  }(n==4).then_some(Self(v))
 }
}
impl fmt::Display for ReleaseVersion{fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{write!(f,"{}.{}.{}.{}",self.0[0],self.0[1],self.0[2],self.0[3])}}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Reject{Malformed,Signature,Version,Payload,Io}
impl fmt::Display for Reject{fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{write!(f,"Signed update: {:?}",self)}}
impl std::error::Error for Reject{}
fn decimal(s:&str)->Option<u64>{if s.is_empty()||s.len()>10||s.starts_with('0')||!s.bytes().all(|b|b.is_ascii_digit()){None}else{s.parse().ok()}}
pub fn valid_digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
pub fn hash_reader(mut source:impl Read,expected_size:u64,expected:&str,mut output:impl Write)->Result<(),Reject>{
 if expected_size==0||expected_size>MAX_APP||!valid_digest(expected){return Err(Reject::Payload)}
 let mut count=0;let mut hash=Sha256::new();let mut buf=vec![0;65536];
 loop{
  let cap=(expected_size-count+1).min(buf.len()as u64)as usize;
  let n=source.read(&mut buf[..cap]).map_err(|_|Reject::Io)?;
  if n==0{break}
  if n>cap||n as u64>expected_size-count{return Err(Reject::Payload)}
  hash.update(&buf[..n]);output.write_all(&buf[..n]).map_err(|_|Reject::Io)?;count+=n as u64;
 }
 if count!=expected_size||format!("{:x}",hash.finalize())!=expected{return Err(Reject::Payload)}
 output.flush().map_err(|_|Reject::Io)
}
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct SignedRelease {version:ReleaseVersion,asset:String,size:u64,sha256:String,manifest:Vec<u8>,signature:[u8;64]}
impl SignedRelease {
 pub fn from_manifest(manifest:&[u8],signature:&[u8])->Result<Self,Reject>{Self::from_key(manifest,signature,&PUBLIC_KEY)}
 fn from_key(manifest:&[u8],signature:&[u8],key:&[u8;32])->Result<Self,Reject>{
  if manifest.is_empty()||manifest.len()>MAX_MANIFEST||!manifest.is_ascii(){return Err(Reject::Malformed)}
  let signature:[u8;64]=signature.try_into().map_err(|_|Reject::Malformed)?;
  let text=std::str::from_utf8(manifest).map_err(|_|Reject::Malformed)?;
  let mut lines=text.split_terminator('\n');
  if !text.ends_with('\n')||lines.next()!=Some("FRACTURE-UPDATE-V1"){return Err(Reject::Malformed)}
  let version=ReleaseVersion::parse(lines.next().and_then(|v|v.strip_prefix("version=")).ok_or(Reject::Malformed)?).ok_or(Reject::Malformed)?;
  let asset=lines.next().and_then(|v|v.strip_prefix("asset=")).ok_or(Reject::Malformed)?;
  if asset!=format!("FRACTURE-v{version}-App-x64.exe"){return Err(Reject::Malformed)}
  let size=decimal(lines.next().and_then(|v|v.strip_prefix("size=")).ok_or(Reject::Malformed)?).filter(|v|*v<=MAX_APP).ok_or(Reject::Malformed)?;
  let sha256=lines.next().and_then(|v|v.strip_prefix("sha256=")).filter(|v|valid_digest(v)).ok_or(Reject::Malformed)?;
  if lines.next().is_some(){return Err(Reject::Malformed)}
  VerifyingKey::from_bytes(key).map_err(|_|Reject::Signature)?.verify_strict(manifest,&Signature::from_bytes(&signature)).map_err(|_|Reject::Signature)?;
  Ok(Self{version,asset:asset.to_owned(),size,sha256:sha256.to_owned(),manifest:manifest.to_vec(),signature})
 }
 pub fn version(&self)->ReleaseVersion{self.version}
 pub fn version_text(&self)->String{self.version.to_string()}
 pub fn asset(&self)->&str{&self.asset}
 pub fn size(&self)->u64{self.size}
 pub fn sha256(&self)->&str{&self.sha256}
 pub fn require_newer(&self,local:ReleaseVersion,floor:ReleaseVersion)->Result<(),Reject>{
  if self.version<=local.max(floor){Err(Reject::Version)}else{Ok(())}
 }
 pub fn verify_payload(&self,input:impl Read)->Result<(),Reject>{hash_reader(input,self.size,&self.sha256,io::sink())}
 pub fn copy_payload(&self,input:impl Read,output:impl Write)->Result<(),Reject>{hash_reader(input,self.size,&self.sha256,output)}
 pub fn envelope(&self)->Vec<u8>{
  let mut b=Vec::with_capacity(4+self.manifest.len()+64);
  b.extend_from_slice(&(self.manifest.len()as u32).to_le_bytes());b.extend_from_slice(&self.manifest);b.extend_from_slice(&self.signature);b
 }
 pub fn from_envelope(b:&[u8])->Result<Self,Reject>{Self::envelope_key(b,&PUBLIC_KEY)}
 fn envelope_key(b:&[u8],key:&[u8;32])->Result<Self,Reject>{
  if b.len()<4+1+64||b.len()>4+MAX_MANIFEST+64{return Err(Reject::Malformed)}
  let len=u32::from_le_bytes(b[..4].try_into().unwrap())as usize;
  if len==0||len>MAX_MANIFEST||b.len()!=4+len+64{return Err(Reject::Malformed)}
  Self::from_key(&b[4..4+len],&b[4+len..],key)
 }
}
#[derive(serde::Deserialize,Debug)]
#[serde(deny_unknown_fields)]
pub struct ManagedMarker {pub schema:u8,pub product:String,pub initial_version:String,pub initial_sha256:String,pub initial_size:u64}
impl ManagedMarker {
 pub fn parse(b:&[u8])->Result<Self,Reject>{
  if b.len()>4096{return Err(Reject::Malformed)}
  let m:Self=serde_json::from_slice(b).map_err(|_|Reject::Malformed)?;
  if m.schema!=1||m.product!="FRACTURE-managed-v1"||ReleaseVersion::parse(&m.initial_version).is_none()||!valid_digest(&m.initial_sha256)||m.initial_size==0||m.initial_size>MAX_APP{return Err(Reject::Malformed)}
  Ok(m)
 }
 pub fn verify_initial(&self,r:impl Read)->Result<(),Reject>{hash_reader(r,self.initial_size,&self.initial_sha256,io::sink())}
}
/// Pure transaction decisions: never choose destructive cleanup without both
/// authenticated health and durable installed signed evidence.
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Recovery {AbortBeforeSwap,Rollback,ResumeCommit,KeepNew,StopAndPreserve}
pub fn recovery(main_old:bool,main_new:bool,backup_old:bool,healthy:bool,record_new:bool)->Recovery{
 if main_old&&main_new{return Recovery::StopAndPreserve}
 if main_old&&!backup_old&&!record_new{return Recovery::AbortBeforeSwap}
 if main_new&&backup_old&&healthy&&record_new{return Recovery::KeepNew}
 if main_new&&backup_old&&healthy{return Recovery::ResumeCommit}
 if main_new&&backup_old&&!healthy{return Recovery::Rollback}
 Recovery::StopAndPreserve
}

#[cfg(test)]
mod tests{
 use super::*;use ed25519_dalek::{SigningKey,Signer};
 const DATA:&[u8]=b"benign signed fixture";
 // This public test key is NEVER accepted by any production verification path.
 fn fixture(version:&str,body:&[u8])->(Vec<u8>,[u8;64],[u8;32]){
  let key=SigningKey::from_bytes(&[7;32]);
  let m=format!("FRACTURE-UPDATE-V1\nversion={version}\nasset=FRACTURE-v{version}-App-x64.exe\nsize={}\nsha256={:x}\n",body.len(),Sha256::digest(body)).into_bytes();
  let sig=key.sign(&m).to_bytes();(m,sig,key.verifying_key().to_bytes())
 }
 #[test]fn real_ed25519_test_key_signature_and_payload(){
  let(m,s,k)=fixture("0.6.5.3",DATA);assert!(SignedRelease::from_manifest(&m,&s).is_err());let r=SignedRelease::from_key(&m,&s,&k).unwrap();assert!(r.verify_payload(DATA).is_ok());
  let v=ReleaseVersion::parse("0.6.5.2").unwrap();assert!(r.require_newer(v,v).is_ok());assert!(r.require_newer(v,r.version()).is_err());
  assert!(r.verify_payload(b"bad".as_slice()).is_err());assert!(r.verify_payload(&DATA[..DATA.len()-1]).is_err());
  assert!(r.verify_payload([DATA,b"x"].concat().as_slice()).is_err());
  let b=r.envelope();assert_eq!(SignedRelease::envelope_key(&b,&k).unwrap(),r);let mut b=b;b.push(0);assert!(SignedRelease::envelope_key(&b,&k).is_err());
 }
 #[test]fn reject_modified_manifest_signature_version_traversal(){
  let(m,s,k)=fixture("0.6.5.3",DATA);
  for change in ["0.6.5.4","0.6.5.2","00.6.5.3","0.6.5.3/../../evil","0.6.5.3\r"]{
   let bad=String::from_utf8(m.clone()).unwrap().replace("0.6.5.3",change);
   assert!(SignedRelease::from_key(bad.as_bytes(),&s,&k).is_err());
  }
  let mut s=s;s[0]^=1;assert_eq!(SignedRelease::from_key(&m,&s,&k),Err(Reject::Signature));
  assert!(SignedRelease::from_key(&m,&s[..63],&k).is_err());
 }
 #[test]fn decisions_fail_closed_and_keep_old_until_commit(){
  use Recovery::*;
  assert_eq!(recovery(true,false,false,false,false),AbortBeforeSwap);
  assert_eq!(recovery(false,true,true,false,false),Rollback);
  assert_eq!(recovery(false,true,true,false,true),Rollback);
  assert_eq!(recovery(false,true,true,true,false),ResumeCommit);
  assert_eq!(recovery(false,true,true,true,true),KeepNew);
  assert_eq!(recovery(false,true,false,true,true),StopAndPreserve);
  assert_eq!(recovery(false,false,true,true,true),StopAndPreserve);
 }
}
