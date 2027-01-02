//! Separate private, fresh offline package profile for exactly one independently
//! reviewed official Debian package. The trusted receipt is source-pinned,
//! never accepted as a mutable user JSON or UI boolean. No network, arbitrary
//! package/URL, automatic installation, or guest filesystem export.
use crate::debian_package_broker as b;
use sha2::{Digest,Sha256};
use std::io::{self,Read};
const RECEIPT: &[u8]=include_bytes!("debian-hello-reviewed-receipt.json");
// Private frozen review of the exact official object. Two independent
// trusted Debian signatures, complete signed index and actual package plus
// deterministic media were checked in authorized offline QA. This receipt
// is not evidence of a native guest install and cannot authorize another package.
const REVIEWED_RECEIPT_SHA:Option<&str>=Some("0022c3c40b08d2d98e1686effac6a63699525864fa7049c3c1d6ac6a6f7fa570");
const REVIEWED_MEDIA_SHA:Option<&str>=Some("ef807907298ee9d1c9648cd29b92721585c288afe5c7275a2a58c28a0f7dcce4");
const REVIEWED_MEDIA_SIZE:Option<usize>=Some(100352);
fn bad(s:&str)->io::Error{io::Error::new(io::ErrorKind::InvalidData,s)}
pub fn available()->bool{
 let Some(pin)=REVIEWED_RECEIPT_SHA else{return false};
 let Some(media_sha)=REVIEWED_MEDIA_SHA else{return false};
 let Some(media_size)=REVIEWED_MEDIA_SIZE else{return false};
 if format!("{:x}",Sha256::digest(RECEIPT))!=pin||media_sha.len()!=64||media_size==0||media_size>b::MEDIA_LIMIT{return false}
 // Source-only receipt is reviewed/pinned before this code can become
 // available. Require actual proof facts as well as its exact digest.
 let Ok(v)=serde_json::from_slice::<serde_json::Value>(RECEIPT)else{return false};
 v["verified"].as_bool()==Some(true)
 &&v["sqv_two_signatures_verified"].as_bool()==Some(true)
 &&v["static_control_metadata_verified"].as_bool()==Some(true)
 &&v["official_host"].as_str()==Some(b::SOURCE_HOST)
 &&v["archive_primary_fingerprint"].as_str()==Some("04B54C3CDCA79751B16BC6B5225629DF75B188BD")
 &&v["stable_primary_fingerprint"].as_str()==Some("41587F7DB8C774BCCF131416762F67A0B2C39DE4")
 &&v["release_metadata"]["origin"].as_str()==Some("Debian")
 &&v["release_metadata"]["suite"].as_str()==Some("stable")
 &&v["release_metadata"]["codename"].as_str()==Some("trixie")
 &&v["exact_package"]["sha256"].as_str()==Some(b::PACKAGE_SHA256)
 &&v["exact_package"]["bytes"].as_u64()==Some(b::PACKAGE_SIZE as u64)
 &&v["package_record"]["Package"].as_str()==Some(b::PACKAGE_NAME)
 &&v["package_record"]["Version"].as_str()==Some(b::PACKAGE_VERSION)
 &&v["package_record"]["Architecture"].as_str()==Some(b::PACKAGE_ARCH)
 &&v["signed_index"]["signed_uncompressed_bytes"].as_u64()==Some(56634892)
 &&v["streaming_uncompressed_verification"]["uncompressed_bytes"].as_u64()==Some(56634892)
 &&v["signed_index"]["signed_uncompressed_sha256"].as_str()==Some("2efd6103f013081f8118f4c9f228739bc97bff2e4e1de496f80458c7e72a24ac")
 &&v["streaming_uncompressed_verification"]["uncompressed_sha256"].as_str()==Some("2efd6103f013081f8118f4c9f228739bc97bff2e4e1de496f80458c7e72a24ac")
}
/// Exact reviewed media identity for the shared GUI-owned optical pin.
/// This does not add a media source, download or install adapter.
pub fn reviewed_medium_pin()->Option<(u64,&'static str)>{
 if !available(){return None}
 Some((REVIEWED_MEDIA_SIZE? as u64,REVIEWED_MEDIA_SHA?))
}
pub struct ReviewedHello{package:b::VerifiedHello}
impl ReviewedHello{
 pub fn from_exact_reader(r:impl Read)->io::Result<Self>{
  if !available(){return Err(bad("Independent signed package provenance unavailable"))}
  Ok(Self{package:b::VerifiedHello::from_official_reader(r)?})
 }
 pub fn into_medium(self,permit:b::MediaPermit)->io::Result<b::TrustedPackageMedium>{
  if !available(){return Err(bad("Independent signed package provenance unavailable"))}
  let media=b::build_trusted_package_media(permit,self.package)?;
  if !media_matches_review(&media){return Err(bad("Fixed reviewed CD digest mismatch"))}Ok(media)
 }
}
pub fn media_matches_review(media:&b::TrustedPackageMedium)->bool{
 available()&&Some(media.bytes().len())==REVIEWED_MEDIA_SIZE&&REVIEWED_MEDIA_SHA.is_some_and(|p|media.sha256()==p)
}
/// Only a dedicated, uniquely named, owned optical image. Does not broaden
/// ordinary guest ingress::insert_arguments or accept arbitrary .iso paths.
pub fn fixed_package_insert_path(path:&std::path::Path,private_session:&std::path::Path)->io::Result<serde_json::Value>{
 if !available(){return Err(bad("Independent signed package provenance unavailable"))}
 if !private_session.is_absolute()||path!=private_session.join(b::PACKAGE_MEDIA_FILENAME){return Err(bad("Expected exact owned fixed package CD path"))}
 let text=path.to_str().filter(|s|!s.contains(['\r','\n','\0'])).ok_or_else(||bad("Package CD path"))?;
 Ok(serde_json::json!({"id":crate::guest_ingress::DEVICE,"filename":text,"format":"raw","force":false,"read-only-mode":"read-only"}))
}
pub fn empty_slot(observed:&serde_json::Value)->bool{
 let Some(nodes)=observed.as_array()else{return false};
 let mut matches=nodes.iter().filter(|v|v.get("device").and_then(|x|x.as_str())==Some(crate::guest_ingress::DRIVE));
 let Some(v)=matches.next()else{return false};
 matches.next().is_none()&&v.get("removable").and_then(|x|x.as_bool())==Some(true)&&v.get("inserted").is_none()
 &&v.get("qdev").and_then(|x|x.as_str()).is_some_and(|s|s==crate::guest_ingress::DEVICE||s==format!("/machine/peripheral/{}",crate::guest_ingress::DEVICE))
}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn empty_unique_only(){
  let good=serde_json::json!([{"device":crate::guest_ingress::DRIVE,"removable":true,"qdev":format!("/machine/peripheral/{}",crate::guest_ingress::DEVICE)}]);
  assert!(empty_slot(&good));assert!(!empty_slot(&serde_json::json!([])));assert!(!empty_slot(&serde_json::json!([good[0],good[0]])));
  let mut bad=good.clone();bad[0]["inserted"]=serde_json::json!({});assert!(!empty_slot(&bad));
  let mut wrong=good.clone();wrong[0]["qdev"]=serde_json::json!("other");assert!(!empty_slot(&wrong));
 }
 #[test]fn reviewed_reader_and_exact_paths_refuse_unreviewed_bytes(){
  assert!(available());
  assert!(ReviewedHello::from_exact_reader(vec![0u8;b::PACKAGE_SIZE].as_slice()).is_err());
  let dir=if cfg!(windows){std::path::PathBuf::from(r"C:\owned")}else{std::path::PathBuf::from("/owned")};
  assert!(fixed_package_insert_path(&dir.join("arbitrary.iso"),&dir).is_err());
  assert!(fixed_package_insert_path(&dir.join(b::PACKAGE_MEDIA_FILENAME),std::path::Path::new("relative")).is_err());
  if available(){let p=fixed_package_insert_path(&dir.join(b::PACKAGE_MEDIA_FILENAME),&dir).unwrap();assert_eq!(p["read-only-mode"],"read-only");assert_eq!(p["id"],crate::guest_ingress::DEVICE);}
 }
 #[test]
 #[ignore="requires separately authorized exact official .deb artifact, not bundled"]
 fn actual_reviewed_receipt_and_media(){
  assert!(available());
  let file=std::fs::File::open(std::env::var_os("FRACTURE_REVIEWED_HELLO_PATH").expect("exact official .deb test artifact")).unwrap();
  let chosen=ReviewedHello::from_exact_reader(file).unwrap();
  let facts=b::Facts{profile:b::Profile::PinnedDebianDesktop,runtime_hashes_verified:true,image_hash_verified:true,stopped_before_fresh_boot:true,disposable_clean_session:true,no_host_shares:true,no_existing_nic:true,no_prior_generic_ingress:true,no_unknown_samples:true,official_repository_chain_verified:available()};
  let mut gate=b::SessionGate::default();let permit=gate.reserve_trusted_media(facts,b::Consent::SeparateExplicitPackageApproval).unwrap();
  assert!(!gate.generic_ingress_allowed());assert!(gate.reserve_generic_ingress().is_err());assert!(!gate.unknown_sample_execution_allowed());
  let media=chosen.into_medium(permit).unwrap();assert!(media_matches_review(&media));assert_eq!(media.bytes().len(),100352);
  assert_eq!(media.sha256(),"ef807907298ee9d1c9648cd29b92721585c288afe5c7275a2a58c28a0f7dcce4");
  println!("Exact reviewed official medium: {} B SHA {}; no native guest/install",media.bytes().len(),media.sha256());
 }

}
