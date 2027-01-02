//! Offline, synthetic-data-only transaction harness. Uses the production
//! orchestration and streaming code with test-only mock file stage; no native
//! WinHTTP, Microsoft URL, actual ISO, guest, or Windows process is exercised.
use super::*;
use std::{fs::{self,File,OpenOptions},io::{Seek,SeekFrom},path::PathBuf,sync::atomic::{AtomicBool,Ordering}};
struct MockStage{_temp:tempfile::TempDir,file:File,partial:PathBuf,final_path:PathBuf,pin:String,published:bool,cleanups:usize,verify_calls:usize,corrupt:bool,race_existing:bool,fail_cleanup:bool,cancel_verify:bool}
impl MockStage{
 fn new(expected:&[u8])->Self{
  let temp=tempfile::tempdir().unwrap();let partial=temp.path().join("fixture.iso.fracture.partial");let final_path=temp.path().join("fixture.iso");let file=OpenOptions::new().read(true).write(true).create_new(true).open(&partial).unwrap();
  Self{_temp:temp,file,partial,final_path,pin:format!("{:x}",Sha256::digest(expected)),published:false,cleanups:0,verify_calls:0,corrupt:false,race_existing:false,fail_cleanup:false,cancel_verify:false}
 }
 fn drive(&mut self,input:&[u8],bytes:u64,pin:&str,cancel:&AtomicBool,budget:impl FnMut(u64)->bool,progress:impl FnMut(TransferPhase,u64))->Result<(),Fault>{run_transaction(input,bytes,pin,self,cancel,budget,progress)}
 fn assert_clean_failure(&self){assert_eq!(self.cleanups,1);assert!(!self.published);assert!(!self.partial.exists());assert!(!self.final_path.exists());}
}
impl TransactionStage for MockStage{
 fn writer(&mut self)->&mut dyn Write{&mut self.file}
 fn verify_and_publish(&mut self,bytes:u64,cancel:&AtomicBool,progress:&mut dyn FnMut(u64))->Result<(),Fault>{
  self.verify_calls+=1;self.file.sync_all().map_err(|_|Fault::Disk)?;
  if self.corrupt{self.file.seek(SeekFrom::Start(0)).unwrap();self.file.write_all(b"X").unwrap();self.file.sync_all().unwrap()}
  if self.cancel_verify{cancel.store(true,Ordering::Release);return Err(Fault::Cancelled)}
  self.file.seek(SeekFrom::Start(0)).map_err(|_|Fault::Integrity)?;
  // Independent test-stage re-read matching the second verification contract.
  let mut h=Sha256::new();let mut buf=[0u8;32768];let mut read=0u64;
  loop{if cancel.load(Ordering::Acquire){return Err(Fault::Cancelled)}let n=self.file.read(&mut buf).map_err(|_|Fault::Integrity)?;if n==0{break}read+=n as u64;h.update(&buf[..n]);progress(read);if read>bytes{return Err(Fault::Integrity)}}
  if cancel.load(Ordering::Acquire){return Err(Fault::Cancelled)}if read!=bytes||format!("{:x}",h.finalize())!=self.pin{return Err(Fault::Integrity)}
  if self.race_existing{fs::write(&self.final_path,b"pre-existing inert fixture").unwrap()}
  // Linux test-only hard link proves atomic non-replacement semantics of this
  // mocked publication; native handle rename is tested separately on Windows.
  fs::hard_link(&self.partial,&self.final_path).map_err(|_|Fault::Existing)?;fs::remove_file(&self.partial).map_err(|_|Fault::Cleanup)?;self.published=true;Ok(())
 }
 fn cleanup_owned(&mut self)->Result<(),Fault>{self.cleanups+=1;if self.fail_cleanup{return Err(Fault::Cleanup)}if !self.published&&self.partial.exists(){fs::remove_file(&self.partial).map_err(|_|Fault::Cleanup)?;}Ok(())}
}
#[test]fn mocked_complete_two_hash_publication_and_real_progress(){
 let b=vec![0x67;2*(1<<20)+17];let n=b.len()as u64;let pin=format!("{:x}",Sha256::digest(&b));let c=AtomicBool::new(false);let mut stage=MockStage::new(&b);let mut states=Vec::new();
 assert_eq!(stage.drive(&b,n,&pin,&c,|_|true,|phase,k|states.push((phase,k))),Ok(()));assert_eq!(stage.cleanups,0);assert_eq!(stage.verify_calls,1);assert!(stage.published&&!stage.partial.exists());assert_eq!(fs::read(&stage.final_path).unwrap(),b);assert_eq!(states[0],(TransferPhase::Transfer,0));assert_eq!(states[3],(TransferPhase::Transfer,n));assert_eq!(states[4],(TransferPhase::Verify,0));assert_eq!(states.last(),Some(&(TransferPhase::Verify,n)));
}
#[test]fn mocked_size_digest_mismatch_cleanup_and_no_verify_on_first_failure(){
 let b=b"synthetic harmless fixture";let n=b.len()as u64;let pin=format!("{:x}",Sha256::digest(b));let c=AtomicBool::new(false);
 for (body,bytes,digest) in [(&b[..n as usize-1],n,pin.as_str()),(&b[..],n-1,pin.as_str()),(&b[..],n,"not-the-pin")]{let mut stage=MockStage::new(b);assert_eq!(stage.drive(body,bytes,digest,&c,|_|true,|_,_|{}),Err(Fault::Integrity));assert_eq!(stage.verify_calls,0);stage.assert_clean_failure()}
 let mut stage=MockStage::new(b);stage.corrupt=true;assert_eq!(stage.drive(b,n,&pin,&c,|_|true,|_,_|{}),Err(Fault::Integrity));assert_eq!(stage.verify_calls,1);stage.assert_clean_failure();
}
#[test]fn mocked_cancel_before_between_and_during_second_verification(){
 let b=vec![0x51;2*(1<<20)];let n=b.len()as u64;let pin=format!("{:x}",Sha256::digest(&b));
 for mode in 0..4{let c=AtomicBool::new(mode==0);let mut stage=MockStage::new(&b);stage.cancel_verify=mode==3;
  let result=stage.drive(&b,n,&pin,&c,|_|true,|phase,bytes|if (mode==1&&phase==TransferPhase::Transfer&&bytes>0)||(mode==2&&phase==TransferPhase::Verify&&bytes==0){c.store(true,Ordering::Release)});
  assert_eq!(result,Err(Fault::Cancelled));stage.assert_clean_failure();assert_eq!(stage.verify_calls,usize::from(mode>=2));}
}
#[test]fn mocked_low_space_before_write_or_before_publication(){let b=b"fixture";let n=b.len()as u64;let pin=format!("{:x}",Sha256::digest(b));let c=AtomicBool::new(false);for early in [true,false]{let mut stage=MockStage::new(b);assert_eq!(stage.drive(b,n,&pin,&c,|remaining|!early&&remaining>0,|_,_|{}),Err(Fault::Disk));assert_eq!(stage.verify_calls,0);stage.assert_clean_failure();}}
#[test]fn mocked_existing_target_race_no_overwrite_and_stale_partial(){let b=b"test fixture";let pin=format!("{:x}",Sha256::digest(b));let c=AtomicBool::new(false);let mut stage=MockStage::new(b);stage.race_existing=true;assert_eq!(stage.drive(b,b.len()as u64,&pin,&c,|_|true,|_,_|{}),Err(Fault::Existing));assert!(!stage.published&&!stage.partial.exists());assert_eq!(stage.cleanups,1);assert_eq!(fs::read(&stage.final_path).unwrap(),b"pre-existing inert fixture");
 let other=stage._temp.path().join("already-there.partial");fs::write(&other,b"stale fixture").unwrap();assert!(OpenOptions::new().write(true).create_new(true).open(&other).is_err());assert_eq!(fs::read(&other).unwrap(),b"stale fixture");}
#[test]fn mocked_cleanup_failure_never_claims_success(){let b=b"fixture";let n=b.len()as u64;let c=AtomicBool::new(false);let mut stage=MockStage::new(b);stage.fail_cleanup=true;assert_eq!(stage.drive(b,n,"bad-pin",&c,|_|true,|_,_|{}),Err(Fault::Cleanup));assert_eq!(stage.cleanups,1);assert!(!stage.published&&!stage.final_path.exists()&&stage.partial.exists());}
#[test]fn mocked_header_denial_never_reaches_stage_factory(){
 let size=5*GIB;let good=format!("HTTP/2 200\r\nContent-Length: {size}\r\nContent-Type: application/octet-stream\r\n");assert_eq!(response(200,&good,None),Ok(size));
 let mut stage_creations=0;let mut mock=|status,h:&str|response(status,h,None).map(|_|{stage_creations+=1;});
 for s in [301,302,307,308,401,403,404,410,429,451,500]{assert!(mock(s,&good).is_err());}assert!(mock(200,&format!("{good}Content-Length: 1\r\n")).is_err());assert!(mock(200,&good.replace("application/octet-stream","text/html")).is_err());assert_eq!(stage_creations,0);
}
#[test]fn ui_controls_never_offer_stale_ticket_or_unpublished_result(){
 let phases=[UiPhase::Idle,UiPhase::Checking,UiPhase::Ready{fresh:false,enough_space:false},UiPhase::Ready{fresh:false,enough_space:true},UiPhase::Ready{fresh:true,enough_space:false},UiPhase::Ready{fresh:true,enough_space:true},UiPhase::Downloading,UiPhase::Saved];
 for phase in phases{for link in [false,true]{for target in [false,true]{for declared in [false,true]{let ui=controls(phase,link,target,declared);assert_eq!(ui.use_iso,phase==UiPhase::Saved);assert_eq!(ui.download,phase==UiPhase::Ready{fresh:true,enough_space:true}&&declared&&target&&!link);assert_eq!(ui.cancel_active,matches!(phase,UiPhase::Checking|UiPhase::Downloading));if ui.cancel_active{assert!(!ui.probe&&!ui.prepare&&!ui.download&&!ui.use_iso)}if ui.probe{assert!(link&&target&&declared&&ui.prepare)}}}}}
 // Actual dialog maps ticket invalidation and abandoned/cancelled transfer to Idle.
 let after_cancel=controls(UiPhase::Idle,false,true,true);assert!(!after_cancel.download&&!after_cancel.use_iso);
 let after_change=controls(UiPhase::Idle,true,true,false);assert!(!after_change.download&&!after_change.use_iso&&!after_change.probe);
}
#[test]fn production_transaction_does_not_accept_small_mock_or_unreviewed_version(){let b=b"fixture";let c=AtomicBool::new(false);let mut s=MockStage::new(b);assert_eq!(execute_iso_transaction(&b[..],b.len()as u64,MediaKey::RetailWin10RuX64,&mut s,&c,|_|true,|_,_|{}),Err(Fault::Response));s.assert_clean_failure();let mut s=MockStage::new(b);assert_eq!(execute_iso_transaction(&b[..],GIB,MediaKey::Retail26H2RuX64,&mut s,&c,|_|true,|_,_|{}),Err(Fault::Unsupported));s.assert_clean_failure();}

#[test]fn progress_snapshot_preserves_phase_and_bytes(){for phase in [VisibleProgress::Transfer,VisibleProgress::Verify]{for bytes in [0,1,GIB,MAX_ISO]{assert_eq!(unpack_progress(pack_progress(phase,bytes)),Some((phase,bytes)));}}assert_eq!(unpack_progress(pack_progress(VisibleProgress::Connecting,0)),Some((VisibleProgress::Connecting,0)));assert!(unpack_progress(pack_progress(VisibleProgress::Connecting,1)).is_none());assert!(unpack_progress(3u64<<62).is_none());assert!(unpack_progress((1u64<<62)|(MAX_ISO+1)).is_none());}
