//! Read-only verification progress. Per job channel, bounded reads, no cached
//! trust or launch authority. The UI may abandon a read-only worker but must
//! retain mutation cancellation/cleanup ownership until its terminal response.
use sha2::{Digest,Sha256,Sha512};
use std::{io::{self,Read},sync::atomic::{AtomicBool,Ordering},time::{Duration,Instant}};
use crate::locale::Lang;

pub const MAX_ELAPSED:Duration=Duration::from_secs(10*60);
pub const MAX_SILENCE:Duration=Duration::from_secs(45);
pub const REPORT_EVERY:Duration=Duration::from_millis(250);
#[derive(Clone,Copy,Debug,Eq,PartialEq,Ord,PartialOrd)]
pub enum Phase{Image,Runtime,Companion,Memory}
impl Phase{
 pub fn title(self,l:Lang)->&'static str{match self{Self::Image=>l.t("Образ Debian · SHA-512","Debian image · SHA-512"),Self::Runtime=>l.t("QEMU · SHA-256","QEMU · SHA-256"),Self::Companion=>l.t("CD оформления · SHA-256","Theme CD · SHA-256"),Self::Memory=>l.t("Проверяем память","Checking memory")}}
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct Progress{pub phase:Phase,pub bytes:u64,pub total:u64,pub elapsed_ms:u64}
impl Progress{
 pub fn new(phase:Phase,bytes:u64,total:u64,elapsed:Duration)->Self{Self{phase,bytes:bytes.min(total),total,elapsed_ms:elapsed.as_millis().min(u64::MAX as u128)as u64}}
 pub fn accepts(self,next:Self)->bool{
   if next.elapsed_ms<self.elapsed_ms||next.bytes>next.total{return false}
   if next.phase==self.phase{return next.total==self.total&&next.bytes>=self.bytes}
   next.phase>self.phase
 }
 pub fn labels(self,l:Lang)->(String,String){
  let amount=if self.total==0{l.t("Собираем сведения…","Gathering evidence…").into()}else{format!("{:.1} / {:.1} MiB · {:.1}%",self.bytes as f64/1048576.,self.total as f64/1048576.,100.*self.bytes as f64/self.total as f64)};
  let seconds=self.elapsed_ms/1000;(amount,format!("{} {:02}:{:02}",l.t("Прошло","Elapsed"),seconds/60,seconds%60))
 }
}
pub struct Check<'a,F>{cancel:&'a AtomicBool,start:Instant,last:Instant,notify_at:Instant,notify:F,buffer:Vec<u8>}
impl<'a,F:FnMut(Progress)> Check<'a,F>{
 pub fn new(cancel:&'a AtomicBool,notify:F)->Self{let start=Instant::now();Self{cancel,start,last:start,notify_at:start,notify,buffer:vec![0;1024*1024]}}
 pub fn ok(&self)->io::Result<()>{let now=Instant::now();if self.cancel.load(Ordering::Acquire){Err(io::Error::new(io::ErrorKind::Interrupted,"Verification cancelled"))}else if now.duration_since(self.start)>=MAX_ELAPSED||now.duration_since(self.last)>=MAX_SILENCE{Err(io::Error::new(io::ErrorKind::TimedOut,"Verification timed out"))}else{Ok(())}}
 pub fn phase(&mut self,phase:Phase,total:u64)->io::Result<()>{self.ok()?;self.publish(phase,0,total,true);Ok(())}
 fn publish(&mut self,phase:Phase,bytes:u64,total:u64,force:bool){let now=Instant::now();self.last=now;if force||now>=self.notify_at{(self.notify)(Progress::new(phase,bytes,total,now.duration_since(self.start)));self.notify_at=now+REPORT_EVERY;}}
 pub fn sha512(&mut self,reader:impl Read,size:u64,pin:&str,phase:Phase)->io::Result<()>{
  self.phase(phase,size)?;self.hash::<Sha512>(reader,size,pin,phase,0,size)
 }
 pub fn sha256(&mut self,reader:impl Read,size:u64,pin:&str,phase:Phase,offset:u64,total:u64)->io::Result<()>{
  self.hash::<Sha256>(reader,size,pin,phase,offset,total)
 }
 fn hash<D:Digest>(&mut self,mut reader:impl Read,size:u64,pin:&str,phase:Phase,offset:u64,total:u64)->io::Result<()> where sha2::digest::Output<D>:std::fmt::LowerHex{
  if offset.checked_add(size).is_none_or(|n|n>total){return Err(io::Error::other("Verification total overflow"))}
  self.ok()?;let mut hash=D::new();let mut read=0u64;
  loop{
   self.ok()?;let max=(size-read).saturating_add(1).min(self.buffer.len()as u64) as usize;
   let n=reader.read(&mut self.buffer[..max])?;self.ok()?;
   if n==0{break}if n as u64>size-read{return Err(io::Error::other("Unexpected verification length"))}
   hash.update(&self.buffer[..n]);read+=n as u64;self.publish(phase,offset+read,total,false);
  }
  if read!=size||format!("{:x}",hash.finalize())!=pin{return Err(io::Error::other("Media digest or length mismatch"))}
  self.ok()?;self.publish(phase,offset+read,total,offset+read==total);Ok(())
 }
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Exit{Cancel,Timeout}
/// Used only for read-only probe/checking-components stages. The caller must
/// drop that job's receiver, revoke readiness and signal cancellation first.
/// Never detach a worker while it owns a download/rename/cleanup transaction.
pub fn abandon(cancelled:bool,elapsed:Duration,silence:Duration)->Option<Exit>{
 if cancelled{Some(Exit::Cancel)}else if elapsed>=MAX_ELAPSED||silence>=MAX_SILENCE{Some(Exit::Timeout)}else{None}
}
#[cfg(test)]mod tests{
 use super::*;use std::io::Cursor;
 #[test]fn real_bytes_digest_and_order(){
  let bytes=b"known harmless fixture";let p=format!("{:x}",Sha512::digest(bytes));
  let cancel=AtomicBool::new(false);let mut events=vec![];
  {let mut c=Check::new(&cancel,|x|events.push(x));c.sha512(Cursor::new(bytes),bytes.len()as u64,&p,Phase::Image).unwrap();c.phase(Phase::Runtime,6).unwrap();c.sha256(Cursor::new(b"abc"),3,&format!("{:x}",Sha256::digest(b"abc")),Phase::Runtime,0,6).unwrap();c.sha256(Cursor::new(b"def"),3,&format!("{:x}",Sha256::digest(b"def")),Phase::Runtime,3,6).unwrap();}
  assert!(events.windows(2).all(|w|w[0].accepts(w[1])));assert_eq!(events.first().unwrap().bytes,0);assert_eq!(events.last().unwrap().bytes,6);
  assert!(!events.last().unwrap().accepts(events[0]));let last=events.last().unwrap();assert!(!last.accepts(Progress{bytes:0,..*last}));assert!(!last.accepts(Progress{total:99,..*last}));
 }
 #[test]fn cancellation_during_read_revokes_result(){
  struct StopDuringRead<'a>(&'a AtomicBool);
  impl Read for StopDuringRead<'_>{fn read(&mut self,b:&mut[u8])->io::Result<usize>{b[..3].copy_from_slice(b"abc");self.0.store(true,Ordering::Release);Ok(3)}}
  let cancel=AtomicBool::new(false);let mut events=vec![];
  let p=format!("{:x}",Sha512::digest(b"abc"));
  let result=Check::new(&cancel,|p|events.push(p)).sha512(StopDuringRead(&cancel),3,&p,Phase::Image);
  assert_eq!(result.unwrap_err().kind(),io::ErrorKind::Interrupted);assert_eq!(events.len(),1);assert_eq!(events[0].bytes,0);
 }
 #[test]fn length_hash_cancel_and_watchdog(){
  let cancel=AtomicBool::new(false);let p=format!("{:x}",Sha512::digest(b"abc"));let mut c=Check::new(&cancel,|_|{});
  for b in [b"ab".as_slice(),b"abcd",b"abd"]{assert!(c.sha512(Cursor::new(b),3,&p,Phase::Image).is_err())}
  cancel.store(true,Ordering::Release);assert_eq!(c.sha512(Cursor::new(b"abc"),3,&p,Phase::Image).unwrap_err().kind(),io::ErrorKind::Interrupted);
  assert_eq!(abandon(false,MAX_ELAPSED,Duration::ZERO),Some(Exit::Timeout));assert_eq!(abandon(false,Duration::ZERO,MAX_SILENCE),Some(Exit::Timeout));assert_eq!(abandon(true,Duration::ZERO,Duration::ZERO),Some(Exit::Cancel));assert_eq!(abandon(false,Duration::ZERO,Duration::ZERO),None);
 }
}
