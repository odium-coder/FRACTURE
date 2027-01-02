//! Bounded sequential writer for read-only ISO9660 data-only ingress.
//! This is not an execution queue. No archive decoding, path export,
//! autorun, writable media, or arbitrary external ISO import.
use super::{SECTOR,ROOT_SECTOR,both16,both32,record,bad,MAX_FILES};
use sha2::{Digest,Sha256};
use std::{io::{self,Read,Write},sync::atomic::{AtomicBool,Ordering},time::Instant};
pub const LIMIT:u64=1024*1024*1024;
pub const RESERVE:u64=2*1024*1024*1024;
pub const CHUNK:usize=1024*1024;
const MANIFEST:&str="MANIFEST.TXT";
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Kind{Text,Data,ImagePng,ImageJpg,Pdf,Csv,Wav,Mp3,Mp4,Zip}
impl Kind {
 pub fn from_extension(ext:&str)->Option<Self>{Some(match ext.to_ascii_lowercase().as_str(){
 "txt"=>Self::Text,"dat"|"bin"=>Self::Data,"png"=>Self::ImagePng,"jpg"|"jpeg"=>Self::ImageJpg,
 "pdf"=>Self::Pdf,"csv"=>Self::Csv,"wav"=>Self::Wav,"mp3"=>Self::Mp3,"mp4"=>Self::Mp4,"zip"=>Self::Zip,_=>return None})}
 fn ext(self)->&'static str{match self{Self::Text=>"TXT",Self::Data=>"DAT",Self::ImagePng=>"PNG",Self::ImageJpg=>"JPG",Self::Pdf=>"PDF",Self::Csv=>"CSV",Self::Wav=>"WAV",Self::Mp3=>"MP3",Self::Mp4=>"MP4",Self::Zip=>"ZIP"}}
}
#[derive(Clone,Copy,Debug)]pub struct FileSpec{pub size:u64,pub kind:Kind}
#[derive(Debug,Clone)]struct Entry{size:u64,name:String,sector:u32}
#[derive(Debug,Clone)]pub struct Plan{entries:Vec<Entry>,payload:u64,manifest_sector:u32,manifest_len:u64,media_bytes:u64}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]pub struct Progress{pub bytes:u64,pub total:u64}
#[derive(Debug,Eq,PartialEq)]pub struct Proof{pub entries:usize,pub payload:u64,pub media_bytes:u64,pub media_sha256:String,pub manifest:String}
fn sectors(n:u64)->u64{n.div_ceil(SECTOR as u64)}
fn manifest(entries:&[Entry],digests:&[String])->String{
 let mut m="FRACTURE_INBOUND 1\nNAME\tBYTES\tSHA256\n".to_string();
 for (e,d) in entries.iter().zip(digests){m.push_str(&format!("{}\t{}\t{}\n",e.name,e.size,d));}m
}
impl Plan{
 pub fn new(spec:&[FileSpec])->io::Result<Self>{
  if spec.is_empty()||spec.len()>MAX_FILES{return Err(bad("Select 1–8 known-benign data files"))}
  let mut payload=0u64;let mut sector=(ROOT_SECTOR+1)as u64;let mut entries=Vec::with_capacity(spec.len());
  for (n,f) in spec.iter().enumerate(){
    if f.size==0{return Err(bad("Empty ingress file"))}
    payload=payload.checked_add(f.size).filter(|v|*v<=LIMIT).ok_or_else(||bad("Combined 1 GiB ingress limit"))?;
    entries.push(Entry{size:f.size,name:format!("FILE{:04}.{}",n+1,f.kind.ext()),sector:u32::try_from(sector).map_err(|_|bad("ISO sector bound"))?});
    sector+=sectors(f.size);
  }
  let manifest_len=manifest(&entries,&vec!["0".repeat(64);entries.len()]).len()as u64;
  let manifest_sector=u32::try_from(sector).map_err(|_|bad("ISO sector bound"))?;
  let media_bytes=(sector+sectors(manifest_len)).max(32)*SECTOR as u64;
  Ok(Self{entries,payload,manifest_sector,manifest_len,media_bytes})
 }
 pub fn media_bytes(&self)->u64{self.media_bytes}
 pub fn payload(&self)->u64{self.payload}
 pub fn names(&self)->impl Iterator<Item=&str>{self.entries.iter().map(|e|e.name.as_str())}
 pub fn space_ok(&self,free:u64)->bool{free>=self.media_bytes.saturating_add(RESERVE)}
 fn header(&self)->io::Result<Vec<u8>>{
  let mut out=vec![0u8;(ROOT_SECTOR+1)*SECTOR];let blocks=(self.media_bytes/SECTOR as u64)as u32;
  let p=&mut out[16*SECTOR..17*SECTOR];p[0]=1;p[1..6].copy_from_slice(b"CD001");p[6]=1;
  p[8..72].fill(b' ');p[8..16].copy_from_slice(b"FRACTURE");p[40..56].copy_from_slice(b"FRACTURE_INBOUND");
  both32(&mut p[80..88],blocks);both16(&mut p[120..124],1);both16(&mut p[124..128],1);both16(&mut p[128..132],SECTOR as u16);both32(&mut p[132..140],10);
  p[140..144].copy_from_slice(&18u32.to_le_bytes());p[148..152].copy_from_slice(&19u32.to_be_bytes());
  p[156..190].copy_from_slice(&record(ROOT_SECTOR as u32,SECTOR as u32,true,&[0]));
  p[190..813].fill(b' ');for at in [813,830,847,864]{p[at..at+16].copy_from_slice(b"2027010100000000");}p[881]=1;
  let t=&mut out[17*SECTOR..18*SECTOR];t[0]=255;t[1..6].copy_from_slice(b"CD001");t[6]=1;
  let le=&mut out[18*SECTOR..18*SECTOR+10];le[0]=1;le[2..6].copy_from_slice(&(ROOT_SECTOR as u32).to_le_bytes());le[6..8].copy_from_slice(&1u16.to_le_bytes());
  let be=&mut out[19*SECTOR..19*SECTOR+10];be[0]=1;be[2..6].copy_from_slice(&(ROOT_SECTOR as u32).to_be_bytes());be[6..8].copy_from_slice(&1u16.to_be_bytes());
  let mut root=record(ROOT_SECTOR as u32,SECTOR as u32,true,&[0]);root.extend(record(ROOT_SECTOR as u32,SECTOR as u32,true,&[1]));
  for entry in &self.entries{root.extend(record(entry.sector,entry.size as u32,false,format!("{};1",entry.name).as_bytes()));}
  root.extend(record(self.manifest_sector,self.manifest_len as u32,false,format!("{MANIFEST};1").as_bytes()));
  if root.len()>SECTOR{return Err(bad("ISO directory bounds"))}
  out[ROOT_SECTOR*SECTOR..ROOT_SECTOR*SECTOR+root.len()].copy_from_slice(&root);Ok(out)
 }
 /// Writer must be an exclusively created fresh local file. On any Err the
 /// caller MUST remove only that exact owned partial handle, not publish it.
 /// space() returns real available bytes of destination volume; reserve
 /// is checked continuously. Progress is actual payload bytes, not a timer.
 pub fn write(&self,readers:&mut [&mut dyn Read],out:&mut impl Write,cancel:&AtomicBool,mut space:impl FnMut()->io::Result<u64>,mut progress:impl FnMut(Progress))->io::Result<Proof>{
  let check=|cancel:&AtomicBool|->io::Result<()>{if cancel.load(Ordering::Acquire){Err(io::ErrorKind::Interrupted.into())}else{Ok(())}};
  check(cancel)?;
  if readers.len()!=self.entries.len()||!self.space_ok(space()?){return Err(bad("Ingress space/count preflight"))}
  let mut media_hash=Sha256::new();let mut written=0u64;
  let mut emit=|bytes:&[u8]|->io::Result<()>{out.write_all(bytes)?;media_hash.update(bytes);written+=bytes.len()as u64;Ok(())};
  emit(&self.header()?)?;
  let mut buf=vec![0u8;CHUNK];let zeros=[0u8;SECTOR];let mut done=0u64;let mut digests=Vec::with_capacity(readers.len());
  progress(Progress{bytes:0,total:self.payload});let mut last=Instant::now();
  for (entry,r) in self.entries.iter().zip(readers.iter_mut()){
   let mut remaining=entry.size;let mut h=Sha256::new();
   while remaining>0{
    check(cancel)?;
    if space()?<RESERVE+remaining.min(CHUNK as u64){return Err(bad("Destination free-space reserve reached"))}
    let wanted=remaining.min(CHUNK as u64)as usize;let n=r.read(&mut buf[..wanted])?;
    if n==0{return Err(bad("Ingress source shortened during copy"))}
    check(cancel)?;emit(&buf[..n])?;h.update(&buf[..n]);remaining-=n as u64;done+=n as u64;
    if last.elapsed().as_millis()>=150||remaining==0{progress(Progress{bytes:done,total:self.payload});last=Instant::now()}
   }
   check(cancel)?;
   if r.read(&mut buf[..1])?!=0{return Err(bad("Ingress source grew during copy"))}
   let pad=(sectors(entry.size)*SECTOR as u64-entry.size)as usize;emit(&zeros[..pad])?;
   digests.push(format!("{:x}",h.finalize()));
  }
  let m=manifest(&self.entries,&digests);if m.len()as u64!=self.manifest_len{return Err(bad("Manifest length mismatch"))}
  check(cancel)?;if space()?<RESERVE+SECTOR as u64{return Err(bad("Destination reserve reached"))}
  emit(m.as_bytes())?;let pad=(sectors(self.manifest_len)*SECTOR as u64-self.manifest_len)as usize;emit(&zeros[..pad])?;
  // Minimum ISO count: files smaller than eleven sectors still need pad.
  let current=self.manifest_sector as u64+sectors(self.manifest_len);
  for _ in current..self.media_bytes/SECTOR as u64{check(cancel)?;emit(&zeros)?;}
  check(cancel)?;drop(emit);out.flush()?;check(cancel)?;
  if written!=self.media_bytes||done!=self.payload{return Err(bad("Ingress byte-count mismatch"))}
  Ok(Proof{entries:self.entries.len(),payload:done,media_bytes:written,media_sha256:format!("{:x}",media_hash.finalize()),manifest:m})
 }
}

/// Independent verification of a complete owned medium through its exact
/// guarded handle; bounded memory; cancellation before every read and on EOF.
pub fn verify(mut reader:impl Read,proof:&Proof,cancel:&AtomicBool,mut progress:impl FnMut(Progress))->io::Result<()>{
 if proof.media_bytes==0||proof.media_bytes>LIMIT+65536{return Err(bad("Unexpected inbound medium size"))}
 let mut h=Sha256::new();let mut remaining=proof.media_bytes;let mut buf=vec![0u8;CHUNK];let mut last=Instant::now();
 progress(Progress{bytes:0,total:proof.media_bytes});
 while remaining>0{
  if cancel.load(Ordering::Acquire){return Err(io::ErrorKind::Interrupted.into())}
  let wanted=remaining.min(CHUNK as u64)as usize;let n=reader.read(&mut buf[..wanted])?;
  if n==0{return Err(bad("Truncated inbound medium"))}
  h.update(&buf[..n]);remaining-=n as u64;
  if last.elapsed().as_millis()>=150||remaining==0{progress(Progress{bytes:proof.media_bytes-remaining,total:proof.media_bytes});last=Instant::now()}
 }
 if cancel.load(Ordering::Acquire){return Err(io::ErrorKind::Interrupted.into())}
 if reader.read(&mut buf[..1])?!=0||format!("{:x}",h.finalize())!=proof.media_sha256{return Err(bad("Inbound medium digest/size mismatch"))}
 if cancel.load(Ordering::Acquire){return Err(io::ErrorKind::Interrupted.into())}Ok(())
}

#[cfg(test)]mod tests{
 use super::*;use std::io::Cursor;
 fn spec(size:u64)->FileSpec{FileSpec{size,kind:Kind::Data}}
 fn cancel()->AtomicBool{AtomicBool::new(false)}
 fn plentiful()->io::Result<u64>{Ok(u64::MAX)}
 #[test]fn bounds_names_and_free_space(){
  assert!(Plan::new(&[]).is_err());assert!(Plan::new(&[spec(0)]).is_err());assert!(Plan::new(&[spec(LIMIT+1)]).is_err());
  assert!(Plan::new(&[spec(LIMIT),spec(1)]).is_err());assert!(Plan::new(&[spec(1);9]).is_err());
  let p=Plan::new(&[spec(LIMIT-1),spec(1)]).unwrap();assert_eq!(p.payload(),LIMIT);assert!(p.media_bytes()>LIMIT&&p.media_bytes()<LIMIT+65536);
  assert_eq!(p.names().collect::<Vec<_>>(),["FILE0001.DAT","FILE0002.DAT"]);assert!(!p.space_ok(p.media_bytes()+RESERVE-1));assert!(p.space_ok(p.media_bytes()+RESERVE));
  for x in ["exe","dll","deb","msi","ps1","bat","sh","lnk","../a.txt","txt.exe",""]{assert!(Kind::from_extension(x).is_none())}
  assert_eq!(Kind::from_extension("ZIP"),Some(Kind::Zip));assert_eq!(Kind::from_extension("jpg"),Some(Kind::ImageJpg));
 }
 #[test]fn exact_iso_content_and_manifest(){
  let data=b"Hello from a safe fixture";let p=Plan::new(&[FileSpec{size:data.len()as u64,kind:Kind::Text}]).unwrap();let mut src=Cursor::new(data);let mut iso=vec![];
  let proof=p.write(&mut [&mut src],&mut iso,&cancel(),plentiful,|_|{}).unwrap();
  assert_eq!(proof.media_bytes,iso.len()as u64);assert_eq!(proof.media_sha256,format!("{:x}",Sha256::digest(&iso)));assert_eq!(&iso[..16*SECTOR],&vec![0;16*SECTOR]);assert_eq!(&iso[16*SECTOR+1..16*SECTOR+6],b"CD001");
  assert_eq!(&iso[21*SECTOR..21*SECTOR+data.len()],data);assert!(proof.manifest.contains(&format!("{:x}",Sha256::digest(data))));
  assert_eq!(&iso[22*SECTOR..22*SECTOR+proof.manifest.len()],proof.manifest.as_bytes());assert!(!proof.manifest.contains("/home/"));
  verify(Cursor::new(&iso),&proof,&cancel(),|_|{}).unwrap();
  let mut wrong=iso.clone();wrong[21*SECTOR]^=1;assert!(verify(Cursor::new(wrong),&proof,&cancel(),|_|{}).is_err());
  let c=cancel();assert!(verify(Cursor::new(&iso),&proof,&c,|_|c.store(true,Ordering::Release)).is_err());
 }
 #[test]fn cancels_short_growing_and_low_space_fail(){
  let p=Plan::new(&[spec(3)]).unwrap();
  for data in [b"a".as_slice(),b"abcd"]{
   assert!(p.write(&mut [&mut Cursor::new(data)],&mut vec![],&cancel(),plentiful,|_|{}).is_err());
  }
  let c=cancel();c.store(true,Ordering::Release);let mut out=vec![];
  assert!(p.write(&mut [&mut Cursor::new(b"abc")],&mut out,&c,plentiful,|_|{}).is_err());assert!(out.is_empty());
  let c=cancel();let mut out=vec![];let result=p.write(&mut [&mut Cursor::new(b"abc")],&mut out,&c,plentiful,|pr|{if pr.bytes==0{c.store(true,Ordering::Release)}});
  assert_eq!(result.unwrap_err().kind(),io::ErrorKind::Interrupted);
  let mut n=0;let result=p.write(&mut [&mut Cursor::new(b"abc")],&mut vec![],&cancel(),||{n+=1;Ok(if n==1{u64::MAX}else{RESERVE-1})},|_|{});assert!(result.is_err());
 }
 #[test]fn incomplete_writer_cannot_return_proof(){
  struct Broken{bytes:usize}
  impl Write for Broken{
   fn write(&mut self,b:&[u8])->io::Result<usize>{if self.bytes>0{return Err(io::Error::other("synthetic disk write failure"))}self.bytes+=b.len();Ok(b.len())}
   fn flush(&mut self)->io::Result<()>{Ok(())}
  }
  let p=Plan::new(&[spec(3)]).unwrap();
  assert!(p.write(&mut [&mut Cursor::new(b"abc")],&mut Broken{bytes:0},&cancel(),plentiful,|_|{}).is_err());
 }
 #[test]fn one_gib_sparse_actual_file(){
  // One GiB real sparse clean input, sparse output for CI disk conservation.
  // Normal production writer writes all bytes; hash covers every logical byte.
  use std::{fs::File,io::{Seek,SeekFrom}};
  struct Sparse(File);
  impl Write for Sparse{
   fn write(&mut self,b:&[u8])->io::Result<usize>{assert!(b.len()<=CHUNK,"bounded streaming write");if b.iter().all(|v|*v==0){self.0.seek(SeekFrom::Current(b.len()as i64))?;Ok(b.len())}else{self.0.write(b)}}
   fn flush(&mut self)->io::Result<()>{let n=self.0.stream_position()?;self.0.set_len(n)?;self.0.flush()}
  }
  let mut origin=tempfile::tempfile().unwrap();origin.set_len(LIMIT).unwrap();let mut output=Sparse(tempfile::tempfile().unwrap());
  let p=Plan::new(&[spec(LIMIT)]).unwrap();let mut last=0;let c=cancel();
  let proof=p.write(&mut [&mut origin],&mut output,&c,plentiful,|pr|{assert!(pr.bytes>=last);last=pr.bytes}).unwrap();
  assert_eq!(last,LIMIT);assert_eq!(origin.metadata().unwrap().len(),LIMIT);assert_eq!(output.0.metadata().unwrap().len(),p.media_bytes());
  output.0.seek(SeekFrom::Start(0)).unwrap();let mut digest=Sha256::new();assert_eq!(io::copy(&mut output.0,&mut digest).unwrap(),proof.media_bytes);assert_eq!(format!("{:x}",digest.finalize()),proof.media_sha256);
  output.0.seek(SeekFrom::Start(p.manifest_sector as u64*SECTOR as u64)).unwrap();let mut manifest=vec![0;proof.manifest.len()];output.0.read_exact(&mut manifest).unwrap();assert_eq!(manifest,proof.manifest.as_bytes());
 }
}
