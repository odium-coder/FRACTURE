//! Fixed benign Debian Live media provisioning. No arbitrary URL or execution path.
use sha2::{Digest,Sha512};
use std::{io::{Read,Write},time::Duration};
use crate::{locale::Lang,desktop::{self,Readiness}};

pub const HOST:&str="gemmei.ftp.acc.umu.se";
pub const REQUEST:&str="/debian-cd/current-live/amd64/iso-hybrid/debian-live-13.8.0-amd64-xfce.iso";
pub const TOTAL:u64=desktop::ISO_SIZE;
pub const REQUIRED_FREE:u64=TOTAL+256*1024*1024;
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Fault{Cancelled,SourceGone,Network,Response,Integrity,Disk,Local,Existing,Locked,Cleanup,CheckCancelled,CheckTimeout}
impl Fault{
 /// Keep the caption and actual action route tied to the same policy. A
 /// missing pinned release or uncertain local file first needs a new check,
 /// not another blind network attempt or any replacement/deletion.
 pub const fn retry_download(self)->bool{matches!(self,Self::Network|Self::Response|Self::Integrity|Self::Disk|Self::Cancelled)}
 pub fn heading(self,l:Lang)->&'static str{match self{
  Self::CheckCancelled=>l.t("Проверка отменена","Check cancelled"),
  Self::CheckTimeout=>l.t("Проверка не завершилась","Check did not finish"),
  Self::Cancelled=>l.t("Загрузка отменена","Download cancelled"),
  Self::SourceGone=>l.t("Образ недоступен","Image unavailable"),
  Self::Network=>l.t("Ошибка соединения","Connection failed"),
  Self::Response|Self::Integrity=>l.t("Образ не принят","Image rejected"),
  Self::Disk=>l.t("Недостаточно места / запись","Space or write problem"),
  Self::Local=>l.t("Папка не подтверждена","Directory not verified"),
  Self::Existing=>l.t("Образ не подтверждён","Existing image unverified"),
  Self::Locked=>l.t("Файл занят","File unavailable"),
  Self::Cleanup=>l.t("Временный файл остался","Temporary file retained"),
 }}
 pub fn subtitle(self,l:Lang)->&'static str{match self{
  Self::CheckCancelled|Self::CheckTimeout=>l.t("Сохранённые файлы не изменены · запуск заблокирован","Saved files unchanged · launch blocked"),
  Self::Existing|Self::Locked|Self::Cleanup|Self::Local=>l.t("Существующие данные не заменяются","Existing data will not be overwritten"),
  _=>l.t("Новый образ не подтверждён · запуск заблокирован","New image not verified · launch blocked"),
 }}
 pub fn text(self,l:Lang)->&'static str{match self{
 Self::CheckCancelled=>l.t("Проверка отменена. Нажмите «Проверить снова», когда будете готовы.","Check cancelled. Choose Check again when ready."),
 Self::CheckTimeout=>l.t("Не получен результат в срок. Проверьте доступность диска и повторите проверку.","No result within the time limit. Check the drive and try again."),
 Self::Cancelled=>l.t("Перенос остановлен. Если нужен образ, повторите загрузку.","Transfer stopped. Retry the download if you still need the image."),
 Self::SourceGone=>l.t("Закреплённый выпуск Debian недоступен на официальном зеркале. Проверьте обновления FRACTURE или повторите проверку позже.","The pinned Debian release is unavailable on its official mirror. Check FRACTURE updates or check again later."),
 Self::Network=>l.t("Нет связи или истекло время ожидания. Проверьте интернет и повторите загрузку.","Connection failed or timed out. Check your internet connection and retry."),
 Self::Response=>l.t("Сервер вернул неподходящий ответ. Повторите позже; непроверенные зеркала не используются.","Unexpected server response. Retry later; unverified mirrors are not used."),
 Self::Integrity=>l.t("Размер или SHA-512 не совпали. Повторите загрузку официального образа.","The size or SHA-512 did not match. Retry the official image download."),
 Self::Disk=>l.t("Недостаточно места или ошибка записи. Для загрузки нужно не менее 3,85 ГБ и дополнительное свободное место (256 МиБ).","Insufficient free space or write failure. Download needs at least 3.85 GB plus 256 MiB of free space."),
 Self::Local=>l.t("Не удалось подтвердить обычную локальную папку Systems. Проверьте доступ к ней и повторите проверку.","Could not validate the ordinary local Systems directory. Check access and try again."),
 Self::Existing=>l.t("Файл уже существует, но не подтверждён. Ничего не заменено. Повторите проверку; не используйте неподтверждённый ISO.","An existing file was not verified. Nothing was overwritten. Check again; do not use unverified media."),
 Self::Locked=>l.t("Файл занят или остался .partial. Закройте другую загрузку, если она идёт, затем проверьте снова. Ничего не заменено.","The file is busy or a .partial remains. Close another download if running, then check again. Nothing was overwritten."),
 Self::Cleanup=>l.t("Удаление временного .partial не подтверждено. Не запускайте его; проверьте папку и повторите проверку.","Temporary .partial cleanup was not confirmed. Do not launch it; check the folder and try again."),
 }}
}
/// Explain what remains after the actual ISO was confirmed. A ready result
/// is a local preflight observation, not a running desktop or safety verdict.
pub fn readiness_detail(r:Readiness,l:Lang)->&'static str{match r{
 Readiness::Ready=>l.t("Компоненты подтверждены. Запуск только по вашему действию; проверка будет повторена.","Components verified. Launch only by your action; verification will be repeated."),
 Readiness::RuntimeUnavailable=>l.t("ISO проверен. Не подтверждён комплект QEMU: нужны все оригинальные файлы без изменений.","ISO verified. Exact QEMU package not confirmed; prepare all original files."),
 Readiness::MediaUnavailable=>l.t("ISO проверен. Проверьте локальный CD оформления FRACTURE Desktop и доступ к образу.","ISO verified. Check the local FRACTURE Desktop companion CD and image access."),
 Readiness::RamUnavailable=>l.t("ISO проверен. Свободная RAM не подтверждена: закройте лишние приложения и проверьте снова.","ISO verified. Available RAM unconfirmed or insufficient; close unused apps and check again."),
}}

#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Local{Missing,Image(Readiness),Failed(Fault)}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct Progress{pub bytes:u64,pub elapsed_ms:u64}
impl Progress{
 pub fn new(bytes:u64,elapsed:Duration)->Self{Self{bytes:bytes.min(TOTAL),elapsed_ms:elapsed.as_millis().min(u64::MAX as u128)as u64}}
 pub fn eta(self)->Option<u64>{if self.bytes==0||self.elapsed_ms<1000||self.bytes>=TOTAL{return None}let s=((TOTAL-self.bytes)as u128*self.elapsed_ms as u128).div_ceil(self.bytes as u128*1000);Some(s.min(999*3600)as u64)}
 pub fn labels(self,l:Lang)->(String,String){
  let amount=format!("{:.3} / {:.3} {} · {:.0}%",self.bytes as f64/1e9,TOTAL as f64/1e9,l.t("ГБ","GB"),(self.bytes*100/TOTAL)as f64);
  let time=if self.bytes>=TOTAL {l.t("Передача завершена", "Transfer finished").into()} else {match self.eta(){Some(t)if t>=3600=>format!("{} {} {} {} {}",l.t("Около","About"),t.div_ceil(60)/60,l.t("ч","h"),t.div_ceil(60)%60,l.t("мин","min")),Some(t)if t>=60=>format!("{} {} {}",l.t("Около","About"),t.div_ceil(60),l.t("мин","min")),Some(t)=>format!("{} {} {}",l.t("Около","About"),t,l.t("сек","sec")),None=>l.t("Оцениваем время…","Estimating time…").into()}};
  (amount,time)
 }
}
/// Strict whole-object response contract. No redirects, partial-body response,
/// compression, duplicate lengths, or chunked-transfer ambiguity.
pub fn response(status:u32,headers:&str,size:u64)->Result<(),Fault>{
 if status==404||status==410{return Err(Fault::SourceGone)}
 if status!=200||headers.len()>32768{return Err(Fault::Response)}
 let mut length=None;let mut encoding=false;
 for line in headers.lines().skip(1){
  if line.is_empty(){continue}
  let (name,v)=line.split_once(':').ok_or(Fault::Response)?;let value=v.trim();
  if name.eq_ignore_ascii_case("content-length"){
   if length.is_some()||value.is_empty()||!value.bytes().all(|b|b.is_ascii_digit()){return Err(Fault::Response)}length=Some(value.parse::<u64>().map_err(|_|Fault::Response)?);
  }else if name.eq_ignore_ascii_case("content-encoding"){if encoding||!value.eq_ignore_ascii_case("identity"){return Err(Fault::Response)}encoding=true;}
  else if name.eq_ignore_ascii_case("content-range")||name.eq_ignore_ascii_case("transfer-encoding"){return Err(Fault::Response)}
 }
 if length!=Some(size){return Err(Fault::Response)}Ok(())
}
/// Shared streaming policy, with size/hash supplied from the immutable caller
/// (production caller uses desktop::ISO_SIZE and desktop::ISO_SHA512).
pub fn stream(mut input:impl Read,mut output:impl Write,size:u64,pin:&str,mut cancelled:impl FnMut()->bool,mut notify:impl FnMut(u64))->Result<(),Fault>{
 let mut count=0;let mut buf=vec![0;1024*1024];let mut hash=Sha512::new();
 loop{
  if cancelled(){return Err(Fault::Cancelled)}
  let limit=((size-count).saturating_add(1)).min(buf.len()as u64)as usize;
  let n=input.read(&mut buf[..limit]).map_err(|_|Fault::Network)?;
  if cancelled(){return Err(Fault::Cancelled)}
  if n==0{break}
  if n as u64>size-count{return Err(Fault::Integrity)}
  output.write_all(&buf[..n]).map_err(|_|Fault::Disk)?;
  count+=n as u64;hash.update(&buf[..n]);notify(count);
 }
 if count!=size||format!("{:x}",hash.finalize())!=pin{return Err(Fault::Integrity)}
 output.flush().map_err(|_|Fault::Disk)?;if cancelled(){return Err(Fault::Cancelled)}Ok(())
}
/// Center panel dimensions in logical 96 DPI units, matching actual Win32 layout.
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct Layout{pub x:i32,pub width:i32,pub y:i32,pub button:(i32,i32,i32,i32)}
impl Layout{pub fn new(left:i32,right:i32,h:i32)->Self{let width=(right-left-16).clamp(1,460);let x=left+(right-left-width)/2;let y=(48+(h-48-220)/2).max(54);let bw=width.min(244);Self{x,width,y,button:(x+(width-bw)/2,y+158,bw,40)}}}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn fixtures_bounded(){let d=b"trusted benign fixture";let p=format!("{:x}",Sha512::digest(d));for (body,pin,expect) in [(d.as_slice(),p.as_str(),Ok(())),(d.as_slice(),"bad",Err(Fault::Integrity)),(&d[..3],p.as_str(),Err(Fault::Integrity)),(b"trusted benign fixture plus bytes",p.as_str(),Err(Fault::Integrity))]{let mut out=vec![];let mut progress=0;assert_eq!(stream(body,&mut out,d.len()as u64,pin,||false,|n|{assert!(n>=progress);progress=n}),expect);assert!(out.len()<=d.len())}assert_eq!(stream(d.as_slice(),Vec::new(),d.len()as u64,&p,||true,|_|panic!()),Err(Fault::Cancelled));}
 #[test]fn reject_response(){let s=TOTAL;let h=format!("HTTP/1.1 200 OK\r\nContent-Length: {s}\r\n");assert!(response(200,&h,s).is_ok());for bad in [format!("{h}Content-Length: {s}\r\n"),format!("{h}Content-Encoding: gzip\r\n"),format!("{h}Content-Range: bytes 0-1/2\r\n"),format!("{h}Transfer-Encoding: chunked\r\n"),"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n".into()]{assert!(response(200,&bad,s).is_err())}assert_eq!(response(404,&h,s),Err(Fault::SourceGone));assert_eq!(response(302,&h,s),Err(Fault::Response));assert_eq!(response(206,&h,s),Err(Fault::Response));}
 #[test]fn fault_actions_and_readiness_have_distinct_truthful_bilingual_statuses(){
    let faults=[Fault::Cancelled,Fault::SourceGone,Fault::Network,Fault::Response,Fault::Integrity,Fault::Disk,Fault::Local,Fault::Existing,Fault::Locked,Fault::Cleanup,Fault::CheckCancelled,Fault::CheckTimeout];
    for l in [Lang::Ru,Lang::En]{
      for (i,f) in faults.into_iter().enumerate(){
       assert!(!f.heading(l).is_empty()&&!f.subtitle(l).is_empty()&&!f.text(l).is_empty());
       assert_eq!(f.retry_download(),matches!(i,0|2|3|4|5));
      }
      assert!(Fault::SourceGone.text(l).contains("FRACTURE"));
      assert!(!Fault::Network.subtitle(l).contains(l.t("Существующие","Existing data")));
      assert!(Fault::CheckCancelled.subtitle(l).contains(l.t("не изменены","unchanged")));
      assert!(Fault::Existing.subtitle(l).contains(l.t("не заменяются","not be overwritten")));
      for r in [Readiness::RuntimeUnavailable,Readiness::MediaUnavailable,Readiness::RamUnavailable]{assert!(readiness_detail(r,l).contains(l.t("ISO проверен","ISO verified")));}
      assert!(readiness_detail(Readiness::Ready,l).contains(l.t("проверка будет повторена","verification will be repeated")));
    }
 }
 #[test]fn progress_and_geometry(){assert_eq!(Progress::new(0,Duration::ZERO).eta(),None);let p=Progress::new(TOTAL/2,Duration::from_secs(120));assert_eq!(p.eta(),Some(120));assert!(Progress::new(TOTAL,Duration::from_secs(1)).labels(Lang::Ru).0.contains("3.847 / 3.847"));for(w,h,l)in[(584,396,160),(640,460,176),(900,600,222),(1200,780,258),(1920,1080,258)]{let a=Layout::new(l,w-14,h);assert!(a.x>=l&&a.x+a.width<=w-14&&a.y>=48&&a.button.1+a.button.3<h);}}
}
