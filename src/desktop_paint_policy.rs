//! Portable model for scheduling native viewport presentation.
use std::time::{Duration, Instant};
pub const MAX_SURFACE_PIXELS:u64=32*1024*1024; // maximum 128 MiB at 32bpp, one surface
pub fn surface_supported(w:i32,h:i32)->bool {
 (1..=8192).contains(&w)&&(1..=8192).contains(&h)&&(w as u64)*(h as u64)<=MAX_SURFACE_PIXELS
}
pub fn frame_changed(old_width:u32,old_height:u32,old:&[u32],new_width:u32,new_height:u32,new:&[u32])->bool {
 old_width!=new_width||old_height!=new_height||old!=new
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct Stamp{
 pub width:i32,pub height:i32,pub frame_revision:u64,pub state:u8,pub log_revision:u64,pub status_revision:u64,
 pub ui_flags:u8,pub selected:i32,
}
impl Stamp {
 pub fn build(width:i32,height:i32,frame_revision:u64,state:u8,log_revision:u64,hud:bool,logs:bool,full:bool,selected:i32)->Self{
  let logs=hud&&logs;
  Self{width,height,frame_revision,state,log_revision:if logs{log_revision}else{0},status_revision:0,ui_flags:(hud as u8)|((logs as u8)<<1)|((full as u8)<<2),selected:if hud{selected}else{-1}}
 }
 /// Progress, elapsed time, ingress and other visibly rendered status must
 /// repaint even when the log panel is closed. Hidden log-only changes still
 /// do not invalidate the guest viewport.
 pub fn with_visible_status(mut self,revision:u64)->Self{self.status_revision=revision;self}
}
#[derive(Default)]
pub struct Gate{presented:Option<Stamp>,pending:Option<Stamp>,retry_at:Option<Instant>}
impl Gate {
 pub fn attempt_allowed(&self,now:Instant)->bool{self.retry_at.is_none_or(|t|now>=t)}
 pub fn request(&mut self,stamp:Stamp,now:Instant)->bool{
  if !surface_supported(stamp.width,stamp.height)||!self.attempt_allowed(now)||self.presented==Some(stamp)||self.pending==Some(stamp){return false}
  self.pending=Some(stamp);true
 }
 pub fn presented(&mut self,stamp:Stamp){self.presented=Some(stamp);self.pending=None;self.retry_at=None;}
 pub fn failed(&mut self,now:Instant){self.presented=None;self.pending=None;self.retry_at=Some(now+Duration::from_millis(1000));}
 pub fn reexposed(&mut self){self.presented=None;self.pending=None;}
}
#[cfg(test)]
mod tests {
 use super::*;
 fn s(frame:u64,state:u8,log:u64,hud:bool,logs:bool,w:i32,h:i32)->Stamp{Stamp::build(w,h,frame,state,log,hud,logs,false,0)}
 #[test]fn static_frames_and_hidden_log_do_not_repaint(){
  let t=Instant::now();let mut g=Gate::default();let a=s(1,2,1,false,false,1000,650);
  assert!(g.request(a,t));assert!(!g.request(a,t));g.presented(a);
  assert!(!g.request(s(1,2,100,false,false,1000,650),t));
  assert!(g.request(s(2,2,100,false,false,1000,650),t));
 }
 #[test]fn status_hud_and_visible_log_changes_repaint(){
  let t=Instant::now();let mut g=Gate::default();let a=s(3,2,4,false,false,1000,650);g.presented(a);
  for b in [s(3,3,4,false,false,1000,650),s(3,2,4,true,false,1000,650),s(3,2,4,true,true,1000,650)]{assert!(g.request(b,t));g.presented(b);}
  assert!(g.request(s(3,2,5,true,true,1000,650),t));
 }
 #[test]fn progress_ticks_repaint_without_visible_log(){
  let now=Instant::now();let mut g=Gate::default();let a=s(0,1,10,false,false,1000,650).with_visible_status(10);g.presented(a);
  assert!(g.request(s(0,1,11,false,false,1000,650).with_visible_status(11),now));
  g.presented(s(0,2,12,true,false,1000,650).with_visible_status(12));
  assert!(g.request(s(0,2,13,true,false,1000,650).with_visible_status(13),now));
 }
 #[test]fn resize_and_reexposure_do_not_confuse_revisions(){
  let t=Instant::now();let mut g=Gate::default();g.presented(s(1,2,1,false,false,1000,650));
  assert!(g.request(s(1,2,1,false,false,1001,650),t));
  g.reexposed();assert!(g.request(s(1,2,1,false,false,1001,650),t));g.presented(s(1,2,1,false,false,1001,650));g.reexposed();assert!(g.request(s(1,2,1,false,false,1001,650),t));
 }
 #[test]fn allocation_failures_back_off_and_retry_even_same_stamp(){
  let t=Instant::now();let mut g=Gate::default();let a=s(1,2,1,false,false,1000,650);g.presented(a);
  let b=s(2,2,1,false,false,1000,650);assert!(g.request(b,t));g.failed(t);
  assert!(!g.attempt_allowed(t+Duration::from_millis(999)));
  assert!(!g.request(s(3,2,1,false,false,1000,650),t+Duration::from_millis(999)));
  assert!(g.request(a,t+Duration::from_millis(1000)));g.presented(a);assert!(g.request(b,t+Duration::from_millis(1100)));g.presented(b);
  assert!(!g.request(b,t+Duration::from_millis(1200)));
 }
 #[test]fn geometry_is_bounded(){assert!(surface_supported(1920,1080));assert!(surface_supported(3840,2160));assert!(surface_supported(7680,4320));assert!(!surface_supported(8192,8192));assert!(!surface_supported(i32::MAX,2));assert!(!surface_supported(0,600));assert!(!surface_supported(-1,600));}
 #[test]fn frame_content_comparison(){assert!(!frame_changed(2,1,&[1,2],2,1,&[1,2]));assert!(frame_changed(2,1,&[1,2],2,1,&[1,3]));assert!(frame_changed(2,1,&[1,2],1,2,&[1,2]));}
}
