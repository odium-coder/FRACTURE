//! Geometry/input policy for the independently targetable clean guest viewer.
//! The native toolbar is outside the guest viewport and never part of a
//! guest pointer coordinate or screenshot.
pub const HOST_BAR_HEIGHT:i32=48;
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct Rect{pub x:i32,pub y:i32,pub w:i32,pub h:i32}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct Toolbar{pub viewport_height:i32,pub buttons:[Option<Rect>;4]}
impl Toolbar{
 pub fn new(w:i32,h:i32,visible:bool,capture:bool)->Self{
  let viewport_height=if visible{(h-HOST_BAR_HEIGHT).max(1)}else{h.max(1)};
  let mut buttons=[None;4];
  if visible&&w>=320&&h>=HOST_BAR_HEIGHT+1{
   let count=if capture{4}else{3};let gap=8;let bw=((w-20-gap*(count-1))/count).clamp(1,210);
   let total=count*bw+(count-1)*gap;let x=(w-total)/2;
   for i in 0..count{buttons[i as usize]=Some(Rect{x:x+i*(bw+gap),y:viewport_height+8,w:bw,h:32});}
  }
  Self{viewport_height,buttons}
 }
}
/// Explicit click only in a live, visible desktop with no overlay or pending
/// shutdown. Backbuffer existence and fresh mapping are checked by the caller.
pub fn guest_input(guest_running:bool,has_frame:bool,mapping_valid:bool,hud:bool,closing:bool)->bool{
 guest_running&&has_frame&&mapping_valid&&!hud&&!closing
}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn native_toolbar_never_overlaps_guest_viewport(){
  for (w,h) in [(770,442),(1187,624),(1920,1080),(320,300)]{for capture in [false,true]{
   let l=Toolbar::new(w,h,true,capture);let mut last=0;
   for r in l.buttons.into_iter().flatten(){assert!(r.x>=last&&r.x+r.w<=w&&r.y>=l.viewport_height&&r.y+r.h<=h);last=r.x+r.w;}
   assert_eq!(l.buttons.iter().flatten().count(),if capture{4}else{3});
  }}
  let initial=Toolbar::new(1187,620,false,true);assert_eq!(initial.viewport_height,620);assert!(initial.buttons.iter().all(Option::is_none));
 }
 #[test]fn keyboard_input_only_when_live_frame_and_no_overlay(){
  for bits in 0u8..32{
   assert_eq!(guest_input(bits&1!=0,bits&2!=0,bits&4!=0,bits&8!=0,bits&16!=0),bits==7);
  }
 }
}

/// Only a confirmed stop request followed by a newly observed, presented
/// frame may offer one specifically armed pointer click. Pixel identity is
/// not semantic proof of the XFCE dialogue: the user must identify Shutdown.
use std::time::{Duration,Instant};
pub const CONFIRM_WINDOW:Duration=Duration::from_secs(12);
pub const CLICK_DWELL:Duration=Duration::from_millis(32);
#[derive(Clone,Copy,Debug)]
pub struct ShutdownArm{revision:u64,expires:Instant,down:Option<(i32,i32)>}
#[derive(Clone,Copy,Debug)]
pub struct ShutdownClick{pub revision:u64,pub expires:Instant,pub x:u16,pub y:u16}
pub fn shutdown_offer(stopping:bool,base:Option<u64>,observed:u64,presented:Option<u64>,sent:bool,visible:bool)->bool{
 stopping&&base.is_some_and(|b|b!=observed)&&observed!=0&&presented==Some(observed)&&!sent&&visible
}
impl ShutdownArm{
 pub fn new(revision:u64,now:Instant)->Self{Self{revision,expires:now+CONFIRM_WINDOW,down:None}}
 pub fn current(&self,revision:u64,now:Instant)->bool{self.revision==revision&&now<self.expires}
 pub fn press(&mut self,revision:u64,now:Instant,x:i32,y:i32)->bool{
  if !self.current(revision,now)||self.down.is_some(){return false}
  self.down=Some((x,y));true
 }
 pub fn finish(self,revision:u64,now:Instant,x:i32,y:i32,r:Rect)->Option<ShutdownClick>{
  let (dx,dy)=self.down?;
  if !self.current(revision,now)||dx.abs_diff(x)>4||dy.abs_diff(y)>4{return None}
  let (x,y)=pointer_position(r,x,y)?;
  Some(ShutdownClick{revision,expires:self.expires,x,y})
 }
}
pub fn click_current(click:ShutdownClick,revision:u64,now:Instant,stopping:bool,already_sent:bool)->bool{
 stopping&&!already_sent&&click.revision==revision&&now<click.expires
}
/// Capture-safe mapping; never coordinates outside the actual guest viewport.
pub fn pointer_position(r:Rect,x:i32,y:i32)->Option<(u16,u16)>{
 if r.w<=0||r.h<=0{return None}
 let (x,y)=(i64::from(x)-i64::from(r.x),i64::from(y)-i64::from(r.y));
 if x<0||y<0||x>=i64::from(r.w)||y>=i64::from(r.h){return None}
 Some(((x*32767/i64::from((r.w-1).max(1)))as u16,(y*32767/i64::from((r.h-1).max(1)))as u16))
}
pub fn remaining_dwell(last:Option<Instant>,now:Instant)->Duration{last.map_or(Duration::ZERO,|v|CLICK_DWELL.saturating_sub(now.saturating_duration_since(v)))}
#[cfg(test)]mod shutdown_tests{
 use super::*;
 #[test]fn offer_needs_new_observed_and_presented_frame(){
  assert!(shutdown_offer(true,Some(10),11,Some(11),false,true));
  for args in [(false,Some(10),11,Some(11),false,true),(true,None,11,Some(11),false,true),(true,Some(11),11,Some(11),false,true),(true,Some(10),11,Some(10),false,true),(true,Some(10),11,None,false,true),(true,Some(10),11,Some(11),true,true),(true,Some(10),11,Some(11),false,false)]{
   assert!(!shutdown_offer(args.0,args.1,args.2,args.3,args.4,args.5));
  }
 }
 #[test]fn armed_click_single_pair_and_worker_recheck(){
  let t=Instant::now();let r=Rect{x:10,y:20,w:100,h:100};let mut a=ShutdownArm::new(7,t);
  assert!(a.press(7,t,40,40));assert!(!a.press(7,t,40,40));
  let click=a.finish(7,t,41,42,r).unwrap();
  assert!(click_current(click,7,t,true,false));assert!(!click_current(click,7,t,true,true));assert!(!click_current(click,8,t,true,false));
  assert!(!click_current(click,7,t,false,false));assert!(!click_current(click,7,t+CONFIRM_WINDOW,true,false));
 }
 #[test]fn stale_or_outside_or_drag_or_missing_down_refused(){
  let t=Instant::now();let r=Rect{x:10,y:20,w:100,h:100};
  assert!(ShutdownArm::new(7,t).finish(7,t,40,40,r).is_none());
  let mut a=ShutdownArm::new(7,t);assert!(!a.press(8,t,40,40));assert!(!a.press(7,t+CONFIRM_WINDOW,40,40));
  assert!(a.press(7,t,40,40));
  for (rev,time,x,y) in [(8,t,40,40),(7,t+CONFIRM_WINDOW,40,40),(7,t,50,50)]{assert!(a.finish(rev,time,x,y,r).is_none());}
  let mut a=ShutdownArm::new(7,t);assert!(a.press(7,t,10,20));assert!(a.finish(7,t,9,20,r).is_none());
 }
 #[test]fn pointer_edges_and_double_click_dwell(){
  let r=Rect{x:10,y:20,w:100,h:100};assert_eq!(pointer_position(r,10,20),Some((0,0)));assert_eq!(pointer_position(r,109,119),Some((32767,32767)));assert_eq!(pointer_position(r,110,119),None);assert_eq!(pointer_position(r,9,20),None);
  let t=Instant::now();assert_eq!(remaining_dwell(None,t),Duration::ZERO);assert_eq!(remaining_dwell(Some(t),t),CLICK_DWELL);assert_eq!(remaining_dwell(Some(t),t+CLICK_DWELL),Duration::ZERO);
 }
}
/// Avoid repeated costly screendump work on static boot/menu/pause frames.
/// Keep the proven cadence when moving, pressing keys, shutting down,
/// or changing frames. Static idle only backs off to 300 ms.
pub fn frame_interval(since_input:Duration,unchanged:u32,shutdown:bool)->Duration{
 Duration::from_millis(if since_input<Duration::from_secs(2)||unchanged<3||shutdown{130}else{300})
}
#[test]fn adaptive_capture_favors_input_and_shutdown(){
 assert_eq!(frame_interval(Duration::ZERO,99,false),Duration::from_millis(130));
 assert_eq!(frame_interval(Duration::from_secs(3),2,false),Duration::from_millis(130));
 assert_eq!(frame_interval(Duration::from_secs(3),3,false),Duration::from_millis(300));
 assert_eq!(frame_interval(Duration::from_secs(3),99,true),Duration::from_millis(130));
}

/// Caller holds shared UI/worker state lock to linearize this check with the
/// Cancel click. No QMP medium insertion until this truth table passes.
pub fn ingress_commit(running:bool,preparing:bool,stopping:bool,cancelled:bool,closing:bool,verified:bool)->bool{
 running&&preparing&&!stopping&&!cancelled&&!closing&&verified
}
#[test]fn ingress_commit_gate_never_races_cancel_or_shutdown(){
 for v in 0u8..64{
  assert_eq!(ingress_commit(v&1!=0,v&2!=0,v&4!=0,v&8!=0,v&16!=0,v&32!=0),v==35);
 }
}
