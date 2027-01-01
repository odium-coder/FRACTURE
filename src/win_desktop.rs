//! Native modeless viewer for the pinned benign desktop. No executable chooser.
#[path="desktop_runtime_win.rs"] mod rt;
#[path="desktop_paint_policy.rs"] mod paint_policy;
use paint_policy::{Gate,Stamp,frame_changed,surface_supported};
use super::rgb;
use crate::platform::wide;
use odium_fileguard::{desktop as d,locale::Lang,paths};
use std::{cell::{Cell,RefCell},collections::BTreeSet,io::{Read,Write},ptr::{null,null_mut},sync::{Arc,Mutex,atomic::{AtomicBool,Ordering},mpsc::{self,SyncSender,TryRecvError}},thread::{self,JoinHandle},time::{Duration,Instant}};
use windows_sys::Win32::{Foundation::*,Graphics::Gdi::*,System::LibraryLoader::GetModuleHandleW,UI::{Input::KeyboardAndMouse::*,WindowsAndMessaging::*}};
const CLASS:&str="FractureKnownDesktopWindowV1";
const START:usize=711;const CHOOSE:usize=712;const EXIT:usize=713;const TIMER:usize=714;
thread_local!{static WINDOW:Cell<HWND>=const{Cell::new(null_mut())};static REGISTERED:Cell<bool>=const{Cell::new(false)};}
pub(super) fn systems_root()->std::io::Result<std::path::PathBuf>{rt::root()}
pub(super) fn readiness()->d::Readiness{rt::readiness()}
pub(super) fn ram_choices()->Vec<u32>{rt::memory().map(d::Memory::choices).unwrap_or_default()}
pub(super) fn is_open()->bool{WINDOW.with(|w|!w.get().is_null())}
pub(super) fn close(){let w=WINDOW.with(Cell::get);if !w.is_null(){unsafe{PostMessageW(w,WM_CLOSE,0,0)};}}
pub(super) fn dispatch(m:&MSG)->bool{
 let win=WINDOW.with(Cell::get);if win.is_null(){return false}
 let mut copy=*m;if unsafe{IsChild(win,m.hwnd)}!=0&&unsafe{IsDialogMessageW(win,&mut copy)}!=0{return true}false
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
enum State{Checking,Running,Powering,Waiting,Stopped,Fault}
#[derive(Clone,Copy)]
enum Log{Testing,Image,Ram,Running,Open,Back,Full,Window,Power,GuestEnd,HostEnd,Stopped,Resumed,Reset,Fault,Close,PrefsUnavailable}
impl Log{fn text(self,l:Lang)->&'static str{match self{
 Self::Testing=>l.t("Проверяем среду и образ","Checking runtime and media"),Self::Image=>l.t("Образ проверен","Media verified"),Self::Ram=>l.t("Память выделена","Guest memory assigned"),Self::Running=>l.t("Мини-система запущена","Desktop started"),Self::Open=>l.t("Оверлей открыт","Overlay opened"),Self::Back=>l.t("Работа в системе продолжена","Back to desktop"),Self::Full=>l.t("Полный экран","Fullscreen"),Self::Window=>l.t("Оконный режим","Windowed"),Self::Power=>l.t("Запрошено выключение","Shutdown requested"),Self::GuestEnd=>l.t("Гость подтвердил выход","Guest confirmed shutdown"),Self::HostEnd=>l.t("Сеанс остановлен контроллером","Session stopped by controller"),Self::Stopped=>l.t("Выполнение приостановлено","Guest paused"),Self::Resumed=>l.t("Выполнение возобновлено","Guest resumed"),Self::Reset=>l.t("Перезапуск гостя","Guest reset"),Self::Fault=>l.t("Сеанс прерван","Session interrupted"),Self::Close=>l.t("Сеанс завершён","Session ended"),Self::PrefsUnavailable=>l.t("Настройку памяти не удалось сохранить","Could not save memory preference")}}}
struct Pixels{w:u32,h:u32,bgra:Vec<u32>}
struct Shared{state:State,logs:Vec<Log>,frame:Option<Arc<Pixels>>,frame_revision:u64,log_revision:u64}
impl Shared{fn add(&mut self,l:Log){if self.logs.len()>=100{self.logs.remove(0);}self.logs.push(l);self.log_revision=self.log_revision.wrapping_add(1)}}
struct Worker {shared:Arc<Mutex<Shared>>,tx:SyncSender<d::Command>,stop:Arc<AtomicBool>,power:Arc<AtomicBool>,release:Arc<AtomicBool>,cursor:Arc<Mutex<Option<(u16,u16)>>>,join:JoinHandle<()>}
fn apply_event(s:&Arc<Mutex<Shared>>,e:d::Event){let l=match e {
 d::Event::Power=>Log::Power,d::Event::GuestShutdown=>Log::GuestEnd,d::Event::HostStop=>Log::HostEnd,d::Event::Stopped=>Log::Stopped,d::Event::Resumed=>Log::Resumed,d::Event::Reset=>Log::Reset,d::Event::ShuttingDown=>Log::Close};if let Ok(mut v)=s.lock(){v.add(l)}}
fn read_pref()->u32{rt::root().ok().and_then(|p|paths::open_local_file(&p.join("guest-memory.json")).ok()).and_then(|f|{let mut b=Vec::new();f.take(1025).read_to_end(&mut b).ok()?;d::RamPreference::parse(&b)}).map(|v|v.ram_mib).unwrap_or(d::DEFAULT_RAM)}
fn save_pref(ram:u32)->std::io::Result<()>{
 let root=rt::root()?;let _g=paths::guard_directory(&root)?;
 let path=root.join("guest-memory.json");
 match paths::open_local_file(&path){Ok(f)=>{let mut bytes=Vec::new();f.take(1025).read_to_end(&mut bytes)?;if d::RamPreference::parse(&bytes).is_none(){return Err(d::bad("unrecognized saved settings"))}},Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},Err(e)=>return Err(e)}
 let mut temp=tempfile::Builder::new().prefix("memory-setting-").tempfile_in(&root)?;
 serde_json::to_writer(&mut temp,&d::RamPreference{schema:1,ram_mib:ram}).map_err(std::io::Error::other)?;temp.flush()?;temp.as_file().sync_all()?;
 temp.persist(path).map_err(|e|e.error)?;Ok(())
}
impl Worker {
 fn start(ram:u32,profile:rt::Profile)->Self{
  let shared=Arc::new(Mutex::new(Shared{state:State::Checking,logs:vec![Log::Testing],frame:None,frame_revision:0,log_revision:1}));
  let (tx,rx)=mpsc::sync_channel::<d::Command>(96);let stop=Arc::new(AtomicBool::new(false));let power=Arc::new(AtomicBool::new(false));let release=Arc::new(AtomicBool::new(false));
  let cursor=Arc::new(Mutex::new(None::<(u16,u16)>));let cursor2=cursor.clone();let (s,stop2,power2,release2)=(shared.clone(),stop.clone(),power.clone(),release.clone());
  let join=thread::spawn(move||{
   let run=||->std::io::Result<()>{
    let a=rt::approve(ram,profile)?;if stop2.load(Ordering::Relaxed){return Ok(())}
    // A known image and complete runtime are locked. Remaining same-user/OS risks are outside scope.
    let mut guest=rt::Guest::start(a,ram)?;let pref_saved=profile!=rt::Profile::Desktop||save_pref(ram).is_ok();
    if let Ok(mut m)=s.lock(){m.state=State::Running;m.add(Log::Image);m.add(Log::Ram);m.add(Log::Running);if !pref_saved{m.add(Log::PrefsUnavailable)}}
    let mut events=|e|apply_event(&s,e);let mut held=BTreeSet::<&'static str>::new();let mut mouse=[false;3];let mut power_at=None;let mut last_frame=Instant::now()-Duration::from_secs(1);let mut missed=0;
    while guest.running()&&!stop2.load(Ordering::Relaxed){
     if release2.swap(false,Ordering::AcqRel){
      // Discard pending user input when focus changes / HUD opens. Power remains a separate control.
      while rx.try_recv().is_ok(){}
      if let Ok(mut cur)=cursor2.lock(){*cur=None}
      for k in std::mem::take(&mut held){guest.call(d::Command::Key{code:k,down:false},&mut events)?;}
      for (n,b) in [d::MouseButton::Left,d::MouseButton::Right,d::MouseButton::Middle].into_iter().enumerate(){if mouse[n]{guest.call(d::Command::Button{button:b,down:false},&mut events)?;mouse[n]=false}}
     }
     if power2.swap(false,Ordering::AcqRel)&&power_at.is_none(){
      guest.call(d::Command::Power,&mut events)?;power_at=Some(Instant::now());if let Ok(mut m)=s.lock(){m.state=State::Powering;m.add(Log::Power)}
     }
     if power_at.is_some_and(|v|v.elapsed()>Duration::from_secs(30)){if let Ok(mut m)=s.lock(){m.state=State::Waiting}}
     let point=cursor2.lock().ok().and_then(|mut v|v.take());if !release2.load(Ordering::Relaxed){if let Some((x,y))=point{guest.call(d::Command::Pointer{x,y},&mut events)?;}}
     for _ in 0..16 {if release2.load(Ordering::Relaxed){break}
      let c=match rx.try_recv(){Ok(c)=>c,Err(TryRecvError::Empty)=>break,Err(TryRecvError::Disconnected)=>{stop2.store(true,Ordering::Relaxed);break}};
      match c {d::Command::Key{code,down}=>{if down==held.contains(code){continue}guest.call(c,&mut events)?;if down{held.insert(code);}else{held.remove(code);}},d::Command::Pointer{..}|d::Command::Wheel{..}=>{guest.call(c,&mut events)?;},d::Command::Button{button,down}=>{let i=match button{d::MouseButton::Left=>0,d::MouseButton::Right=>1,d::MouseButton::Middle=>2};if mouse[i]!=down{guest.call(c,&mut events)?;mouse[i]=down}},_=>{}}
     }
     if last_frame.elapsed()>Duration::from_millis(130){
      match guest.frame(&mut events){
       Ok(f)=>{missed=0;let bgra:Vec<u32>=f.rgb.chunks_exact(3).map(|c|u32::from(c[2])|u32::from(c[1])<<8|u32::from(c[0])<<16).collect();if let Ok(mut m)=s.lock(){if m.frame.as_ref().is_none_or(|v|frame_changed(v.w,v.h,&v.bgra,f.width,f.height,&bgra)){m.frame=Some(Arc::new(Pixels{w:f.width,h:f.height,bgra}));m.frame_revision=m.frame_revision.wrapping_add(1)}}},
       Err(e) if e.kind()==std::io::ErrorKind::TimedOut&&missed<2=>{missed+=1},
       Err(e)=>{if !guest.running(){break}return Err(e)}
      }last_frame=Instant::now()
     }
     thread::sleep(Duration::from_millis(10))
    }
    guest.stop(&mut events);guest.stopped_and_runtime_verified()?;Ok(())
   };
   let result=run();if let Ok(mut m)=s.lock(){if m.frame.take().is_some(){m.frame_revision=m.frame_revision.wrapping_add(1)}m.state=if result.is_ok(){State::Stopped}else{m.add(Log::Fault);State::Fault};m.add(Log::Close)}
  });Self{shared,tx,stop,power,release,cursor,join}
 }
 fn send(&self,c:d::Command){if let d::Command::Pointer{x,y}=c{if let Ok(mut p)=self.cursor.lock(){*p=Some((x,y))}return}if self.tx.try_send(c).is_err(){self.release.store(true,Ordering::Release)}}
}
impl Drop for Worker{fn drop(&mut self){self.stop.store(true,Ordering::Release)}}
struct View{l:Lang,profile:rt::Profile,choices:Vec<u32>,sel:usize,combo:HWND,start:HWND,exit:HWND,worker:Option<Worker>,hud:bool,log_open:bool,selected:i32,full:bool,old:WINDOWPLACEMENT,closing:bool,keys:BTreeSet<&'static str>,frect:RECT,hit:[RECT;4],surface:Option<BackBuffer>,paint_gate:Gate,mapping_valid:bool}
thread_local!{static VIEW:RefCell<Option<View>>=const{RefCell::new(None)};}
fn rect(l:i32,t:i32,r:i32,b:i32)->RECT{RECT{left:l,top:t,right:r,bottom:b}}
fn contains(r:RECT,x:i32,y:i32)->bool{x>=r.left&&x<r.right&&y>=r.top&&y<r.bottom}
fn msg(hw:HWND,lang:Lang,text:&str)->bool{(unsafe{MessageBoxW(hw,wide(text).as_ptr(),wide(lang.t("FRACTURE · Мини-система","FRACTURE · Desktop")).as_ptr(),MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2)})==IDYES}
fn key(code:u32)->Option<&'static str>{Some(match code{0x41=>"a",0x42=>"b",0x43=>"c",0x44=>"d",0x45=>"e",0x46=>"f",0x47=>"g",0x48=>"h",0x49=>"i",0x4a=>"j",0x4b=>"k",0x4c=>"l",0x4d=>"m",0x4e=>"n",0x4f=>"o",0x50=>"p",0x51=>"q",0x52=>"r",0x53=>"s",0x54=>"t",0x55=>"u",0x56=>"v",0x57=>"w",0x58=>"x",0x59=>"y",0x5a=>"z",0x30=>"0",0x31=>"1",0x32=>"2",0x33=>"3",0x34=>"4",0x35=>"5",0x36=>"6",0x37=>"7",0x38=>"8",0x39=>"9",0x0d=>"ret",0x1b=>"esc",0x20=>"spc",0x09=>"tab",0x08=>"backspace",0x2e=>"delete",0x24=>"home",0x23=>"end",0x21=>"pgup",0x22=>"pgdn",0x25=>"left",0x27=>"right",0x26=>"up",0x28=>"down",0x10=>"shift",0x11=>"ctrl",0x12=>"alt",0xbd=>"minus",0xbb=>"equal",0xdb=>"bracket_left",0xdd=>"bracket_right",0xba=>"semicolon",0xde=>"apostrophe",0xc0=>"grave",0xdc=>"backslash",0xbc=>"comma",0xbe=>"dot",0xbf=>"slash",0x14=>"caps_lock",0x2d=>"insert",0x70=>"f1",0x71=>"f2",0x72=>"f3",0x73=>"f4",0x74=>"f5",0x75=>"f6",0x76=>"f7",0x77=>"f8",0x78=>"f9",0x79=>"f10",_=>return None})}
fn with<R>(f:impl FnOnce(&mut View)->R)->Option<R>{VIEW.with(|v|v.try_borrow_mut().ok().and_then(|mut v|v.as_mut().map(f)))}
fn release(v:&mut View){v.keys.clear();if let Some(w)=&v.worker{w.release.store(true,Ordering::Release)}}
fn toggle(v:&mut View){suspend_pointer_mapping(v);v.paint_gate.reexposed();v.hud=!v.hud;if let Some(w)=&v.worker{if let Ok(mut s)=w.shared.lock(){s.add(if v.hud{Log::Open}else{Log::Back})}}}
fn full(hw:HWND,v:&mut View){suspend_pointer_mapping(v);v.paint_gate.reexposed();unsafe{
 if !v.full{v.old.length=std::mem::size_of::<WINDOWPLACEMENT>()as u32;if GetWindowPlacement(hw,&mut v.old)==0{return}let h=MonitorFromWindow(hw,MONITOR_DEFAULTTONEAREST);let mut m:MONITORINFO=std::mem::zeroed();m.cbSize=std::mem::size_of::<MONITORINFO>()as u32;if GetMonitorInfoW(h,&mut m)==0{return}let r=m.rcMonitor;SetWindowLongPtrW(hw,GWL_STYLE,(WS_POPUP|WS_VISIBLE)as isize);SetWindowPos(hw,null_mut(),r.left,r.top,r.right-r.left,r.bottom-r.top,SWP_FRAMECHANGED|SWP_NOZORDER);v.full=true;}else{SetWindowLongPtrW(hw,GWL_STYLE,(WS_OVERLAPPEDWINDOW|WS_VISIBLE)as isize);SetWindowPlacement(hw,&v.old);SetWindowPos(hw,null_mut(),0,0,0,0,SWP_FRAMECHANGED|SWP_NOZORDER|SWP_NOMOVE|SWP_NOSIZE);v.full=false;}
 }release(v);if let Some(w)=&v.worker{if let Ok(mut s)=w.shared.lock(){s.add(if v.full{Log::Full}else{Log::Window})}}}
fn action(hw:HWND,v:&mut View,i:i32)->Option<bool>{match i{0=>v.log_open=!v.log_open,1=>full(hw,v),2=>{return Some(true)},3=>toggle(v),_=>{}}None}
fn mouse_xy(lp:LPARAM)->(i32,i32){(lp as i16 as i32,(lp>>16)as i16 as i32)}
fn valid_selected(h:HGDIOBJ)->bool{!h.is_null()&&h as isize != -1}
fn fill(dc:HDC,r:RECT,color:u32)->bool{unsafe{let b=CreateSolidBrush(color);if b.is_null(){return false}let ok=FillRect(dc,&r,b)!=0;DeleteObject(b);ok}}
fn panel(dc:HDC,r:RECT)->bool{unsafe{
 let w=r.right-r.left;let h=r.bottom-r.top;if w<=0||h<=0{return true}
 let mem=CreateCompatibleDC(dc);if mem.is_null(){return false}let bm=CreateCompatibleBitmap(dc,1,1);
 if bm.is_null(){DeleteDC(mem);return false}let old=SelectObject(mem,bm);
 if !valid_selected(old){DeleteObject(bm);DeleteDC(mem);return false}
 let ok=fill(mem,rect(0,0,1,1),rgb(12,14,18))&&AlphaBlend(dc,r.left,r.top,w,h,mem,0,0,1,1,BLENDFUNCTION{BlendOp:0,BlendFlags:0,SourceConstantAlpha:244,AlphaFormat:0})!=0;
 SelectObject(mem,old);DeleteObject(bm);DeleteDC(mem);ok
}}
fn label(dc:HDC,text:&str,r:RECT,size:i32,bold:bool,color:u32)->bool{unsafe{
 if r.right<=r.left||r.bottom<=r.top||text.is_empty(){return true}
 let face=wide("Segoe UI");let f=CreateFontW(-size,0,0,0,if bold{700}else{400},0,0,0,1,0,0,5,0,face.as_ptr());
 if f.is_null(){return false}let old=SelectObject(dc,f);if !valid_selected(old){DeleteObject(f);return false}
 SetBkMode(dc,TRANSPARENT as i32);SetTextColor(dc,color);let mut r=r;let s=wide(text);
 let ok=DrawTextW(dc,s.as_ptr(),(s.len()-1)as i32,&mut r,DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS|DT_NOPREFIX)!=0;
 SelectObject(dc,old);DeleteObject(f);ok
}}
struct BackBuffer{dc:HDC,bitmap:HBITMAP,old:HGDIOBJ,w:i32,h:i32,stamp:Option<Stamp>}
impl BackBuffer {
 fn new(front:HDC,w:i32,h:i32)->Option<Self>{if !surface_supported(w,h){return None}
  unsafe{let dc=CreateCompatibleDC(front);if dc.is_null(){return None}
   let bitmap=CreateCompatibleBitmap(front,w,h);if bitmap.is_null(){DeleteDC(dc);return None}
   let old=SelectObject(dc,bitmap);if !valid_selected(old){DeleteObject(bitmap);DeleteDC(dc);return None}
   Some(Self{dc,bitmap,old,w,h,stamp:None})
  }
 }
 fn present(&self,front:HDC,w:i32,h:i32)->bool{if self.stamp.is_none()||!surface_supported(w,h){return false}
  unsafe{if self.w==w&&self.h==h{BitBlt(front,0,0,w,h,self.dc,0,0,SRCCOPY)!=0}
   else{SetStretchBltMode(front,COLORONCOLOR);StretchBlt(front,0,0,w,h,self.dc,0,0,self.w,self.h,SRCCOPY)!=0}}
 }
}
impl Drop for BackBuffer{fn drop(&mut self){unsafe{SelectObject(self.dc,self.old);DeleteObject(self.bitmap);DeleteDC(self.dc);}}}
struct Snapshot{state:State,frame:Option<Arc<Pixels>>,logs:Vec<Log>}
impl View{
 fn visual_stamp(&self,s:Option<&Shared>,w:i32,h:i32)->Stamp{
  let(state,fr,lr,ended)=s.map(|v|(v.state as u8+1,v.frame_revision,v.log_revision,matches!(v.state,State::Stopped|State::Fault))).unwrap_or((0,0,0,false));
  Stamp::build(w,h,fr,state,lr,self.hud||ended,self.log_open,self.full,self.selected)
 }
 fn snapshot(&self,w:i32,h:i32)->(Stamp,Option<Snapshot>){
  if let Some(worker)=&self.worker{if let Ok(m)=worker.shared.lock(){
   let stamp=self.visual_stamp(Some(&m),w,h);
   return(stamp,Some(Snapshot{state:m.state,frame:m.frame.clone(),logs:m.logs.clone()}))
  }}(self.visual_stamp(None,w,h),None)
 }
}
fn invalidate_if_changed(hw:HWND){let mut r=rect(0,0,0,0);
 if unsafe{GetClientRect(hw,&mut r)}==0{return}
 let request=with(|v|{
  let stamp=if let Some(worker)=&v.worker {match worker.shared.lock(){Ok(m)=>v.visual_stamp(Some(&m),r.right,r.bottom),Err(_)=>v.visual_stamp(None,r.right,r.bottom)}}else{v.visual_stamp(None,r.right,r.bottom)};
  v.paint_gate.request(stamp,Instant::now())
 }).unwrap_or(false);
 if request{unsafe{InvalidateRect(hw,null(),0)};}
}
fn state_text(s:State,l:Lang)->&'static str{match s{State::Checking=>l.t("Проверяем образ и среду…","Checking image and runtime…"),State::Running=>l.t("Система работает","Desktop running"),State::Powering=>l.t("Выключение…","Shutting down…"),State::Waiting=>l.t("Ожидаем выключения","Waiting for shutdown"),State::Stopped=>l.t("Сеанс завершён","Session ended"),State::Fault=>l.t("Не удалось продолжить сеанс","Desktop unavailable")}}
fn compose(dc:HDC,v:&mut View,snap:Option<&Snapshot>,w:i32,h:i32)->bool{unsafe{
 if !surface_supported(w,h){return false}let mut ok=fill(dc,rect(0,0,w,h),rgb(9,10,13));
  if v.worker.is_some(){
  if let Some(snap)=snap{let state=snap.state;let frame=&snap.frame;let logs=&snap.logs;
   if let Some(f)=frame.as_ref(){let fw=f.w as i64;let fh=f.h as i64;let sw=w.min((h as i64*fw/fh)as i32);let sh=(sw as i64*fh/fw)as i32;let x=(w-sw)/2;let y=(h-sh)/2;v.frect=rect(x,y,x+sw,y+sh);
    let mut b:BITMAPINFO=std::mem::zeroed();b.bmiHeader.biSize=std::mem::size_of::<BITMAPINFOHEADER>()as u32;b.bmiHeader.biWidth=f.w as i32;b.bmiHeader.biHeight=-(f.h as i32);b.bmiHeader.biPlanes=1;b.bmiHeader.biBitCount=32;b.bmiHeader.biCompression=BI_RGB;
    SetStretchBltMode(dc,COLORONCOLOR);let drawn=StretchDIBits(dc,x,y,sw,sh,0,0,f.w as i32,f.h as i32,f.bgra.as_ptr().cast(),&b,DIB_RGB_COLORS,SRCCOPY);ok &= drawn!=0&&drawn!=GDI_ERROR;
   }else{v.frect=rect(0,0,0,0);ok &= label(dc,state_text(state,v.l),rect(30,90,w-30,120),20,true,rgb(235,237,241));ok &= label(dc,v.l.t("Shift+Tab — оверлей","Shift+Tab — overlay"),rect(30,126,w-30,152),15,false,rgb(150,155,166));}
   if v.hud||matches!(state,State::Stopped|State::Fault){
    let bar=rect(14,12,w-14,66);ok &= panel(dc,bar);ok &= label(dc,if v.profile==rt::Profile::Desktop{"FRACTURE"}else{"QA · BIOS"},rect(26,20,156,58),19,true,rgb(237,239,241));
    let names=[if v.log_open{v.l.t("Скрыть журнал","Hide logs")}else{v.l.t("Журнал","Logs")},if v.full{v.l.t("В окно","Windowed")}else{v.l.t("На весь экран","Fullscreen")},if state==State::Waiting{v.l.t("Завершить","Force stop")}else{v.l.t("Выключить","Shut down")},v.l.t("Закрыть оверлей","Close overlay")];
    let bw=((w-196)/4).clamp(90,153);for i in 0..4{let x=w-24-(4-i as i32)*bw;let b=rect(x,20,x+bw-6,58);v.hit[i]=b;ok &= fill(dc,b,if v.selected==i as i32{rgb(45,50,61)}else{rgb(25,28,33)});ok &= label(dc,names[i],rect(x+8,20,x+bw-12,58),14,false,if i==2{rgb(246,181,178)}else{rgb(231,234,240)});}
    let inf=rect(14,78,268,142);ok &= panel(dc,inf);ok &= label(dc,state_text(state,v.l),rect(25,84,260,108),15,true,rgb(162,222,186));ok &= label(dc,&format!("{:.2} {}",v.choices[v.sel]as f64/1024.,v.l.t("ГБ памяти","GiB memory")),rect(25,110,260,134),14,false,rgb(224,229,236));
    if v.log_open{let j=rect(w-320,78,w-14,334.min(h-14));ok &= panel(dc,j);ok &= label(dc,v.l.t("Что происходит","Session events"),rect(w-307,88,w-28,112),16,true,rgb(238,240,244));for (i,l) in logs.iter().rev().take(7).rev().enumerate(){let y=120+i as i32*27;ok &= label(dc,l.text(v.l),rect(w-307,y,w-28,y+25),14,false,rgb(222,226,232));}}
   }
  }
 }else{
  ok &= label(dc,v.l.t("Память мини-системы","Desktop memory"),rect(32,30,w-24,70),28,true,rgb(236,239,244));ok &= label(dc,v.l.t("Доступная RAM проверяется перед запуском.","Available memory is rechecked before launch."),rect(32,78,w-20,107),16,false,rgb(180,186,196));ok &= label(dc,if v.profile==rt::Profile::Desktop{v.l.t("Проверенные Debian и CD оформления. Сеть и внешние файлы отключены.","Pinned Debian and theme CD. Network and external files disabled.")}else{v.l.t("QA: маленький BIOS-образ. Это НЕ Debian и НЕ Windows.","QA: small BIOS fixture. Not Debian and not Windows.")},rect(32,164,w-20,198),14,false,rgb(180,186,196));ok &= label(dc,v.l.t("Это демонстрационная среда, а не проверенная песочница вредоносных программ.","Preview environment, not a verified malware sandbox."),rect(32,206,w-20,240),14,false,rgb(180,186,196));}

 ok
}}
fn suspend_pointer_mapping(v:&mut View){
 v.mapping_valid=false;v.frect=rect(0,0,0,0);v.hit=[rect(0,0,0,0);4];release(v);
}
fn paint(hw:HWND,v:&mut View){unsafe{
 let mut p:PAINTSTRUCT=std::mem::zeroed();let front=BeginPaint(hw,&mut p);if front.is_null(){return}
 let mut r=rect(0,0,0,0);let got=GetClientRect(hw,&mut r)!=0;let (w,h)=(r.right,r.bottom);
 if !got||!surface_supported(w,h){suspend_pointer_mapping(v);EndPaint(hw,&p);return}
 let (stamp,snapshot)=v.snapshot(w,h);let now=Instant::now();let mut old=v.surface.take();
 if v.mapping_valid&&old.as_ref().is_some_and(|b|b.stamp==Some(stamp)&&b.w==w&&b.h==h){
  // Re-exposure of a static frame: one completed image, no re-composition.
  if old.as_ref().unwrap().present(front,w,h){v.paint_gate.presented(stamp);v.surface=old}else{v.paint_gate.failed(now);suspend_pointer_mapping(v);v.surface=None;}
  EndPaint(hw,&p);return
 }
 if !v.paint_gate.attempt_allowed(now){
  // During resource-failure cooldown only re-present a previously completed image.
  if let Some(b)=&old{let _=b.present(front,w,h);}v.surface=old;suspend_pointer_mapping(v);EndPaint(hw,&p);return
 }
 let reuse=old.as_ref().is_some_and(|b|b.w==w&&b.h==h);
 let mut back=if reuse{old.take()}else{BackBuffer::new(front,w,h)};
 let Some(mut back)=back.take()else{
  if let Some(b)=&old{let _=b.present(front,w,h);}v.surface=old;v.paint_gate.failed(now);suspend_pointer_mapping(v);EndPaint(hw,&p);return
 };
 // Render into memory only. The visible window never receives the black fill
 // or a partly composed frame. Retain the previous complete surface on resize.
 back.stamp=None;
 if compose(back.dc,v,snapshot.as_ref(),w,h){
  back.stamp=Some(stamp);
  if back.present(front,w,h){v.paint_gate.presented(stamp);v.surface=Some(back);v.mapping_valid=true;}else{v.paint_gate.failed(now);suspend_pointer_mapping(v);v.surface=None;}
 }else{
  if let Some(b)=&old{let _=b.present(front,w,h);}v.surface=old;v.paint_gate.failed(now);suspend_pointer_mapping(v);
 }
 EndPaint(hw,&p);
}}
fn confirm_power(hw:HWND){
 let data=with(|v|{let w=v.worker.as_ref()?;let state=w.shared.lock().ok()?.state;Some((v.l,state))}).flatten();let Some((l,state))=data else{return};
 if !matches!(state,State::Running|State::Waiting){return}
 let text=if state==State::Waiting{l.t("Прервать сеанс? Несохранённая работа будет потеряна.","Force stop? Unsaved guest work will be lost.")}else{l.t("Выключить мини-систему? Изменения внутри гостя не сохраняются.","Shutdown desktop? Changes in the live guest will be lost.")};
 if msg(hw,l,text){with(|v|{release(v);if let Some(w)=&v.worker{if state==State::Waiting{w.stop.store(true,Ordering::Release)}else{w.power.store(true,Ordering::Release)}}});}
}
unsafe extern "system" fn wnd(hw:HWND,message:u32,wp:WPARAM,lp:LPARAM)->LRESULT{
 match message{
 WM_ERASEBKGND=>1,
 WM_PAINT=>{if with(|v|paint(hw,v)).is_none(){unsafe{let mut p:PAINTSTRUCT=std::mem::zeroed();if !BeginPaint(hw,&mut p).is_null(){EndPaint(hw,&p);}}}0},
 WM_SIZE=>{with(|v|{v.paint_gate.reexposed();suspend_pointer_mapping(v)});invalidate_if_changed(hw);0},
 WM_TIMER=>{let close=with(|v|{if let Some(w)=&v.worker{if w.join.is_finished()&&v.closing{return true}}false}).unwrap_or(false);if close{unsafe{DestroyWindow(hw)};}else{invalidate_if_changed(hw);}0},
 WM_COMMAND=>{let id=wp&0xffff;if id==START{with(|v|{if v.worker.is_some(){return}let ix=unsafe{SendMessageW(v.combo,CB_GETCURSEL,0,0)};if ix<0{return}v.sel=ix as usize;let Some(&ram)=v.choices.get(v.sel)else{return};if rt::memory().is_none_or(|m|!m.permits(ram)){return}v.worker=Some(Worker::start(ram,v.profile));unsafe{ShowWindow(v.combo,SW_HIDE);ShowWindow(v.start,SW_HIDE);ShowWindow(v.exit,SW_HIDE);SetFocus(hw);}});}else if id==EXIT{unsafe{PostMessageW(hw,WM_CLOSE,0,0)};}invalidate_if_changed(hw);0},
 WM_KEYDOWN|WM_SYSKEYDOWN|WM_KEYUP|WM_SYSKEYUP=>{
  let down=message==WM_KEYDOWN||message==WM_SYSKEYDOWN;let repeated=down&&(lp&(1<<30))!=0;let k=wp as u32;
  let power=with(|v|{if v.worker.is_none(){return false}let chord=down&&!repeated&&k==VK_TAB as u32&&(unsafe{GetKeyState(VK_SHIFT as i32)}<0);
   if chord{unsafe{ReleaseCapture()};toggle(v);return false}if down&&!repeated&&k==VK_F11 as u32{full(hw,v);return false}
   if v.hud{if down&&!repeated {if k==VK_ESCAPE as u32{toggle(v)}else if k==VK_TAB as u32{v.selected=(v.selected+1)%4}else if k==VK_RETURN as u32||k==VK_SPACE as u32{let i=v.selected;return action(hw,v,i).unwrap_or(false)}}return false}
   if !v.mapping_valid{return false}if let Some(code)=key(k){if down{if !repeated&&v.keys.insert(code){if let Some(w)=&v.worker{w.send(d::Command::Key{code,down:true})}}}else if v.keys.remove(code){if let Some(w)=&v.worker{w.send(d::Command::Key{code,down:false})}}}false}).unwrap_or(false);
  if power{confirm_power(hw)}invalidate_if_changed(hw);0
 },
 WM_MOUSEMOVE|WM_LBUTTONDOWN|WM_LBUTTONUP|WM_RBUTTONDOWN|WM_RBUTTONUP|WM_MBUTTONDOWN|WM_MBUTTONUP=>{
  let (x,y)=mouse_xy(lp);let power=with(|v|{if v.worker.is_none()||!v.mapping_valid{return false}if v.hud{if message==WM_LBUTTONUP{for i in 0..4{if contains(v.hit[i],x,y){v.selected=i as i32;return action(hw,v,i as i32).unwrap_or(false)}}}return false}
    let r=v.frect;let b=match message{WM_LBUTTONDOWN=>Some((d::MouseButton::Left,true)),WM_LBUTTONUP=>Some((d::MouseButton::Left,false)),WM_RBUTTONDOWN=>Some((d::MouseButton::Right,true)),WM_RBUTTONUP=>Some((d::MouseButton::Right,false)),WM_MBUTTONDOWN=>Some((d::MouseButton::Middle,true)),WM_MBUTTONUP=>Some((d::MouseButton::Middle,false)),_=>None};
    if contains(r,x,y){if let Some(w)=&v.worker{w.send(d::Command::Pointer{x:((x-r.left)as i64*32767/(r.right-r.left-1).max(1)as i64)as u16,y:((y-r.top)as i64*32767/(r.bottom-r.top-1).max(1)as i64)as u16});if let Some((button,down))=b{if down{unsafe{SetCapture(hw)};}w.send(d::Command::Button{button,down});if !down{unsafe{ReleaseCapture()};}}}}
    else if b.is_some_and(|(_,down)|!down){release(v);unsafe{ReleaseCapture()};}false}).unwrap_or(false);if power{confirm_power(hw)}invalidate_if_changed(hw);0
 },
 WM_MOUSEWHEEL=>{with(|v|{if !v.hud&&v.mapping_valid{if let Some(w)=&v.worker{let delta=(wp>>16)as i16;if delta!=0{w.send(d::Command::Wheel{up:delta>0})}}}});0},
 WM_GETMINMAXINFO=>{if lp!=0{unsafe{let m=&mut *(lp as *mut MINMAXINFO);m.ptMinTrackSize.x=770;m.ptMinTrackSize.y=480;}}0},
 WM_KILLFOCUS|WM_CANCELMODE|WM_CAPTURECHANGED=>{with(release);0},
 WM_CLOSE=>{
  let info=with(|v|(v.l,v.worker.as_ref().is_some_and(|w|!w.join.is_finished()),v.closing));if let Some((l,active,closing))=info{if closing{return 0}if active{if msg(hw,l,l.t("Закрыть сеанс? Изменения гостя будут потеряны.","Close session? Unsaved guest changes will be lost.")){with(|v|{release(v);v.closing=true;if let Some(w)=&v.worker{w.stop.store(true,Ordering::Release)}});}return 0}}
  unsafe{DestroyWindow(hw)};0
 },
 WM_DESTROY=>{unsafe{KillTimer(hw,TIMER)};VIEW.with(|v|{if let Ok(mut v)=v.try_borrow_mut(){v.take();}});WINDOW.with(|w|w.set(null_mut()));0},
 _=>unsafe{DefWindowProcW(hw,message,wp,lp)}
 }
}
fn child(hw:HWND,class:&str,label:&str,style:u32,x:i32,y:i32,w:i32,h:i32,id:usize)->HWND{unsafe{CreateWindowExW(0,wide(class).as_ptr(),wide(label).as_ptr(),WS_CHILD|WS_VISIBLE|WS_TABSTOP|style,x,y,w,h,hw,id as HMENU,GetModuleHandleW(null()),null())}}
pub(super) fn open(parent:HWND,lang:Lang)->Result<(),String>{open_profile(parent,lang,rt::Profile::Desktop)}
fn open_profile(parent:HWND,lang:Lang,profile:rt::Profile)->Result<(),String>{
 if is_open(){unsafe{SetForegroundWindow(WINDOW.with(Cell::get));}return Ok(())}
 if d::RUNTIME.is_none(){return Err(lang.t("Проверенный комплект Windows QEMU пока не доступен. Запуск заблокирован.","The verified Windows QEMU package is unavailable. Launch is blocked.").into())}
 let choices=ram_choices();if choices.is_empty(){return Err(lang.t("Недостаточно доступной памяти.","Insufficient available memory.").into())}
 let selection=rt::memory().and_then(|m|m.default(read_pref())).unwrap_or(choices[0]);let ix=choices.iter().position(|v|*v==selection).unwrap_or(0);
 let h=unsafe{GetModuleHandleW(null())};if !REGISTERED.with(Cell::get){let class_name=wide(CLASS);let c=WNDCLASSW{style:CS_HREDRAW|CS_VREDRAW,lpfnWndProc:Some(wnd),hInstance:h,lpszClassName:class_name.as_ptr(),hCursor:unsafe{LoadCursorW(null_mut(),IDC_ARROW)},..unsafe{std::mem::zeroed()}};if unsafe{RegisterClassW(&c)}==0{return Err("FRACTURE Desktop window class".into())}REGISTERED.with(|v|v.set(true));}
 let title=wide(if profile==rt::Profile::Desktop{"FRACTURE Desktop · Shift+Tab"}else{"FRACTURE QA · FIXED BIOS ONLY · Shift+Tab"});let hw=unsafe{CreateWindowExW(0,wide(CLASS).as_ptr(),title.as_ptr(),WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,CW_USEDEFAULT,CW_USEDEFAULT,1160,760,parent,null_mut(),h,null())};if hw.is_null(){return Err("FRACTURE Desktop window".into())}
 let combo=child(hw,"COMBOBOX","",CBS_DROPDOWNLIST as u32|WS_VSCROLL,32,112,290,320,CHOOSE);let start=child(hw,"BUTTON",lang.t("Запустить","Start"),BS_PUSHBUTTON as u32,32,260,150,38,START);let exit=child(hw,"BUTTON",lang.t("Отмена","Cancel"),BS_PUSHBUTTON as u32,194,260,150,38,EXIT);
 if combo.is_null()||start.is_null()||exit.is_null(){unsafe{DestroyWindow(hw)};return Err("FRACTURE Desktop controls".into())}
 for v in &choices{let text=wide(format!("{:.2} GiB · {} MiB",*v as f64/1024.,v));unsafe{SendMessageW(combo,CB_ADDSTRING,0,text.as_ptr()as LPARAM)};}
 unsafe{SendMessageW(combo,CB_SETCURSEL,ix,0)};WINDOW.with(|w|w.set(hw));VIEW.with(|v|*v.borrow_mut()=Some(View{l:lang,profile,choices,sel:ix,combo,start,exit,worker:None,hud:false,log_open:false,selected:0,full:false,old:unsafe{std::mem::zeroed()},closing:false,keys:BTreeSet::new(),frect:rect(0,0,0,0),hit:[rect(0,0,0,0);4],surface:None,paint_gate:Gate::default(),mapping_valid:false}));
 unsafe{SetTimer(hw,TIMER,100,None);ShowWindow(hw,SW_SHOW);SetFocus(combo)};Ok(())
}

#[cfg(feature="desktop-qa")]
pub(super) fn qa_run()->Result<(),String>{
 open_profile(null_mut(),Lang::Ru,rt::Profile::FixedQa)?;
 // Standalone private smoke loop. No file chooser, no analyzer state.
 unsafe{let mut m:MSG=std::mem::zeroed();while is_open(){let n=GetMessageW(&mut m,null_mut(),0,0);if n<0{return Err("QA event loop".into())}if n==0{break}if !dispatch(&m){TranslateMessage(&m);DispatchMessageW(&m);}}}
 Ok(())
}

#[cfg(feature="desktop-qa")]
pub(super) fn qa_selftest()->Result<(),String>{rt::fixed_selftest().map_err(|e|e.to_string())}
