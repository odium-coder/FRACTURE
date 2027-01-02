//! Native modeless viewer for the pinned benign desktop. No executable chooser.
#[path="desktop_runtime_win.rs"] pub(super) mod rt;
#[path="desktop_paint_policy.rs"] mod paint_policy;
use paint_policy::{Gate,Stamp,frame_changed,surface_supported};
use super::rgb;
use crate::platform::wide;
use odium_fileguard::{desktop as d,desktop_verify as dv,desktop_viewer_policy as vp,locale::Lang,paths};
use std::{cell::{Cell,RefCell},collections::BTreeSet,io::{Read,Write},ptr::{null,null_mut},sync::{Arc,Mutex,atomic::{AtomicBool,Ordering},mpsc::{self,SyncSender,TryRecvError}},thread::{self,JoinHandle},time::{Duration,Instant}};
use windows_sys::Win32::{Foundation::*,Graphics::Gdi::*,System::LibraryLoader::GetModuleHandleW,UI::{Input::KeyboardAndMouse::*,WindowsAndMessaging::*}};
const CLASS:&str="FractureKnownDesktopWindowV1";
const START:usize=711;const CHOOSE:usize=712;const EXIT:usize=713;const TIMER:usize=714;
const SEND_ENTER:usize=715;const HUD_BUTTON:usize=716;const POWER_BUTTON:usize=717;const SCREENSHOT_BUTTON:usize=718;const PACKAGE_SELECT:usize=719;const ACCEL_SELECT:usize=720;
thread_local!{static WINDOW:Cell<HWND>=const{Cell::new(null_mut())};static REGISTERED:Cell<bool>=const{Cell::new(false)};}
pub(super) fn systems_root()->std::io::Result<std::path::PathBuf>{rt::root()}
pub(super) fn readiness()->d::Readiness{rt::readiness()}
pub(super) fn ram_choices()->Vec<u32>{rt::memory().map(d::Memory::choices).unwrap_or_default()}
pub(super) fn is_open()->bool{WINDOW.with(|w|!w.get().is_null())}
pub(super) fn close(){let w=WINDOW.with(Cell::get);if !w.is_null(){unsafe{PostMessageW(w,WM_CLOSE,0,0)};}}
pub(super) fn dispatch(m:&MSG)->bool{
 let win=WINDOW.with(Cell::get);if win.is_null(){return false}
 // Handle every message addressed to this top-level viewer and its
 // descendants here. Main dialog navigation must never consume guest keys.
 let child=unsafe{IsChild(win,m.hwnd)}!=0;if m.hwnd!=win&&!child{return false}
 let mut copy=*m;
 unsafe{
  if child&&IsDialogMessageW(win,&mut copy)!=0{return true}
  // For direct virtual-key commands the guest processes WM_KEYDOWN/UP; do
  // not send those messages through the main app's IsDialogMessage.
  if child{TranslateMessage(&copy);}
  DispatchMessageW(&copy);
 }
 true
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
enum State{Checking,Starting,Running,Powering,Waiting,VerifyingExit,Stopped,Fault}
#[derive(Clone,Copy)]
enum Log{Testing,Image,Ram,Running,Open,Back,Full,Window,Power,GuestEnd,HostEnd,ShutdownEvent,Stopped,Resumed,Reset,Fault,Close,PrefsUnavailable,IngressPrepared,IngressMounted,IngressRejected,IngressRemoved,IngressRetained,IngressCancelled,NetworkBlocked,EnterForwarded,FirstFrame,ShutdownClick,WhpxObserved}
impl Log{fn text(self,l:Lang)->&'static str{match self{
 Self::Testing=>l.t("Проверяем среду и образ","Checking runtime and media"),Self::Image=>l.t("Образ проверен","Media verified"),Self::Ram=>l.t("Память выделена","Guest memory assigned"),Self::Running=>l.t("QMP: ВМ активна","QMP: VM active"),Self::Open=>l.t("Оверлей открыт","Overlay opened"),Self::Back=>l.t("Работа в системе продолжена","Back to desktop"),Self::Full=>l.t("Полный экран","Fullscreen"),Self::Window=>l.t("Оконный режим","Windowed"),Self::Power=>l.t("Запрошено выключение","Shutdown requested"),Self::GuestEnd=>l.t("Гость подтвердил выход","Guest confirmed shutdown"),Self::HostEnd=>l.t("Сеанс остановлен контроллером","Session stopped by controller"),Self::ShutdownEvent=>l.t("QMP: событие выключения, источник не подтверждён","QMP: shutdown event, origin unconfirmed"),Self::Stopped=>l.t("Выполнение приостановлено","Guest paused"),Self::Resumed=>l.t("Выполнение возобновлено","Guest resumed"),Self::Reset=>l.t("Перезапуск гостя","Guest reset"),Self::Fault=>l.t("Сеанс прерван","Session interrupted"),Self::Close=>l.t("Контроллер завершил работу","Controller finished"),Self::PrefsUnavailable=>l.t("Настройку памяти не удалось сохранить","Could not save memory preference"),
 Self::IngressPrepared=>l.t("Готовим входной CD","Preparing inbound CD"),Self::IngressMounted=>l.t("Входной CD: только чтение","Inbound CD: read-only"),Self::IngressRejected=>l.t("Передача не подтверждена","Ingress not confirmed"),Self::IngressRemoved=>l.t("Входной CD удалён","Inbound CD removed"),Self::IngressRetained=>l.t("Входной CD не удалён","Inbound CD retained"),Self::IngressCancelled=>l.t("Передача отменена","Ingress cancelled"),Self::NetworkBlocked=>l.t("Интернет не разрешён","Internet not permitted"),Self::EnterForwarded=>l.t("Enter передан гостю","Enter sent to guest"),Self::FirstFrame=>l.t("Получен первый видеокадр","First video frame received"),Self::ShutdownClick=>l.t("Клик подтверждения передан","Confirmation click sent"),Self::WhpxObserved=>l.t("QMP: WHPX подтверждён","QMP: WHPX observed")}}}
struct Pixels{w:u32,h:u32,bgra:Vec<u32>}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]enum Ingress{Available,Preparing,Mounting,Mounted{files:usize,bytes:usize},Completed{removed:bool},Rejected}
#[derive(Clone,Copy,Debug)]enum IngressNotice{Cancelled,Failed,Retained}
#[derive(Clone,Copy)]struct IngressProgress{phase:u8,progress:odium_fileguard::guest_ingress::streaming::Progress}
#[derive(Clone,Copy)]enum IngressMode{Text,Large}
struct IngressRequest{mode:IngressMode,sources:Vec<std::path::PathBuf>}
fn staging(i:Ingress)->bool{matches!(i,Ingress::Preparing|Ingress::Mounting)}
struct Shared{state:State,failure:Option<String>,ingress:Ingress,ingress_progress:Option<IngressProgress>,ingress_notice:Option<IngressNotice>,shutdown_base:Option<u64>,shutdown_click:Option<vp::ShutdownClick>,shutdown_sent:bool,shutdown_forwarded:bool,guest_shutdown_observed:bool,boot_start:Option<Instant>,qmp_secs:Option<u64>,first_frame_secs:Option<u64>,boot_elapsed:u64,check:Option<dv::Progress>,check_started:Instant,check_alive:Instant,check_ui_second:u64,logs:Vec<Log>,frame:Option<Arc<Pixels>>,frame_revision:u64,log_revision:u64}
impl Shared{fn add(&mut self,l:Log){if self.logs.len()>=100{self.logs.remove(0);}self.logs.push(l);self.log_revision=self.log_revision.wrapping_add(1)}}
struct Worker {imports:SyncSender<IngressRequest>,ingress_cancel:Arc<AtomicBool>,shared:Arc<Mutex<Shared>>,tx:SyncSender<d::Command>,stop:Arc<AtomicBool>,power:Arc<AtomicBool>,enter:Arc<AtomicBool>,release:Arc<AtomicBool>,cursor:Arc<Mutex<Option<(u16,u16)>>>,join:JoinHandle<()>}
fn apply_event(s:&Arc<Mutex<Shared>>,e:d::Event){let l=match e {
 d::Event::Power=>Log::Power,d::Event::GuestShutdown=>Log::GuestEnd,d::Event::HostStop=>Log::HostEnd,d::Event::Stopped=>Log::Stopped,d::Event::Resumed=>Log::Resumed,d::Event::Reset=>Log::Reset,d::Event::ShuttingDown=>Log::ShutdownEvent};if let Ok(mut v)=s.lock(){if e==d::Event::GuestShutdown{v.guest_shutdown_observed=true;}v.add(l)}}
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
 fn start(ram:u32,profile:rt::Profile,accel:d::DesktopAccel,package:Option<odium_fileguard::debian_offline_package::ReviewedHello>)->Self{
  let shared=Arc::new(Mutex::new(Shared{state:State::Checking,failure:None,ingress:Ingress::Available,ingress_progress:None,ingress_notice:None,shutdown_base:None,shutdown_click:None,shutdown_sent:false,shutdown_forwarded:false,guest_shutdown_observed:false,boot_start:None,qmp_secs:None,first_frame_secs:None,boot_elapsed:0,check:None,check_started:Instant::now(),check_alive:Instant::now(),check_ui_second:0,logs:vec![Log::Testing],frame:None,frame_revision:0,log_revision:1}));
  let (tx,rx)=mpsc::sync_channel::<d::Command>(96);let (imports,incoming)=mpsc::sync_channel::<IngressRequest>(1);let ingress_cancel=Arc::new(AtomicBool::new(false));let cancel_ingress=ingress_cancel.clone();let stop=Arc::new(AtomicBool::new(false));let power=Arc::new(AtomicBool::new(false));let enter=Arc::new(AtomicBool::new(false));let release=Arc::new(AtomicBool::new(false));
  let cursor=Arc::new(Mutex::new(None::<(u16,u16)>));let cursor2=cursor.clone();let (s,stop2,power2,enter2,release2)=(shared.clone(),stop.clone(),power.clone(),enter.clone(),release.clone());
  let join=thread::spawn(move||{
   let run=||->std::io::Result<()>{
    let mut check=dv::Check::new(&stop2,|p|if let Ok(mut m)=s.lock(){
      if m.state==State::Checking&&m.check.is_none_or(|prev|prev.accepts(p)&&p!=prev){m.check=Some(p);m.check_alive=Instant::now();m.log_revision=m.log_revision.wrapping_add(1)}
    });
    let a=rt::approve_checked(ram,profile,&mut check)?;
    // Transition under the same state lock with cancellation check, so
    // abandoning a read-only check cannot race another launch.
    {let mut m=s.lock().map_err(|_|d::bad("Desktop state lock"))?;if stop2.load(Ordering::Acquire)||m.state!=State::Checking{return Ok(())}m.state=State::Starting;m.boot_start=Some(Instant::now());m.log_revision=m.log_revision.wrapping_add(1);}
    if stop2.load(Ordering::Acquire){return Ok(())}
    // A known image and complete runtime are locked. Remaining same-user/OS risks are outside scope.
    let mut guest=rt::Guest::start_with_accel(a,ram,accel,&stop2)?;let pref_saved=cfg!(feature="private-gui-acceptance")||cfg!(feature="qemu-windows-clean-dev")||profile!=rt::Profile::Desktop||save_pref(ram).is_ok();
    if let Ok(mut m)=s.lock(){m.qmp_secs=m.boot_start.map(|t|t.elapsed().as_secs());m.add(Log::Image);m.add(Log::Ram);if guest.actual_accel==d::DesktopAccel::WhpxCandidate{m.add(Log::WhpxObserved);}
      if profile==rt::Profile::Package{m.ingress=Ingress::Preparing;m.add(Log::IngressPrepared)}else{m.state=State::Running;m.add(Log::Running)}
      if !pref_saved{m.add(Log::PrefsUnavailable)}}
    let mut events=|e|apply_event(&s,e);let mut held=BTreeSet::<&'static str>::new();let mut mouse=[false;3];let mut mouse_edge=[None::<Instant>;3];let mut power_at=None;let mut last_frame=Instant::now()-Duration::from_secs(1);let mut missed=0;let mut still_frames=0u32;let mut input_at=Instant::now()-Duration::from_secs(3);let mut last_graph=Instant::now();
    let interaction= (||->std::io::Result<()>{
    if profile==rt::Profile::Package{
     if stop2.load(Ordering::Acquire){return Ok(())}
     let chosen=package.ok_or_else(||d::bad("No separately approved reviewed package"))?;
     // Close/cancel shares this exact lock with the one-way commit gate.
     // Once Mounting begins, do not report cancellation of a QMP command
     // already in flight; finish/stop the owned process and clean its CD.
     let commit=||s.lock().ok().is_some_and(|mut m|{
      if stop2.load(Ordering::Acquire)||m.state!=State::Starting||m.ingress!=Ingress::Preparing{return false}
      m.ingress=Ingress::Mounting;m.log_revision=m.log_revision.wrapping_add(1);true
     });
     if let Err(e)=guest.attach_fixed_package(chosen,&stop2,commit,&mut events){
      if let Ok(mut m)=s.lock(){m.ingress=Ingress::Rejected;m.add(if e.kind()==std::io::ErrorKind::Interrupted{Log::IngressCancelled}else{Log::IngressRejected});
       if guest.private_retained(){m.ingress_notice=Some(IngressNotice::Retained);m.add(Log::IngressRetained);}
      }
      if e.kind()==std::io::ErrorKind::Interrupted&&stop2.load(Ordering::Acquire){return Ok(())}return Err(e)
     }
     if let Ok(mut m)=s.lock(){m.ingress=Ingress::Mounted{files:3,bytes:odium_fileguard::debian_package_broker::PACKAGE_SIZE};m.state=State::Running;m.add(Log::IngressMounted);m.add(Log::Running);}
    }else if package.is_some(){return Err(d::bad("Package may not enter ordinary Desktop"))}
    while guest.running()&&!stop2.load(Ordering::Acquire)&&!s.lock().ok().is_some_and(|m|m.guest_shutdown_observed){
     if let Ok(request)=incoming.try_recv(){
      if profile==rt::Profile::Desktop&&power_at.is_none()&&!power2.load(Ordering::Acquire)&&s.lock().ok().is_some_and(|m|m.state==State::Running&&m.ingress==Ingress::Preparing){
       // Do not leave guest keys/buttons held during potentially lengthy
       // streaming. Old input is released before the first source read.
       while rx.try_recv().is_ok(){}
       if let Ok(mut cur)=cursor2.lock(){*cur=None}
       enter2.store(false,Ordering::Release);
       for k in std::mem::take(&mut held){guest.call(d::Command::Key{code:k,down:false},&mut events)?;}
       for (n,b) in [d::MouseButton::Left,d::MouseButton::Right,d::MouseButton::Middle].into_iter().enumerate(){if mouse[n]{guest.call(d::Command::Button{button:b,down:false},&mut events)?;mouse[n]=false}}
       let result=match request.mode{
        IngressMode::Text=>guest.prepare_ingress(&request.sources,&cancel_ingress),
        IngressMode::Large=>guest.prepare_large_ingress(&request.sources,&cancel_ingress,|phase,progress|{
         if let Ok(mut m)=s.lock(){if m.ingress==Ingress::Preparing{m.ingress_progress=Some(IngressProgress{phase,progress});m.log_revision=m.log_revision.wrapping_add(1);}}
        })
       };
       match result{
        Ok(medium)=>{
         let (files,bytes)=(medium.count,medium.payload);
         // Cancellation linearizes under the same lock as transition to
         // Mounting. Once Mounting starts there is no "cancelled" claim.
         let commit=s.lock().ok().is_some_and(|mut m|{
          if !vp::ingress_commit(m.state==State::Running,m.ingress==Ingress::Preparing,power2.load(Ordering::Acquire),cancel_ingress.load(Ordering::Acquire),stop2.load(Ordering::Acquire),true){return false}
          m.ingress=Ingress::Mounting;m.ingress_progress=None;m.log_revision=m.log_revision.wrapping_add(1);true
         });
         if !commit{
          let clean=guest.discard_unattached_ingress(medium,&mut events).is_ok()&&guest.ingress_stage_absent();
          if !clean{guest.retain_private()}
          if let Ok(mut m)=s.lock(){m.ingress=if clean{Ingress::Available}else{Ingress::Rejected};m.ingress_progress=None;m.ingress_notice=Some(if clean{IngressNotice::Cancelled}else{IngressNotice::Retained});m.add(Log::IngressCancelled);if !clean{m.add(Log::IngressRetained);}}
          if !clean{return Err(d::bad("Uncertain private optical stage; stopping owned guest"))}
          if stop2.load(Ordering::Acquire){break}
         }else{
          if let Err(e)=guest.mount_ingress(medium,&stop2,&mut events){if let Ok(mut m)=s.lock(){m.ingress=Ingress::Rejected;m.add(Log::IngressRejected);}return Err(e)}
          if let Ok(mut m)=s.lock(){m.ingress=Ingress::Mounted{files,bytes};m.add(Log::IngressMounted);}
         }
        },
        Err(e)=>{
         let cancelled=cancel_ingress.load(Ordering::Acquire)||e.kind()==std::io::ErrorKind::Interrupted||stop2.load(Ordering::Acquire);
         let clean=guest.ingress_stage_absent();if !clean{guest.retain_private()}
         if let Ok(mut m)=s.lock(){m.ingress=if clean{Ingress::Available}else{Ingress::Rejected};m.ingress_progress=None;m.ingress_notice=Some(if !clean{IngressNotice::Retained}else if cancelled{IngressNotice::Cancelled}else{IngressNotice::Failed});m.add(if cancelled{Log::IngressCancelled}else{Log::IngressRejected});if !clean{m.add(Log::IngressRetained);}}
         if !clean{return Err(d::bad("Uncertain failed private optical stage; stopping owned guest"))}
         if stop2.load(Ordering::Acquire){break}
        }
       }
      }
     }
     if release2.swap(false,Ordering::AcqRel){
      // Discard pending user input when focus changes / HUD opens. Power remains a separate control.
      while rx.try_recv().is_ok(){}
      if let Ok(mut cur)=cursor2.lock(){*cur=None}
      for k in std::mem::take(&mut held){guest.call(d::Command::Key{code:k,down:false},&mut events)?;}
      for (n,b) in [d::MouseButton::Left,d::MouseButton::Right,d::MouseButton::Middle].into_iter().enumerate(){if mouse[n]{guest.call(d::Command::Button{button:b,down:false},&mut events)?;mouse[n]=false}}
     }
     if power2.swap(false,Ordering::AcqRel)&&power_at.is_none(){
      // Never let pre-ACPI queued input leak through after powerdown.
      while rx.try_recv().is_ok(){}
      if let Ok(mut cur)=cursor2.lock(){*cur=None}
      enter2.store(false,Ordering::Release);
      for k in std::mem::take(&mut held){guest.call(d::Command::Key{code:k,down:false},&mut events)?;}
      for (n,b) in [d::MouseButton::Left,d::MouseButton::Right,d::MouseButton::Middle].into_iter().enumerate(){if mouse[n]{guest.call(d::Command::Button{button:b,down:false},&mut events)?;mouse[n]=false}}
      if let Err(e)=guest.call(d::Command::Power,&mut events){if !guest.running(){break}return Err(e)}
      power_at=Some(Instant::now());
      if let Ok(mut m)=s.lock(){m.state=State::Powering;m.shutdown_base=Some(m.frame_revision);m.add(Log::Power)}
     }
     if power_at.is_some_and(|v|v.elapsed()>Duration::from_secs(30)){if let Ok(mut m)=s.lock(){if m.state==State::Powering{m.state=State::Waiting;m.log_revision=m.log_revision.wrapping_add(1);}}}
     // Separate one-shot, view-bound confirmation. No regular key, wheel,
     // motion, import or overlay command may use this path.
     let click=if power_at.is_some()&&!stop2.load(Ordering::Acquire)&&!release2.load(Ordering::Acquire){
       s.lock().ok().and_then(|mut m|{let c=m.shutdown_click.take()?;
        if !vp::click_current(c,m.frame_revision,Instant::now(),matches!(m.state,State::Powering|State::Waiting),m.shutdown_sent){return None}
        m.shutdown_sent=true;m.log_revision=m.log_revision.wrapping_add(1);Some(c)
       })
     }else{None};
     if let Some(c)=click{
      input_at=Instant::now();let down=d::Command::PointerButton{x:c.x,y:c.y,button:d::MouseButton::Left,down:true};
      if let Err(e)=guest.call(down,&mut events){if !guest.running(){break}return Err(e)}
      thread::sleep(vp::CLICK_DWELL);
      if let Err(e)=guest.call(d::Command::Button{button:d::MouseButton::Left,down:false},&mut events){if !guest.running(){break}return Err(e)}
      if let Ok(mut m)=s.lock(){m.shutdown_forwarded=true;m.add(Log::ShutdownClick)}
     }
     // Periodic complete graph observations run in the existing worker,
     // not the UI thread. Do not require running state while shutting down.
     if visual_profile(profile)&&power_at.is_none()&&!power2.load(Ordering::Acquire)&&!stop2.load(Ordering::Acquire)&&last_graph.elapsed()>=Duration::from_secs(5)&&s.lock().ok().is_some_and(|m|m.state==State::Running&&!staging(m.ingress)&&!m.guest_shutdown_observed){
       guest.verify_live_desktop_graph(&mut events)?;last_graph=Instant::now();
     }
     let regular=||power_at.is_none()&&!power2.load(Ordering::Acquire)&&!stop2.load(Ordering::Acquire)&&s.lock().ok().is_some_and(|m|m.state==State::Running&&!staging(m.ingress));
     // Host Enter button is a fixed, explicitly requested key tap. It
     // survives the ordinary mouse/focus input queue flush, never autotypes.
     if enter2.swap(false,Ordering::AcqRel)&&regular(){
       input_at=Instant::now();
       // A focus-loss signal can arrive just after this iteration's cleanup.
       // Release any remaining modifiers/buttons before the explicit tap.
       while rx.try_recv().is_ok(){}
       if let Ok(mut cur)=cursor2.lock(){*cur=None}
       for k in std::mem::take(&mut held){guest.call(d::Command::Key{code:k,down:false},&mut events)?;}
       for (n,b) in [d::MouseButton::Left,d::MouseButton::Right,d::MouseButton::Middle].into_iter().enumerate(){if mouse[n]{guest.call(d::Command::Button{button:b,down:false},&mut events)?;mouse[n]=false}}
       guest.call(d::Command::Key{code:"ret",down:true},&mut events)?;
       guest.call(d::Command::Key{code:"ret",down:false},&mut events)?;
       if let Ok(mut m)=s.lock(){m.add(Log::EnterForwarded)}
     }
     for _ in 0..16 {if release2.load(Ordering::Acquire)||!regular(){break}
      let c=match rx.try_recv(){Ok(c)=>c,Err(TryRecvError::Empty)=>break,Err(TryRecvError::Disconnected)=>{stop2.store(true,Ordering::Relaxed);break}};input_at=Instant::now();
      match c {d::Command::Key{code,down}=>{if down==held.contains(code){continue}guest.call(c,&mut events)?;if down{held.insert(code);}else{held.remove(code);}},d::Command::Pointer{..}|d::Command::Wheel{..}=>{guest.call(c,&mut events)?;},d::Command::PointerButton{button,down,..}=>{let i=match button{d::MouseButton::Left=>0,d::MouseButton::Right=>1,d::MouseButton::Middle=>2};if mouse[i]!=down{
       let delay=vp::remaining_dwell(mouse_edge[i],Instant::now());if !delay.is_zero(){thread::sleep(delay);}
       if release2.load(Ordering::Acquire)||!regular(){break}
       guest.call(c,&mut events)?;mouse[i]=down;mouse_edge[i]=Some(Instant::now())
      }},_=>{}}
     }
     // Only after queued click edges; discard stale motion at the UI edge.
     let point=cursor2.lock().ok().and_then(|mut v|v.take());
     if !release2.load(Ordering::Acquire)&&regular(){if let Some((x,y))=point{input_at=Instant::now();guest.call(d::Command::Pointer{x,y},&mut events)?;}}
     if last_frame.elapsed()>vp::frame_interval(input_at.elapsed(),still_frames,power_at.is_some()){
      match guest.frame(&mut events){
       Ok(f)=>{missed=0;let bgra:Vec<u32>=f.rgb.chunks_exact(3).map(|c|u32::from(c[2])|u32::from(c[1])<<8|u32::from(c[0])<<16).collect();if let Ok(mut m)=s.lock(){if m.first_frame_secs.is_none(){m.first_frame_secs=m.boot_start.map(|t|t.elapsed().as_secs());m.add(Log::FirstFrame)}if m.frame.as_ref().is_none_or(|v|frame_changed(v.w,v.h,&v.bgra,f.width,f.height,&bgra)){m.frame=Some(Arc::new(Pixels{w:f.width,h:f.height,bgra}));m.frame_revision=m.frame_revision.wrapping_add(1);still_frames=0;}else{still_frames=still_frames.saturating_add(1)}}},
       Err(e) if e.kind()==std::io::ErrorKind::TimedOut&&missed<2=>{missed+=1},
       Err(e)=>{if !guest.running(){break}return Err(e)}
      }last_frame=Instant::now()
     }
     thread::sleep(Duration::from_millis(10))
    }Ok(())})();
    // Even a QMP EOF/error during ACPI follows the observed owned-process
    // exit and exact media/runtime cleanup path, not an early return.
    let guest_end=s.lock().ok().is_some_and(|m|m.guest_shutdown_observed);
    if let Ok(mut m)=s.lock(){m.state=State::VerifyingExit;m.log_revision=m.log_revision.wrapping_add(1);}
    let _clean_exit=guest_end&&guest.wait_for_exit(Duration::from_secs(5));
    guest.stop(&mut events);
    if let Err(e)=guest.stopped_and_runtime_verified().and_then(|_|guest.verify_original_optical_after_exit()){
      if guest.has_ingress(){if let Ok(mut m)=s.lock(){m.ingress=Ingress::Completed{removed:false};m.ingress_progress=None;m.add(Log::IngressRetained);}}
      return Err(e)
    }
    if guest.has_ingress(){let cleanup=guest.finish_ingress();let removed=cleanup.is_ok();if let Ok(mut m)=s.lock(){m.ingress=Ingress::Completed{removed};m.add(if removed{Log::IngressRemoved}else{Log::IngressRetained});}cleanup?;}
    if guest.private_retained(){return Err(d::bad("Private Desktop staging retained; cleanup not established"))}
    guest.authorize_ordinary_cleanup()?;
    // Do not turn a real graph/identity/cleanup error into success simply
    // because the controlled process exited. A benign guest shutdown
    // event still has its own observed evidence and successful cleanup.
    interaction
   };
   let result=run();if let Ok(mut m)=s.lock(){if m.frame.take().is_some(){m.frame_revision=m.frame_revision.wrapping_add(1)}if m.state!=State::Fault{m.state=if result.is_ok(){State::Stopped}else{if let Err(e)=&result{m.failure=Some(odium_fileguard::analysis::sanitize_display(&e.to_string(),200));}m.add(Log::Fault);State::Fault};}m.add(Log::Close)}
  });Self{imports,ingress_cancel,shared,tx,stop,power,enter,release,cursor,join}
 }
 fn send(&self,c:d::Command){if let d::Command::Pointer{x,y}=c{if let Ok(mut p)=self.cursor.lock(){*p=Some((x,y))}return}if matches!(c,d::Command::PointerButton{..}){if let Ok(mut p)=self.cursor.lock(){*p=None}}if self.tx.try_send(c).is_err(){self.release.store(true,Ordering::Release)}}
}
impl Drop for Worker{fn drop(&mut self){self.ingress_cancel.store(true,Ordering::Release);self.stop.store(true,Ordering::Release)}}
struct View{l:Lang,profile:rt::Profile,accel:d::DesktopAccel,choices:Vec<u32>,sel:usize,combo:HWND,start:HWND,exit:HWND,accel_button:HWND,package_button:HWND,package:Option<odium_fileguard::debian_offline_package::ReviewedHello>,toolbar:[HWND;4],worker:Option<Worker>,hud:bool,log_open:bool,selected:i32,full:bool,old:WINDOWPLACEMENT,closing:bool,shutdown_arm:Option<vp::ShutdownArm>,mouse_capture:u8,keys:BTreeSet<&'static str>,frect:RECT,hit:[RECT;7],surface:Option<BackBuffer>,paint_gate:Gate,mapping_valid:bool}
thread_local!{static VIEW:RefCell<Option<View>>=const{RefCell::new(None)};}
fn rect(l:i32,t:i32,r:i32,b:i32)->RECT{RECT{left:l,top:t,right:r,bottom:b}}
fn contains(r:RECT,x:i32,y:i32)->bool{x>=r.left&&x<r.right&&y>=r.top&&y<r.bottom}
fn msg(hw:HWND,lang:Lang,text:&str)->bool{(unsafe{MessageBoxW(hw,wide(text).as_ptr(),wide(lang.t("FRACTURE · Мини-система","FRACTURE · Desktop")).as_ptr(),MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2)})==IDYES}
fn key(code:u32)->Option<&'static str>{Some(match code{0x41=>"a",0x42=>"b",0x43=>"c",0x44=>"d",0x45=>"e",0x46=>"f",0x47=>"g",0x48=>"h",0x49=>"i",0x4a=>"j",0x4b=>"k",0x4c=>"l",0x4d=>"m",0x4e=>"n",0x4f=>"o",0x50=>"p",0x51=>"q",0x52=>"r",0x53=>"s",0x54=>"t",0x55=>"u",0x56=>"v",0x57=>"w",0x58=>"x",0x59=>"y",0x5a=>"z",0x30=>"0",0x31=>"1",0x32=>"2",0x33=>"3",0x34=>"4",0x35=>"5",0x36=>"6",0x37=>"7",0x38=>"8",0x39=>"9",0x0d=>"ret",0x1b=>"esc",0x20=>"spc",0x09=>"tab",0x08=>"backspace",0x2e=>"delete",0x24=>"home",0x23=>"end",0x21=>"pgup",0x22=>"pgdn",0x25=>"left",0x27=>"right",0x26=>"up",0x28=>"down",0x10=>"shift",0x11=>"ctrl",0x12=>"alt",0xbd=>"minus",0xbb=>"equal",0xdb=>"bracket_left",0xdd=>"bracket_right",0xba=>"semicolon",0xde=>"apostrophe",0xc0=>"grave",0xdc=>"backslash",0xbc=>"comma",0xbe=>"dot",0xbf=>"slash",0x14=>"caps_lock",0x2d=>"insert",0x70=>"f1",0x71=>"f2",0x72=>"f3",0x73=>"f4",0x74=>"f5",0x75=>"f6",0x76=>"f7",0x77=>"f8",0x78=>"f9",0x79=>"f10",_=>return None})}
fn with<R>(f:impl FnOnce(&mut View)->R)->Option<R>{VIEW.with(|v|v.try_borrow_mut().ok().and_then(|mut v|v.as_mut().map(f)))}
fn release(v:&mut View){v.keys.clear();v.mouse_capture=0;v.shutdown_arm=None;if let Some(w)=&v.worker{w.enter.store(false,Ordering::Release);w.release.store(true,Ordering::Release);if let Ok(mut m)=w.shared.lock(){m.shutdown_click=None;}}}
fn visual_profile(p:rt::Profile)->bool{matches!(p,rt::Profile::Desktop|rt::Profile::Package)}
fn toolbar_geometry(v:&View,w:i32,h:i32)->vp::Toolbar{
 vp::Toolbar::new(w,h,v.worker.is_some(),cfg!(feature="qemu-windows-clean-dev")&&visual_profile(v.profile))
}
fn guest_input_ready(v:&View)->bool{
 v.worker.as_ref().and_then(|w|w.shared.lock().ok().map(|s|vp::guest_input(s.state==State::Running&&!staging(s.ingress),s.frame.is_some(),v.mapping_valid,v.hud,v.closing))).unwrap_or(false)
}
fn presented_revision(v:&View)->Option<u64>{v.mapping_valid.then(||v.surface.as_ref()?.stamp.map(|s|s.frame_revision)).flatten()}
fn shutdown_offer(v:&View,m:&Shared)->bool{
 vp::shutdown_offer(matches!(m.state,State::Powering|State::Waiting),m.shutdown_base,m.frame_revision,presented_revision(v),m.shutdown_sent||m.shutdown_click.is_some(),!v.hud&&!v.closing&&m.frame.is_some())
}
fn sync_toolbar(v:&View){
 let Some(w)=&v.worker else{return};
 let (running,waiting,stopping,frame,preparing,offer,armed,pending,sent,forwarded)=w.shared.lock().ok().map(|s|(s.state==State::Running,s.state==State::Waiting,matches!(s.state,State::Powering|State::Waiting),s.frame.is_some(),staging(s.ingress),shutdown_offer(v,&s),v.shutdown_arm.is_some_and(|a|a.current(s.frame_revision,Instant::now())),s.shutdown_click.is_some(),s.shutdown_sent,s.shutdown_forwarded)).unwrap_or((false,false,false,false,false,false,false,false,false,false));
 let enabled=[(running&&!preparing&&frame&&v.mapping_valid&&!v.hud&&!v.closing&&!w.enter.load(Ordering::Acquire))||(offer&&!armed),!v.closing&&!preparing,
     ((running&&!preparing)||waiting)&&!v.closing,
     v.mapping_valid&&v.surface.as_ref().is_some_and(|b|b.stamp.is_some())&&!v.closing];
 let names=[if stopping{
       if forwarded{v.l.t("Клик передан","Click sent")}else if pending||sent{v.l.t("Передаём клик…","Sending click…")}else if armed&&offer{v.l.t("Кликните «Выключить»","Click Shutdown")}else{v.l.t("Клик «Выключить»…","Shutdown click…")}
     }else{v.l.t("Enter → гостю","Enter → guest")},if preparing{v.l.t("Передача…","Transfer…")}else if v.hud{v.l.t("Рабочий стол","Back to desktop")}else{v.l.t("Оверлей","Overlay")},
     if waiting{v.l.t("Завершить","Force stop")}else{v.l.t("Выключить","Shut down")},
     v.l.t("Снимок F12…","Screenshot F12…")];
 for i in 0..4{if !v.toolbar[i].is_null(){let _=super::native_button_state::sync(v.toolbar[i],names[i],enabled[i]);}}
}
fn place_toolbar(hw:HWND,v:&View){
 let mut r=rect(0,0,0,0);if unsafe{GetClientRect(hw,&mut r)}==0{return}
 let layout=toolbar_geometry(v,r.right,r.bottom);
 for (b,bounds) in v.toolbar.iter().zip(layout.buttons){
  if b.is_null(){continue}
  unsafe{if let Some(r)=bounds{MoveWindow(*b,r.x,r.y,r.w,r.h,1);ShowWindow(*b,SW_SHOW);}else{ShowWindow(*b,SW_HIDE);}}
 }sync_toolbar(v)
}
fn toggle(v:&mut View){if v.worker.as_ref().and_then(|w|w.shared.lock().ok().map(|s|staging(s.ingress))).unwrap_or(false){return}suspend_pointer_mapping(v);v.paint_gate.reexposed();v.hud=!v.hud;if let Some(w)=&v.worker{if let Ok(mut s)=w.shared.lock(){s.add(if v.hud{Log::Open}else{Log::Back})}}}
fn full(hw:HWND,v:&mut View){suspend_pointer_mapping(v);v.paint_gate.reexposed();unsafe{
 if !v.full{v.old.length=std::mem::size_of::<WINDOWPLACEMENT>()as u32;if GetWindowPlacement(hw,&mut v.old)==0{return}let h=MonitorFromWindow(hw,MONITOR_DEFAULTTONEAREST);let mut m:MONITORINFO=std::mem::zeroed();m.cbSize=std::mem::size_of::<MONITORINFO>()as u32;if GetMonitorInfoW(h,&mut m)==0{return}let r=m.rcMonitor;SetWindowLongPtrW(hw,GWL_STYLE,(WS_POPUP|WS_VISIBLE|WS_CLIPCHILDREN)as isize);SetWindowPos(hw,null_mut(),r.left,r.top,r.right-r.left,r.bottom-r.top,SWP_FRAMECHANGED|SWP_NOZORDER);v.full=true;}else{SetWindowLongPtrW(hw,GWL_STYLE,(WS_OVERLAPPEDWINDOW|WS_VISIBLE|WS_CLIPCHILDREN)as isize);SetWindowPlacement(hw,&v.old);SetWindowPos(hw,null_mut(),0,0,0,0,SWP_FRAMECHANGED|SWP_NOZORDER|SWP_NOMOVE|SWP_NOSIZE);v.full=false;}
 }release(v);if let Some(w)=&v.worker{if let Ok(mut s)=w.shared.lock(){s.add(if v.full{Log::Full}else{Log::Window})}}}
#[derive(Clone,Copy)]enum Action{Power,Network,Ingress,LargeIngress,#[cfg(feature="qemu-windows-clean-dev")] Capture}
fn action(hw:HWND,v:&mut View,i:i32)->Option<Action>{match i{0=>v.log_open=!v.log_open,1=>full(hw,v),2=>return Some(Action::Power),3=>toggle(v),4=>return Some(Action::Network),5=>return Some(Action::Ingress),6=>return Some(Action::LargeIngress),_=>{}}None}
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
 #[cfg(feature="qemu-windows-clean-dev")]
 fn qa_bmp(&self)->std::io::Result<Vec<u8>>{
  use odium_fileguard::qa_frame_export as export;
  if self.stamp.is_none(){return Err(d::bad("No presented QA frame"))}
  let pixels=export::pixel_count(self.w as u32,self.h as u32).ok_or_else(||d::bad("QA frame too large"))?;
  unsafe{
   // Copy only the application's own completed memory bitmap. Never get a
   // desktop/window screen DC, and never copy pixels from other applications.
   let dc=CreateCompatibleDC(self.dc);if dc.is_null(){return Err(d::bad("QA copy DC"))}
   let mut b:BITMAPINFO=std::mem::zeroed();b.bmiHeader.biSize=std::mem::size_of::<BITMAPINFOHEADER>()as u32;
   b.bmiHeader.biWidth=self.w;b.bmiHeader.biHeight=-self.h;b.bmiHeader.biPlanes=1;b.bmiHeader.biBitCount=32;b.bmiHeader.biCompression=BI_RGB;
   let mut bits=null_mut();let bitmap=CreateDIBSection(dc,&b,DIB_RGB_COLORS,&mut bits,null_mut(),0);
   if bitmap.is_null()||bits.is_null(){if !bitmap.is_null(){DeleteObject(bitmap);}DeleteDC(dc);return Err(d::bad("QA copy bitmap"))}
   let old=SelectObject(dc,bitmap);
   if !valid_selected(old){DeleteObject(bitmap);DeleteDC(dc);return Err(d::bad("QA copy selection"))}
   let result=if BitBlt(dc,0,0,self.w,self.h,self.dc,0,0,SRCCOPY)!=0&&GdiFlush()!=0{
    export::bmp(self.w as u32,self.h as u32,std::slice::from_raw_parts(bits.cast::<u8>(),pixels*4))
   }else{Err(d::bad("QA bitmap copy failed"))};
   SelectObject(dc,old);DeleteObject(bitmap);DeleteDC(dc);result
  }
 }
 fn present(&self,front:HDC,w:i32,h:i32)->bool{if self.stamp.is_none()||!surface_supported(w,h){return false}
  unsafe{if self.w==w&&self.h==h{BitBlt(front,0,0,w,h,self.dc,0,0,SRCCOPY)!=0}
   else{SetStretchBltMode(front,COLORONCOLOR);StretchBlt(front,0,0,w,h,self.dc,0,0,self.w,self.h,SRCCOPY)!=0}}
 }
}
impl Drop for BackBuffer{fn drop(&mut self){unsafe{SelectObject(self.dc,self.old);DeleteObject(self.bitmap);DeleteDC(self.dc);}}}
struct Snapshot{state:State,failure:Option<String>,ingress:Ingress,ingress_progress:Option<IngressProgress>,ingress_notice:Option<IngressNotice>,ingress_cancelled:bool,check:Option<dv::Progress>,check_elapsed:u64,check_silence:u64,boot_elapsed:u64,qmp_secs:Option<u64>,first_frame_secs:Option<u64>,frame:Option<Arc<Pixels>>,logs:Vec<Log>}
impl View{
 fn visual_stamp(&self,s:Option<&Shared>,w:i32,h:i32)->Stamp{
  let(state,fr,lr,ended)=s.map(|v|(v.state as u8+1,v.frame_revision,v.log_revision,matches!(v.state,State::Stopped|State::Fault))).unwrap_or((0,0,0,false));
  let visible_status=s.filter(|m|matches!(m.state,State::Checking|State::Starting)||(m.state==State::Running&&m.frame.is_none())||self.hud||ended).map_or(0,|m|m.log_revision);
  Stamp::build(w,h,fr,state,lr,self.hud||ended,self.log_open,self.full,self.selected).with_visible_status(visible_status)
 }
 fn snapshot(&self,w:i32,h:i32)->(Stamp,Option<Snapshot>){
  if let Some(worker)=&self.worker{if let Ok(m)=worker.shared.lock(){
   let stamp=self.visual_stamp(Some(&m),w,h);
   return(stamp,Some(Snapshot{state:m.state,failure:m.failure.clone(),ingress:m.ingress,ingress_progress:m.ingress_progress,ingress_notice:m.ingress_notice,ingress_cancelled:worker.ingress_cancel.load(Ordering::Acquire),check:m.check,check_elapsed:m.check_started.elapsed().as_secs(),check_silence:m.check_alive.elapsed().as_secs(),boot_elapsed:m.boot_elapsed,qmp_secs:m.qmp_secs,first_frame_secs:m.first_frame_secs,frame:m.frame.clone(),logs:m.logs.clone()}))
  }}(self.visual_stamp(None,w,h),None)
 }
}
fn invalidate_if_changed(hw:HWND){let mut r=rect(0,0,0,0);
 if unsafe{GetClientRect(hw,&mut r)}==0{return}
 let request=with(|v|{
  let h=toolbar_geometry(v,r.right,r.bottom).viewport_height;
  let stamp=if let Some(worker)=&v.worker {match worker.shared.lock(){Ok(m)=>v.visual_stamp(Some(&m),r.right,h),Err(_)=>v.visual_stamp(None,r.right,h)}}else{v.visual_stamp(None,r.right,h)};
  v.paint_gate.request(stamp,Instant::now())
 }).unwrap_or(false);
 if request{unsafe{InvalidateRect(hw,null(),0)};}
}
fn state_text(s:State,l:Lang)->&'static str{match s{State::Checking=>l.t("Проверяем образ и среду…","Checking image and runtime…"),State::Starting=>l.t("Запускаем проверенную среду…","Starting verified components…"),State::Running=>l.t("ВМ выполняется","VM executing"),State::Powering=>l.t("Выключение…","Shutting down…"),State::Waiting=>l.t("Ожидаем выключения","Waiting for shutdown"),State::VerifyingExit=>l.t("Проверяем завершение и файлы…","Checking exit and runtime…"),State::Stopped=>l.t("Сеанс завершён","Session ended"),State::Fault=>l.t("Не удалось продолжить сеанс","Desktop unavailable")}}
fn compose(dc:HDC,v:&mut View,snap:Option<&Snapshot>,w:i32,h:i32)->bool{unsafe{
 if !surface_supported(w,h){return false}let mut ok=fill(dc,rect(0,0,w,h),rgb(9,10,13));
  if v.worker.is_some(){
  if let Some(snap)=snap{let state=snap.state;let frame=&snap.frame;let logs=&snap.logs;
   if let Some(f)=frame.as_ref(){let fw=f.w as i64;let fh=f.h as i64;let sw=w.min((h as i64*fw/fh)as i32);let sh=(sw as i64*fh/fw)as i32;let x=(w-sw)/2;let y=(h-sh)/2;v.frect=rect(x,y,x+sw,y+sh);
    let mut b:BITMAPINFO=std::mem::zeroed();b.bmiHeader.biSize=std::mem::size_of::<BITMAPINFOHEADER>()as u32;b.bmiHeader.biWidth=f.w as i32;b.bmiHeader.biHeight=-(f.h as i32);b.bmiHeader.biPlanes=1;b.bmiHeader.biBitCount=32;b.bmiHeader.biCompression=BI_RGB;
    SetStretchBltMode(dc,COLORONCOLOR);let drawn=StretchDIBits(dc,x,y,sw,sh,0,0,f.w as i32,f.h as i32,f.bgra.as_ptr().cast(),&b,DIB_RGB_COLORS,SRCCOPY);ok &= drawn!=0&&drawn!=GDI_ERROR;
   }else{v.frect=rect(0,0,0,0);ok &= label(dc,state_text(state,v.l),rect(30,90,w-30,120),20,true,rgb(235,237,241));ok &= label(dc,v.l.t("Shift+Tab — оверлей","Shift+Tab — overlay"),rect(30,126,w-30,152),15,false,rgb(150,155,166));
     if matches!(state,State::Starting|State::Running){
      ok &= label(dc,&format!("{} {:02}:{:02} · {}",v.l.t("Запуск","Boot"),snap.boot_elapsed/60,snap.boot_elapsed%60,v.accel.label()),rect(30,170,w-30,200),16,true,rgb(195,200,205));
      ok &= label(dc,if state==State::Starting{v.l.t("Ожидаем проверку QMP и памяти.","Waiting for QMP and memory checks.")}else{v.l.t("ВМ активна; ожидаем видеокадр. Рабочий стол ещё не подтверждён.","VM active; waiting for video. Desktop not confirmed.")},rect(30,210,w-30,248),15,false,rgb(195,200,205));
     }
     if state==State::Fault{
      if v.accel==d::DesktopAccel::WhpxCandidate{ok &= label(dc,v.l.t("WHPX не прошёл проверку в этом сеансе. TCG не запускался автоматически.","WHPX failed this session’s checks. TCG was not started automatically."),rect(285,170,w-24,204),15,true,rgb(246,181,178));}
      if let Some(reason)=&snap.failure{ok &= label(dc,reason,rect(285,210,w-24,240),14,false,rgb(195,200,205));}
     }
     if state==State::Checking{
      let elapsed=format!("{} {:02}:{:02}",v.l.t("Прошло","Elapsed"),snap.check_elapsed/60,snap.check_elapsed%60);
      let elapsed=if snap.check_silence>=4{format!("{elapsed} · {} {} {}",v.l.t("Нет чтения","No read"),snap.check_silence,v.l.t("с","s"))}else{elapsed};
      if let Some(p)=snap.check{
       let (amount,_)=p.labels(v.l);
       ok &= label(dc,p.phase.title(v.l),rect(30,170,w-30,200),16,true,rgb(235,237,241));
       ok &= fill(dc,rect(30,212,w-30,222),rgb(42,45,50));
       if p.total>0{let n=((w-60)as u64*p.bytes/p.total)as i32;if n>0{ok &= fill(dc,rect(30,212,30+n,222),rgb(180,217,197));}}
       ok &= label(dc,&amount,rect(30,230,w-30,258),15,false,rgb(195,200,205));
      }else{
       ok &= label(dc,v.l.t("Ожидаем ответ локального диска…","Waiting for local disk read…"),rect(30,170,w-30,200),16,true,rgb(235,237,241));
       ok &= fill(dc,rect(30,212,w-30,222),rgb(42,45,50));
      }
      ok &= label(dc,&elapsed,rect(30,260,w-30,290),15,false,rgb(195,200,205));
      ok &= label(dc,v.l.t("Закройте окно, чтобы отменить проверку","Close this window to cancel verification"),rect(30,300,w-30,330),15,false,rgb(160,166,177));
     }
    }
   if v.hud||matches!(state,State::Stopped|State::Fault){
    #[cfg(feature="qemu-windows-clean-dev")]{
      ok &= panel(dc,rect(14,h-46,268,h-14));
      ok &= label(dc,v.l.t("F12 · сохранить кадр QA","F12 · save QA frame"),rect(25,h-44,258,h-16),14,false,rgb(213,220,227));
    }
    let bar=rect(14,12,w-14,66);ok &= panel(dc,bar);ok &= label(dc,if v.profile==rt::Profile::Package{"PKG · Debian"}else if v.profile==rt::Profile::Desktop{"FRACTURE"}else{"QA · BIOS"},rect(26,20,156,58),19,true,rgb(237,239,241));
    let names=[if v.log_open{v.l.t("Скрыть журнал","Hide logs")}else{v.l.t("Журнал","Logs")},if v.full{v.l.t("В окно","Windowed")}else{v.l.t("На весь экран","Fullscreen")},if state==State::Waiting{v.l.t("Завершить","Force stop")}else{v.l.t("Выключить","Shut down")},v.l.t("Закрыть оверлей","Close overlay")];
    let bw=((w-196)/4).clamp(90,153);for i in 0..4{let x=w-24-(4-i as i32)*bw;let b=rect(x,20,x+bw-6,58);v.hit[i]=b;ok &= fill(dc,b,if v.selected==i as i32{rgb(45,50,61)}else{rgb(25,28,33)});ok &= label(dc,names[i],rect(x+8,20,x+bw-12,58),14,false,if i==2{rgb(246,181,178)}else{rgb(231,234,240)});}
    let inf=rect(14,78,268,142);ok &= panel(dc,inf);ok &= label(dc,state_text(state,v.l),rect(25,84,260,108),15,true,rgb(162,222,186));let qmp=snap.qmp_secs.map(|n|format!("{n}s")).unwrap_or("—".into());
    let frame=snap.first_frame_secs.map(|n|format!("{n}s")).unwrap_or("—".into());
    ok &= label(dc,&format!("{} · {:.2} GiB · {:02}:{:02}",v.accel.label(),v.choices[v.sel]as f64/1024.,snap.boot_elapsed/60,snap.boot_elapsed%60),rect(25,108,260,128),13,false,rgb(224,229,236));
    ok &= label(dc,&format!("QMP {qmp} · {} {frame}",v.l.t("Кадр","Frame")),rect(25,126,260,142),12,false,rgb(190,197,207));
    // A fixed no-NIC session never presents a green online state. Asking
    // for Internet opens an explanation, not unrestricted host forwarding.
    let net=rect(14,152,268,190);v.hit[4]=net;ok &= fill(dc,net,if v.selected==4{rgb(45,50,61)}else{rgb(25,28,33)});
    ok &= label(dc,odium_fileguard::guest_ingress::NetworkState::Offline.label(v.l),rect(25,152,258,190),15,true,rgb(224,229,236));
    let inbound=rect(14,198,268,236);v.hit[5]=inbound;v.hit[6]=rect(0,0,0,0);
    let may_import=state==State::Running&&v.profile==rt::Profile::Desktop;
    ok &= fill(dc,inbound,if v.selected==5{rgb(45,50,61)}else{rgb(25,28,33)});
    let files=match snap.ingress{
      Ingress::Available if may_import=>v.l.t("Текст до 4 MiB →","Text up to 4 MiB →"),
      Ingress::Available=>v.l.t("Передача недоступна","Ingress unavailable"),
      Ingress::Preparing if snap.ingress_cancelled=>v.l.t("Отмена / очистка…","Cancelling / cleanup…"),
      Ingress::Preparing=>v.l.t("Отменить передачу","Cancel transfer"),
      Ingress::Mounting=>v.l.t("Подключаем CD…","Mounting CD…"),
      Ingress::Mounted{..} if v.profile==rt::Profile::Package=>v.l.t("Пакетный CD · чтение","Package CD · read only"),
      Ingress::Mounted{..}=>v.l.t("CD доступен · чтение","CD mounted · read only"),
      Ingress::Completed{removed:true}=>v.l.t("Входной CD удалён","Inbound CD removed"),
      Ingress::Completed{removed:false}=>v.l.t("Входной CD сохранён","Inbound CD retained"),
      Ingress::Rejected=>v.l.t("Передача не подтверждена","Ingress not confirmed")
    };
    ok &= label(dc,files,rect(25,198,258,236),14,true,if may_import{rgb(224,229,236)}else{rgb(150,155,166)});
    if may_import&&snap.ingress==Ingress::Available&&cfg!(feature="desktop-large-ingress-dev"){
      let data=rect(14,242,268,280);v.hit[6]=data;
      ok &= fill(dc,data,if v.selected==6{rgb(45,50,61)}else{rgb(25,28,33)});
      ok &= label(dc,v.l.t("Файлы до 1 GiB →","Files up to 1 GiB →"),rect(25,242,258,280),14,true,rgb(224,229,236));
      let note=match snap.ingress_notice{Some(IngressNotice::Cancelled)=>v.l.t("Отменено. Можно повторить.","Cancelled. You can retry."),Some(IngressNotice::Failed)=>v.l.t("Ошибка: формат, размер или место.","Failed: format, size or disk space."),_=>v.l.t("Только известные безопасные данные.","Known-benign data only.")};
      ok &= label(dc,note,rect(25,284,260,306),12,false,rgb(170,181,193));
    }else if may_import&&snap.ingress==Ingress::Available{
      let note=match snap.ingress_notice{Some(IngressNotice::Cancelled)=>v.l.t("Отменено. Можно повторить.","Cancelled. You can retry."),Some(IngressNotice::Failed)=>v.l.t("Ошибка: формат, размер или место.","Failed: format, size or disk space."),_=>""};
      ok &= label(dc,note,rect(25,242,260,266),12,false,rgb(170,181,193));
    }
    if matches!(snap.ingress_notice,Some(IngressNotice::Retained))&&snap.ingress==Ingress::Rejected{ok &= label(dc,v.l.t("Остаток сохранён. Новый сеанс.","Staging retained. Start new session."),rect(25,242,260,266),12,false,rgb(246,181,178));}
    if snap.ingress==Ingress::Preparing{
      ok &= panel(dc,rect(14,242,268,316));
      if let Some(progress)=snap.ingress_progress{
       let label_text=match progress.phase{0=>v.l.t("Копирование данных","Copy data"),1=>v.l.t("Проверка записи · 1/2","Verify writing · 1/2"),_=>v.l.t("Проверка CD · 2/2","Verify CD · 2/2")};
       let p=progress.progress;ok &= label(dc,label_text,rect(25,244,258,265),14,true,rgb(224,229,236));
       let line=format!("{:.2} / {:.2} MiB",p.bytes as f64/1048576.,p.total as f64/1048576.);
       ok &= label(dc,&line,rect(25,266,258,287),13,false,rgb(224,229,236));
       ok &= fill(dc,rect(25,294,258,304),rgb(42,45,50));
       let n=if p.total==0{0}else{(233u64*p.bytes.min(p.total)/p.total)as i32};if n>0{ok &= fill(dc,rect(25,294,25+n,304),rgb(180,217,197));}
      }else{ok &= label(dc,v.l.t("Проверяем файлы и свободное место…","Checking files and free space…"),rect(25,248,258,278),13,false,rgb(224,229,236));}
    }
    if let Ingress::Mounted{files,bytes}=snap.ingress{ok &= panel(dc,rect(14,240,268,286));ok &= label(dc,&format!("{}: {files} · {}",v.l.t("Файлы","Files"),if bytes<1048576{format!("{bytes} B")}else{format!("{:.2} MiB",bytes as f64/1048576.)}),rect(25,244,258,266),14,false,rgb(190,222,200));ok &= label(dc,if v.profile==rt::Profile::Package{odium_fileguard::debian_package_broker::PACKAGE_VOLUME_LABEL}else{"FRACTURE_INBOUND"},rect(25,265,258,286),13,false,rgb(180,190,201));}
    if v.log_open{let j=rect(w-320,78,w-14,334.min(h-14));ok &= panel(dc,j);ok &= label(dc,v.l.t("Что происходит","Session events"),rect(w-307,88,w-28,112),16,true,rgb(238,240,244));for (i,l) in logs.iter().rev().take(7).rev().enumerate(){let y=120+i as i32*27;ok &= label(dc,l.text(v.l),rect(w-307,y,w-28,y+25),14,false,rgb(222,226,232));}}
   }
  }
 }else{
  ok &= label(dc,v.l.t("Память мини-системы","Desktop memory"),rect(32,30,w-24,70),28,true,rgb(236,239,244));ok &= label(dc,v.l.t("Доступная RAM проверяется перед запуском.","Available memory is rechecked before launch."),rect(32,78,w-20,107),16,false,rgb(180,186,196));ok &= label(dc,if v.profile==rt::Profile::Package{v.l.t("Выбран проверенный GNU hello. Свежая VM без NIC, отдельный CD, обычный импорт отключён.","Reviewed GNU hello selected. Fresh VM, no NIC, dedicated CD; generic imports disabled.")}else if v.profile==rt::Profile::Desktop{v.l.t("Проверенные Debian и CD оформления. Сеть выкл.; входной CD через оверлей.","Pinned Debian and theme CD. Network off; inbound CD via overlay.")}else{v.l.t("QA: маленький BIOS-образ. Это НЕ Debian и НЕ Windows.","QA: small BIOS fixture. Not Debian and not Windows.")},rect(32,164,w-20,198),14,false,rgb(180,186,196));ok &= label(dc,v.l.t("Это демонстрационная среда, а не проверенная песочница вредоносных программ.","Preview environment, not a verified malware sandbox."),rect(32,206,w-20,240),14,false,rgb(180,186,196));}

 ok
}}
fn suspend_pointer_mapping(v:&mut View){
 v.mapping_valid=false;v.frect=rect(0,0,0,0);v.hit=[rect(0,0,0,0);7];release(v);
}
fn paint(hw:HWND,v:&mut View){unsafe{
 let mut p:PAINTSTRUCT=std::mem::zeroed();let front=BeginPaint(hw,&mut p);if front.is_null(){return}
 let mut r=rect(0,0,0,0);let got=GetClientRect(hw,&mut r)!=0;
 let w=r.right;let h=toolbar_geometry(v,w,r.bottom).viewport_height;
 if v.worker.is_some()&&h<r.bottom{let _=fill(front,rect(0,h,w,r.bottom),rgb(12,14,18));}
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
 let data=with(|v|{let w=v.worker.as_ref()?;let m=w.shared.lock().ok()?;if staging(m.ingress){return None}Some((v.l,m.state))}).flatten();let Some((l,state))=data else{return};
 if !matches!(state,State::Running|State::Waiting){return}
 let text=if state==State::Waiting{l.t("Прервать сеанс? Несохранённая работа будет потеряна.","Force stop? Unsaved guest work will be lost.")}else{l.t("Выключить мини-систему? Изменения гостя не сохраняются. Если появится окно XFCE, нажмите «Клик Выключить» в нижней панели, затем один раз кнопку выключения в госте.","Shutdown desktop? Guest changes are lost. If XFCE shows a dialogue, use Shutdown click on the bottom toolbar, then click the shutdown button in the guest once.")};
 if msg(hw,l,text){with(|v|{release(v);if let Some(w)=&v.worker{if let Ok(mut m)=w.shared.lock(){
   if m.state!=state||staging(m.ingress){return}
   if state==State::Waiting{w.stop.store(true,Ordering::Release)}else{m.state=State::Powering;m.log_revision=m.log_revision.wrapping_add(1);w.power.store(true,Ordering::Release)}
  }}});}
 // Return focus to guest viewport for explicit visual confirmation; normal
 // keys/input remain blocked throughout shutdown.
 unsafe{if GetForegroundWindow()==hw{SetFocus(hw);}}
}
#[cfg(feature="qemu-windows-clean-dev")]
fn qa_save_frame(hw:HWND){
 use windows_sys::Win32::UI::Controls::Dialogs::*;
 use std::path::PathBuf;
 // Copy the exact last successfully presented client surface before showing
 // any picker; never read the screen, host desktop, or guest filesystem.
 let Some((l,image))=with(|v|{
  if !visual_profile(v.profile)||v.worker.is_none()||!v.mapping_valid{return None}
  let mut r=rect(0,0,0,0);if unsafe{GetClientRect(hw,&mut r)}==0{return None}
  let back=v.surface.as_ref()?;if back.w!=r.right||back.h!=toolbar_geometry(v,r.right,r.bottom).viewport_height{return None}
  Some((v.l,back.qa_bmp()))
 }).flatten()else{return};
 let image=match image{Ok(v)=>v,Err(e)=>{unsafe{MessageBoxW(hw,wide(&e.to_string()).as_ptr(),wide("FRACTURE QA").as_ptr(),MB_OK|MB_ICONWARNING);}return}};
 let filter=wide("BMP image (*.bmp)\0*.bmp\0\0");let title=wide(l.t("Сохранить собственный кадр FRACTURE QA","Save FRACTURE QA's own rendered frame"));
 let ext=wide("bmp");let stamp=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis();
 let name=wide(format!("FRACTURE-Desktop-QA-{stamp}.bmp"));let mut buf=vec![0u16;32768];buf[..name.len()].copy_from_slice(&name);
 let mut spec:OPENFILENAMEW=unsafe{std::mem::zeroed()};spec.lStructSize=std::mem::size_of::<OPENFILENAMEW>()as u32;spec.hwndOwner=hw;
 spec.lpstrFilter=filter.as_ptr();spec.lpstrFile=buf.as_mut_ptr();spec.nMaxFile=buf.len()as u32;spec.lpstrTitle=title.as_ptr();spec.lpstrDefExt=ext.as_ptr();
 spec.Flags=OFN_EXPLORER|OFN_NOCHANGEDIR|OFN_NODEREFERENCELINKS|OFN_PATHMUSTEXIST|OFN_DONTADDTORECENT;
 if unsafe{GetSaveFileNameW(&mut spec)}==0{return}
 let path=PathBuf::from(crate::platform::from_wide(&buf));
 let result=if path.extension().and_then(|v|v.to_str()).is_some_and(|v|v.eq_ignore_ascii_case("bmp")){
  paths::create_verified_local(&path,|f|f.write_all(&image))
 }else{Err(d::bad("Expected new BMP path"))};
 let text=if result.is_ok(){l.t("Кадр QA сохранён. Это собственный отрисованный кадр гостевой области, не весь рабочий стол хоста.","QA frame saved. Own rendered guest viewport only, not the full host desktop.")}else{l.t("Кадр не сохранён: выберите новый локальный BMP; существующие файлы не заменяются.","Frame not saved: choose a new local BMP; existing files are never replaced.")};
 unsafe{MessageBoxW(hw,wide(text).as_ptr(),wide("FRACTURE QA").as_ptr(),MB_OK|if result.is_ok(){MB_ICONINFORMATION}else{MB_ICONWARNING});}
}
fn perform_action(hw:HWND,action:Action){
 match action{
  Action::Power=>confirm_power(hw),
  #[cfg(feature="qemu-windows-clean-dev")] Action::Capture=>qa_save_frame(hw),
  Action::Network=>{
    let l=with(|v|v.l).unwrap_or(Lang::En);
    with(|v|if let Some(w)=&v.worker{if let Ok(mut m)=w.shared.lock(){m.add(Log::NetworkBlocked)}});
    // Status only: no native network or package backend. The ordinary
    // desktop and both clean data ingress flows remain no-NIC.
    let mounted=with(|v|v.profile==rt::Profile::Package&&v.worker.as_ref().and_then(|w|w.shared.lock().ok().map(|s|matches!(s.ingress,Ingress::Mounted{..}))).unwrap_or(false)).unwrap_or(false);
    super::debian_package_status::show(hw,l,mounted);
  },
  Action::Ingress|Action::LargeIngress=>{
    let large=matches!(action,Action::LargeIngress);if large&&!cfg!(feature="desktop-large-ingress-dev"){return}
    // Text slot doubles as explicit Cancel while preparing, never after
    // transition to mount/commit. Synchronize cancel with worker's gate.
    let cancelled=with(|v|v.worker.as_ref().and_then(|w|w.shared.lock().ok().map(|mut m|{
      if !large&&v.hud&&m.ingress==Ingress::Preparing{w.ingress_cancel.store(true,Ordering::Release);m.log_revision=m.log_revision.wrapping_add(1);true}else{false}
    })).unwrap_or(false)).unwrap_or(false);
    if cancelled{return}
    let info=with(|v|{
      let w=v.worker.as_ref()?;let m=w.shared.lock().ok()?;
      (v.profile==rt::Profile::Desktop&&v.hud&&m.state==State::Running&&m.ingress==Ingress::Available).then_some(v.l)
    }).flatten();let Some(l)=info else{return};
    let picked=if large{crate::platform::choose_ingress_data_files(hw,l)}else{crate::platform::choose_ingress_text_files(hw,l)};
    let sources=match picked{Ok(Some(v))=>v,Ok(None)=>return,Err(_)=>{unsafe{MessageBoxW(hw,wide(l.t("Не удалось выбрать файлы.","Could not select files.")).as_ptr(),wide("FRACTURE").as_ptr(),MB_OK|MB_ICONWARNING);}return}};
    let consent=if large{
      l.t("Передать данные, безопасность которых вы точно знаете (до 8 файлов, всего 1 GiB)? Фильтр расширений и размера не проверяет содержимое и может не распознать переименованный EXE или опасный архив. Будет создан одноразовый CD только для чтения, имена FILE0001.* и MANIFEST.TXT с размерами/SHA-256. Файлы не запускаются и архивы не распаковываются. Исполняемые файлы и неизвестные образцы запрещены. Требуется место под CD и ещё 2 GiB свободно. Обратной передачи нет.",
          "Transfer data YOU KNOW is benign (up to 8 files, 1 GiB total)? The extension/size filter is not content scanning and may not detect a renamed executable or unsafe archive. A one-session read-only CD uses FILE0001.* names and MANIFEST.TXT with sizes/SHA-256. No file execution or archive extraction. Executables and unknown samples are forbidden. Space for the CD plus 2 GiB free is required. No return transfer.")
    }else{l.t("Передать только выбранные заведомо безопасные UTF-8 .txt (до 8 файлов, всего до 4 MiB)? Будет создан одноразовый CD FRACTURE_INBOUND только для чтения, FILE0001.TXT и т. д. Хост-папки, буфер обмена и передача обратно отсутствуют. Один CD на сеанс, не для неизвестных программ.",
          "Transfer only selected known-benign UTF-8 .txt files (up to 8, total 4 MiB)? A one-session read-only FRACTURE_INBOUND CD is created, FILE0001.TXT etc. No host folders, clipboard or return transfer. One CD per session; not for unknown programs.")};
    if !msg(hw,l,consent){return}
    with(|v|if v.profile==rt::Profile::Desktop&&v.hud{release(v);if let Some(w)=&v.worker{if let Ok(mut m)=w.shared.lock(){
      if m.state==State::Running&&m.ingress==Ingress::Available{
       w.ingress_cancel.store(false,Ordering::Release);m.ingress_progress=None;m.ingress_notice=None;
       let request=IngressRequest{mode:if large{IngressMode::Large}else{IngressMode::Text},sources};
       if w.imports.try_send(request).is_ok(){m.ingress=Ingress::Preparing;m.add(Log::IngressPrepared)}else{m.ingress=Ingress::Rejected;m.add(Log::IngressRejected)}
      }
    }}});
  }
 }
}
fn choose_whpx_candidate(hw:HWND){
 if !cfg!(feature="debian-whpx-qa"){return}
 let data=with(|v|if v.worker.is_none()&&visual_profile(v.profile){Some((v.l,v.accel))}else{None}).flatten();
 let Some((l,accel))=data else{return};
 let next=if accel==d::DesktopAccel::WhpxCandidate{d::DesktopAccel::Tcg}else{
  if !msg(hw,l,l.t("Debian WHPX (Preview): в отдельной нативной проверке уже наблюдался XFCE. Этот сеанс самостоятельно проверяет ускорение, RAM и полный граф CD до и после продолжения ВМ. Без NIC и автоматического перехода на TCG. Выбрать WHPX?","Debian WHPX (Preview): XFCE was observed in a separate native test. This session independently checks acceleration, RAM and the complete CD graph before and after VM resume. No NIC or automatic TCG fallback. Select WHPX?")){return}
  d::DesktopAccel::WhpxCandidate
 };
 with(|v|if v.worker.is_none(){v.accel=next;v.paint_gate.reexposed();let _=super::native_button_state::sync(v.accel_button,if next==d::DesktopAccel::WhpxCandidate{l.t("WHPX · выбран","WHPX · selected")}else{l.t("TCG · выбрать WHPX…","TCG · choose WHPX…")},true);});
 invalidate_if_changed(hw)
}
fn choose_reviewed_hello(hw:HWND){
 use windows_sys::Win32::UI::Controls::Dialogs::*;
 use odium_fileguard::{debian_offline_package as p,debian_package_broker as b};
 use std::path::PathBuf;
 if !cfg!(feature="debian-offline-package-dev")||!p::available(){return}
 let info=with(|v|if v.worker.is_none()&&visual_profile(v.profile){Some((v.l,v.profile))}else{None}).flatten();
 let Some((l,profile))=info else{return};
 if profile==rt::Profile::Package{
  with(|v|if v.worker.is_none(){v.package=None;v.profile=rt::Profile::Desktop;v.paint_gate.reexposed();let _=super::native_button_state::sync(v.package_button,l.t("Пакет Debian…","Debian package…"),true);unsafe{SetWindowTextW(hw,wide("FRACTURE Desktop · Debian Live").as_ptr());}});
  invalidate_if_changed(hw);return
 }
 let mut buf=vec![0u16;32768];let name=wide(b::PACKAGE_FILENAME);buf[..name.len()].copy_from_slice(&name);
 let filter=wide("Reviewed Debian hello (hello_2.10-5_amd64.deb)\0hello_2.10-5_amd64.deb\0\0");
 let title=wide(l.t("Выберите точный официальный пакет GNU hello","Choose the exact official GNU hello package"));
 let mut spec:OPENFILENAMEW=unsafe{std::mem::zeroed()};spec.lStructSize=std::mem::size_of::<OPENFILENAMEW>()as u32;spec.hwndOwner=hw;
 spec.lpstrFilter=filter.as_ptr();spec.lpstrFile=buf.as_mut_ptr();spec.nMaxFile=buf.len()as u32;spec.lpstrTitle=title.as_ptr();
 spec.Flags=OFN_EXPLORER|OFN_NOCHANGEDIR|OFN_NODEREFERENCELINKS|OFN_PATHMUSTEXIST|OFN_FILEMUSTEXIST|OFN_DONTADDTORECENT;
 if unsafe{GetOpenFileNameW(&mut spec)}==0{return}
 let path=PathBuf::from(crate::platform::from_wide(&buf));
 let reviewed=(||->std::io::Result<p::ReviewedHello>{
  if path.file_name().and_then(|s|s.to_str())!=Some(b::PACKAGE_FILENAME){return Err(d::bad("Exact official package filename required"))}
  let f=paths::open_local_file(&path)?;if f.metadata()?.len()!=b::PACKAGE_SIZE as u64{return Err(d::bad("Official package size mismatch"))}
  p::ReviewedHello::from_exact_reader(f)
 })();
 let Ok(reviewed)=reviewed else{unsafe{MessageBoxW(hw,wide(l.t("Пакет не совпадает с независимо проверенным официальным GNU hello. Выберите точный файл; ничего не запущено.","The selected package does not match the independently reviewed official GNU hello. Choose the exact file; nothing was launched.")).as_ptr(),wide("FRACTURE").as_ptr(),MB_OK|MB_ICONWARNING);}return};
 if !msg(hw,l,l.t("Точное соответствие подписанному официальному GNU hello подтверждено. Подключить его CD только для чтения в отдельном новом Debian Live сеансе без сети и обычного импорта? Установка в госте ещё не подтверждена и выполняется только вручную; на хосте пакет не запускается.","The exact match to signed official GNU hello is verified. Attach its read-only CD in a separate fresh Debian Live session, without network or generic import? Guest installation has not been confirmed and is manual only; nothing runs on the host.")){return}
 with(|v|if v.worker.is_none()&&v.profile==rt::Profile::Desktop{
   v.package=Some(reviewed);v.profile=rt::Profile::Package;v.paint_gate.reexposed();let _=super::native_button_state::sync(v.package_button,l.t("Обычный Desktop","Normal Desktop"),true);
   unsafe{SetWindowTextW(hw,wide("FRACTURE Desktop · Debian Package").as_ptr());}
 });
 invalidate_if_changed(hw)
}
unsafe extern "system" fn wnd(hw:HWND,message:u32,wp:WPARAM,lp:LPARAM)->LRESULT{
 match message{
 WM_ERASEBKGND=>1,
 WM_DRAWITEM=>super::dark_dialog::owner_draw(lp).unwrap_or(0),
 WM_PAINT=>{if with(|v|paint(hw,v)).is_none(){unsafe{let mut p:PAINTSTRUCT=std::mem::zeroed();if !BeginPaint(hw,&mut p).is_null(){EndPaint(hw,&p);}}}0},
 WM_SIZE=>{with(|v|{v.paint_gate.reexposed();suspend_pointer_mapping(v);place_toolbar(hw,v)});invalidate_if_changed(hw);0},
 WM_TIMER=>{let close=with(|v|{if let Some(w)=&v.worker{
    if let Ok(mut m)=w.shared.lock(){if let Some(t)=m.boot_start{
      if matches!(m.state,State::Starting|State::Running|State::Powering|State::Waiting){let sec=t.elapsed().as_secs();if sec!=m.boot_elapsed{m.boot_elapsed=sec;m.log_revision=m.log_revision.wrapping_add(1)}}
     } if m.state==State::Checking{
     let second=m.check_started.elapsed().as_secs();
     if second!=m.check_ui_second{m.check_ui_second=second;m.log_revision=m.log_revision.wrapping_add(1);}
     if dv::abandon(false,m.check_started.elapsed(),m.check_alive.elapsed()).is_some(){
      w.stop.store(true,Ordering::Release);m.state=State::Fault;m.add(Log::Fault);
     }
    }}
    if w.join.is_finished()&&v.closing{return true}}sync_toolbar(v);false}).unwrap_or(false);if close{unsafe{DestroyWindow(hw)};}else{invalidate_if_changed(hw);}0},
 WM_COMMAND=>{
  let id=wp&0xffff;
  if id==START{let began=with(|v|{
    if v.worker.is_some(){return false}let ix=unsafe{SendMessageW(v.combo,CB_GETCURSEL,0,0)};if ix<0{return false}
    v.sel=ix as usize;let Some(&ram)=v.choices.get(v.sel)else{return false};if rt::memory().is_none_or(|m|!m.permits(ram)){return false}
    if v.profile==rt::Profile::Package&&(v.package.is_none()||!odium_fileguard::debian_offline_package::available()){return false}
    v.worker=Some(Worker::start(ram,v.profile,v.accel,v.package.take()));suspend_pointer_mapping(v);v.paint_gate.reexposed();
    unsafe{ShowWindow(v.combo,SW_HIDE);ShowWindow(v.start,SW_HIDE);ShowWindow(v.exit,SW_HIDE);if !v.accel_button.is_null(){ShowWindow(v.accel_button,SW_HIDE);}if !v.package_button.is_null(){ShowWindow(v.package_button,SW_HIDE);}}
    place_toolbar(hw,v);true
   }).unwrap_or(false);
   if began{unsafe{SetFocus(hw);InvalidateRect(hw,null(),0);}}
  }else if id==EXIT{unsafe{PostMessageW(hw,WM_CLOSE,0,0)};}else if id==PACKAGE_SELECT&&wp>>16==0{choose_reviewed_hello(hw);}else if id==ACCEL_SELECT&&wp>>16==0{choose_whpx_candidate(hw);}
  else if id==SEND_ENTER&&wp>>16==0{
   // Native control can arm only one guest-confirmation click, or send
   // a normal Enter tap while the VM is not stopping.
   unsafe{SetFocus(hw);}
   with(|v|{
    if guest_input_ready(v){release(v);if let Some(w)=&v.worker{w.enter.store(true,Ordering::Release);}return}
    let offer=v.worker.as_ref().and_then(|w|w.shared.lock().ok().and_then(|m|shutdown_offer(v,&m).then_some(m.frame_revision)));
    if let Some(revision)=offer{v.shutdown_arm=Some(vp::ShutdownArm::new(revision,Instant::now()));}
   });
   with(|v|sync_toolbar(v));
  }else if id==HUD_BUTTON&&wp>>16==0{
   with(|v|if v.worker.is_some()&&!v.closing{unsafe{ReleaseCapture()};toggle(v);sync_toolbar(v);});
   unsafe{SetFocus(hw);}
  }else if id==POWER_BUTTON&&wp>>16==0{confirm_power(hw);}
  else if id==SCREENSHOT_BUTTON&&wp>>16==0{
   #[cfg(feature="qemu-windows-clean-dev")]{qa_save_frame(hw);unsafe{if GetForegroundWindow()==hw{SetFocus(hw);}}}
  }
  invalidate_if_changed(hw);0
 },
 WM_KEYDOWN|WM_SYSKEYDOWN|WM_KEYUP|WM_SYSKEYUP=>{
  let down=message==WM_KEYDOWN||message==WM_SYSKEYDOWN;let repeated=down&&(lp&(1<<30))!=0;let k=wp as u32;
  let selected=with(|v|{if v.worker.is_none(){return None}let chord=down&&!repeated&&k==VK_TAB as u32&&(unsafe{GetKeyState(VK_SHIFT as i32)}<0);
   if chord{unsafe{ReleaseCapture()};toggle(v);return None}if down&&!repeated&&k==VK_F11 as u32{full(hw,v);return None}
   #[cfg(feature="qemu-windows-clean-dev")]
   if down&&!repeated&&k==VK_F12 as u32{release(v);return Some(Action::Capture)}
   if v.hud{if down&&!repeated {if k==VK_ESCAPE as u32{toggle(v)}else if k==VK_TAB as u32{v.selected=(v.selected+1)%7}else if k==VK_RETURN as u32||k==VK_SPACE as u32{let i=v.selected;return action(hw,v,i)}}return None}
   if !guest_input_ready(v){return None}if let Some(code)=key(k){if down{if !repeated&&v.keys.insert(code){if let Some(w)=&v.worker{w.send(d::Command::Key{code,down:true})}}}else if v.keys.remove(code){if let Some(w)=&v.worker{w.send(d::Command::Key{code,down:false})}}}None}).flatten();
  if let Some(a)=selected{perform_action(hw,a)}invalidate_if_changed(hw);0
 },
 WM_MOUSEMOVE|WM_LBUTTONDOWN|WM_LBUTTONDBLCLK|WM_LBUTTONUP|WM_RBUTTONDOWN|WM_RBUTTONDBLCLK|WM_RBUTTONUP|WM_MBUTTONDOWN|WM_MBUTTONDBLCLK|WM_MBUTTONUP=>{
  let (x,y)=mouse_xy(lp);
  let left_down=message==WM_LBUTTONDOWN; // double-click must not confirm shutdown twice
  let normal_down=matches!(message,WM_LBUTTONDOWN|WM_LBUTTONDBLCLK|WM_RBUTTONDOWN|WM_RBUTTONDBLCLK|WM_MBUTTONDOWN|WM_MBUTTONDBLCLK);
  if normal_down&&with(|v|guest_input_ready(v)&&contains(v.frect,x,y)).unwrap_or(false){unsafe{if GetFocus()!=hw{SetFocus(hw);}}}
  let mut release_capture=false;
  let selected=with(|v|{
   if v.worker.is_none()||!v.mapping_valid{return None}
   if v.hud{if message==WM_LBUTTONUP{for i in 0..7{if contains(v.hit[i],x,y){v.selected=i as i32;return action(hw,v,i as i32)}}}return None}
   let r=v.frect;let viewport=vp::Rect{x:r.left,y:r.top,w:r.right-r.left,h:r.bottom-r.top};
   if !guest_input_ready(v){
    // Human must explicitly arm from toolbar, then click visible guest's
    // shutdown option once. No keyboard, right button, scrolling or drag.
    let focused=unsafe{GetForegroundWindow()==hw&&GetFocus()==hw};
    if !focused{v.shutdown_arm=None;return None}
    if let Some(w)=&v.worker{if let Ok(mut m)=w.shared.lock(){
      if !shutdown_offer(v,&m){v.shutdown_arm=None;return None}
      if left_down&&contains(r,x,y){
       if let Some(arm)=&mut v.shutdown_arm{if !arm.press(m.frame_revision,Instant::now(),x,y){v.shutdown_arm=None}}
      }else if message==WM_LBUTTONUP{
       if let Some(arm)=v.shutdown_arm.take(){if let Some(c)=arm.finish(m.frame_revision,Instant::now(),x,y,viewport){m.shutdown_click=Some(c);m.log_revision=m.log_revision.wrapping_add(1);}}
      }else if message!=WM_MOUSEMOVE{v.shutdown_arm=None}
    }}
    return None
   }
   let edge=match message{
     WM_LBUTTONDOWN|WM_LBUTTONDBLCLK=>Some((d::MouseButton::Left,true,1)),WM_LBUTTONUP=>Some((d::MouseButton::Left,false,1)),
     WM_RBUTTONDOWN|WM_RBUTTONDBLCLK=>Some((d::MouseButton::Right,true,2)),WM_RBUTTONUP=>Some((d::MouseButton::Right,false,2)),
     WM_MBUTTONDOWN|WM_MBUTTONDBLCLK=>Some((d::MouseButton::Middle,true,4)),WM_MBUTTONUP=>Some((d::MouseButton::Middle,false,4)),_=>None};
   if let Some((gx,gy))=vp::pointer_position(viewport,x,y){
    if let Some(w)=&v.worker{if let Some((button,down,bit))=edge{
      if down{if v.mouse_capture&bit!=0{return None}v.mouse_capture|=bit;unsafe{SetCapture(hw);}}
      else{if v.mouse_capture&bit==0{return None}v.mouse_capture&=!bit;release_capture=v.mouse_capture==0;}
      w.send(d::Command::PointerButton{x:gx,y:gy,button,down});
     }else{w.send(d::Command::Pointer{x:gx,y:gy});}}
   }else if edge.is_some_and(|(_,down,_)|!down){release(v);release_capture=true;}
   None
  }).flatten();
  // An ordinary completed click must not flush its own queued up edge.
  // Unexpected capture loss while a button is held still releases everything.
  if release_capture{unsafe{if GetCapture()==hw{ReleaseCapture();}}}
  if let Some(a)=selected{perform_action(hw,a)}
  with(|v|sync_toolbar(v));invalidate_if_changed(hw);0
 },
 WM_MOUSEWHEEL=>{with(|v|{if guest_input_ready(v){if let Some(w)=&v.worker{let delta=(wp>>16)as i16;if delta!=0{w.send(d::Command::Wheel{up:delta>0})}}}});0},
 WM_GETMINMAXINFO=>{if lp!=0{unsafe{let m=&mut *(lp as *mut MINMAXINFO);m.ptMinTrackSize.x=770;m.ptMinTrackSize.y=480;}}0},
 WM_KILLFOCUS|WM_CANCELMODE=>{with(release);unsafe{if GetCapture()==hw{ReleaseCapture();}}0},
 WM_CAPTURECHANGED=>{with(|v|{if v.mouse_capture!=0{release(v)}});0},
 WM_CLOSE=>{
  let info=with(|v|(v.l,v.worker.as_ref().is_some_and(|w|!w.join.is_finished()),v.closing));if let Some((l,active,closing))=info{if closing{return 0}if active{if msg(hw,l,l.t("Закрыть сеанс? Изменения гостя будут потеряны.","Close session? Unsaved guest changes will be lost.")){
    let readonly=with(|v|{release(v);v.closing=true;if let Some(w)=&v.worker{
     if let Ok(mut m)=w.shared.lock(){w.ingress_cancel.store(true,Ordering::Release);w.stop.store(true,Ordering::Release);if m.state==State::Checking||m.state==State::Fault{m.state=State::Fault;return true}}
     w.ingress_cancel.store(true,Ordering::Release);w.stop.store(true,Ordering::Release);
    }false}).unwrap_or(false);
    if readonly{unsafe{DestroyWindow(hw)};}
   }return 0}}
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
 let h=unsafe{GetModuleHandleW(null())};if !REGISTERED.with(Cell::get){let class_name=wide(CLASS);let c=WNDCLASSW{style:CS_HREDRAW|CS_VREDRAW|CS_DBLCLKS,lpfnWndProc:Some(wnd),hInstance:h,lpszClassName:class_name.as_ptr(),hCursor:unsafe{LoadCursorW(null_mut(),IDC_ARROW)},..unsafe{std::mem::zeroed()}};if unsafe{RegisterClassW(&c)}==0{return Err("FRACTURE Desktop window class".into())}REGISTERED.with(|v|v.set(true));}
 // A genuine unowned top-level window with an independent taskbar / AX
 // identity. Scope lifetime remains controlled by the main app's explicit
 // desktop_win::close path, not an owner-child HWND relationship.
 let monitor=unsafe{MonitorFromWindow(parent,MONITOR_DEFAULTTONEAREST)};
 let mut area:MONITORINFO=unsafe{std::mem::zeroed()};area.cbSize=std::mem::size_of::<MONITORINFO>()as u32;
 if monitor.is_null()||unsafe{GetMonitorInfoW(monitor,&mut area)}==0{return Err("FRACTURE viewer monitor unavailable".into())}
 let work=area.rcWork;let ww=work.right-work.left;let wh=work.bottom-work.top;
 if ww<770||wh<480{return Err(lang.t("Недостаточно места для окна гостя.","Not enough work area for the guest window.").into())}
 let w=(ww-16).clamp(770,1160);let height=(wh-16).clamp(480,760);
 let title=wide(match profile{rt::Profile::Desktop=>"FRACTURE Desktop · Debian Live",rt::Profile::Package=>"FRACTURE Desktop · Debian Package",#[cfg(feature="desktop-qa")]rt::Profile::FixedQa=>"FRACTURE QA · FIXED BIOS ONLY"});let hw=unsafe{CreateWindowExW(WS_EX_APPWINDOW,wide(CLASS).as_ptr(),title.as_ptr(),WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,work.left+(ww-w)/2,work.top+(wh-height)/2,w,height,null_mut(),null_mut(),h,null())};
 if hw.is_null(){return Err("FRACTURE Desktop window".into())}
 let combo=child(hw,"COMBOBOX","",CBS_DROPDOWNLIST as u32|WS_VSCROLL,32,112,290,320,CHOOSE);let start=child(hw,"BUTTON",lang.t("Запустить","Start"),BS_OWNERDRAW as u32,32,260,150,38,START);let exit=child(hw,"BUTTON",lang.t("Отмена","Cancel"),BS_OWNERDRAW as u32,194,260,150,38,EXIT);
 let accel_button=if profile==rt::Profile::Desktop&&cfg!(feature="debian-whpx-qa"){
  child(hw,"BUTTON",lang.t("TCG · выбрать WHPX…","TCG · choose WHPX…"),BS_OWNERDRAW as u32,356,112,244,34,ACCEL_SELECT)
 }else{null_mut()};
 if profile==rt::Profile::Desktop&&cfg!(feature="debian-whpx-qa")&&accel_button.is_null(){unsafe{DestroyWindow(hw)};return Err("FRACTURE accelerator QA control".into())}
 let package_button=if profile==rt::Profile::Desktop&&cfg!(feature="debian-offline-package-dev")&&odium_fileguard::debian_offline_package::available(){
   child(hw,"BUTTON",lang.t("Пакет Debian…","Debian package…"),BS_OWNERDRAW as u32,356,260,208,38,PACKAGE_SELECT)
 }else{null_mut()};
 if profile==rt::Profile::Desktop&&cfg!(feature="debian-offline-package-dev")&&odium_fileguard::debian_offline_package::available()&&package_button.is_null(){unsafe{DestroyWindow(hw)};return Err("FRACTURE package control".into())}
 let mut toolbar=[null_mut();4];for (i,(id,label)) in [(SEND_ENTER,lang.t("Enter → гостю","Enter → guest")),(HUD_BUTTON,lang.t("Оверлей","Overlay")),(POWER_BUTTON,lang.t("Выключить","Shut down")),(SCREENSHOT_BUTTON,lang.t("Снимок F12…","Screenshot F12…"))].into_iter().enumerate(){
   if i==3&&(!cfg!(feature="qemu-windows-clean-dev")||!visual_profile(profile)){continue}
   toolbar[i]=child(hw,"BUTTON",label,BS_OWNERDRAW as u32,0,0,1,1,id);if !toolbar[i].is_null(){unsafe{ShowWindow(toolbar[i],SW_HIDE);}}
 }
 if combo.is_null()||start.is_null()||exit.is_null()||toolbar[..3].iter().any(|b|b.is_null())||(cfg!(feature="qemu-windows-clean-dev")&&visual_profile(profile)&&toolbar[3].is_null()){unsafe{DestroyWindow(hw)};return Err("FRACTURE Desktop controls".into())}
 for v in &choices{let text=wide(format!("{:.2} GiB · {} MiB",*v as f64/1024.,v));unsafe{SendMessageW(combo,CB_ADDSTRING,0,text.as_ptr()as LPARAM)};}
 unsafe{SendMessageW(combo,CB_SETCURSEL,ix,0)};WINDOW.with(|w|w.set(hw));VIEW.with(|v|*v.borrow_mut()=Some(View{l:lang,profile,accel:d::DesktopAccel::Tcg,choices,sel:ix,combo,start,exit,accel_button,package_button,package:None,toolbar,worker:None,hud:false,log_open:false,selected:0,full:false,old:unsafe{std::mem::zeroed()},closing:false,shutdown_arm:None,mouse_capture:0,keys:BTreeSet::new(),frect:rect(0,0,0,0),hit:[rect(0,0,0,0);7],surface:None,paint_gate:Gate::default(),mapping_valid:false}));
 unsafe{SetTimer(hw,TIMER,100,None);ShowWindow(hw,SW_SHOW);SetForegroundWindow(hw);SetFocus(combo)};Ok(())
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
