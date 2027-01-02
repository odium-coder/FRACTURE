//! Official Windows ISO selection and read-only preflight. Verification only
//! reads bytes and measures local capacity. The separate consent-bound
//! download dialog handles data transfer; the manager must recheck all
//! media, constraints and explicit consent before clean guest execution.
use crate::platform::{self,wide};
use super::{guest_settings::{dword,wordstr,item},dark_dialog as theme,win_volume_picker as volumes};
use odium_fileguard::{locale::Lang,windows_iso_preflight as iso,windows_guest_resources as r,windows_guest_plan::{MediaKey,reviewed_reference},windows_media_ux as ux,qemu_windows_clean as q};
use std::{cell::RefCell,path::{Path,PathBuf},ptr::{null,null_mut},sync::{Arc,atomic::{AtomicBool,AtomicU64,Ordering},mpsc::{self,Receiver,TryRecvError}}};
use windows_sys::Win32::{Foundation::*,System::{LibraryLoader::GetModuleHandleW,SystemInformation::{GetSystemDirectoryW,GlobalMemoryStatusEx,MEMORYSTATUSEX}},
 Storage::FileSystem::{GetDriveTypeW,GetDiskFreeSpaceExW,GetVolumeInformationW},
 UI::{Input::KeyboardAndMouse::EnableWindow,WindowsAndMessaging::*}};
const VOL:i32=1421;const LANG:i32=1422;const SELECT:i32=1423;const FILE:i32=1424;const STATUS:i32=1425;const LINK:i32=1426;const OFFICIAL:i32=1427;
const CREATION_TOOL:i32=1431;const REFRESH_VOLUME:i32=1433;
#[cfg(feature="qemu-windows-clean-dev")]const QEMU_NEXT:i32=1432;const VERIFY:i32=1428;const CANCEL:i32=1429;const NEXT:i32=1430;const TIMER:usize=21;
#[derive(Clone)]pub(super) struct Prechecked {pub volume:char,pub media:MediaKey,pub path:PathBuf}
struct Worker{rx:Receiver<Result<iso::IsoHash,iso::Error>>,cancel:Arc<AtomicBool>,read:Arc<AtomicU64>,total:Arc<AtomicU64>}
struct State{l:Lang,profile:r::Resources,allow_mutation:bool,path:Option<PathBuf>,worker:Option<Worker>,checked:Option<iso::IsoHash>,error:Option<iso::Error>,measured:Option<iso::Space>,prechecked:Option<Prechecked>,choices:Vec<q::VolumeHint>,explicit_volume:Option<char>,initial_media:Option<MediaKey>,#[cfg(feature="qemu-windows-clean-dev")]return_selection:bool,result:Option<Prechecked>,#[cfg(feature="qemu-windows-clean-dev")]qemu_selection:Option<Prechecked>}
const W:u16=360;const H:u16=if cfg!(feature="qemu-windows-clean-dev"){320}else{294};
fn template(l:Lang,point_size:u16)->Vec<u32>{
 let mut x=Vec::new();dword(&mut x,WS_POPUP|WS_CAPTION|WS_SYSMENU|WS_CLIPCHILDREN|((DS_MODALFRAME|DS_CENTER|DS_SETFONT)as u32));dword(&mut x,0);x.extend([14+u16::from(cfg!(feature="windows-guest-admin"))+u16::from(cfg!(feature="qemu-windows-clean-dev")),0,0,W,H,0,0]);wordstr(&mut x,l.t("Windows · Источник и проверка ISO","Windows · Source & ISO verification"));x.push(point_size);wordstr(&mut x,"Segoe UI");let(label,edit,btn,combo)=(0x82,0x81,0x80,0x85);
 item(&mut x,0,12,8,W-24,29,0xffff,label,l.t("Выберите официальный источник или законно полученный локальный ISO. SHA-256 обязателен; нужна отдельная лицензия. Никаких запусков или обходов.","Choose an official source or a lawfully acquired local ISO. SHA-256 and a separate license are required. No execution or bypasses."));
 item(&mut x,WS_BORDER|ES_READONLY as u32|ES_AUTOHSCROLL as u32|WS_TABSTOP,12,39,W-114,15,LINK as u16,edit,ux::OFFICIAL_ISO_URL);
 item(&mut x,WS_TABSTOP|BS_OWNERDRAW as u32,W-96,37,84,19,OFFICIAL as u16,btn,l.t("Источники…","Sources…"));
 item(&mut x,0,12,64,84,12,0xffff,label,l.t("Том для системы:","Guest storage:"));
 let cb=WS_TABSTOP|WS_VSCROLL|CBS_DROPDOWNLIST as u32|CBS_OWNERDRAWFIXED as u32|CBS_HASSTRINGS as u32;
 item(&mut x,cb,102,62,165,100,VOL as u16,combo,"");
 item(&mut x,WS_TABSTOP|BS_OWNERDRAW as u32,273,61,75,19,REFRESH_VOLUME as u16,btn,l.t("Обновить","Refresh"));
 item(&mut x,0,12,88,84,12,0xffff,label,l.t("Версия / язык:","Version / language:"));
 item(&mut x,cb,102,85,W-114,100,LANG as u16,combo,"");
 item(&mut x,WS_TABSTOP|BS_OWNERDRAW as u32,12,112,116,18,SELECT as u16,btn,l.t("Локальный ISO…","Local ISO…"));
 item(&mut x,0,136,113,W-148,14,FILE as u16,label,l.t("Файл не выбран.","No file selected."));
 item(&mut x,WS_BORDER|ES_MULTILINE as u32|ES_READONLY as u32|WS_VSCROLL|WS_TABSTOP,12,136,W-24,95,STATUS as u16,edit,"");
 item(&mut x,WS_TABSTOP|BS_OWNERDRAW as u32,12,238,104,21,VERIFY as u16,btn,l.t("Сверить весь SHA-256","Verify full SHA-256"));
 item(&mut x,WS_TABSTOP|BS_OWNERDRAW as u32,122,238,108,21,CANCEL as u16,btn,l.t("Отмена / закрыть","Cancel / close"));
 if cfg!(feature="windows-guest-admin"){item(&mut x,WS_TABSTOP|BS_OWNERDRAW as u32,238,238,110,21,NEXT as u16,btn,l.t("Hyper-V QA…","Hyper-V QA…"))}
 #[cfg(feature="qemu-windows-clean-dev")]
 item(&mut x,WS_TABSTOP|BS_OWNERDRAW as u32,12,264,W-24,21,QEMU_NEXT as u16,btn,l.t("Использовать ISO для Windows 10 · WHPX…","Use ISO for Windows 10 · WHPX…"));
 item(&mut x,WS_TABSTOP|BS_OWNERDRAW as u32,12,if cfg!(feature="qemu-windows-clean-dev"){292}else{266},W-24,21,CREATION_TOOL as u16,btn,l.t("Альтернатива: страница Media Creation Tool…","Alternative: Media Creation Tool page…"));
 if x.len()%2!=0{x.push(0)}x.chunks_exact(2).map(|w|u32::from(w[0])|(u32::from(w[1])<<16)).collect()
}
fn text(hw:HWND,id:i32,s:&str){unsafe{SetDlgItemTextW(hw,id,wide(s).as_ptr());}}
fn enable(hw:HWND,id:i32,on:bool){unsafe{EnableWindow(GetDlgItem(hw,id),i32::from(on));}}
fn notice(hw:HWND,s:&str){unsafe{MessageBoxW(hw,wide(s).as_ptr(),wide("FRACTURE").as_ptr(),MB_OK|MB_ICONINFORMATION);}}
fn volume(hw:HWND)->Option<char>{volumes::current(hw,VOL)}
fn media(hw:HWND)->Option<MediaKey>{let n=unsafe{SendDlgItemMessageW(hw,LANG,CB_GETCURSEL,0,0)};usize::try_from(n).ok().and_then(|i|iso::LANGUAGES.get(i).copied())}
fn volume_free(root:&[u16],require_ntfs:bool)->Option<u64>{
 if unsafe{GetDriveTypeW(root.as_ptr())}!=3{return None}
 if require_ntfs{let mut fs=[0u16;16];if unsafe{GetVolumeInformationW(root.as_ptr(),null_mut(),0,null_mut(),null_mut(),null_mut(),fs.as_mut_ptr(),fs.len()as u32)}==0{return None}
 let n=fs.iter().position(|x|*x==0)?;if !String::from_utf16(&fs[..n]).ok()?.eq_ignore_ascii_case("NTFS"){return None}}
 let(mut a,mut t,mut f)=(0,0,0);if unsafe{GetDiskFreeSpaceExW(root.as_ptr(),&mut a,&mut t,&mut f)}==0{return None}Some(a.min(f))
}
pub(super) fn measure(v:char)->Option<iso::Space>{
 let mut sys=[0u16;32768];let n=unsafe{GetSystemDirectoryW(sys.as_mut_ptr(),sys.len()as u32)}as usize;
 if n<3||n>=sys.len()||sys[1]!=b':' as u16||sys[2]!=b'\\' as u16{return None}
 let system=[sys[0],sys[1],sys[2],0];
 let mut mem:MEMORYSTATUSEX=unsafe{std::mem::zeroed()};mem.dwLength=std::mem::size_of::<MEMORYSTATUSEX>()as u32;
 if unsafe{GlobalMemoryStatusEx(&mut mem)}==0{return None}
 Some(iso::Space{free:volume_free(&wide(format!("{v}:\\")),true)?,system_free:volume_free(&system,false)?,available_ram_mib:mem.ullAvailPhys/r::MIB})
}
fn refresh_volume_options(hw:HWND,s:&mut State){
 s.choices=volumes::collect();
 let source=s.path.as_deref().and_then(volumes::iso_drive);
 let current=if let Some(manual)=s.explicit_volume{
  s.choices.iter().any(|d|d.volume==manual).then_some(manual)
 }else if let Some(key)=media(hw).filter(|k|cfg!(feature="qemu-windows-clean-dev")&&k.is_win10()){
  q::recommended_setup_volume(&s.choices,key,source,None,s.profile)
 }else{
  source.filter(|v|s.choices.iter().any(|d|d.volume==*v)).or_else(||s.choices.iter().max_by_key(|d|d.free_bytes).map(|d|d.volume))
 };
 volumes::populate(hw,VOL,s.l,&s.choices,current,cfg!(feature="qemu-windows-clean-dev"));
 s.measured=current.and_then(measure);
}
fn worker(path:&Path,k:MediaKey)->std::io::Result<Worker>{
 let path=path.to_path_buf();let(cancel,read,total)=(Arc::new(AtomicBool::new(false)),Arc::new(AtomicU64::new(0)),Arc::new(AtomicU64::new(0)));
 let(c,p,t)=(cancel.clone(),read.clone(),total.clone());let(tx,rx)=mpsc::channel();
 std::thread::Builder::new().name("official-iso-preflight".into()).spawn(move||{
 let run=||->Result<iso::IsoHash,iso::Error>{
  if path.extension().and_then(|x|x.to_str()).is_none_or(|x|!x.eq_ignore_ascii_case("iso")){return Err(iso::Error::Path)}
  let mut file=odium_fileguard::paths::open_local_file(&path).map_err(|_|iso::Error::Path)?;
  let before=file.metadata().map_err(|_|iso::Error::Read)?;let stamp=before.modified().map_err(|_|iso::Error::Read)?;
  t.store(before.len(),Ordering::Release);
  let result=iso::verify(&mut file,before.len(),k,||c.load(Ordering::Acquire),|n|p.store(n,Ordering::Release))?;
  let after=file.metadata().map_err(|_|iso::Error::Read)?;
  if after.len()!=before.len()||after.modified().map_err(|_|iso::Error::Read)?!=stamp{return Err(iso::Error::Changed)}
  Ok(result)
 };let _=tx.send(run());
 })?;
 Ok(Worker{rx,cancel,read,total})
}
fn refresh(hw:HWND,s:&mut State){
 let l=s.l;let running=s.worker.is_some();
 for id in [VOL,LANG,SELECT,OFFICIAL,REFRESH_VOLUME]{enable(hw,id,!running)}
 enable(hw,CREATION_TOOL,!running&&media(hw).is_some_and(MediaKey::is_win10));
 // SHA verification is independent of a destination. A fixed NTFS volume
 // is necessary only for the separate space/setup preflight.
 enable(hw,VERIFY,!running&&media(hw).is_some()&&s.path.is_some());enable(hw,CANCEL,true);
 s.prechecked=None;
 #[cfg(feature="qemu-windows-clean-dev")]{s.qemu_selection=None;}
 let mut out=format!("{} {} GiB · RAM {} GiB\r\n",l.t("Виртуальный диск:","Virtual disk:"),s.profile.disk_gib,s.profile.ram_mib/1024);
 if !s.allow_mutation{out.push_str(l.t("Debian работает: только просмотр источников и проверка локального ISO. Загрузки/QA — после завершения и повторного открытия.\r\n","Debian is working: sources and local ISO verification only. Download/QA require completion and reopening.\r\n"));}
 if let Some(m)=media(hw).and_then(reviewed_reference){text(hw,LINK,m.landing_page);out.push_str(&format!("{}\r\n{}: {}\r\n",ux::media_label(m.key),l.t("Официальный SHA-256","Official SHA-256"),m.sha256));if m.key.is_win10(){out.push_str(ux::win10_warning(l));out.push_str("\r\n")}}
 if let Some(w)=&s.worker{let n=w.read.load(Ordering::Acquire);let total=w.total.load(Ordering::Acquire);if total>0{out.push_str(&format!("{} {:.2} / {:.2} GiB ({:.1}%)\r\n",l.t("Прочитано:","Read:"),n as f64/r::GIB as f64,total as f64/r::GIB as f64,n as f64*100./total as f64))}
 else{out.push_str(l.t("Открываем локальный файл…\r\n","Opening local file…\r\n"))}
 if w.cancel.load(Ordering::Acquire){out.push_str(l.t("Отмена запрошена; ждём завершения текущего чтения.\r\n","Cancellation requested; waiting for the current read.\r\n"))}
 }else if let Some(h)=&s.checked{
  out.push_str(&format!("{} {:.2} GiB\r\n{} {}\r\n{}\r\n",l.t("Размер:","Size:"),h.size as f64/r::GIB as f64,l.t("Фактический SHA-256:","Actual SHA-256:"),h.actual_sha256,if h.matches{l.t("Хеш совпал с проверенным официальным образом.","Hash matches reviewed official media.")}else{l.t("Хеш НЕ совпал. Импорт заблокирован.","Hash does NOT match. Import blocked.")}));
  if cfg!(feature="windows-guest-admin")||!cfg!(feature="qemu-windows-clean-dev"){
  if let Some(m)=s.measured.and_then(|m|iso::storage(s.profile,h.size,m)){
   let measured=s.measured.unwrap();
   out.push_str(&format!("{}{} {:.2} GiB / {} {:.2} GiB · {} {:.2} GiB\r\n{}: {}\r\n",if cfg!(feature="windows-guest-admin"){l.t("Hyper-V QA (отдельная копия ISO): ","Hyper-V QA (separate ISO copy): ")}else{""},l.t("Свободно","Free"),measured.free as f64/r::GIB as f64,l.t("Бюджет","Budget"),m.required as f64/r::GIB as f64,l.t("системный том","system volume"),measured.system_free as f64/r::GIB as f64,l.t("Предварительная проверка","Preflight"),if m.passes(){l.t("место и RAM подтверждены сейчас","space/RAM confirmed now")}else{l.t("недостаточно места или RAM; импорт заблокирован","insufficient space or RAM; import blocked")}));
   if h.matches&&m.passes(){if let(Some(v),Some(k),Some(p))=(volume(hw),media(hw),s.path.clone()){s.prechecked=Some(Prechecked{volume:v,media:k,path:p});}}
  }else{out.push_str(l.t("Физическое место/NTFS или RAM не подтверждены. Импорт заблокирован.\r\n","Physical space/NTFS or RAM not confirmed. Import blocked.\r\n"))}
  }
  if volume(hw).is_none(){out.push_str(l.t("Выберите доступный фиксированный NTFS том для системы; проверенный ISO при этом не меняется.\r\n","Choose an available fixed NTFS guest volume; the verified ISO is unchanged.\r\n"));}
  #[cfg(feature="qemu-windows-clean-dev")]
  if let (Some(measured),Some(k),Some(v),Some(p))=(s.measured,media(hw),volume(hw),s.path.clone()){
   if k.is_win10()&&h.matches{
    // A fully verified ISO can be handed back to the manager even if space
    // is inadequate, so the user may select another target without another
    // download/hash. This selection NEVER authorizes guest execution.
    s.qemu_selection=Some(Prechecked{volume:v,media:k,path:p});
    match super::qemu_clean_rt::setup_preflight(v,k,q::Profile{resources:s.profile,cores:2}){
     Ok((profile,allocation))=>{
      let need=q::setup_minimum(profile.resources,allocation).unwrap_or(u64::MAX);
      let ok=q::setup_space(profile.resources,measured,allocation);
      out.push_str(&format!("\r\nWindows · WHPX: {} {:.2} GiB / {:.2} GiB · {}\r\n",l.t("Свободно / нужно:","Free / required:"),measured.free as f64/r::GIB as f64,need as f64/r::GIB as f64,if ok{l.t("предпроверка пройдена","preflight passed")}else{l.t("недостаточно места или RAM","insufficient space or RAM")}));
      if allocation.is_some(){out.push_str(l.t("Учтён только измеренный физически выделенный объём собственного незавершённого qcow2; резервы сохраняются.\r\n","Only measured physical allocation of the owned unfinished qcow2 is credited; reserves remain.\r\n"));}
      if !ok{out.push_str(l.t("ISO можно использовать в настройке другого тома; запуск остаётся заблокированным.\r\n","The verified ISO can be used to configure another volume; launch remains blocked.\r\n"));}
      out.push_str(&format!("{} {:.2} GiB / {} GiB · {} {} MiB / {} MiB\r\n",l.t("Система свободно:","System free:"),measured.system_free as f64/r::GIB as f64,r::HOST_RESERVE_GIB,l.t("RAM хоста:","Host RAM:"),measured.available_ram_mib,profile.resources.required_free_ram_mib().unwrap_or(u64::MAX)));
     },
     Err(e)=>out.push_str(&format!("\r\nWindows · WHPX: {} {}\r\n",l.t("Предпроверка слота не подтверждена:","Slot preflight not confirmed:"),odium_fileguard::analysis::sanitize_display(&e.to_string(),180))),
    }
   }
  }
 }else if let Some(e)=s.error{out.push_str(match e{
  iso::Error::Cancelled=>l.t("Проверка отменена. Файл не менялся.\r\n","Verification cancelled. File unchanged.\r\n"),
  iso::Error::Path=>l.t("Нужен обычный локальный .iso на фиксированном диске без ссылок.\r\n","An ordinary local .iso on a fixed disk without links is required.\r\n"),
  iso::Error::Size=>l.t("Неожиданный размер ISO. Импорт заблокирован.\r\n","Unexpected ISO size. Import blocked.\r\n"),
  _=>l.t("Чтение/проверка не подтверждены. Импорт заблокирован.\r\n","Read/verification not confirmed. Import blocked.\r\n")})}
 out.push_str(l.t("Файл не копируется и не запускается. Совпадение SHA не подтверждает лицензию/установку/изоляцию. Для QA импорта требуется повторная проверка.","File not copied or executed. SHA match does not establish license, installation or isolation. QA import rechecks all media."));
 text(hw,STATUS,&out);
 #[cfg(feature="windows-guest-admin")]enable(hw,NEXT,s.allow_mutation&&!running&&s.prechecked.is_some()&&!cfg!(feature="windows-uefi-manager-prototype"));
 #[cfg(feature="qemu-windows-clean-dev")]enable(hw,QEMU_NEXT,s.allow_mutation&&!running&&s.qemu_selection.is_some()&&!cfg!(feature="windows-uefi-manager-prototype"));
}
fn invalidate(s:&mut State){s.checked=None;s.error=None;s.measured=None;s.prechecked=None;#[cfg(feature="qemu-windows-clean-dev")]{s.qemu_selection=None;}}
/// Explicit selection already grants a read-only verification. Prefill the
/// guest volume from the chosen local ISO only if the user has not set one;
/// target remains editable and no VM/download is started by verification.
fn verify_selected(hw:HWND,s:&mut State){
 if s.worker.is_some(){return}
 let(Some(path),Some(k))=(s.path.clone(),media(hw))else{return};
 invalidate(s);s.measured=volume(hw).and_then(measure);
 match worker(&path,k){Ok(w)=>s.worker=Some(w),Err(_)=>s.error=Some(iso::Error::Read)}
}
fn select_iso(hw:HWND,s:&mut State,path:PathBuf){
 text(hw,FILE,&path.file_name().unwrap_or_default().to_string_lossy());
 s.path=Some(path);invalidate(s);refresh_volume_options(hw,s);verify_selected(hw,s);
}

unsafe extern "system" fn dlg(hw:HWND,msg:u32,wp:WPARAM,lp:LPARAM)->isize{
 if let Some(color)=theme::colors(msg,wp,lp){return color}
 if msg==WM_DRAWITEM{return theme::owner_draw(lp).unwrap_or(0)}
 if msg==WM_MEASUREITEM{return theme::measure_combo(hw,lp).unwrap_or(0)}
 if msg==WM_INITDIALOG{
  unsafe{SetWindowLongPtrW(hw,GWLP_USERDATA,lp);}
  if !theme::initialize(hw){unsafe{EndDialog(hw,-2);}return 1}
  theme::fit_combo(hw,LANG);theme::fit_combo(hw,VOL);
  let cell=unsafe{&*(lp as *const RefCell<State>)};let Ok(mut s)=cell.try_borrow_mut()else{return 0};
  #[cfg(feature="qemu-windows-clean-dev")]let only_win10=s.return_selection;
  #[cfg(not(feature="qemu-windows-clean-dev"))]let only_win10=false;
  for k in iso::LANGUAGES.into_iter().filter(|k|!only_win10||k.is_win10()){let w=wide(ux::media_label(k));unsafe{SendDlgItemMessageW(hw,LANG,CB_ADDSTRING,0,w.as_ptr()as LPARAM);}}
  let initial=s.initial_media.filter(|k|!only_win10||k.is_win10()).and_then(|key|iso::LANGUAGES.iter().position(|v|*v==key)).unwrap_or(if matches!(s.l,Lang::Ru){0}else{1});
  unsafe{SendDlgItemMessageW(hw,LANG,CB_SETCURSEL,initial,0);SetTimer(hw,TIMER,150,None);}
  refresh_volume_options(hw,&mut s);refresh(hw,&mut s);return 1
 }
 let p=unsafe{GetWindowLongPtrW(hw,GWLP_USERDATA)}as *const RefCell<State>;if p.is_null(){return 0}let cell=unsafe{&*p};let Ok(mut s)=cell.try_borrow_mut()else{return 0};let l=s.l;
 if msg==WM_TIMER{
  if let Some(w)=&s.worker{
   match w.rx.try_recv(){Ok(ans)=>{s.worker=None;match ans{Ok(h)=>{s.checked=Some(h);s.measured=volume(hw).and_then(measure)},Err(e)=>s.error=Some(e)}},Err(TryRecvError::Disconnected)=>{s.worker=None;s.error=Some(iso::Error::Read)},Err(TryRecvError::Empty)=>{}}
   refresh(hw,&mut s);
  }return 1
 }
 if msg==WM_CLOSE{
  if let Some(w)=&s.worker{w.cancel.store(true,Ordering::Release);refresh(hw,&mut s);return 1}
  unsafe{KillTimer(hw,TIMER);EndDialog(hw,0);}return 1
 }
 if msg==WM_COMMAND{
  let id=(wp&0xffff)as i32;let n=(wp>>16)as u32;
  if id==CANCEL||id==IDCANCEL{if let Some(w)=&s.worker{w.cancel.store(true,Ordering::Release);refresh(hw,&mut s)}else{unsafe{KillTimer(hw,TIMER);EndDialog(hw,0);}}return 1}
  if s.worker.is_some(){return 1}
  if id==VOL&&n==CBN_SELCHANGE as u32{
   // Respect an explicit choice even when insufficient; another drive is a
   // suggestion only. A changed target does not change the verified ISO.
   s.explicit_volume=volume(hw);s.measured=volume(hw).and_then(measure);
   if s.checked.is_none()&&s.path.is_some(){verify_selected(hw,&mut s)}
   refresh(hw,&mut s);return 1
  }
  if id==REFRESH_VOLUME&&n==0{refresh_volume_options(hw,&mut s);refresh(hw,&mut s);return 1}
  if id==LANG&&n==CBN_SELCHANGE as u32{invalidate(&mut s);refresh_volume_options(hw,&mut s);verify_selected(hw,&mut s);refresh(hw,&mut s);return 1}
  if id==CREATION_TOOL&&n==0{if let Some(k)=media(hw){super::windows_media_ui::creation_tool_click(hw,l,LINK,k)}return 1}
  if id==OFFICIAL&&n==0{if let Some(k)=media(hw){match super::source_choices_ui::open(hw,l,k,s.allow_mutation){Ok(Some(p))=>{select_iso(hw,&mut s,p)},Ok(None)=>{},Err(e)=>notice(hw,&e)}refresh(hw,&mut s)}return 1}
  if id==SELECT&&n==0{
   if let Some(p)=platform::choose_file(hw,false,false,l){
    if p.extension().and_then(|x|x.to_str()).is_some_and(|x|x.eq_ignore_ascii_case("iso")){select_iso(hw,&mut s,p)}
    else{notice(hw,l.t("Только официальный локальный .iso.","Only an official local .iso."))}
   }refresh(hw,&mut s);return 1
  }
  if id==VERIFY&&n==0{
   verify_selected(hw,&mut s);refresh(hw,&mut s);return 1
  }
  #[cfg(feature="qemu-windows-clean-dev")]
  if id==QEMU_NEXT&&n==0{
   if !s.allow_mutation||cfg!(feature="windows-uefi-manager-prototype"){return 1}
   if let Some(pre)=s.qemu_selection.clone(){
    if s.return_selection{s.result=Some(pre);unsafe{KillTimer(hw,TIMER);EndDialog(hw,1);}return 1}
    if let Err(e)=super::qemu_clean_ui::open(hw,l,s.profile,Some(pre)){notice(hw,&e)}
   }
   return 1
  }
  #[cfg(feature="windows-guest-admin")]
  if id==NEXT&&n==0{
   if !s.allow_mutation||cfg!(feature="windows-uefi-manager-prototype"){return 1}
   if let Some(pre)=s.prechecked.clone(){
    // Only convenience prefill; controller repeats official SHA verification,
    // storage, entitlement and confirmed creation. No VM action here.
    if let Err(e)=super::clean_guest_ui::open_with_prechecked(hw,l,s.profile,Some(pre)){notice(hw,&e)}
   }return 1
  }
 }
 0
}
fn open_inner(parent:HWND,l:Lang,profile:r::Resources,allow_mutation:bool,_return_selection:bool,preferred:Option<char>,initial_media:Option<MediaKey>)->Result<Option<Prechecked>,String>{
 let point_size=theme::font_points(parent,W,H).ok_or_else(||l.t("Проверка ISO не помещается в рабочей области. Увеличьте её или уменьшите масштаб Windows.","ISO verification cannot fit the work area. Enlarge it or reduce Windows scaling.").to_owned())?;
 let t=template(l,point_size);let s=RefCell::new(State{l,profile,allow_mutation,path:None,worker:None,checked:None,error:None,measured:None,prechecked:None,choices:Vec::new(),explicit_volume:preferred,initial_media,#[cfg(feature="qemu-windows-clean-dev")]return_selection:_return_selection,result:None,#[cfg(feature="qemu-windows-clean-dev")]qemu_selection:None});
 let result=unsafe{DialogBoxIndirectParamW(GetModuleHandleW(null()),t.as_ptr().cast(),parent,Some(dlg),(&s as *const RefCell<State>)as LPARAM)};
 if result<0{Err(l.t("Не удалось открыть проверку ISO.","Could not open ISO preflight.").into())}else if result==1{Ok(s.into_inner().result)}else{Ok(None)}
}
pub(super) fn open(parent:HWND,l:Lang,profile:r::Resources,allow_mutation:bool)->Result<(),String>{open_inner(parent,l,profile,allow_mutation,false,None,None).map(|_|())}
#[cfg(feature="qemu-windows-clean-dev")]
pub(super) fn choose_for_qemu(parent:HWND,l:Lang,profile:r::Resources,preferred:Option<char>,initial_media:Option<MediaKey>)->Result<Option<Prechecked>,String>{open_inner(parent,l,profile,true,true,preferred,initial_media)}
