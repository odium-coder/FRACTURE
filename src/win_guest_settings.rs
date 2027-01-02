//! Native Mini-system Advanced settings: no VM start, host modification or
//! sample transfer. The persistent selection is separate from installed EXE.
use crate::platform::{self,wide};
use super::dark_dialog as theme;
use odium_fileguard::{locale::Lang,windows_guest_resources as r,windows_media_ux as media_ux};
use windows_sys::Win32::{Foundation::*,System::LibraryLoader::GetModuleHandleW,
 Storage::FileSystem::{GetLogicalDrives,GetDriveTypeW,GetDiskFreeSpaceExW},
 UI::WindowsAndMessaging::*};
use std::{cell::RefCell,ptr::null};
const DISK:i32=1001;const RAM:i32=1002;const DETAIL:i32=1003;const PHYSICAL:i32=1004;
#[cfg(feature="qemu-windows-clean-dev")]const QEMU_MANAGER:i32=1011;
#[cfg(feature="windows-uefi-manager-prototype")]const UEFI_STATUS:i32=1012;
const DRIVE:i32=1005;const APPLY:i32=1006;const MANAGE:i32=1007;const ISO_LINK:i32=1008;const ISO_PAGE:i32=1009;const LOCAL_ISO:i32=1010;
#[derive(Clone,Copy)]struct Choice{lang:Lang,prefs:r::Resources}
struct Context{choice:Choice,read_only:bool,provisional:bool,#[cfg(feature="windows-guest-admin")] apply:Option<(std::sync::mpsc::Receiver<odium_fileguard::clean_windows_guest::Observation>,r::Resources)>}
pub(super) fn dword(v:&mut Vec<u16>,x:u32){v.push(x as u16);v.push((x>>16)as u16)}
pub(super) fn wordstr(v:&mut Vec<u16>,s:&str){v.extend(s.encode_utf16());v.push(0)}
pub(super) fn item(v:&mut Vec<u16>,style:u32,x:u16,y:u16,w:u16,h:u16,id:u16,class:u16,text:&str){
 if v.len()%2!=0{v.push(0)}
 dword(v,WS_CHILD|WS_VISIBLE|style);dword(v,0);v.extend([x,y,w,h,id,0xffff,class]);wordstr(v,text);v.push(0)
}
const DIALOG_H:u16=(if cfg!(feature="windows-guest-admin"){300}else{279})+(if cfg!(feature="qemu-windows-clean-dev"){26}else{0})+if cfg!(feature="windows-uefi-manager-prototype"){26}else{0};
fn template(l:Lang,read_only:bool,point_size:u16)->Vec<u32>{
 let mut v=Vec::new();let style=WS_POPUP|WS_CAPTION|WS_SYSMENU|WS_CLIPCHILDREN|((DS_MODALFRAME|DS_CENTER|DS_SETFONT)as u32);
 dword(&mut v,style);dword(&mut v,0);
 let count=(if cfg!(feature="windows-guest-admin"){16}else{13})+u16::from(cfg!(feature="qemu-windows-clean-dev"))+u16::from(cfg!(feature="windows-uefi-manager-prototype"));
 v.extend([count,0,0,300,DIALOG_H,0,0]);wordstr(&mut v,if read_only&&cfg!(feature="windows-uefi-manager-prototype"){l.t("Windows · Просмотр ресурсов и ISO","Windows · View resources and ISO")}else if read_only{l.t("Windows · Просмотр · Debian работает","Windows · Read-only · Debian working")}else{l.t("Windows · Дополнительные настройки","Windows · Advanced settings")});v.push(point_size);wordstr(&mut v,"Segoe UI");
 let static_class=0x0082;let edit=0x0081;let button=0x0080;
 let ef=WS_BORDER|WS_TABSTOP|((ES_NUMBER|ES_AUTOHSCROLL)as u32);
 item(&mut v,0,12,12,204,12,0xffff,static_class,l.t("Виртуальный диск, ГиБ (64–256)","Virtual disk, GiB (64–256)"));
 item(&mut v,ef,226,10,58,14,DISK as u16,edit,"");
 item(&mut v,0,12,33,204,12,0xffff,static_class,l.t("RAM гостя, ГиБ (4–16)","Guest RAM, GiB (4–16)"));
 item(&mut v,ef,226,31,58,14,RAM as u16,edit,"");
 item(&mut v,0,12,54,276,26,DETAIL as u16,static_class,"");
 item(&mut v,0,12,81,276,30,PHYSICAL as u16,static_class,"");
 item(&mut v,0,12,113,276,42,0xffff,static_class,if read_only&&cfg!(feature="windows-uefi-manager-prototype"){l.t("Просмотр ресурсов и законного локального ISO. Новый UEFI-контроллер требует отдельной нативной приёмки; запуск старого менеджера и изменение системных настроек в этой закрытой сборке недоступны.","View resources and lawfully obtained local ISO. New UEFI controller requires separate native acceptance; legacy manager launch and system-setting changes are unavailable in this private build.")}else if read_only{l.t("Debian работает. Источники и чтение локального ISO доступны; новые загрузки, сохранение профиля и управление VM — после завершения Debian. Закройте и откройте это окно снова.","Debian is working. Sources and local ISO reading remain available; new downloads, profile saving and VM management require Debian to finish. Close and reopen this window.")}else if cfg!(feature="qemu-windows-clean-dev"){l.t(
 "Windows 10 · динамический QCOW2: место расходуется по мере записи, жёсткая квота не обещается. Профиль — для нового слота. Уже созданная база сохраняет записанную ёмкость и RAM; уменьшение/перезапись запрещены.",
 "Windows 10 · dynamic QCOW2: storage grows with writes, not a hard quota. Defaults apply to a new slot. An existing base keeps its recorded capacity and RAM; shrinking or overwriting is prohibited.")
 }else{l.t(
 "VHDX растёт по мере записи. Это не жёсткая квота. При нехватке места наблюдатель пытается поставить гостя на паузу. Уменьшение существующего диска запрещено; RAM меняется только при выключенной ВМ.",
 "The host VHDX grows as data is written, not a hard quota. On low space the guard attempts to pause the guest. Existing disks cannot shrink; RAM changes only while the VM is off.")});
 if cfg!(feature="windows-guest-admin"){
  item(&mut v,ef & !(ES_NUMBER as u32),12,161,22,14,DRIVE as u16,edit,"D");
  item(&mut v,WS_TABSTOP|BS_OWNERDRAW as u32,39,159,133,17,APPLY as u16,button,l.t("Применить к выкл. ВМ","Apply to stopped VM"));
  item(&mut v,WS_TABSTOP|BS_OWNERDRAW as u32,12,181,276,19,MANAGE as u16,button,l.t("Сохранить профиль и управление чистой Windows (QA)…","Save profile and manage clean Windows (QA)…"));
 }
 item(&mut v,WS_TABSTOP|BS_OWNERDRAW as u32,176,159,58,17,IDOK as u16,button,l.t("Сохранить","Save"));
 item(&mut v,WS_TABSTOP|BS_OWNERDRAW as u32,239,159,49,17,IDCANCEL as u16,button,l.t("Отмена","Cancel"));
 let media_y=if cfg!(feature="windows-guest-admin"){205}else{184};
 item(&mut v,0,12,media_y,276,40,0xffff,static_class,media_ux::short_workflow(l));
 item(&mut v,WS_BORDER|WS_TABSTOP|ES_READONLY as u32|ES_AUTOHSCROLL as u32,12,media_y+43,202,16,ISO_LINK as u16,edit,media_ux::OFFICIAL_ISO_URL);
 item(&mut v,WS_TABSTOP|BS_OWNERDRAW as u32,219,media_y+42,69,19,ISO_PAGE as u16,button,l.t("Microsoft ISO…","Microsoft ISO…"));
 item(&mut v,WS_TABSTOP|BS_OWNERDRAW as u32,12,media_y+65,276,20,LOCAL_ISO as u16,button,l.t("Источники и проверка Windows ISO…","Sources & Windows ISO verification…"));
 #[cfg(feature="qemu-windows-clean-dev")]
 item(&mut v,WS_TABSTOP|BS_OWNERDRAW as u32,12,media_y+89,276,20,QEMU_MANAGER as u16,button,l.t("Управление Windows 10 · WHPX Preview…","Manage Windows 10 · WHPX Preview…"));
 #[cfg(feature="windows-uefi-manager-prototype")]
 item(&mut v,WS_TABSTOP|BS_OWNERDRAW as u32,12,media_y+(if cfg!(feature="qemu-windows-clean-dev"){115}else{89}),276,20,UEFI_STATUS as u16,button,l.t("Менеджер Windows UEFI · статус Preview…","Windows UEFI manager · Preview status…"));

 if v.len()%2!=0{v.push(0)}
 v.chunks_exact(2).map(|w|u32::from(w[0])|(u32::from(w[1])<<16)).collect()
}
fn values(hw:HWND)->Option<r::Resources>{
 fn num(hw:HWND,id:i32)->Option<u32>{
 let mut text=[0u16;16];let n=unsafe{GetDlgItemTextW(hw,id,text.as_mut_ptr(),text.len()as i32)}as usize;
 if n==0||n>=text.len()-1{return None}let s=String::from_utf16(&text[..n]).ok()?;
 if !s.bytes().all(|b|b.is_ascii_digit()){return None} s.parse().ok()}
 r::Resources{disk_gib:num(hw,DISK)?,ram_mib:num(hw,RAM)?.checked_mul(1024)?}.checked()
}
fn physical_space(l:Lang)->String{
 let mut parts=Vec::new();let mask=unsafe{GetLogicalDrives()};
 for i in 0..26{if mask&(1<<i)==0{continue}let letter=(b'A'+i)as char;let path=wide(format!("{letter}:\\"));
 if unsafe{GetDriveTypeW(path.as_ptr())}!=3{continue}
 let(mut available,mut total,mut free)=(0u64,0u64,0u64);
 if unsafe{GetDiskFreeSpaceExW(path.as_ptr(),&mut available,&mut total,&mut free)}!=0{
 parts.push(format!("{letter}: {:.1} {}",available.min(free)as f64/r::GIB as f64,l.t("ГиБ","GiB")));}
 if parts.len()==5{break}}
 format!("{} {}",l.t("Физически свободно на локальных томах:","Physical free space on local volumes:"),if parts.is_empty(){l.t("не подтверждено","not confirmed").into()}else{parts.join(" · ")})
}
fn update(hw:HWND,l:Lang,provisional:bool){
 let mut msg=if let Some(p)=values(hw){
  let overhead=(p.pause_floor().unwrap()/r::GIB)+r::INSTALL_WORK_BUDGET_GIB;
  if cfg!(feature="windows-uefi-manager-prototype"){format!("{} {} GiB + 16 MiB · {} {} GiB",l.t("Windows UEFI, после ISO:","Windows UEFI, after ISO:"),overhead,l.t("Вирт. диск:","Virtual disk:"),p.disk_gib)}
  else if cfg!(feature="qemu-windows-clean-dev"){format!("{} {} GiB · {} {} GiB",l.t("Новый QCOW2: свободно после скачивания ISO не менее","New QCOW2: free after ISO download at least"),overhead,l.t("Ёмкость гостя:","Guest capacity:"),p.disk_gib)}
  else{format!("{} {} {} + ISO. {} {}",l.t("Подготовка: не менее","Preparation: at least"),overhead,l.t("ГиБ физического места","GiB physical space"),l.t("Внутри гостя:","Guest capacity:"),p.disk_gib)}
 }else{l.t("Введите диск 64–256 ГиБ и RAM 4–16 ГиБ.","Enter 64–256 GiB disk and 4–16 GiB RAM.").into()};
 if provisional{msg.push_str(l.t(" · Временные defaults; сохранённые настройки не подтверждены."," · Temporary defaults; saved settings unconfirmed."));}
 unsafe{SetDlgItemTextW(hw,DETAIL,wide(msg).as_ptr());SetDlgItemTextW(hw,PHYSICAL,wide(physical_space(l)).as_ptr());}
}
fn alert(hw:HWND,l:Lang,msg:&str){unsafe{MessageBoxW(hw,wide(msg).as_ptr(),wide(l.t("FRACTURE · Windows","FRACTURE · Windows")).as_ptr(),MB_OK|MB_ICONWARNING);}}
unsafe extern "system" fn dlg(hw:HWND,message:u32,wp:WPARAM,lp:LPARAM)->isize{
 if let Some(color)=theme::colors(message,wp,lp){return color}
 if message==WM_DRAWITEM{return theme::owner_draw(lp).unwrap_or(0)}
 if message==WM_INITDIALOG{
  unsafe{SetWindowLongPtrW(hw,GWLP_USERDATA,lp);}
  if !theme::initialize(hw){unsafe{EndDialog(hw,-2);}return 1}
  let cell=unsafe{&*(lp as *const RefCell<Context>)};let Ok(c)=cell.try_borrow()else{return 0};let p=c.choice.prefs;
  unsafe{SetDlgItemInt(hw,DISK,p.disk_gib,0);SetDlgItemInt(hw,RAM,p.ram_mib/1024,0);}
  if c.read_only{unsafe{for id in [DISK,RAM,IDOK,DRIVE,APPLY,MANAGE]{let b=GetDlgItem(hw,id);if !b.is_null(){windows_sys::Win32::UI::Input::KeyboardAndMouse::EnableWindow(b,0);}}}}
  #[cfg(feature="qemu-windows-clean-dev")]if c.read_only||cfg!(feature="windows-uefi-manager-prototype"){unsafe{windows_sys::Win32::UI::Input::KeyboardAndMouse::EnableWindow(GetDlgItem(hw,QEMU_MANAGER),0);}}
  update(hw,c.choice.lang,c.provisional);return 1
 }
 let p=unsafe{GetWindowLongPtrW(hw,GWLP_USERDATA)} as *const RefCell<Context>;
 if p.is_null(){return 0}let cell=unsafe{&*p};let Ok(mut c)=cell.try_borrow_mut()else{return 0};let l=c.choice.lang;
 #[cfg(feature="windows-guest-admin")]
 if message==WM_TIMER {
  let report=c.apply.as_ref().and_then(|(a,p)|match a.try_recv(){Ok(x)=>Some((x,*p)),Err(std::sync::mpsc::TryRecvError::Disconnected)=>Some((odium_fileguard::clean_windows_guest::Observation::blocked(odium_fileguard::clean_windows_guest::Action::Configure,"worker_interrupted"),*p)),Err(_)=>None});
  if let Some((o,prefs))=report{
   c.apply=None;unsafe{KillTimer(hw,7);for id in [DISK,RAM,DRIVE,APPLY,MANAGE,ISO_PAGE,LOCAL_ISO,IDOK,IDCANCEL]{windows_sys::Win32::UI::Input::KeyboardAndMouse::EnableWindow(GetDlgItem(hw,id),1);}}
   let text=if o.ok{if platform::save_guest_resources(prefs).is_ok(){l.t("Параметры выключенной управляемой ВМ применены и сохранены как defaults.","Stopped managed VM resources applied and saved as defaults.").into()}else{l.t("ВМ изменена, но параметры по умолчанию не сохранены.","VM changed, but defaults could not be saved.").into()}}else{format!("{} {}",l.t("Не удалось подтвердить применение:","Apply not confirmed:"),o.reason)};alert(hw,l,&text);update(hw,l,c.provisional);
  }return 1
 }
 if message==WM_CLOSE{
  #[cfg(feature="windows-guest-admin")] if c.apply.is_some(){return 1}
  unsafe{EndDialog(hw,0);}return 1
 }
 if message==WM_COMMAND{
  let id=(wp&0xffff)as i32;let notification=(wp>>16)as u32;
  // Dispatch gate, not just a disabled native button.
  if (c.read_only||cfg!(feature="windows-uefi-manager-prototype"))&&matches!(id,IDOK|APPLY|MANAGE){return 1}
  if (id==DISK||id==RAM)&&notification==EN_CHANGE{update(hw,l,c.provisional);return 1}
  #[cfg(feature="qemu-windows-clean-dev")]
  if id==QEMU_MANAGER&&notification==0{
   if c.read_only||cfg!(feature="windows-uefi-manager-prototype"){return 1}
   #[cfg(feature="windows-guest-admin")] if c.apply.is_some(){return 1}
   let Some(profile)=values(hw)else{alert(hw,l,l.t("Выберите допустимые ресурсы.","Choose valid resources."));return 1};
   if let Err(e)=super::qemu_clean_ui::open(hw,l,profile,None){alert(hw,l,&e)}
   return 1
  }
  #[cfg(feature="windows-uefi-manager-prototype")]
  if id==UEFI_STATUS&&notification==0{
   // The actual reviewed prototype remains independently hard-off. This is
   // only its informative status modal; no old manager fallback.
   if odium_fileguard::windows_uefi_manager::native_enabled(){
    alert(hw,l,l.t("Запуск не входит в эту приёмку.","Launch is outside this acceptance."));return 1
   }
   if let Err(e)=super::uefi_manager_ui::open(hw,l,c.choice.prefs){alert(hw,l,&e)}
   return 1
  }
  if id==LOCAL_ISO&&notification==0{
   #[cfg(feature="windows-guest-admin")] if c.apply.is_some(){return 1}
   let Some(profile)=values(hw)else{alert(hw,l,l.t("Сначала выберите допустимые параметры диска и RAM.","Choose valid disk and RAM settings first."));return 1};
   if let Err(e)=super::iso_preflight_ui::open(hw,l,profile,!c.read_only&&!cfg!(feature="windows-uefi-manager-prototype")){alert(hw,l,&e)}
   return 1
  }
  if id==ISO_PAGE&&notification==0{
   #[cfg(feature="windows-guest-admin")] if c.apply.is_some(){return 1}
   super::windows_media_ui::official_click(hw,l,ISO_LINK);return 1
  }
  if id==IDCANCEL {
   #[cfg(feature="windows-guest-admin")] if c.apply.is_some(){return 1}
   unsafe{EndDialog(hw,0);}return 1
  }
  #[cfg(feature="windows-guest-admin")]
  if id==MANAGE{
    if c.apply.is_some(){return 1}
    let Some(prefs)=values(hw)else{alert(hw,l,l.t("Недопустимые параметры.","Invalid resources."));return 1};
    if platform::save_guest_resources(prefs).is_err(){alert(hw,l,l.t("Не удалось сохранить профиль.","Could not save profile."));return 1}
    if let Err(e)=super::clean_guest_ui::open(hw,l,prefs){alert(hw,l,&e)}
    update(hw,l,c.provisional);return 1
  }
  if id==IDOK || (cfg!(feature="windows-guest-admin")&&id==APPLY){
   #[cfg(feature="windows-guest-admin")] if c.apply.is_some(){return 1}
   let Some(prefs)=values(hw)else{alert(hw,l,l.t("Недопустимые параметры.","Invalid resources."));return 1};
   #[cfg(feature="windows-guest-admin")]
   if id==APPLY{
    use odium_fileguard::clean_windows_guest as g;
    let mut text=[0u16;4];let n=unsafe{GetDlgItemTextW(hw,DRIVE,text.as_mut_ptr(),4)};
    if n!=1||!matches!(text[0],65..=90|97..=122){alert(hw,l,l.t("Укажите одну букву тома.","Choose one volume letter."));return 1}
    let volume=(text[0] as u8).to_ascii_uppercase()as char;
    let confirm=l.t("Применить только к собственной выключенной Windows VM на выбранном томе? Виртуальный диск может необратимо расшириться, но не уменьшиться. Требуется разрешённый сеанс администратора.","Apply only to the owned, powered-off Windows VM on the selected volume? Virtual disk expansion is irreversible; no shrink. Authorized administrator session required.");
    if unsafe{MessageBoxW(hw,wide(confirm).as_ptr(),wide("FRACTURE").as_ptr(),MB_YESNO|MB_ICONWARNING)}!=IDYES{return 1}
    let req=g::Request{action:g::Action::Configure,volume,report:std::path::PathBuf::new(),media:None,source_iso:None};
    let(tx,rx)=std::sync::mpsc::channel();
    if std::thread::Builder::new().name("clean-guest-configure".into()).spawn(move||{let _=tx.send(crate::clean_windows_guest_win::run_with_profile(&req,Some(prefs)));}).is_err(){alert(hw,l,l.t("Рабочий поток не запущен.","Worker could not start."));return 1}
    c.apply=Some((rx,prefs));unsafe{for id in [DISK,RAM,DRIVE,APPLY,MANAGE,ISO_PAGE,LOCAL_ISO,IDOK,IDCANCEL]{windows_sys::Win32::UI::Input::KeyboardAndMouse::EnableWindow(GetDlgItem(hw,id),0);}SetDlgItemTextW(hw,DETAIL,wide(l.t("Проверка и применение…","Checking and applying…")).as_ptr());SetTimer(hw,7,150,None);}return 1
   }
   match platform::save_guest_resources(prefs){Ok(())=>{unsafe{EndDialog(hw,1);}return 1},Err(_)=>alert(hw,l,l.t("Параметры не сохранены. Проверьте локальную папку настроек.","Settings not saved. Check the local settings folder."))}
   return 1
  }
 }
 0
}
pub(super) fn open(parent:HWND,lang:Lang,read_only:bool)->Result<bool,String>{
 let (prefs,provisional)=if read_only{match platform::preview_guest_resources(){Ok(p)=>(p,false),Err(_)=>(r::Resources::default(),true)}}else{(platform::read_guest_resources().map_err(|_|lang.t("Сохранённые параметры повреждены или недоступны.","Saved resource settings are invalid or unavailable.").to_owned())?,false)};
 let point_size=theme::font_points(parent,300,DIALOG_H).ok_or_else(||lang.t("Настройки не помещаются в рабочей области. Увеличьте её или уменьшите масштаб Windows.","Settings cannot fit the work area. Enlarge it or reduce Windows scaling.").to_owned())?;
 let t=template(lang,read_only,point_size);let ctx=RefCell::new(Context{choice:Choice{lang,prefs},read_only,provisional,#[cfg(feature="windows-guest-admin")] apply:None});
 let result=unsafe{DialogBoxIndirectParamW(GetModuleHandleW(null()),t.as_ptr().cast(),parent,Some(dlg),(&ctx as *const RefCell<Context>)as LPARAM)};
 if result<0{Err(lang.t("Окно настроек не открыто.","Could not open Advanced settings.").into())}else{Ok(result==1)}
}
