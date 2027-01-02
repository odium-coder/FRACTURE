//! Actual narrow data-only download wizard (Win10 x64). Does not generate
//! Microsoft links, auto-launch downloads, execute files, modify the host,
//! or activate Windows. Explicit HEAD + separate exact transfer confirmation.
use crate::platform::wide;
use super::{guest_settings::{dword,item,wordstr},iso_download_win as net,dark_dialog as theme};
use odium_fileguard::{locale::Lang,windows_guest_plan::{MediaKey,reviewed_reference},windows_iso_download as p,windows_media_ux as ux,windows_guest_resources::GIB};
use std::{cell::{RefCell,Cell},time::Instant,path::PathBuf,ptr::null,sync::{Arc,atomic::{AtomicBool,AtomicU64,Ordering},mpsc::{self,Receiver,TryRecvError}}};
use windows_sys::Win32::{Foundation::*,System::LibraryLoader::GetModuleHandleW,
 UI::{Controls::{Dialogs::*,EM_LIMITTEXT,IsDlgButtonChecked,CheckDlgButton,INITCOMMONCONTROLSEX,ICC_PROGRESS_CLASS,InitCommonControlsEx,PBS_SMOOTH,PBM_SETRANGE32,PBM_SETPOS,PBM_SETBARCOLOR,PBM_SETBKCOLOR},Input::KeyboardAndMouse::EnableWindow,WindowsAndMessaging::*}};
const TITLE:i32=1490;const TOKEN:i32=1491;const OFFICIAL:i32=1492;const REF:i32=1493;const CHOOSE:i32=1494;const PATH:i32=1495;const CONSENT:i32=1496;const CHECK:i32=1497;const DOWNLOAD:i32=1498;const STATUS:i32=1499;const USE_FILE:i32=1500;const PROGRESS:i32=1501;const W:u16=408;const H:u16=303;const TIMER:usize=27;

enum Phase{Idle,Probing{rx:Receiver<Result<net::Ticket,p::Fault>>,cancel:Arc<AtomicBool>},Ready(net::Ticket),Downloading{rx:Receiver<Result<PathBuf,p::Fault>>,cancel:Arc<AtomicBool>,progress:Arc<AtomicU64>,total:u64},Done(PathBuf)}
struct Dialog{l:Lang,key:MediaKey,target:Option<PathBuf>,phase:Phase,error:Option<p::Fault>,result:Option<PathBuf>,last_status:RefCell<String>,meter:RefCell<Option<(p::VisibleProgress,u64,Instant)>>,last_bar:Cell<u32>}

impl Phase{fn running(&self)->bool{matches!(self,Self::Probing{..}|Self::Downloading{..})}fn cancel(&self)->bool{match self{Self::Probing{cancel,..}|Self::Downloading{cancel,..}=>{cancel.store(true,Ordering::Release);true},_=>false}}}
fn template(l:Lang,point_size:u16)->Vec<u32>{
 let mut v=Vec::new();dword(&mut v,WS_POPUP|WS_CAPTION|WS_SYSMENU|WS_CLIPCHILDREN|((DS_MODALFRAME|DS_CENTER|DS_SETFONT)as u32));dword(&mut v,0);v.extend([14,0,0,W,H,0,0]);wordstr(&mut v,l.t("FRACTURE · Официальная HTTPS-загрузка ISO","FRACTURE · Official HTTPS ISO download"));v.push(point_size);wordstr(&mut v,"Segoe UI");let(label,edit,btn)=(0x82,0x81,0x80);
 item(&mut v,0,12,8,W-24,14,TITLE as u16,label,"");
 item(&mut v,0,12,25,W-24,37,0xffff,label,l.t("Сначала получите свежую ссылку x64 на официальном сайте Microsoft для выбранного языка. Вставьте её ниже (токен скрыт, не сохраняется). Не используйте зеркала или обходы ограничений. Проверка ссылки не скачивает ISO.","First obtain a fresh official Microsoft x64 link for the chosen language. Paste it below (token masked, not saved). No mirrors or access bypass. Link check does not download the ISO."));
 item(&mut v,WS_TABSTOP|BS_OWNERDRAW as u32,12,65,87,19,OFFICIAL as u16,btn,l.t("Сайт Microsoft","Microsoft site"));
 item(&mut v,WS_BORDER|WS_TABSTOP|ES_READONLY as u32|ES_AUTOHSCROLL as u32,105,66,W-117,15,REF as u16,edit,ux::OFFICIAL_ISO_URL);
 item(&mut v,0,12,92,138,12,0xffff,label,l.t("Свежая официальная ссылка:","Fresh official link:"));
 item(&mut v,WS_BORDER|WS_TABSTOP|ES_PASSWORD as u32|ES_AUTOHSCROLL as u32,12,106,W-24,17,TOKEN as u16,edit,"");
 item(&mut v,WS_TABSTOP|BS_OWNERDRAW as u32,12,131,123,20,CHOOSE as u16,btn,l.t("Выбрать папку / новый ISO","Choose folder / new ISO"));
 item(&mut v,WS_BORDER|WS_TABSTOP|ES_READONLY as u32|ES_AUTOHSCROLL as u32,141,132,W-153,17,PATH as u16,edit,"");
 item(&mut v,WS_TABSTOP|BS_AUTOCHECKBOX as u32|BS_MULTILINE as u32,12,157,W-24,27,CONSENT as u16,btn,l.t("Ссылка получена законно на сайте Microsoft. У меня отдельное право использовать выбранную Windows Pro в ВМ.","I lawfully obtained the link from Microsoft. I have separate entitlement to use this Windows Pro in the VM."));
 item(&mut v,WS_BORDER|WS_TABSTOP|ES_MULTILINE as u32|ES_READONLY as u32|WS_VSCROLL,12,190,W-24,58,STATUS as u16,edit,"");
 item(&mut v,WS_TABSTOP|BS_OWNERDRAW as u32,12,266,96,23,CHECK as u16,btn,l.t("Проверить и скачать","Check & download"));
 item(&mut v,WS_TABSTOP|BS_OWNERDRAW as u32,114,266,94,23,DOWNLOAD as u16,btn,l.t("Подтвердить…","Confirm transfer…"));
 item(&mut v,WS_TABSTOP|BS_OWNERDRAW as u32,214,266,92,23,USE_FILE as u16,btn,l.t("Выбрать ISO","Use ISO"));
 item(&mut v,WS_TABSTOP|BS_OWNERDRAW as u32,312,266,84,23,IDCANCEL as u16,btn,l.t("Закрыть","Close"));
 if v.len()%2!=0{v.push(0)}v.chunks_exact(2).map(|w|u32::from(w[0])|(u32::from(w[1])<<16)).collect()
}
fn text(hw:HWND,id:i32,s:&str){unsafe{SetDlgItemTextW(hw,id,wide(s).as_ptr());}}
fn enable(hw:HWND,id:i32,on:bool){unsafe{EnableWindow(GetDlgItem(hw,id),i32::from(on));}}
fn read_edit(hw:HWND,id:i32,max:usize)->Option<String>{
 let n=unsafe{GetWindowTextLengthW(GetDlgItem(hw,id))};if n<=0||n as usize>max{return None}let mut b=vec![0u16;n as usize+1];let m=unsafe{GetDlgItemTextW(hw,id,b.as_mut_ptr(),b.len()as i32)};let s=if m==n as u32{String::from_utf16(&b[..m as usize]).ok()}else{None};b.fill(0);s
}
fn checked(hw:HWND)->bool{unsafe{IsDlgButtonChecked(hw,CONSENT)==1}}
fn choose_target(owner:HWND,l:Lang,key:MediaKey)->Option<PathBuf>{
 let name=p::suggested_name(key)?;let filter=wide("ISO (*.iso)\0*.iso\0\0");let title=wide(l.t("Выберите локальную папку для нового ISO (имя фиксировано)","Choose a local folder for the new ISO (fixed filename)"));let def=wide("iso");let suggested=wide(name);let mut buf=vec![0u16;32768];buf[..suggested.len()].copy_from_slice(&suggested);
 let mut spec:OPENFILENAMEW=unsafe{std::mem::zeroed()};spec.lStructSize=std::mem::size_of::<OPENFILENAMEW>()as u32;spec.hwndOwner=owner;spec.lpstrFilter=filter.as_ptr();spec.lpstrTitle=title.as_ptr();spec.lpstrFile=buf.as_mut_ptr();spec.nMaxFile=buf.len()as u32;spec.lpstrDefExt=def.as_ptr();
 // A save-dialog selection only: explicitly disable file test creation. The
 // actual worker creates one new exclusive stage only after approval.
 spec.Flags=OFN_EXPLORER|OFN_NOCHANGEDIR|OFN_NODEREFERENCELINKS|OFN_PATHMUSTEXIST|OFN_DONTADDTORECENT|OFN_NOTESTFILECREATE|OFN_NONETWORKBUTTON;
 if unsafe{GetSaveFileNameW(&mut spec)}==0{return None}let n=buf.iter().position(|x|*x==0)?;let path=PathBuf::from(String::from_utf16(&buf[..n]).ok()?);
 if path.file_name().and_then(|x|x.to_str())!=Some(name){unsafe{MessageBoxW(owner,wide(l.t("Оставьте предложенное имя нового ISO; выберите только папку.","Keep the suggested new ISO filename; choose only the folder.")).as_ptr(),wide("FRACTURE").as_ptr(),MB_OK|MB_ICONWARNING);}return None}Some(path)
}
fn notice(hw:HWND,what:&str){unsafe{MessageBoxW(hw,wide(what).as_ptr(),wide("FRACTURE").as_ptr(),MB_OK|MB_ICONWARNING);}}
fn format_bytes(n:u64)->String{format!("{:.2} GiB · {n} bytes",n as f64/GIB as f64)}
fn make_bar(hw:HWND){
 // A standard bounded native progress bar in dialog units. Failure leaves
 // the exact byte/phase/ETA text intact rather than inventing progress.
 let ic=INITCOMMONCONTROLSEX{dwSize:std::mem::size_of::<INITCOMMONCONTROLSEX>()as u32,dwICC:ICC_PROGRESS_CLASS};
 if unsafe{InitCommonControlsEx(&ic)}==0{return}
 let mut r=RECT{left:12,top:251,right:i32::from(W)-12,bottom:260};
 if unsafe{MapDialogRect(hw,&mut r)}==0{return}
 let p=unsafe{CreateWindowExW(0,wide("msctls_progress32").as_ptr(),null(),WS_CHILD|WS_VISIBLE|PBS_SMOOTH,r.left,r.top,r.right-r.left,r.bottom-r.top,hw,PROGRESS as usize as HMENU,GetModuleHandleW(null()),null())};
 if !p.is_null(){unsafe{SendMessageW(p,PBM_SETRANGE32,0,1000);SendMessageW(p,PBM_SETBKCOLOR,0,0x00191919);SendMessageW(p,PBM_SETBARCOLOR,0,0x00e6e4e4);}}
}
fn estimate(d:&Dialog,stage:p::VisibleProgress,total:u64,current:u64)->String{
 let l=d.l;let now=Instant::now();
 let mut meter=d.meter.borrow_mut();
 if stage==p::VisibleProgress::Connecting{*meter=None;return String::new()}
 let (first_stage,first,since)=match *meter{Some(m)if m.0==stage&&current>=m.1=>m,_=>{let m=(stage,current,now);*meter=Some(m);m}};
 match p::remaining_phase_seconds(stage,first_stage,total,first,current,now.saturating_duration_since(since)){
  Some(s)if s>=3600=>format!("{} {} {} {} {}",l.t("Около","About"),s.div_ceil(60)/60,l.t("ч","h"),s.div_ceil(60)%60,l.t("мин","min")),
  Some(s)if s>=60=>format!("{} {} {}",l.t("Около","About"),s.div_ceil(60),l.t("мин","min")),
  Some(s)=>format!("{} {} {}",l.t("Около","About"),s,l.t("сек","sec")),
  None if current==total=>l.t("Этап завершён","Phase complete").into(),
  None=>l.t("Оцениваем время этапа…","Estimating phase time…").into(),
 }
}

fn refresh(hw:HWND,d:&Dialog){
 let l=d.l;let mut bar=0u32;if !matches!(d.phase,Phase::Downloading{..}){d.meter.borrow_mut().take();}
 let phase=match &d.phase{Phase::Idle=>p::UiPhase::Idle,Phase::Probing{..}=>p::UiPhase::Checking,Phase::Ready(t)=>p::UiPhase::Ready{fresh:t.elapsed()<=p::MAX_WAIT_AFTER_PROBE,enough_space:t.space().enough(t.bytes())},Phase::Downloading{..}=>p::UiPhase::Downloading,Phase::Done(_)=>p::UiPhase::Saved};
 let link_entered=unsafe{GetWindowTextLengthW(GetDlgItem(hw,TOKEN))}>0;
 let controls=p::controls(phase,link_entered,d.target.is_some(),checked(hw));
 for id in [TOKEN,OFFICIAL,CHOOSE,CONSENT]{enable(hw,id,controls.prepare)}
 enable(hw,CHECK,controls.probe);enable(hw,DOWNLOAD,controls.download);enable(hw,USE_FILE,controls.use_iso);enable(hw,IDCANCEL,true);text(hw,IDCANCEL,if controls.cancel_active{l.t("Отменить","Cancel")}else{l.t("Закрыть","Close")});
 let mut out=String::new();if let Some(r)=reviewed_reference(d.key){out.push_str(&format!("{} · {}\r\nSHA-256: {}\r\n",ux::media_label(d.key),p::HOST,r.sha256))}
 if let Some(e)=d.error{out.push_str(e.text(l));out.push_str("\r\n");}
 match &d.phase{
  Phase::Idle=>out.push_str(l.t("Выберите папку, вставьте свежую официальную ссылку и подтвердите право. «Проверить и скачать» сначала покажет точный размер и запросит подтверждение передачи.","Choose a folder, paste a fresh official link and confirm entitlement. Check & download first shows the exact size and asks for transfer approval.")),
  Phase::Probing{cancel,..}=>out.push_str(if cancel.load(Ordering::Acquire){l.t("Отмена запрошена; ждём ответа текущего HTTPS-запроса. ISO не скачивался.","Cancellation requested; waiting for the current HTTPS request. No ISO downloaded.")}else{l.t("Проверяем HEAD и размер. ISO не скачивается, файлы не создаются.","Checking HEAD and size. No ISO download or file creation.")}),
  Phase::Ready(t)=>{
   out.push_str(&format!("{} {}\r\n{} {:.2} GiB · {} {:.2} GiB\r\n{}: {}\r\n",l.t("Точный размер:","Exact size:"),format_bytes(t.bytes()),l.t("Свободно в папке","Free on target"),t.space().target as f64/GIB as f64,l.t("системный том","system volume"),t.space().system as f64/GIB as f64,l.t("Предпроверка","Preflight"),if t.space().enough(t.bytes()){l.t("место подтверждено; передача не началась","space confirmed; transfer not started")}else{l.t("недостаточно места; передача заблокирована","insufficient space; transfer blocked")}));
   let reserve=if t.space().same_volume{p::SYSTEM_RESERVE}else{p::TARGET_RESERVE};out.push_str(&format!("{} {:.2} GiB · {} ≥8 GiB.\r\n",l.t("Нужно свободно в целевом томе:","Required free on target:"),(t.bytes()+reserve)as f64/GIB as f64,l.t("системный том","system volume")));
   out.push_str(l.t("Подтверждение передачи действительно 5 минут после HEAD. Ссылка хранится только в этом сеансе.","Transfer confirmation is valid for 5 minutes after HEAD. Link retained in this session only."));
  },
  Phase::Downloading{cancel,progress,total,..}=>{
   let (status,n)=p::unpack_progress(progress.load(Ordering::Acquire)).unwrap_or((p::VisibleProgress::Connecting,0));let n=n.min(*total);let title=match status{p::VisibleProgress::Transfer=>l.t("Передача HTTPS","HTTPS transfer"),p::VisibleProgress::Verify=>l.t("Повторная проверка SHA-256","Second SHA-256 verification"),p::VisibleProgress::Connecting=>l.t("Повторно проверяем ответ GET","Rechecking GET response")};
   bar=p::progress_permille(n,*total);
   out.push_str(&format!("{}\r\n{:.2} / {:.2} GiB · {} / {} bytes · {:.1}%\r\n",title,n as f64/GIB as f64,*total as f64/GIB as f64,n,total,n as f64*100./(*total).max(1)as f64));
   if !cancel.load(Ordering::Acquire){let eta=estimate(d,status,*total,n);if !eta.is_empty(){out.push_str(&eta);out.push_str("\r\n");}}
   out.push_str(if cancel.load(Ordering::Acquire){l.t("Отмена запрошена; дождитесь очистки принадлежащего сеансу временного файла.","Cancellation requested; wait for cleanup of this session's temporary file.")}else{l.t("Готовый ISO появится только после полного совпадения хеша; никакого запуска.","Final ISO only after full hash match; no execution.")});
  },
  Phase::Done(path)=>{bar=1000;out.push_str(&format!("{}\r\n{}\r\n{}",l.t("Точное совпадение SHA-256 подтверждено; новый ISO сохранён.","Exact SHA-256 match confirmed; new ISO saved."),path.display(),l.t("Не запущен и не смонтирован. Выберите ISO для отдельной предпроверки Windows.","Not executed or mounted. Use the ISO for the separate Windows preflight.")));},
 }
 if d.last_bar.replace(bar)!=bar{unsafe{SendDlgItemMessageW(hw,PROGRESS,PBM_SETPOS,bar as usize,0);}}
 if let Ok(mut old)=d.last_status.try_borrow_mut(){if *old!=out{text(hw,STATUS,&out);*old=out;}}
}
fn worker_probe(link:p::OfficialLink,target:PathBuf)->Result<Phase,p::Fault>{
 let cancel=Arc::new(AtomicBool::new(false));let c=cancel.clone();let(tx,rx)=mpsc::channel();
 std::thread::Builder::new().name("official-iso-head".into()).spawn(move||{let _=tx.send(net::probe(link,target,&c));}).map_err(|_|p::Fault::Local)?;Ok(Phase::Probing{rx,cancel})
}
fn worker_download(ticket:net::Ticket,approved:bool)->Result<Phase,p::Fault>{
 if !approved{return Err(p::Fault::Consent)}let total=ticket.bytes();let cancel=Arc::new(AtomicBool::new(false));let progress=Arc::new(AtomicU64::new(p::pack_progress(p::VisibleProgress::Connecting,0)));let(c,p)=(cancel.clone(),progress.clone());let(tx,rx)=mpsc::channel();
 std::thread::Builder::new().name("official-iso-transfer".into()).spawn(move||{let _=tx.send(net::transfer(ticket,approved,&c,&p));}).map_err(|_|p::Fault::Local)?;Ok(Phase::Downloading{rx,cancel,progress,total})
}
fn transfer_confirm(hw:HWND,l:Lang,t:&net::Ticket)->bool{
 let Some(r)=reviewed_reference(t.key())else{return false};let msg=format!("{}\r\n\r\n{}\r\n{}\r\n{}\r\nSHA-256: {}\r\n\r\n{}",l.t("Начать передачу этого официального ISO?","Start transfer of this official ISO?"),p::HOST,ux::media_label(t.key()),format_bytes(t.bytes()),r.sha256,t.target().display());
 let full=format!("{msg}\r\n\r\n{}",l.t("Будет создан новый временный файл, затем опубликован только после двух проверок полного SHA-256 и размера. Существующие файлы не заменяются. Никаких установок, UAC или запуска.","A fresh temporary file is created, then published only after two whole SHA-256 and size checks. Existing files are not replaced. No installation, elevation or execution."));
 unsafe{MessageBoxW(hw,wide(full).as_ptr(),wide("FRACTURE · ISO").as_ptr(),MB_YESNO|MB_ICONINFORMATION|MB_DEFBUTTON2)==IDYES}
}
fn tick(hw:HWND,d:&mut Dialog){let phase=std::mem::replace(&mut d.phase,Phase::Idle);d.phase=match phase{
 Phase::Probing{rx,cancel}=>match rx.try_recv(){Ok(Ok(t))=>{if cancel.load(Ordering::Acquire){d.error=Some(p::Fault::Cancelled);Phase::Idle}else{d.error=None;Phase::Ready(t)}},Ok(Err(e))=>{d.error=Some(e);Phase::Idle},Err(TryRecvError::Disconnected)=>{d.error=Some(p::Fault::Local);Phase::Idle},Err(TryRecvError::Empty)=>Phase::Probing{rx,cancel}},
 Phase::Downloading{rx,cancel,progress,total}=>match rx.try_recv(){Ok(Ok(path))=>{d.error=None;Phase::Done(path)},Ok(Err(e))=>{d.error=Some(e);Phase::Idle},Err(TryRecvError::Disconnected)=>{d.error=Some(p::Fault::Local);Phase::Idle},Err(TryRecvError::Empty)=>Phase::Downloading{rx,cancel,progress,total}},
 Phase::Ready(t) if t.elapsed()>p::MAX_WAIT_AFTER_PROBE=>{d.error=Some(p::Fault::Expired);Phase::Idle},other=>other};refresh(hw,d)
}
fn invalidate_ready(d:&mut Dialog){if matches!(d.phase,Phase::Ready(_)){d.phase=Phase::Idle;}d.error=None;}
unsafe extern "system" fn dlg(hw:HWND,msg:u32,wp:WPARAM,lp:LPARAM)->isize{
 if let Some(color)=theme::colors(msg,wp,lp){return color}
 if msg==WM_DRAWITEM{return theme::owner_draw(lp).unwrap_or(0)}
 if msg==WM_INITDIALOG{
  unsafe{SetWindowLongPtrW(hw,GWLP_USERDATA,lp);}
  if !theme::initialize(hw){unsafe{EndDialog(hw,-2);}return 1}
  make_bar(hw);
  unsafe{SendDlgItemMessageW(hw,TOKEN,EM_LIMITTEXT,p::MAX_LINK_BYTES,0);SetTimer(hw,TIMER,200,None);}
  let cell=unsafe{&*(lp as *const RefCell<Dialog>)};let Ok(d)=cell.try_borrow()else{return 0};text(hw,TITLE,&ux::media_label(d.key));refresh(hw,&d);return 1
 }
 let raw=unsafe{GetWindowLongPtrW(hw,GWLP_USERDATA)}as *const RefCell<Dialog>;if raw.is_null(){return 0}let cell=unsafe{&*raw};
 if msg==WM_TIMER{
  if let Ok(mut d)=cell.try_borrow_mut(){
   let requested=matches!(d.phase,Phase::Probing{..});
   if d.phase.running()||matches!(d.phase,Phase::Ready(_)){tick(hw,&mut d)}
   // Only the completion of the explicitly clicked Check & download starts
   // the existing exact transfer confirmation. No GET occurs before approval;
   // an expired/changed ticket, no consent or insufficient space stays blocked.
   if requested&&checked(hw)&&matches!(&d.phase,Phase::Ready(t) if t.space().enough(t.bytes())&&t.elapsed()<=p::MAX_WAIT_AFTER_PROBE){
    unsafe{PostMessageW(hw,WM_COMMAND,DOWNLOAD as WPARAM,0);}
   }
  }
  return 1
 }
 let id=(wp&0xffff)as i32;let code=(wp>>16)as u16;
 if msg==WM_CLOSE||(msg==WM_COMMAND&&id==IDCANCEL){if let Ok(d)=cell.try_borrow(){if d.phase.cancel(){refresh(hw,&d);return 1}unsafe{KillTimer(hw,TIMER);EndDialog(hw,0);}}return 1}
 if msg!=WM_COMMAND{return 0}
 let Ok(mut d)=cell.try_borrow_mut()else{return 0};let l=d.l;let key=d.key;
 if d.phase.running(){return 1}
 if (id==TOKEN&&code==EN_CHANGE as u16)||(id==CONSENT&&code==0){if id==TOKEN{unsafe{CheckDlgButton(hw,CONSENT,0);}}invalidate_ready(&mut d);refresh(hw,&d);return 1}
 if code!=0{return 0}
 if id==OFFICIAL{drop(d);super::windows_media_ui::official_click_for(hw,l,REF,key);return 1}
 if id==CHOOSE{drop(d);if let Some(path)=choose_target(hw,l,key){if let Ok(mut d)=cell.try_borrow_mut(){d.target=Some(path.clone());text(hw,PATH,&path.to_string_lossy());unsafe{CheckDlgButton(hw,CONSENT,0);}invalidate_ready(&mut d);refresh(hw,&d)}}return 1}
 if id==CHECK{if !matches!(d.phase,Phase::Idle|Phase::Ready(_)){return 1}if !checked(hw){notice(hw,l.t("Подтвердите отдельное право и происхождение ссылки.","Confirm separate entitlement and link origin."));return 1}let(Some(target),Some(url))=(d.target.clone(),read_edit(hw,TOKEN,p::MAX_LINK_BYTES))else{return 1};
  invalidate_ready(&mut d);text(hw,TOKEN,"");let mut opaque=url.into_bytes();let parsed=std::str::from_utf8(&opaque).map_err(|_|p::Fault::Link).and_then(|url|p::parse_link(url,key));opaque.fill(0);match parsed.and_then(|link|worker_probe(link,target)){Ok(phase)=>d.phase=phase,Err(e)=>d.error=Some(e)}refresh(hw,&d);return 1}
 if id==DOWNLOAD{if !checked(hw){return 1}let phase=std::mem::replace(&mut d.phase,Phase::Idle);let Phase::Ready(t)=phase else{d.phase=phase;return 1};
  if !t.space().enough(t.bytes()){d.phase=Phase::Ready(t);return 1}if t.elapsed()>p::MAX_WAIT_AFTER_PROBE{d.error=Some(p::Fault::Expired);refresh(hw,&d);return 1}
  // Do not hold the RefCell across a nested confirmation dialog. Disable the
  // transfer controls while the modal prompt is visible, preserve exact ticket.
  enable(hw,DOWNLOAD,false);enable(hw,CHECK,false);drop(d);let approved=transfer_confirm(hw,l,&t);let Ok(mut d)=cell.try_borrow_mut()else{return 1};
  if approved&&checked(hw)&&d.target.as_deref()==Some(t.target())&&d.key==t.key()&&matches!(d.phase,Phase::Idle)&&unsafe{GetWindowTextLengthW(GetDlgItem(hw,TOKEN))}==0{match worker_download(t,true){Ok(phase)=>{d.phase=phase;d.error=None},Err(e)=>d.error=Some(e)}}else if !approved&&checked(hw)&&d.target.as_deref()==Some(t.target())&&d.key==t.key(){d.phase=Phase::Ready(t)}else{d.error=Some(p::Fault::Consent)}refresh(hw,&d);return 1}
 if id==USE_FILE{if let Phase::Done(path)=&d.phase{d.result=Some(path.clone());unsafe{KillTimer(hw,TIMER);EndDialog(hw,1);}}return 1}
 0
}
pub(super) fn open(parent:HWND,l:Lang,key:MediaKey)->Result<Option<PathBuf>,String>{
 if !key.is_win10()||reviewed_reference(key).is_none(){return Err(p::Fault::Unsupported.text(l).into())}
 if super::windows_media_ui::token_elevated()!=Some(false){return Err(l.t("Загрузка доступна только из обычного непривилегированного сеанса FRACTURE. Административный контроллер не скачивает ISO.","Download is available only in the ordinary non-elevated FRACTURE session. The administrator controller does not download ISOs.").into())}
 let point_size=theme::font_points(parent,W,H).ok_or_else(||l.t("Загрузка ISO не помещается в рабочей области. Увеличьте её или уменьшите масштаб Windows.","ISO download cannot fit the work area. Enlarge it or reduce Windows scaling.").to_owned())?;
 let state=Dialog{l,key,target:None,phase:Phase::Idle,error:None,result:None,last_status:RefCell::new(String::new()),meter:RefCell::new(None),last_bar:Cell::new(0)};
 let tpl=template(l,point_size);let d=RefCell::new(state);let code=unsafe{DialogBoxIndirectParamW(GetModuleHandleW(null()),tpl.as_ptr().cast(),parent,Some(dlg),(&d as *const RefCell<Dialog>)as LPARAM)};
 if code<0{Err(l.t("Не удалось открыть загрузку ISO.","Could not open ISO download.").into())}else if code==1{Ok(d.borrow_mut().result.take())}else{Ok(None)}
}
