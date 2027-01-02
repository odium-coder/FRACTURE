//! Honest read-only status for the unavailable separate Debian package
//! profile. Deliberately no install/Internet controls or adapter calls.
use super::{dark_dialog as theme,guest_settings::{dword,item,wordstr}};
use odium_fileguard::{debian_package_broker as broker,locale::Lang};
use std::ptr::null;
use windows_sys::Win32::{Foundation::*,System::LibraryLoader::GetModuleHandleW,UI::WindowsAndMessaging::*};
const W:u16=328;const H:u16=166;
fn template(point:u16,l:Lang,mounted:bool)->Vec<u32>{
 let reviewed=odium_fileguard::debian_offline_package::available();let available=cfg!(feature="debian-offline-package-dev")&&reviewed;
 let mut v=vec![];
 dword(&mut v,WS_POPUP|WS_CAPTION|WS_SYSMENU|WS_CLIPCHILDREN|((DS_MODALFRAME|DS_CENTER|DS_SETFONT)as u32));dword(&mut v,0);
 v.extend([6,0,0,W,H,0,0]);wordstr(&mut v,l.t("FRACTURE · Сеть и пакеты Debian","FRACTURE · Debian network and packages"));v.push(point);wordstr(&mut v,"Segoe UI");
 let(label,button)=(0x82,0x80);let style=WS_TABSTOP|BS_OWNERDRAW as u32;
 item(&mut v,0,12,9,W-24,17,0xffff,label,l.t("Интернет выключен · доступ к сети отсутствует","Internet is off · no network access"));
 item(&mut v,0,12,30,W-24,17,0xffff,label,if mounted&&available{l.t("Подключён проверенный CD · только чтение","Reviewed package CD mounted read-only")}else if available{l.t("Отдельный чистый пакетный профиль доступен","Separate clean package profile available")}else{l.t("Отдельный профиль официальных пакетов: недоступен","Separate official package profile: unavailable")});
 let package=format!("{} {} · {} · {} B",broker::PACKAGE_NAME,broker::PACKAGE_VERSION,broker::PACKAGE_ARCH,broker::PACKAGE_SIZE);
 item(&mut v,0,12,51,W-24,17,0xffff,label,&package);
 item(&mut v,0,12,74,W-24,32,0xffff,label,if mounted&&available{l.t("В госте откройте FRACTURE_DEBIAN_PKG. Сверьте HELLO.DEB и SHA256.TXT. Установка только вручную внутри гостя.","In the guest open FRACTURE_DEBIAN_PKG. Verify HELLO.DEB against SHA256.TXT. Manual guest-only installation.")}else if available{l.t("Официальная цепочка проверена для точного пакета. Выключите текущий сеанс; перед запуском выберите «Пакет Debian…».","Official chain reviewed for the exact package. Stop this session; choose Debian package… before the next launch.")}else if reviewed{l.t("Подлинность точного пакета подтверждена, но отдельный частный профиль не включён в этой сборке.","The exact package provenance is confirmed; the private package profile is not enabled in this build.")}else{l.t("Подписанная цепочка Debian не получена и не проверена. Установочный адаптер пока отсутствует.","The signed Debian chain has not been obtained or verified. The install adapter is unavailable.")});
 item(&mut v,0,12,108,W-24,29,0xffff,label,if mounted&&available{l.t("Установка пакета ещё не подтверждена. Обычный импорт отключён; удаление CD только после подтверждённого выхода.","Package installation not confirmed. Generic import disabled; owned CD cleanup requires observed session exit.")}else if available{l.t("Только проверенный hello_2.10-5_amd64.deb. Установка ещё не подтверждена; без автоматической загрузки.","Exact reviewed hello_2.10-5_amd64.deb only. Installation not confirmed; no automatic download.")}else{l.t("Установка пакета в госте не подтверждена. Обычный офлайн-сеанс и входной CD работают отдельно.","Guest package installation not confirmed. The offline desktop and inbound CD remain separate.")});
 item(&mut v,style,108,141,112,19,IDCANCEL as u16,button,l.t("Закрыть","Close"));
 if v.len()%2!=0{v.push(0)}v.chunks_exact(2).map(|w|u32::from(w[0])|(u32::from(w[1])<<16)).collect()
}
unsafe extern "system" fn proc(hw:HWND,msg:u32,wp:WPARAM,lp:LPARAM)->isize{
 if let Some(c)=theme::colors(msg,wp,lp){return c}
 if msg==WM_DRAWITEM{return theme::owner_draw(lp).unwrap_or(0)}
 if msg==WM_INITDIALOG{if !theme::initialize(hw){unsafe{EndDialog(hw,-2);}}return 1}
 if msg==WM_CLOSE||msg==WM_COMMAND&&((wp&0xffff)as i32==IDCANCEL){unsafe{EndDialog(hw,IDCANCEL as isize);}return 1}
 0
}
pub(super) fn show(owner:HWND,l:Lang,mounted:bool){
 let Some(p)=theme::font_points(owner,W,H)else{return};
 let t=template(p,l,mounted);unsafe{DialogBoxIndirectParamW(GetModuleHandleW(null()),t.as_ptr().cast(),owner,Some(proc),0);}
}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn status_only_has_no_enable_or_install_actions(){
  assert!(!broker::native_package_network_ready());
  for l in [Lang::Ru,Lang::En]{
   let words=template(9,l,false).iter().flat_map(|n|[*n as u16,(*n>>16)as u16]).collect::<Vec<_>>();
   let has=|s:&str|{let s=s.encode_utf16().chain([0]).collect::<Vec<_>>();words.windows(s.len()).any(|v|v==s)};
   assert!(has(l.t("Закрыть","Close")));assert!(has("hello 2.10-5 · amd64 · 53228 B"));
   assert!(!has("Установить"));assert!(!has("Install"));assert!(!has("Enable"));
  }
 }
}
