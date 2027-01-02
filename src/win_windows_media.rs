//! Explicit fixed-URI browser handoff. No ISO download, login, license
//! operation or arbitrary URL. Elevated and unknown tokens get copyable text.
use crate::platform::wide;
use odium_fileguard::{locale::Lang,windows_guest_plan::{MediaKey,reviewed_reference},windows_media_ux::{self as ux,LinkAction}};
use std::ptr::{null,null_mut};
use windows_sys::Win32::{Foundation::*,Security::{GetTokenInformation,TokenElevation,TOKEN_ELEVATION,TOKEN_QUERY},
 System::Threading::{GetCurrentProcess,OpenProcessToken},
 UI::{Controls::EM_SETSEL,Input::KeyboardAndMouse::SetFocus,Shell::ShellExecuteW,WindowsAndMessaging::*}};
pub(super) fn token_elevated()->Option<bool>{
 let mut token:HANDLE=null_mut();
 if unsafe{OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&mut token)}==0||token.is_null(){return None}
 let mut data:TOKEN_ELEVATION=unsafe{std::mem::zeroed()};let mut size=0u32;
 let ok=unsafe{GetTokenInformation(token,TokenElevation,(&mut data as *mut TOKEN_ELEVATION).cast(),std::mem::size_of::<TOKEN_ELEVATION>() as u32,&mut size)};
 unsafe{CloseHandle(token);}
 if ok==0||size as usize!=std::mem::size_of::<TOKEN_ELEVATION>(){None}else{Some(data.TokenIsElevated!=0)}
}
fn present_link(hw:HWND,l:Lang,control:i32,url:&str,reason:&str){
 let text=format!("{}\n\n{}\n\n{}",reason,url,l.t("Ссылка выделена: Ctrl+C, затем откройте обычный браузер. Этот переход сам ничего не скачивает и не запускает.","Link selected: Ctrl+C, then open your ordinary browser. This handoff itself does not download or run anything."));
 unsafe{MessageBoxW(hw,wide(text).as_ptr(),wide(l.t("Официальный ISO Microsoft","Official Microsoft ISO")).as_ptr(),MB_OK|MB_ICONINFORMATION);
 let edit=GetDlgItem(hw,control);if !edit.is_null(){SetDlgItemTextW(hw,control,wide(url).as_ptr());SetFocus(edit);SendMessageW(edit,EM_SETSEL,0,-1);}}
}
/// Only call from an explicit UI button event. Fixed public HTTPS origin.
pub(super) fn official_click(hw:HWND,l:Lang,control:i32){
 official_click_for(hw,l,control,MediaKey::RetailWin10RuX64)
}
pub(super) fn official_click_for(hw:HWND,l:Lang,control:i32,key:MediaKey){
 let Some(r)=reviewed_reference(key)else{return};
 match ux::link_action_for(true,token_elevated(),key){
  LinkAction::None=>(),
  LinkAction::PresentLinkOnly=>present_link(hw,l,control,r.landing_page,l.t("Для безопасности не открываем браузер из сеанса администратора или неподтверждённого токена.","For safety, the browser is not opened from an administrator session or unverified token.")),
  LinkAction::OpenOfficialPage(url)=>{
   let result=unsafe{ShellExecuteW(hw,wide("open").as_ptr(),wide(url).as_ptr(),null(),null(),SW_SHOWNORMAL)};
   if result as isize<=32{present_link(hw,l,control,r.landing_page,l.t("Не удалось открыть системный браузер.","Could not open the default browser."))}
  }
 }
}

/// Separate user-approved handoff to the official tool instructions, not an
/// EXE launch or a host operation. Both ordinary and admin builds remain inert
/// until the person uses Microsoft independently; admin tokens get text only.
pub(super) fn creation_tool_click(hw:HWND,l:Lang,control:i32,key:MediaKey){
 if !key.is_win10(){return}
 let approved=unsafe{MessageBoxW(hw,wide(ux::creation_tool_notice(l)).as_ptr(),wide("Windows 10 · Media Creation Tool").as_ptr(),MB_YESNO|MB_ICONWARNING|MB_DEFBUTTON2)==IDYES};
 match ux::creation_tool_action(approved,token_elevated(),key){
  LinkAction::None=>(),
  LinkAction::PresentLinkOnly=>present_link(hw,l,control,ux::OFFICIAL_CREATION_TOOL_PAGE,l.t("Скопируйте адрес и откройте обычный браузер самостоятельно. Никакой инструмент не запускался.","Copy the address and open your ordinary browser yourself. No tool has been launched.")),
  LinkAction::OpenOfficialPage(url)=>{
   let result=unsafe{ShellExecuteW(hw,wide("open").as_ptr(),wide(url).as_ptr(),null(),null(),SW_SHOWNORMAL)};
   if result as isize<=32{present_link(hw,l,control,url,l.t("Не удалось открыть системный браузер.","Could not open the default browser."))}
  }
 }
}

/// Informational Fido repository only. No helper download, command, script,
/// URL acquisition or region workaround. Elevated tokens get selectable text.
pub(super) fn fido_reference_click(hw:HWND,l:Lang,control:i32){
 use odium_fileguard::windows_source_choices::FIDO_REFERENCE;
 let msg=l.t("Fido — сторонний проект pbatard, здесь только ссылка на его документацию. FRACTURE не скачивает, не исполняет и не использует его для получения ISO. Только точный официальный ISO и проверенный SHA-256 принимаются при импорте. Открыть справочную страницу?", "Fido is an independent project by pbatard, listed only for its documentation. FRACTURE does not download, run or use it to retrieve ISOs. Import still requires exact official media and reviewed SHA-256. Open the reference page?");
 if unsafe{MessageBoxW(hw,wide(msg).as_ptr(),wide("Fido · third-party reference").as_ptr(),MB_YESNO|MB_ICONINFORMATION|MB_DEFBUTTON2)}!=IDYES{return}
 if token_elevated()!=Some(false){present_link(hw,l,control,FIDO_REFERENCE,l.t("Справочная ссылка. Откройте обычный браузер самостоятельно.","Reference link. Open your ordinary browser yourself."));return}
 let result=unsafe{ShellExecuteW(hw,wide("open").as_ptr(),wide(FIDO_REFERENCE).as_ptr(),null(),null(),SW_SHOWNORMAL)};
 if result as isize<=32{present_link(hw,l,control,FIDO_REFERENCE,l.t("Не удалось открыть справочную страницу.","Could not open the reference page."))}
}
