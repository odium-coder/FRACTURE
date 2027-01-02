//! Explicit language choice, no file writes, no network, no Yes/No ambiguity.
use super::{dark_dialog as theme,guest_settings::{dword,item,wordstr}};
use odium_fileguard::locale::Lang;
use std::ptr::null;
use windows_sys::Win32::{Foundation::*,System::LibraryLoader::GetModuleHandleW,UI::{Input::KeyboardAndMouse::SetFocus,WindowsAndMessaging::*}};
const RU:i32=910;const EN:i32=911;const W:u16=258;const H:u16=112;
fn template(point:u16,session_only:bool)->Vec<u32>{
 let mut v=vec![];
 dword(&mut v,WS_POPUP|WS_CAPTION|WS_SYSMENU|WS_CLIPCHILDREN|((DS_MODALFRAME|DS_CENTER|DS_SETFONT)as u32));dword(&mut v,0);
 v.extend([5,0,0,W,H,0,0]);wordstr(&mut v,"FRACTURE · Язык / Language");v.push(point);wordstr(&mut v,"Segoe UI");
 let(label,button)=(0x82,0x80);let style=WS_TABSTOP|BS_OWNERDRAW as u32;
 item(&mut v,0,12,9,W-24,28,0xffff,label,"Выберите язык интерфейса и отчётов.\r\nChoose the interface and report language.");
 item(&mut v,0,12,39,W-24,19,0xffff,label,if session_only{"DEV: для текущего сеанса / for this session"}else{"Настройку можно изменить позже / Change anytime"});
 item(&mut v,style,12,61,113,22,RU as u16,button,"Русский");
 item(&mut v,style,133,61,113,22,EN as u16,button,"English");
 item(&mut v,style,81,88,96,17,IDCANCEL as u16,button,"Отмена / Cancel");
 if v.len()%2!=0{v.push(0)}v.chunks_exact(2).map(|w|u32::from(w[0])|(u32::from(w[1])<<16)).collect()
}
unsafe extern "system" fn proc(hw:HWND,msg:u32,wp:WPARAM,lp:LPARAM)->isize{
 if let Some(c)=theme::colors(msg,wp,lp){return c}
 if msg==WM_DRAWITEM{return theme::owner_draw(lp).unwrap_or(0)}
 if msg==WM_INITDIALOG{
  if !theme::initialize(hw){unsafe{EndDialog(hw,-2);}return 1}
  let first=if lp==2{EN}else{RU};unsafe{SetFocus(GetDlgItem(hw,first));}return 0
 }
 let id=(wp&0xffff)as i32;
 if msg==WM_CLOSE||msg==WM_COMMAND&&id==IDCANCEL{unsafe{EndDialog(hw,IDCANCEL as isize);}return 1}
 if msg==WM_COMMAND&&(wp>>16)==0&&matches!(id,RU|EN){unsafe{EndDialog(hw,id as isize);}return 1}
 0
}
pub(super) fn choose(owner:HWND,current:Option<Lang>)->Option<Lang>{
 let point=theme::font_points(owner,W,H).unwrap_or(9);
 let t=template(point,cfg!(feature="qemu-windows-clean-dev"));
 let init=match current{Some(Lang::Ru)=>1,Some(Lang::En)=>2,None=>0};
 let answer=unsafe{DialogBoxIndirectParamW(GetModuleHandleW(null()),t.as_ptr().cast(),owner,Some(proc),init)};
 match answer{x if x==RU as isize=>Some(Lang::Ru),x if x==EN as isize=>Some(Lang::En),_=>None}
}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn dialog_has_explicit_native_buttons(){
  let v=template(9,true);let units=v.iter().flat_map(|x|[*x as u16,(*x>>16)as u16]).collect::<Vec<_>>();
  let has=|s:&str|{let s=s.encode_utf16().chain([0]).collect::<Vec<_>>();units.windows(s.len()).any(|x|x==s)};
  assert!(has("Русский")&&has("English")&&has("Отмена / Cancel"));assert!(!has("Да / Yes"));assert!(has("DEV: для текущего сеанса / for this session"));
 }
}
