//! Native dark source chooser. Only explicit user actions; filtered labels do
//! not become URLs, commands, or media identities. No script execution.
use crate::platform::{self,wide};
use super::{guest_settings::{dword,item,wordstr},dark_dialog as theme};
use odium_fileguard::{locale::Lang,windows_guest_plan::{MediaKey,reviewed_reference},windows_media_ux as ux,windows_source_choices::{self as policy,Action,Source,SOURCES,State}};
use std::{cell::RefCell,path::PathBuf,ptr::null};
use windows_sys::Win32::{Foundation::*,Graphics::Gdi::*,System::LibraryLoader::GetModuleHandleW,
 UI::{Controls::{DRAWITEMSTRUCT,ODS_FOCUS,ODS_SELECTED,ODS_DISABLED,EM_LIMITTEXT},Input::KeyboardAndMouse::EnableWindow,WindowsAndMessaging::*}};
const SEARCH:i32=1450;const TITLE:i32=1451;const SUMMARY:i32=1452;const LINK:i32=1453;const FIRST:i32=1460;const W:u16=policy::DIALOG_W;
const PANEL:u32=0x00181818;const SELECTED:u32=0x00272727;const LINE:u32=0x00363636;const PRIMARY:u32=0x00f0efee;const MUTED:u32=0x00b0adab;const CAUTION:u32=0x0066b9e3;
struct Dialog{l:Lang,key:MediaKey,allow_mutation:bool,result:Option<PathBuf>,visible:Vec<Source>}
#[derive(Clone,Copy)]struct PaintSpec{l:Lang,key:MediaKey,allow_mutation:bool}
struct Context{paint:PaintSpec,state:RefCell<Dialog>}
fn template(l:Lang,point_size:u16)->Vec<u32>{
 let mut v=Vec::new();dword(&mut v,WS_POPUP|WS_CAPTION|WS_SYSMENU|WS_CLIPCHILDREN|((DS_MODALFRAME|DS_CENTER|DS_SETFONT)as u32));dword(&mut v,0);
 v.extend([11,0,0,W,policy::DIALOG_H,0,0]);wordstr(&mut v,l.t("FRACTURE · Источники","FRACTURE · Choose download source"));v.push(point_size);wordstr(&mut v,"Segoe UI");
 let(label,edit,button)=(0x82,0x81,0x80);
 item(&mut v,0,12,8,W-24,14,TITLE as u16,label,l.t("Выбрать источник","Choose download source"));
 item(&mut v,0,12,28,62,13,0xffff,label,l.t("Поиск:","Search:"));
 item(&mut v,WS_BORDER|WS_TABSTOP|ES_AUTOHSCROLL as u32,77,26,W-89,17,SEARCH as u16,edit,"");
 // Owner draw real native buttons, with accessible title/status text.
 for (i,s) in SOURCES.iter().enumerate(){let r=policy::card_rect(i).expect("fixed source card");item(&mut v,WS_TABSTOP|BS_OWNERDRAW as u32,r.x,r.y,r.w,r.h,(FIRST+i as i32)as u16,button,s.title(l));}
 item(&mut v,0,12,policy::SUMMARY_Y,W-24,12,SUMMARY as u16,label,"");
 item(&mut v,WS_BORDER|WS_TABSTOP|ES_READONLY as u32|ES_AUTOHSCROLL as u32,12,policy::LINK_Y,W-68,15,LINK as u16,edit,"");
 item(&mut v,WS_TABSTOP|BS_OWNERDRAW as u32,W-51,policy::CLOSE_Y,39,19,IDCANCEL as u16,button,l.t("Выход","Close"));
 if v.len()%2!=0{v.push(0)}v.chunks_exact(2).map(|w|u32::from(w[0])|(u32::from(w[1])<<16)).collect()
}
fn text(hw:HWND,id:i32,s:&str){unsafe{SetDlgItemTextW(hw,id,wide(s).as_ptr());}}
fn edit(hw:HWND,id:i32)->Option<String>{let n=unsafe{GetWindowTextLengthW(GetDlgItem(hw,id))};if !(0..=512).contains(&n){return None}let mut buf=vec![0u16;n as usize+1];let m=unsafe{GetDlgItemTextW(hw,id,buf.as_mut_ptr(),buf.len()as i32)};if m>n as u32{return None}String::from_utf16(&buf[..m as usize]).ok()}
fn refresh(hw:HWND,d:&mut Dialog){
 let q=edit(hw,SEARCH).unwrap_or_else(||"\u{fffd}".repeat(513));d.visible=policy::session_filter(&q,d.l,d.key,d.allow_mutation);
 for (i,s) in SOURCES.iter().enumerate(){let control=unsafe{GetDlgItem(hw,FIRST+i as i32)};let pos=d.visible.iter().position(|x|x==s);
  if let Some(card)=pos.and_then(policy::card_rect){let mut r=RECT{left:card.x as i32,top:card.y as i32,right:(card.x+card.w)as i32,bottom:(card.y+card.h)as i32};
   unsafe{MapDialogRect(hw,&mut r);MoveWindow(control,r.left,r.top,r.right-r.left,r.bottom-r.top,1);ShowWindow(control,SW_SHOW);EnableWindow(control,i32::from(s.session_action(d.key,true,d.allow_mutation).is_some()));InvalidateRect(control,null(),1);}
  }else{unsafe{ShowWindow(control,SW_HIDE);}}
 }
 let summary=if d.visible.is_empty(){d.l.t("Нет подходящих источников.","No matching sources.").into()}else{format!("{} {} / {} · {}",d.l.t("Источники:","Sources:"),d.visible.len(),SOURCES.len(),d.l.t("Доступность не подтверждена","Availability unverified"))};text(hw,SUMMARY,&summary);unsafe{InvalidateRect(hw,null(),1);}
}
fn fill(dc:HDC,r:&RECT,c:u32){unsafe{let b=CreateSolidBrush(c);if !b.is_null(){FillRect(dc,r,b);DeleteObject(b);}}}
fn outline(dc:HDC,r:&RECT,c:u32){unsafe{let b=CreateSolidBrush(c);if !b.is_null(){FrameRect(dc,r,b);DeleteObject(b);}}}
fn draw_text(dc:HDC,s:&str,r:RECT,c:u32,flags:u32){let w=wide(s);let mut r=r;unsafe{SetTextColor(dc,c);SetBkMode(dc,TRANSPARENT as i32);DrawTextW(dc,w.as_ptr(),w.len()as i32-1,&mut r,flags);}}
fn draw_card(p:&DRAWITEMSTRUCT,d:PaintSpec,s:Source){
 let dc=p.hDC;let r=p.rcItem;let h=r.bottom-r.top;let w=r.right-r.left;if w<40||h<20{return}
 let pressed=p.itemState&ODS_SELECTED!=0;let focus=p.itemState&ODS_FOCUS!=0;let disabled=p.itemState&ODS_DISABLED!=0;
 fill(dc,&r,if pressed{SELECTED}else{PANEL});outline(dc,&r,if focus{MUTED}else{LINE});
 let status_color=match s.state(d.key){State::UserAction|State::NeedsOfficialLink=>CAUTION,State::LocalPicker=>PRIMARY,_=>MUTED};
 let inset=(h/7).clamp(5,12);let dot=(h/10).clamp(3,6);
 fill(dc,&RECT{left:r.left+inset,top:r.top+h/4,right:r.left+inset+dot,bottom:r.top+h/4+dot},status_color);
 let left=r.left+inset+dot+8;let right=r.right-inset;
 let split=left+(right-left)*53/100;
 let font=unsafe{SendMessageW(p.hwndItem,WM_GETFONT,0,0)}as HGDIOBJ;let old=if font.is_null(){std::ptr::null_mut()}else{unsafe{SelectObject(dc,font)}};
 // Two readable lines instead of three squeezed lines in a tall, clipped
 // dialog. Status is separate from title and never styled as availability.
 draw_text(dc,s.title(d.l),RECT{left,top:r.top+2,right:split-5,bottom:r.top+h/2},if disabled{MUTED}else{PRIMARY},DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS);
 draw_text(dc,s.session_status(d.l,d.key,d.allow_mutation),RECT{left:split,top:r.top+2,right,bottom:r.top+h/2},status_color,DT_SINGLELINE|DT_VCENTER|DT_RIGHT|DT_END_ELLIPSIS);
 draw_text(dc,s.session_details(d.l,d.key,d.allow_mutation),RECT{left,top:r.top+h/2,right,bottom:r.bottom-2},MUTED,DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS);
 if focus{let inner=RECT{left:r.left+3,top:r.top+3,right:r.right-3,bottom:r.bottom-3};unsafe{DrawFocusRect(dc,&inner);}}if !old.is_null(){unsafe{SelectObject(dc,old);}}
}
unsafe extern "system" fn dlg(hw:HWND,msg:u32,wp:WPARAM,lp:LPARAM)->isize{
 if let Some(c)=theme::colors(msg,wp,lp){return c}
 if msg==WM_INITDIALOG{
  unsafe{SetWindowLongPtrW(hw,GWLP_USERDATA,lp);}
  if !theme::initialize(hw){unsafe{EndDialog(hw,-2);}return 1}
  unsafe{SendDlgItemMessageW(hw,SEARCH,EM_LIMITTEXT,180,0);}
  let ctx=unsafe{&*(lp as *const Context)};let Ok(mut d)=ctx.state.try_borrow_mut()else{return 0};
  text(hw,TITLE,&format!("{} · {}",d.l.t("Источники","Download sources"),ux::media_label(d.key)));
  if let Some(reference)=reviewed_reference(d.key){text(hw,LINK,reference.landing_page)}
  for (i,s)in SOURCES.iter().enumerate(){text(hw,FIRST+i as i32,&format!("{} — {}",s.title(d.l),s.session_status(d.l,d.key,d.allow_mutation)));}
  refresh(hw,&mut d);return 1;
 }
 let p=unsafe{GetWindowLongPtrW(hw,GWLP_USERDATA)}as *const Context;if p.is_null(){return 0}let ctx=unsafe{&*p};let cell=&ctx.state;
 // Painting is independent of mutable state even during SetWindowText,
 // MoveWindow and nested callbacks. Commands still acquire the state.
 if msg==WM_DRAWITEM{if lp==0{return 0}let dis=unsafe{&*(lp as *const DRAWITEMSTRUCT)};if let Some(s)=usize::try_from(dis.CtlID as i32-FIRST).ok().and_then(|i|SOURCES.get(i).copied()){draw_card(dis,ctx.paint,s);return 1}return theme::owner_draw(lp).unwrap_or(0);}
 if msg==WM_CLOSE{unsafe{EndDialog(hw,0);}return 1}
 if msg!=WM_COMMAND{return 0}
 let id=(wp&0xffff)as i32;let notify=(wp>>16)as u16;
 if id==IDCANCEL{unsafe{EndDialog(hw,0);}return 1}
 if id==SEARCH&&notify==EN_CHANGE as u16{if let Ok(mut d)=cell.try_borrow_mut(){refresh(hw,&mut d)}return 1}
 if notify!=0{return 0}
 let (l,key,choice)={let Ok(d)=cell.try_borrow()else{return 0};let Some(s)=usize::try_from(id-FIRST).ok().and_then(|i|SOURCES.get(i).copied())else{return 0};if !d.visible.contains(&s){return 1}let Some(a)=s.session_action(d.key,true,d.allow_mutation)else{return 1};(d.l,d.key,a)};
 match choice{
  Action::OfficialIsoPage=>{if let Some(r)=reviewed_reference(key){text(hw,LINK,r.landing_page)}super::windows_media_ui::official_click_for(hw,l,LINK,key)},
  Action::DirectTransferDialog=>{match super::iso_download_ui::open(hw,l,key){Ok(Some(path))=>{if let Ok(mut d)=cell.try_borrow_mut(){d.result=Some(path);unsafe{EndDialog(hw,1);}}},Ok(None)=>{},Err(e)=>{unsafe{MessageBoxW(hw,wide(e).as_ptr(),wide("FRACTURE").as_ptr(),MB_OK|MB_ICONWARNING);}}}},
  Action::OfficialCreationToolPage=>{text(hw,LINK,ux::OFFICIAL_CREATION_TOOL_PAGE);super::windows_media_ui::creation_tool_click(hw,l,LINK,key)},
  Action::ThirdPartyReference=>{text(hw,LINK,policy::FIDO_REFERENCE);super::windows_media_ui::fido_reference_click(hw,l,LINK)},
  Action::LocalPicker=>{if let Some(path)=platform::choose_file(hw,false,false,l){if path.extension().and_then(|x|x.to_str()).is_some_and(|x|x.eq_ignore_ascii_case("iso")){if let Ok(mut d)=cell.try_borrow_mut(){d.result=Some(path);unsafe{EndDialog(hw,1);}}}else{unsafe{MessageBoxW(hw,wide(l.t("Выберите локальный .iso.","Select a local .iso.")).as_ptr(),wide("FRACTURE").as_ptr(),MB_OK|MB_ICONWARNING);}}}}
 }
 1
}
pub(super) fn open(parent:HWND,l:Lang,key:MediaKey,allow_mutation:bool)->Result<Option<PathBuf>,String>{
 if reviewed_reference(key).is_none(){return Err(l.t("Выберите подтверждённую версию ISO.","Select a reviewed ISO version.").into())}
 let size=theme::font_points(parent,W,policy::DIALOG_H).ok_or_else(||l.t("Окно источников не помещается на экране. Увеличьте рабочую область или уменьшите масштаб Windows.","Source dialog cannot fit. Enlarge the usable display or reduce Windows scaling.").to_owned())?;
 let ctx=Context{paint:PaintSpec{l,key,allow_mutation},state:RefCell::new(Dialog{l,key,allow_mutation,result:None,visible:SOURCES.to_vec()})};
 let t=template(l,size);let code=unsafe{DialogBoxIndirectParamW(GetModuleHandleW(null()),t.as_ptr().cast(),parent,Some(dlg),(&ctx as *const Context)as LPARAM)};
 if code<0{Err(l.t("Не удалось открыть источники полностью в рабочей области.","Could not fit the complete source dialog in the work area.").into())}else if code==1{Ok(ctx.state.borrow_mut().result.take())}else{Ok(None)}
}
