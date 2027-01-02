//! Shared presentation-only helpers for the Windows ISO modal stack.
//! A modal repaint can arrive while its event handler owns a mutable RefCell.
//! The palette, control painting and monitor fitting therefore depend on no
//! mutable dialog model, no file access and no privileged backend.
use crate::platform::wide;
use windows_sys::Win32::{
    Foundation::*,
    Graphics::{Dwm::DwmSetWindowAttribute,Gdi::*},
    UI::{Controls::{DRAWITEMSTRUCT,MEASUREITEMSTRUCT,ODT_BUTTON,ODT_COMBOBOX,ODS_DISABLED,ODS_FOCUS,ODS_SELECTED},
        HiDpi::{AdjustWindowRectExForDpi,GetDpiForWindow}, WindowsAndMessaging::*},
};
use std::ptr::null_mut;

pub const BG:u32=0x000c0c0c;
pub const FIELD:u32=0x00181818;
const PRESS:u32=0x002c2c2c;
const BORDER:u32=0x00363636;
const INK:u32=0x00f2f2f2;
const MUTED:u32=0x00b0b0b0;
struct Brushes{surface:HBRUSH,field:HBRUSH}
impl Brushes{fn new()->Self{unsafe{Self{surface:CreateSolidBrush(BG),field:CreateSolidBrush(FIELD)}}}}
impl Drop for Brushes{fn drop(&mut self){unsafe{for b in [self.surface,self.field]{if !b.is_null(){DeleteObject(b);}}}}}
thread_local!{static THEME:Brushes=Brushes::new();}
fn is_edit(hw:HWND)->bool{
    if hw.is_null(){return false}
    let mut name=[0u16;32];
    let n=unsafe{GetClassNameW(hw,name.as_mut_ptr(),name.len() as i32)};
    n>0 && String::from_utf16_lossy(&name[..n as usize]).eq_ignore_ascii_case("Edit")
}
/// Call BEFORE looking up or borrowing the modal state. Read-only and disabled
/// EDIT controls deliver CTLCOLORSTATIC, not CTLCOLOREDIT.
pub fn colors(message:u32,wp:WPARAM,lp:LPARAM)->Option<isize>{
    if !matches!(message,WM_CTLCOLORDLG|WM_CTLCOLORSTATIC|WM_CTLCOLOREDIT|WM_CTLCOLORLISTBOX|WM_CTLCOLORBTN){return None}
    let field=matches!(message,WM_CTLCOLOREDIT|WM_CTLCOLORLISTBOX)||(message==WM_CTLCOLORSTATIC&&is_edit(lp as HWND));
    let dc=wp as HDC;
    unsafe{SetTextColor(dc,INK);SetBkColor(dc,if field{FIELD}else{BG});SetBkMode(dc,OPAQUE as i32);}
    Some(THEME.with(|b|{let h=if field{b.field}else{b.surface};if h.is_null(){unsafe{GetStockObject(BLACK_BRUSH) as isize}}else{h as isize}}))
}
fn work_area(hwnd:HWND)->Option<RECT>{
    let monitor=unsafe{MonitorFromWindow(hwnd,MONITOR_DEFAULTTONEAREST)};
    let mut info:MONITORINFO=unsafe{std::mem::zeroed()};
    info.cbSize=std::mem::size_of::<MONITORINFO>()as u32;
    if monitor.is_null()||unsafe{GetMonitorInfoW(monitor,&mut info)}==0{return None}
    Some(info.rcWork)
}
/// Estimate dialog units from the actual Segoe UI font on the owner's
/// monitor. Standard Microsoft MapDialogRect base-unit conversion is used;
/// actual native bounds are checked again before exposing the dialog.
pub fn font_points(owner:HWND,w:u16,h:u16)->Option<u16>{
    let area=work_area(owner)?;
    let dpi=unsafe{GetDpiForWindow(owner)}.max(96).min(480);
    let dc=unsafe{GetDC(owner)};if dc.is_null(){return None}
    let face=wide("Segoe UI");let alphabet=wide("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz");
    let result=(8u16..=10u16).rev().find(|pt|{
        let px=(u32::from(*pt)*dpi+36)/72;
        let f=unsafe{CreateFontW(-(px as i32),0,0,0,FW_NORMAL as i32,0,0,0,DEFAULT_CHARSET.into(),OUT_DEFAULT_PRECIS.into(),CLIP_DEFAULT_PRECIS.into(),DEFAULT_QUALITY.into(),DEFAULT_PITCH.into(),face.as_ptr())};
        if f.is_null(){return false}
        let previous=unsafe{SelectObject(dc,f)};if previous.is_null()||previous as isize == -1{unsafe{DeleteObject(f);}return false}
        let mut metrics:TEXTMETRICW=unsafe{std::mem::zeroed()};let mut size=SIZE{cx:0,cy:0};
        let valid=unsafe{GetTextMetricsW(dc,&mut metrics)!=0&&GetTextExtentPoint32W(dc,alphabet.as_ptr(),52,&mut size)!=0};
        unsafe{SelectObject(dc,previous);DeleteObject(f);}
        if !valid||metrics.tmHeight<=0||size.cx<52{return false}
        let base_x=(size.cx/26+1)/2;
        let mut r=RECT{left:0,top:0,right:(i32::from(w)*base_x+3)/4,bottom:(i32::from(h)*metrics.tmHeight+7)/8};
        let style=WS_POPUP|WS_CAPTION|WS_SYSMENU;
        if unsafe{AdjustWindowRectExForDpi(&mut r,style,0,WS_EX_DLGMODALFRAME,dpi)}==0{return false}
        r.right-r.left+28<=area.right-area.left && r.bottom-r.top+28<=area.bottom-area.top
    });
    unsafe{ReleaseDC(owner,dc);}
    result
}
/// Put the actual modal wholly inside the owning monitor's usable area. If
/// native metrics differ enough to exceed it, fail before starting a worker.
/// No clipping of controls, no resize/reflow behind the user's back.
pub fn initialize(hwnd:HWND)->bool{
    let dark=1i32;
    unsafe{
        let _=DwmSetWindowAttribute(hwnd,20,(&dark as *const i32).cast(),4);
        let _=DwmSetWindowAttribute(hwnd,35,(&BG as *const u32).cast(),4);
        let _=DwmSetWindowAttribute(hwnd,36,(&INK as *const u32).cast(),4);
    }
    let owner=unsafe{GetWindow(hwnd,GW_OWNER)};
    let Some(a)=work_area(if owner.is_null(){hwnd}else{owner})else{return false};
    let mut r=RECT{left:0,top:0,right:0,bottom:0};
    if unsafe{GetWindowRect(hwnd,&mut r)}==0{return false}
    let w=r.right-r.left;let h=r.bottom-r.top;
    if w<=0||h<=0||w+12>a.right-a.left||h+12>a.bottom-a.top{return false}
    unsafe{SetWindowPos(hwnd,null_mut(),a.left+(a.right-a.left-w)/2,a.top+(a.bottom-a.top-h)/2,0,0,SWP_NOSIZE|SWP_NOACTIVATE|SWP_NOZORDER)!=0}
}
fn brush_rect(dc:HDC,r:&RECT,color:u32,outline:bool){
    unsafe{let b=CreateSolidBrush(color);if !b.is_null(){if outline{FrameRect(dc,r,b);}else{FillRect(dc,r,b);}DeleteObject(b);}}
}
fn draw_text(p:&DRAWITEMSTRUCT,label:&str,center:bool){
    let r=p.rcItem;let dc=p.hDC;
    let disabled=p.itemState&ODS_DISABLED!=0;let focused=p.itemState&ODS_FOCUS!=0;
    let selected=p.itemState&ODS_SELECTED!=0;
    brush_rect(dc,&r,if selected{PRESS}else{FIELD},false);
    if p.CtlType==ODT_BUTTON{brush_rect(dc,&r,if focused{MUTED}else{BORDER},true)}
    let font=unsafe{SendMessageW(p.hwndItem,WM_GETFONT,0,0)}as HGDIOBJ;
    let previous=if font.is_null(){null_mut()}else{unsafe{SelectObject(dc,font)}};
    let text=wide(label);let mut a=RECT{left:r.left+6,top:r.top,right:r.right-6,bottom:r.bottom};
    unsafe{
        SetTextColor(dc,if disabled{MUTED}else{INK});SetBkMode(dc,TRANSPARENT as i32);
        DrawTextW(dc,text.as_ptr(),text.len()as i32-1,&mut a,DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS|if center{DT_CENTER}else{DT_LEFT});
        if focused{let f=RECT{left:r.left+3,top:r.top+2,right:r.right-3,bottom:r.bottom-2};DrawFocusRect(dc,&f);}
        if !previous.is_null()&&previous as isize != -1{SelectObject(dc,previous);}
    }
}
fn button_text(p:&DRAWITEMSTRUCT)->String{
    let mut buffer=[0u16;384];let n=unsafe{GetWindowTextW(p.hwndItem,buffer.as_mut_ptr(),buffer.len()as i32)}.max(0)as usize;
    String::from_utf16_lossy(&buffer[..n.min(buffer.len()-1)])
}
fn combo_text(p:&DRAWITEMSTRUCT)->String{
    if p.itemID==u32::MAX{return String::new()}
    let n=unsafe{SendMessageW(p.hwndItem,CB_GETLBTEXTLEN,p.itemID as usize,0)};
    if !(0..=256).contains(&n){return String::new()}
    let mut b=vec![0u16;n as usize+1];
    let got=unsafe{SendMessageW(p.hwndItem,CB_GETLBTEXT,p.itemID as usize,b.as_mut_ptr()as LPARAM)};
    if got<0||got>n{return String::new()}
    String::from_utf16_lossy(&b[..got as usize])
}
/// Generic owner-drawn pushbuttons and native combo items; actual button
/// commands, selections and labels remain native. A source card has its own
/// richer owner-draw handler and calls this helper only for Close.
pub fn owner_draw(lp:LPARAM)->Option<isize>{
    if lp==0{return None}
    let p=unsafe{&*(lp as *const DRAWITEMSTRUCT)};
    if p.hwndItem.is_null()||p.hDC.is_null(){return None}
    match p.CtlType{
        ODT_BUTTON=>{draw_text(p,&button_text(p),true);Some(1)},
        ODT_COMBOBOX=>{draw_text(p,&combo_text(p),false);Some(1)},
        _=>None
    }
}
/// Fixed owner-drawn combo may request this before WM_INITDIALOG. Derive a
/// fallback from actual DPI; the dialog subsequently sets both heights in
/// its exact mapped font units.
pub fn measure_combo(hwnd:HWND,lp:LPARAM)->Option<isize>{
    if lp==0{return None}
    let p=unsafe{&mut*(lp as *mut MEASUREITEMSTRUCT)};
    if p.CtlType!=ODT_COMBOBOX{return None}
    p.itemHeight=(20*unsafe{GetDpiForWindow(hwnd)}.clamp(96,480)+95)/96;Some(1)
}
pub fn fit_combo(hwnd:HWND,id:i32){
    let mut r=RECT{left:0,top:0,right:1,bottom:11};
    if unsafe{MapDialogRect(hwnd,&mut r)}!=0&&r.bottom>=12{
        unsafe{SendDlgItemMessageW(hwnd,id,CB_SETITEMHEIGHT,0,r.bottom as LPARAM);SendDlgItemMessageW(hwnd,id,CB_SETITEMHEIGHT,usize::MAX,r.bottom as LPARAM);}
    }
}
