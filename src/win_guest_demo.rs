//! Modeless native display for the immutable, authored Mini OS demo.
//! Guest execution is strictly the fixed-image interpreter. This window has
//! no file chooser, drag/drop, clipboard bridge, process/network or VM backend.
use super::{BG, BORDER, CAUTION, CARD, DIM, DISABLED, HOVER, SIDEBAR, TEXT,
    available_window_size, draw, font, monitor_work_area, rgb, scale, shade};
use crate::platform::wide;
use fracture_fixed_guest_runtime::{FixedGuest, Key, State, TextCell};
use odium_fileguard::locale::Lang;
use std::{cell::{Cell, RefCell}, ptr::{null, null_mut}};
use windows_sys::Win32::{
    Foundation::*,
    Graphics::{Dwm::DwmSetWindowAttribute, Gdi::*},
    System::LibraryLoader::GetModuleHandleW,
    UI::{
        Controls::{DRAWITEMSTRUCT, ODS_DISABLED, ODS_FOCUS, ODS_SELECTED},
        HiDpi::GetDpiForWindow,
        Input::KeyboardAndMouse::{EnableWindow, GetKeyState, SetFocus, VK_CONTROL, VK_MENU},
        WindowsAndMessaging::*,
    },
};

const FIRST_KEY: usize = 601;
const KEYS: [Key; 7] = [Key::Home,Key::CheckFixture,Key::Journal,Key::About,
    Key::Graphics,Key::Text,Key::Quit];
const CLASS: &str = "FractureFixedMiniOsDemo";
thread_local!{
    static DEMO_WINDOW: Cell<HWND> = const {Cell::new(null_mut())};
    static REGISTERED: Cell<bool> = const {Cell::new(false)};
}
pub(super) fn is_open() -> bool {
    DEMO_WINDOW.with(|v| !v.get().is_null())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RunState { Ready, Halted, Faulted }
enum Display {
    Graphics { pixels:Vec<u32> },
    Text(Vec<TextCell>),
}
impl Display {
    fn actual(guest:&FixedGuest)->Result<Self,String>{
        if let Some(g)=guest.graphics_frame(){
            if g.width!=320 || g.height!=200 || g.pixels.len()!=320*200 {
                return Err("unexpected guest framebuffer dimensions".into());
            }
            // Top-down Windows DIB, explicit RGB -> BGRX, no inferred telemetry.
            let pixels=g.pixels.into_iter().map(|i|{
                let [r,g,b]=g.palette[usize::from(i)];
                u32::from(b) | (u32::from(g)<<8) | (u32::from(r)<<16)
            }).collect();
            Ok(Self::Graphics{pixels})
        }else{
            let cells=guest.screen();
            if cells.len()!=80*25 { return Err("unexpected guest text buffer dimensions".into());}
            Ok(Self::Text(cells))
        }
    }
}
struct Demo {
    guest:Option<FixedGuest>,
    display:Display,
    state:RunState,
    fault:Option<String>,
    instructions:u64,
}
impl Demo {
    fn start()->Result<Self,String>{
        let mut guest=FixedGuest::new_graphics().map_err(|e|e.to_string())?;
        if guest.run().map_err(|e|e.to_string())? != State::WaitingForKey {
            return Err("fixed guest stopped before its menu".into());
        }
        guest.send_key(Key::Graphics).map_err(|e|e.to_string())?;
        if guest.run().map_err(|e|e.to_string())? != State::WaitingForKey {
            return Err("fixed guest stopped before its display menu".into());
        }
        // A successful mode request may still return the guest's text fallback.
        // Capture whichever actual display is reported by the interpreter.
        let display=Display::actual(&guest)?;
        let instructions=guest.instructions();
        Ok(Self{guest:Some(guest),display,state:RunState::Ready,fault:None,instructions})
    }
    fn apply(&mut self,key:Key){
        let Some(mut guest)=self.guest.take() else{return};
        let result=guest.send_key(key).and_then(|_|guest.run()).map_err(|e|e.to_string())
            .and_then(|state|Display::actual(&guest).map(|frame|(state,frame)));
        self.instructions=guest.instructions();
        match result{
            Ok((State::WaitingForKey,frame))=>{
                self.display=frame;
                self.state=RunState::Ready;
                self.guest=Some(guest);
            }
            Ok((State::Halted,frame))=>{
                self.display=frame;
                self.state=RunState::Halted;
                // Drop the owned RAM. This is not physical memory erasure.
            }
            Err(error)=>{
                // Retain the last valid observed framebuffer only; never
                // convert an interpreter fault into a successful boot/scan.
                self.state=RunState::Faulted;
                self.fault=Some(error.chars().take(220).collect());
            }
        }
    }
    fn status(&self,l:Lang)->String{
        match self.state{
            RunState::Ready=>format!("{}  ·  {}  ·  {}: {}",match &self.display {Display::Graphics{..}=>"VGA 320×200",Display::Text(_)=>"VGA 80×25"},l.t("Демо ждёт ввода","Demo waiting for input"),
                l.t("Инструкций","Instructions"),self.instructions),
            RunState::Halted=>l.t("Демо остановлено. Последний кадр сохранён; рабочая память освобождена.",
                "Demo halted. Final frame retained; guest memory released.").into(),
            RunState::Faulted=>format!("{}: {}",
                l.t("Ошибка демо; последний подтверждённый кадр","Demo failed; last confirmed frame"),
                self.fault.as_deref().unwrap_or("unknown")),
        }
    }
}
struct GuestWindow{
    owner:HWND,
    l:Lang,
    demo:RefCell<Demo>,
    buttons:[Cell<HWND>;7],
}
struct CreateState(Option<Box<GuestWindow>>);

fn caption(l:Lang,index:usize)->&'static str{
    match index{
        0=>l.t("1  Обзор","1  Home"),
        1=>l.t("2  Образец","2  Fixture"),
        2=>l.t("3  Журнал","3  Events"),
        3=>l.t("4  О системе","4  About"),
        4=>l.t("G  Графика","G  Graphics"),
        5=>l.t("T  Текст","T  Text"),
        _=>l.t("Q  Стоп","Q  Stop"),
    }
}
#[derive(Clone,Copy)]
struct Geometry{
    frame:RECT,
    toolbar:[RECT;7],
    header:RECT,
    footer:RECT,
}
fn bounds(x:i32,y:i32,w:i32,h:i32)->RECT{
    RECT{left:x,top:y,right:x+w.max(1),bottom:y+h.max(1)}
}
fn geometry(w:i32,h:i32,dpi:u32)->Geometry{
    let margin=scale(dpi,14).clamp(6,(w/9).max(6));
    let gap=scale(dpi,6).max(3);
    let rows=if w>=scale(dpi,810){1}else{2};
    let btn_h=scale(dpi,32).min(((h-scale(dpi,110))/4).max(18));
    let footer_h=scale(dpi,28);
    let toolbar_h=rows*btn_h+(rows-1)*gap;
    let toolbar_y=(h-footer_h-toolbar_h-gap).max(scale(dpi,80));
    let header_h=scale(dpi,65).min((toolbar_y/2).max(24));
    let toolbar=std::array::from_fn(|i|{
        let (row,col,count)=if rows==1{(0,i as i32,7)}
            else if i<4{(0,i as i32,4)}else{(1,(i-4) as i32,3)};
        let inner=(w-2*margin-(count-1)*gap).max(count);
        let width=inner/count;
        bounds(margin+col*(width+gap),toolbar_y+row*(btn_h+gap),width,btn_h)
    });
    Geometry{
        header:bounds(margin,scale(dpi,8),w-2*margin,header_h-scale(dpi,8)),
        frame:bounds(margin,header_h,w-2*margin,(toolbar_y-gap-header_h).max(1)),
        toolbar,
        footer:bounds(margin,(h-footer_h).max(0),w-2*margin,footer_h),
    }
}
fn fitted(area:RECT,src_w:i32,src_h:i32,integer:bool)->RECT{
    let w=(area.right-area.left).max(1);
    let h=(area.bottom-area.top).max(1);
    let mul=(w/src_w).min(h/src_h);
    let (width,height)=if integer && mul>=1{(src_w*mul,src_h*mul)}
        else if i64::from(w)*i64::from(src_h)<=i64::from(h)*i64::from(src_w){
            (w,((i64::from(w)*i64::from(src_h))/i64::from(src_w)) as i32)
        }else{(((i64::from(h)*i64::from(src_w))/i64::from(src_h)) as i32,h)};
    let width=width.max(1);let height=height.max(1);
    bounds(area.left+(w-width)/2,area.top+(h-height)/2,width,height)
}
fn client(hwnd:HWND)->RECT{
    let mut r:RECT=unsafe{std::mem::zeroed()};
    unsafe{GetClientRect(hwnd,&mut r)};
    r
}
fn dpi(hwnd:HWND)->u32{unsafe{GetDpiForWindow(hwnd)}.max(96)}
fn layout(hwnd:HWND,window:&GuestWindow){
    let r=client(hwnd);let g=geometry(r.right,r.bottom,dpi(hwnd));
    for (b,rect) in window.buttons.iter().zip(g.toolbar){
        if !b.get().is_null(){unsafe{
            MoveWindow(b.get(),rect.left,rect.top,rect.right-rect.left,rect.bottom-rect.top,1);
        }}
    }
    unsafe{InvalidateRect(hwnd,null(),0)};
}
fn controls(window:&GuestWindow){
    let enabled=window.demo.try_borrow().is_ok_and(|m|m.state==RunState::Ready);
    for b in &window.buttons{
        if !b.get().is_null(){unsafe{EnableWindow(b.get(),i32::from(enabled));InvalidateRect(b.get(),null(),0);}}
    }
}
const VGA16:[u32;16]=[
    rgb(0,0,0),rgb(0,0,170),rgb(0,170,0),rgb(0,170,170),
    rgb(170,0,0),rgb(170,0,170),rgb(170,85,0),rgb(170,170,170),
    rgb(85,85,85),rgb(85,85,255),rgb(85,255,85),rgb(85,255,255),
    rgb(255,85,85),rgb(255,85,255),rgb(255,255,85),rgb(255,255,255),
];
fn paint_text(dc:HDC,area:RECT,cells:&[TextCell])->bool{
    if cells.len()!=2000 || area.right<=area.left || area.bottom<=area.top{return false;}
    let fit=fitted(area,640,400,false);
    let cw=((fit.right-fit.left)/80).max(1);
    let ch=((fit.bottom-fit.top)/25).max(1);
    if cw*80>area.right-area.left||ch*25>area.bottom-area.top{return false;}
    let x=fit.left+((fit.right-fit.left)-cw*80)/2;
    let y=fit.top+((fit.bottom-fit.top)-ch*25)/2;
    unsafe{
        let f=CreateFontW(-ch,cw,0,0,400,0,0,0,DEFAULT_CHARSET as u32,
            OUT_DEFAULT_PRECIS as u32,CLIP_DEFAULT_PRECIS as u32,
            NONANTIALIASED_QUALITY as u32,(FIXED_PITCH|FF_MODERN) as u32,
            wide("Consolas").as_ptr());
        if f.is_null(){return false;}
        let old=SelectObject(dc,f);
        if old.is_null() || old as isize==-1 { DeleteObject(f);return false; }
        let old_mode=SetBkMode(dc,OPAQUE as i32);
        let mut ok=true;
        let shifts=[cw;80];
        for row in 0..25{
            let line=&cells[row*80..row*80+80];
            let mut col=0;
            while col<80{
                let attr=line[col].attribute;
                let mut end=col+1;
                while end<80&&line[end].attribute==attr{end+=1;}
                let r=bounds(x+col as i32*cw,y+row as i32*ch,(end-col)as i32*cw,ch);
                let chars:Vec<u16>=line[col..end].iter().map(|c|if c.character.is_ascii_graphic()||c.character==b' '{
                    u16::from(c.character)
                }else{u16::from(b'?')}).collect();
                SetTextColor(dc,VGA16[usize::from(attr&15)]);
                SetBkColor(dc,VGA16[usize::from((attr>>4)&7)]);
                ok &= ExtTextOutW(dc,r.left,r.top,ETO_CLIPPED|ETO_OPAQUE,&r,chars.as_ptr(),chars.len() as u32,shifts.as_ptr())!=0;
                col=end;
            }
        }
        SetBkMode(dc,old_mode);
        SelectObject(dc,old);DeleteObject(f);
        ok
    }
}
fn paint_graphics(dc:HDC,area:RECT,pixels:&[u32])->bool{
    if pixels.len()!=320*200 || area.right<=area.left || area.bottom<=area.top{return false;}
    let box_=fitted(area,320,200,true);
    let mut bmi:BITMAPINFO=unsafe{std::mem::zeroed()};
    bmi.bmiHeader.biSize=std::mem::size_of::<BITMAPINFOHEADER>()as u32;
    bmi.bmiHeader.biWidth=320;
    bmi.bmiHeader.biHeight=-200;
    bmi.bmiHeader.biPlanes=1;
    bmi.bmiHeader.biBitCount=32;
    bmi.bmiHeader.biCompression=BI_RGB;
    bmi.bmiHeader.biSizeImage=(pixels.len()*4)as u32;
    unsafe{
        let old=SetStretchBltMode(dc,COLORONCOLOR);
        let n=StretchDIBits(dc,box_.left,box_.top,box_.right-box_.left,box_.bottom-box_.top,
            0,0,320,200,pixels.as_ptr().cast(),&bmi,DIB_RGB_COLORS,SRCCOPY);
        if old!=0{SetStretchBltMode(dc,old);}
        n>0
    }
}
fn paint(hwnd:HWND,dc:HDC,window:&GuestWindow){
    let c=client(hwnd);let dp=dpi(hwnd);let g=geometry(c.right,c.bottom,dp);
    shade(dc,c,BG);
    let title=font(dp,19,650);let small=font(dp,12,400);
    let r=g.header;
    draw(dc,title,window.l.t("FRACTURE  /  Mini OS","FRACTURE  /  Mini OS"),
        bounds(r.left,r.top,r.right-r.left,scale(dp,25)),TEXT,DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS);
    draw(dc,small,window.l.t("Встроенное демо x86 · Только инертный образец · Не Windows и не песочница",
            "Built-in x86 demo · Inert fixture only · Not Windows or a malware sandbox"),
        bounds(r.left,r.top+scale(dp,27),r.right-r.left,scale(dp,21)),
        DIM,DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS);
    shade(dc,g.frame,BORDER);
    let inner=RECT{left:g.frame.left+2,top:g.frame.top+2,right:g.frame.right-2,bottom:g.frame.bottom-2};
    shade(dc,inner,rgb(8,9,10));
    if let Ok(m)=window.demo.try_borrow(){
        let rendered=match &m.display{
            Display::Graphics{pixels}=>paint_graphics(dc,inner,pixels),
            Display::Text(cells)=>paint_text(dc,inner,cells),
        };
        if !rendered{
            draw(dc,small,window.l.t("Ошибка отображения кадра гостя","Could not display guest frame"),
                inner,CAUTION,DT_CENTER|DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS);
        }
        draw(dc,small,&m.status(window.l),g.footer,
            if m.state==RunState::Faulted{CAUTION}else{DIM},DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS);
    }
    unsafe{DeleteObject(title);DeleteObject(small);}
}
fn draw_button(hwnd:HWND,p:&DRAWITEMSTRUCT,l:Lang){
    let Some(i)=(p.CtlID as usize).checked_sub(FIRST_KEY).filter(|i|*i<KEYS.len()) else{return};
    let disabled=p.itemState&ODS_DISABLED!=0;
    let pressed=p.itemState&ODS_SELECTED!=0;
    let focus=p.itemState&ODS_FOCUS!=0;
    shade(p.hDC,p.rcItem,if focus{DIM}else{BORDER});
    let r=RECT{left:p.rcItem.left+1,top:p.rcItem.top+1,right:p.rcItem.right-1,bottom:p.rcItem.bottom-1};
    shade(p.hDC,r,if disabled{SIDEBAR}else if pressed{HOVER}else{CARD});
    let f=font(dpi(hwnd),13,600);
    draw(p.hDC,f,caption(l,i),r,if disabled{DISABLED}else if i==6{CAUTION}else{TEXT},
        DT_CENTER|DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS);
    unsafe{DeleteObject(f);if focus&&!disabled{DrawFocusRect(p.hDC,&r);}}
}
unsafe extern "system" fn proc(hwnd:HWND,msg:u32,w:WPARAM,l:LPARAM)->LRESULT{
    unsafe{
        if msg==WM_NCCREATE{
            let p=(*(l as *const CREATESTRUCTW)).lpCreateParams as *mut CreateState;
            if p.is_null(){return 0;}
            let Some(state)=(*p).0.take() else{return 0;};
            let raw=Box::into_raw(state);
            SetWindowLongPtrW(hwnd,GWLP_USERDATA,raw as isize);
            if GetWindowLongPtrW(hwnd,GWLP_USERDATA)!=raw as isize {
                drop(Box::from_raw(raw));
                return 0;
            }
            return 1;
        }
        let raw=GetWindowLongPtrW(hwnd,GWLP_USERDATA) as *mut GuestWindow;
        if raw.is_null(){return DefWindowProcW(hwnd,msg,w,l);}
        if msg==WM_NCDESTROY{
            SetWindowLongPtrW(hwnd,GWLP_USERDATA,0);
            DEMO_WINDOW.with(|c|if c.get()==hwnd{c.set(null_mut())});
            let owner=(*raw).owner;
            drop(Box::from_raw(raw)); // Releases fixed guest-owned memory if still active.
            if IsWindow(owner)!=0{InvalidateRect(owner,null(),0);}
            return DefWindowProcW(hwnd,msg,w,l);
        }
        let state=&*raw;
        match msg{
            WM_CREATE=>{
                let instance=GetModuleHandleW(null());
                for i in 0..KEYS.len(){
                    let b=CreateWindowExW(0,wide("BUTTON").as_ptr(),wide(caption(state.l,i)).as_ptr(),
                        WS_CHILD|WS_VISIBLE|WS_TABSTOP|BS_OWNERDRAW as u32,
                        0,0,1,1,hwnd,(FIRST_KEY+i)as HMENU,instance,null());
                    if b.is_null(){return -1;}
                    state.buttons[i].set(b);
                }
                layout(hwnd,state);controls(state);0
            }
            WM_SIZE=>{if w!=SIZE_MINIMIZED as usize{layout(hwnd,state);}0}
            WM_GETMINMAXINFO if l!=0=>{
                let p=&mut *(l as *mut MINMAXINFO);let (mw,mh)=available_window_size(hwnd);
                p.ptMinTrackSize.x=scale(dpi(hwnd),510).min(mw);
                p.ptMinTrackSize.y=scale(dpi(hwnd),430).min(mh);0
            }
            WM_DPICHANGED if l!=0=>{
                let r=*(l as *const RECT);
                SetWindowPos(hwnd,null_mut(),r.left,r.top,r.right-r.left,r.bottom-r.top,SWP_NOZORDER|SWP_NOACTIVATE);
                layout(hwnd,state);0
            }
            WM_ERASEBKGND=>1,
            WM_DRAWITEM if l!=0=>{draw_button(hwnd,&*(l as *const DRAWITEMSTRUCT),state.l);1}
            WM_PAINT=>{
                let mut ps:PAINTSTRUCT=std::mem::zeroed();
                let dc=BeginPaint(hwnd,&mut ps);let c=client(hwnd);
                let mem=CreateCompatibleDC(dc);
                let bmp=if !mem.is_null()&&c.right>0&&c.bottom>0{CreateCompatibleBitmap(dc,c.right,c.bottom)}else{null_mut()};
                if !bmp.is_null(){
                    let old=SelectObject(mem,bmp);paint(hwnd,mem,state);
                    BitBlt(dc,0,0,c.right,c.bottom,mem,0,0,SRCCOPY);
                    SelectObject(mem,old);DeleteObject(bmp);
                }else{paint(hwnd,dc,state);}
                if !mem.is_null(){DeleteDC(mem);}
                EndPaint(hwnd,&ps);0
            }
            WM_COMMAND=>{
                if let Some(i)=(w&0xffff).checked_sub(FIRST_KEY).filter(|i|*i<KEYS.len()){
                    let failure=if let Ok(mut d)=state.demo.try_borrow_mut(){
                        let prior=d.state;
                        d.apply(KEYS[i]);
                        if prior!=RunState::Faulted && d.state==RunState::Faulted {d.fault.clone()}else{None}
                    }else{None};
                    controls(state);InvalidateRect(hwnd,null(),0);
                    if let Some(error)=failure{
                        let title=wide(state.l.t("FRACTURE — ошибка демо","FRACTURE — demo fault"));
                        let body=wide(&format!("{}\n\n{}",state.l.t("Интерпретатор остановился, рабочая память освобождена. На экране только последний подтверждённый кадр. Внешние файлы не запускались.",
                            "Interpreter stopped and guest memory was released. Only the last confirmed frame remains. No external files were executed."),error));
                        MessageBoxW(hwnd,body.as_ptr(),title.as_ptr(),MB_OK|MB_ICONWARNING);
                    }
                }
                0
            }
            WM_CLOSE=>{DestroyWindow(hwnd);0}
            // This owned window must never post WM_QUIT for the main app.
            WM_DESTROY=>0,
            _=>DefWindowProcW(hwnd,msg,w,l),
        }
    }
}
pub(super) fn open(owner:HWND,l:Lang)->Result<(),String>{
    let existing=DEMO_WINDOW.with(Cell::get);
    if !existing.is_null()&&unsafe{IsWindow(existing)}!=0{
        unsafe{ShowWindow(existing,SW_RESTORE);SetForegroundWindow(existing);}
        return Ok(());
    }
    let demo=Demo::start()?;
    let mut init=CreateState(Some(Box::new(GuestWindow{owner,l,demo:RefCell::new(demo),
        buttons:std::array::from_fn(|_|Cell::new(null_mut()))})));
    unsafe{
        let instance=GetModuleHandleW(null());
        let class=wide(CLASS);
        if !REGISTERED.with(Cell::get){
            let mut wc:WNDCLASSW=std::mem::zeroed();
            wc.hInstance=instance;wc.lpfnWndProc=Some(proc);wc.lpszClassName=class.as_ptr();
            wc.hCursor=LoadCursorW(null_mut(),IDC_ARROW);
            wc.hIcon=LoadIconW(instance,101usize as *const u16);
            wc.style=CS_HREDRAW|CS_VREDRAW;
            if RegisterClassW(&wc)==0&&GetLastError()!=ERROR_CLASS_ALREADY_EXISTS{
                return Err("native guest-window class registration failed".into())
            }
            REGISTERED.with(|c|c.set(true));
        }
        let d=dpi(owner);let (mw,mh)=available_window_size(owner);let area=monitor_work_area(owner);
        let width=scale(d,900).min(mw);let height=scale(d,690).min(mh);
        let hwnd=CreateWindowExW(WS_EX_TOOLWINDOW,class.as_ptr(),
            wide(l.t("FRACTURE — Mini OS (встроенное демо)","FRACTURE — Mini OS (built-in demo)")).as_ptr(),
            WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,
            area.left+(area.right-area.left-width)/2,area.top+(area.bottom-area.top-height)/2,width,height,
            owner,null_mut(),instance,(&mut init as *mut CreateState).cast());
        if hwnd.is_null(){return Err("native guest window creation failed".into());}
        DEMO_WINDOW.with(|c|c.set(hwnd));
        let dark=1i32;let _=DwmSetWindowAttribute(hwnd,20,(&dark as *const i32).cast(),4);
        let black=SIDEBAR;let ink=TEXT;
        let _=DwmSetWindowAttribute(hwnd,35,(&black as *const u32).cast(),4);
        let _=DwmSetWindowAttribute(hwnd,36,(&ink as *const u32).cast(),4);
        ShowWindow(hwnd,SW_SHOW);UpdateWindow(hwnd);
        SetFocus(hwnd);InvalidateRect(owner,null(),0);
    }
    Ok(())
}
// Route only messages targeting the owned guest window. Fixed key enum only;
// no keyboard hook and no input from any other application/window.
pub(super) fn dispatch(m:&MSG)->bool{
    let hwnd=DEMO_WINDOW.with(Cell::get);
    if hwnd.is_null()||(m.hwnd!=hwnd&&unsafe{IsChild(hwnd,m.hwnd)}==0){return false;}
    unsafe{
        if m.message==WM_KEYDOWN&&GetKeyState(VK_CONTROL as i32)>=0&&GetKeyState(VK_MENU as i32)>=0{
            let key=match m.wParam as u16{0x31|0x61=>Some(0),0x32|0x62=>Some(1),0x33|0x63=>Some(2),0x34|0x64=>Some(3),
                0x47=>Some(4),0x54=>Some(5),0x51=>Some(6),_=>None};
            if let Some(i)=key{
                if (m.lParam as usize&(1<<30))==0{SendMessageW(hwnd,WM_COMMAND,FIRST_KEY+i,0);}
                return true;
            }
        }
        if IsDialogMessageW(hwnd,m)==0{TranslateMessage(m);DispatchMessageW(m);}
    }
    true
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test] fn fixed_demo_uses_actual_frames_and_stops(){
        let mut d=Demo::start().expect("fixed graphic guest boots");
        assert_eq!(d.state,RunState::Ready);
        assert!(matches!(&d.display,Display::Graphics { pixels } if pixels.len()==64000));
        let actual=d.guest.as_ref().unwrap().graphics_frame().unwrap();
        if let Display::Graphics{pixels}=&d.display{
            assert!(actual.pixels.iter().zip(pixels).all(|(&i,&pixel)| {
                let [r,g,b]=actual.palette[usize::from(i)];
                pixel==(u32::from(b)|(u32::from(g)<<8)|(u32::from(r)<<16))
            }));
        }
        let mut initial=d.instructions;
        for key in [Key::CheckFixture,Key::Journal,Key::About,Key::Text,Key::Graphics] {
            d.apply(key);
            assert_eq!(d.state,RunState::Ready);
            assert!(d.instructions>initial);
            initial=d.instructions;
            if key==Key::Text {assert!(matches!(&d.display,Display::Text(cells) if cells.len()==2000));}
        }
        d.apply(Key::Quit);
        assert_eq!(d.state,RunState::Halted);
        assert!(d.guest.is_none() && d.instructions>initial);
        let stopped=d.instructions;
        d.apply(Key::Home);
        assert_eq!(d.instructions,stopped);
        assert_eq!(d.state,RunState::Halted);
    }
    #[test] fn guest_geometry_scales_without_button_overlap(){
        for d in [96,120,144,192]{
            for (w,h) in [(510,430),(800,600),(900,690),(1200,800)]{
                let w=scale(d,w);let h=scale(d,h);let g=geometry(w,h,d);
                assert!(g.frame.left>=0&&g.frame.right<=w&&g.frame.top<g.frame.bottom);
                for (i,a) in g.toolbar.iter().enumerate(){
                    assert!(a.left>=0&&a.right<=w&&a.top>=g.frame.bottom&&a.bottom<=g.footer.top);
                    for b in &g.toolbar[i+1..]{assert!(a.right<=b.left||a.left>=b.right||a.bottom<=b.top||a.top>=b.bottom);}
                }
                let f=fitted(g.frame,320,200,true);
                assert!(f.left>=g.frame.left&&f.right<=g.frame.right&&f.top>=g.frame.top&&f.bottom<=g.frame.bottom);
            }
        }
    }
}
