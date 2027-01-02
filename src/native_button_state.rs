//! One authoritative native pushbutton caption/state. Win32 accessibility
//! clients must receive actual name-change events, not a different GDI string.
use crate::platform::wide;
use windows_sys::Win32::{Foundation::HWND,UI::{Input::KeyboardAndMouse::{EnableWindow,IsWindowEnabled},WindowsAndMessaging::*}};

// Documented user32 export. Avoid loading a third-party accessibility DLL or
// adding a bespoke UIA provider to a standard Win32 BUTTON.
// https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-notifywinevent
#[link(name="user32")]
unsafe extern "system"{
    fn NotifyWinEvent(event:u32,hwnd:HWND,idobject:i32,idchild:i32);
}
pub(crate) fn text(hwnd:HWND)->Option<String>{
    if hwnd.is_null()||unsafe{IsWindow(hwnd)}==0{return None}
    // The labels are application-owned static strings, never unbounded input.
    let n=unsafe{GetWindowTextLengthW(hwnd)};
    if !(0..=512).contains(&n){return None}
    let mut buffer=[0u16;513];
    let got=unsafe{GetWindowTextW(hwnd,buffer.as_mut_ptr(),n+1)};
    if got!=n{return None}
    String::from_utf16(&buffer[..got as usize]).ok()
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub(crate) struct Sync{pub name_verified:bool,pub name_changed:bool,pub enabled:bool}
/// Set and re-read the real HWND name before announcing it to screen readers.
/// A caller never enables a different action under a stale caption. Standard
/// buttons emit state notifications, but explicitly notify clients after an
/// actual state change too. No notification spam on identical refreshes.
pub(crate) fn sync(hwnd:HWND,name:&str,wants_enabled:bool)->Sync{
    let old=text(hwnd);
    let changed=old.as_deref()!=Some(name);
    let verified=if changed{
        let w=wide(name);
        (unsafe{SetWindowTextW(hwnd,w.as_ptr())})!=0&&text(hwnd).as_deref()==Some(name)
    }else{true};
    let target=wants_enabled&&verified;
    let prior=unsafe{IsWindowEnabled(hwnd)}!=0;
    if prior!=target{unsafe{EnableWindow(hwnd,i32::from(target));}}
    let observed=unsafe{IsWindowEnabled(hwnd)}!=0;
    if changed&&verified{
        unsafe{NotifyWinEvent(EVENT_OBJECT_NAMECHANGE,hwnd,OBJID_CLIENT,CHILDID_SELF as i32);}
    }
    if observed!=prior{
        unsafe{NotifyWinEvent(EVENT_OBJECT_STATECHANGE,hwnd,OBJID_CLIENT,CHILDID_SELF as i32);}
    }
    Sync{name_verified:verified,name_changed:changed&&verified,enabled:observed}
}
#[cfg(test)]mod tests{
    use super::*;
    // A real native Win32 owner-drawn HWND, no disk, network or guest launch.
    // This cross-compiles; execution needs actual Windows.
    #[test]fn native_owner_drawn_caption_transitions(){
        use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
        use std::ptr::{null,null_mut};
        unsafe{
            let instance=GetModuleHandleW(null());
            let parent=CreateWindowExW(0,wide("STATIC").as_ptr(),wide("Fixed caption QA").as_ptr(),WS_OVERLAPPED,0,0,320,160,null_mut(),null_mut(),instance,null());
            assert!(!parent.is_null());
            let button=CreateWindowExW(0,wide("BUTTON").as_ptr(),wide("Отменить").as_ptr(),WS_CHILD|WS_TABSTOP|BS_OWNERDRAW as u32,0,0,180,32,parent,124usize as HMENU,instance,null());
            assert!(!button.is_null());
            assert_eq!(text(button).as_deref(),Some("Отменить"));
            let a=sync(button,"Запустить",true);assert!(a.name_verified&&a.name_changed&&a.enabled);
            assert_eq!(text(button).as_deref(),Some("Запустить"));
            let b=sync(button,"Проверить снова",false);assert!(b.name_verified&&b.name_changed&&!b.enabled);
            assert_eq!(text(button).as_deref(),Some("Проверить снова"));
            let c=sync(button,"Проверить снова",false);assert!(c.name_verified&&!c.name_changed&&!c.enabled);
            let d=sync(button,"Launch",true);assert!(d.name_verified&&d.name_changed&&d.enabled);
            assert_eq!(text(button).as_deref(),Some("Launch"));
            DestroyWindow(parent);
        }
    }
}
