//! Read-only fixed local NTFS volume choices for the Windows mini-system.
//! No arbitrary drive scan, directory traversal, creation or VM authorization.
use crate::platform::wide;
use odium_fileguard::{locale::Lang,qemu_windows_clean::{SlotHint,VolumeHint},windows_guest_resources::GIB};
use std::ptr::null_mut;
use windows_sys::Win32::{Foundation::*,Storage::FileSystem::{GetLogicalDrives,GetDriveTypeW,GetVolumeInformationW,GetDiskFreeSpaceExW},UI::WindowsAndMessaging::*};

pub(super) fn collect()->Vec<VolumeHint>{
 let mask=unsafe{GetLogicalDrives()};
 (0..26).filter_map(|bit|{
  if mask&(1u32<<bit)==0{return None}
  let volume=(b'A'+bit as u8)as char;
  let root=wide(format!("{volume}:\\"));
  if unsafe{GetDriveTypeW(root.as_ptr())}!=3{return None}
  let mut fs=[0u16;16];
  if unsafe{GetVolumeInformationW(root.as_ptr(),null_mut(),0,null_mut(),null_mut(),null_mut(),fs.as_mut_ptr(),fs.len()as u32)}==0{return None}
  let n=fs.iter().position(|x|*x==0)?;
  if !String::from_utf16(&fs[..n]).ok()?.eq_ignore_ascii_case("NTFS"){return None}
  let(mut avail,mut total,mut free)=(0u64,0u64,0u64);
  if unsafe{GetDiskFreeSpaceExW(root.as_ptr(),&mut avail,&mut total,&mut free)}==0{return None}
  #[cfg(feature="qemu-windows-clean-dev")]
  let slot=match super::qemu_clean_rt::inspect(volume){
   Ok(super::qemu_clean_rt::SlotState::Absent)=>SlotHint::Empty,
   Ok(super::qemu_clean_rt::SlotState::Unsealed(o))=>o.media().map(SlotHint::Unfinished).unwrap_or(SlotHint::Unconfirmed),
   Ok(super::qemu_clean_rt::SlotState::Sealed(_))=>SlotHint::Sealed,
   Err(_)=>SlotHint::Unconfirmed,
  };
  #[cfg(not(feature="qemu-windows-clean-dev"))]
  let slot=SlotHint::Empty;
  Some(VolumeHint{volume,free_bytes:avail.min(free),slot})
 }).collect()
}
pub(super) fn current(hw:HWND,id:i32)->Option<char>{
 let n=unsafe{SendDlgItemMessageW(hw,id,CB_GETCURSEL,0,0)};
 let index=usize::try_from(n).ok()?;
 let value=unsafe{SendDlgItemMessageW(hw,id,CB_GETITEMDATA,index,0)};
 let v=u8::try_from(value).ok()?;
 v.is_ascii_uppercase().then_some(v as char)
}
pub(super) fn select(hw:HWND,id:i32,volume:Option<char>){
 let count=unsafe{SendDlgItemMessageW(hw,id,CB_GETCOUNT,0,0)};
 if let Some(v)=volume{
  for i in 0..count.clamp(0,26){if unsafe{SendDlgItemMessageW(hw,id,CB_GETITEMDATA,i as usize,0)}==v as isize{
    unsafe{SendDlgItemMessageW(hw,id,CB_SETCURSEL,i as usize,0);}return
  }}
 }
 unsafe{SendDlgItemMessageW(hw,id,CB_SETCURSEL,usize::MAX,0);}
}
pub(super) fn populate(hw:HWND,id:i32,l:Lang,choices:&[VolumeHint],selected:Option<char>,show_slots:bool){
 unsafe{SendDlgItemMessageW(hw,id,CB_RESETCONTENT,0,0);}
 for d in choices{
  let role=if show_slots{match d.slot{
   SlotHint::Empty=>l.t("новый","new"),
   SlotHint::Unfinished(_)=>l.t("setup","setup"),
   SlotHint::Sealed=>l.t("база","base"),
   SlotHint::Unconfirmed=>l.t("проверить","review"),
  }}else{""};
  let label=if role.is_empty(){format!("{}: · {:.2} GiB",d.volume,d.free_bytes as f64/GIB as f64)}
    else{format!("{}: · {:.2} GiB · {role}",d.volume,d.free_bytes as f64/GIB as f64)};
  let w=wide(label);let index=unsafe{SendDlgItemMessageW(hw,id,CB_ADDSTRING,0,w.as_ptr()as LPARAM)};
  if index>=0{unsafe{SendDlgItemMessageW(hw,id,CB_SETITEMDATA,index as usize,d.volume as LPARAM);}}
 }
 select(hw,id,selected);
}
pub(super) fn iso_drive(path:&std::path::Path)->Option<char>{
 let b=path.to_str()?.as_bytes();
 if matches!(b,[drive,b':',b'\\',..] if drive.is_ascii_alphabetic()){Some((b[0]as char).to_ascii_uppercase())}else{None}
}
