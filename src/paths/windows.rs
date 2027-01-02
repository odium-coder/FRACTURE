//! Only documented Win32 queries and Rust handle ownership; no elevation.
use super::is_drive_path;
use std::{
    fs::{File, OpenOptions},
    io,
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::Path,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ, FILE_TYPE_DISK, GetDriveTypeW, GetFileInformationByHandle, GetFileType,
    GetFinalPathNameByHandleW, VOLUME_NAME_DOS,
};

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn disk_path(path: &Path) -> io::Result<&str> {
    let name = path
        .to_str()
        .filter(|name| is_drive_path(name))
        .ok_or_else(|| {
            invalid("Expected a local absolute DOS path without links or device names")
        })?;
    if name.len() > 32760 || name[3..].split('\\').count() > 128 {
        return Err(invalid("Path or directory depth exceeds the limit"));
    }
    let b = name.as_bytes();
    let root = [u16::from(b[0]), u16::from(b':'), u16::from(b'\\'), 0];
    // Windows GetDriveTypeW DRIVE_FIXED = 3.
    if unsafe { GetDriveTypeW(root.as_ptr()) } != 3 {
        return Err(invalid("Only fixed local drives are accepted"));
    }
    Ok(name)
}

fn check_handle(file: &File, expected: &str, directory: bool) -> io::Result<()> {
    let md = file.metadata()?;
    if md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (directory && !md.is_dir())
        || (!directory && !md.is_file())
    {
        return Err(invalid(
            "Reparse points and non-regular targets are not accepted",
        ));
    }
    let handle = file.as_raw_handle();
    if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
        return Err(invalid("The opened handle is not a disk file or directory"));
    }
    let mut final_path = vec![0u16; expected.encode_utf16().count() + 8];
    let count = unsafe {
        GetFinalPathNameByHandleW(
            handle,
            final_path.as_mut_ptr(),
            final_path.len() as u32,
            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
        )
    } as usize;
    if count == 0 || count >= final_path.len() {
        return Err(invalid("The opened path could not be verified"));
    }
    let actual = String::from_utf16(&final_path[..count])
        .map_err(|_| invalid("The opened path is not a supported Unicode path"))?;
    let actual = actual
        .strip_prefix(r"\\?\")
        .ok_or_else(|| invalid("The opened path is not a normal local drive path"))?;
    disk_path(Path::new(actual))?;
    // Fail closed on aliasing, short names, displaced directories, or drive remapping.
    // Non-ASCII path case mismatches can be rejected instead of guessed.
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(invalid("The opened path does not match the requested path"));
    }
    Ok(())
}

/// Keep ancestors open without write/delete sharing across final path opening.
/// This checks the Windows namespace, not a security boundary against privileged
/// host processes, filters, the OS, or another process in the same account.
pub struct DirectoryGuard {
    handles: Vec<(File,String,Identity)>,
    share:u32,
}
impl DirectoryGuard {
    /// During scoped mutation, independently re-open each ancestor and verify
    /// the retained file object, no reparse/device/alias. No DELETE sharing is
    /// permitted. Same-account/privileged namespace attacks remain out of scope.
    pub fn revalidate(&self)->io::Result<()>{
        for (f,name,id) in &self.handles{
            check_handle(f,name,true)?;
            if !same_object(identity(f)?,*id){return Err(invalid("Retained ancestor identity changed"))}
            let other=open_directory_component(name,self.share)?;
            if !same_object(identity(&other)?,*id){return Err(invalid("Ancestor path identity changed"))}
        }
        Ok(())
    }
}
fn open_directory_component(prefix:&str,share:u32)->io::Result<File>{
    let file=OpenOptions::new().access_mode(FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES)
        .share_mode(share).custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(prefix)?;
    check_handle(&file,prefix,true)?;Ok(file)
}
pub fn guard_directory(path:&Path)->io::Result<DirectoryGuard>{
    guard_directory_shared(path,FILE_SHARE_READ)
}
fn guard_directory_shared(path:&Path,share:u32)->io::Result<DirectoryGuard>{
    let name=disk_path(path)?;
    let mut handles=Vec::new();
    for end in std::iter::once(3).chain(name[3..].match_indices('\\').map(|(pos,_)|pos+3).chain((name.len()>3).then_some(name.len()))) {
        let prefix=&name[..end];let f=open_directory_component(prefix,share)?;
        let id=identity(&f)?;handles.push((f,prefix.to_owned(),id));
    }
    Ok(DirectoryGuard{handles,share})
}

pub fn open_local_file(path: &Path) -> io::Result<File> {
    open_final(path, false)
}

pub fn create_local_file(path: &Path) -> io::Result<File> {
    open_final(path, true)
}

fn open_final(path: &Path, create: bool) -> io::Result<File> {
    let name = disk_path(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| invalid("Expected a path to a file"))?;
    let _directories = guard_directory(parent)?;
    let mut open = OpenOptions::new();
    open.share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    if create {
        open.write(true).create_new(true);
    } else {
        open.read(true);
    }
    let file = open.open(path)?;
    check_handle(&file, name, false)?;
    Ok(file)
}

/// Narrow settings-only write path; never follows a link or opens a different
/// regular file. Existing contents must be validated by the consent writer
/// before mutation. An exclusive handle prevents concurrent ordinary writes.
pub fn open_auto_consent_file(path: &Path, create: bool) -> io::Result<File> {
    consent_file(path,create,"auto-antivirus-consent-v1.txt")
}
pub fn open_update_consent_file(path: &Path, create: bool) -> io::Result<File> {
    consent_file(path,create,"startup-update-consent-v1.txt")
}
fn consent_file(path:&Path,create:bool,filename:&str)->io::Result<File>{
    if path.file_name().and_then(std::ffi::OsStr::to_str) != Some(filename) {
        return Err(invalid("Unexpected consent filename"));
    }
    let name = disk_path(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| invalid("Expected consent parent"))?;
    let _directories = guard_directory(parent)?;
    let mut open = OpenOptions::new();
    open.read(true)
        .write(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    if create {
        open.create_new(true);
    }
    let file = open.open(path)?;
    check_handle(&file, name, false)?;
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
        || info.nNumberOfLinks != 1
    {
        return Err(invalid(
            "Consent file must have exactly one filesystem link",
        ));
    }
    Ok(file)
}

pub fn open_guest_resources_file(path: &Path, create: bool) -> io::Result<File> {
    if path.file_name().and_then(std::ffi::OsStr::to_str) != Some(crate::windows_guest_resources::SETTINGS_FILENAME) {
        return Err(invalid("Unexpected guest resource settings filename"));
    }
    let name = disk_path(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| invalid("Expected consent parent"))?;
    let _directories = guard_directory(parent)?;
    let mut open = OpenOptions::new();
    open.read(true)
        .write(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    if create {
        open.create_new(true);
    }
    let file = open.open(path)?;
    check_handle(&file, name, false)?;
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
        || info.nNumberOfLinks != 1
    {
        return Err(invalid(
            "Resource settings file must have exactly one filesystem link",
        ));
    }
    Ok(file)
}

/// Read-only telemetry for the fixed clean-guest lease. Unlike ordinary
/// inspection files, the writer holds the file open with delete-on-close.
/// Sharing permits that exact existing writer to remain active.
#[cfg(feature="windows-guest-admin")]
pub fn open_guest_guard_lease(path:&Path)->io::Result<File>{
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_WRITE,FILE_SHARE_DELETE};
    if path.file_name().and_then(std::ffi::OsStr::to_str)!=Some("guard-live.json") {
        return Err(invalid("Expected exact guard lease filename"));
    }
    let name=disk_path(path)?;
    let parent=path.parent().ok_or_else(||invalid("Expected guard lease parent"))?;
    if parent.file_name().and_then(std::ffi::OsStr::to_str)!=Some(crate::clean_windows_guest::ROOT_COMPONENT){
        return Err(invalid("Expected exact clean guest root"));
    }
    let _directories=guard_directory(parent)?;
    let file=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    check_handle(&file,name,false)?;
    Ok(file)
}

/// Provision only a fresh temporary Debian ISO in the locked Systems/desktop
/// folder. The handle itself owns cleanup/rename; never unlink an uncontrolled
/// path or overwrite the final ISO. This does not defend against same-account
/// processes or the operating system.
pub struct DebianStage {
    file: File,
    folder: std::path::PathBuf,
    _guard: DirectoryGuard,
    committed: bool,
}
impl DebianStage {
    pub fn create(folder: &Path) -> io::Result<Self> {
        use windows_sys::Win32::{Foundation::{GENERIC_READ,GENERIC_WRITE},Storage::FileSystem::DELETE};
        // NTFS rename opens destination parent for a write operation. This
        // fixed transaction retains read/write sharing, never DELETE sharing.
        // The generic reader/mutation stages are not weakened.
        let guard=guard_directory_shared(folder,FILE_SHARE_READ|windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE)?;guard.revalidate()?;
        // Fixed exclusive stage name also serializes downloads across instances.
        // A stale crash artifact is never automatically removed/reused.
        let path=folder.join("debian-download.partial");let expected=disk_path(&path)?;
        let file=OpenOptions::new().read(true).write(true).access_mode(GENERIC_READ|GENERIC_WRITE|DELETE).share_mode(0)
            .create_new(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path)?;
        let stage=Self{file,folder:folder.to_path_buf(),_guard:guard,committed:false};
        check_handle(&stage.file,expected,false)?;stage._guard.revalidate()?;Ok(stage)
    }
    pub fn file(&mut self)->&mut File{&mut self.file}
    pub fn cleanup(&mut self)->io::Result<()>{
        use windows_sys::Win32::Storage::FileSystem::{SetFileInformationByHandle,FileDispositionInfo,FILE_DISPOSITION_INFO};
        if self.committed{return Ok(())}
        let info=FILE_DISPOSITION_INFO{DeleteFile:1};
        let ok=unsafe{SetFileInformationByHandle(self.file.as_raw_handle(),FileDispositionInfo,(&info as *const FILE_DISPOSITION_INFO).cast(),std::mem::size_of_val(&info)as u32)};
        if ok==0{return Err(io::Error::last_os_error())}self.committed=true;Ok(())
    }
    /// All verification occurs with this exclusive handle. Windows performs
    /// one non-replacing rename in the same guarded directory and filesystem.
    pub fn commit_with_progress(&mut self,cancel:&std::sync::atomic::AtomicBool,progress:impl FnMut(crate::desktop_verify::Progress))->io::Result<()>{
        use std::io::{Seek,SeekFrom};
        if self.committed{return Err(invalid("Staging is already closed"))}
        self._guard.revalidate()?;check_handle(&self.file,disk_path(&self.folder.join("debian-download.partial"))?,false)?;
        self.file.sync_all()?;self.file.seek(SeekFrom::Start(0))?;
        let mut check=crate::desktop_verify::Check::new(cancel,progress);
        check.sha512(&self.file,crate::desktop::ISO_SIZE,crate::desktop::ISO_SHA512,crate::desktop_verify::Phase::Image)?;
        if cancel.load(std::sync::atomic::Ordering::Acquire){return Err(io::ErrorKind::Interrupted.into())}
        self.rename_verified_target()
    }
    fn rename_verified_target(&mut self)->io::Result<()> {
        use windows_sys::Win32::Storage::FileSystem::{SetFileInformationByHandle,FileRenameInfo,FILE_RENAME_INFO};
        self._guard.revalidate()?;check_handle(&self.file,disk_path(&self.folder.join("debian-download.partial"))?,false)?;
        let target=self.folder.join(crate::desktop::ISO);let name=disk_path(&target)?.encode_utf16().collect::<Vec<_>>();
        let off=std::mem::offset_of!(FILE_RENAME_INFO,FileName);
        let size=(off+2*(name.len()+1)).max(std::mem::size_of::<FILE_RENAME_INFO>());
        let mut buf=vec![0u64;size.div_ceil(8)];
        let info=buf.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        unsafe{
            (*info).FileNameLength=(name.len()*2) as u32;
            std::ptr::copy_nonoverlapping(name.as_ptr(),std::ptr::addr_of_mut!((*info).FileName).cast::<u16>(),name.len());
            // ReplaceIfExists=FALSE and RootDirectory=NULL were zeroed.
            if SetFileInformationByHandle(self.file.as_raw_handle(),FileRenameInfo,info.cast(),size as u32)==0{return Err(io::Error::last_os_error())}
        }
        self.committed=true;
        // A rename is irreversible here; failure after rename retains the
        // image but revokes readiness. Never delete the published target.
        self._guard.revalidate()?;check_handle(&self.file,disk_path(&target)?,false)?;Ok(())
    }
}
impl Drop for DebianStage {fn drop(&mut self){let _=self.cleanup();}}


#[cfg(test)]
mod provisioning_tests {
    use super::*;
    use std::io::Write;
    #[test]
    fn cancelled_and_stale_debian_stage_is_not_published() {
        use std::sync::atomic::AtomicBool;
        let temp=tempfile::tempdir().unwrap();let dir=temp.path();
        let stale=dir.join("debian-download.partial");let published=dir.join(crate::desktop::ISO);
        std::fs::write(&stale,b"existing inert partial").unwrap();
        assert!(DebianStage::create(dir).is_err());assert_eq!(std::fs::read(&stale).unwrap(),b"existing inert partial");
        std::fs::remove_file(&stale).unwrap();
        let mut stage=DebianStage::create(dir).unwrap();
        assert_eq!(stage._guard.share,FILE_SHARE_READ|windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE);
        assert_eq!(stage._guard.share & windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE,0);
        stage.file().write_all(b"benign bytes").unwrap();
        let result=stage.commit_with_progress(&AtomicBool::new(true),|_|panic!("cancelled verification should report no bytes"));
        assert_eq!(result.unwrap_err().kind(),io::ErrorKind::Interrupted);assert!(!published.exists());
        stage.cleanup().unwrap();drop(stage);assert!(!stale.exists());assert!(!published.exists());
    }
    #[test]
    fn stage_owns_only_fresh_partial_and_refuses_existing_final() {
        let temp=tempfile::tempdir().unwrap();
        let dir=temp.path();
        let final_file=dir.join(crate::desktop::ISO);
        let stage_file=dir.join("debian-download.partial");
        let mut first=DebianStage::create(dir).unwrap();
        first.file().write_all(b"benign fixture").unwrap();
        assert!(DebianStage::create(dir).is_err(),"second instance may not reuse first's stage");
        std::fs::write(&final_file,b"existing fixture").unwrap();
        assert!(first.rename_verified_target().is_err(),"existing final must not be replaced");
        first.cleanup().unwrap();drop(first);
        assert!(!stage_file.exists());assert_eq!(std::fs::read(&final_file).unwrap(),b"existing fixture");
        std::fs::remove_file(&final_file).unwrap();
        let mut second=DebianStage::create(dir).unwrap();
        second.file().write_all(b"known synthetic fixture").unwrap();
        second.file().sync_all().unwrap();
        second.rename_verified_target().unwrap();drop(second);
        assert!(!stage_file.exists());assert_eq!(std::fs::read(&final_file).unwrap(),b"known synthetic fixture");
    }
}


/// Fresh, inert Windows ISO download. The exact output name is derived from
/// a reviewed Win10 media key, not URL metadata or an arbitrary filename.
/// Exclusive stage is owned by its handle, locked parent identity retained;
/// only a second successful full SHA-256/length verification can publish it.
/// No existing file, stale stage, other filesystem, link, or directory is
/// replaced. Not a boundary against hostile same-account/privileged software.
pub struct WindowsIsoStage {
 file:File, target:std::path::PathBuf, stage_path:std::path::PathBuf, media:crate::windows_guest_plan::MediaKey, _guard:DirectoryGuard, committed:bool,
}
impl WindowsIsoStage {
 pub fn create(target:&Path,media:crate::windows_guest_plan::MediaKey)->io::Result<Self>{
  use windows_sys::Win32::{Foundation::{GENERIC_READ,GENERIC_WRITE},Storage::FileSystem::{DELETE,FILE_SHARE_WRITE,GetVolumeInformationW}};
  let normal=disk_path(target)?;
  let expected=crate::windows_iso_download::suggested_name(media).ok_or_else(||invalid("Unreviewed Windows ISO target"))?;
  if target.file_name().and_then(std::ffi::OsStr::to_str)!=Some(expected){return Err(invalid("Expected exact suggested ISO name"))}
  let b=normal.as_bytes();let drive=[u16::from(b[0]),u16::from(b':'),u16::from(b'\\'),0];let mut fs=[0u16;16];
  if unsafe{GetVolumeInformationW(drive.as_ptr(),std::ptr::null_mut(),0,std::ptr::null_mut(),std::ptr::null_mut(),std::ptr::null_mut(),fs.as_mut_ptr(),fs.len()as u32)}==0{return Err(io::Error::last_os_error())}
  let count=fs.iter().position(|x|*x==0).ok_or_else(||invalid("Filesystem unconfirmed"))?;
  if !String::from_utf16(&fs[..count]).map_err(|_|invalid("Filesystem unconfirmed"))?.eq_ignore_ascii_case("NTFS"){return Err(invalid("NTFS required for Windows ISO stage"))}
  let parent=target.parent().ok_or_else(||invalid("Local target parent required"))?;
  // Native NTFS FileRenameInfo opens its destination parent for a directory
  // write operation. Read-only sharing on the retained parent caused OS
  // ERROR_SHARING_VIOLATION (32) even with a fresh target. The mutation scope
  // keeps the same checked directory objects and explicitly denies DELETE
  // sharing, just as the managed-update mutation path already does.
  // Do NOT relax guard_directory() or sharing of the actual partial file.
  let guard=guard_directory_shared(parent,FILE_SHARE_READ|FILE_SHARE_WRITE)?;
  match std::fs::symlink_metadata(target){Ok(_)=>return Err(io::Error::new(io::ErrorKind::AlreadyExists,"ISO already exists")),Err(e)if e.kind()==io::ErrorKind::NotFound=>{},Err(e)=>return Err(e)}
  let stage_path=parent.join(format!("{expected}.fracture.partial"));let stage_name=disk_path(&stage_path)?.to_owned();
  let file=OpenOptions::new().read(true).write(true).access_mode(GENERIC_READ|GENERIC_WRITE|DELETE).share_mode(0).create_new(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&stage_path)?;
  let stage=Self{file,target:target.to_path_buf(),stage_path,media,_guard:guard,committed:false};
  check_handle(&stage.file,&stage_name,false)?;stage._guard.revalidate()?;Ok(stage)
 }
 pub fn file(&mut self)->&mut File{&mut self.file}
 pub fn cleanup(&mut self)->io::Result<()>{
  use windows_sys::Win32::Storage::FileSystem::{SetFileInformationByHandle,FileDispositionInfo,FILE_DISPOSITION_INFO};
  if self.committed{return Ok(())}let info=FILE_DISPOSITION_INFO{DeleteFile:1};
  if unsafe{SetFileInformationByHandle(self.file.as_raw_handle(),FileDispositionInfo,(&info as *const FILE_DISPOSITION_INFO).cast(),std::mem::size_of_val(&info)as u32)}==0{return Err(io::Error::last_os_error())}self.committed=true;Ok(())
 }
 pub fn commit(&mut self,bytes:u64,cancel:&std::sync::atomic::AtomicBool,progress:impl FnMut(u64))->io::Result<()>{
  use std::{io::{Seek,SeekFrom},sync::atomic::Ordering};
  if self.committed{return Err(invalid("Staging is already closed"))}
  self._guard.revalidate()?;check_handle(&self.file,disk_path(&self.stage_path)?,false)?;
  self.file.sync_all()?;self.file.seek(SeekFrom::Start(0))?;
  let result=crate::windows_iso_preflight::verify(&self.file,bytes,self.media,||cancel.load(Ordering::Acquire),progress).map_err(|_|invalid("Staged Windows ISO verification failed"))?;
  if !result.matches{return Err(invalid("Staged Windows ISO SHA-256 mismatch"))}
  if cancel.load(Ordering::Acquire){return Err(io::ErrorKind::Interrupted.into())}
  self.rename_verified_target()
 }
 fn rename_verified_target(&mut self)->io::Result<()>{
  use windows_sys::Win32::Storage::FileSystem::{SetFileInformationByHandle,FileRenameInfo,FILE_RENAME_INFO};
  self._guard.revalidate()?;check_handle(&self.file,disk_path(&self.stage_path)?,false)?;
  let name=disk_path(&self.target)?.encode_utf16().collect::<Vec<_>>();let off=std::mem::offset_of!(FILE_RENAME_INFO,FileName);let size=(off+2*(name.len()+1)).max(std::mem::size_of::<FILE_RENAME_INFO>());
  let mut buf=vec![0u64;size.div_ceil(8)];let info=buf.as_mut_ptr().cast::<FILE_RENAME_INFO>();
  unsafe{(*info).FileNameLength=(name.len()*2)as u32;std::ptr::copy_nonoverlapping(name.as_ptr(),std::ptr::addr_of_mut!((*info).FileName).cast::<u16>(),name.len());
   // ReplaceIfExists=FALSE, RootDirectory=NULL; OS handles same-volume
   // atomic rename; the existing file wins if there was a race.
   if SetFileInformationByHandle(self.file.as_raw_handle(),FileRenameInfo,info.cast(),size as u32)==0{return Err(io::Error::last_os_error())}}
  self.committed=true;Ok(())
 }
}
impl Drop for WindowsIsoStage{fn drop(&mut self){let _=self.cleanup();}}
impl crate::windows_iso_download::TransactionStage for WindowsIsoStage{
 fn writer(&mut self)->&mut dyn std::io::Write{self.file()}
 fn verify_and_publish(&mut self,bytes:u64,cancel:&std::sync::atomic::AtomicBool,progress:&mut dyn FnMut(u64))->Result<(),crate::windows_iso_download::Fault>{
  use crate::windows_iso_download::Fault;use std::sync::atomic::Ordering;
  self.commit(bytes,cancel,progress).map_err(|_|if cancel.load(Ordering::Acquire){Fault::Cancelled}else{Fault::Integrity})
 }
 fn cleanup_owned(&mut self)->Result<(),crate::windows_iso_download::Fault>{self.cleanup().map_err(|_|crate::windows_iso_download::Fault::Cleanup)}
}

#[cfg(test)]mod windows_iso_stage_tests{
 use super::*;use std::io::Write;use crate::windows_guest_plan::MediaKey;
 #[test]fn benign_fixture_stage_no_overwrite_and_cancel(){
  let t=tempfile::tempdir().unwrap();let target=t.path().join("Windows10-22H2-ru-RU-x64.iso");let partial=t.path().join("Windows10-22H2-ru-RU-x64.iso.fracture.partial");let key=MediaKey::RetailWin10RuX64;
  let mut s=WindowsIsoStage::create(&target,key).unwrap();
  assert_eq!(s._guard.share,FILE_SHARE_READ|windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE);
  assert_eq!(s._guard.share & windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE,0);
  s.file().write_all(b"benign fixture").unwrap();assert!(std::fs::read(&partial).is_err(),"partial stays exclusive");assert!(WindowsIsoStage::create(&target,key).is_err());assert!(WindowsIsoStage::create(&target,MediaKey::RetailWin10EnUsX64).is_err());
  std::fs::write(&target,b"existing benign file").unwrap();assert!(s.rename_verified_target().is_err());assert!(s.commit(13,&std::sync::atomic::AtomicBool::new(false),|_|{}).is_err());s.cleanup().unwrap();drop(s);assert!(!partial.exists());assert_eq!(std::fs::read(&target).unwrap(),b"existing benign file");assert!(WindowsIsoStage::create(&target,key).is_err());
  // Only native disposable test fixtures: never use the publication primitive
  // directly in application code or for a user-supplied/unknown ISO.
  std::fs::remove_file(&target).unwrap();let mut s=WindowsIsoStage::create(&target,key).unwrap();s.file().write_all(b"fixture only").unwrap();s.file().sync_all().unwrap();s.rename_verified_target().unwrap();drop(s);assert_eq!(std::fs::read(&target).unwrap(),b"fixture only");assert!(!partial.exists());
 }
 #[test]fn stale_stage_and_parent_directory_race_refused(){
  let t=tempfile::tempdir().unwrap();let dir=t.path().join("output");std::fs::create_dir(&dir).unwrap();let other=t.path().join("moved");
  let target=dir.join("Windows10-22H2-en-US-x64.iso");let partial=dir.join("Windows10-22H2-en-US-x64.iso.fracture.partial");let key=MediaKey::RetailWin10EnUsX64;
  std::fs::write(&partial,b"preexisting inert partial").unwrap();assert!(WindowsIsoStage::create(&target,key).is_err());assert_eq!(std::fs::read(&partial).unwrap(),b"preexisting inert partial");std::fs::remove_file(&partial).unwrap();
  let mut stage=WindowsIsoStage::create(&target,key).unwrap();
  assert_eq!(stage._guard.share,FILE_SHARE_READ|windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE);
  assert_eq!(stage._guard.share & windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE,0);
  assert!(std::fs::rename(&dir,&other).is_err(),"retained directory handles must prevent path replacement");stage._guard.revalidate().unwrap();stage.cleanup().unwrap();drop(stage);assert!(!partial.exists());assert!(!target.exists());assert!(dir.exists());
 }
 #[test]fn cancelled_commit_keeps_new_target_absent(){
  let t=tempfile::tempdir().unwrap();let target=t.path().join("Windows10-22H2-en-International-x64.iso");let partial=t.path().join("Windows10-22H2-en-International-x64.iso.fracture.partial");let key=MediaKey::RetailWin10EnInternationalX64;
  let mut stage=WindowsIsoStage::create(&target,key).unwrap();stage.file().write_all(b"inert cancellation fixture").unwrap();
  // The public production commit rejects cancellation before any complete
  // pinned-media verification; no synthetic ISO can be published by commit.
  let cancelled=std::sync::atomic::AtomicBool::new(true);
  assert!(stage.commit(crate::windows_guest_resources::GIB,&cancelled,|_|panic!("cancelled read advanced")).is_err());
  assert!(!target.exists());stage.cleanup().unwrap();drop(stage);assert!(!partial.exists());assert!(!target.exists());
 }
}


/// Fresh, handle-owned, inert ZIP data staging. Never open/replace/execute an
/// existing file or turn unverified network metadata into a filename.
pub struct UpdateStage {
 file:File, target:std::path::PathBuf, _guard:DirectoryGuard, committed:bool
}
impl UpdateStage{
 pub fn create(folder:&Path,package:&crate::updates::Portable)->io::Result<Self>{
  use windows_sys::Win32::{Foundation::{GENERIC_READ,GENERIC_WRITE},Storage::FileSystem::DELETE};
  let guard=guard_directory(folder)?;
  let target=folder.join(package.stage_name());disk_path(&target)?;
  let path=folder.join(format!("{}.partial",package.stage_name()));
  let expected=disk_path(&path)?;
  let f=OpenOptions::new().read(true).write(true).access_mode(GENERIC_READ|GENERIC_WRITE|DELETE).share_mode(0).create_new(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path)?;
  let stage=Self{file:f,target,_guard:guard,committed:false};
  check_handle(&stage.file,expected,false)?;Ok(stage)
 }
 pub fn file(&mut self)->&mut File{&mut self.file}
 pub fn cleanup(&mut self)->io::Result<()>{
  use windows_sys::Win32::Storage::FileSystem::{SetFileInformationByHandle,FileDispositionInfo,FILE_DISPOSITION_INFO};
  if self.committed{return Ok(())}
  let info=FILE_DISPOSITION_INFO{DeleteFile:1};
  if unsafe{SetFileInformationByHandle(self.file.as_raw_handle(),FileDispositionInfo,(&info as *const FILE_DISPOSITION_INFO).cast(),std::mem::size_of_val(&info)as u32)}==0{return Err(io::Error::last_os_error())}
  self.committed=true;Ok(())
 }
 pub fn commit(&mut self,package:&crate::updates::Portable)->io::Result<std::path::PathBuf>{
  use std::io::{Seek,SeekFrom};
  use windows_sys::Win32::Storage::FileSystem::{SetFileInformationByHandle,FileRenameInfo,FILE_RENAME_INFO};
  if self.committed||self.target.file_name().and_then(|v|v.to_str())!=Some(package.stage_name().as_str()){return Err(invalid("Unexpected staging target"))}
  self.file.sync_all()?;self.file.seek(SeekFrom::Start(0))?;
  package.verify(&self.file,io::sink()).map_err(|_|invalid("ZIP staging integrity mismatch"))?;
  let name=disk_path(&self.target)?.encode_utf16().collect::<Vec<_>>();
  let off=std::mem::offset_of!(FILE_RENAME_INFO,FileName);
  let size=(off+name.len()*2).max(std::mem::size_of::<FILE_RENAME_INFO>());
  let mut buf=vec![0u64;size.div_ceil(8)];
  let info=buf.as_mut_ptr().cast::<FILE_RENAME_INFO>();
  unsafe {
   (*info).FileNameLength=(name.len()*2)as u32;
   std::ptr::copy_nonoverlapping(name.as_ptr(),std::ptr::addr_of_mut!((*info).FileName).cast::<u16>(),name.len());
   // The zeroed ReplaceIfExists is false: no overwrite and no path unlink.
   if SetFileInformationByHandle(self.file.as_raw_handle(),FileRenameInfo,info.cast(),size as u32)==0{return Err(io::Error::last_os_error())}
  }
  self.committed=true;Ok(self.target.clone())
 }
}
impl Drop for UpdateStage{fn drop(&mut self){let _=self.cleanup();}}

#[cfg(test)]
mod update_stage_native_tests {
 use super::*;use std::io::Write;use sha2::{Digest,Sha256};use serde_json::json;
 #[test]fn stage_reuses_no_unverified_existing_paths(){
  use crate::updates::{self,Installed,Version,Component,REPO};
  let tag="v9.1.2.3";let name=format!("FRACTURE-{tag}-Portable-x64.zip");let data=b"safe test fixture only";
  let json=json!([{"tag_name":tag,"html_url":format!("{REPO}/releases/tag/{tag}"),"draft":false,"prerelease":true,"assets":[{"name":name,"browser_download_url":format!("{REPO}/releases/download/{tag}/{name}"),"state":"uploaded","size":data.len(),"digest":format!("sha256:{:x}",Sha256::digest(data))}]}]);
  let cat=updates::parse(&serde_json::to_vec(&json).unwrap(),Component::App).unwrap();
  let p=cat.available_portable(Installed::Version(Version([0,6,4,1]))).unwrap();
  let temp=tempfile::tempdir().unwrap();let dir=temp.path();let final_file=dir.join(p.stage_name());
  let partial=dir.join(format!("{}.partial",p.stage_name()));
  let mut s=UpdateStage::create(dir,p).unwrap();s.file().write_all(data).unwrap();
  assert!(UpdateStage::create(dir,p).is_err());
  std::fs::write(&final_file,b"existing").unwrap();assert!(s.commit(p).is_err());
  s.cleanup().unwrap();drop(s);assert_eq!(std::fs::read(&final_file).unwrap(),b"existing");assert!(!partial.exists());
  std::fs::remove_file(&final_file).unwrap();
  let mut s=UpdateStage::create(dir,p).unwrap();s.file().write_all(data).unwrap();let dest=s.commit(p).unwrap();drop(s);
  assert_eq!(dest,final_file);assert_eq!(std::fs::read(dest).unwrap(),data);assert!(!partial.exists());
 }
}


/// Shared updater/uninstaller operation marker, held exclusive. Creation is
/// allowed only at the exact managed lock name; caller additionally guards its
/// fixed per-user directory and validates exact content before use.
pub fn open_managed_lock(path:&Path,create:bool)->io::Result<File>{
 consent_file(path,create,"operation.lock")
}
/// Delete only a caller-validated regular file while retaining the exact
/// handle and guarded ancestors. The managed updater supplies a fixed path
/// plus authenticated expected bytes; no rename/unlink by unchecked path.
pub fn delete_verified_local(path:&Path,verify:impl FnOnce(&File)->io::Result<()>)->io::Result<()>{
 use windows_sys::Win32::{Foundation::GENERIC_READ,Storage::FileSystem::{DELETE,SetFileInformationByHandle,FileDispositionInfo,FILE_DISPOSITION_INFO}};
 let name=disk_path(path)?;let _dirs=guard_directory(path.parent().ok_or_else(||invalid("File parent missing"))?)?;
 let f=OpenOptions::new().read(true).access_mode(GENERIC_READ|DELETE).share_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
 check_handle(&f,name,false)?;verify(&f)?;
 let info=FILE_DISPOSITION_INFO{DeleteFile:1};
 if unsafe{SetFileInformationByHandle(f.as_raw_handle(),FileDispositionInfo,(&info as *const FILE_DISPOSITION_INFO).cast(),std::mem::size_of_val(&info)as u32)}==0{return Err(io::Error::last_os_error())}Ok(())
}
/// Create an exclusively owned staging file. If writing/verifying fails,
/// delete exactly this newly-created handle (never a pre-existing path).
pub fn create_verified_local(path:&Path,write:impl FnOnce(&mut File)->io::Result<()>)->io::Result<()>{
 use windows_sys::Win32::{Foundation::{GENERIC_READ,GENERIC_WRITE},Storage::FileSystem::{DELETE,SetFileInformationByHandle,FileDispositionInfo,FILE_DISPOSITION_INFO}};
 let name=disk_path(path)?;let _dirs=guard_directory(path.parent().ok_or_else(||invalid("File parent missing"))?)?;
 let mut f=OpenOptions::new().read(true).write(true).access_mode(GENERIC_READ|GENERIC_WRITE|DELETE).share_mode(0).create_new(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
 let result=check_handle(&f,name,false).and_then(|_|write(&mut f)).and_then(|_|f.sync_all());
 if result.is_err(){let info=FILE_DISPOSITION_INFO{DeleteFile:1};unsafe{SetFileInformationByHandle(f.as_raw_handle(),FileDispositionInfo,(&info as *const FILE_DISPOSITION_INFO).cast(),std::mem::size_of_val(&info)as u32);}}
 result
}


/// Immutable expected bytes supplied by an authenticated update journal or
/// the independently verified ownership record.
#[derive(Clone,Debug)]
pub struct UpdateFilePin {pub size:u64,pub sha256:String}
impl UpdateFilePin {
 fn verify(&self,f:&File)->io::Result<()>{
  use std::io::{Seek,SeekFrom};let mut r=f;r.seek(SeekFrom::Start(0))?;
  crate::signed_update::hash_reader(r,self.size,&self.sha256,io::sink()).map_err(io::Error::other)
 }
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
struct Identity{volume:u32,index:u64,links:u32}
fn identity(file:&File)->io::Result<Identity>{
 let mut i:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
 if unsafe{GetFileInformationByHandle(file.as_raw_handle(),&mut i)}==0{return Err(io::Error::last_os_error())}
 Ok(Identity{volume:i.dwVolumeSerialNumber,index:(u64::from(i.nFileIndexHigh)<<32)|u64::from(i.nFileIndexLow),links:i.nNumberOfLinks})
}
fn same_object(a:Identity,b:Identity)->bool{a.volume==b.volume&&a.index==b.index}
fn wide_update(s:&str)->Vec<u16>{s.encode_utf16().chain(std::iter::once(0)).collect()}
fn absent(path:&Path)->io::Result<()>{
 match std::fs::symlink_metadata(path){Err(e)if e.kind()==io::ErrorKind::NotFound=>Ok(()),Ok(_)=>Err(io::Error::new(io::ErrorKind::AlreadyExists,"Update destination already exists")),Err(e)=>Err(e)}
}
/// Native discriminator: strict ancestors caused ReplaceFileW 1175 and
/// MoveFileExW/handle rename 32; read+write sharing, still denying DELETE,
/// allowed exact backup/replacement. This relaxation is deliberately limited
/// to the managed root/stage and no generic file path reader uses it.
pub fn guard_managed_update_directory(path:&Path)->io::Result<DirectoryGuard>{
 use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;
 let name=path.file_name().and_then(|n|n.to_str()).ok_or_else(||invalid("Managed mutation directory name"))?;
 let valid=name.eq_ignore_ascii_case(crate::signed_update::STABLE_LEAF)||
   (name==crate::signed_update::STAGE_DIR&&path.parent().and_then(Path::file_name).and_then(|n|n.to_str()).is_some_and(|p|p.eq_ignore_ascii_case(crate::signed_update::STABLE_LEAF)));
 if !valid{return Err(invalid("Mutation guard is limited to the managed root and fixed stage"))}
 guard_directory_shared(path,FILE_SHARE_READ|FILE_SHARE_WRITE)
}
fn mutation_error(op:&str,e:io::Error)->io::Error{
 io::Error::other(format!("{op}: {} (Win32 {})",e,e.raw_os_error().map_or_else(||"n/a".into(),|v|v.to_string())))
}
fn checked(path:&Path,pin:&UpdateFilePin)->io::Result<Identity>{
 let f=open_local_file(path)?;pin.verify(&f)?;identity(&f)
}
fn retryable(e:&io::Error,replace:bool)->bool{
 use windows_sys::Win32::Foundation::{ERROR_SHARING_VIOLATION,ERROR_LOCK_VIOLATION,ERROR_USER_MAPPED_FILE,ERROR_BUSY,ERROR_UNABLE_TO_REMOVE_REPLACED,ERROR_UNABLE_TO_MOVE_REPLACEMENT};
 e.raw_os_error().is_some_and(|n|[ERROR_SHARING_VIOLATION,ERROR_LOCK_VIOLATION,ERROR_USER_MAPPED_FILE,ERROR_BUSY].contains(&(n as u32))||
  (replace&&[ERROR_UNABLE_TO_REMOVE_REPLACED,ERROR_UNABLE_TO_MOVE_REPLACEMENT].contains(&(n as u32))))
}
/// Atomic same-volume Win32 replacement preserving original ACL/streams.
/// No IGNORE_ACL_ERRORS or relaxed target sharing. All exact byte/object and
/// ancestor checks pass before and after; retry only while the untouched
/// original names still have the same file IDs and hashes and no backup.
pub fn replace_verified_update(target:&Path,new:&Path,backup:&Path,old_pin:&UpdateFilePin,new_pin:&UpdateFilePin)->io::Result<()> {
 use windows_sys::Win32::Storage::FileSystem::ReplaceFileW;
 let ta=guard_managed_update_directory(target.parent().ok_or_else(||invalid("Target folder"))?)?;
 let ne=guard_managed_update_directory(new.parent().ok_or_else(||invalid("Replacement folder"))?)?;
 let ba=guard_managed_update_directory(backup.parent().ok_or_else(||invalid("Backup folder"))?)?;
 let a=disk_path(target)?;let b=disk_path(new)?;let c=disk_path(backup)?;
 if a.eq_ignore_ascii_case(b)||a.eq_ignore_ascii_case(c)||b.eq_ignore_ascii_case(c)||!a[..2].eq_ignore_ascii_case(&b[..2])||!a[..2].eq_ignore_ascii_case(&c[..2]){return Err(invalid("Unexpected update path or volume"))}
 absent(backup)?;
 let prior=checked(target,old_pin)?;let staged=checked(new,new_pin)?;
 if prior.volume!=staged.volume||same_object(prior,staged)||prior.links!=1||staged.links!=1{return Err(invalid("Unsafe update file identities"))}
 for i in 0..8{
  ta.revalidate()?;ne.revalidate()?;ba.revalidate()?;
  absent(backup)?;
  if checked(target,old_pin)?!=prior||checked(new,new_pin)?!=staged{return Err(invalid("Exact update files changed before OS replacement"))}
  // All temporary strict reader guards / read file handles are now closed.
  // Retained managed mutation guards deny DELETE but permit WRITE for
  // Windows' internal namespace opens. Generic strict guards remain intact.
  if unsafe{ReplaceFileW(wide_update(a).as_ptr(),wide_update(b).as_ptr(),wide_update(c).as_ptr(),0,std::ptr::null_mut(),std::ptr::null_mut())}!=0 {
   ta.revalidate()?;ne.revalidate()?;ba.revalidate()?;
   if !same_object(checked(target,new_pin)?,staged)||!same_object(checked(backup,old_pin)?,prior)||checked(target,new_pin)?.links!=1||checked(backup,old_pin)?.links!=1{
    return Err(invalid("OS replacement object/bytes not confirmed"));
   }
   absent(new)?;return Ok(())
  }
  let e=io::Error::last_os_error();
  // 1177 may have renamed old file already, never retry that state.
  if i<7&&retryable(&e,true)&&absent(backup).is_ok()&&checked(target,old_pin).is_ok_and(|id|id==prior)&&checked(new,new_pin).is_ok_and(|id|id==staged){
   std::thread::sleep(std::time::Duration::from_millis(250));continue
  }
  return Err(mutation_error("ReplaceFileW exact managed replacement",e))
 }Err(invalid("Managed replacement timeout"))
}
/// Non-replacing same-volume recovery / first signed record move. Existing
/// destination never overwritten; retained ancestor identity checked.
pub fn move_verified_update(from:&Path,to:&Path,pin:&UpdateFilePin)->io::Result<()>{
 use windows_sys::Win32::Storage::FileSystem::MoveFileExW;
 let src=guard_managed_update_directory(from.parent().ok_or_else(||invalid("Source folder"))?)?;
 let dst=guard_managed_update_directory(to.parent().ok_or_else(||invalid("Target folder"))?)?;
 let a=disk_path(from)?;let b=disk_path(to)?;
 if !a[..2].eq_ignore_ascii_case(&b[..2])||a.eq_ignore_ascii_case(b){return Err(invalid("Unexpected update move path"))}
 absent(to)?;
 let before=checked(from,pin)?;if before.links!=1{return Err(invalid("Unsafe move source links"))}
 for i in 0..8{
  src.revalidate()?;dst.revalidate()?;absent(to)?;
  if checked(from,pin)?!=before{return Err(invalid("Update move source changed"))}
  if unsafe{MoveFileExW(wide_update(a).as_ptr(),wide_update(b).as_ptr(),0)}!=0{
   src.revalidate()?;dst.revalidate()?;absent(from)?;
   if checked(to,pin)?!=before{return Err(invalid("Moved file identity differs"))}return Ok(())
  }
  let e=io::Error::last_os_error();
  if i<7&&retryable(&e,false)&&absent(to).is_ok()&&checked(from,pin).is_ok_and(|id|id==before){std::thread::sleep(std::time::Duration::from_millis(250));continue}
  return Err(mutation_error("MoveFileExW exact non-replacing managed move",e))
 }Err(invalid("Managed move timeout"))
}

/// Private clean QEMU storage only. Allow writes through verified fixed
/// namespace ancestors, but never DELETE sharing. Existing static/archive/
/// updater/ISO guards retain their prior sharing modes.
#[cfg(feature="qemu-windows-clean-dev")]
pub fn guard_qemu_guest_namespace(path:&Path)->io::Result<DirectoryGuard>{
 use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;
 use crate::qemu_windows_clean::SLOT_DIR;
 let s=disk_path(path)?;
 let good=s.len()==3 || path.file_name().and_then(|n|n.to_str())==Some(SLOT_DIR)&&path.parent().and_then(|p|p.to_str()).is_some_and(|p|p.len()==3) ||
 path.file_name().and_then(|n|n.to_str()).is_some_and(|n|n.starts_with("session-")&&n.len()<=64&&n.bytes().all(|x|x.is_ascii_alphanumeric()||x==b'-'))&&
  path.parent().and_then(Path::file_name).and_then(|n|n.to_str())==Some(SLOT_DIR)&&path.parent().and_then(Path::parent).and_then(|p|p.to_str()).is_some_and(|p|p.len()==3);
 if !good{return Err(invalid("QEMU namespace is limited to a fixed volume slot and its owned session"))}
 guard_directory_shared(path,FILE_SHARE_READ|FILE_SHARE_WRITE)
}
#[cfg(feature="qemu-windows-clean-dev")]
pub fn open_qemu_guest_lock(path:&Path,create:bool)->io::Result<File>{
 if path.parent().and_then(Path::file_name).and_then(|n|n.to_str())!=Some(crate::qemu_windows_clean::SLOT_DIR){return Err(invalid("Wrong QEMU lock directory"))}
 consent_file(path,create,crate::qemu_windows_clean::OP_LOCK)
}
/// Metadata-only handle retained across the clean QEMU process. Allows the
/// owned writer to open the exact virtual disk but prevents a normal rename
/// or deletion while active. QEMU itself holds its file locks. No trusted
/// security claim against same-account/administrator tampering.
#[cfg(feature="qemu-windows-clean-dev")]
pub struct QemuImageGuard{file:File,path:std::path::PathBuf,id:Identity,uncommitted_reservation:bool}
#[cfg(feature="qemu-windows-clean-dev")]
impl QemuImageGuard{
 pub fn open(path:&Path)->io::Result<Self>{
  use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;
  use crate::qemu_windows_clean::{PARENT,CHILD,SLOT_DIR};
  let name=disk_path(path)?;
  let parent=path.parent().ok_or_else(||invalid("Image parent"))?;
  let valid=path.file_name().and_then(|n|n.to_str())==Some(PARENT)&&parent.file_name().and_then(|n|n.to_str())==Some(SLOT_DIR)||
    path.file_name().and_then(|n|n.to_str())==Some(CHILD)&&parent.file_name().and_then(|n|n.to_str()).is_some_and(|n|n.starts_with("session-"));
  if !valid{return Err(invalid("Not a managed QEMU disk filename"))}
  let _dirs=guard_qemu_guest_namespace(parent)?;
  let f=OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
  check_handle(&f,name,false)?;let id=identity(&f)?;if id.links!=1{return Err(invalid("Managed image must have one link"))}
  Ok(Self{file:f,path:path.to_owned(),id,uncommitted_reservation:false})
 }
 /// Reserve a new empty file exclusively; the subsequent image tool may
 /// format only that exact retained object, never an existing destination.
 pub fn create_empty(path:&Path)->io::Result<Self>{
  let name=disk_path(path)?;
  let parent=path.parent().ok_or_else(||invalid("Image parent"))?;
  let dirs=guard_qemu_guest_namespace(parent)?;dirs.revalidate()?;
  let leaf=path.file_name().and_then(|n|n.to_str()).ok_or_else(||invalid("Image leaf"))?;
  if !matches!(leaf,crate::qemu_windows_clean::PARENT|crate::qemu_windows_clean::CHILD){return Err(invalid("Unexpected image leaf"))}
  if leaf==crate::qemu_windows_clean::PARENT&&parent.file_name().and_then(|n|n.to_str())!=Some(crate::qemu_windows_clean::SLOT_DIR) ||
    leaf==crate::qemu_windows_clean::CHILD&&!parent.file_name().and_then(|n|n.to_str()).is_some_and(|n|n.starts_with("session-")){return Err(invalid("Image namespace mismatch"))}
  let f=OpenOptions::new().write(true).share_mode(0).create_new(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
  check_handle(&f,name,false)?;let before=identity(&f)?;if before.links!=1||f.metadata()?.len()!=0{return Err(invalid("New image reservation mismatch"))}
  f.sync_all()?;drop(f);
  dirs.revalidate()?;let mut guard=Self::open(path)?;
  if !same_object(before,guard.id)||guard.length()?!=0{return Err(invalid("Image changed after reservation"))}
  guard.uncommitted_reservation=true;Ok(guard)
 }
 pub fn length(&self)->io::Result<u64>{
  let name=disk_path(&self.path)?;check_handle(&self.file,name,false)?;
  let current=identity(&self.file)?;if !same_object(current,self.id)||current.links!=1{return Err(invalid("Managed disk identity changed"))}
  Ok(self.file.metadata()?.len())
 }
 /// Credit only measured allocated bytes, capped by the retained object's
 /// logical length. Sparse holes, virtual capacity and optimistic estimates
 /// never reduce required physical headroom. Reject inconsistent snapshots.
 pub fn allocated_length(&self)->io::Result<u64>{
  use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandleEx,FileStandardInfo,FILE_STANDARD_INFO};
  let before=self.length()?;
  let mut info:FILE_STANDARD_INFO=unsafe{std::mem::zeroed()};
  if unsafe{GetFileInformationByHandleEx(self.file.as_raw_handle(),FileStandardInfo,(&mut info as *mut FILE_STANDARD_INFO).cast(),std::mem::size_of::<FILE_STANDARD_INFO>()as u32)}==0{return Err(io::Error::last_os_error())}
  let logical=u64::try_from(info.EndOfFile).map_err(|_|invalid("Invalid file length"))?;
  let allocated=u64::try_from(info.AllocationSize).map_err(|_|invalid("Invalid allocation length"))?;
  if logical!=before||logical!=self.length()?||info.NumberOfLinks!=1||info.DeletePending!=0||info.Directory!=0{return Err(invalid("Managed disk allocation not stable"))}
  Ok(allocated.min(logical))
 }
 /// Clean up strictly the newly-created child after process exit. Never
 /// recursive-delete the session, replace an existing object or delete a
 /// parent image. Reopen by exact identity under caller's live ancestor guard.
 pub fn remove_child(self)->io::Result<()>{
  if self.path.file_name().and_then(|n|n.to_str())!=Some(crate::qemu_windows_clean::CHILD){return Err(invalid("Parent disk never deleted"))}
  self.remove_exact()
 }
 /// Called after the pinned image utility exited and its header was
 /// validated, before QEMU can boot it. Reopened or committed parents
 /// can never take the failed-creation cleanup path.
 pub fn commit_creation(&mut self){self.uncommitted_reservation=false;}
 pub fn discard_failed_creation(self,writer_exit_confirmed:bool)->io::Result<()>{
  if !crate::qemu_windows_clean::failed_creation_cleanup_allowed(self.uncommitted_reservation,writer_exit_confirmed){return Err(invalid("Unconfirmed or already committed image retained"))}
  self.remove_exact()
 }
 fn remove_exact(self)->io::Result<()>{
  use windows_sys::Win32::{Foundation::GENERIC_READ,Storage::FileSystem::{DELETE,SetFileInformationByHandle,FileDispositionInfo,FILE_DISPOSITION_INFO}};
  self.length()?;let path=self.path.clone();let id=self.id;
  let parent=path.parent().ok_or_else(||invalid("Child parent"))?;let dirs=guard_qemu_guest_namespace(parent)?;
  drop(self);
  dirs.revalidate()?;let name=disk_path(&path)?;
  let f=OpenOptions::new().access_mode(GENERIC_READ|DELETE).share_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path)?;
  check_handle(&f,name,false)?;let actual=identity(&f)?;if !same_object(actual,id)||actual.links!=1{return Err(invalid("Child identity changed; retained"))}
  let i=FILE_DISPOSITION_INFO{DeleteFile:1};
  if unsafe{SetFileInformationByHandle(f.as_raw_handle(),FileDispositionInfo,(&i as *const FILE_DISPOSITION_INFO).cast(),std::mem::size_of_val(&i)as u32)}==0{return Err(io::Error::last_os_error())}
  drop(f);dirs.revalidate()?;
  // Report removal only after the owned delete handle closed and the exact
  // path is observed absent. A reappearing object is never opened/deleted.
  match std::fs::symlink_metadata(&path){
   Err(e)if e.kind()==io::ErrorKind::NotFound=>Ok(()),
   Ok(_)=>Err(invalid("Owned image path still present after deletion; retained for review")),
   Err(e)=>Err(e),
  }
 }
}

/// Separate exact component tree and newly generated acquisition stage only.
/// READ|WRITE sharing accommodates writing a new leaf, never DELETE sharing.
/// Caller supplies the fixed LocalAppData/FRACTURE/Systems/runtime root.
#[cfg(feature="qemu-windows-clean-dev")]
pub fn guard_qemu_component_namespace(path:&Path)->io::Result<DirectoryGuard>{
 use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;
 use crate::qemu_windows_clean::TOOL_DIR;
 let is_runtime=|p:&Path|p.file_name().and_then(|n|n.to_str())==Some("runtime")&&
    p.parent().and_then(Path::file_name).and_then(|n|n.to_str())==Some("Systems")&&
    p.parent().and_then(Path::parent).and_then(Path::file_name).and_then(|n|n.to_str())==Some("FRACTURE");
 let child=path.file_name().and_then(|n|n.to_str()).is_some_and(|n|n==TOOL_DIR||(n.starts_with("qemu-component-")&&n.len()<=64&&n.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-')))&&path.parent().is_some_and(is_runtime);
 if !is_runtime(path)&&!child{return Err(invalid("QEMU component namespace not approved"))}
 guard_directory_shared(path,FILE_SHARE_READ|FILE_SHARE_WRITE)
}

/// Private optical QA stage only. READ|WRITE, never DELETE sharing on
/// ancestors allows the one bounded QEMU vars object and its private cache.
/// No relaxation of the ordinary readers, updater, or managed guest disks.
#[cfg(feature="qemu-windows-clean-qa")]
pub fn guard_optical_qa_namespace(stage:&Path)->io::Result<DirectoryGuard>{
 use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;
 if !crate::windows_optical_diag::owned_uefi_stage(stage){return Err(invalid("Unrecognized optical UEFI QA stage"))}
 guard_directory_shared(stage,FILE_SHARE_READ|FILE_SHARE_WRITE)
}
/// A metadata-only handle to the single newly created fixed-length firmware
/// vars object; no ordinary rename/delete sharing while QEMU is active.
/// Same-account/privileged namespace attacks are not a security boundary.
#[cfg(feature="qemu-windows-clean-qa")]
pub struct OpticalQaVars{file:File,path:std::path::PathBuf,id:Identity}
#[cfg(feature="qemu-windows-clean-qa")]
impl OpticalQaVars{
 fn open_pinned(path:&Path)->io::Result<(File,Identity)>{
  use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;
  use crate::windows_optical_diag as u;
  let n=disk_path(path)?;if !u::owned_vars_path(path){return Err(invalid("Unexpected optical vars path"))}
  let f=OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
  check_handle(&f,n,false)?;let id=identity(&f)?;
  if id.links!=1||f.metadata()?.len()!=u::VARS_BYTES{return Err(invalid("Optical vars identity/length mismatch"))}Ok((f,id))
 }
 pub fn create(path:&Path,template:&File)->io::Result<Self>{
  use std::io::{Read,Write};use crate::windows_optical_diag as u;
  if !u::owned_vars_path(path){return Err(invalid("Unexpected optical vars path"))}
  let dirs=guard_optical_qa_namespace(path.parent().ok_or_else(||invalid("Optical vars parent"))?)?;dirs.revalidate()?;
  let mut bytes=Vec::with_capacity(u::VARS_BYTES as usize);template.take(u::VARS_BYTES+1).read_to_end(&mut bytes)?;
  crate::desktop::verify_sha256(bytes.as_slice(),u::VARS_BYTES,u::VARS_SHA)?;
  let mut written=None;
  create_verified_local(path,|f|{f.write_all(&bytes)?;f.sync_all()?;let id=identity(f)?;if id.links!=1||f.metadata()?.len()!=u::VARS_BYTES{return Err(invalid("Optical vars creation mismatch"))}written=Some(id);Ok(())})?;
  dirs.revalidate()?;let check=open_local_file(path)?;crate::desktop::verify_sha256(&check,u::VARS_BYTES,u::VARS_SHA)?;
  let (file,id)=Self::open_pinned(path)?;
  if !same_object(id,written.ok_or_else(||invalid("Optical vars creation not witnessed"))?)||!same_object(id,identity(&check)?){return Err(invalid("Optical vars identity changed; retained"))}
  drop(check);Ok(Self{file,path:path.to_owned(),id})
 }
 pub fn path(&self)->&Path{&self.path}
 pub fn revalidate(&self)->io::Result<()>{
  use crate::windows_optical_diag as u;
  let dirs=guard_optical_qa_namespace(self.path.parent().ok_or_else(||invalid("Optical vars parent"))?)?;dirs.revalidate()?;
  check_handle(&self.file,disk_path(&self.path)?,false)?;let retained=identity(&self.file)?;let (_,opened)=Self::open_pinned(&self.path)?;
  if retained.links!=1||opened.links!=1||!same_object(retained,self.id)||!same_object(opened,self.id)||self.file.metadata()?.len()!=u::VARS_BYTES{return Err(invalid("Optical vars changed; retain for review"))}Ok(())
 }
 /// Call only after the exact owned child exit has been observed. No recursive
 /// cleanup, no delete of firmware template, no removal of other session files.
 pub fn remove_after_owned_exit(self)->io::Result<()>{
  use windows_sys::Win32::{Foundation::GENERIC_READ,Storage::FileSystem::{DELETE,SetFileInformationByHandle,FileDispositionInfo,FILE_DISPOSITION_INFO}};
  use crate::windows_optical_diag as u;
  self.revalidate()?;let path=self.path.clone();let id=self.id;
  let dirs=guard_optical_qa_namespace(path.parent().ok_or_else(||invalid("Optical vars parent"))?)?;drop(self);
  dirs.revalidate()?;
  let f=OpenOptions::new().access_mode(GENERIC_READ|DELETE).share_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path)?;
  check_handle(&f,disk_path(&path)?,false)?;let current=identity(&f)?;
  if !same_object(current,id)||current.links!=1||f.metadata()?.len()!=u::VARS_BYTES{return Err(invalid("Optical vars identity changed; retained"))}
  let disp=FILE_DISPOSITION_INFO{DeleteFile:1};
  if unsafe{SetFileInformationByHandle(f.as_raw_handle(),FileDispositionInfo,(&disp as *const FILE_DISPOSITION_INFO).cast(),std::mem::size_of_val(&disp)as u32)}==0{return Err(io::Error::last_os_error())}drop(f);
  match std::fs::symlink_metadata(&path){Err(e)if e.kind()==io::ErrorKind::NotFound=>Ok(()),_=>Err(invalid("Optical vars removal not established"))}
 }
}

/// Only exact freshly-owned Debian fixed 1GiB native QA namespace.
/// Allows QEMU private work/cache and fixed screenshots while denying
/// DELETE sharing on every ancestor. Generic file readers unchanged.
#[cfg(feature="debian-whpx-ingress-qa")]
pub fn guard_debian_ingress_qa_namespace(path:&Path)->io::Result<DirectoryGuard>{
 use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;
 use crate::debian_whpx_ingress_qa as q;
 if !q::owned_stage(path)&&!q::owned_session(path){return Err(invalid("Unrecognized Debian fixed ingress QA namespace"))}
 guard_directory_shared(path,FILE_SHARE_READ|FILE_SHARE_WRITE)
}


/// Exact single-link readonly pin and deletion gate for the two fixture
/// leaves only. No arbitrary hash/path or cleanup tree accepted. The caller
/// MUST have observed its owned QEMU exit before calling delete. Drop the
/// original no-write/no-delete pin only when exclusive reopen is next; compare
/// original file identity, rehash and check absent after the deletion handle
/// closes. Any uncertainty is an error and the stage stays for review.
#[cfg(feature="debian-whpx-ingress-qa")]
fn fixed_debian_qa_pin(path:&Path)->io::Result<(u64,&'static str)>{
 use crate::{debian_whpx_ingress_qa as q,guest_ingress as i};
 let leaf=path.file_name().and_then(|v|v.to_str());
 if leaf==Some(q::SOURCE_LEAF)&&path.parent().is_some_and(q::owned_stage){Ok((q::SOURCE_BYTES,q::SOURCE_SHA))}
 else if leaf==Some(i::MEDIUM)&&path.parent().is_some_and(q::owned_session){Ok((q::CD_BYTES,q::CD_SHA))}
 else{Err(invalid("Only exact owned fixed Debian QA source or inbound CD"))}
}
#[cfg(feature="debian-whpx-ingress-qa")]
pub fn verify_debian_ingress_qa_pin(path:&Path,pin:&File)->io::Result<()>{
 use std::io::{Seek,SeekFrom};
 let (size,sha)=fixed_debian_qa_pin(path)?;let name=disk_path(path)?;let guard=guard_debian_ingress_qa_namespace(path.parent().ok_or_else(||invalid("Missing QA parent"))?)?;
 check_handle(pin,name,false)?;if identity(pin)?.links!=1||pin.metadata()?.len()!=size{return Err(invalid("Fixed QA file identity or size mismatch"))}
 let mut r=pin;r.seek(SeekFrom::Start(0))?;crate::desktop::verify_sha256(r,size,sha)?;guard.revalidate()
}
#[cfg(feature="debian-whpx-ingress-qa")]
pub fn delete_debian_ingress_qa_exact(path:&Path,pin:File)->io::Result<()>{
 use std::io::{Seek,SeekFrom};
 use windows_sys::Win32::{Foundation::GENERIC_READ,Storage::FileSystem::{DELETE,SetFileInformationByHandle,FileDispositionInfo,FILE_DISPOSITION_INFO}};
 let (size,sha)=fixed_debian_qa_pin(path)?;let name=disk_path(path)?;let guard=guard_debian_ingress_qa_namespace(path.parent().ok_or_else(||invalid("Missing QA parent"))?)?;
 check_handle(&pin,name,false)?;let wanted=identity(&pin)?;if wanted.links!=1||pin.metadata()?.len()!=size{return Err(invalid("Fixed QA file pin changed"))}
 guard.revalidate()?;drop(pin);
 let mut f=OpenOptions::new().read(true).access_mode(GENERIC_READ|DELETE).share_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
 check_handle(&f,name,false)?;let actual=identity(&f)?;
 if !same_object(actual,wanted)||actual.links!=1||f.metadata()?.len()!=size{return Err(invalid("Fixed QA owned file changed before removal"))}
 f.seek(SeekFrom::Start(0))?;crate::desktop::verify_sha256(&f,size,sha)?;guard.revalidate()?;
 let info=FILE_DISPOSITION_INFO{DeleteFile:1};
 if unsafe{SetFileInformationByHandle(f.as_raw_handle(),FileDispositionInfo,(&info as *const FILE_DISPOSITION_INFO).cast(),std::mem::size_of_val(&info)as u32)}==0{return Err(io::Error::last_os_error())}
 drop(f);guard.revalidate()?;absent(path)
}

#[cfg(all(test,feature="debian-whpx-ingress-qa"))]
#[test]
fn fixed_debian_qa_pin_rejects_every_other_leaf_or_scope(){
 use crate::{debian_whpx_ingress_qa as q,guest_ingress as i};
 let stage=std::path::PathBuf::from(r"C:\private\FRACTURE\Systems\qa").join(format!("{}{}",q::STAGE_PREFIX,"ab".repeat(16)));
 assert_eq!(fixed_debian_qa_pin(&stage.join(q::SOURCE_LEAF)).unwrap(),(q::SOURCE_BYTES,q::SOURCE_SHA));
 assert_eq!(fixed_debian_qa_pin(&stage.join(q::SESSION_LEAF).join(i::MEDIUM)).unwrap(),(q::CD_BYTES,q::CD_SHA));
 for path in [stage.join("unknown.dat"),stage.join(i::MEDIUM),stage.join(q::SESSION_LEAF).join(q::SOURCE_LEAF),stage.join("other").join(i::MEDIUM),std::path::PathBuf::from(r"C:\other").join(q::SOURCE_LEAF)]{
  assert!(fixed_debian_qa_pin(&path).is_err());
 }
}

/// Ordinary Desktop-owned disposable scratch only. Do not widen generic,
/// runtime, updater, managed guest, or Windows optical ownership guards.
/// READ|WRITE sharing on this directory/ancestors permits the owned QEMU
/// cache and CD staging while denying DELETE/reparse aliases.
pub fn guard_desktop_session_namespace(session:&Path)->io::Result<DirectoryGuard>{
 use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;
 if !crate::desktop_optical_gate::owns_ordinary_session(session){return Err(invalid("Unrecognized ordinary Desktop session namespace"))}
 guard_directory_shared(session,FILE_SHARE_READ|FILE_SHARE_WRITE)
}
/// Check exactly the host-generated CD leaf under this owned session and
/// its retained immutable pin. Original user-selected data paths never
/// reach this gate.
pub fn verify_owned_desktop_media_pin(session:&Path,path:&Path,pin:&File,size:u64,sha:&str)->io::Result<()>{
 use std::io::{Seek,SeekFrom};
 if !crate::desktop_optical_gate::owned_media_shape(session,path,size,sha){return Err(invalid("Only owned Desktop optical medium"))}
 let name=disk_path(path)?;let guard=guard_desktop_session_namespace(session)?;
 check_handle(pin,name,false)?;if identity(pin)?.links!=1||pin.metadata()?.len()!=size{return Err(invalid("Owned Desktop CD identity or size mismatch"))}
 let mut reader=pin;reader.seek(SeekFrom::Start(0))?;crate::desktop::verify_sha256(reader,size,sha)?;guard.revalidate()
}
/// The caller must establish that this exact medium was never attached,
/// or independently observe owned QEMU exit. Pin -> exclusive reopen same
/// single-link object, full exact rehash, disposition on that handle,
/// close and verify absence; no raw path unlink or user-source deletion.
pub fn delete_owned_desktop_media_exact(session:&Path,path:&Path,pin:File,size:u64,sha:&str)->io::Result<()>{
 use std::io::{Seek,SeekFrom};
 use windows_sys::Win32::{Foundation::GENERIC_READ,Storage::FileSystem::{DELETE,SetFileInformationByHandle,FileDispositionInfo,FILE_DISPOSITION_INFO}};
 if !crate::desktop_optical_gate::owned_media_shape(session,path,size,sha){return Err(invalid("Only owned Desktop optical medium"))}
 let name=disk_path(path)?;let guard=guard_desktop_session_namespace(session)?;
 check_handle(&pin,name,false)?;let wanted=identity(&pin)?;
 if wanted.links!=1||pin.metadata()?.len()!=size{return Err(invalid("Owned Desktop CD pin changed"))}
 guard.revalidate()?;drop(pin);
 let mut f=OpenOptions::new().read(true).access_mode(GENERIC_READ|DELETE).share_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
 check_handle(&f,name,false)?;let actual=identity(&f)?;
 if !same_object(actual,wanted)||actual.links!=1||f.metadata()?.len()!=size{return Err(invalid("Owned Desktop CD identity changed before removal"))}
 f.seek(SeekFrom::Start(0))?;crate::desktop::verify_sha256(&f,size,sha)?;guard.revalidate()?;
 let info=FILE_DISPOSITION_INFO{DeleteFile:1};
 if unsafe{SetFileInformationByHandle(f.as_raw_handle(),FileDispositionInfo,(&info as *const FILE_DISPOSITION_INFO).cast(),std::mem::size_of_val(&info)as u32)}==0{return Err(io::Error::last_os_error())}
 drop(f);guard.revalidate()?;absent(path)
}

#[cfg(test)]
mod desktop_owned_media_fixture_tests {
 use super::*;
 use sha2::{Digest,Sha256};
 #[test]
 fn fresh_owned_desktop_cd_exact_removal_never_user_source(){
  // Native data-only fixture; no VM or selected executable is started.
  let dir=tempfile::Builder::new().prefix("fracture-known-desktop-").tempdir().unwrap();
  let path=dir.path().join(crate::guest_ingress::MEDIUM);
  let source=dir.path().join("original-user-data.dat");let other=dir.path().join("unrelated.dat");
  let data=vec![0u8;65536];let sha=format!("{:x}",Sha256::digest(&data));
  for p in [&path,&source,&other]{std::fs::write(p,&data).unwrap()}
  let p=open_local_file(&path).unwrap();
  assert!(verify_owned_desktop_media_pin(dir.path(),&path,&p,65536,&sha).is_ok());
  assert!(verify_owned_desktop_media_pin(dir.path(),&source,&p,65536,&sha).is_err());
  assert!(verify_owned_desktop_media_pin(dir.path(),&path,&p,65536,&"0".repeat(64)).is_err());
  let unrelated=open_local_file(&other).unwrap();
  assert!(delete_owned_desktop_media_exact(dir.path(),&path,unrelated,65536,&sha).is_err());
  assert_eq!(std::fs::read(&path).unwrap(),data);
  delete_owned_desktop_media_exact(dir.path(),&path,p,65536,&sha).unwrap();
  assert!(!path.exists());assert_eq!(std::fs::read(source).unwrap(),data);assert_eq!(std::fs::read(other).unwrap(),data);
 }
}

#[cfg(feature="windows-uefi-clean-prototype")]
#[path="windows_uefi.rs"]
mod uefi;
#[cfg(feature="windows-uefi-clean-prototype")]
pub use uefi::{UefiLease,UefiObject,PinnedUefiBase,UefiSession,UefiCleanup,PinnedUefiRuntime,PinnedUefiIso,UefiPreflight,OperationConsent,SealConsent,PreparedBaseImage,PreparedChildImage,PreparedSetup,PreparedDisposable,BaseImageExit,ChildImageExit,SetupExit,DisposableExit};

#[cfg(feature="windows-uefi-manager-prototype")]
pub use uefi::manager as uefi_manager;
