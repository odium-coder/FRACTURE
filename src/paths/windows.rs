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
        let guard=guard_directory(folder)?;
        // Fixed exclusive stage name also serializes downloads across instances.
        // A stale crash artifact is never automatically removed/reused.
        let path=folder.join("debian-download.partial");let expected=disk_path(&path)?;
        let file=OpenOptions::new().read(true).write(true).access_mode(GENERIC_READ|GENERIC_WRITE|DELETE).share_mode(0)
            .create_new(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path)?;
        let stage=Self{file,folder:folder.to_path_buf(),_guard:guard,committed:false};
        check_handle(&stage.file,expected,false)?;Ok(stage)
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
    pub fn commit(&mut self,cancel:&std::sync::atomic::AtomicBool)->io::Result<()>{
        use std::io::{Seek,SeekFrom};
        if self.committed{return Err(invalid("Staging is already closed"))}
        self.file.sync_all()?;self.file.seek(SeekFrom::Start(0))?;
        crate::debian_provision::stream(&self.file,io::sink(),crate::desktop::ISO_SIZE,crate::desktop::ISO_SHA512,||cancel.load(std::sync::atomic::Ordering::Acquire),|_|{}).map_err(|_|invalid("Staged ISO recheck failed"))?;
        if cancel.load(std::sync::atomic::Ordering::Acquire){return Err(io::ErrorKind::Interrupted.into())}
        self.rename_verified_target()
    }
    fn rename_verified_target(&mut self)->io::Result<()> {
        use windows_sys::Win32::Storage::FileSystem::{SetFileInformationByHandle,FileRenameInfo,FILE_RENAME_INFO};
        let target=self.folder.join(crate::desktop::ISO);let name=disk_path(&target)?.encode_utf16().collect::<Vec<_>>();
        let off=std::mem::offset_of!(FILE_RENAME_INFO,FileName);
        let size=(off+2*name.len()).max(std::mem::size_of::<FILE_RENAME_INFO>());
        let mut buf=vec![0u64;size.div_ceil(8)];
        let info=buf.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        unsafe{
            (*info).FileNameLength=(name.len()*2) as u32;
            std::ptr::copy_nonoverlapping(name.as_ptr(),std::ptr::addr_of_mut!((*info).FileName).cast::<u16>(),name.len());
            // ReplaceIfExists=FALSE and RootDirectory=NULL were zeroed.
            if SetFileInformationByHandle(self.file.as_raw_handle(),FileRenameInfo,info.cast(),size as u32)==0{return Err(io::Error::last_os_error())}
        }
        self.committed=true;Ok(())
    }
}
impl Drop for DebianStage {fn drop(&mut self){let _=self.cleanup();}}


#[cfg(test)]
mod provisioning_tests {
    use super::*;
    use std::io::Write;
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
