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
    _handles: Vec<File>,
}

pub fn guard_directory(path: &Path) -> io::Result<DirectoryGuard> {
    let name = disk_path(path)?;
    let mut handles = Vec::new();
    // Open the drive root, then each component in order. With
    // OPEN_REPARSE_POINT a junction/symlink is refused before opening its child.
    for end in std::iter::once(3).chain(
        name[3..]
            .match_indices('\\')
            .map(|(pos, _)| pos + 3)
            .chain((name.len() > 3).then_some(name.len())),
    ) {
        let prefix = &name[..end];
        let file = OpenOptions::new()
            .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(prefix)?;
        check_handle(&file, prefix, true)?;
        handles.push(file);
    }
    Ok(DirectoryGuard { _handles: handles })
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
    if path.file_name().and_then(std::ffi::OsStr::to_str) != Some("auto-antivirus-consent-v1.txt") {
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
