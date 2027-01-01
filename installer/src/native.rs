//! All Windows OS integration. App payload is never executed by Setup.
use crate::core::{
    self, DISPLAY_NAME, INSTALL_FOLDER, LEGACY_KEY, Lang, Manifest, Owned, RECOVERY_LOG, Removal,
    SHORTCUT, THIS_KEY, VERSION,
};
use std::{
    ffi::{OsStr, OsString},
    fs,
    io::{self, Write},
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
    ptr::{null, null_mut},
};
use windows::{
    Win32::{
        Foundation::{BOOL, HWND as ComHwnd},
        System::Com::{
            CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
            CoTaskMemFree as ComFree, CoUninitialize, IPersistFile, STGM_READ,
        },
        UI::Shell::{
            FOS_FORCEFILESYSTEM, FOS_NOCHANGEDIR, FOS_PATHMUSTEXIST, FOS_PICKFOLDERS,
            FileOpenDialog, IFileDialog, IShellLinkW, SIGDN_FILESYSPATH, SLGP_RAWPATH, ShellLink,
        },
    },
    core::{Interface, PCWSTR},
};
use windows_sys::{
    Win32::{
        Foundation::{
            CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_HANDLE_EOF, ERROR_PATH_NOT_FOUND,
            ERROR_SUCCESS, HANDLE, HWND, INVALID_HANDLE_VALUE, LocalFree,
        },
        Security::{
            Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
            *,
        },
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FindClose,
            FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard, GetDiskFreeSpaceExW,
            GetDriveTypeW, GetFileInformationByHandle, OPEN_EXISTING, READ_CONTROL,
            WIN32_FIND_STREAM_DATA,
        },
        System::{
            Com::CoTaskMemFree,
            LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories},
            Registry::*,
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
        UI::Shell::{
            FOLDERID_Desktop, FOLDERID_LocalAppData, FOLDERID_Programs, SHGetKnownFolderPath,
        },
    },
    core::GUID,
};

const APP: &[u8] = include_bytes!(env!("FRACTURE_APP_PATH"));
const APP_SHA: &str = env!("FRACTURE_APP_SHA256");
const README: &[u8] = include_bytes!("../../README.md");
const LICENSE: &[u8] = include_bytes!("../../LICENSE");
const CLAMAV_HELPER: &[u8] = include_bytes!("../../scripts/support/ClamAV-Download.ps1");
const CLAMAV_GUIDE: &[u8] = include_bytes!("../../docs/CLAMAV-SETUP.md");

/// MoveFileW does not replace an existing target.
pub fn rename_no_replace_windows(from: &Path, to: &Path) -> io::Result<()> {
    if unsafe {
        windows_sys::Win32::Storage::FileSystem::MoveFileW(wide(from).as_ptr(), wide(to).as_ptr())
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
fn err(s: &'static str) -> io::Error {
    core::invalid(s)
}
pub fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}
fn os_wide(w: &[u16]) -> OsString {
    OsString::from_wide(&w[..w.iter().position(|&v| v == 0).unwrap_or(w.len())])
}
fn win_err(e: windows::core::Error) -> io::Error {
    io::Error::other(e.to_string())
}
pub fn harden() -> io::Result<()> {
    if unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    reject_elevated()?;
    Ok(())
}
pub fn verify_payload() -> io::Result<()> {
    if APP.len() as u64 > core::MAX_BLOB || core::digest(APP) != APP_SHA || !APP.starts_with(b"MZ")
    {
        return Err(err("Embedded FRACTURE payload hash check failed"));
    }
    Ok(())
}
fn known(id: &GUID) -> io::Result<PathBuf> {
    let mut p = null_mut();
    let h = unsafe { SHGetKnownFolderPath(id, 0, null_mut(), &mut p) };
    if h < 0 || p.is_null() {
        return Err(err("Windows known folder unavailable"));
    }
    let mut n = 0;
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    let v = PathBuf::from(OsString::from_wide(unsafe {
        std::slice::from_raw_parts(p, n)
    }));
    unsafe {
        CoTaskMemFree(p.cast());
    }
    Ok(v)
}
fn base() -> io::Result<PathBuf> {
    Ok(known(&FOLDERID_LocalAppData)?.join("Programs"))
}
fn eq(a: &Path, b: &Path) -> bool {
    a.to_string_lossy()
        .eq_ignore_ascii_case(&b.to_string_lossy())
}
fn system_ancestor(a: &Path) -> bool {
    let raw = a.to_string_lossy();
    let s = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let prefix = s
        .get(3..)
        .unwrap_or_default()
        .split('\\')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    matches!(
        prefix.as_str(),
        "windows"
            | "program files"
            | "program files (x86)"
            | "programdata"
            | "system volume information"
            | "$recycle.bin"
            | "recovery"
            | "boot"
            | "efi"
    )
}
struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}
fn user_token() -> io::Result<Handle> {
    let mut raw = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Handle(raw))
}
fn reject_elevated() -> io::Result<()> {
    let token = user_token()?;
    let mut e: TOKEN_ELEVATION = unsafe { std::mem::zeroed() };
    let mut n = 0;
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenElevation,
            (&mut e as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut n,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if e.TokenIsElevated != 0 {
        return Err(err("Setup must run in a normal, non-elevated user session"));
    }
    Ok(())
}
struct Descriptor(PSECURITY_DESCRIPTOR);
impl Drop for Descriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0.cast());
            }
        }
    }
}
fn private_directory(h: HANDLE) -> io::Result<()> {
    let token = user_token()?;
    let mut n = 0;
    unsafe {
        GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut n);
    }
    if n == 0 || n > 65536 {
        return Err(err("User access token unavailable"));
    }
    let mut buf = vec![0usize; (n as usize).div_ceil(std::mem::size_of::<usize>())];
    if unsafe { GetTokenInformation(token.0, TokenUser, buf.as_mut_ptr().cast(), n, &mut n) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let user = unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid };
    let trusted = |sid: PSID| unsafe {
        !sid.is_null()
            && IsValidSid(sid) != 0
            && (EqualSid(sid, user) != 0
                || IsWellKnownSid(sid, WinLocalSystemSid) != 0
                || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
                || IsWellKnownSid(sid, WinCreatorOwnerSid) != 0
                || IsWellKnownSid(sid, WinCreatorOwnerRightsSid) != 0)
    };
    let mut owner: PSID = null_mut();
    let mut acl: *mut ACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    let c = unsafe {
        GetSecurityInfo(
            h,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut sd,
        )
    };
    let _sd = Descriptor(sd);
    if c != ERROR_SUCCESS || acl.is_null() || !trusted(owner) {
        return Err(err(
            "Installation folder must have a private, trusted access-control list",
        ));
    }
    let mut info: ACL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe {
        GetAclInformation(
            acl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
        || info.AceCount > 1024
    {
        return Err(err("Unable to verify folder permissions"));
    }
    // GENERIC_ALL/WRITE, DELETE, WRITE_DAC/OWNER, write/add/append/delete-child,
    // write EA/attributes. Reject grants including inheritable grants to
    // unknown principals rather than trying to evaluate arbitrary group policy.
    const WRITE_MASK: u32 = 0x10000000
        | 0x40000000
        | 0x00010000
        | 0x00040000
        | 0x00080000
        | 0x2
        | 0x4
        | 0x10
        | 0x40
        | 0x100;
    for i in 0..info.AceCount {
        let mut ace = null_mut();
        if unsafe { GetAce(acl, i, &mut ace) } == 0 || ace.is_null() {
            return Err(err("Unable to verify folder permissions"));
        }
        let hdr = unsafe { &*(ace as *const ACE_HEADER) };
        match hdr.AceType {
            0 => {
                if hdr.AceSize < 12 {
                    return Err(err("Malformed folder permissions"));
                }
                let a = unsafe { &*(ace as *const ACCESS_ALLOWED_ACE) };
                if a.Mask & WRITE_MASK != 0
                    && !trusted((&a.SidStart as *const u32 as *mut u32).cast())
                {
                    return Err(err("Folder is writable by an unverified account or group"));
                }
            }
            // Unknown grant forms are not interpreted. Denial/audit ACEs do not grant write.
            4 | 5 | 9 | 11 => {
                return Err(err(
                    "Complex writable permissions are not supported by this preview",
                ));
            }
            _ => {}
        }
    }
    Ok(())
}
pub fn verify_single_link_handle(f: &fs::File) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(f.as_raw_handle().cast(), &mut info) } == 0
        || info.nNumberOfLinks != 1
        || info.dwFileAttributes & (0x400 | 0x10) != 0
    {
        return Err(err(
            "Application file has a hard link, reparse point, or unverified identity",
        ));
    }
    Ok(())
}
/// Check the exact named stream inventory while the caller holds an opened
/// regular-file read handle denying write/delete. Refuse unsupported APIs,
/// unknown streams, or nonstandard zone data rather than remove user data.
pub fn verify_known_streams(p: &Path) -> io::Result<()> {
    let mut data: WIN32_FIND_STREAM_DATA = unsafe { std::mem::zeroed() };
    let h = unsafe {
        FindFirstStreamW(
            wide(p).as_ptr(),
            FindStreamInfoStandard,
            (&mut data as *mut WIN32_FIND_STREAM_DATA).cast(),
            0,
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(err("File stream inventory cannot be verified"));
    }
    let checked = (|| {
        let mut streams = Vec::new();
        loop {
            if streams.len() >= 2 {
                return Err(err("Unexpected application file streams"));
            }
            let name = os_wide(&data.cStreamName)
                .into_string()
                .map_err(|_| err("Invalid stream name"))?;
            streams.push((name, data.StreamSize));
            if unsafe { FindNextStreamW(h, (&mut data as *mut WIN32_FIND_STREAM_DATA).cast()) } == 0
            {
                if io::Error::last_os_error().raw_os_error() != Some(ERROR_HANDLE_EOF as i32) {
                    return Err(err("File stream inventory could not be completed"));
                }
                break;
            }
        }
        if !core::known_owned_streams(&streams) {
            return Err(err(
                "Unknown application file alternate data stream; retained",
            ));
        }
        Ok(())
    })();
    if unsafe { FindClose(h) } == 0 {
        return Err(err("File stream inventory handle could not be closed"));
    }
    checked
}
struct Pins {
    _held: Vec<Handle>,
}
/// Open ancestors from the root down, never following a reparse-point ancestor.
/// Sharing excludes write/delete on these directory objects until work completes.
fn pin_tree(path: &Path, private_last: bool, allow_missing: bool) -> io::Result<Pins> {
    let s = path.to_str().ok_or_else(|| err("Invalid Windows path"))?;
    if !core::valid_local_path(s) || unsafe { GetDriveTypeW(wide(&s[..3]).as_ptr()) } != 3 {
        return Err(err("Only local fixed-drive folders are supported"));
    }
    let mut chain = path
        .ancestors()
        .filter(|p| !p.as_os_str().is_empty())
        .collect::<Vec<_>>();
    chain.reverse();
    let mut held = Vec::new();
    for part in chain {
        let last = eq(part, path);
        let desired = FILE_READ_ATTRIBUTES
            | if private_last && last {
                READ_CONTROL
            } else {
                0
            };
        let h = unsafe {
            CreateFileW(
                wide(part).as_ptr(),
                desired,
                FILE_SHARE_READ,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            let e = io::Error::last_os_error();
            if allow_missing && e.kind() == io::ErrorKind::NotFound {
                break;
            }
            return Err(e);
        }
        let h = Handle(h);
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(h.0, &mut info) } == 0
            || info.dwFileAttributes & 0x400 != 0
            || info.dwFileAttributes & 0x10 == 0
        {
            return Err(err("A directory ancestor is not a plain local directory"));
        }
        // Check canonical names only after the corresponding ancestors are pinned.
        if system_ancestor(&fs::canonicalize(part)?) {
            return Err(err("System folders are not supported"));
        }
        if private_last && last {
            private_directory(h.0)?;
        }
        held.push(h);
    }
    Ok(Pins { _held: held })
}
fn local_tree(p: &Path) -> io::Result<()> {
    let s = p.to_str().ok_or_else(|| err("Invalid Windows path"))?;
    if !core::valid_destination(s) {
        return Err(err("Choose a dedicated FRACTURE directory on a local disk"));
    }
    let _pins = pin_tree(p, false, true)?;
    Ok(())
}
fn check_space(folder: &Path) -> io::Result<()> {
    let mut free = 0u64;
    if unsafe { GetDiskFreeSpaceExW(wide(folder).as_ptr(), &mut free, null_mut(), null_mut()) } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // Include the embedded app, running setup/uninstaller, and staging overhead.
    if free < 128 * 1024 * 1024 {
        return Err(err("Need at least 128 MiB of free disk space"));
    }
    Ok(())
}
fn canonical_local(path: &Path) -> io::Result<PathBuf> {
    let full = fs::canonicalize(path)?;
    let raw = full
        .to_str()
        .ok_or_else(|| err("Invalid canonical folder path"))?;
    let s = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    if !core::valid_local_path(s) {
        return Err(err("Canonical folder path is unsupported"));
    }
    Ok(PathBuf::from(s))
}
/// Pure preflight: nothing gets written when selecting or confirming a folder.
fn preflight_parent(target: &Path) -> io::Result<PathBuf> {
    let parent = target.parent().ok_or_else(|| err("Invalid destination"))?;
    let existing = match fs::symlink_metadata(parent) {
        Ok(_) => parent,
        Err(e) if e.kind() == io::ErrorKind::NotFound && eq(parent, &base()?) => parent
            .parent()
            .ok_or_else(|| err("Missing Programs parent"))?,
        Err(e) => return Err(e),
    };
    let _pins = pin_tree(existing, true, false)?;
    let mut canonical = canonical_local(existing)?;
    if !eq(parent, existing) {
        canonical.push("Programs");
    }
    canonical.push(INSTALL_FOLDER);
    if !canonical
        .to_str()
        .is_some_and(core::valid_install_destination)
    {
        return Err(err(
            "Choose a private parent outside any existing FRACTURE installation",
        ));
    }
    check_space(existing)?;
    Ok(parent.to_path_buf())
}
fn current_destination(p: &Path) -> io::Result<()> {
    if !p.to_str().is_some_and(core::valid_install_destination) {
        return Err(err("Choose a new separate FRACTURE-managed-v1 folder"));
    }
    local_tree(p)?;
    preflight_parent(p)?;
    core::destination_empty(p)
}
// The updater and installer/uninstaller share one exclusive, private, persistent
// file lock. A stale lock file is harmless; only an open exclusive handle means busy.
// Never remove or replace the lock itself, even on error.
const MANAGED_LOCK_BYTES: &[u8] = crate::signed_update::LOCK_CONTENT;
struct ManagedOperationLock { _file: fs::File, _pins: Pins }
fn managed_operation_lock() -> io::Result<ManagedOperationLock> {
    use std::io::{Read, Write};
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    let local = known(&FOLDERID_LocalAppData)?;
    let _local = pin_tree(&local, true, false)?;
    let fracture = local.join("FRACTURE");
    if core::path_absent(&fracture)? {
        match fs::create_dir(&fracture) {
            Ok(()) => {},
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {},
            Err(e) => return Err(e),
        }
    }
    let _fracture = pin_tree(&fracture, true, false)?;
    let folder = fracture.join("ManagedUpdater");
    if core::path_absent(&folder)? {
        match fs::create_dir(&folder) {
            Ok(()) => {},
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {},
            Err(e) => return Err(e),
        }
    }
    let pins = pin_tree(&folder, true, false)?;
    let path = folder.join("operation.lock");
    let opts = |write: bool| {
        let mut o=fs::OpenOptions::new();
        o.read(true).write(write).share_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        o
    };
    let (mut file, created) = match opts(true).create_new(true).open(&path) {
        Ok(f) => (f,true),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (opts(false).open(&path)?,false),
        Err(e) => return Err(e),
    };
    verify_single_link_handle(&file)?;
    private_directory(file.as_raw_handle().cast())?;
    if created {
        file.write_all(MANAGED_LOCK_BYTES)?;
        file.sync_all()?;
    } else {
        if file.metadata()?.len() != MANAGED_LOCK_BYTES.len() as u64 {
            return Err(err("Managed operation lock has unexpected content; retained"));
        }
        let mut bytes=Vec::new();
        (&mut file).take((MANAGED_LOCK_BYTES.len()+1) as u64).read_to_end(&mut bytes)?;
        if bytes != MANAGED_LOCK_BYTES {
            return Err(err("Managed operation lock has unexpected content; retained"));
        }
    }
    Ok(ManagedOperationLock { _file:file, _pins:pins })
}
fn local_parent(p: &Path) -> io::Result<()> {
    let _pins = pin_tree(p, true, false)?;
    Ok(())
}
fn ensure_parent(target: &Path) -> io::Result<PathBuf> {
    let p = preflight_parent(target)?;
    match fs::symlink_metadata(&p) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound && eq(&p, &base()?) => {
            let root = p.parent().ok_or_else(|| err("Invalid Programs folder"))?;
            let _pins = pin_tree(root, true, false)?;
            fs::create_dir(&p)?;
        }
        Err(e) => return Err(e),
    }
    local_parent(&p)?;
    check_space(&p)?;
    Ok(p)
}

fn reg(key: &str, name: &str) -> io::Result<Option<String>> {
    let mut bytes = 0u32;
    let k = wide(key);
    let n = wide(name);
    let code = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            k.as_ptr(),
            n.as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            null_mut(),
            &mut bytes,
        )
    };
    if code == 2 || code == 3 {
        return Ok(None);
    }
    if code != ERROR_SUCCESS || bytes == 0 || bytes > 8192 || bytes % 2 != 0 {
        return Err(err("Unexpected registry value"));
    }
    let mut data = vec![0u16; bytes as usize / 2];
    let code = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            k.as_ptr(),
            n.as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            data.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    Ok(Some(os_wide(&data).to_string_lossy().into_owned()))
}
fn expect_reg(key: &str, name: &str, value: &str) -> bool {
    reg(key, name).ok().flatten().as_deref() == Some(value)
}
fn registry_exists(key: &str) -> io::Result<bool> {
    let mut h: HKEY = null_mut();
    let code = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, wide(key).as_ptr(), 0, KEY_READ, &mut h) };
    match code {
        ERROR_SUCCESS => {
            unsafe {
                RegCloseKey(h);
            }
            Ok(true)
        }
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(false),
        _ => Err(io::Error::from_raw_os_error(code as i32)),
    }
}
fn def_registration() -> io::Result<bool> {
    registry_exists(THIS_KEY)
}
fn register(target: &Path, installed_bytes: u64) -> io::Result<()> {
    let path = target
        .to_str()
        .ok_or_else(|| err("Invalid installation path"))?;
    let cmd = core::uninstall_command(path).ok_or_else(|| err("Invalid uninstall command path"))?;
    let mut h: HKEY = null_mut();
    let mut disposition = 0;
    let k = wide(THIS_KEY);
    let code = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            k.as_ptr(),
            0,
            null_mut(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            null(),
            &mut h,
            &mut disposition,
        )
    };
    if code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    if disposition != REG_CREATED_NEW_KEY {
        unsafe {
            RegCloseKey(h);
        }
        return Err(err("Managed FRACTURE Desktop is already registered"));
    }
    let write = |name: &str, value: &str| -> io::Result<()> {
        let n = wide(name);
        let v = wide(value);
        let c = unsafe {
            RegSetValueExW(
                h,
                n.as_ptr(),
                0,
                REG_SZ,
                v.as_ptr().cast(),
                (v.len() * 2) as u32,
            )
        };
        if c == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(c as i32))
        }
    };
    let write_dword = |name: &str, value: u32| -> io::Result<()> {
        let name = wide(name);
        let bytes = value.to_le_bytes();
        let code = unsafe {
            RegSetValueExW(
                h,
                name.as_ptr(),
                0,
                REG_DWORD,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        };
        if code == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(code as i32))
        }
    };
    let result = (|| {
        write("DisplayName", DISPLAY_NAME)?;
        write("DisplayVersion", core::MANAGED_INITIAL_VERSION)?;
        write("Publisher", "Odium")?;
        write("InstallLocation", &path)?;
        write("UninstallString", &cmd)?;
        write(
            "DisplayIcon",
            &target.join("FRACTURE.exe").to_string_lossy(),
        )?;
        write_dword("NoModify", 1)?;
        write_dword("NoRepair", 1)?;
        write_dword(
            "EstimatedSize",
            (installed_bytes.div_ceil(1024)).min(u32::MAX as u64) as u32,
        )?;
        Ok(())
    })();
    unsafe {
        RegCloseKey(h);
    }
    if let Err(e) = result {
        if let Err(cleanup) = delete_key(THIS_KEY) {
            return Err(io::Error::other(format!(
                "Registration failed and cleanup requires review: {e}; {cleanup}"
            )));
        }
        return Err(e);
    }
    Ok(())
}
fn delete_key(key: &str) -> io::Result<()> {
    let code = unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, wide(key).as_ptr()) };
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

#[derive(Clone, Debug)]
pub struct Old {
    pub key: &'static str,
    pub version: String,
    pub path: Option<PathBuf>,
    pub owned: Option<Vec<Owned>>,
    pub desktop: bool,
    pub start: bool,
}
impl Old {
    pub fn removable(&self) -> bool {
        core::previous_release_supported(self.key, &self.version)
            && self.path.is_some()
            && self.owned.is_some()
    }
}
fn legacy_hashes(version: &str) -> Option<(&'static str, &'static str, &'static str)> {
    match version {
        "0.1.0" => Some((
            "0ea31226ebfa8c523bc787912bdca574c6f48dece490ccd660ffe15655ed9de7",
            "d10eb79c94b04122697fb5ad238439a18b6dead57e05d25c4ddbd95a283097dc",
            "098e67c31390a638728155e548287616a419d894e24065c5a4467c167743c420",
        )),
        "0.2.0" => Some((
            "d2f107dbb2048582304f668e4905b81eefaa584d997f7c60315af18b912dc8c9",
            "18e27761c13d6846d161ebd91fb2a288a8e9f54a1123376cf00e4163223b3b3e",
            "26b585b9342f1834941f1ba0373aa46be5a0ee4b3ecce3b4a0a84466de39fb4c",
        )),
        "0.3.0" => Some((
            "41dcb109b56a39126f558b7e82e1047c55f516df79cb31c84f21b919b97c3c34",
            "0d9891cd040fdd58f39d86109a029d594f838db882c755d41f42f5f45f229e0f",
            "383344fd75f092ef3451609d7f9f12511ff33a6891c3f043a7fb997b7e7c0fdf",
        )),
        "0.3.1" => Some((
            "038f888350442060ac28e7ffe6528af0bbe96a378d1683235d9750e6e57eb445",
            "690806f01f849b7de2da023b0602dac8c93633e0a4fe9909d949141253c22567",
            "1dfcc92eaf2c5734c243f2fff5320010d1c7186ee423f33bfee8bc18053f6951",
        )),
        _ => None,
    }
}
fn old_files(path: &Path, key: &str, version: &str) -> io::Result<(Vec<Owned>, bool, bool)> {
    if !core::previous_release_supported(key, version)
        || !path
            .to_str()
            .is_some_and(|s| core::eligible_previous_cleanup_destination(s, key))
    {
        return Err(err("Previous release is preserved by this installer"));
    }
    local_tree(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| err("Invalid previous directory"))?;
    let _parent_pins = pin_tree(parent, true, false)?;
    let _old_pins = pin_tree(path, true, false)?;
    if !canonical_local(path)?
        .to_str()
        .is_some_and(|s| core::eligible_previous_cleanup_destination(s, key))
    {
        return Err(err(
            "Previous registration aliases an unsupported directory",
        ));
    }
    let marker = core::read_bounded(&path.join("installed-language.txt"))?;
    if !matches!(marker.as_slice(), b"ru" | b"en") {
        return Err(err("Unrecognized installation marker"));
    }
    if !core::legacy_removal_allowed(key, version) {
        let json = core::read_bounded(&path.join("installation.json"))?;
        let (files, desktop, start) = core::verified_prior_manifest(key, version, &marker, &json)?;
        core::verify_set(path, &files)?;
        return Ok((files, desktop, start));
    }
    let (app, doc, uninstall) =
        legacy_hashes(version).ok_or_else(|| err("Unrecognized FRACTURE version"))?;
    let mut files = [
        ("FRACTURE.exe", app),
        ("README.md", doc),
        (
            "LICENSE",
            "9173ab0448c37da7fbca6fd33554cafbe3b8c643f2fbba60e5fe0ef883983997",
        ),
        ("Uninstall.exe", uninstall),
    ]
    .into_iter()
    .map(|(name, sha)| Owned {
        name: name.into(),
        sha256: sha.into(),
    })
    .collect::<Vec<_>>();
    files.push(Owned::of("installed-language.txt", &marker));
    core::verify_set(path, &files)?;
    Ok((files, true, true))
}
fn old_registration_matches(key: &str, version: &str, path: &Path) -> bool {
    let Some(location) = path.to_str() else {
        return false;
    };
    let Some(display) = core::prior_display_name(key, version) else {
        return false;
    };
    let Some(command) = core::prior_uninstall_command(key, version, location) else {
        return false;
    };
    expect_reg(key, "DisplayName", &display)
        && expect_reg(key, "DisplayVersion", version)
        && expect_reg(key, "Publisher", "Odium")
        && expect_reg(key, "UninstallString", &command)
        && (key == LEGACY_KEY || expect_reg(key, "InstallLocation", location))
}
fn detect_one(key: &'static str) -> Option<Old> {
    // A partial/inaccessible old registration is still shown and preserved, never ignored
    // just because DisplayName is missing. Only positive absence suppresses the row.
    if matches!(registry_exists(key), Ok(false)) {
        return None;
    }
    let version = reg(key, "DisplayVersion")
        .ok()
        .flatten()
        .unwrap_or_else(|| "unknown".into());
    // Never interpret the old command as an executable. The first release used
    // a fixed standard path; later releases stored their chosen directory.
    let path = if key == LEGACY_KEY {
        base().ok().map(|p| p.join("FRACTURE"))
    } else {
        reg(key, "InstallLocation")
            .ok()
            .flatten()
            .map(PathBuf::from)
    };
    let verified = path.as_ref().and_then(|p| {
        if !old_registration_matches(key, &version, p) {
            return None;
        }
        old_files(p, key, &version).ok()
    });
    let (owned, desktop, start) = match verified {
        Some((files, desktop, start)) => (Some(files), desktop, start),
        None => (None, false, false),
    };
    Some(Old {
        key,
        version,
        path,
        owned,
        desktop,
        start,
    })
}
pub fn old_installations() -> Vec<Old> {
    core::PREVIOUS_KEYS
        .into_iter()
        .filter_map(detect_one)
        .collect()
}
pub fn default_destination() -> io::Result<PathBuf> {
    Ok(base()?.join(INSTALL_FOLDER))
}

struct Com;
impl Com {
    fn init() -> io::Result<Self> {
        unsafe {
            CoInitializeEx(None, COINIT_APARTMENTTHREADED)
                .ok()
                .map_err(win_err)?;
        }
        Ok(Self)
    }
}
impl Drop for Com {
    fn drop(&mut self) {
        unsafe {
            CoUninitialize();
        }
    }
}
pub fn pick_folder(hwnd: HWND) -> Option<PathBuf> {
    let _com = Com::init().ok()?;
    unsafe {
        let dialog: IFileDialog =
            CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER).ok()?;
        let flags = dialog.GetOptions().ok()?;
        dialog
            .SetOptions(
                flags | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR,
            )
            .ok()?;
        dialog.Show(ComHwnd(hwnd.cast())).ok()?;
        let item = dialog.GetResult().ok()?;
        let path = item.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
        let value = path.to_string().ok();
        ComFree(Some(path.0.cast()));
        let root = PathBuf::from(value?);
        Some(root.join(INSTALL_FOLDER))
    }
}
pub fn check_destination(path: &Path) -> io::Result<()> {
    if def_registration()? {
        return Err(err(
            "Managed FRACTURE Desktop is already registered; remove it through Windows Apps first",
        ));
    }
    if pending_journal()?.is_some() {
        return Err(err(
            "An interrupted transaction journal requires manual review",
        ));
    }
    current_destination(path)
}
fn link_targets(path: &Path, exe: &Path) -> bool {
    if core::safe_regular(path).is_err() {
        return false;
    }
    unsafe {
        let f = || -> windows::core::Result<bool> {
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
            let persist: IPersistFile = link.cast()?;
            persist.Load(PCWSTR(wide(path).as_ptr()), STGM_READ)?;
            let mut b = [0u16; 32768];
            let mut args = [0u16; 512];
            link.GetPath(&mut b, null_mut(), SLGP_RAWPATH.0 as u32)?;
            link.GetArguments(&mut args)?;
            Ok(args[0] == 0 && eq(Path::new(&os_wide(&b)), exe))
        };
        f().unwrap_or(false)
    }
}
fn require_missing_link(path: &Path) -> io::Result<()> {
    if core::path_absent(path)? {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "A shortcut with this name already exists",
        ))
    }
}
fn create_shortcut(folder: &Path, exe: &Path) -> io::Result<PathBuf> {
    let _pins = pin_tree(folder, true, false)?;
    let dest = folder.join(SHORTCUT);
    require_missing_link(&dest)?;
    let stage = tempfile::Builder::new()
        .prefix(".fracture-v0625-link-")
        .tempdir_in(folder)?
        .keep();
    let linkpath = stage.join("new.lnk");
    unsafe {
        let link: IShellLinkW =
            CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).map_err(win_err)?;
        link.SetPath(PCWSTR(wide(exe).as_ptr())).map_err(win_err)?;
        link.SetWorkingDirectory(PCWSTR(
            wide(exe.parent().ok_or_else(|| err("Invalid app path"))?).as_ptr(),
        ))
        .map_err(win_err)?;
        link.SetDescription(PCWSTR(wide("FRACTURE — Local security analysis").as_ptr()))
            .map_err(win_err)?;
        let persist: IPersistFile = link.cast().map_err(win_err)?;
        persist
            .Save(PCWSTR(wide(&linkpath).as_ptr()), BOOL(1))
            .map_err(win_err)?;
    }
    if !link_targets(&linkpath, exe) {
        return Err(err("Shortcut verification failed"));
    }
    require_missing_link(&dest)?;
    core::rename_no_replace(&linkpath, &dest)?;
    let _ = fs::remove_dir(&stage);
    Ok(dest)
}
fn remove_matching_link(folder: &Path, name: &str, exe: &Path) -> io::Result<()> {
    let _pins = pin_tree(folder, true, false)?;
    let p = folder.join(name);
    if core::path_absent(&p)? {
        return Ok(());
    }
    if !link_targets(&p, exe) {
        return Err(err("A shortcut was not verified and remains untouched"));
    }
    fs::remove_file(p)
}
fn remove_old(old: &Old) -> io::Result<()> {
    // Explicitly selected only; trusted known release bytes and registration are
    // verified again before any mutation. Never invoke old Uninstall.exe.
    if !old.removable() {
        return Err(err("This previous release is preserved"));
    }
    let actual = detect_one(old.key).ok_or_else(|| err("Previous registration changed"))?;
    let path = actual
        .path
        .as_ref()
        .ok_or_else(|| err("Previous path unknown"))?;
    let files = actual
        .owned
        .as_ref()
        .ok_or_else(|| err("Previous files cannot be verified"))?;
    if old.path.as_ref() != Some(path)
        || actual.version != old.version
        || old.owned.as_ref() != Some(files)
        || actual.desktop != old.desktop
        || actual.start != old.start
    {
        return Err(err("Previous version changed since selection"));
    }
    let parent = path
        .parent()
        .ok_or_else(|| err("Unknown old installation parent"))?;
    let _parent_pins = pin_tree(parent, true, false)?;
    let _old_pins = pin_tree(path, true, false)?;
    if !old_registration_matches(old.key, &actual.version, path) {
        return Err(err("Previous registration changed before cleanup"));
    }
    let mut removal = Removal::begin(path, files)?;
    if !old_registration_matches(old.key, &actual.version, path) {
        removal.restore()?;
        return Err(err("Previous registration changed while staging"));
    }
    if let Err(e) = delete_key(old.key) {
        removal.restore()?;
        return Err(e);
    }
    let name = core::prior_shortcut_name(old.key, &old.version)
        .ok_or_else(|| err("Previous shortcut identity unknown"))?;
    let mut retained = false;
    for (wanted, k) in [
        (actual.desktop, &FOLDERID_Desktop),
        (actual.start, &FOLDERID_Programs),
    ] {
        if !wanted {
            continue;
        }
        if let Ok(folder) = known(k) {
            retained |= remove_matching_link(&folder, &name, &path.join("FRACTURE.exe")).is_err();
        } else {
            retained = true;
        }
    }
    removal.finish()?;
    if retained {
        return Err(err(
            "Previous program files removed; shortcut retained for review",
        ));
    }
    Ok(())
}

fn journal_path() -> io::Result<PathBuf> {
    Ok(known(&FOLDERID_LocalAppData)?.join(RECOVERY_LOG))
}
pub fn pending_journal() -> io::Result<Option<PathBuf>> {
    let path = journal_path()?;
    let _pins = pin_tree(
        path.parent()
            .ok_or_else(|| err("Invalid journal location"))?,
        true,
        false,
    )?;
    match fs::symlink_metadata(&path) {
        Ok(_) => Ok(Some(path)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
struct Journal {
    path: PathBuf,
    file: Option<fs::File>,
    written: Vec<u8>,
    _pins: Pins,
}
impl Journal {
    fn new(operation: &str, target: &Path, details: serde_json::Value) -> io::Result<Self> {
        let path = journal_path()?;
        let parent = path
            .parent()
            .ok_or_else(|| err("Journal parent unavailable"))?;
        let pins = pin_tree(parent, true, false)?;
        let mut flags = fs::OpenOptions::new();
        flags.create_new(true).write(true);
        use std::os::windows::fs::OpenOptionsExt;
        flags.share_mode(FILE_SHARE_READ);
        let file = flags.open(&path)?;
        let mut journal = Self {
            path,
            file: Some(file),
            written: Vec::new(),
            _pins: pins,
        };
        journal.record(serde_json::json!({"operation":operation,"version":VERSION,"target":target,"details":details,"phase":"created"}))?;
        Ok(journal)
    }
    fn record(&mut self, v: serde_json::Value) -> io::Result<()> {
        let mut b = serde_json::to_vec(&v).map_err(io::Error::other)?;
        b.push(b'\n');
        let f = self
            .file
            .as_mut()
            .ok_or_else(|| err("Transaction journal closed"))?;
        f.write_all(&b)?;
        f.sync_all()?;
        self.written.extend_from_slice(&b);
        Ok(())
    }
    fn step(&mut self, name: &str) -> io::Result<()> {
        self.record(serde_json::json!({"phase":name}))
    }
    fn finish(mut self) -> io::Result<()> {
        self.step("complete")?;
        drop(self.file.take());
        if core::read_bounded(&self.path)? != self.written {
            return Err(err("Recovery journal changed; retained for manual review"));
        }
        fs::remove_file(&self.path)
    }
}
#[derive(Clone, Debug)]
pub struct InstallOptions {
    pub target: PathBuf,
    pub lang: Lang,
    pub desktop: bool,
    pub start: bool,
    pub remove: Vec<Old>,
}
#[derive(Clone, Debug)]
pub struct Outcome {
    pub target: PathBuf,
    pub old_removed: u32,
    pub old_left: u32,
    pub log: Option<PathBuf>,
}
fn write_log(lines: &[String]) -> Option<PathBuf> {
    let folder = known(&FOLDERID_LocalAppData).ok()?;
    let _pins = pin_tree(&folder, true, false).ok()?;
    let mut log = tempfile::Builder::new()
        .prefix("FRACTURE-managed-v1-setup-")
        .suffix(".log")
        .tempfile_in(folder)
        .ok()?;
    for l in lines {
        writeln!(log, "{l}").ok()?;
    }
    log.as_file().sync_all().ok()?;
    log.keep().ok().map(|(_, p)| p)
}
pub fn install(
    o: InstallOptions,
    mut progress: impl FnMut(u8, &'static str),
) -> io::Result<Outcome> {
    // Integrity is checked before directory creation, log creation, or other writes.
    verify_payload()?;
    let _managed_operation = managed_operation_lock()?;
    progress(12, "verified");
    if def_registration()? {
        return Err(err(
            "Managed FRACTURE Desktop is already registered. Uninstall it through Windows Apps first.",
        ));
    }
    current_destination(&o.target)?;
    let me = std::env::current_exe()?;
    let _source_pins = pin_tree(
        me.parent()
            .ok_or_else(|| err("Setup must be a local executable"))?,
        false,
        false,
    )?;
    let uninstaller = core::read_bounded(&me)?;
    let parent = ensure_parent(&o.target)?;
    let _parent_pins = pin_tree(&parent, true, false)?;
    let _com = Com::init()?;
    // Shortcuts must not overwrite any existing entry. Check before creating app files.
    let desktop = if o.desktop {
        Some(known(&FOLDERID_Desktop)?)
    } else {
        None
    };
    let start = if o.start {
        Some(known(&FOLDERID_Programs)?)
    } else {
        None
    };
    let mut _link_pins = Vec::new();
    for folder in desktop.iter().chain(start.iter()) {
        _link_pins.push(pin_tree(folder, true, false)?);
        require_missing_link(&folder.join(SHORTCUT))?;
    }
    progress(28, "staging");
    let language = o.lang.code().as_bytes();
    let marker = core::managed_marker(APP_SHA, APP.len() as u64)?;
    let payloads = [
        ("FRACTURE.exe", APP),
        ("Uninstall.exe", uninstaller.as_slice()),
        ("README.md", README),
        ("LICENSE", LICENSE),
        ("installed-language.txt", language),
        ("ClamAV-Download.ps1", CLAMAV_HELPER),
        ("CLAMAV-SETUP.md", CLAMAV_GUIDE),
        ("managed-install-v1.json", marker.as_slice()),
    ];
    let manifest = Manifest {
        product: "FRACTURE".into(),
        version: core::MANAGED_INITIAL_VERSION.into(),
        lang: o.lang.code().into(),
        desktop: o.desktop,
        start: o.start,
        files: payloads.iter().map(|(n, b)| Owned::of(n, b)).collect(),
    };
    let json = serde_json::to_vec_pretty(&manifest).map_err(io::Error::other)?;
    let mut files = payloads
        .iter()
        .map(|(n, b)| (*n, *b, core::digest(b)))
        .collect::<Vec<_>>();
    files.push(("installation.json", &json, core::digest(&json)));
    let borrowed = files
        .iter()
        .map(|(n, b, h)| (*n, *b, h.as_str()))
        .collect::<Vec<_>>();
    let mut journal = Journal::new(
        "install",
        &o.target,
        serde_json::json!({"expected":files.iter().map(|(n,_,h)|serde_json::json!({"name":n,"sha256":h})).collect::<Vec<_>>(),
        "requested_removals":o.remove.iter().map(|old|serde_json::json!({"version":old.version,"path":old.path})).collect::<Vec<_>>()}),
    )?;
    journal.step("publish-application")?;
    let installed = core::commit_files(&o.target, &borrowed)?;
    journal.step("files-committed")?;
    let _product_pins = pin_tree(&o.target, true, false)?;
    progress(60, "committed");
    let exe = o.target.join("FRACTURE.exe");
    let mut links = Vec::new();
    let created = (|| -> io::Result<()> {
        for folder in desktop.iter().chain(start.iter()) {
            links.push(create_shortcut(folder, &exe)?);
        }
        register(
            &o.target,
            files.iter().map(|(_, data, _)| data.len() as u64).sum(),
        )
    })();
    if let Err(e) = created {
        let mut leftovers = false;
        for p in links {
            if !link_targets(&p, &exe) || fs::remove_file(p).is_err() {
                leftovers = true;
            }
        }
        return match Removal::begin(&o.target, &installed).and_then(Removal::finish) {
            Ok(()) if !leftovers && matches!(def_registration(), Ok(false)) => {
                journal.finish()?;
                Err(e)
            }
            Ok(()) => Err(io::Error::other(format!(
                "Install failed; shortcuts or registration require review; recovery journal retained at {}: {e}",
                journal.path.display()
            ))),
            Err(r) => Err(io::Error::other(format!(
                "Install failed; rollback retained files: {e}; {r}"
            ))),
        };
    }
    journal.step("application-registered")?;
    progress(80, "registered");
    let mut removed = 0;
    let mut left = 0;
    let mut log = vec![
        format!("FRACTURE Setup {VERSION}"),
        "Bundle digest and installed files verified".into(),
        "New application committed and registered".into(),
    ];
    for old in &o.remove {
        journal.record(
            serde_json::json!({"phase":"old-removal","path":old.path,"version":old.version}),
        )?;
        match remove_old(old) {
            Ok(()) => {
                removed += 1;
                log.push(format!("Verified previous version {} removed", old.version));
            }
            Err(e) => {
                left += 1;
                log.push(format!("Previous release left for manual review: {e}"));
            }
        }
    }
    if left == 0 {
        journal.finish()?;
    } else {
        log.push(format!(
            "Recovery journal retained at {}",
            journal.path.display()
        ));
    }
    let log = write_log(&log);
    progress(100, "complete");
    Ok(Outcome {
        target: o.target,
        old_removed: removed,
        old_left: left,
        log,
    })
}

pub fn validate_uninstall(path: &Path) -> io::Result<(Manifest, Vec<Owned>)> {
    if !path.to_str().is_some_and(core::valid_install_destination) {
        return Err(err("Not a dedicated FRACTURE-managed-v1 folder"));
    }
    local_tree(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| err("Invalid installation directory"))?;
    let _parent_pins = pin_tree(parent, true, false)?;
    let _own_pins = pin_tree(path, true, false)?;
    core::managed_stage_clear(path)?;
    if !canonical_local(path)?
        .to_str()
        .is_some_and(core::valid_install_destination)
    {
        return Err(err("Unsupported canonical installation path"));
    }
    // current_exe may use canonical casing while the folder picker stored an
    // equivalent spelling. Resolve and pin both, then compare the exact canonical
    // paths. Never authorize a separate case-sensitive path based on case folding.
    let registered = reg(THIS_KEY, "InstallLocation")?
        .ok_or_else(|| err("Registered installation path is missing"))?;
    let registered_path = Path::new(&registered);
    let command = core::uninstall_command(&registered)
        .ok_or_else(|| err("Registered uninstall path is unsupported"))?;
    let _registered_pins = pin_tree(registered_path, true, false)?;
    if canonical_local(registered_path)? != canonical_local(path)?
        || !expect_reg(THIS_KEY, "DisplayName", DISPLAY_NAME)
        || !expect_reg(THIS_KEY, "Publisher", "Odium")
        || !expect_reg(THIS_KEY, "UninstallString", &command)
    {
        return Err(err(
            "Not a registered managed FRACTURE Desktop installation",
        ));
    }
    let json = core::read_bounded(&path.join("installation.json"))?;
    let manifest: Manifest = serde_json::from_slice(&json).map_err(io::Error::other)?;
    if !core::expected_manifest_shape(&manifest) {
        return Err(err("Invalid installation manifest"));
    }
    let self_hash = core::digest(&core::read_bounded(&std::env::current_exe()?)?);
    let initial_marker = core::managed_marker(APP_SHA,APP.len() as u64)?;
    // Constant hashes require the original app, docs/license, selected language, and
    // the same setup executable as the registered uninstaller. No arbitrary names.
    for (name, expected) in [
        ("FRACTURE.exe", APP_SHA.to_string()),
        (crate::signed_update::MARKER, core::digest(&initial_marker)),
        ("README.md", core::digest(README)),
        ("LICENSE", core::digest(LICENSE)),
        ("Uninstall.exe", self_hash),
        ("ClamAV-Download.ps1", core::digest(CLAMAV_HELPER)),
        ("CLAMAV-SETUP.md", core::digest(CLAMAV_GUIDE)),
        (
            "installed-language.txt",
            core::digest(manifest.lang.as_bytes()),
        ),
    ] {
        if !manifest
            .files
            .iter()
            .any(|f| f.name == name && f.sha256 == expected)
        {
            return Err(err("Installed files differ from this release"));
        }
    }
    // The original receipt and all non-app files remain exact. Only a signed
    // current envelope authorizes a replacement app hash; a mismatched registry
    // version, absent or malformed envelope, or pending update leaves all files.
    let display_version=reg(THIS_KEY,"DisplayVersion")?.ok_or_else(||err("Managed display version unavailable"))?;
    let app=core::read_bounded(&path.join("FRACTURE.exe"))?;
    let envelope_path=path.join(core::CURRENT_ENVELOPE);
    let envelope=if core::path_absent(&envelope_path)? {
        None
    } else {
        let m=core::safe_regular(&envelope_path)?;
        if m.len()> (crate::signed_update::MAX_MANIFEST+68) as u64 {
            return Err(err("Managed current record exceeds limit; retained"));
        }
        Some(core::read_bounded(&envelope_path)?)
    };
    let authority=core::managed_current_authority(APP_SHA,APP.len() as u64,&app,envelope.as_deref(),&display_version)?;
    let mut files = manifest.files.iter().filter(|f| f.name!="FRACTURE.exe").cloned().collect::<Vec<_>>();
    files.extend(authority);
    files.push(Owned::of("installation.json", &json));
    core::verify_set(path, &files)?;
    Ok((manifest, files))
}
pub fn uninstall_current(path: &Path) -> io::Result<()> {
    verify_payload()?;
    let _managed_operation = managed_operation_lock()?;
    let exe = std::env::current_exe()?;
    if !eq(&exe, &path.join("Uninstall.exe")) {
        return Err(err("Run the installed FRACTURE uninstaller"));
    }
    let (m, mut files) = validate_uninstall(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| err("Unknown installation parent"))?;
    let _parent_pins = pin_tree(parent, true, false)?;
    let _own_pins = pin_tree(path, true, false)?;
    let _com = Com::init()?;
    // The executing, already-verified uninstaller remains inert on disk. No
    // copied helper process, shell, background execution, or reboot operation.
    files.retain(|f| f.name != "Uninstall.exe");
    let mut journal = Journal::new("uninstall", path, serde_json::json!({"files":files}))?;
    journal.step("stage-owned-removal")?;
    let mut removal = Removal::begin(path, &files)?;
    if let Err(e) = delete_key(THIS_KEY) {
        removal.restore()?;
        journal.finish()?;
        return Err(e);
    }
    let mut leftover = false;
    if m.desktop {
        if let Ok(folder) = known(&FOLDERID_Desktop) {
            leftover |=
                remove_matching_link(&folder, SHORTCUT, &path.join("FRACTURE.exe")).is_err();
        } else {
            leftover = true;
        }
    }
    if m.start {
        if let Ok(folder) = known(&FOLDERID_Programs) {
            leftover |=
                remove_matching_link(&folder, SHORTCUT, &path.join("FRACTURE.exe")).is_err();
        } else {
            leftover = true;
        }
    }
    removal.finish()?;
    if leftover {
        return Err(err(
            "Program removed, but one or more shortcuts were retained for manual review",
        ));
    }
    journal.finish()?;
    Ok(())
}
