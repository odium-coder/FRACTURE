use odium_fileguard::{
    analysis::{self, Report},
    av::{self, Exit as AvCode},
    locale::{Clam, Defender, DrWeb, Eset, Lang},
    paths,
};
use std::{
    ffi::OsStr,
    fs,
    io::{self, Read, Seek, SeekFrom, Write},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    ptr::null_mut,
    time::{Duration, Instant},
};
use windows_sys::{
    Win32::{
        Foundation::{ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION, HWND},
        Storage::FileSystem::{
            GetFileVersionInfoSizeW, GetFileVersionInfoW, VS_FIXEDFILEINFO, VerQueryValueW,
        },
        System::{
            Com::CoTaskMemFree,
            LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories},
            Threading::CREATE_NO_WINDOW,
        },
        UI::Shell::{
            FOLDERID_LocalAppData, FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_System,
            FOLDERID_Windows, SHGetKnownFolderPath,
        },
    },
    core::GUID,
};

pub fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}
pub fn from_wide(buf: &[u16]) -> std::ffi::OsString {
    std::ffi::OsString::from_wide(&buf[..buf.iter().position(|&u| u == 0).unwrap_or(buf.len())])
}
pub fn harden_dll_loading() -> io::Result<()> {
    // No user-selected directories in the DLL search path. Do not continue
    // into the GUI/CLI if Windows cannot apply the restricted search policy.
    if unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
pub(crate) fn known(id: &GUID) -> io::Result<PathBuf> {
    let mut p = null_mut();
    let hr = unsafe { SHGetKnownFolderPath(id, 0, null_mut(), &mut p) };
    if hr < 0 || p.is_null() {
        return Err(io::Error::other("Windows folder unavailable"));
    }
    let mut n = 0;
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    let v = PathBuf::from(std::ffi::OsString::from_wide(unsafe {
        std::slice::from_raw_parts(p, n)
    }));
    unsafe {
        CoTaskMemFree(p.cast());
    }
    Ok(v)
}
fn home_dir() -> io::Result<PathBuf> {
    Ok(known(&FOLDERID_LocalAppData)?.join("OdiumFileGuard-desktop-preview-1"))
}
fn read_language_file(path: &Path) -> Option<Lang> {
    let file = paths::open_local_file(path).ok()?;
    let mut text = String::new();
    file.take(9).read_to_string(&mut text).ok()?;
    (text.len() <= 8).then_some(())?;
    Lang::parse(&text)
}

pub fn read_language() -> Option<Lang> {
    if let Ok(home) = home_dir() {
        if let Some(l) = read_language_file(&home.join("language.txt")) {
            return Some(l);
        }
    }
    // The marker alongside this exact executable is independent of other previews.
    read_language_file(
        &std::env::current_exe()
            .ok()?
            .parent()?
            .join("installed-language.txt"),
    )
}

pub(crate) fn guarded_home() -> io::Result<(PathBuf, paths::DirectoryGuard)> {
    let home = home_dir()?;
    let base = home
        .parent()
        .ok_or_else(|| io::Error::other("Settings folder unavailable"))?;
    let _base = paths::guard_directory(base)?;
    match fs::create_dir(&home) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e),
    }
    let guard = paths::guard_directory(&home)?;
    Ok((home, guard))
}

pub fn save_language(l: Lang) -> io::Result<()> {
    let (home, _guard) = guarded_home()?;
    let mut out = tempfile::NamedTempFile::new_in(&home)?;
    out.write_all(l.code().as_bytes())?;
    out.as_file().sync_all()?;
    out.persist(home.join("language.txt"))
        .map_err(|e| e.error)?;
    Ok(())
}

const AUTO_CONSENT_FILE: &str = "auto-antivirus-consent-v1.txt";

fn read_consent(file: &mut fs::File) -> io::Result<bool> {
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    (&mut *file).take(64).read_to_end(&mut bytes)?;
    av::parse_auto_consent(&bytes)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Invalid automatic scan consent"))
}

/// A second FRACTURE window may briefly hold the exact settings file.
/// Retry only documented transient sharing/lock conflicts, for at most 90 ms
/// of deliberate sleep. Other failures are returned unchanged and fail closed.
fn open_consent_with_retry(path: &Path, create: bool) -> io::Result<fs::File> {
    for attempt in 0..4 {
        match paths::open_auto_consent_file(path, create) {
            Err(e)
                if attempt < 3
                    && e.raw_os_error().is_some_and(|c| {
                        c == ERROR_SHARING_VIOLATION as i32 || c == ERROR_LOCK_VIOLATION as i32
                    }) =>
            {
                std::thread::sleep(Duration::from_millis(30));
            }
            result => return result,
        }
    }
    Err(io::Error::other("Consent file access not confirmed"))
}

// A separate, exact startup-metadata consent is never inferred from AV or VT.
const UPDATE_CONSENT_FILE:&str="startup-update-consent-v1.txt";
fn read_update_consent(file:&mut fs::File)->io::Result<bool>{
 file.seek(SeekFrom::Start(0))?;let mut b=Vec::new();file.take(64).read_to_end(&mut b)?;
 odium_fileguard::updates::parse_update_consent(&b).ok_or_else(||io::Error::new(io::ErrorKind::InvalidData,"Invalid startup update consent"))
}
pub fn read_update_preference()->io::Result<Option<bool>>{
 let(home,_guard)=guarded_home()?;
 match paths::open_update_consent_file(&home.join(UPDATE_CONSENT_FILE),false){
  Ok(mut f)=>read_update_consent(&mut f).map(Some),
  Err(e)if e.kind()==io::ErrorKind::NotFound=>Ok(None),Err(e)=>Err(e)
 }
}
pub fn save_update_preference(enabled:bool)->io::Result<()>{
 let(home,_guard)=guarded_home()?;let p=home.join(UPDATE_CONSENT_FILE);
 let mut f=match paths::open_update_consent_file(&p,false){
  Ok(mut f)=>{read_update_consent(&mut f)?;f},
  Err(e)if e.kind()==io::ErrorKind::NotFound=>paths::open_update_consent_file(&p,true)?,Err(e)=>return Err(e)
 };
 let result=(||{
  f.set_len(0)?;f.seek(SeekFrom::Start(0))?;
  f.write_all(if enabled{odium_fileguard::updates::UPDATE_CONSENT_ON}else{odium_fileguard::updates::UPDATE_CONSENT_OFF})?;
  f.sync_all()?;if read_update_consent(&mut f)?!=enabled{return Err(io::Error::other("Preference not verified"))}Ok(())
 })();
 if result.is_err(){let _=f.set_len(0);let _=f.sync_all();}
 result
}

/// Enabled only for the exact affirmative record in a verified private local
/// settings path. An inaccessible, invalid, missing, or non-writable marker
/// cannot silently enable an automatic scanner.
pub fn read_auto_antivirus() -> io::Result<bool> {
    let (home, _guard) = guarded_home()?;
    match open_consent_with_retry(&home.join(AUTO_CONSENT_FILE), false) {
        Ok(mut file) => read_consent(&mut file),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Write only the exact owned consent record. Truncate first, so interrupted
/// replacement is invalid/off, and verify the persisted record by rereading.
/// On error after ownership is established, best-effort invalidate the record;
/// the caller must disable auto mode for the session even on a save failure.
pub fn save_auto_antivirus(enabled: bool) -> io::Result<()> {
    let (home, _guard) = guarded_home()?;
    let path = home.join(AUTO_CONSENT_FILE);
    let mut file = match open_consent_with_retry(&path, false) {
        Ok(mut file) => {
            // Do not overwrite an unknown/invalid object even at the right name.
            read_consent(&mut file)?;
            file
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => open_consent_with_retry(&path, true)?,
        Err(e) => return Err(e),
    };
    let result = (|| {
        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(if enabled {
            av::AUTO_CONSENT_ON
        } else {
            av::AUTO_CONSENT_OFF
        })?;
        file.sync_all()?;
        if read_consent(&mut file)? != enabled {
            return Err(io::Error::other(
                "Automatic scan consent could not be verified",
            ));
        }
        Ok(())
    })();
    if result.is_err() {
        // Unknown/partial state is always disabled on startup. A write denial
        // before invalidation can leave the previous persisted consent; the UI
        // explicitly reports this and disables the current session.
        let _ = file.set_len(0);
        let _ = file.sync_all();
    }
    result
}

fn staging_root() -> io::Result<(tempfile::TempDir, paths::DirectoryGuard)> {
    let (home, guard) = guarded_home()?;
    let session = tempfile::Builder::new().prefix("scan-").tempdir_in(home)?;
    Ok((session, guard))
}

fn wait_limited(mut child: Child, max: Duration) -> AvCode {
    let deadline = Instant::now() + max;
    let reason = loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.code().map(AvCode::Code).unwrap_or(AvCode::Error),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(100)),
            Ok(None) => break AvCode::Timeout,
            Err(_) => break AvCode::Error,
        }
    };
    // Never use an unbounded wait after asking a vendor scanner to stop.
    // Child shutdown does not attest to termination of separate vendor services.
    let _ = child.kill();
    let grace = Instant::now() + Duration::from_secs(3);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return reason,
            Ok(None) if Instant::now() < grace => std::thread::sleep(Duration::from_millis(100)),
            _ => return AvCode::Error,
        }
    }
}
fn protected_regular(p: &Path) -> bool {
    // Validate the actual local path and every ancestor before reading metadata.
    paths::open_local_file(p).is_ok_and(|file| av::scanner_executable_header(file).unwrap_or(false))
}
/// Verify Authenticode using Windows' local trust policy, no UI or network
/// retrieval, with a conservative exact signer organization allowlist.
/// This is not an up-to-date revocation check, certificate pin or attestation
/// of the scanner's dependencies. Any uncertainty blocks the scanner launch.
pub(crate) fn publisher_trusted(path: &Path, file: &fs::File, expected: av::Publisher) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::{
        Foundation::{HANDLE, INVALID_HANDLE_VALUE},
        Security::{
            Cryptography::{CERT_NAME_ATTR_TYPE, CertGetNameStringW, szOID_ORGANIZATION_NAME},
            WinTrust::*,
        },
        System::LibraryLoader::{GetModuleHandleW, GetProcAddress},
    };
    let name = wide(path);
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: name.as_ptr(),
        hFile: file.as_raw_handle() as HANDLE,
        pgKnownSubject: null_mut(),
    };
    let mut data: WINTRUST_DATA = unsafe { std::mem::zeroed() };
    data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.Anonymous.pFile = &mut info;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags =
        WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE | WTD_DISABLE_MD2_MD4;
    data.dwUIContext = WTD_UICONTEXT_EXECUTE;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let result = unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast(),
        )
    };
    // The signer accessor functions are dynamically resolved exactly as the
    // Microsoft API documents. WinVerifyTrust loaded the system Wintrust DLL.
    let matched = if result == 0 && !data.hWVTStateData.is_null() {
        (|| -> Option<bool> {
            type DataFn = unsafe extern "system" fn(HANDLE) -> *mut CRYPT_PROVIDER_DATA;
            type SignerFn = unsafe extern "system" fn(
                *mut CRYPT_PROVIDER_DATA,
                u32,
                i32,
                u32,
            ) -> *mut CRYPT_PROVIDER_SGNR;
            let module = unsafe { GetModuleHandleW(wide("wintrust.dll").as_ptr()) };
            if module.is_null() {
                return None;
            }
            let data_fn: DataFn = unsafe {
                std::mem::transmute(GetProcAddress(
                    module,
                    b"WTHelperProvDataFromStateData\0".as_ptr(),
                )?)
            };
            let signer_fn: SignerFn = unsafe {
                std::mem::transmute(GetProcAddress(
                    module,
                    b"WTHelperGetProvSignerFromChain\0".as_ptr(),
                )?)
            };
            let provider = unsafe { data_fn(data.hWVTStateData) };
            if provider.is_null() {
                return None;
            }
            // Use the primary verified signer, never an unrelated certificate
            // or timestamp countersigner in the trust chain.
            let signer = unsafe { signer_fn(provider, 0, 0, 0).as_ref()? };
            if signer.dwError != 0 || signer.csCertChain == 0 || signer.pasCertChain.is_null() {
                return None;
            }
            let leaf = unsafe { signer.pasCertChain.as_ref()? };
            if leaf.pCert.is_null()
                || leaf.dwError != 0
                || leaf.fTestCert != 0
                || leaf.fSelfSigned != 0
            {
                return None;
            }
            let mut organization = [0u16; 256];
            let n = unsafe {
                CertGetNameStringW(
                    leaf.pCert,
                    CERT_NAME_ATTR_TYPE,
                    0,
                    szOID_ORGANIZATION_NAME.cast(),
                    organization.as_mut_ptr(),
                    organization.len() as u32,
                )
            } as usize;
            if n <= 1 || n >= organization.len() || organization[n - 1] != 0 {
                return None;
            }
            let organization = String::from_utf16(&organization[..n - 1]).ok()?;
            Some(av::expected_publisher(expected, &organization))
        })()
        .unwrap_or(false)
    } else {
        false
    };
    // Close state for every verification call, including failures.
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    let closed = unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast(),
        )
    } == 0;
    matched && closed
}

/// Read only the version resource of a fixed installed path while its
/// ordinary file and ancestors are pinned. A v12 resource is required because
/// older console scanner versions do not share the same remediation semantics.
/// This is not Authenticode verification or a guarantee of vendor trust.
fn is_drweb_v12(exe: &Path) -> bool {
    let Some(parent) = exe.parent() else {
        return false;
    };
    let Ok(_dir) = paths::guard_directory(parent) else {
        return false;
    };
    let Ok(file) = paths::open_local_file(exe) else {
        return false;
    };
    if !av::scanner_executable_header(&file).unwrap_or(false) {
        return false;
    }
    let path = wide(exe);
    let mut discarded = 0;
    let bytes = unsafe { GetFileVersionInfoSizeW(path.as_ptr(), &mut discarded) };
    if bytes == 0 || bytes > 1024 * 1024 {
        return false;
    }
    let mut data = vec![0u32; (bytes as usize).div_ceil(4)];
    if unsafe { GetFileVersionInfoW(path.as_ptr(), 0, bytes, data.as_mut_ptr().cast()) } == 0 {
        return false;
    }
    let mut value = std::ptr::null_mut();
    let mut length = 0;
    if unsafe {
        VerQueryValueW(
            data.as_ptr().cast(),
            wide("\\").as_ptr(),
            &mut value,
            &mut length,
        )
    } == 0
        || value.is_null()
        || (length as usize) < std::mem::size_of::<VS_FIXEDFILEINFO>()
    {
        return false;
    }
    // Version.dll returns a pointer into the passed buffer; independently bound
    // the returned range before reading the fixed-size structure.
    let base = data.as_ptr() as usize;
    let addr = value as usize;
    let Some(end) = addr.checked_add(std::mem::size_of::<VS_FIXEDFILEINFO>()) else {
        return false;
    };
    if addr < base || end > base + bytes as usize {
        return false;
    }
    let info = unsafe { std::ptr::read_unaligned(value.cast::<VS_FIXEDFILEINFO>()) };
    av::drweb_v12_version(
        info.dwSignature,
        info.dwProductVersionMS,
        info.dwFileVersionMS,
    )
}
fn discover_av() -> (
    Option<PathBuf>,
    Option<PathBuf>,
    Option<PathBuf>,
    Option<PathBuf>,
) {
    let pf = known(&FOLDERID_ProgramFiles).ok();
    let mut defender = known(&FOLDERID_ProgramData).ok().and_then(|base| {
        let p = base.join(r"Microsoft\Windows Defender\Platform");
        let _platform_dir = paths::guard_directory(&p).ok()?;
        let dirs = fs::read_dir(p).ok()?;
        dirs.filter_map(Result::ok)
            .take(200)
            .filter(|e| e.file_type().is_ok_and(|f| f.is_dir()))
            .filter_map(|e| {
                let name = e.file_name();
                let name = name.to_str()?;
                if name.is_empty()
                    || name.len() > 50
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_digit() || b == b'.' || b == b'-')
                {
                    return None;
                }
                let version = name
                    .split(['.', '-'])
                    .map(str::parse::<u64>)
                    .collect::<Result<Vec<_>, _>>()
                    .ok()?;
                let p = e.path().join("MpCmdRun.exe");
                protected_regular(&p).then_some((version, p))
            })
            .max_by(|(a, _), (b, _)| a.cmp(b))
            .map(|(_, p)| p)
    });
    if defender.is_none() {
        defender = pf
            .as_ref()
            .map(|p| p.join(r"Windows Defender\MpCmdRun.exe"))
            .filter(|p| protected_regular(p));
    }
    let clam = pf
        .as_ref()
        .map(|p| p.join(r"ClamAV\clamscan.exe"))
        .filter(|p| protected_regular(p));
    // Vendor-documented ecls.exe support for separately installed products.
    // Never search PATH, arbitrary registry commands, downloads, or input directories.
    let eset = pf.as_ref().and_then(|root| {
        [
            "ESET Security",
            "ESET Endpoint Security",
            "ESET Endpoint Antivirus",
            "ESET NOD32 Antivirus",
            "ESET Smart Security",
        ]
        .iter()
        .map(|product| root.join("ESET").join(product).join("ecls.exe"))
        .find(|p| protected_regular(p))
    });
    let drweb = pf
        .as_ref()
        .map(|root| root.join(r"DrWeb\dwscancl.exe"))
        .filter(|p| is_drweb_v12(p));
    (defender, clam, eset, drweb)
}
/// Best-effort read-only discovery of candidate command-line engine files,
/// in the same fixed local directories as the actual scan. It does NOT launch
/// a program or inspect the service, license, signatures or health. False
/// means not found/accessible or failed this header/version check, not uninstalled.
pub fn engine_readiness() -> [bool; 4] {
    let (defender, clam, eset, drweb) = discover_av();
    [
        defender.is_some(),
        clam.is_some(),
        eset.is_some(),
        drweb.is_some(),
    ]
}

/// Read-only trust diagnostics, same pinned-file and trust policy as the
/// launch gate. None means no candidate path passed discovery; false means
/// a candidate was found, but trust was not confirmed. No scanner is run.
pub fn engine_trust_readiness() -> [Option<bool>; 4] {
    let (d, c, e, w) = discover_av();
    let inspect = |candidate: Option<PathBuf>, publisher: av::Publisher| {
        candidate.map(|path| {
            let Some(parent) = path.parent() else {
                return false;
            };
            let Ok(_parent) = paths::guard_directory(parent) else {
                return false;
            };
            let Ok(file) = paths::open_local_file(&path) else {
                return false;
            };
            av::scanner_executable_header(&file).unwrap_or(false)
                && publisher_trusted(&path, &file, publisher)
                && (publisher != av::Publisher::DoctorWeb || is_drweb_v12(&path))
        })
    };
    [
        inspect(d, av::Publisher::Microsoft),
        inspect(c, av::Publisher::CiscoClam),
        inspect(e, av::Publisher::Eset),
        inspect(w, av::Publisher::DoctorWeb),
    ]
}

pub fn scan_av(
    source: &Path,
    r: &Report,
    mut progress: impl FnMut(av::Progress),
) -> (Defender, Clam, Eset, DrWeb, [Option<i32>; 4]) {
    progress(av::Progress::Discovering);
    let (defender, clam, eset, drweb) = discover_av();
    let scan = |exe: &Path, args: &[&str], publisher: av::Publisher| {
        let Some(exe_parent) = exe.parent() else {
            return (AvCode::TrustUnconfirmed, None);
        };
        let Ok(_engine_parent) = paths::guard_directory(exe_parent) else {
            return (AvCode::TrustUnconfirmed, None);
        };
        let Ok(engine_exe) = paths::open_local_file(exe) else {
            return (AvCode::TrustUnconfirmed, None);
        };
        if !av::scanner_executable_header(&engine_exe).unwrap_or(false)
            || !publisher_trusted(exe, &engine_exe, publisher)
        {
            return (AvCode::TrustUnconfirmed, None);
        }
        if publisher == av::Publisher::DoctorWeb && !is_drweb_v12(exe) {
            return (AvCode::TrustUnconfirmed, None);
        }
        let (st, _home) = match staging_root() {
            Ok(d) => d,
            Err(_) => return (AvCode::Error, None),
        };
        let mut raw_exit = None;
        let result = (|| {
            let sample = st.path().join("scan-input.bin");
            if analysis::copy_checked(source, &sample, r, false).is_err() {
                return AvCode::Error;
            }
            // Keep both parents and opened regular files pinned while passing the
            // captured temporary path to an installed, fixed-location scanner.
            let Ok(_staging_parent) = paths::guard_directory(st.path()) else {
                return AvCode::Error;
            };
            let Ok(scan_copy) = paths::open_local_file(&sample) else {
                return AvCode::Error;
            };
            if !av::matches_capture(&scan_copy, r.size, &r.sha256).unwrap_or(false) {
                return AvCode::Error;
            }
            // The verified scanner file and its parent remain pinned until this closure returns.
            let (Ok(system), Ok(windows)) = (known(&FOLDERID_System), known(&FOLDERID_Windows))
            else {
                return AvCode::Error;
            };
            let Ok(_system_guard) = paths::guard_directory(&system) else {
                return AvCode::Error;
            };
            let Ok(_windows_guard) = paths::guard_directory(&windows) else {
                return AvCode::Error;
            };
            let Ok(clean_path) =
                std::env::join_paths([exe_parent, system.as_path(), windows.as_path()])
            else {
                return AvCode::Error;
            };
            let mut cmd = Command::new(exe);
            // Don't inherit directories from an arbitrary user PATH into the scanner.
            // This reduces accidental dependency resolution outside trusted folders,
            // but doesn't attest the vendor's internal DLL/config handling.
            cmd.env("PATH", clean_path)
                .args(args)
                .arg(&sample)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW);
            if let Some(dir) = exe.parent() {
                cmd.current_dir(dir);
            }
            let outcome = match cmd.spawn() {
                Ok(c) => wait_limited(c, Duration::from_secs(70)),
                Err(_) => AvCode::Error,
            };
            if let AvCode::Code(code) = outcome {
                raw_exit = Some(code);
            }
            drop(scan_copy);
            outcome
        })();
        // TempDir's Drop cannot report cleanup failure. Close explicitly
        // after all file handles have been dropped; don't claim a completed
        // scan when a temporary sample could not be removed.
        let status = if st.close().is_err() {
            AvCode::CleanupFailed
        } else {
            result
        };
        (status, raw_exit)
    };
    if defender.is_some() {
        progress(av::Progress::CheckingDefender);
    }
    let (d, raw_d) = match defender {
        Some(exe) => {
            let (status, raw) = scan(
                &exe,
                &["-Scan", "-ScanType", "3", "-DisableRemediation", "-File"],
                av::Publisher::Microsoft,
            );
            (av::defender(status), raw)
        }
        None => (Defender::Unavailable, None),
    };
    progress(av::Progress::DefenderDone(d));
    if clam.is_some() {
        progress(av::Progress::CheckingClam);
    }
    let (c, raw_c) = match clam {
        Some(exe) => {
            let (status, raw) = scan(
                &exe,
                &[
                    "--no-summary",
                    "--max-filesize=256M",
                    "--max-scansize=256M",
                    "--max-recursion=12",
                    "--max-files=10000",
                    "--alert-exceeds-max=yes",
                    "--",
                ],
                av::Publisher::CiscoClam,
            );
            (av::clam(status), raw)
        }
        None => (Clam::Unavailable, None),
    };
    // Only the verified temporary copy is passed; explicit no remediation.
    // Official CLI: https://help.eset.com/esu/20/en-US/advanced_cmd.html
    progress(av::Progress::ClamDone(c));
    if eset.is_some() {
        progress(av::Progress::CheckingEset);
    }
    let (e, raw_e) = match eset {
        Some(exe) => {
            let (status, raw) = scan(
                &exe,
                &[
                    "/files",
                    "/no-subdir",
                    "/no-symlink",
                    "/no-boots",
                    "/clean-mode=none",
                    "/no-quarantine",
                    "/log-console",
                    "/max-arch-level=12",
                    "/scan-timeout=60",
                    "/max-arch-size=256",
                ],
                av::Publisher::Eset,
            );
            (av::eset(status), raw)
        }
        None => (Eset::Unavailable, None),
    };
    progress(av::Progress::EsetDone(e));
    if drweb.is_some() {
        progress(av::Progress::CheckingDrWeb);
    }
    // Dr.Web Security Space v12 Appendix A: all known object-class actions
    // explicitly report only; no /LS, /GO, /FULL, /FAST, or remediation.
    // Bound traversal and archive work. Vendor cloud policy remains external.
    let (w, raw_w) = match drweb {
        Some(exe) => {
            let (status, raw) = scan(&exe, av::DRWEB_DETECT_ONLY_ARGS, av::Publisher::DoctorWeb);
            (av::drweb(status), raw)
        }
        None => (DrWeb::Unavailable, None),
    };
    progress(av::Progress::DrWebDone(w));
    (d, c, e, w, [raw_d, raw_c, raw_e, raw_w])
}
/// Native Explorer multi-selection. The entire selection is rejected if
/// malformed or over the eight-file cap; never silently truncate.
pub fn choose_files(owner: HWND, l: Lang) -> io::Result<Option<Vec<PathBuf>>> {
    choose_multiple(owner,l,MultiPick::Static)
}
pub fn choose_ingress_text_files(owner:HWND,l:Lang)->io::Result<Option<Vec<PathBuf>>>{
    choose_multiple(owner,l,MultiPick::Text)
}
pub fn choose_ingress_data_files(owner:HWND,l:Lang)->io::Result<Option<Vec<PathBuf>>>{
    choose_multiple(owner,l,MultiPick::Data)
}
enum MultiPick{Static,Text,Data}
fn choose_multiple(owner:HWND,l:Lang,mode:MultiPick)->io::Result<Option<Vec<PathBuf>>>{
    use windows_sys::Win32::UI::Controls::Dialogs::*;
    let mut buffer = vec![0u16; paths::PICKER_BUFFER_UNITS];
    let filter=wide(match mode{
      MultiPick::Text=>"UTF-8 text files (*.txt)\0*.txt\0\0",
      MultiPick::Data=>"Known benign data (*.txt;*.dat;*.bin;*.png;*.jpg;*.jpeg;*.pdf;*.csv;*.wav;*.mp3;*.mp4;*.zip)\0*.txt;*.dat;*.bin;*.png;*.jpg;*.jpeg;*.pdf;*.csv;*.wav;*.mp3;*.mp4;*.zip\0\0",
      MultiPick::Static=>"All files\0*.*\0\0"
    });
    let title=wide(match mode{
      MultiPick::Text=>l.t("Выбрать 1–8 заведомо безопасных UTF-8 .txt","Select 1–8 known-benign UTF-8 .txt"),
      MultiPick::Data=>l.t("Выбрать 1–8 безопасных файлов данных · всего до 1 GiB","Select 1–8 known-benign data files · up to 1 GiB total"),
      MultiPick::Static=>l.t("Выбрать от 1 до 8 файлов для статической проверки","Select 1–8 files for static inspection")
    });
    let mut spec: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    spec.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    spec.hwndOwner = owner;
    spec.lpstrFilter = filter.as_ptr();
    spec.lpstrFile = buffer.as_mut_ptr();
    spec.nMaxFile = buffer.len() as u32;
    spec.lpstrTitle = title.as_ptr();
    spec.Flags = OFN_EXPLORER
        | OFN_NOCHANGEDIR
        | OFN_NODEREFERENCELINKS
        | OFN_PATHMUSTEXIST
        | OFN_FILEMUSTEXIST
        | OFN_ALLOWMULTISELECT
        | OFN_DONTADDTORECENT;
    if unsafe { GetOpenFileNameW(&mut spec) } == 0 {
        let code = unsafe { CommDlgExtendedError() };
        if code == 0 {
            return Ok(None);
        }
        return Err(io::Error::other(format!(
            "Windows file picker error 0x{code:04x}"
        )));
    }
    paths::parse_multi_select(&buffer)
        .map(|names| Some(names.into_iter().map(PathBuf::from).collect()))
}

pub fn choose_file(owner: HWND, save: bool, json: bool, l: Lang) -> Option<PathBuf> {
    use windows_sys::Win32::UI::Controls::Dialogs::*;
    let mut buf = [0u16; 32768];
    let filter = wide(if save {
        "Text (*.txt)\0*.txt\0\0"
    } else if json {
        "VirusTotal JSON (*.json)\0*.json\0All files\0*.*\0\0"
    } else {
        "All files\0*.*\0\0"
    });
    let title = wide(if save {
        l.t("Сохранить отчёт", "Save report")
    } else if json {
        l.t("Импорт отчёта VirusTotal", "Import VirusTotal report")
    } else {
        l.t("Выбрать файл для проверки", "Select a file to inspect")
    });
    let def = wide("txt");
    let mut spec: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    spec.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    spec.hwndOwner = owner;
    spec.lpstrFilter = filter.as_ptr();
    spec.lpstrFile = buf.as_mut_ptr();
    spec.nMaxFile = buf.len() as u32;
    spec.lpstrTitle = title.as_ptr();
    spec.Flags = OFN_EXPLORER
        | OFN_NOCHANGEDIR
        | OFN_NODEREFERENCELINKS
        | OFN_PATHMUSTEXIST
        | OFN_DONTADDTORECENT;
    if save {
        spec.lpstrDefExt = def.as_ptr();
        // The report API refuses replacement. A unique suggested name avoids
        // prompting the user for permission to overwrite an existing report.
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let name = wide(format!("FRACTURE-report-{stamp}.txt"));
        buf[..name.len()].copy_from_slice(&name);
    } else {
        spec.Flags |= OFN_FILEMUSTEXIST;
    }
    let ok = unsafe {
        if save {
            GetSaveFileNameW(&mut spec)
        } else {
            GetOpenFileNameW(&mut spec)
        }
    };
    (ok != 0).then(|| PathBuf::from(from_wide(&buf)))
}

pub fn create_report(path: &Path) -> io::Result<fs::File> {
    let leaf = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| io::Error::other("Invalid filename"))?;
    if leaf.contains([':', '\\', '/']) || !leaf.to_ascii_lowercase().ends_with(".txt") {
        return Err(io::Error::other("Report must be a regular .txt file"));
    }
    paths::create_local_file(path)
}


// Persistent defaults live separately from the installed executable and from
// the Hyper-V protected guest volumes. Only this exact small file is changed.
fn guest_defaults_root(create:bool)->io::Result<PathBuf>{
    let base=known(&FOLDERID_LocalAppData)?;
    let _base=paths::guard_directory(&base)?;
    let mut root=base.clone();
    let mut guards=Vec::new();
    for name in ["FRACTURE","Systems"]{
        root.push(name);
        if create{match fs::create_dir(&root){Ok(())=>(),Err(e) if e.kind()==io::ErrorKind::AlreadyExists=>(),Err(e)=>return Err(e)}}
        guards.push(paths::guard_directory(&root)?);
    }
    Ok(root)
}
pub(crate) fn read_guest_resources()->io::Result<odium_fileguard::windows_guest_resources::Resources>{
 use odium_fileguard::windows_guest_resources as r;
 let root=match guest_defaults_root(false){Ok(x)=>x,Err(e) if e.kind()==io::ErrorKind::NotFound=>return Ok(r::Resources::default()),Err(e)=>return Err(e)};
 let file=match paths::open_guest_resources_file(&root.join(r::SETTINGS_FILENAME),false){Ok(x)=>x,Err(e) if e.kind()==io::ErrorKind::NotFound=>return Ok(r::Resources::default()),Err(e)=>return Err(e)};
 let mut buf=Vec::new();file.take(128).read_to_end(&mut buf)?;
 r::decode(&buf).ok_or_else(||io::Error::other("Unrecognized saved guest resource settings"))
}
/// Read-only presentation during another workspace job. Unlike the full
/// resource settings path, no write-capable handle is requested and no folder
/// is created. This snapshot never authorizes a VM or saved profile mutation.
pub(crate) fn preview_guest_resources()->io::Result<odium_fileguard::windows_guest_resources::Resources>{
 use odium_fileguard::windows_guest_resources as r;
 let root=match guest_defaults_root(false){Ok(x)=>x,Err(e) if e.kind()==io::ErrorKind::NotFound=>return Ok(r::Resources::default()),Err(e)=>return Err(e)};
 let file=match paths::open_local_file(&root.join(r::SETTINGS_FILENAME)){Ok(x)=>x,Err(e) if e.kind()==io::ErrorKind::NotFound=>return Ok(r::Resources::default()),Err(e)=>return Err(e)};
 let mut buf=Vec::new();file.take(128).read_to_end(&mut buf)?;
 r::decode(&buf).ok_or_else(||io::Error::other("Unrecognized preview resource settings"))
}
pub(crate) fn save_guest_resources(p:odium_fileguard::windows_guest_resources::Resources)->io::Result<()>{
 use odium_fileguard::windows_guest_resources as r;
 let text=r::encode(p).ok_or_else(||io::Error::other("Invalid guest resource settings"))?;
 let root=guest_defaults_root(true)?;let _guard=paths::guard_directory(&root)?;
 let path=root.join(r::SETTINGS_FILENAME);
 let mut file=match paths::open_guest_resources_file(&path,false){
  Ok(mut f)=>{let mut old=Vec::new();(&mut f).take(128).read_to_end(&mut old)?;
   if r::decode(&old).is_none(){return Err(io::Error::other("Unrecognized existing guest resource settings"))}
   f.seek(SeekFrom::Start(0))?;f
  },
  Err(e) if e.kind()==io::ErrorKind::NotFound=>paths::open_guest_resources_file(&path,true)?,
  Err(e)=>return Err(e)
 };
 file.write_all(&text)?;file.set_len(text.len() as u64)?;file.sync_all()
}
