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
fn known(id: &GUID) -> io::Result<PathBuf> {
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
    Ok(known(&FOLDERID_LocalAppData)?.join("OdiumFileGuard-v056"))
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
    // The v0.5.6 marker is independent of previous versions' language choices.
    read_language_file(
        &std::env::current_exe()
            .ok()?
            .parent()?
            .join("installed-language.txt"),
    )
}

fn guarded_home() -> io::Result<(PathBuf, paths::DirectoryGuard)> {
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

pub fn scan_av(
    source: &Path,
    r: &Report,
    mut progress: impl FnMut(av::Progress),
) -> (Defender, Clam, Eset, DrWeb) {
    progress(av::Progress::Discovering);
    let (defender, clam, eset, drweb) = discover_av();
    let scan = |exe: &Path, args: &[&str], require_drweb_v12: bool| {
        let (st, _home) = match staging_root() {
            Ok(d) => d,
            Err(_) => return AvCode::Error,
        };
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
            let Some(exe_parent) = exe.parent() else {
                return AvCode::Error;
            };
            let Ok(_engine_parent) = paths::guard_directory(exe_parent) else {
                return AvCode::Error;
            };
            let Ok(engine_exe) = paths::open_local_file(exe) else {
                return AvCode::Error;
            };
            if !av::scanner_executable_header(&engine_exe).unwrap_or(false) {
                return AvCode::Error;
            }
            if require_drweb_v12 && !is_drweb_v12(exe) {
                return AvCode::Error;
            }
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
            drop(scan_copy);
            outcome
        })();
        // TempDir's Drop cannot report cleanup failure. Close explicitly
        // after all file handles have been dropped; don't claim a completed
        // scan when a temporary sample could not be removed.
        if st.close().is_err() {
            AvCode::CleanupFailed
        } else {
            result
        }
    };
    if defender.is_some() {
        progress(av::Progress::CheckingDefender);
    }
    let d = match defender {
        Some(exe) => av::defender(scan(
            &exe,
            &["-Scan", "-ScanType", "3", "-DisableRemediation", "-File"],
            false,
        )),
        None => Defender::Unavailable,
    };
    progress(av::Progress::DefenderDone(d));
    if clam.is_some() {
        progress(av::Progress::CheckingClam);
    }
    let c = match clam {
        Some(exe) => av::clam(scan(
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
            false,
        )),
        None => Clam::Unavailable,
    };
    // Only the verified temporary copy is passed; explicit no remediation.
    // Official CLI: https://help.eset.com/esu/20/en-US/advanced_cmd.html
    progress(av::Progress::ClamDone(c));
    if eset.is_some() {
        progress(av::Progress::CheckingEset);
    }
    let e = match eset {
        Some(exe) => av::eset(scan(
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
            false,
        )),
        None => Eset::Unavailable,
    };
    progress(av::Progress::EsetDone(e));
    if drweb.is_some() {
        progress(av::Progress::CheckingDrWeb);
    }
    // Dr.Web Security Space v12 Appendix A: all known object-class actions
    // explicitly report only; no /LS, /GO, /FULL, /FAST, or remediation.
    // Bound traversal and archive work. Vendor cloud policy remains external.
    let w = match drweb {
        Some(exe) => av::drweb(scan(&exe, av::DRWEB_DETECT_ONLY_ARGS, true)),
        None => DrWeb::Unavailable,
    };
    progress(av::Progress::DrWebDone(w));
    (d, c, e, w)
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
    spec.Flags = OFN_EXPLORER | OFN_NOCHANGEDIR | OFN_NODEREFERENCELINKS | OFN_PATHMUSTEXIST;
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
