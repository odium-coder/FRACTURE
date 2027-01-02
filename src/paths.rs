//! Checks for ordinary local Windows paths shared by all user-file readers.
#[cfg(windows)]
#[allow(unsafe_code)] // Handle queries only; raw pointers do not leave this module.
mod windows;
#[cfg(windows)]
pub use windows::{
    DebianStage, WindowsIsoStage, UpdateStage, open_managed_lock, delete_verified_local, create_verified_local, UpdateFilePin, replace_verified_update, move_verified_update, guard_managed_update_directory, DirectoryGuard, open_update_consent_file, create_local_file, guard_directory, open_auto_consent_file, open_guest_resources_file, open_local_file,
};

#[cfg(windows)]
pub use windows::{guard_desktop_session_namespace,verify_owned_desktop_media_pin,delete_owned_desktop_media_exact};

#[cfg(all(windows,feature="qemu-windows-clean-dev"))]
pub use windows::{guard_qemu_guest_namespace,guard_qemu_component_namespace,open_qemu_guest_lock,QemuImageGuard};

#[cfg(all(windows,feature="qemu-windows-clean-qa"))]
pub use windows::{guard_optical_qa_namespace,OpticalQaVars};

#[cfg(all(windows,feature="debian-whpx-ingress-qa"))]
pub use windows::{guard_debian_ingress_qa_namespace,verify_debian_ingress_qa_pin,delete_debian_ingress_qa_exact};

#[cfg(all(windows,feature="windows-guest-admin"))]
pub use windows::open_guest_guard_lease;

fn is_drive_path(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && b[2] == b'\\'
        && (b.len() == 3 || s[3..].split('\\').all(is_normal_component))
}

fn is_normal_component(piece: &str) -> bool {
    if piece.is_empty()
        || piece.ends_with(['.', ' '])
        || piece.contains([':', '/', '<', '>', '"', '|', '?', '*'])
        || piece.chars().any(char::is_control)
    {
        return false;
    }
    // Win32 DOS device names are special even with a filename extension.
    let stem = piece
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    !matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) && !stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|n| {
            matches!(
                n,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
}

/// Windows Explorer-style file picker: one full path, or one directory
/// followed by file names, all UTF-16 NUL separated, with a double terminator.
/// No filesystem access or path normalization. Validate the real regular
/// local file again when opening it. An invalid selection is rejected whole.
pub const MAX_BATCH_FILES: usize = 8;
pub const PICKER_BUFFER_UNITS: usize = 32768;

pub fn parse_multi_select(buf: &[u16]) -> std::io::Result<Vec<String>> {
    use std::io::{Error, ErrorKind};
    let bad = || Error::new(ErrorKind::InvalidInput, "Invalid local file selection");
    if buf.len() > PICKER_BUFFER_UNITS || buf.len() < 3 {
        return Err(bad());
    }
    let end = buf.windows(2).position(|w| w == [0, 0]).ok_or_else(bad)?;
    if end == 0 || buf[end + 2..].iter().any(|&u| u != 0) {
        return Err(bad());
    }
    let mut fields = Vec::new();
    for field in buf[..end].split(|&u| u == 0) {
        if field.is_empty() || fields.len() >= MAX_BATCH_FILES + 1 {
            return Err(bad());
        }
        fields.push(String::from_utf16(field).map_err(|_| bad())?);
    }
    let first = fields.first().ok_or_else(bad)?;
    if !is_drive_path(first) {
        return Err(bad());
    }
    if fields.len() == 1 {
        if first.len() == 3 {
            return Err(bad());
        }
        return Ok(fields);
    }
    let mut paths = Vec::with_capacity(fields.len() - 1);
    let mut seen = std::collections::HashSet::new();
    for name in &fields[1..] {
        if name.contains('\\') || !is_normal_component(name) {
            return Err(bad());
        }
        let mut full = String::with_capacity(first.len() + name.len() + 1);
        full.push_str(first);
        if !first.ends_with('\\') {
            full.push('\\');
        }
        full.push_str(name);
        if !is_drive_path(&full)
            || full.encode_utf16().count() >= PICKER_BUFFER_UNITS
            || !seen.insert(full.to_lowercase())
        {
            return Err(bad());
        }
        paths.push(full);
    }
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::{MAX_BATCH_FILES, PICKER_BUFFER_UNITS, is_drive_path, parse_multi_select};

    fn buffer(fields: &[&str]) -> Vec<u16> {
        let mut result = Vec::new();
        for field in fields {
            result.extend(field.encode_utf16());
            result.push(0);
        }
        result.push(0);
        result
    }
    #[test]
    fn dialog_single_and_multiple_unicode_paths() {
        assert_eq!(
            parse_multi_select(&buffer(&[r"C:\Проверка\a.txt"])).unwrap(),
            [r"C:\Проверка\a.txt"]
        );
        let mut many = buffer(&[r"C:\Проверка", "first.txt", "Имя файла.txt", "b.bin"]);
        many.resize(PICKER_BUFFER_UNITS, 0);
        assert_eq!(
            parse_multi_select(&many).unwrap(),
            [
                r"C:\Проверка\first.txt",
                r"C:\Проверка\Имя файла.txt",
                r"C:\Проверка\b.bin"
            ]
        );
        assert_eq!(
            parse_multi_select(&buffer(&[r"D:\", "test.txt", "b.txt"])).unwrap(),
            [r"D:\test.txt", r"D:\b.txt"]
        );
    }
    #[test]
    fn dialog_rejects_bad_selection_atomically() {
        for fields in [
            vec![r"C:\"],
            vec![r"\\server\share", "x.txt"],
            vec![r"C:\safe", r"..\x.exe"],
            vec![r"C:\safe", r"C:\x.exe"],
            vec![r"C:\safe", ".."],
            vec![r"C:\safe", "x.txt:stream"],
            vec![r"C:\safe", "LPT9.txt"],
            vec![r"C:\safe", "trailing."],
            vec![r"C:\safe", "a.txt", "A.TXT"],
        ] {
            assert!(parse_multi_select(&buffer(&fields)).is_err(), "{fields:?}");
        }
        let mut bad = buffer(&[r"C:\a.exe"]);
        bad.pop();
        assert!(parse_multi_select(&bad).is_err());
        let mut bad = buffer(&[r"C:\a.exe"]);
        bad.push(1);
        assert!(parse_multi_select(&bad).is_err());
        assert!(parse_multi_select(&[0xD800, 0, 0]).is_err());
        let names: Vec<String> = (0..=MAX_BATCH_FILES).map(|i| format!("{i}.txt")).collect();
        let mut refs = vec![r"C:\safe"];
        refs.extend(names.iter().map(|s| s.as_str()));
        assert!(parse_multi_select(&buffer(&refs)).is_err());
        refs.pop();
        assert_eq!(
            parse_multi_select(&buffer(&refs)).unwrap().len(),
            MAX_BATCH_FILES
        );
        assert!(parse_multi_select(&vec![0; PICKER_BUFFER_UNITS + 1]).is_err());
    }

    #[test]
    fn requires_absolute_normal_dos_drive_paths() {
        for path in [
            r"C:\",
            r"C:\a\file.exe",
            r"d:\Проверка\пример.txt",
            r"C:\x&y\example.exe",
        ] {
            assert!(is_drive_path(path), "{path}");
        }
        for path in [
            "C:",
            "C:relative",
            "C:/file.exe",
            r"a\file.exe",
            r"C:\path\\file.exe",
            r"C:\path\..\file.exe",
            r"C:\path\.\file.exe",
            r"C:\file.exe:stream",
            r"\\server\share\file.exe",
            r"\\?\C:\file.exe",
            r"\\.\PhysicalDrive0",
            r"C:\nul.txt",
            r"C:\a\COM¹",
            r"C:\a\Lpt9.txt",
            r"C:\unwanted.",
            r"C:\trailing space ",
            "C:\\line\nfeed",
            "C:\\null\0char",
        ] {
            assert!(!is_drive_path(path), "{path:?}");
        }
    }
}

#[cfg(all(windows,feature="windows-uefi-clean-prototype"))]
pub use windows::{UefiLease,UefiObject,PinnedUefiBase,UefiSession,UefiCleanup,PinnedUefiRuntime,PinnedUefiIso,UefiPreflight,OperationConsent,SealConsent,PreparedBaseImage,PreparedChildImage,PreparedSetup,PreparedDisposable,BaseImageExit,ChildImageExit,SetupExit,DisposableExit};

#[cfg(all(windows,feature="windows-uefi-manager-prototype"))]
pub use windows::uefi_manager;
