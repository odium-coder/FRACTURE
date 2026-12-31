//! Checks for ordinary local Windows paths shared by all user-file readers.
#[cfg(windows)]
#[allow(unsafe_code)] // Handle queries only; raw pointers do not leave this module.
mod windows;
#[cfg(windows)]
pub use windows::{
    DirectoryGuard, create_local_file, guard_directory, open_auto_consent_file, open_local_file,
};

#[cfg(any(windows, test))]
fn is_drive_path(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && b[2] == b'\\'
        && (b.len() == 3 || s[3..].split('\\').all(is_normal_component))
}

#[cfg(any(windows, test))]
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

#[cfg(test)]
mod tests {
    use super::is_drive_path;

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
