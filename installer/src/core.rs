//! Installer-only file transaction core. Every write/delete has an owned filename.
#![forbid(unsafe_code)]
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
pub const VERSION: &str = "0.6.2";
pub const INSTALL_FOLDER: &str = "FRACTURE-v062";
pub const DISPLAY_NAME: &str = "FRACTURE v0.6.2";
pub const SHORTCUT: &str = "FRACTURE v0.6.2.lnk";
pub const RECOVERY_LOG: &str = "FRACTURE-v062-recovery.log";
pub const THIS_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall\OdiumFRACTURE-v062";
pub const SERIES061_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall\OdiumFRACTURE-v061";
pub const SERIES060_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall\OdiumFRACTURE-v060";
pub const SERIES056_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall\OdiumFRACTURE-v056";
pub const SERIES055_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall\OdiumFRACTURE-v055";
pub const SERIES054_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall\OdiumFRACTURE-v054";
pub const SERIES053_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall\OdiumFRACTURE-v053";
pub const SERIES052_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall\OdiumFRACTURE-v052";
pub const SERIES051_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall\OdiumFRACTURE-v051";
pub const SERIES05_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall\OdiumFRACTURE-v05";
pub const SERIES04_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall\OdiumFRACTURE-v04";
pub const SERIES03_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall\OdiumFRACTURE-v03";
pub const LEGACY_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\OdiumFRACTURE";
const PRODUCT_FOLDERS: [&str; 15] = [
    "FRACTURE",
    "FRACTURE-v03",
    "FRACTURE-v04",
    "FRACTURE-v05",
    "FRACTURE-v051",
    "FRACTURE-v052",
    "FRACTURE-v053",
    "FRACTURE-v054",
    "FRACTURE-v055",
    "FRACTURE-v056",
    "FRACTURE-v060",
    "FRACTURE-v061",
    "FRACTURE-v062",
    "FRACTURE-v02",
    "FRACTURE-v01",
];
pub fn is_product_folder(s: &str) -> bool {
    PRODUCT_FOLDERS.iter().any(|n| s.eq_ignore_ascii_case(n))
}
pub fn version_matches_key(key: &str, version: &str) -> bool {
    match key {
        LEGACY_KEY => matches!(version, "0.1.0" | "0.2.0"),
        SERIES03_KEY => matches!(version, "0.3.0" | "0.3.1"),
        SERIES04_KEY => version == "0.4.0",
        SERIES05_KEY => version == "0.5.0",
        SERIES051_KEY => version == "0.5.1",
        SERIES052_KEY => version == "0.5.2",
        SERIES053_KEY => version == "0.5.3",
        SERIES054_KEY => version == "0.5.4",
        SERIES055_KEY => version == "0.5.5",
        SERIES056_KEY => version == "0.5.6",
        SERIES060_KEY => version == "0.6.0",
        SERIES061_KEY => version == "0.6.1",
        THIS_KEY => version == VERSION,
        _ => false,
    }
}
/// v0.4 through v0.6.1 are protected for rollback: discoverable, never cleanup targets.
pub fn legacy_removal_allowed(key: &str, version: &str) -> bool {
    matches!(key, LEGACY_KEY | SERIES03_KEY) && version_matches_key(key, version)
}
pub const PREVIOUS_KEYS: [&str; 12] = [
    SERIES061_KEY,
    SERIES060_KEY,
    SERIES056_KEY,
    SERIES055_KEY,
    SERIES054_KEY,
    SERIES053_KEY,
    SERIES052_KEY,
    SERIES051_KEY,
    SERIES05_KEY,
    SERIES04_KEY,
    SERIES03_KEY,
    LEGACY_KEY,
];
pub fn prior_registration_is_protected(key: &str) -> bool {
    matches!(
        key,
        SERIES061_KEY
            | SERIES060_KEY
            | SERIES056_KEY
            | SERIES055_KEY
            | SERIES054_KEY
            | SERIES053_KEY
            | SERIES052_KEY
            | SERIES051_KEY
            | SERIES05_KEY
            | SERIES04_KEY
    )
}
/// A missing or mismatched DisplayVersion does not become a trusted number. The
/// question mark labels the expected registration identity, not a verified build.
pub fn prior_version_label<'a>(key: &str, version: &'a str) -> &'a str {
    if version_matches_key(key, version) {
        return version;
    }
    match key {
        SERIES061_KEY => "0.6.1 · ?",
        SERIES060_KEY => "0.6.0 · ?",
        SERIES056_KEY => "0.5.6 · ?",
        SERIES055_KEY => "0.5.5 · ?",
        SERIES054_KEY => "0.5.4 · ?",
        SERIES053_KEY => "0.5.3 · ?",
        SERIES052_KEY => "0.5.2 · ?",
        SERIES051_KEY => "0.5.1 · ?",
        SERIES05_KEY => "0.5.0 · ?",
        SERIES04_KEY => "0.4 · ?",
        SERIES03_KEY => "0.3 · ?",
        LEGACY_KEY => "0.1/0.2 · ?",
        _ => "?",
    }
}
pub const MAX_BLOB: u64 = 32 * 1024 * 1024;
pub const OWNED_NAMES: [&str; 8] = [
    "FRACTURE.exe",
    "Uninstall.exe",
    "README.md",
    "LICENSE",
    "installed-language.txt",
    "ClamAV-Download.ps1",
    "CLAMAV-SETUP.md",
    "installation.json",
];
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    Ru,
    En,
}
impl Lang {
    pub fn t<'a>(self, ru: &'a str, en: &'a str) -> &'a str {
        if self == Self::Ru { ru } else { en }
    }
    pub fn code(self) -> &'static str {
        self.t("ru", "en")
    }
}
pub fn invalid(s: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, s)
}
pub fn digest(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}
pub fn is_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|x| x.is_ascii_hexdigit())
}
/// Syntactic Windows path checks. Native code separately validates actual drive, ancestors and DACL.
pub fn valid_local_path(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 3
        || !b[0].is_ascii_alphabetic()
        || b[1] != b':'
        || b[2] != b'\\'
        || s[3..].contains([':', '/', '"', '<', '>', '|', '?', '*'])
        || s.chars().any(|c| c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200b}'..='\u{200f}' | '\u{feff}'))
        || s.encode_utf16().count() > 240
    {
        return false;
    }
    if b.len() == 3 {
        return true;
    }
    let parts = s[3..].split('\\').collect::<Vec<_>>();
    let denied = [
        "windows",
        "program files",
        "program files (x86)",
        "programdata",
        "system volume information",
        "$recycle.bin",
        "recovery",
        "boot",
        "efi",
    ];
    if denied.iter().any(|x| parts[0].eq_ignore_ascii_case(x)) {
        return false;
    }
    for p in &parts {
        if p.is_empty()
            || p.starts_with(' ')
            || p.ends_with(['.', ' '])
            || p.encode_utf16().count() > 255
            || *p == "."
            || *p == ".."
        {
            return false;
        }
        let stem = p
            .split('.')
            .next()
            .unwrap_or_default()
            .trim_end_matches(' ')
            .to_ascii_uppercase();
        if matches!(
            stem.as_str(),
            "CON" | "AUX" | "PRN" | "NUL" | "CONIN$" | "CONOUT$"
        ) || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem[3..].chars().count() == 1
            && stem[3..]
                .chars()
                .all(|c| matches!(c, '1'..='9' | '¹' | '²' | '³')))
        {
            return false;
        }
    }
    true
}
/// All recognized dedicated folders; old-folder verification has additional version constraints.
pub fn valid_destination(s: &str) -> bool {
    valid_local_path(s) && s.len() > 3 && s.rsplit('\\').next().is_some_and(is_product_folder)
}
/// 0.6.2 never installs into or inside a previous release directory.
pub fn valid_install_destination(s: &str) -> bool {
    if !valid_local_path(s) || s.len() <= 3 || s.encode_utf16().count() > 210 {
        return false;
    }
    let mut parts = s[3..].rsplit('\\');
    parts
        .next()
        .is_some_and(|v| v.eq_ignore_ascii_case(INSTALL_FOLDER))
        && !parts.any(|p| is_product_folder(p) || p.contains('~'))
}
pub fn uninstall_command(location: &str) -> Option<String> {
    valid_install_destination(location)
        .then(|| format!("\"{location}\\Uninstall.exe\" --uninstall"))
}
pub fn valid_previous_destination(s: &str, key: &str) -> bool {
    if !valid_destination(s) || s.len() <= 3 {
        return false;
    }
    let mut parts = s[3..].rsplit('\\');
    let leaf = parts.next().unwrap_or_default();
    let expected = match key {
        LEGACY_KEY => leaf.eq_ignore_ascii_case("FRACTURE"),
        SERIES03_KEY => ["FRACTURE", "FRACTURE-v03"]
            .iter()
            .any(|n| leaf.eq_ignore_ascii_case(n)),
        SERIES04_KEY => ["FRACTURE", "FRACTURE-v04"]
            .iter()
            .any(|n| leaf.eq_ignore_ascii_case(n)),
        SERIES05_KEY => leaf.eq_ignore_ascii_case("FRACTURE-v05"),
        SERIES051_KEY => leaf.eq_ignore_ascii_case("FRACTURE-v051"),
        SERIES052_KEY => leaf.eq_ignore_ascii_case("FRACTURE-v052"),
        SERIES053_KEY => leaf.eq_ignore_ascii_case("FRACTURE-v053"),
        SERIES054_KEY => leaf.eq_ignore_ascii_case("FRACTURE-v054"),
        SERIES055_KEY => leaf.eq_ignore_ascii_case("FRACTURE-v055"),
        SERIES056_KEY => leaf.eq_ignore_ascii_case("FRACTURE-v056"),
        SERIES060_KEY => leaf.eq_ignore_ascii_case("FRACTURE-v060"),
        SERIES061_KEY => leaf.eq_ignore_ascii_case("FRACTURE-v061"),
        _ => false,
    };
    expected && !parts.any(|p| is_product_folder(p) || p.contains('~'))
}
/// Confirmed milestones only; 'staging' begins work, not proof of completion.
/// Win32 UI sizes are measured in physical pixels. On small work areas the
/// content scales down against the *actual* non-client width/height, not a
/// guessed title-bar size. A very small layout may be shown during an active
/// transaction, but may never be used to confirm starting one.
pub const UI_WIDTH: i32 = 920;
pub const UI_HEIGHT: i32 = 620;
pub const MIN_READABLE_DPI: u32 = 64;
pub fn scale_ui(dpi: u32, v: i32) -> i32 {
    (dpi as i32 * v + 48) / 96
}
pub fn fit_layout_dpi(
    work_w: i32,
    work_h: i32,
    non_client_w: i32,
    non_client_h: i32,
    requested: u32,
) -> Option<u32> {
    let w = work_w.checked_sub(non_client_w)?;
    let h = work_h.checked_sub(non_client_h)?;
    if w <= 0 || h <= 0 || non_client_w < 0 || non_client_h < 0 {
        return None;
    }
    (24..=requested.clamp(24, 768))
        .rev()
        .find(|&dpi| scale_ui(dpi, UI_WIDTH) <= w && scale_ui(dpi, UI_HEIGHT) <= h)
}
/// Previous-version rows stay above the explanatory footer at y=492.
/// With six or seven registrations, the most recent protected rows use one compact
/// line each. The final two legacy rows retain their explicit optional controls.
pub fn prior_row_geometry(count: usize, index: usize) -> Option<(i32, i32)> {
    if index >= count || count > 7 {
        return None;
    }
    if count == 7 {
        return if index < 5 {
            Some((278 + index as i32 * 27, 25))
        } else {
            Some((413 + (index as i32 - 5) * 40, 37))
        };
    }
    if count == 6 {
        return if index < 4 {
            Some((278 + index as i32 * 33, 30))
        } else {
            Some((410 + (index as i32 - 4) * 40, 37))
        };
    }
    let (step, height) = if count <= 4 { (53, 49) } else { (43, 41) };
    Some((278 + index as i32 * step, height))
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PriorCard {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}
impl PriorCard {
    pub fn height(self) -> i32 {
        self.bottom - self.top
    }
    pub fn is_grid(self) -> bool {
        self.right - self.left < 500
    }
    /// Only the two whole-width older-version rows can host opt-in controls.
    pub fn cleanup_button(self) -> Option<(i32, i32, i32, i32)> {
        if self.is_grid() || self.height() <= 30 {
            None
        } else {
            Some((604, self.top + 4, 258, self.height() - 8))
        }
    }
}
pub fn prior_card_geometry(count: usize, index: usize) -> Option<PriorCard> {
    if index >= count || count > PREVIOUS_KEYS.len() {
        return None;
    }
    if count >= 9 {
        let compact = count - 2;
        if index < compact {
            let (step, height) = if count > 10 { (25, 23) } else { (31, 27) };
            let y = 278 + (index as i32 / 2) * step;
            let (left, right) = if index % 2 == 0 {
                (246, 553)
            } else {
                (560, 871)
            };
            return Some(PriorCard {
                left,
                top: y,
                right,
                bottom: y + height,
            });
        }
        let y = 410 + (index as i32 - compact as i32) * 40;
        return Some(PriorCard {
            left: 246,
            top: y,
            right: 871,
            bottom: y + 37,
        });
    }
    if count == 8 {
        if index < 6 {
            let y = 278 + (index as i32 / 2) * 44;
            let (left, right) = if index % 2 == 0 {
                (246, 553)
            } else {
                (560, 871)
            };
            return Some(PriorCard {
                left,
                top: y,
                right,
                bottom: y + 41,
            });
        }
        let y = 410 + (index as i32 - 6) * 40;
        return Some(PriorCard {
            left: 246,
            top: y,
            right: 871,
            bottom: y + 37,
        });
    }
    prior_row_geometry(count, index).map(|(y, h)| PriorCard {
        left: 246,
        top: y,
        right: 871,
        bottom: y + h,
    })
}
pub fn completed_steps(phase: &str) -> u8 {
    match phase {
        "verified" | "staging" => 1,
        "committed" => 2,
        "registered" => 3,
        "complete" => 4,
        _ => 0,
    }
}
pub fn safe_regular(p: &Path) -> io::Result<fs::Metadata> {
    let m = fs::symlink_metadata(p)?;
    if !m.is_file() || m.len() > MAX_BLOB {
        return Err(invalid("Expected bounded regular application file"));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes() & 0x400 != 0 {
            return Err(invalid("Reparse points unsupported"));
        }
    }
    Ok(m)
}
pub fn read_bounded(p: &Path) -> io::Result<Vec<u8>> {
    let m = safe_regular(p)?;
    let mut opt = OpenOptions::new();
    opt.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opt.share_mode(1).custom_flags(0x00200000);
    }
    let mut f = opt.open(p)?;
    let opened = f.metadata()?;
    if !opened.is_file() || opened.len() != m.len() {
        return Err(invalid("Application file changed while opening"));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if opened.file_attributes() & 0x400 != 0 {
            return Err(invalid("Opened file is a reparse point"));
        }
    }
    let mut bytes = Vec::with_capacity(m.len() as usize);
    (&mut f).take(MAX_BLOB + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != m.len() || f.metadata()?.len() != m.len() {
        return Err(invalid("File changed while reading"));
    }
    Ok(bytes)
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Owned {
    pub name: String,
    pub sha256: String,
}
impl Owned {
    pub fn of(name: &str, bytes: &[u8]) -> Self {
        Self {
            name: name.into(),
            sha256: digest(bytes),
        }
    }
    pub fn verify(&self, root: &Path) -> io::Result<()> {
        if !OWNED_NAMES.contains(&self.name.as_str()) || !is_hash(&self.sha256) {
            return Err(invalid("Not an owned application file"));
        }
        if digest(&read_bounded(&root.join(&self.name))?) != self.sha256 {
            return Err(invalid(
                "Application file differs from its recorded SHA-256",
            ));
        }
        Ok(())
    }
}
pub fn verify_set(root: &Path, set: &[Owned]) -> io::Result<()> {
    let mut names = std::collections::BTreeSet::new();
    if set.is_empty() || set.len() > OWNED_NAMES.len() {
        return Err(invalid("Invalid application manifest"));
    }
    for f in set {
        if !names.insert(&f.name) {
            return Err(invalid("Duplicate application filename"));
        }
        f.verify(root)?;
    }
    Ok(())
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub product: String,
    pub version: String,
    pub lang: String,
    pub desktop: bool,
    pub start: bool,
    pub files: Vec<Owned>,
}
pub fn expected_manifest_shape(m: &Manifest) -> bool {
    expected_manifest_version_shape(m, VERSION)
}
pub fn expected_manifest_version_shape(m: &Manifest, version: &str) -> bool {
    if m.product != "FRACTURE"
        || m.version != version
        || !matches!(m.lang.as_str(), "ru" | "en")
        || m.files.len() != OWNED_NAMES.len() - 1
    {
        return false;
    }
    let names = m
        .files
        .iter()
        .map(|f| f.name.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    names
        == OWNED_NAMES[..OWNED_NAMES.len() - 1]
            .iter()
            .copied()
            .collect()
        && m.files.iter().all(|f| is_hash(&f.sha256))
}
pub fn write_new(p: &Path, data: &[u8]) -> io::Result<()> {
    let mut f = OpenOptions::new().create_new(true).write(true).open(p)?;
    f.write_all(data)?;
    f.sync_all()
}
/// Only a positive metadata NotFound result counts as absent. In particular,
/// following a broken symlink with Path::exists must not authorize a new write
/// or a claim that cleanup removed a shortcut.
pub fn path_absent(p: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(p) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e),
        Ok(_) => Ok(false),
    }
}
pub fn destination_empty(p: &Path) -> io::Result<()> {
    if path_absent(p)? {
        Ok(())
    } else {
        Err(invalid(
            "Choose a new product folder; existing folders are not replaced",
        ))
    }
}
pub fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        crate::native::rename_no_replace_windows(from, to)
    }
    #[cfg(not(windows))]
    {
        if fs::symlink_metadata(to).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Destination already exists",
            ));
        }
        fs::rename(from, to)
    }
}
/// Create all known files in a fresh sibling directory, re-read their hashes,
/// then publish by same-volume rename. Never extract archive paths.
pub fn commit_files(target: &Path, files: &[(&str, &[u8], &str)]) -> io::Result<Vec<Owned>> {
    let parent = target
        .parent()
        .ok_or_else(|| invalid("Missing install parent"))?;
    let mut names = std::collections::BTreeSet::new();
    let mut expected = Vec::new();
    for (name, bytes, sha) in files {
        if !OWNED_NAMES.contains(name)
            || !names.insert(*name)
            || digest(bytes) != *sha
            || bytes.len() as u64 > MAX_BLOB
        {
            return Err(invalid("Bundled payload integrity check failed"));
        }
        expected.push(Owned {
            name: (*name).into(),
            sha256: (*sha).into(),
        });
    }
    if names.len() != OWNED_NAMES.len() {
        return Err(invalid("Incomplete application bundle"));
    }
    destination_empty(target)?;
    // The random staging folder is private to this transaction; no host or guest shares.
    let stage = tempfile::Builder::new()
        .prefix(".fracture-v062-new-")
        .tempdir_in(parent)?
        .keep();
    // No TempDir destructor: even a fresh staging folder is never
    // recursively removed. If an interrupted write leaves unknown bytes,
    // retain them and surface the exact recovery path.
    let staged = (|| -> io::Result<()> {
        for (name, bytes, _) in files {
            write_new(&stage.join(name), bytes)?;
        }
        verify_set(&stage, &expected)?;
        destination_empty(target)?;
        rename_no_replace(&stage, target)
    })();
    if let Err(e) = staged {
        return Err(io::Error::other(format!(
            "Publish failed; inspect staged data at {}: {e}",
            stage.display()
        )));
    }
    // A published directory is re-read, never trusted solely by filename.
    verify_set(target, &expected)?;
    Ok(expected)
}

/// Move only individually verified owned files. The backup is retained if any
/// rollback conflicts; do not recursively delete a moved or changed file.
pub struct Removal {
    root: PathBuf,
    backup: PathBuf,
    moved: Vec<Owned>,
    recovery: Vec<u8>,
}
impl Removal {
    pub fn begin(root: &Path, files: &[Owned]) -> io::Result<Self> {
        verify_set(root, files)?;
        let parent = root
            .parent()
            .ok_or_else(|| invalid("Missing application parent"))?;
        let backup = tempfile::Builder::new()
            .prefix(".fracture-v062-old-")
            .tempdir_in(parent)?
            .keep();
        let mut op = Self {
            root: root.into(),
            backup,
            moved: Vec::new(),
            recovery: serde_json::to_vec_pretty(
                &serde_json::json!({"restore_to":root,"owned_files":files}),
            )
            .map_err(io::Error::other)?,
        };
        write_new(&op.backup.join("recovery.json"), &op.recovery)?;
        for f in files {
            let result = f
                .verify(root)
                .and_then(|_| rename_no_replace(&root.join(&f.name), &op.backup.join(&f.name)));
            if result.is_err() {
                return Err(op.rollback_error());
            }
            op.moved.push(f.clone());
            if f.verify(&op.backup).is_err() {
                return Err(op.rollback_error());
            }
        }
        Ok(op)
    }
    fn rollback_error(&mut self) -> io::Error {
        match self.restore() {
            Ok(()) => invalid("Application is in use or changed; no removal completed"),
            Err(e) => e,
        }
    }
    pub fn restore(&mut self) -> io::Result<()> {
        let mut failed = false;
        self.moved.retain(|f| {
            let dest = self.root.join(&f.name);
            if fs::symlink_metadata(&dest).is_ok() {
                failed = true;
                return true;
            }
            match rename_no_replace(&self.backup.join(&f.name), &dest) {
                Ok(()) => false,
                Err(_) => {
                    failed = true;
                    true
                }
            }
        });
        if failed {
            return Err(io::Error::other(format!(
                "Restore conflict; retained backup at {}",
                self.backup.display()
            )));
        }
        self.remove_recovery()?;
        fs::remove_dir(&self.backup)
    }
    pub fn finish(mut self) -> io::Result<()> {
        let mut leftovers = false;
        for f in self.moved.drain(..) {
            if f.verify(&self.backup)
                .and_then(|_| fs::remove_file(self.backup.join(&f.name)))
                .is_err()
            {
                leftovers = true;
            }
        }
        // Never remove the registered directory itself. Its security metadata and any user content stay intact.
        if leftovers {
            return Err(io::Error::other(format!(
                "Some verified files remain in {}",
                self.backup.display()
            )));
        }
        self.remove_recovery()?;
        fs::remove_dir(&self.backup)
    }
    fn remove_recovery(&self) -> io::Result<()> {
        let p = self.backup.join("recovery.json");
        if read_bounded(&p)? != self.recovery {
            return Err(invalid("Recovery manifest changed; retained backup"));
        }
        fs::remove_file(p)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn existing_empty_folder_is_preserved() {
        let root = tempfile::tempdir().unwrap();
        let p = root.path().join("FRACTURE");
        fs::create_dir(&p).unwrap();
        assert!(destination_empty(&p).is_err());
        assert!(p.is_dir());
    }
    #[test]
    fn manifest_requires_exact_owned_names() {
        let mut m = Manifest {
            product: "FRACTURE".into(),
            version: VERSION.into(),
            lang: Lang::Ru.code().into(),
            desktop: true,
            start: false,
            files: OWNED_NAMES[..OWNED_NAMES.len() - 1]
                .iter()
                .map(|n| Owned::of(n, b"fixture"))
                .collect(),
        };
        assert!(expected_manifest_shape(&m));
        let guide = m.files.pop().unwrap();
        assert!(!expected_manifest_shape(&m));
        m.files.push(guide);
        let saved = m.files[0].name.clone();
        m.files[0].name = m.files[1].name.clone();
        assert!(!expected_manifest_shape(&m));
        m.files[0].name = saved;
        assert!(expected_manifest_shape(&m));
        m.files[0].name = "../other".into();
        assert!(!expected_manifest_shape(&m));
        assert_eq!(Lang::En.t("ru", "en"), "en");
    }
    #[test]
    fn only_confirmed_absence_permits_new_path() {
        let temp = tempfile::tempdir().unwrap();
        assert!(path_absent(&temp.path().join("missing.lnk")).unwrap());
        assert!(!path_absent(temp.path()).unwrap());
        let existing = temp.path().join("existing.lnk");
        write_new(&existing, b"other owner's file").unwrap();
        assert!(!path_absent(&existing).unwrap());
        assert!(destination_empty(&existing).is_err());
        #[cfg(unix)]
        {
            let dangling = temp.path().join("dangling.lnk");
            std::os::unix::fs::symlink(temp.path().join("absent-target"), &dangling).unwrap();
            assert!(
                !dangling.exists(),
                "following the symlink would lie about namespace occupancy"
            );
            assert!(!path_absent(&dangling).unwrap());
            assert!(destination_empty(&dangling).is_err());
        }
    }
    #[test]
    fn path_validation() {
        for s in [
            r"C:\Users\A\AppData\Local\Programs\FRACTURE-v04",
            r"D:\Apps\FRACTURE",
        ] {
            assert!(valid_destination(s), "{s}");
        }
        for s in [
            r"C:\",
            r"C:\Windows\FRACTURE",
            r"D:\CON\FRACTURE",
            r"\\server\app\FRACTURE",
            r"\\?\C:\FRACTURE",
            r"C:\foo\..\FRACTURE",
            r"C:\foo:\FRACTURE",
            r"C:\foo.\FRACTURE",
            r"C:\foo\FRACTURE\",
        ] {
            assert!(!valid_destination(s), "{s}");
        }
    }
    #[test]
    fn uninstall_command_is_exact_and_version_scoped() {
        let selected = r"D:\My Apps\fracture-V062";
        assert_eq!(
            uninstall_command(selected).unwrap(),
            r#""D:\My Apps\fracture-V062\Uninstall.exe" --uninstall"#
        );
        assert!(uninstall_command(r"D:\Apps\FRACTURE-v061").is_none());
        assert!(uninstall_command(r"D:\Apps\FRACTURE-v060").is_none());
        assert!(uninstall_command(r"D:\Apps\FRACTURE-v060\FRACTURE-v062").is_none());
        assert!(uninstall_command(r#"D:\bad"token\FRACTURE-v062"#).is_none());
    }
    #[test]
    fn release_identities_are_disjoint() {
        assert_eq!(VERSION, "0.6.2");
        assert_eq!(DISPLAY_NAME, "FRACTURE v0.6.2");
        assert_eq!(INSTALL_FOLDER, "FRACTURE-v062");
        assert_eq!(SHORTCUT, "FRACTURE v0.6.2.lnk");
        assert_eq!(RECOVERY_LOG, "FRACTURE-v062-recovery.log");
        for old in [
            LEGACY_KEY,
            SERIES03_KEY,
            SERIES04_KEY,
            SERIES05_KEY,
            SERIES051_KEY,
            SERIES052_KEY,
            SERIES053_KEY,
            SERIES054_KEY,
            SERIES055_KEY,
            SERIES056_KEY,
            SERIES060_KEY,
            SERIES061_KEY,
        ] {
            assert_ne!(THIS_KEY, old);
        }
        assert!(version_matches_key(SERIES04_KEY, "0.4.0"));
        assert!(version_matches_key(SERIES05_KEY, "0.5.0"));
        assert!(version_matches_key(SERIES051_KEY, "0.5.1"));
        assert!(version_matches_key(SERIES052_KEY, "0.5.2"));
        assert!(version_matches_key(SERIES053_KEY, "0.5.3"));
        assert!(version_matches_key(SERIES054_KEY, "0.5.4"));
        assert!(version_matches_key(SERIES055_KEY, "0.5.5"));
        assert!(version_matches_key(SERIES056_KEY, "0.5.6"));
        assert!(version_matches_key(SERIES060_KEY, "0.6.0"));
        assert!(version_matches_key(SERIES061_KEY, "0.6.1"));
        assert!(!version_matches_key(SERIES061_KEY, VERSION));
        assert!(!version_matches_key(SERIES060_KEY, VERSION));
        assert!(!version_matches_key(SERIES056_KEY, VERSION));
        assert!(!version_matches_key(SERIES055_KEY, VERSION));
        assert!(!version_matches_key(SERIES054_KEY, VERSION));
        assert!(!version_matches_key(SERIES053_KEY, VERSION));
        assert!(!version_matches_key(SERIES052_KEY, VERSION));
        assert!(!version_matches_key(SERIES051_KEY, VERSION));
        assert!(!version_matches_key(SERIES04_KEY, VERSION));
        assert!(!version_matches_key(SERIES05_KEY, VERSION));
        assert!(version_matches_key(THIS_KEY, VERSION));
        assert!(!version_matches_key(THIS_KEY, "0.4.0"));
        assert!(!version_matches_key(THIS_KEY, "0.5.0"));
        assert!(!version_matches_key(THIS_KEY, "0.5.1"));
        assert!(!version_matches_key(THIS_KEY, "0.5.2"));
        assert!(!version_matches_key(THIS_KEY, "0.5.3"));
        assert!(!version_matches_key(THIS_KEY, "0.5.4"));
        assert!(!version_matches_key(THIS_KEY, "0.5.5"));
        assert!(!version_matches_key(THIS_KEY, "0.5.6"));
        assert!(!version_matches_key(THIS_KEY, "0.6.0"));
        assert!(!version_matches_key(THIS_KEY, "0.6.1"));
        // Latest two previous releases are never cleanup targets, even if exact hashes match.
        assert!(!legacy_removal_allowed(SERIES04_KEY, "0.4.0"));
        assert!(!legacy_removal_allowed(SERIES05_KEY, "0.5.0"));
        assert!(!legacy_removal_allowed(SERIES051_KEY, "0.5.1"));
        assert!(!legacy_removal_allowed(SERIES052_KEY, "0.5.2"));
        assert!(!legacy_removal_allowed(SERIES053_KEY, "0.5.3"));
        assert!(!legacy_removal_allowed(SERIES054_KEY, "0.5.4"));
        assert!(!legacy_removal_allowed(SERIES055_KEY, "0.5.5"));
        assert!(!legacy_removal_allowed(SERIES056_KEY, "0.5.6"));
        assert!(!legacy_removal_allowed(SERIES060_KEY, "0.6.0"));
        assert!(!legacy_removal_allowed(SERIES061_KEY, "0.6.1"));
        assert!(!legacy_removal_allowed(THIS_KEY, VERSION));
        assert!(!legacy_removal_allowed(SERIES03_KEY, "unknown"));
        assert!(legacy_removal_allowed(SERIES03_KEY, "0.3.1"));
    }
    #[test]
    fn v062_is_not_old_folder_or_descendant() {
        for s in [
            r"C:\Users\A\AppData\Local\Programs\FRACTURE-v062",
            r"D:\Личные\fracture-V062",
        ] {
            assert!(valid_install_destination(s), "{s}");
        }
        for s in [
            r"D:\Apps\FRACTURE",
            r"D:\Apps\FRACTURE-v04",
            r"D:\Apps\FRACTURE-v03",
            r"D:\Apps\FRACTURE-v05",
            r"D:\Apps\FRACTURE-v051",
            r"D:\Apps\FRACTURE-v052",
            r"D:\Apps\FRACTURE-v053",
            r"D:\Apps\FRACTURE-v054",
            r"D:\Apps\FRACTURE-v055",
            r"D:\Apps\FRACTURE-v056",
            r"D:\Apps\FRACTURE-v060",
            r"D:\Apps\FRACTURE-v061",
            r"D:\Apps\FRACTURE-v061\FRACTURE-v062",
            r"D:\Apps\FRACTURE-v060\FRACTURE-v062",
            r"D:\Apps\FRACTURE-v056\FRACTURE-v062",
            r"D:\Apps\FRACTURE-v055\FRACTURE-v062",
            r"D:\Apps\FRACTURE-v04\FRACTURE-v062",
            r"D:\Apps\FRACTURE-v05\FRACTURE-v062",
            r"D:\Apps\FRACTURE-v051\FRACTURE-v062",
            r"D:\Apps\FRACTURE-v052\FRACTURE-v062",
            r"D:\Apps\FRACTURE-v053\FRACTURE-v062",
            r"D:\Apps\FRACTURE-v054\FRACTURE-v062",
            r"D:\Apps\FRACTU~1\FRACTURE-v062",
            r"D:\Apps\fracture\nested\FRACTURE-v062",
            r"D:\FRACTURE-v062\FRACTURE-v062",
            r"D:\FRACTURE-v01\FRACTURE-v062",
        ] {
            assert!(!valid_install_destination(s), "{s}");
        }
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v04",
            SERIES04_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v05",
            SERIES05_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-v062",
            SERIES05_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v051",
            SERIES051_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-v062",
            SERIES051_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v052",
            SERIES052_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-v062",
            SERIES052_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v053",
            SERIES053_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-v062",
            SERIES053_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v054",
            SERIES054_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-v062",
            SERIES054_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v055",
            SERIES055_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-v062",
            SERIES055_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v056",
            SERIES056_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-v062",
            SERIES056_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v060",
            SERIES060_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-v062",
            SERIES060_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v061",
            SERIES061_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-v062",
            SERIES061_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-v05",
            SERIES04_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-v04",
            SERIES03_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-v03",
            THIS_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-v062\FRACTURE-v03",
            SERIES03_KEY
        ));
    }
    #[test]
    fn alias_and_canonical_prior_installation_paths_are_refused() {
        for raw in [
            r"D:\Apps\FRACTU~1\FRACTURE-v062",
            r"D:\Apps\FRACTU~2\nested\FRACTURE-v062",
            r"D:\Apps\fracTURE-v053\FRACTURE-v062",
        ] {
            assert!(!valid_install_destination(raw));
        }
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTU~1\FRACTURE-v03",
            SERIES03_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v053",
            SERIES053_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-v062",
            SERIES053_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v054",
            SERIES054_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-v062",
            SERIES054_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v055",
            SERIES055_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-v062",
            SERIES055_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v056",
            SERIES056_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-v062",
            SERIES056_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v060",
            SERIES060_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-v062",
            SERIES060_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v061",
            SERIES061_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-v062",
            SERIES061_KEY
        ));
        // Native preflight canonicalizes the pinned parent first, then reuses these exact checks.
        let expanded = r"D:\Apps\FRACTURE-v054\FRACTURE-v062";
        assert!(!valid_install_destination(expanded));
    }
    #[test]
    fn path_hazards_and_long_names_are_rejected() {
        assert!(valid_local_path(r"C:\"));
        for s in [
            r"C:relative\FRACTURE-v062",
            r"C:\Apps\COM¹\FRACTURE-v062",
            r"C:\Apps\NUL .txt\FRACTURE-v062",
            r"C:\Apps\FRACTURE-v062.",
            r"C:\Apps\FRACTURE-v062 ",
            r"C:\Windows\FRACTURE-v062",
            r"C:\Apps\x:ads\FRACTURE-v062",
            r"\\server\share\FRACTURE-v062",
            r"\\?\C:\Apps\FRACTURE-v062",
        ] {
            assert!(!valid_install_destination(s), "{s}");
        }
        let bidi = format!("C:\\App{}s\\FRACTURE-v062", '\u{202e}');
        assert!(!valid_install_destination(&bidi));
        let long = format!("C:\\{}\\FRACTURE-v062", "a".repeat(205));
        assert!(!valid_install_destination(&long));
    }
    #[test]
    fn previous_manifest_rejected_by_current_setup() {
        let mut m = Manifest {
            product: "FRACTURE".into(),
            version: "0.4.0".into(),
            lang: "en".into(),
            desktop: false,
            start: false,
            files: OWNED_NAMES[..OWNED_NAMES.len() - 1]
                .iter()
                .map(|n| Owned::of(n, b"fixture"))
                .collect(),
        };
        assert!(!expected_manifest_shape(&m));
        m.version = "0.5.0".into();
        assert!(!expected_manifest_shape(&m));
        m.version = "0.5.1".into();
        assert!(!expected_manifest_shape(&m));
        m.version = "0.5.2".into();
        assert!(!expected_manifest_shape(&m));
        m.version = "0.5.3".into();
        assert!(!expected_manifest_shape(&m));
        m.version = "0.5.4".into();
        assert!(!expected_manifest_shape(&m));
        m.version = "0.5.5".into();
        assert!(!expected_manifest_shape(&m));
        m.version = "0.5.6".into();
        assert!(!expected_manifest_shape(&m));
        m.version = "0.6.0".into();
        assert!(!expected_manifest_shape(&m));
        m.version = "0.6.1".into();
        assert!(!expected_manifest_shape(&m));
        m.version = VERSION.into();
        assert!(expected_manifest_shape(&m));
    }
    #[test]
    fn seven_prior_rows_do_not_overlap_footer() {
        for count in 1..=7 {
            let mut end = 273;
            for i in 0..count {
                let (y, height) = prior_row_geometry(count, i).unwrap();
                assert!(y > end);
                assert!(
                    height
                        >= if count == 7 && i < 5 {
                            25
                        } else if count == 6 && i < 4 {
                            30
                        } else {
                            37
                        }
                );
                end = y + height;
                assert!(end < 492);
            }
        }
        assert!(prior_row_geometry(8, 0).is_none());
        assert!(prior_row_geometry(7, 7).is_none());
        assert_eq!(prior_row_geometry(6, 0), Some((278, 30)));
        assert_eq!(prior_row_geometry(6, 5), Some((450, 37)));
        assert_eq!(prior_row_geometry(7, 0), Some((278, 25)));
        assert_eq!(prior_row_geometry(7, 6), Some((453, 37)));
    }
    #[test]
    fn discovered_modern_state_is_read_only_and_identified() {
        let unique = PREVIOUS_KEYS
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(unique.len(), PREVIOUS_KEYS.len());
        assert!(!unique.contains(THIS_KEY));
        for key in &PREVIOUS_KEYS[..10] {
            assert!(prior_registration_is_protected(key));
            for v in [
                "unknown", "0.3.1", "0.4.0", "0.5.0", "0.5.1", "0.5.2", "0.5.3", "0.5.4", "0.5.5",
                "0.5.6", "0.6.0", VERSION,
            ] {
                assert!(!legacy_removal_allowed(key, v));
            }
        }
        assert_eq!(prior_version_label(SERIES054_KEY, "0.5.4"), "0.5.4");
        assert_eq!(prior_version_label(SERIES054_KEY, "0.5.5"), "0.5.4 · ?");
        assert_eq!(prior_version_label(SERIES061_KEY, "0.6.1"), "0.6.1");
        assert_eq!(prior_version_label(SERIES061_KEY, VERSION), "0.6.1 · ?");
        assert_eq!(prior_version_label(SERIES060_KEY, "0.6.0"), "0.6.0");
        assert_eq!(prior_version_label(SERIES060_KEY, VERSION), "0.6.0 · ?");
        assert_eq!(prior_version_label(SERIES056_KEY, "0.5.6"), "0.5.6");
        assert_eq!(prior_version_label(SERIES056_KEY, VERSION), "0.5.6 · ?");
        assert_eq!(prior_version_label(SERIES055_KEY, "0.5.5"), "0.5.5");
        assert_eq!(prior_version_label(SERIES055_KEY, VERSION), "0.5.5 · ?");
        assert_eq!(prior_version_label(SERIES054_KEY, "unknown"), "0.5.4 · ?");
        assert_eq!(prior_version_label(LEGACY_KEY, "0.2.0"), "0.2.0");
        assert!(!prior_registration_is_protected(LEGACY_KEY));
        assert!(!prior_registration_is_protected(SERIES03_KEY));
    }
    #[test]
    fn twelve_prior_cards_fit_and_cleanup_controls_stay_inside_legacy_rows() {
        for count in 1..=12 {
            let cards: Vec<_> = (0..count)
                .map(|i| prior_card_geometry(count, i).unwrap())
                .collect();
            for dpi in [64, 96, 120, 144, 192] {
                for (i, a) in cards.iter().enumerate() {
                    let bounds = |c: &PriorCard| {
                        (
                            scale_ui(dpi, c.left),
                            scale_ui(dpi, c.top),
                            scale_ui(dpi, c.right),
                            scale_ui(dpi, c.bottom),
                        )
                    };
                    let (al, at, ar, ab) = bounds(a);
                    assert!(al < ar && at < ab);
                    assert!(ab < scale_ui(dpi, 492));
                    for b in cards.iter().skip(i + 1) {
                        let (bl, bt, br, bb) = bounds(b);
                        assert!(
                            ar <= bl || br <= al || ab <= bt || bb <= at,
                            "cards overlap at {dpi} DPI: {a:?}, {b:?}"
                        );
                    }
                    if let Some((x, y, w, h)) = a.cleanup_button() {
                        assert!(x >= a.left && y >= a.top && x + w <= a.right && y + h <= a.bottom);
                    }
                }
            }
        }
        for i in 0..6 {
            let c = prior_card_geometry(8, i).unwrap();
            assert!(c.is_grid());
            assert!(c.cleanup_button().is_none());
        }
        for i in 6..8 {
            let c = prior_card_geometry(8, i).unwrap();
            assert!(!c.is_grid());
            assert!(c.cleanup_button().is_some());
        }
        for i in 0..7 {
            let c = prior_card_geometry(9, i).unwrap();
            assert!(c.is_grid());
            assert_eq!(c.height(), 27);
            assert!(c.cleanup_button().is_none());
        }
        for i in 7..9 {
            assert!(
                prior_card_geometry(9, i)
                    .unwrap()
                    .cleanup_button()
                    .is_some()
            );
        }
        for i in 0..8 {
            let c = prior_card_geometry(10, i).unwrap();
            assert!(c.is_grid());
            assert_eq!(c.height(), 27);
            assert!(c.cleanup_button().is_none());
        }
        for i in 8..10 {
            assert!(
                prior_card_geometry(10, i)
                    .unwrap()
                    .cleanup_button()
                    .is_some()
            );
        }
        for i in 0..9 {
            let c = prior_card_geometry(11, i).unwrap();
            assert!(c.is_grid());
            assert_eq!(c.height(), 23);
            assert!(c.cleanup_button().is_none());
        }
        for i in 9..11 {
            assert!(
                prior_card_geometry(11, i)
                    .unwrap()
                    .cleanup_button()
                    .is_some()
            );
        }
        for i in 0..10 {
            let c = prior_card_geometry(12, i).unwrap();
            assert!(c.is_grid());
            assert_eq!(c.height(), 23);
            assert!(c.cleanup_button().is_none());
        }
        for i in 10..12 {
            assert!(
                prior_card_geometry(12, i)
                    .unwrap()
                    .cleanup_button()
                    .is_some()
            );
        }
        assert!(prior_card_geometry(13, 0).is_none());
    }
    #[test]
    fn all_discovery_subsets_leave_every_eligible_legacy_control_visible() {
        for mask in 0..(1usize << PREVIOUS_KEYS.len()) {
            let keys: Vec<_> = PREVIOUS_KEYS
                .iter()
                .enumerate()
                .filter(|(i, _)| (mask & (1usize << i)) != 0)
                .map(|(_, key)| *key)
                .collect();
            for (i, key) in keys.iter().enumerate() {
                let card = prior_card_geometry(keys.len(), i)
                    .expect("all discovered registrations visible");
                if !prior_registration_is_protected(key) {
                    assert!(
                        card.cleanup_button().is_some(),
                        "legacy key hidden in subset {mask}: {key}"
                    );
                }
                if card.is_grid() || card.height() <= 30 {
                    assert!(
                        prior_registration_is_protected(key),
                        "compacted a legacy row in subset {mask}: {key}"
                    );
                }
            }
        }
    }
    #[test]
    fn dpi_fit_accounts_for_real_non_client_metrics() {
        for request in [96, 120, 144, 192] {
            for (w, h) in [
                (1920, 1040),
                (1536, 824),
                (1280, 680),
                (1024, 728),
                (800, 560),
                (640, 440),
            ] {
                let frame_w = scale_ui(request, 18);
                let frame_h = scale_ui(request, 44);
                let dpi = fit_layout_dpi(w, h, frame_w, frame_h, request).unwrap();
                assert!(dpi <= request);
                assert!(scale_ui(dpi, UI_WIDTH) + frame_w <= w);
                assert!(scale_ui(dpi, UI_HEIGHT) + frame_h <= h);
                if dpi < request {
                    assert!(
                        scale_ui(dpi + 1, UI_WIDTH) + frame_w > w
                            || scale_ui(dpi + 1, UI_HEIGHT) + frame_h > h
                    );
                }
            }
        }
        assert!(fit_layout_dpi(640, 440, 36, 88, 192).unwrap() < MIN_READABLE_DPI);
        assert_eq!(fit_layout_dpi(10, 10, 36, 88, 192), None);
        assert_eq!(fit_layout_dpi(1920, 1040, 18, 44, 96), Some(96));
        assert!(fit_layout_dpi(1280, 680, 36, 88, 192).unwrap() < 96);
    }
    #[test]
    fn progress_counts_only_completed_milestones() {
        assert_eq!(completed_steps(""), 0);
        assert_eq!(completed_steps("verified"), 1);
        assert_eq!(completed_steps("staging"), 1);
        assert_eq!(completed_steps("committed"), 2);
        assert_eq!(completed_steps("registered"), 3);
        assert_eq!(completed_steps("complete"), 4);
        assert_eq!(completed_steps("unknown"), 0);
    }
    #[test]
    fn payload_hash_checked_before_any_write() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("FRACTURE");
        assert!(commit_files(&target, &[("FRACTURE.exe", b"a", "not valid")]).is_err());
        assert!(!target.exists());
        assert!(fs::read_dir(d.path()).unwrap().next().is_none());
    }
    #[test]
    fn foreign_file_prevents_install() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("FRACTURE");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("user-report.txt"), b"personal").unwrap();
        let h = digest(b"fixture");
        let entries = OWNED_NAMES.map(|n| (n, b"fixture".as_slice(), h.as_str()));
        assert!(commit_files(&target, &entries).is_err());
        assert_eq!(
            fs::read(target.join("user-report.txt")).unwrap(),
            b"personal"
        );
    }
    #[test]
    fn exact_atomic_install_and_rollback() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("FRACTURE");
        let h = digest(b"fixture");
        let entries = OWNED_NAMES.map(|n| (n, b"fixture".as_slice(), h.as_str()));
        let files = commit_files(&target, &entries).unwrap();
        verify_set(&target, &files).unwrap();
        fs::write(target.join("report.txt"), b"keep").unwrap();
        Removal::begin(&target, &files).unwrap().finish().unwrap();
        assert_eq!(fs::read(target.join("report.txt")).unwrap(), b"keep");
        assert!(!target.join("FRACTURE.exe").exists());
    }
    #[test]
    fn changed_prior_file_blocks_removal() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        fs::write(p.join("FRACTURE.exe"), b"original").unwrap();
        let set = [Owned::of("FRACTURE.exe", b"original")];
        fs::write(p.join("FRACTURE.exe"), b"changed").unwrap();
        assert!(Removal::begin(p, &set).is_err());
        assert_eq!(fs::read(p.join("FRACTURE.exe")).unwrap(), b"changed");
    }
    #[test]
    fn staged_removal_restore_preserves() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("app");
        fs::create_dir(&p).unwrap();
        fs::write(p.join("LICENSE"), b"text").unwrap();
        let mut tx = Removal::begin(&p, &[Owned::of("LICENSE", b"text")]).unwrap();
        assert!(!p.join("LICENSE").exists());
        tx.restore().unwrap();
        assert_eq!(fs::read(p.join("LICENSE")).unwrap(), b"text");
    }
}
