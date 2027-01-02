//! Installer-only file transaction core. Every write/delete has an owned filename.
#![forbid(unsafe_code)]
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const INSTALL_FOLDER: &str = crate::signed_update::STABLE_LEAF;
pub const DISPLAY_NAME: &str = "FRACTURE Desktop";
pub const MANAGED_INITIAL_VERSION: &str = "0.6.6.0";
pub const SHORTCUT: &str = "FRACTURE Desktop.lnk";
pub const RECOVERY_LOG: &str = "FRACTURE-managed-v1-recovery.log";
pub const THIS_KEY: &str = crate::signed_update::STABLE_KEY;
pub const SERIES062_KEY: &str =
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
const PRODUCT_FOLDERS: [&str; 20] = [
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
    "FRACTURE-v0625",
    "FRACTURE-v063-ui-preview3",
    "FRACTURE-v065-preview1",
    "FRACTURE-v065-preview2",
    "FRACTURE-managed-v1",
    "FRACTURE-v02",
    "FRACTURE-v01",
];
pub fn is_product_folder(s: &str) -> bool {
    PRODUCT_FOLDERS.iter().any(|n| s.eq_ignore_ascii_case(n))
}
fn protected_product_ancestor(s:&str)->bool {
    let folded = s.to_ascii_lowercase();
    is_product_folder(s) || folded.starts_with("fracture-v") || folded.starts_with("fracture-managed-") || folded.starts_with("odiumfileguard")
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
        SERIES062_KEY => version == "0.6.2",
        THIS_KEY => version == MANAGED_INITIAL_VERSION,
        _ => false,
    }
}
/// Historical non-native formats retain their exact legacy verification.
pub fn legacy_removal_allowed(key: &str, version: &str) -> bool {
    matches!(key, LEGACY_KEY | SERIES03_KEY) && version_matches_key(key, version)
}
pub const PREVIOUS_KEYS: [&str; 13] = [
    SERIES062_KEY,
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
/// A version is eligible for further verification, never automatically removable.
pub fn previous_release_supported(key: &str, version: &str) -> bool {
    PREVIOUS_KEYS.contains(&key)
        && version_matches_key(key, version)
        && (legacy_removal_allowed(key, version)
            || crate::prior_releases::RELEASES
                .iter()
                .any(|r| r.version == version))
}
pub fn prior_display_name(key: &str, version: &str) -> Option<String> {
    if !previous_release_supported(key, version) {
        return None;
    }
    Some(match key {
        LEGACY_KEY => "FRACTURE".into(),
        SERIES03_KEY if version == "0.3.0" => "FRACTURE v0.3".into(),
        SERIES04_KEY => "FRACTURE v0.4".into(),
        SERIES05_KEY => "FRACTURE v0.5".into(),
        _ => format!("FRACTURE v{version}"),
    })
}
pub fn prior_shortcut_name(key: &str, version: &str) -> Option<String> {
    if !previous_release_supported(key, version) {
        return None;
    }
    Some(match key {
        LEGACY_KEY => "FRACTURE.lnk".into(),
        SERIES03_KEY => "FRACTURE v0.3.lnk".into(),
        SERIES04_KEY => "FRACTURE v0.4.lnk".into(),
        SERIES05_KEY => "FRACTURE v0.5.lnk".into(),
        _ => format!("FRACTURE v{version}.lnk"),
    })
}
pub fn prior_uninstall_command(key: &str, version: &str, location: &str) -> Option<String> {
    if !previous_release_supported(key, version) || !valid_previous_destination(location, key) {
        return None;
    }
    let suffix = if legacy_removal_allowed(key, version) {
        ""
    } else {
        " --uninstall"
    };
    Some(format!("\"{location}\\Uninstall.exe\"{suffix}"))
}
/// A missing or mismatched DisplayVersion does not become a trusted number. The
/// question mark labels the expected registration identity, not a verified build.
pub fn prior_version_label<'a>(key: &str, version: &'a str) -> &'a str {
    if version_matches_key(key, version) {
        return version;
    }
    match key {
        SERIES062_KEY => "0.6.2 · ?",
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
pub const MAX_BLOB: u64 = crate::signed_update::MAX_APP;
pub const INITIAL_NAMES: [&str; 9] = [
    "FRACTURE.exe",
    "Uninstall.exe",
    "README.md",
    "LICENSE",
    "installed-language.txt",
    "ClamAV-Download.ps1",
    "CLAMAV-SETUP.md",
    "managed-install-v1.json",
    "installation.json",
];
pub const CURRENT_ENVELOPE: &str = crate::signed_update::CURRENT_RECORD;
const UPDATE_NAMES: [&str; 1] = [CURRENT_ENVELOPE];
fn is_owned_name(s: &str) -> bool { INITIAL_NAMES.contains(&s) || UPDATE_NAMES.contains(&s) }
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
/// Exact immutable installer provenance, not a user-configurable update path.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedMarker {
    pub schema: u32,
    pub product: String,
    pub initial_version: String,
    pub initial_sha256: String,
    pub initial_size: u64,
}
pub fn managed_marker(app_hash: &str, app_size: u64) -> io::Result<Vec<u8>> {
    if !is_hash(app_hash) || app_hash.bytes().any(|b| b.is_ascii_uppercase()) || !(1..=MAX_BLOB).contains(&app_size) {
        return Err(invalid("Invalid managed initial payload"));
    }
    serde_json::to_vec(&ManagedMarker {
        schema: 1, product: INSTALL_FOLDER.into(), initial_version: MANAGED_INITIAL_VERSION.into(),
        initial_sha256: app_hash.into(), initial_size: app_size,
    }).map_err(io::Error::other)
}

/// Decide which exact program bytes a managed uninstall may remove. The
/// installer receipt remains immutable; an update may supersede only the app
/// hash, and only with the pinned Ed25519 authority plus exact size/digest.
pub fn managed_current_authority(
    initial_sha: &str, initial_size: u64,
    installed_app: &[u8], envelope: Option<&[u8]>, display_version: &str,
) -> io::Result<Vec<Owned>> {
    use crate::signed_update::{ManagedMarker, ReleaseVersion, SignedRelease};
    let marker_bytes=managed_marker(initial_sha,initial_size)?;
    let marker=ManagedMarker::parse(&marker_bytes).map_err(io::Error::other)?;
    let app=Owned::of("FRACTURE.exe",installed_app);
    if let Some(bytes)=envelope {
        let signed=SignedRelease::from_envelope(bytes).map_err(io::Error::other)?;
        let initial=ReleaseVersion::parse(MANAGED_INITIAL_VERSION).ok_or_else(||invalid("Unsupported managed initial version"))?;
        signed.require_newer(initial,initial).map_err(io::Error::other)?;
        if signed.version_text()!=display_version {
            return Err(invalid("Signed current version and registration differ"));
        }
        signed.verify_payload(installed_app).map_err(io::Error::other)?;
        Ok(vec![app,Owned::of(CURRENT_ENVELOPE,bytes)])
    } else {
        if display_version!=MANAGED_INITIAL_VERSION {
            return Err(invalid("Managed version changed without signed evidence"));
        }
        marker.verify_initial(installed_app).map_err(io::Error::other)?;
        Ok(vec![app])
    }
}
/// All recognized dedicated folders; old-folder verification has additional version constraints.
pub fn valid_destination(s: &str) -> bool {
    valid_local_path(s) && s.len() > 3 && s.rsplit('\\').next().is_some_and(is_product_folder)
}
/// This preview never installs into or inside a previous release directory.
pub fn valid_install_destination(s: &str) -> bool {
    if !valid_local_path(s) || s.len() <= 3 || s.encode_utf16().count() > 210 {
        return false;
    }
    let mut parts = s[3..].rsplit('\\');
    parts
        .next()
        .is_some_and(|v| v.eq_ignore_ascii_case(INSTALL_FOLDER))
        && !parts.any(|p| protected_product_ancestor(p) || p.contains('~'))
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
        SERIES062_KEY => leaf.eq_ignore_ascii_case("FRACTURE-v062"),
        _ => false,
    };
    expected && !parts.any(|p| protected_product_ancestor(p) || p.contains('~'))
}
/// The shared FRACTURE root is now reserved. Legacy registrations are shown but
/// never eligible for cleanup when they name this root, even if their file hashes match.
pub fn eligible_previous_cleanup_destination(s: &str, key: &str) -> bool {
    valid_previous_destination(s, key)
        && !s.rsplit('\\').next().is_some_and(|p| p.eq_ignore_ascii_case("FRACTURE"))
}
/// Confirmed milestones only; 'staging' begins work, not proof of completion.
/// Win32 UI sizes are measured in physical pixels. On small work areas the
/// content scales down against the *actual* non-client width/height, not a
/// guessed title-bar size. A very small layout may be shown during an active
/// transaction, but may never be used to confirm starting one.
pub const UI_WIDTH: i32 = 920;
pub const UI_HEIGHT: i32 = 620;
/// Exact native read-only destination field bounds, shared by layout and
/// geometry tests. It is a review surface, not an editable install parameter.
pub const fn destination_field_geometry(review:bool)->(i32,i32,i32,i32){
    if review {(265,230,585,52)}else{(262,239,471,60)}
}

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
pub const PRIOR_PAGE_SIZE: usize = 4;
pub fn prior_page_count(count: usize) -> usize {
    count.div_ceil(PRIOR_PAGE_SIZE).max(1)
}
pub fn prior_view_index(count: usize, page: usize, slot: usize) -> Option<usize> {
    if count > PREVIOUS_KEYS.len() || slot >= PRIOR_PAGE_SIZE || page >= prior_page_count(count) {
        return None;
    }
    let index = page.checked_mul(PRIOR_PAGE_SIZE)?.checked_add(slot)?;
    (index < count).then_some(index)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PriorCard {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}
impl PriorCard {
    pub fn cleanup_button(self) -> (i32, i32, i32, i32) {
        (604, self.top + 4, 258, self.bottom - self.top - 8)
    }
}
pub fn prior_card_geometry(slot: usize) -> Option<PriorCard> {
    if slot >= PRIOR_PAGE_SIZE {
        return None;
    }
    let y = 278 + slot as i32 * 52;
    Some(PriorCard {
        left: 246,
        top: y,
        right: 871,
        bottom: y + 48,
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
/// Do not delete user-created alternate streams. Normal Internet-zone marking
/// is retained on the original file until the verified file itself is removed.
pub fn known_owned_streams(streams: &[(String, i64)]) -> bool {
    let mut main = 0;
    let mut zone = 0;
    for (name, size) in streams {
        if *size < 0 {
            return false;
        }
        if name == "::$DATA" {
            main += 1;
        } else if name.eq_ignore_ascii_case(":Zone.Identifier:$DATA") && *size <= 4096 {
            zone += 1;
        } else {
            return false;
        }
    }
    main == 1 && zone <= 1
}
pub fn safe_regular(p: &Path) -> io::Result<fs::Metadata> {
    let m = fs::symlink_metadata(p)?;
    if !m.is_file() || m.len() > MAX_BLOB {
        return Err(invalid("Expected bounded regular application file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if m.nlink() != 1 {
            return Err(invalid("Hard-linked application files are unsupported"));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        if m.file_attributes() & 0x400 != 0 {
            return Err(invalid("Reparse points unsupported"));
        }
        let f = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .custom_flags(0x00200000)
            .open(p)?;
        crate::native::verify_single_link_handle(&f)?;
        crate::native::verify_known_streams(p)?;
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
        crate::native::verify_single_link_handle(&f)?;
        crate::native::verify_known_streams(p)?;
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
        if !is_owned_name(&self.name) || !is_hash(&self.sha256) {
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
    if set.is_empty() || set.len() > INITIAL_NAMES.len() + UPDATE_NAMES.len() {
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
fn exact_release_files(r: &crate::prior_releases::ReleaseHashes, lang: &str) -> Vec<Owned> {
    let mut files = [
        ("FRACTURE.exe", r.app),
        ("Uninstall.exe", r.uninstaller),
        ("README.md", r.readme),
        ("LICENSE", r.license),
    ]
    .into_iter()
    .map(|(name, sha256)| Owned {
        name: name.into(),
        sha256: sha256.into(),
    })
    .collect::<Vec<_>>();
    files.push(Owned::of("installed-language.txt", lang.as_bytes()));
    if let Some((helper, guide)) = r.support {
        files.push(Owned {
            name: "ClamAV-Download.ps1".into(),
            sha256: helper.into(),
        });
        files.push(Owned {
            name: "CLAMAV-SETUP.md".into(),
            sha256: guide.into(),
        });
    }
    files
}
/// Validate historical native manifest using one complete immutable variant.
/// Exact bytes, original field/list order, marker, version and file hashes are required.
pub fn verified_prior_manifest(
    key: &str,
    version: &str,
    marker: &[u8],
    json: &[u8],
) -> io::Result<(Vec<Owned>, bool, bool)> {
    if !previous_release_supported(key, version)
        || legacy_removal_allowed(key, version)
        || !matches!(marker, b"ru" | b"en")
        || json.len() > 16384
    {
        return Err(invalid(
            "Unsupported native registration, language or manifest",
        ));
    }
    let m: Manifest = serde_json::from_slice(json).map_err(io::Error::other)?;
    if m.product != "FRACTURE" || m.version != version || m.lang.as_bytes() != marker {
        return Err(invalid("Native installation manifest identity differs"));
    }
    for r in crate::prior_releases::RELEASES
        .iter()
        .filter(|r| r.version == version)
    {
        let files = exact_release_files(r, &m.lang);
        let expected = Manifest {
            product: "FRACTURE".into(),
            version: version.into(),
            lang: m.lang.clone(),
            desktop: m.desktop,
            start: m.start,
            files: files.clone(),
        };
        if serde_json::to_vec_pretty(&expected).map_err(io::Error::other)? == json {
            let mut owned = files;
            owned.push(Owned::of("installation.json", json));
            return Ok((owned, m.desktop, m.start));
        }
    }
    Err(invalid(
        "Manifest does not match any complete released native payload",
    ))
}
pub fn expected_manifest_shape(m: &Manifest) -> bool {
    expected_manifest_version_shape(m, MANAGED_INITIAL_VERSION)
}
pub fn expected_manifest_version_shape(m: &Manifest, version: &str) -> bool {
    if m.product != "FRACTURE"
        || m.version != version
        || !matches!(m.lang.as_str(), "ru" | "en")
        || m.files.len() != INITIAL_NAMES.len() - 1
    {
        return false;
    }
    let names = m
        .files
        .iter()
        .map(|f| f.name.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    names
        == INITIAL_NAMES[..INITIAL_NAMES.len() - 1]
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
/// Any existing/inaccessible managed update stage blocks uninstall. A stage
/// containing even a benign or unrecognized file must never be removed here.
pub fn managed_stage_clear(path: &Path) -> io::Result<()> {
    if !path_absent(&path.join(crate::signed_update::STAGE_DIR))? {
        return Err(invalid("Managed update recovery is pending; no files were removed"));
    }
    Ok(())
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
        if !INITIAL_NAMES.contains(name)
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
    if names.len() != INITIAL_NAMES.len() {
        return Err(invalid("Incomplete application bundle"));
    }
    destination_empty(target)?;
    // The random staging folder is private to this transaction; no host or guest shares.
    let stage = tempfile::Builder::new()
        .prefix(".fracture-managed-v1-new-")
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
            .prefix(".fracture-managed-v1-old-")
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
            version: MANAGED_INITIAL_VERSION.into(),
            lang: Lang::Ru.code().into(),
            desktop: true,
            start: false,
            files: INITIAL_NAMES[..INITIAL_NAMES.len() - 1]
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
        let selected = r"D:\My Apps\fracture-MANAGED-v1";
        assert_eq!(
            uninstall_command(selected).unwrap(),
            r#""D:\My Apps\fracture-MANAGED-v1\Uninstall.exe" --uninstall"#
        );
        assert!(uninstall_command(r"D:\Apps\FRACTURE-v061").is_none());
        assert!(uninstall_command(r"D:\Apps\FRACTURE-v060").is_none());
        assert!(uninstall_command(r"D:\Apps\FRACTURE-v060\FRACTURE-managed-v1").is_none());
        assert!(uninstall_command(r#"D:\bad"token\FRACTURE-managed-v1"#).is_none());
    }

    #[test]
    fn ui_preview_never_targets_previous_bugfix_or_other_preview_dirs() {
        let old = r"D:\Apps\FRACTURE-v0625";
        assert!(is_product_folder("FRACTURE-v0625"));
        assert!(!valid_install_destination(old));
        assert!(uninstall_command(old).is_none());
        assert!(!valid_install_destination(r"D:\Apps\FRACTURE-v0625\FRACTURE-managed-v1"));
        assert!(!valid_install_destination(r"D:\Apps\FRACTURE-v063-update-preview2\FRACTURE-managed-v1"));
        let previous=r"Software\Microsoft\Windows\CurrentVersion\Uninstall\OdiumFRACTURE-v0625";
        assert_ne!(THIS_KEY,previous);
        assert!(!previous_release_supported(previous,"0.6.2.5 BugFix"));
        assert!(prior_uninstall_command(previous,"0.6.2.5 BugFix",old).is_none());
    }
    #[test]
    fn preview_setup_never_targets_shared_roots_or_preview_data() {
        assert!(valid_install_destination(r"C:\Users\A\AppData\Local\Programs\FRACTURE-managed-v1"));
        for path in [
            r"C:\Users\A\AppData\Local\FRACTURE\Systems\FRACTURE-managed-v1",
            r"C:\Users\A\AppData\Local\OdiumFileGuard-desktop-preview-1\FRACTURE-managed-v1",
            r"D:\Apps\FRACTURE-v063-ui-preview3\FRACTURE-managed-v1",
            r"D:\Apps\FraCture-v064-desktop-preview2\FRACTURE-managed-v1",
        ] {
            assert!(!valid_install_destination(path), "{path}");
        }
        assert!(!eligible_previous_cleanup_destination(r"C:\Users\A\AppData\Local\FRACTURE", LEGACY_KEY));
        assert!(!eligible_previous_cleanup_destination(r"D:\Apps\FRACTURE", SERIES03_KEY));
        assert!(!eligible_previous_cleanup_destination(r"D:\Apps\FRACTURE", SERIES04_KEY));
        assert!(!eligible_previous_cleanup_destination(r"D:\Apps\FRACTURE\Systems\FRACTURE-v062", SERIES062_KEY));
        assert!(!eligible_previous_cleanup_destination(r"C:\Users\A\AppData\Local\OdiumFileGuard-desktop-preview-1\FRACTURE-v062", SERIES062_KEY));
        assert!(eligible_previous_cleanup_destination(r"D:\Apps\FRACTURE-v062", SERIES062_KEY));
    }
    #[test]
    fn preserves_immediately_previous_preview() {
        let prior = r"C:\Users\A\AppData\Local\Programs\FRACTURE-v065-preview1";
        let prior_key = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\OdiumFRACTURE-v065-preview1";
        assert!(is_product_folder("FRACTURE-v065-preview1"));
        assert_ne!(THIS_KEY, prior_key);
        assert!(!PREVIOUS_KEYS.contains(&prior_key));
        assert!(!previous_release_supported(prior_key, "0.6.5-preview.1"));
        assert!(!valid_install_destination(prior));
        assert!(uninstall_command(prior).is_none());
        assert!(!eligible_previous_cleanup_destination(prior, prior_key));
        assert!(prior_uninstall_command(prior_key, "0.6.5-preview.1", prior).is_none());
        assert!(!valid_install_destination(r"D:\Apps\FRACTURE-v065-preview1\FRACTURE-managed-v1"));
        assert!(!eligible_previous_cleanup_destination(r"D:\Apps\FRACTURE-v065-preview1\FRACTURE-v062", SERIES062_KEY));
    }
    #[test]
    fn separate_managed_install_preserves_both_previews() {
        for old in ["FRACTURE-v065-preview1", "FRACTURE-v065-preview2"] {
            let prior = format!(r"C:\Users\A\AppData\Local\Programs\{old}");
            let key = format!(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Odium{old}");
            assert!(is_product_folder(old));
            assert_ne!(THIS_KEY,key);
            assert!(!PREVIOUS_KEYS.contains(&key.as_str()));
            assert!(!valid_install_destination(&prior));
            assert!(uninstall_command(&prior).is_none());
            assert!(!eligible_previous_cleanup_destination(&prior,&key));
            assert!(!valid_install_destination(&format!(r"{prior}\{INSTALL_FOLDER}")));
        }
    }
    #[test]
    fn initial_marker_exact_and_only_lowercase_hash() {
        let h="a".repeat(64);
        let raw=managed_marker(&h,73).unwrap();
        assert_eq!(String::from_utf8(raw.clone()).unwrap(), format!(r#"{{"schema":1,"product":"FRACTURE-managed-v1","initial_version":"0.6.6.0","initial_sha256":"{h}","initial_size":73}}"#));
        assert!(managed_marker(&h.to_uppercase(),73).is_err());
        assert!(managed_marker(&h,0).is_err());
        assert!(managed_marker(&h,MAX_BLOB+1).is_err());
        assert!(!INITIAL_NAMES.contains(&CURRENT_ENVELOPE));
        assert!(is_owned_name(CURRENT_ENVELOPE));
        assert!(!is_owned_name("update-current.manifest"));
        assert!(!is_owned_name("update-current.sig"));
        assert!(!is_owned_name("foreign.txt"));
    }
    #[test]
    fn managed_uninstall_app_authority_fail_closed() {
        let original=b"initial benign fixture";
        let sha=digest(original);
        let size=original.len() as u64;
        assert_eq!(managed_current_authority(&sha,size,original,None,MANAGED_INITIAL_VERSION).unwrap(),vec![Owned::of("FRACTURE.exe",original)]);
        assert!(managed_current_authority(&sha,size,b"changed",None,MANAGED_INITIAL_VERSION).is_err());
        assert!(managed_current_authority(&sha,size,original,None,"0.6.5.3").is_err());
        assert!(managed_current_authority(&sha,size,original,Some(b"forged"),MANAGED_INITIAL_VERSION).is_err());
        assert!(managed_current_authority(&sha,size,original,Some(&[]),"0.6.5.3").is_err());
        assert!(managed_current_authority(&sha,size+1,original,None,MANAGED_INITIAL_VERSION).is_err());
    }
    #[test]
    fn managed_pending_stage_and_foreign_files_are_preserved() {
        let parent=tempfile::tempdir().unwrap();
        let root=parent.path().join(INSTALL_FOLDER);
        fs::create_dir(&root).unwrap();
        let stage=root.join(crate::signed_update::STAGE_DIR);
        assert!(managed_stage_clear(&root).is_ok());
        fs::create_dir(&stage).unwrap();
        write_new(&stage.join(crate::signed_update::STAGE_JOURNAL),b"interrupted fixture").unwrap();
        assert!(managed_stage_clear(&root).is_err());
        assert_eq!(fs::read(stage.join(crate::signed_update::STAGE_JOURNAL)).unwrap(),b"interrupted fixture");
        // Separate legitimate removal fixture: exact app only, no foreign data.
        let clean=parent.path().join("safe-fixture");
        fs::create_dir(&clean).unwrap();
        let bytes=b"benign owned app fixture";
        write_new(&clean.join("FRACTURE.exe"),bytes).unwrap();
        write_new(&clean.join("foreign.txt"),b"user content").unwrap();
        let owned=managed_current_authority(&digest(bytes),bytes.len() as u64,bytes,None,MANAGED_INITIAL_VERSION).unwrap();
        Removal::begin(&clean,&owned).unwrap().finish().unwrap();
        assert!(path_absent(&clean.join("FRACTURE.exe")).unwrap());
        assert_eq!(fs::read(clean.join("foreign.txt")).unwrap(),b"user content");
        assert!(clean.is_dir());
    }
    #[test]
    fn release_identities_are_disjoint() {
        assert_eq!(VERSION, "0.6.6-preview");
        assert_eq!(DISPLAY_NAME, "FRACTURE Desktop");
        assert_eq!(INSTALL_FOLDER, "FRACTURE-managed-v1");
        assert_eq!(SHORTCUT, "FRACTURE Desktop.lnk");
        assert_eq!(RECOVERY_LOG, "FRACTURE-managed-v1-recovery.log");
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
            SERIES062_KEY,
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
        assert!(version_matches_key(SERIES062_KEY, "0.6.2"));
        assert!(!version_matches_key(SERIES062_KEY, VERSION));
        assert!(previous_release_supported(SERIES062_KEY, "0.6.2"));
        assert!(!previous_release_supported(THIS_KEY, VERSION));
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
        assert!(version_matches_key(THIS_KEY, MANAGED_INITIAL_VERSION));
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
        assert!(!version_matches_key(THIS_KEY, "0.6.2"));
        assert!(!version_matches_key(THIS_KEY, "0.6.2.5 BugFix"));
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
    fn ui_preview_is_not_old_folder_or_descendant() {
        for s in [
            r"C:\Users\A\AppData\Local\Programs\FRACTURE-managed-v1",
            r"D:\Личные\fracture-MANAGED-v1",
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
            r"D:\Apps\FRACTURE-v062",
            r"D:\Apps\FRACTURE-v062\FRACTURE-managed-v1",
            r"D:\Apps\FRACTURE-v061\FRACTURE-managed-v1",
            r"D:\Apps\FRACTURE-v060\FRACTURE-managed-v1",
            r"D:\Apps\FRACTURE-v056\FRACTURE-managed-v1",
            r"D:\Apps\FRACTURE-v055\FRACTURE-managed-v1",
            r"D:\Apps\FRACTURE-v04\FRACTURE-managed-v1",
            r"D:\Apps\FRACTURE-v05\FRACTURE-managed-v1",
            r"D:\Apps\FRACTURE-v051\FRACTURE-managed-v1",
            r"D:\Apps\FRACTURE-v052\FRACTURE-managed-v1",
            r"D:\Apps\FRACTURE-v053\FRACTURE-managed-v1",
            r"D:\Apps\FRACTURE-v054\FRACTURE-managed-v1",
            r"D:\Apps\FRACTU~1\FRACTURE-managed-v1",
            r"D:\Apps\fracture\nested\FRACTURE-managed-v1",
            r"D:\FRACTURE-managed-v1\FRACTURE-managed-v1",
            r"D:\FRACTURE-v01\FRACTURE-managed-v1",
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
            r"D:\Apps\FRACTURE-managed-v1",
            SERIES05_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v051",
            SERIES051_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-managed-v1",
            SERIES051_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v052",
            SERIES052_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-managed-v1",
            SERIES052_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v053",
            SERIES053_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-managed-v1",
            SERIES053_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v054",
            SERIES054_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-managed-v1",
            SERIES054_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v055",
            SERIES055_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-managed-v1",
            SERIES055_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v056",
            SERIES056_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-managed-v1",
            SERIES056_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v060",
            SERIES060_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-managed-v1",
            SERIES060_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v061",
            SERIES061_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-managed-v1",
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
            r"D:\Apps\FRACTURE-managed-v1\FRACTURE-v03",
            SERIES03_KEY
        ));
    }
    #[test]
    fn alias_and_canonical_prior_installation_paths_are_refused() {
        for raw in [
            r"D:\Apps\FRACTU~1\FRACTURE-managed-v1",
            r"D:\Apps\FRACTU~2\nested\FRACTURE-managed-v1",
            r"D:\Apps\fracTURE-v053\FRACTURE-managed-v1",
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
            r"D:\Apps\FRACTURE-managed-v1",
            SERIES053_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v054",
            SERIES054_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-managed-v1",
            SERIES054_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v055",
            SERIES055_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-managed-v1",
            SERIES055_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v056",
            SERIES056_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-managed-v1",
            SERIES056_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v060",
            SERIES060_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-managed-v1",
            SERIES060_KEY
        ));
        assert!(valid_previous_destination(
            r"D:\Apps\FRACTURE-v061",
            SERIES061_KEY
        ));
        assert!(!valid_previous_destination(
            r"D:\Apps\FRACTURE-managed-v1",
            SERIES061_KEY
        ));
        // Native preflight canonicalizes the pinned parent first, then reuses these exact checks.
        let expanded = r"D:\Apps\FRACTURE-v054\FRACTURE-managed-v1";
        assert!(!valid_install_destination(expanded));
    }
    #[test]
    fn path_hazards_and_long_names_are_rejected() {
        assert!(valid_local_path(r"C:\"));
        for s in [
            r"C:relative\FRACTURE-managed-v1",
            r"C:\Apps\COM¹\FRACTURE-managed-v1",
            r"C:\Apps\NUL .txt\FRACTURE-managed-v1",
            r"C:\Apps\FRACTURE-managed-v1.",
            r"C:\Apps\FRACTURE-managed-v1 ",
            r"C:\Windows\FRACTURE-managed-v1",
            r"C:\Apps\x:ads\FRACTURE-managed-v1",
            r"\\server\share\FRACTURE-managed-v1",
            r"\\?\C:\Apps\FRACTURE-managed-v1",
        ] {
            assert!(!valid_install_destination(s), "{s}");
        }
        let bidi = format!("C:\\App{}s\\FRACTURE-managed-v1", '\u{202e}');
        assert!(!valid_install_destination(&bidi));
        let long = format!("C:\\{}\\FRACTURE-managed-v1", "a".repeat(205));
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
            files: INITIAL_NAMES[..INITIAL_NAMES.len() - 1]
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
        m.version = "0.6.2".into();
        assert!(!expected_manifest_shape(&m));
        m.version = MANAGED_INITIAL_VERSION.into();
        assert!(expected_manifest_shape(&m));
    }
    #[test]
    fn all_registration_subsets_are_paginated_and_buttons_fit() {
        for mask in 0..(1usize << PREVIOUS_KEYS.len()) {
            let count = mask.count_ones() as usize;
            let mut seen = Vec::new();
            for page in 0..prior_page_count(count) {
                let mut end = 0;
                for slot in 0..PRIOR_PAGE_SIZE {
                    let Some(i) = prior_view_index(count, page, slot) else {
                        continue;
                    };
                    seen.push(i);
                    let c = prior_card_geometry(slot).unwrap();
                    assert!(c.top >= end && c.bottom < 492);
                    end = c.bottom;
                    for dpi in [64, 96, 120, 144, 192] {
                        let (x, y, w, h) = c.cleanup_button();
                        assert!(
                            scale_ui(dpi, x) >= scale_ui(dpi, c.left)
                                && scale_ui(dpi, y) >= scale_ui(dpi, c.top)
                        );
                        assert!(
                            scale_ui(dpi, x + w) <= scale_ui(dpi, c.right)
                                && scale_ui(dpi, y + h) <= scale_ui(dpi, c.bottom)
                        );
                    }
                }
            }
            assert_eq!(seen, (0..count).collect::<Vec<_>>());
        }
        assert_eq!(prior_page_count(13), 4);
        assert_eq!(prior_view_index(13, 3, 0), Some(12));
        assert_eq!(prior_view_index(13, 3, 1), None);
    }
    #[test]
    fn release_cleanup_requires_complete_single_variant_and_exact_json() {
        let key_of = |v: &str| {
            PREVIOUS_KEYS
                .iter()
                .copied()
                .find(|k| version_matches_key(k, v))
                .unwrap()
        };
        for r in crate::prior_releases::RELEASES {
            let key = key_of(r.version);
            for lang in ["ru", "en"] {
                for desktop in [false, true] {
                    for start in [false, true] {
                        let m = Manifest {
                            product: "FRACTURE".into(),
                            version: r.version.into(),
                            lang: lang.into(),
                            desktop,
                            start,
                            files: exact_release_files(&r, lang),
                        };
                        let bytes = serde_json::to_vec_pretty(&m).unwrap();
                        let (owned, d, s) =
                            verified_prior_manifest(key, r.version, lang.as_bytes(), &bytes)
                                .unwrap();
                        assert_eq!((d, s), (desktop, start));
                        assert_eq!(owned.len(), m.files.len() + 1);
                        assert!(
                            !verified_prior_manifest(THIS_KEY, r.version, lang.as_bytes(), &bytes)
                                .is_ok()
                        );
                        assert!(!verified_prior_manifest(key, r.version, b"bad", &bytes).is_ok());
                        let mut changed = bytes.clone();
                        changed.push(b' ');
                        assert!(
                            verified_prior_manifest(key, r.version, lang.as_bytes(), &changed)
                                .is_err()
                        );
                    }
                }
            }
        }
        let rs: Vec<_> = crate::prior_releases::RELEASES
            .iter()
            .filter(|r| r.version == "0.5.0")
            .collect();
        assert_eq!(rs.len(), 2);
        let mut combined = exact_release_files(rs[0], "ru");
        combined[1].sha256 = rs[1].uninstaller.into();
        let m = Manifest {
            product: "FRACTURE".into(),
            version: "0.5.0".into(),
            lang: "ru".into(),
            desktop: false,
            start: false,
            files: combined,
        };
        assert!(
            verified_prior_manifest(
                SERIES05_KEY,
                "0.5.0",
                b"ru",
                &serde_json::to_vec_pretty(&m).unwrap()
            )
            .is_err()
        );
        assert!(!previous_release_supported(SERIES062_KEY, "0.6.1"));
        assert_eq!(
            prior_shortcut_name(SERIES05_KEY, "0.5.0").unwrap(),
            "FRACTURE v0.5.lnk"
        );
        assert_eq!(
            prior_display_name(SERIES04_KEY, "0.4.0").as_deref(),
            Some("FRACTURE v0.4")
        );
        assert_eq!(
            prior_display_name(SERIES062_KEY, "0.6.2").as_deref(),
            Some("FRACTURE v0.6.2")
        );
        assert_eq!(prior_display_name(SERIES062_KEY, "0.6.1"), None);
        assert_eq!(prior_version_label(SERIES062_KEY, "0.6.1"), "0.6.2 · ?");
        assert_eq!(prior_version_label(SERIES062_KEY, "0.6.2"), "0.6.2");
        assert!(
            prior_uninstall_command(SERIES062_KEY, "0.6.2", r"D:\Apps\FRACTURE-v062")
                .unwrap()
                .ends_with(" --uninstall")
        );
        assert!(
            prior_uninstall_command(SERIES062_KEY, "0.6.2", r"D:\Apps\FRACTURE-managed-v1").is_none()
        );
    }
    /// Opt-in developer QA: copy exact released v062 package bytes into an
    /// ephemeral fixture, verify them through the same cleanup entry points,
    /// reject a changed owned file, restore it, and remove ONLY the exact set.
    /// The original released artifacts and any user files are never touched.
    #[test]
    #[ignore = "requires developer-generated fixture from the exact released v062 archives"]
    fn actual_v062_payload_fixture_cleanup() {
        let fixture =
            PathBuf::from(std::env::var_os("FRACTURE_PRIOR_FIXTURE").expect("fixture path"));
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("FRACTURE-v062");
        fs::create_dir(&root).unwrap();
        let json = fs::read(fixture.join("installation.json")).unwrap();
        let marker = fs::read(fixture.join("installed-language.txt")).unwrap();
        let (owned, _, _) =
            verified_prior_manifest(SERIES062_KEY, "0.6.2", &marker, &json).unwrap();
        for f in &owned {
            let data = fs::read(fixture.join(&f.name)).unwrap();
            write_new(&root.join(&f.name), &data).unwrap();
        }
        verify_set(&root, &owned).unwrap();
        write_new(&root.join("personal-report.txt"), b"keep this report").unwrap();
        let readme = root.join("README.md");
        let original = fs::read(&readme).unwrap();
        fs::write(&readme, b"modified").unwrap();
        assert!(Removal::begin(&root, &owned).is_err());
        assert!(root.join("FRACTURE.exe").exists());
        fs::write(&readme, &original).unwrap();
        let mut removal = Removal::begin(&root, &owned).unwrap();
        removal.restore().unwrap();
        verify_set(&root, &owned).unwrap();
        Removal::begin(&root, &owned).unwrap().finish().unwrap();
        assert!(
            owned
                .iter()
                .all(|f| path_absent(&root.join(&f.name)).unwrap())
        );
        assert_eq!(
            fs::read(root.join("personal-report.txt")).unwrap(),
            b"keep this report"
        );
    }
    #[test]
    fn unknown_named_streams_prevent_removal() {
        assert!(known_owned_streams(&[("::$DATA".into(), 10)]));
        assert!(known_owned_streams(&[
            ("::$DATA".into(), 10),
            (":Zone.Identifier:$DATA".into(), 35)
        ]));
        assert!(!known_owned_streams(&[
            ("::$DATA".into(), 10),
            (":report:$DATA".into(), 1)
        ]));
        assert!(!known_owned_streams(&[
            ("::$DATA".into(), 10),
            (":Zone.Identifier:$DATA".into(), 8192)
        ]));
        assert!(!known_owned_streams(&[]));
    }
    #[test]
    #[cfg(unix)]
    fn hardlinked_owned_file_is_never_removed() {
        let t = tempfile::tempdir().unwrap();
        let a = t.path().join("FRACTURE.exe");
        let b = t.path().join("personal.txt");
        write_new(&a, b"same bytes").unwrap();
        fs::hard_link(&a, &b).unwrap();
        assert!(read_bounded(&a).is_err());
        assert_eq!(fs::read(&b).unwrap(), b"same bytes");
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
        let entries = INITIAL_NAMES.map(|n| (n, b"fixture".as_slice(), h.as_str()));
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
        let entries = INITIAL_NAMES.map(|n| (n, b"fixture".as_slice(), h.as_str()));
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

#[cfg(test)]mod destination_field_tests{
 use super::*;
 #[test]fn path_field_fits_location_and_review_at_common_dpi(){
  for dpi in [64,96,120,144,192,240] {for review in [false,true]{
   let scale=|v|scale_ui(dpi,v);let(x,y,w,h)=destination_field_geometry(review);
   let field=(scale(x),scale(y),scale(x+w),scale(y+h));
   assert!(field.0>=scale(244)&&field.2<=scale(871));
   assert!(field.1>=scale(190)&&field.3<=scale(if review{290}else{322}));
   assert!(field.2-field.0>=scale(470)&&field.3-field.1>=scale(51));
   if !review{assert!(field.2<scale(750),"Browse button does not overlap field");}
   assert!(field.3<scale(548),"path field cannot cover navigation");
  }}
 }
}
