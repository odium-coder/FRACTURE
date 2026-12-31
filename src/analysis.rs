use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::File;
#[cfg(not(windows))]
use std::fs::OpenOptions;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_FILE: u64 = 256 * 1024 * 1024;
pub const MAX_PREFIX: usize = 1024 * 1024;
const CHUNK: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Pe,
    Mz,
    Zip,
    Pdf,
    Elf,
    Png,
    Jpeg,
    Ole,
    ShellLink,
    Text,
    Unknown,
}

/// Static observations only; none attest to executable validity or safety.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PeProblem {
    DosHeaderTruncated,
    InvalidPeOffset,
    HeaderOutsideFile,
    HeaderOutsidePrefix,
    InvalidPeSignature,
    InvalidOptionalHeader,
    InvalidDirectoryCount,
    InvalidSectionCount,
    InvalidSectionLayout,
    OverlappingRawSections,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TableState {
    Absent,
    Present,
    OutsidePrefix,
    Malformed,
    LimitReached,
    ReadError,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PeNote {
    UnusualAlignment,
    VirtualRangeOutsideImage,
    OverlappingVirtualSections,
    EntryPointOutsideExecutableSection,
    EntryPointNotRawBacked,
    EntryPointAmbiguous,
    WritableExecutableSection,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionStatus {
    Matches,
    Mismatch,
    Unvalidated,
    Unrecognized,
    NoExtension,
}
/// Classification of the declared entry RVA only, not a loader verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryStatus {
    NotDeclared,
    InHeaders,
    OutsideImage,
    Unmapped,
    Ambiguous,
    NonExecutableSection,
    VirtualOnly,
    ExecutableRawBacked,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OverlayMagic {
    NotRead,
    Mz,
    Zip,
    Pdf,
    Elf,
    Gzip,
    SevenZip,
    Rar,
    Other,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PeOverlay {
    pub offset: u64,
    pub size: u64,
    /// Declared certificate range intersection, never an assertion of a signature.
    pub declared_certificate_bytes: Option<u64>,
    pub bytes_outside_declared_certificate: Option<u64>,
    pub sample_bytes: u64,
    pub sample_complete: bool,
    pub sample_entropy_hundredths: Option<u16>,
    pub leading_magic: OverlayMagic,
    pub sample_state: TableState,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FilenameObservation {
    ExecutableLookingSuffix,
    DoubleExtension,
    HiddenFormatting,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PeSection {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub read: bool,
    pub write: bool,
    pub execute: bool,
    /// Only present if this section's complete raw range is in the bounded prefix.
    pub entropy_hundredths: Option<u16>,
}
/// Exact declared API names from the import lookup table, not evidence of calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportClass {
    Network,
    Process,
    ProtectedData,
    Registry,
    FileOperations,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ImportObservation {
    pub library: String,
    pub function: String,
    pub class: ImportClass,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PeImportFunctions {
    pub status: TableState,
    pub named_entries: u32,
    pub ordinal_entries: u32,
    pub libraries_without_lookup: u32,
    pub observations: Vec<ImportObservation>,
}
impl PeImportFunctions {
    fn new(status: TableState) -> Self {
        Self {
            status,
            named_entries: 0,
            ordinal_entries: 0,
            libraries_without_lookup: 0,
            observations: Vec::new(),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Pe {
    pub machine: u16,
    pub sections: u16,
    pub bitness: u8,
    pub dll: bool,
    pub subsystem: u16,
    pub certificate_table_present: bool,
    pub data_after_sections: Option<u64>,
    pub overlay: Option<PeOverlay>,
    pub header_size: u32,
    pub entry_point_rva: u32,
    pub entry_point_status: EntryStatus,
    pub entry_point_section: Option<String>,
    pub entry_point_file_offset: Option<u64>,
    pub executable_image_declared: bool,
    pub additional_metadata_bytes: u64,
    pub additional_metadata_reads: u32,
    pub import_range: Option<(u32, u32)>,
    pub certificate_state: TableState,
    pub certificate_range: Option<(u32, u32)>,
    pub import_state: TableState,
    pub import_libraries: Vec<String>,
    pub import_functions: PeImportFunctions,
    pub timestamp: u32,
    pub size_of_image: u32,
    pub aslr_declared: bool,
    pub nx_declared: bool,
    pub cfg_declared: bool,
    pub high_entropy_va_declared: bool,
    pub section_details: Vec<PeSection>,
    pub notes: Vec<PeNote>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ZipStatus {
    Complete,
    PartialLimit,
    UnsupportedZip64,
    UnsupportedMultiDisk,
    UnsupportedDirectory,
    Malformed,
    ReadError,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ZipEntryKind {
    File,
    Directory,
    Link,
    Special,
}
#[derive(Clone, Debug, Serialize)]
pub struct ZipEntry {
    pub name: String,
    pub kind: ZipEntryKind,
    pub method: u16,
    pub compressed: u64,
    pub uncompressed: u64,
    pub encrypted: bool,
    pub unsafe_path: bool,
    pub executable_suffix: bool,
    pub approximate_name: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ZipLocalStatus {
    NotChecked,
    Complete,
    PartialLimit,
    Inconsistent,
    ReadError,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ZipLocalChecks {
    pub status: ZipLocalStatus,
    pub checked_entries: u32,
    pub consistent_entries: u32,
    pub mismatched_entries: u32,
    pub overlapping_ranges: u32,
}
impl ZipLocalChecks {
    fn new() -> Self {
        Self {
            status: ZipLocalStatus::NotChecked,
            checked_entries: 0,
            consistent_entries: 0,
            mismatched_entries: 0,
            overlapping_ranges: 0,
        }
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct ZipInventory {
    pub status: ZipStatus,
    pub declared_entries: Option<u32>,
    pub inspected_entries: u32,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
    pub encrypted_entries: u32,
    pub unsafe_paths: u32,
    pub links_or_special: u32,
    pub executable_suffixes: u32,
    pub approximate_names: u32,
    pub directories: u32,
    pub displayed_entries: Vec<ZipEntry>,
    pub local_headers: ZipLocalChecks,
    /// Collisions by conservative ASCII case folding and slash normalization.
    pub path_collisions: u32,
    /// Declared >= 16 MiB uncompressed AND >=100:1 expansion, or zero compressed.
    pub large_expansion_entries: u32,
}
impl ZipInventory {
    fn new(status: ZipStatus) -> Self {
        Self {
            status,
            declared_entries: None,
            inspected_entries: 0,
            compressed_bytes: 0,
            uncompressed_bytes: 0,
            encrypted_entries: 0,
            unsafe_paths: 0,
            links_or_special: 0,
            executable_suffixes: 0,
            approximate_names: 0,
            directories: 0,
            displayed_entries: Vec::new(),
            local_headers: ZipLocalChecks::new(),
            path_collisions: 0,
            large_expansion_entries: 0,
        }
    }
}
/// Bounded text metadata; none of these fields imply executable behavior.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TextEncoding {
    Utf8,
    Utf8Bom,
    Utf16LeBom,
    Utf16BeBom,
    Utf32LeBom,
    Utf32BeBom,
    Unknown,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TextStatus {
    Complete,
    PrefixLimit,
    InvalidEncoding,
    NonText,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptFamily {
    PowerShell,
    WindowsBatch,
    JavaScript,
    VbScript,
    WindowsScriptHost,
    HtmlApplication,
    Python,
    PosixShell,
    RegistryFile,
    InternetShortcut,
    Ruby,
    Perl,
    UnknownInterpreter,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptDeclaration {
    Shebang,
    PowerShellRequires,
    BatchHeader,
    RegistryHeader,
    InternetShortcutHeader,
    WindowsScriptMarkup,
    HtmlApplicationMarkup,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptIndicator {
    Network,
    Process,
    EncodedData,
    DynamicEvaluation,
    Persistence,
    CredentialWords,
    FileMutation,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptCombination {
    NetworkAndProcess,
    EncodedAndEvaluation,
    PersistenceAndProcess,
    CredentialWordsAndNetwork,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TextInspection {
    pub encoding: TextEncoding,
    pub status: TextStatus,
    pub inspected_bytes: usize,
    pub extension_family: Option<ScriptFamily>,
    pub declaration_family: Option<ScriptFamily>,
    pub declaration: Option<ScriptDeclaration>,
    pub script_vocabulary_checked: bool,
    pub indicators: Vec<ScriptIndicator>,
    pub combinations: Vec<ScriptCombination>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellLinkStatus {
    NotRecognized,
    LengthChecked,
    OutsidePrefix,
    Malformed,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ShellLinkInspection {
    pub status: ShellLinkStatus,
    pub inspected_bytes: usize,
    pub header_flags: Option<u32>,
    pub target_id_list: bool,
    pub link_info: bool,
    pub relative_path: bool,
    pub working_directory: bool,
    pub arguments: bool,
    pub icon_location: bool,
    pub unicode_strings: bool,
    pub network_location_declared: Option<bool>,
    pub argument_characters: Option<u16>,
    pub reserved_nonzero: bool,
}
#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub filename: String,
    pub size: u64,
    pub sha256: String,
    pub kind: Kind,
    pub pe: Option<Pe>,
    pub pe_problem: Option<PeProblem>,
    pub disassembly: Option<crate::disasm::DisasmReport>,
    pub zip_inventory: Option<ZipInventory>,
    pub text_inspection: Option<TextInspection>,
    pub shell_link: Option<ShellLinkInspection>,
    pub filename_extension: String,
    pub filename_observations: Vec<FilenameObservation>,
    pub extension_status: ExtensionStatus,
    pub entropy_hundredths: Option<u16>,
    pub indicators: Vec<&'static str>,
    pub known_sample: Option<&'static str>,
    pub inspected_prefix_bytes: usize,
    pub analyzed_unix: u64,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

pub fn open_input(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    let file = crate::paths::open_local_file(path)?;
    #[cfg(not(windows))]
    let file = {
        let before = std::fs::symlink_metadata(path)?;
        if !before.file_type().is_file() {
            return Err(invalid(
                "Select a regular local file; links are not accepted",
            ));
        }
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // O_NOFOLLOW | O_NONBLOCK. Reject FIFOs/devices from the opened handle.
            options.custom_flags(0x20000 | 0x800);
        }
        options.open(path)?
    };
    let md = file.metadata()?;
    if !md.file_type().is_file() || md.len() > MAX_FILE {
        return Err(invalid("Select a regular file up to 256 MiB"));
    }
    Ok(file)
}

struct Contents {
    digest: String,
    total: u64,
    prefix: Vec<u8>,
    tags: Vec<&'static str>,
    entropy: Option<u16>,
}
fn consume(file: &mut File, mut copy: Option<&mut File>) -> io::Result<Contents> {
    let initial = file.metadata()?;
    let initial_modified = initial.modified()?;
    let mut hash = Sha256::new();
    let mut total = 0u64;
    const OVERLAP: usize = 96;
    let mut overlap = 0;
    let mut tags = [false; SIGNATURES.len()];
    let mut histogram = [0u64; 256];
    let mut buf = vec![0u8; CHUNK + OVERLAP];
    let mut prefix = Vec::with_capacity(MAX_PREFIX.min(initial.len() as usize));
    loop {
        let count = file.read(&mut buf[overlap..overlap + CHUNK])?;
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .ok_or_else(|| invalid("Input too large"))?;
        if total > MAX_FILE {
            return Err(invalid("File exceeds the 256 MiB limit"));
        }
        let end = overlap + count;
        hash.update(&buf[overlap..end]);
        if copy.is_none() {
            add_tags(&buf[..end], &mut tags);
            // Count only newly read bytes; overlap is exclusively for string matching.
            for &byte in &buf[overlap..end] {
                histogram[byte as usize] += 1;
            }
        }
        let take = (MAX_PREFIX - prefix.len()).min(count);
        prefix.extend_from_slice(&buf[overlap..overlap + take]);
        if let Some(w) = copy.as_mut() {
            w.write_all(&buf[overlap..end])?;
        }
        overlap = end.min(OVERLAP);
        buf.copy_within(end - overlap..end, 0);
    }
    let after = file.metadata()?;
    if initial.len() != total || after.len() != total || after.modified()? != initial_modified {
        return Err(invalid("File changed while reading; select it again"));
    }
    let tags = SIGNATURES
        .iter()
        .zip(tags)
        .filter_map(|((name, _), seen)| seen.then_some(*name))
        .collect();
    Ok(Contents {
        digest: format!("{:x}", hash.finalize()),
        total,
        prefix,
        tags,
        entropy: histogram_entropy(&histogram, total),
    })
}

pub fn inspect(path: &Path) -> io::Result<Report> {
    // Invalid embedded data must never silently become a no-match result or
    // allow an automatic AV follow-up to proceed on an unassessed digest.
    crate::signatures::catalog().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Embedded FRACTURE signature catalog invalid; analysis stopped",
        )
    })?;
    let mut file = open_input(path)?;
    let before = file.metadata()?;
    let before_modified = before.modified()?;
    let Contents {
        digest: sha256,
        total: size,
        prefix,
        tags,
        entropy,
    } = consume(&mut file, None)?;
    let known_sample = known_sample(&sha256);
    let (mut pe, pe_problem) = if prefix.starts_with(b"MZ") {
        match parse_pe_detailed(&prefix, size) {
            Ok(pe) => (Some(pe), None),
            Err(problem) => (None, Some(problem)),
        }
    } else {
        (None, None)
    };
    if let Some(pe) = pe.as_mut() {
        let mut reader = PeReader::new(&prefix, size, Some(&mut file));
        enrich_pe_metadata(pe, &mut reader);
    }
    let disassembly = pe.as_ref().map(|p| crate::disasm::inspect(&prefix, p));
    let kind = identify(&prefix, size, pe.is_some());
    let zip_inventory = (kind == Kind::Zip).then(|| inspect_zip(&mut file, size));
    let after = file.metadata()?;
    if after.len() != size || before.len() != size || after.modified()? != before_modified {
        return Err(invalid(
            "File changed while reading metadata; select it again",
        ));
    }
    let raw_filename = path.file_name().unwrap_or_default().to_string_lossy();
    let filename_observations = filename_observations(&raw_filename);
    let filename_extension =
        sanitize_display(&path.extension().unwrap_or_default().to_string_lossy(), 32);
    let extension_status = extension_status(&filename_extension, kind);
    let text_inspection = inspect_text(&prefix, size, kind, &filename_extension);
    let shell_link = inspect_shell_link(&prefix, size, &filename_extension);
    Ok(Report {
        filename: sanitize_display(&raw_filename, 180),
        size,
        sha256,
        kind,
        pe,
        pe_problem,
        disassembly,
        zip_inventory,
        text_inspection,
        shell_link,
        filename_extension,
        filename_observations,
        extension_status,
        entropy_hundredths: entropy,
        indicators: tags,
        known_sample,
        inspected_prefix_bytes: prefix.len(),
        analyzed_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    })
}

/// Write a new temporary copy and verify its digest before use by an engine.
/// The caller owns a private TempDir.
pub fn copy_checked(
    source: &Path,
    destination: &Path,
    report: &Report,
    require_pe: bool,
) -> io::Result<()> {
    let mut original = open_input(source)?;
    #[cfg(windows)]
    let mut output = crate::paths::create_local_file(destination)?;
    #[cfg(not(windows))]
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)?;
    let Contents {
        digest,
        total: len,
        prefix,
        ..
    } = consume(&mut original, Some(&mut output))?;
    if digest != report.sha256
        || len != report.size
        || (require_pe && parse_pe(&prefix, len).is_none())
    {
        return Err(invalid("The file differs from the analyzed input"));
    }
    output.sync_all()
}

fn hidden_display(c: char) -> bool {
    c.is_control()
        || matches!(c,'\u{00ad}'|'\u{034f}'|'\u{061c}'|'\u{180e}'|'\u{200b}'..='\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}')
}
pub fn sanitize_display(s: &str, limit: usize) -> String {
    s.chars()
        .filter(|c| !hidden_display(*c))
        .take(limit)
        .collect()
}
fn filename_observations(name: &str) -> Vec<FilenameObservation> {
    let mut findings = Vec::new();
    if name.chars().any(hidden_display) {
        findings.push(FilenameObservation::HiddenFormatting);
    }
    let lower = name.to_ascii_lowercase();
    let mut suffixes = lower.rsplit('.');
    let final_suffix = suffixes.next().unwrap_or("");
    let previous = suffixes.next();
    let executable_like = previous.is_some()
        && matches!(
            final_suffix,
            "exe"
                | "dll"
                | "scr"
                | "com"
                | "sys"
                | "msi"
                | "msp"
                | "bat"
                | "cmd"
                | "ps1"
                | "psm1"
                | "js"
                | "mjs"
                | "cjs"
                | "jse"
                | "vbs"
                | "vbe"
                | "wsf"
                | "wsh"
                | "hta"
                | "lnk"
                | "url"
                | "reg"
                | "jar"
                | "py"
                | "pyw"
                | "sh"
                | "bash"
                | "rb"
                | "pl"
                | "cpl"
                | "ocx"
                | "appx"
                | "msix"
        );
    if executable_like {
        findings.push(FilenameObservation::ExecutableLookingSuffix);
        if previous.is_some_and(|p| {
            matches!(
                p,
                "pdf"
                    | "doc"
                    | "docx"
                    | "xls"
                    | "xlsx"
                    | "ppt"
                    | "pptx"
                    | "jpg"
                    | "jpeg"
                    | "png"
                    | "gif"
                    | "txt"
                    | "csv"
                    | "mp3"
                    | "mp4"
                    | "zip"
                    | "rar"
                    | "7z"
            )
        }) {
            findings.push(FilenameObservation::DoubleExtension);
        }
    }
    findings
}

fn u16_at(data: &[u8], p: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        data.get(p..p.checked_add(2)?)?.try_into().ok()?,
    ))
}
fn u32_at(data: &[u8], p: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(p..p.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn histogram_entropy(counts: &[u64; 256], total: u64) -> Option<u16> {
    if total == 0 {
        return None;
    }
    let sum: u64 = counts.iter().sum();
    // A copying pass deliberately does not collect an entropy histogram.
    if sum != total {
        return None;
    }
    let entropy = counts
        .iter()
        .copied()
        .filter(|&n| n != 0)
        .map(|n| {
            let p = n as f64 / total as f64;
            -p * p.log2()
        })
        .sum::<f64>();
    Some((entropy * 100.0).round().clamp(0.0, 800.0) as u16)
}
fn slice_entropy(bytes: &[u8]) -> Option<u16> {
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    histogram_entropy(&counts, bytes.len() as u64)
}

/// Read a range only from the bounded inspected prefix. Distinguish a physically
/// truncated file from a legitimate header beyond the analysis budget.
fn header_range(data: &[u8], file_size: u64, start: usize, len: usize) -> Result<&[u8], PeProblem> {
    let end = start.checked_add(len).ok_or(PeProblem::HeaderOutsideFile)?;
    if end as u64 > file_size {
        return Err(PeProblem::HeaderOutsideFile);
    }
    data.get(start..end).ok_or(PeProblem::HeaderOutsidePrefix)
}

pub fn parse_pe(data: &[u8], file_size: u64) -> Option<Pe> {
    parse_pe_detailed(data, file_size).ok()
}
pub fn parse_pe_detailed(data: &[u8], file_size: u64) -> Result<Pe, PeProblem> {
    let data = &data[..data
        .len()
        .min(MAX_PREFIX)
        .min(usize::try_from(file_size).unwrap_or(usize::MAX))];
    if !data.starts_with(b"MZ") || file_size < 64 || data.len() < 64 {
        return Err(PeProblem::DosHeaderTruncated);
    }
    let coff = u32_at(data, 0x3c).ok_or(PeProblem::DosHeaderTruncated)? as usize;
    if coff < 0x40 {
        return Err(PeProblem::InvalidPeOffset);
    }
    let header = header_range(data, file_size, coff, 24)?;
    if header.get(..4) != Some(b"PE\0\0") {
        return Err(PeProblem::InvalidPeSignature);
    }
    let table = coff.checked_add(24).ok_or(PeProblem::HeaderOutsideFile)?;
    let size = u16_at(header, 20).ok_or(PeProblem::InvalidOptionalHeader)? as usize;
    let sections = u16_at(header, 6).ok_or(PeProblem::InvalidSectionCount)?;
    if !(1..=96).contains(&sections) {
        return Err(PeProblem::InvalidSectionCount);
    }
    let optional = header_range(data, file_size, table, size)?;
    let (bitness, dir_count_at, dir_at) = match u16_at(optional, 0) {
        Some(0x10b) => (32, 92, 96usize),
        Some(0x20b) => (64, 108, 112usize),
        _ => return Err(PeProblem::InvalidOptionalHeader),
    };
    if optional.len() < dir_at {
        return Err(PeProblem::InvalidOptionalHeader);
    }
    let declared_dirs =
        u32_at(optional, dir_count_at).ok_or(PeProblem::InvalidDirectoryCount)? as usize;
    if declared_dirs > (optional.len() - dir_at) / 8 {
        return Err(PeProblem::InvalidDirectoryCount);
    }
    let dir = |n: usize| -> Option<(u32, u32)> {
        if n >= declared_dirs {
            return None;
        }
        let offset = dir_at.checked_add(n.checked_mul(8)?)?;
        Some((u32_at(optional, offset)?, u32_at(optional, offset + 4)?))
    };
    let hdr_size = u32_at(optional, 60).ok_or(PeProblem::InvalidOptionalHeader)?;
    let size_of_image = u32_at(optional, 56).ok_or(PeProblem::InvalidOptionalHeader)?;
    let flags = u16_at(header, 22).ok_or(PeProblem::InvalidOptionalHeader)?;
    let dll_flags = u16_at(optional, 70).ok_or(PeProblem::InvalidOptionalHeader)?;
    let ranges = table
        .checked_add(size)
        .ok_or(PeProblem::InvalidSectionLayout)?;
    let section_table_len = (sections as usize)
        .checked_mul(40)
        .ok_or(PeProblem::InvalidSectionLayout)?;
    let sections_end = ranges
        .checked_add(section_table_len)
        .ok_or(PeProblem::InvalidSectionLayout)?;
    if sections_end as u64 > hdr_size as u64
        || hdr_size as u64 > file_size
        || size_of_image < hdr_size
    {
        return Err(PeProblem::InvalidSectionLayout);
    }
    let sections_data = header_range(data, file_size, ranges, section_table_len)?;
    let mut max_data = hdr_size as u64;
    let mut raw_ranges = Vec::with_capacity(sections as usize);
    let mut virtual_ranges = Vec::with_capacity(sections as usize);
    let mut section_details = Vec::with_capacity(sections as usize);
    let mut notes = Vec::new();
    let mut note = |n| {
        if !notes.contains(&n) {
            notes.push(n)
        }
    };
    let section_alignment = u32_at(optional, 32).unwrap_or(0);
    let file_alignment = u32_at(optional, 36).unwrap_or(0);
    if !section_alignment.is_power_of_two()
        || !file_alignment.is_power_of_two()
        || section_alignment < file_alignment
        || (file_alignment < 512 && section_alignment != file_alignment)
        || file_alignment > 65536
    {
        note(PeNote::UnusualAlignment);
    }
    for section in sections_data.chunks_exact(40) {
        let raw_size = u32_at(section, 16).ok_or(PeProblem::InvalidSectionLayout)?;
        let raw_offset = u32_at(section, 20).ok_or(PeProblem::InvalidSectionLayout)?;
        let virtual_size = u32_at(section, 8).ok_or(PeProblem::InvalidSectionLayout)?;
        let virtual_address = u32_at(section, 12).ok_or(PeProblem::InvalidSectionLayout)?;
        let access = u32_at(section, 36).ok_or(PeProblem::InvalidSectionLayout)?;
        let end = raw_offset as u64 + raw_size as u64;
        if raw_size != 0 {
            if raw_offset < hdr_size || end > file_size {
                return Err(PeProblem::InvalidSectionLayout);
            }
            raw_ranges.push((raw_offset as u64, end));
            max_data = max_data.max(end);
            if file_alignment != 0
                && (raw_offset % file_alignment != 0 || raw_size % file_alignment != 0)
            {
                note(PeNote::UnusualAlignment);
            }
        }
        let mapped = virtual_size.max(raw_size) as u64;
        if mapped != 0 {
            let end = virtual_address as u64 + mapped;
            if virtual_address < hdr_size || end > size_of_image as u64 {
                note(PeNote::VirtualRangeOutsideImage);
            }
            virtual_ranges.push((virtual_address as u64, end));
            if section_alignment != 0 && virtual_address % section_alignment != 0 {
                note(PeNote::UnusualAlignment);
            }
        }
        let readable = access & 0x40000000 != 0;
        let writable = access & 0x80000000 != 0;
        let executable = access & 0x20000000 != 0;
        if writable && executable {
            note(PeNote::WritableExecutableSection);
        }
        let name = &section[..section[..8].iter().position(|&x| x == 0).unwrap_or(8)];
        let name = sanitize_display(&String::from_utf8_lossy(name), 8);
        section_details.push(PeSection {
            name,
            virtual_address,
            virtual_size,
            raw_offset,
            raw_size,
            read: readable,
            write: writable,
            execute: executable,
            entropy_hundredths: None,
        });
    }
    raw_ranges.sort_unstable();
    if raw_ranges.windows(2).any(|r| r[1].0 < r[0].1) {
        return Err(PeProblem::OverlappingRawSections);
    }
    for section in &mut section_details {
        if section.raw_size != 0 {
            // Raw ranges are nonoverlapping, so the total entropy work is
            // at most MAX_PREFIX bytes; malformed overlaps cannot multiply it.
            let end = section.raw_offset as u64 + section.raw_size as u64;
            section.entropy_hundredths = usize::try_from(end)
                .ok()
                .and_then(|end| data.get(section.raw_offset as usize..end))
                .and_then(slice_entropy);
        }
    }
    virtual_ranges.sort_unstable();
    if virtual_ranges.windows(2).any(|r| r[1].0 < r[0].1) {
        note(PeNote::OverlappingVirtualSections);
    }
    let entry = u32_at(optional, 16).ok_or(PeProblem::InvalidOptionalHeader)?;
    let (entry_status, entry_section, entry_offset) =
        classify_entry(entry, hdr_size, size_of_image, &section_details);
    match entry_status {
        EntryStatus::NotDeclared | EntryStatus::ExecutableRawBacked => (),
        EntryStatus::Ambiguous => note(PeNote::EntryPointAmbiguous),
        EntryStatus::VirtualOnly => note(PeNote::EntryPointNotRawBacked),
        _ => note(PeNote::EntryPointOutsideExecutableSection),
    }
    let certificate_range = dir(4).filter(|&(start, len)| start != 0 || len != 0);
    let import_range = dir(1).filter(|&(a, b)| a != 0 || b != 0);
    let mut reader = PeReader::new(data, file_size, None);
    let certificate_state =
        check_certificate_table(&mut reader, hdr_size, &raw_ranges, certificate_range);
    let (import_state, import_libraries) = read_import_libraries(
        &mut reader,
        hdr_size,
        size_of_image,
        &section_details,
        import_range,
    );
    let import_functions = read_import_functions(
        &mut reader,
        hdr_size,
        size_of_image,
        &section_details,
        import_range,
        bitness,
    );
    let overlay = file_size
        .checked_sub(max_data)
        .filter(|&n| n > 0)
        .map(|size| PeOverlay {
            offset: max_data,
            size,
            declared_certificate_bytes: None,
            bytes_outside_declared_certificate: None,
            sample_bytes: 0,
            sample_complete: false,
            sample_entropy_hundredths: None,
            leading_magic: OverlayMagic::NotRead,
            sample_state: TableState::OutsidePrefix,
        });
    Ok(Pe {
        machine: u16_at(header, 4).ok_or(PeProblem::InvalidOptionalHeader)?,
        sections,
        bitness,
        dll: flags & 0x2000 != 0,
        subsystem: u16_at(optional, 68).ok_or(PeProblem::InvalidOptionalHeader)?,
        certificate_table_present: matches!(
            certificate_state,
            TableState::Present
                | TableState::OutsidePrefix
                | TableState::LimitReached
                | TableState::ReadError
        ),
        data_after_sections: file_size.checked_sub(max_data).filter(|&x| x > 0),
        overlay,
        header_size: hdr_size,
        entry_point_rva: entry,
        entry_point_status: entry_status,
        entry_point_section: entry_section,
        entry_point_file_offset: entry_offset,
        executable_image_declared: flags & 0x0002 != 0,
        additional_metadata_bytes: 0,
        additional_metadata_reads: 0,
        import_range,
        certificate_state,
        certificate_range,
        import_state,
        import_libraries,
        import_functions,
        timestamp: u32_at(header, 8).ok_or(PeProblem::InvalidOptionalHeader)?,
        size_of_image,
        aslr_declared: dll_flags & 0x0040 != 0,
        nx_declared: dll_flags & 0x0100 != 0,
        cfg_declared: dll_flags & 0x4000 != 0,
        high_entropy_va_declared: dll_flags & 0x0020 != 0,
        section_details,
        notes,
    })
}

/// The extra reads share the immutable-by-policy opened input handle. A read
/// budget in bytes AND operations bounds metadata lookups even for hostile RVAs.
const PE_EXTRA_READ_BUDGET: u64 = 256 * 1024;
const PE_EXTRA_READ_COUNT: u32 = 512;
const PE_OVERLAY_HALF_SAMPLE: usize = 64 * 1024;
struct PeReader<'a> {
    prefix: &'a [u8],
    file_size: u64,
    file: Option<&'a mut File>,
    attempted: u64,
    bytes_read: u64,
    reads: u32,
}
impl<'a> PeReader<'a> {
    fn new(prefix: &'a [u8], file_size: u64, file: Option<&'a mut File>) -> Self {
        Self {
            prefix,
            file_size,
            file,
            attempted: 0,
            bytes_read: 0,
            reads: 0,
        }
    }
    fn read(
        &mut self,
        offset: u64,
        len: usize,
        partial_prefix: bool,
    ) -> Result<Vec<u8>, TableState> {
        let end = offset
            .checked_add(len as u64)
            .ok_or(TableState::Malformed)?;
        if end > self.file_size {
            return Err(TableState::Malformed);
        }
        if let (Ok(start), Ok(end)) = (usize::try_from(offset), usize::try_from(end)) {
            if let Some(slice) = self.prefix.get(start..end) {
                return Ok(slice.to_vec());
            }
            if self.file.is_none() && partial_prefix {
                if let Some(tail) = self.prefix.get(start..) {
                    return Ok(tail.to_vec());
                }
            }
        }
        let Some(file) = self.file.as_mut() else {
            return Err(TableState::OutsidePrefix);
        };
        if self.reads >= PE_EXTRA_READ_COUNT
            || self
                .attempted
                .checked_add(len as u64)
                .is_none_or(|n| n > PE_EXTRA_READ_BUDGET)
        {
            return Err(TableState::LimitReached);
        }
        self.reads += 1;
        self.attempted += len as u64;
        let mut bytes = vec![0; len];
        file.seek(SeekFrom::Start(offset))
            .and_then(|_| file.read_exact(&mut bytes))
            .map_err(|_| TableState::ReadError)?;
        self.bytes_read += len as u64;
        Ok(bytes)
    }
}
fn classify_entry(
    entry: u32,
    hdr_size: u32,
    image_size: u32,
    sections: &[PeSection],
) -> (EntryStatus, Option<String>, Option<u64>) {
    if entry == 0 {
        return (EntryStatus::NotDeclared, None, None);
    }
    if entry >= image_size {
        return (EntryStatus::OutsideImage, None, None);
    }
    let mut matches = sections.iter().filter(|section| {
        entry >= section.virtual_address
            && (entry as u64)
                < section.virtual_address as u64 + section.virtual_size.max(section.raw_size) as u64
    });
    let section = matches.next();
    if matches.next().is_some() || (entry < hdr_size && section.is_some()) {
        return (EntryStatus::Ambiguous, None, None);
    }
    if entry < hdr_size {
        return (EntryStatus::InHeaders, None, Some(entry as u64));
    }
    let Some(section) = section else {
        return (EntryStatus::Unmapped, None, None);
    };
    let delta = entry - section.virtual_address;
    let offset = (delta < section.raw_size).then_some(section.raw_offset as u64 + delta as u64);
    let status = if offset.is_none() {
        EntryStatus::VirtualOnly
    } else if !section.execute {
        EntryStatus::NonExecutableSection
    } else {
        EntryStatus::ExecutableRawBacked
    };
    (status, Some(section.name.clone()), offset)
}

/// The certificate table directory is a file pointer, not an RVA. Only its
/// bounded record headers are inspected; no Authenticode verification.
fn check_certificate_table(
    reader: &mut PeReader<'_>,
    hdr_size: u32,
    raw_ranges: &[(u64, u64)],
    range: Option<(u32, u32)>,
) -> TableState {
    let Some((offset, len)) = range else {
        return TableState::Absent;
    };
    let start = offset as u64;
    let end = start + len as u64;
    if offset < hdr_size
        || len < 8
        || offset % 8 != 0
        || end > reader.file_size
        || raw_ranges.iter().any(|&(a, b)| start < b && a < end)
    {
        return TableState::Malformed;
    }
    if reader.file.is_none() && end > reader.prefix.len() as u64 {
        return TableState::OutsidePrefix;
    }
    let mut pos = 0u64;
    for _ in 0..128 {
        if pos == len as u64 {
            return TableState::Present;
        }
        if len as u64 - pos < 8 {
            return TableState::Malformed;
        }
        let header = match reader.read(start + pos, 8, false) {
            Ok(h) => h,
            Err(e) => return e,
        };
        let Some(n) = u32_at(&header, 0) else {
            return TableState::Malformed;
        };
        if n < 8 || n as u64 > len as u64 - pos {
            return TableState::Malformed;
        }
        let next = pos + ((n as u64 + 7) & !7);
        if next > len as u64 {
            return TableState::Malformed;
        }
        pos = next;
    }
    if pos == len as u64 {
        TableState::Present
    } else {
        TableState::LimitReached
    }
}

/// Unique file-backed mapping. Reject overlapping virtual regions even when
/// only one happens to have file bytes; do not interpret ambiguous RVAs.
fn rva_range(rva: u32, hdr_size: u32, sections: &[PeSection]) -> Option<(usize, usize)> {
    let mut matches = sections.iter().filter(|s| {
        rva >= s.virtual_address
            && (rva as u64) < s.virtual_address as u64 + s.virtual_size.max(s.raw_size) as u64
    });
    let section = matches.next();
    if matches.next().is_some() || (rva < hdr_size && section.is_some()) {
        return None;
    }
    let (offset, span) = if rva < hdr_size {
        (rva as usize, (hdr_size - rva) as usize)
    } else {
        let s = section?;
        let delta = rva - s.virtual_address;
        if delta >= s.raw_size {
            return None;
        }
        let offset = (s.raw_offset as u64 + delta as u64).try_into().ok()?;
        (offset, (s.raw_size - delta) as usize)
    };
    // Stop at the start of ANY other virtual region. A range starting in a
    // unique region must not become ambiguous farther along the same range.
    let end = (rva as u64 + span as u64).min(u32::MAX as u64 + 1);
    let unique_end = sections
        .iter()
        .filter(|s| s.virtual_size.max(s.raw_size) > 0)
        .map(|s| s.virtual_address as u64)
        .filter(|&start| start > rva as u64 && start < end)
        .min()
        .unwrap_or(end);
    Some((offset, usize::try_from(unique_end - rva as u64).ok()?))
}
fn rva_range_in_image(
    rva: u32,
    hdr_size: u32,
    image_size: u32,
    sections: &[PeSection],
) -> Option<(usize, usize)> {
    let remaining = image_size.checked_sub(rva).filter(|&n| n > 0)? as usize;
    let (start, span) = rva_range(rva, hdr_size, sections)?;
    Some((start, span.min(remaining)))
}
/// Read only imported library names, not functions or instructions. A partial
/// result is explicitly marked when the prefix or conservative descriptor cap
/// prevents a complete enumeration.
fn read_import_libraries(
    reader: &mut PeReader<'_>,
    hdr_size: u32,
    image_size: u32,
    sections: &[PeSection],
    range: Option<(u32, u32)>,
) -> (TableState, Vec<String>) {
    const MAX_IMPORTS: usize = 128;
    const MAX_NAME: usize = 256;
    let mut libraries = Vec::new();
    let mut seen = BTreeSet::new();
    let Some((rva, size)) = range else {
        return (TableState::Absent, libraries);
    };
    if rva == 0 && size == 0 {
        return (TableState::Absent, libraries);
    }
    if rva == 0 || size < 20 {
        return (TableState::Malformed, libraries);
    }
    let Some((start, span)) = rva_range_in_image(rva, hdr_size, image_size, sections) else {
        return (TableState::Malformed, libraries);
    };
    if size as usize > span {
        return (TableState::Malformed, libraries);
    }
    for i in 0..MAX_IMPORTS {
        let off = i * 20;
        if off + 20 > size as usize {
            return (TableState::Malformed, libraries);
        }
        let Some(desc_offset) = start.checked_add(off) else {
            return (TableState::Malformed, libraries);
        };
        let desc = match reader.read(desc_offset as u64, 20, false) {
            Ok(d) => d,
            Err(e) => return (e, libraries),
        };
        if desc.iter().all(|&b| b == 0) {
            return (TableState::Present, libraries);
        }
        let Some(name_rva) = u32_at(&desc, 12).filter(|&x| x != 0) else {
            return (TableState::Malformed, libraries);
        };
        let Some((name_offset, name_span)) =
            rva_range_in_image(name_rva, hdr_size, image_size, sections)
        else {
            return (TableState::Malformed, libraries);
        };
        let limit = MAX_NAME.min(name_span);
        let checked = match reader.read(name_offset as u64, limit, true) {
            Ok(d) => d,
            Err(e) => return (e, libraries),
        };
        let Some(nul) = checked.iter().position(|&b| b == 0) else {
            return (
                if checked.len() < limit {
                    TableState::OutsidePrefix
                } else if name_span > limit {
                    TableState::LimitReached
                } else {
                    TableState::Malformed
                },
                libraries,
            );
        };
        let raw = &checked[..nul];
        if raw.is_empty() || !raw.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
            return (TableState::Malformed, libraries);
        }
        let name = sanitize_display(&String::from_utf8_lossy(raw), MAX_NAME);
        if !name.is_empty() && seen.insert(name.to_ascii_lowercase()) {
            libraries.push(name);
        }
    }
    (TableState::LimitReached, libraries)
}

// Microsoft PE format, .idata: import directory, lookup table and hint/name.
// Read only declared, independent ILTs. An absent OriginalFirstThunk is
// explicitly reported; the IAT may be bound and is not interpreted as names.
const PE_IMPORT_FUNCTION_LIMIT: u32 = 512;
const PE_IMPORT_DESCRIPTOR_LIMIT: usize = 128;
const PE_IMPORT_NAME_LIMIT: usize = 256;
fn read_import_name(
    reader: &mut PeReader<'_>,
    hdr_size: u32,
    image_size: u32,
    sections: &[PeSection],
    rva: u32,
    skip: usize,
) -> Result<String, TableState> {
    let (start, span) =
        rva_range_in_image(rva, hdr_size, image_size, sections).ok_or(TableState::Malformed)?;
    let span = span
        .checked_sub(skip)
        .filter(|x| *x > 0)
        .ok_or(TableState::Malformed)?;
    let start = start.checked_add(skip).ok_or(TableState::Malformed)?;
    let limit = PE_IMPORT_NAME_LIMIT.min(span);
    let bytes = reader.read(start as u64, limit, true)?;
    let nul = bytes.iter().position(|&b| b == 0).ok_or_else(|| {
        if bytes.len() < limit {
            TableState::OutsidePrefix
        } else if span > limit {
            TableState::LimitReached
        } else {
            TableState::Malformed
        }
    })?;
    let raw = &bytes[..nul];
    if raw.is_empty() || !raw.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
        return Err(TableState::Malformed);
    }
    String::from_utf8(raw.to_vec()).map_err(|_| TableState::Malformed)
}
fn classify_import(library: &str, function: &str) -> Option<ImportClass> {
    // DLL names are case-insensitive; PE-exported symbol names are case-sensitive.
    // These are ordinary documented API categories, not suspicious call chains.
    let dll = library.to_ascii_lowercase();
    let class = match (dll.as_str(), function) {
        (
            "winhttp.dll",
            "WinHttpOpen" | "WinHttpConnect" | "WinHttpOpenRequest" | "WinHttpSendRequest"
            | "WinHttpReadData",
        )
        | (
            "wininet.dll",
            "InternetOpenA" | "InternetOpenW" | "InternetConnectA" | "InternetConnectW"
            | "HttpOpenRequestA" | "HttpOpenRequestW" | "HttpSendRequestA" | "HttpSendRequestW",
        )
        | ("ws2_32.dll", "connect" | "WSAConnect" | "send" | "WSASend" | "recv" | "WSARecv") => {
            ImportClass::Network
        }
        ("kernel32.dll" | "kernelbase.dll", "CreateProcessA" | "CreateProcessW")
        | (
            "shell32.dll",
            "ShellExecuteA" | "ShellExecuteW" | "ShellExecuteExA" | "ShellExecuteExW",
        ) => ImportClass::Process,
        ("crypt32.dll", "CryptProtectData" | "CryptUnprotectData") => ImportClass::ProtectedData,
        (
            "advapi32.dll",
            "RegCreateKeyExA" | "RegCreateKeyExW" | "RegSetValueExA" | "RegSetValueExW"
            | "RegDeleteValueA" | "RegDeleteValueW" | "RegDeleteKeyA" | "RegDeleteKeyW",
        ) => ImportClass::Registry,
        (
            "kernel32.dll" | "kernelbase.dll",
            "CreateFileA" | "CreateFileW" | "WriteFile" | "DeleteFileA" | "DeleteFileW"
            | "MoveFileA" | "MoveFileW" | "MoveFileExA" | "MoveFileExW",
        ) => ImportClass::FileOperations,
        _ => return None,
    };
    Some(class)
}
fn read_import_functions(
    reader: &mut PeReader<'_>,
    hdr_size: u32,
    image_size: u32,
    sections: &[PeSection],
    range: Option<(u32, u32)>,
    bitness: u8,
) -> PeImportFunctions {
    let mut out = PeImportFunctions::new(TableState::Absent);
    let Some((dir_rva, dir_size)) = range else {
        return out;
    };
    if dir_rva == 0 && dir_size == 0 {
        return out;
    }
    out.status = TableState::Malformed;
    let Some((dir_start, dir_span)) = rva_range_in_image(dir_rva, hdr_size, image_size, sections)
    else {
        return out;
    };
    if dir_rva == 0 || dir_size < 20 || dir_size as usize > dir_span {
        return out;
    }
    let width = match bitness {
        32 => 4usize,
        64 => 8usize,
        _ => return out,
    };
    let ordinal_flag = if width == 4 { 1u64 << 31 } else { 1u64 << 63 };
    let mut seen = BTreeSet::new();
    // Distinguish any unexamined remainder from a successfully terminated ILT.
    let mut status = TableState::LimitReached;
    'descriptors: for i in 0..PE_IMPORT_DESCRIPTOR_LIMIT {
        let at = i * 20;
        if at + 20 > dir_size as usize {
            status = TableState::Malformed;
            break;
        }
        let desc = match reader.read(dir_start as u64 + at as u64, 20, false) {
            Ok(v) => v,
            Err(e) => {
                status = e;
                break;
            }
        };
        if desc.iter().all(|&b| b == 0) {
            status = TableState::Present;
            break;
        }
        let name_rva = u32_at(&desc, 12).unwrap_or(0);
        if name_rva == 0 {
            status = TableState::Malformed;
            break;
        }
        let library = match read_import_name(reader, hdr_size, image_size, sections, name_rva, 0) {
            Ok(n) => n,
            Err(e) => {
                status = e;
                break;
            }
        };
        let ilt_rva = u32_at(&desc, 0).unwrap_or(0);
        if ilt_rva == 0 {
            out.libraries_without_lookup += 1;
            continue;
        }
        let Some((ilt_start, ilt_span)) =
            rva_range_in_image(ilt_rva, hdr_size, image_size, sections)
        else {
            status = TableState::Malformed;
            break;
        };
        let mut offset = 0usize;
        loop {
            if offset.checked_add(width).is_none_or(|end| end > ilt_span) {
                status = TableState::Malformed;
                break 'descriptors;
            }
            let value = match reader.read(ilt_start as u64 + offset as u64, width, false) {
                Ok(v) => {
                    if width == 4 {
                        u32_at(&v, 0).map(u64::from)
                    } else {
                        v.as_slice().try_into().ok().map(u64::from_le_bytes)
                    }
                }
                Err(e) => {
                    status = e;
                    break 'descriptors;
                }
            };
            let Some(value) = value else {
                status = TableState::Malformed;
                break 'descriptors;
            };
            if value == 0 {
                break;
            }
            if out.named_entries + out.ordinal_entries >= PE_IMPORT_FUNCTION_LIMIT {
                status = TableState::LimitReached;
                break 'descriptors;
            }
            if value & ordinal_flag != 0 {
                if value & !(ordinal_flag | 0xffff) != 0 {
                    status = TableState::Malformed;
                    break 'descriptors;
                }
                out.ordinal_entries += 1;
            } else {
                // PE32 and PE32+ name RVAs occupy only the low 31 bits.
                if value > 0x7fff_ffff {
                    status = TableState::Malformed;
                    break 'descriptors;
                }
                let function =
                    match read_import_name(reader, hdr_size, image_size, sections, value as u32, 2)
                    {
                        Ok(n) => n,
                        Err(e) => {
                            status = e;
                            break 'descriptors;
                        }
                    };
                out.named_entries += 1;
                if let Some(class) = classify_import(&library, &function) {
                    if seen.insert((library.to_ascii_lowercase(), function.clone())) {
                        out.observations.push(ImportObservation {
                            library: library.clone(),
                            function,
                            class,
                        });
                    }
                }
            }
            offset += width;
        }
    }
    out.status = status;
    out
}

fn overlay_magic(data: &[u8]) -> OverlayMagic {
    if data.starts_with(b"MZ") {
        OverlayMagic::Mz
    } else if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        OverlayMagic::Zip
    } else if data.starts_with(b"%PDF-") {
        OverlayMagic::Pdf
    } else if data.starts_with(b"\x7fELF") {
        OverlayMagic::Elf
    } else if data.starts_with(b"\x1f\x8b") {
        OverlayMagic::Gzip
    } else if data.starts_with(b"7z\xbc\xaf\x27\x1c") {
        OverlayMagic::SevenZip
    } else if data.starts_with(b"Rar!\x1a\x07") {
        OverlayMagic::Rar
    } else {
        OverlayMagic::Other
    }
}
fn enrich_pe_metadata(pe: &mut Pe, reader: &mut PeReader<'_>) {
    if pe.certificate_state == TableState::OutsidePrefix {
        let ranges = pe
            .section_details
            .iter()
            .filter(|s| s.raw_size > 0)
            .map(|s| (s.raw_offset as u64, s.raw_offset as u64 + s.raw_size as u64))
            .collect::<Vec<_>>();
        pe.certificate_state =
            check_certificate_table(reader, pe.header_size, &ranges, pe.certificate_range);
        pe.certificate_table_present = matches!(
            pe.certificate_state,
            TableState::Present
                | TableState::OutsidePrefix
                | TableState::LimitReached
                | TableState::ReadError
        );
    }
    if pe.import_state == TableState::OutsidePrefix {
        let (status, names) = read_import_libraries(
            reader,
            pe.header_size,
            pe.size_of_image,
            &pe.section_details,
            pe.import_range,
        );
        pe.import_state = status;
        pe.import_libraries = names;
    }
    if let Some(overlay) = pe.overlay.as_mut() {
        // Only attribute the physical intersection of a declared table range,
        // not actual signed contents or trust. A malformed table leaves unknown.
        let intersection = match pe.certificate_state {
            TableState::Absent => Some(0),
            TableState::Malformed => None,
            _ => pe.certificate_range.map(|(offset, len)| {
                let end = (offset as u64 + len as u64).min(overlay.offset + overlay.size);
                end.saturating_sub((offset as u64).max(overlay.offset))
            }),
        };
        overlay.declared_certificate_bytes = intersection;
        overlay.bytes_outside_declared_certificate = intersection.map(|n| overlay.size - n);
        let head_len = if overlay.size <= 2 * PE_OVERLAY_HALF_SAMPLE as u64 {
            overlay.size as usize
        } else {
            PE_OVERLAY_HALF_SAMPLE
        };
        match reader.read(overlay.offset, head_len, false) {
            Err(state) => overlay.sample_state = state,
            Ok(mut bytes) => {
                overlay.leading_magic = overlay_magic(&bytes);
                overlay.sample_state = TableState::Present;
                if overlay.size > head_len as u64 {
                    let tail_len =
                        PE_OVERLAY_HALF_SAMPLE.min((overlay.size - head_len as u64) as usize);
                    match reader.read(
                        overlay.offset + overlay.size - tail_len as u64,
                        tail_len,
                        false,
                    ) {
                        Ok(tail) => bytes.extend(tail),
                        Err(state) => overlay.sample_state = state,
                    }
                }
                overlay.sample_bytes = bytes.len() as u64;
                overlay.sample_complete = overlay.sample_bytes == overlay.size;
                overlay.sample_entropy_hundredths = slice_entropy(&bytes);
            }
        }
    }
    // Preserve priority of existing table/overlay checks; function lookups use
    // the remaining shared additional metadata budget, never a larger read cap.
    if pe.import_functions.status == TableState::OutsidePrefix {
        pe.import_functions = read_import_functions(
            reader,
            pe.header_size,
            pe.size_of_image,
            &pe.section_details,
            pe.import_range,
            pe.bitness,
        );
    }
    pe.additional_metadata_bytes = reader.bytes_read;
    pe.additional_metadata_reads = reader.reads;
}

fn extension_status(extension: &str, kind: Kind) -> ExtensionStatus {
    if extension.is_empty() {
        return ExtensionStatus::NoExtension;
    }
    let ext = extension.to_ascii_lowercase();
    let expected = match ext.as_str() {
        "exe" | "dll" | "scr" | "sys" | "ocx" | "cpl" | "drv" | "efi" => Kind::Pe,
        "zip" | "docx" | "xlsx" | "pptx" | "docm" | "xlsm" | "pptm" | "apk" | "jar" | "epub"
        | "msix" | "appx" | "odt" | "ods" | "odp" => Kind::Zip,
        "pdf" => Kind::Pdf,
        "png" => Kind::Png,
        "jpg" | "jpeg" => Kind::Jpeg,
        "lnk" => Kind::ShellLink,
        "msi" | "msp" | "doc" | "xls" | "ppt" | "msg" => Kind::Ole,
        "txt" | "csv" | "json" | "xml" | "html" | "htm" | "ps1" | "bat" | "cmd" | "py" | "js"
        | "vbs" | "sh" | "ini" | "md" | "log" => Kind::Text,
        s if is_text_extension(s) => Kind::Text,
        _ => return ExtensionStatus::Unrecognized,
    };
    if kind == expected {
        ExtensionStatus::Matches
    } else if kind == Kind::Unknown || kind == Kind::Mz ||
        // Many legitimate old Office documents/CSV/scripts use other text encodings.
        (expected == Kind::Ole && kind == Kind::Text)
    {
        ExtensionStatus::Unvalidated
    } else {
        ExtensionStatus::Mismatch
    }
}

// ZIP APPNOTE §§4.3.7, 4.3.12 and 4.3.16: bounded end/directory/local-header
// metadata only. Nothing is inflated, extracted, decrypted, CRC-verified or run.
const ZIP_TAIL_CAP: usize = 22 + 65535 + 20;
const ZIP_DIRECTORY_CAP: usize = 2 * 1024 * 1024;
const ZIP_ENTRY_CAP: u32 = 1000;
const ZIP_DISPLAY_CAP: usize = 100;

fn read_zip_range(file: &mut File, size: u64, start: u64, length: usize) -> io::Result<Vec<u8>> {
    if start
        .checked_add(length as u64)
        .is_none_or(|end| end > size)
    {
        return Err(invalid("ZIP metadata range outside file"));
    }
    let mut bytes = vec![0; length];
    file.seek(SeekFrom::Start(start))?;
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}
// Limit secondary metadata reads independently from directory size.
const ZIP_LOCAL_BYTE_CAP: usize = 512 * 1024;
const ZIP_LOCAL_READ_CAP: u32 = 2 * ZIP_ENTRY_CAP;
const ZIP_LOCAL_NAME_CAP: usize = 4096;
struct ZipLocalReader<'a> {
    file: &'a mut File,
    file_size: u64,
    cd_start: u64,
    budget_used: usize,
    reads: u32,
    partial: bool,
    read_error: bool,
    ranges: Vec<(u64, u64)>,
    result: ZipLocalChecks,
}
impl<'a> ZipLocalReader<'a> {
    fn new(file: &'a mut File, file_size: u64, cd_start: u64) -> Self {
        Self {
            file,
            file_size,
            cd_start,
            budget_used: 0,
            reads: 0,
            partial: false,
            read_error: false,
            ranges: Vec::new(),
            result: ZipLocalChecks::new(),
        }
    }
    fn read(&mut self, begin: u64, len: usize) -> Option<Vec<u8>> {
        if self.reads >= ZIP_LOCAL_READ_CAP
            || self
                .budget_used
                .checked_add(len)
                .is_none_or(|n| n > ZIP_LOCAL_BYTE_CAP)
        {
            self.partial = true;
            return None;
        }
        self.reads += 1;
        self.budget_used += len;
        match read_zip_range(self.file, self.file_size, begin, len) {
            Ok(v) => Some(v),
            Err(_) => {
                self.read_error = true;
                None
            }
        }
    }
    fn mismatch(&mut self) {
        self.result.checked_entries += 1;
        self.result.mismatched_entries += 1;
    }
    fn observe(
        &mut self,
        central: &[u8],
        name: &[u8],
        offset: u32,
        compressed: u32,
        uncompressed: u32,
    ) {
        let start = offset as u64;
        let central_flags = u16_at(central, 8).unwrap_or(0);
        // Masked local headers (central-directory encryption) and very long
        // names require more parsing than this limited metadata check supports.
        if central_flags & 0x2000 != 0 || name.len() > ZIP_LOCAL_NAME_CAP {
            self.partial = true;
            return;
        }
        if start + 30 > self.cd_start {
            self.mismatch();
            return;
        }
        let Some(header) = self.read(start, 30) else {
            return;
        };
        if !header.starts_with(b"PK\x03\x04") {
            self.mismatch();
            return;
        }
        let flags = u16_at(&header, 6).unwrap_or(0);
        let nlen = u16_at(&header, 26).unwrap_or(0) as usize;
        let xlen = u16_at(&header, 28).unwrap_or(0) as usize;
        let end = start + 30 + nlen as u64 + xlen as u64 + compressed as u64;
        // Bounds use the central declared compressed length but never read it.
        // Descriptor bytes (if present) are deliberately not accounted here.
        if end > self.cd_start
            || nlen != name.len()
            || u16_at(&header, 8) != u16_at(central, 10)
            || (flags ^ central_flags) & (1 | 8 | 0x40 | 0x800 | 0x2000) != 0
        {
            self.mismatch();
            return;
        }
        let local_comp = u32_at(&header, 18).unwrap_or(u32::MAX);
        let local_uncomp = u32_at(&header, 22).unwrap_or(u32::MAX);
        // A local ZIP64 extra field may be legitimate even with 32-bit central
        // sizes (e.g. streamed archives). Do not assert a mismatch or parse it.
        if local_comp == u32::MAX || local_uncomp == u32::MAX {
            self.partial = true;
            return;
        }
        if flags & 8 == 0
            && (local_comp != compressed
                || local_uncomp != uncompressed
                || u32_at(&header, 14) != u32_at(central, 16))
        {
            self.mismatch();
            return;
        }
        let Some(local_name) = self.read(start + 30, nlen) else {
            return;
        };
        if local_name != name {
            self.mismatch();
            return;
        }
        self.result.checked_entries += 1;
        self.result.consistent_entries += 1;
        self.ranges.push((start, end));
    }
    fn finish(mut self, central_status: ZipStatus, inspected: u32) -> ZipLocalChecks {
        self.ranges.sort_unstable();
        let mut previous_end = 0u64;
        for (start, end) in self.ranges {
            if start < previous_end {
                self.result.overlapping_ranges += 1
            }
            previous_end = previous_end.max(end);
        }
        self.result.status =
            if self.result.mismatched_entries > 0 || self.result.overlapping_ranges > 0 {
                ZipLocalStatus::Inconsistent
            } else if self.read_error {
                ZipLocalStatus::ReadError
            } else if self.partial
                || central_status != ZipStatus::Complete
                || self.result.checked_entries != inspected
            {
                ZipLocalStatus::PartialLimit
            } else {
                ZipLocalStatus::Complete
            };
        self.result
    }
}
fn normalized_zip_path(raw: &[u8]) -> Vec<u8> {
    // Approximation only: ASCII case fold and both separators, collapse empty
    // components. Never use this key to open a path or extract a file.
    let mut key = Vec::with_capacity(raw.len());
    for part in raw
        .split(|&b| b == b'/' || b == b'\\')
        .filter(|p| !p.is_empty())
    {
        if !key.is_empty() {
            key.push(b'/')
        }
        key.extend(part.iter().map(u8::to_ascii_lowercase));
    }
    key
}
fn inspect_zip(file: &mut File, size: u64) -> ZipInventory {
    let mut out = ZipInventory::new(ZipStatus::Malformed);
    if size < 22 {
        return out;
    }
    let len = size.min(ZIP_TAIL_CAP as u64) as usize;
    let tail_start = size - len as u64;
    let Ok(tail) = read_zip_range(file, size, tail_start, len) else {
        out.status = ZipStatus::ReadError;
        return out;
    };
    // Accept only an end record whose declared comment terminates the file.
    // More than one matching record is ambiguous, so fail closed.
    let mut eocd = None;
    for pos in 0..=tail.len() - 22 {
        if tail.get(pos..pos + 4) == Some(b"PK\x05\x06")
            && u16_at(&tail, pos + 20).is_some_and(|n| pos + 22 + n as usize == tail.len())
        {
            if eocd.replace(pos).is_some() {
                return out;
            }
        }
    }
    let Some(pos) = eocd else {
        return out;
    };
    let end = &tail[pos..];
    let disk = u16_at(end, 4).unwrap_or(u16::MAX);
    let cd_disk = u16_at(end, 6).unwrap_or(u16::MAX);
    let disk_count = u16_at(end, 8).unwrap_or(u16::MAX);
    let count = u16_at(end, 10).unwrap_or(u16::MAX);
    let cd_len = u32_at(end, 12).unwrap_or(u32::MAX);
    let cd_start = u32_at(end, 16).unwrap_or(u32::MAX);
    if [disk, cd_disk, disk_count, count].contains(&u16::MAX)
        || [cd_len, cd_start].contains(&u32::MAX)
        || pos
            .checked_sub(20)
            .is_some_and(|off| tail.get(off..off + 4) == Some(b"PK\x06\x07"))
    {
        out.status = ZipStatus::UnsupportedZip64;
        return out;
    }
    out.declared_entries = Some(count as u32);
    if disk != 0 || cd_disk != 0 || disk_count != count {
        out.status = ZipStatus::UnsupportedMultiDisk;
        return out;
    }
    let cd_end = cd_start as u64 + cd_len as u64;
    let eocd_offset = tail_start + pos as u64;
    if cd_end > eocd_offset || (count != 0 && cd_len == 0) {
        return out;
    }
    if cd_end != eocd_offset {
        out.status = ZipStatus::UnsupportedDirectory;
        return out;
    }
    let cap = (cd_len as usize).min(ZIP_DIRECTORY_CAP);
    let Ok(directory) = read_zip_range(file, size, cd_start as u64, cap) else {
        out.status = ZipStatus::ReadError;
        return out;
    };
    let mut local = ZipLocalReader::new(file, size, cd_start as u64);
    let mut out = parse_zip_directory(
        &directory,
        cd_start as u64,
        cd_len as usize,
        count as u32,
        out,
        &mut local,
    );
    out.local_headers = local.finish(out.status, out.inspected_entries);
    out
}
fn zip_path_unsafe(raw: &[u8]) -> bool {
    if raw.is_empty()
        || raw.starts_with(b"/")
        || raw.starts_with(b"\\")
        || raw.iter().any(|&b| {
            matches!(b, b':' | b'<' | b'>' | b'\"' | b'|' | b'?' | b'*') || b < 32 || b == 127
        })
        || std::str::from_utf8(raw).is_ok_and(|name| name.chars().any(hidden_display))
    {
        return true;
    }
    for part in raw.split(|&b| b == b'/' || b == b'\\') {
        if part == b".." || part == b"." || part.last().is_some_and(|&b| b == b'.' || b == b' ') {
            return true;
        }
        let stem = part.split(|&b| b == b'.').next().unwrap_or_default();
        let stem = stem.to_ascii_uppercase();
        if matches!(
            stem.as_slice(),
            b"CON" | b"NUL" | b"PRN" | b"AUX" | b"CONIN$" | b"CONOUT$"
        ) || (stem.len() == 4
            && (stem.starts_with(b"COM") || stem.starts_with(b"LPT"))
            && (b'1'..=b'9').contains(&stem[3]))
            || std::str::from_utf8(&stem)
                .is_ok_and(|s| matches!(s, "COM¹" | "COM²" | "COM³" | "LPT¹" | "LPT²" | "LPT³"))
        {
            return true;
        }
    }
    false
}
fn zip_executable_suffix(raw: &[u8]) -> bool {
    let filename = raw
        .rsplit(|&b| b == b'/' || b == b'\\')
        .next()
        .unwrap_or_default();
    let Some(ext) = filename.rsplit(|&b| b == b'.').next() else {
        return false;
    };
    if filename.len() == ext.len() {
        return false;
    }
    matches!(
        ext.to_ascii_lowercase().as_slice(),
        b"exe"
            | b"dll"
            | b"sys"
            | b"scr"
            | b"com"
            | b"msi"
            | b"msp"
            | b"bat"
            | b"cmd"
            | b"ps1"
            | b"psm1"
            | b"js"
            | b"mjs"
            | b"cjs"
            | b"jse"
            | b"vbs"
            | b"vbe"
            | b"wsf"
            | b"wsh"
            | b"reg"
            | b"cpl"
            | b"ocx"
            | b"appx"
            | b"msix"
            | b"lnk"
            | b"url"
            | b"jar"
            | b"hta"
            | b"sh"
            | b"py"
    )
}
fn parse_zip_directory(
    data: &[u8],
    cd_start: u64,
    declared_len: usize,
    count: u32,
    mut out: ZipInventory,
    local_reader: &mut ZipLocalReader<'_>,
) -> ZipInventory {
    let mut seen_paths = BTreeSet::new();
    let mut pos = 0usize;
    out.status = ZipStatus::Malformed;
    while out.inspected_entries < count {
        if out.inspected_entries >= ZIP_ENTRY_CAP {
            out.status = ZipStatus::PartialLimit;
            return out;
        }
        let Some(header) = pos.checked_add(46).and_then(|end| data.get(pos..end)) else {
            if data.len() < declared_len {
                out.status = ZipStatus::PartialLimit;
            }
            return out;
        };
        if header.get(..4) != Some(b"PK\x01\x02") {
            if pos == 0 {
                out.status = ZipStatus::UnsupportedDirectory;
            }
            return out;
        }
        let flags = u16_at(header, 8).unwrap_or(0);
        let compressed = u32_at(header, 20).unwrap_or(u32::MAX);
        let uncompressed = u32_at(header, 24).unwrap_or(u32::MAX);
        let nlen = u16_at(header, 28).unwrap_or(0) as usize;
        let xlen = u16_at(header, 30).unwrap_or(0) as usize;
        let clen = u16_at(header, 32).unwrap_or(0) as usize;
        let disk = u16_at(header, 34).unwrap_or(u16::MAX);
        let local = u32_at(header, 42).unwrap_or(u32::MAX);
        if [compressed, uncompressed, local].contains(&u32::MAX) || disk == u16::MAX {
            out.status = ZipStatus::UnsupportedZip64;
            return out;
        }
        if disk != 0 {
            out.status = ZipStatus::UnsupportedMultiDisk;
            return out;
        }
        // Minimum local-header size plus declared compressed data must fit
        // before the central directory; the local record itself is not read.
        if local as u64 + 30 + compressed as u64 > cd_start {
            return out;
        }
        let end = pos + 46 + nlen + xlen + clen;
        if end > declared_len {
            return out;
        }
        let Some(record) = data.get(pos..end) else {
            out.status = ZipStatus::PartialLimit;
            return out;
        };
        let raw = &record[46..46 + nlen];
        // ZIP64 extension is explicitly unsupported even with small sentinel-free sizes.
        let extra = &record[46 + nlen..46 + nlen + xlen];
        let mut offset = 0;
        while offset < extra.len() {
            let Some(id) = u16_at(extra, offset) else {
                return out;
            };
            let Some(n) = u16_at(extra, offset + 2) else {
                return out;
            };
            let next = offset + 4 + n as usize;
            if next > extra.len() {
                return out;
            }
            if id == 1 {
                out.status = ZipStatus::UnsupportedZip64;
                return out;
            }
            offset = next;
        }
        let host = header[5];
        let attrs = u32_at(header, 38).unwrap_or(0);
        let unix_type = if matches!(host, 3 | 19) {
            (attrs >> 16) & 0o170000
        } else {
            0
        };
        let kind = match unix_type {
            0o120000 => ZipEntryKind::Link,
            0o040000 => ZipEntryKind::Directory,
            0 | 0o100000 if raw.ends_with(b"/") || raw.ends_with(b"\\") || attrs & 0x10 != 0 => {
                ZipEntryKind::Directory
            }
            0 | 0o100000 => ZipEntryKind::File,
            _ => ZipEntryKind::Special,
        };
        let encrypted = flags & (1 | 0x40 | 0x2000) != 0;
        let unsafe_path = zip_path_unsafe(raw);
        let executable_suffix = kind == ZipEntryKind::File && zip_executable_suffix(raw);
        let approximate_name = if flags & 0x800 != 0 {
            std::str::from_utf8(raw).is_err()
        } else {
            !raw.is_ascii()
        };
        let name = sanitize_display(&String::from_utf8_lossy(raw), 180);
        let key = normalized_zip_path(raw);
        if !key.is_empty() && !seen_paths.insert(key) {
            out.path_collisions += 1
        }
        if uncompressed as u64 >= 16 * 1024 * 1024
            && (compressed == 0 || uncompressed as u64 >= compressed as u64 * 100)
        {
            out.large_expansion_entries += 1
        }
        local_reader.observe(header, raw, local, compressed, uncompressed);
        out.compressed_bytes += compressed as u64;
        out.uncompressed_bytes += uncompressed as u64;
        out.encrypted_entries += u32::from(encrypted);
        out.unsafe_paths += u32::from(unsafe_path);
        out.links_or_special +=
            u32::from(matches!(kind, ZipEntryKind::Link | ZipEntryKind::Special));
        out.executable_suffixes += u32::from(executable_suffix);
        out.approximate_names += u32::from(approximate_name);
        out.directories += u32::from(kind == ZipEntryKind::Directory);
        out.inspected_entries += 1;
        if out.displayed_entries.len() < ZIP_DISPLAY_CAP {
            out.displayed_entries.push(ZipEntry {
                name,
                kind,
                method: u16_at(header, 10).unwrap_or(0),
                compressed: compressed as u64,
                uncompressed: uncompressed as u64,
                encrypted,
                unsafe_path,
                executable_suffix,
                approximate_name,
            });
        }
        pos = end;
    }
    if data.len() < declared_len {
        out.status = ZipStatus::PartialLimit;
        return out;
    }
    // Optional central-directory digital signature record, never authenticated.
    if pos == declared_len
        || (data.get(pos..pos + 4) == Some(b"PK\x05\x05")
            && u16_at(data, pos + 4).is_some_and(|n| pos + 6 + n as usize == declared_len))
    {
        out.status = ZipStatus::Complete;
    }
    out
}

const TEXT_METADATA_CAP: usize = 128 * 1024;
struct DecodedText {
    encoding: TextEncoding,
    status: TextStatus,
    text: Option<String>,
}
fn has_text_bom(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0xef, 0xbb, 0xbf])
        || bytes.starts_with(&[0xff, 0xfe])
        || bytes.starts_with(&[0xfe, 0xff])
        || bytes.starts_with(&[0, 0, 0xfe, 0xff])
}
fn decode_text_prefix(bytes: &[u8], file_size: u64) -> DecodedText {
    let partial = (bytes.len() as u64) < file_size;
    // UTF-32 LE must be recognized before its UTF-16 LE BOM prefix.
    let (encoding, skip, width, little) = if bytes.starts_with(&[0xff, 0xfe, 0, 0]) {
        (TextEncoding::Utf32LeBom, 4, 4, true)
    } else if bytes.starts_with(&[0, 0, 0xfe, 0xff]) {
        (TextEncoding::Utf32BeBom, 4, 4, false)
    } else if bytes.starts_with(&[0xff, 0xfe]) {
        (TextEncoding::Utf16LeBom, 2, 2, true)
    } else if bytes.starts_with(&[0xfe, 0xff]) {
        (TextEncoding::Utf16BeBom, 2, 2, false)
    } else if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        (TextEncoding::Utf8Bom, 3, 1, true)
    } else {
        (TextEncoding::Utf8, 0, 1, true)
    };
    let body = &bytes[skip..];
    let bad = || DecodedText {
        encoding: if encoding == TextEncoding::Utf8 {
            TextEncoding::Unknown
        } else {
            encoding
        },
        status: TextStatus::InvalidEncoding,
        text: None,
    };
    let text = if width == 1 {
        match std::str::from_utf8(body) {
            Ok(s) => s.to_owned(),
            Err(e) if partial && e.error_len().is_none() => {
                match std::str::from_utf8(&body[..e.valid_up_to()]) {
                    Ok(s) => s.to_owned(),
                    Err(_) => return bad(),
                }
            }
            Err(_) => return bad(),
        }
    } else {
        if !partial && body.len() % width != 0 {
            return bad();
        }
        if width == 2 {
            let mut units = body
                .chunks_exact(2)
                .map(|c| {
                    if little {
                        u16::from_le_bytes([c[0], c[1]])
                    } else {
                        u16::from_be_bytes([c[0], c[1]])
                    }
                })
                .collect::<Vec<_>>();
            if partial && units.last().is_some_and(|u| (0xd800..=0xdbff).contains(u)) {
                units.pop();
            }
            match String::from_utf16(&units) {
                Ok(s) => s,
                Err(_) => return bad(),
            }
        } else {
            let mut s = String::new();
            for c in body.chunks_exact(4) {
                let n = if little {
                    u32::from_le_bytes([c[0], c[1], c[2], c[3]])
                } else {
                    u32::from_be_bytes([c[0], c[1], c[2], c[3]])
                };
                let Some(ch) = char::from_u32(n) else {
                    return bad();
                };
                s.push(ch);
            }
            s
        }
    };
    if text.is_empty()
        || !text
            .chars()
            .all(|c| !c.is_control() || matches!(c, '\n' | '\t' | '\r'))
    {
        return DecodedText {
            encoding,
            status: TextStatus::NonText,
            text: None,
        };
    }
    DecodedText {
        encoding,
        status: if partial {
            TextStatus::PrefixLimit
        } else {
            TextStatus::Complete
        },
        text: Some(text),
    }
}
fn script_family_for_extension(ext: &str) -> Option<ScriptFamily> {
    use ScriptFamily::*;
    Some(match ext.to_ascii_lowercase().as_str() {
        "ps1" | "psm1" | "psd1" => PowerShell,
        "bat" | "cmd" => WindowsBatch,
        "js" | "mjs" | "cjs" | "jse" => JavaScript,
        "vbs" | "vbe" => VbScript,
        "wsf" | "wsh" => WindowsScriptHost,
        "hta" => HtmlApplication,
        "py" | "pyw" => Python,
        "sh" | "bash" | "zsh" | "ksh" | "fish" => PosixShell,
        "reg" => RegistryFile,
        "url" => InternetShortcut,
        "rb" => Ruby,
        "pl" => Perl,
        _ => return None,
    })
}
fn is_text_extension(ext: &str) -> bool {
    script_family_for_extension(ext).is_some()
        || matches!(
            ext.to_ascii_lowercase().as_str(),
            "txt"
                | "csv"
                | "json"
                | "xml"
                | "html"
                | "htm"
                | "ini"
                | "md"
                | "log"
                | "yaml"
                | "yml"
                | "toml"
                | "cfg"
                | "conf"
        )
}
fn shebang_family(line: &str) -> ScriptFamily {
    use ScriptFamily::*;
    let mut tokens = line
        .strip_prefix("#!")
        .unwrap_or("")
        .split_ascii_whitespace();
    fn basename(s: &str) -> &str {
        s.rsplit('/').next().unwrap_or(s)
    }
    let mut interpreter = tokens.next().map(basename).unwrap_or("");
    if interpreter == "env" {
        interpreter = match tokens.next() {
            Some("-S") => tokens.next().map(basename).unwrap_or(""),
            Some(name) if !name.starts_with('-') && !name.contains('=') => basename(name),
            _ => "",
        };
    }
    match interpreter {
        "pwsh" | "powershell" => PowerShell,
        "node" | "nodejs" | "deno" | "bun" => JavaScript,
        "sh" | "bash" | "dash" | "zsh" | "ksh" | "fish" => PosixShell,
        "ruby" => Ruby,
        "perl" => Perl,
        "python" | "python2" | "python3" => Python,
        s if s.strip_prefix("python").is_some_and(|v| {
            let mut parts = v.split('.');
            let major = parts.next().unwrap_or("");
            matches!(major, "2" | "3")
                && parts.clone().next().is_some()
                && parts.all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        }) =>
        {
            Python
        }
        _ => UnknownInterpreter,
    }
}
fn script_declaration(text: &str) -> Option<(ScriptFamily, ScriptDeclaration)> {
    use ScriptDeclaration as D;
    use ScriptFamily as F;
    // A shebang is meaningful only at the very first decoded line; it is
    // still a declaration and never proof Windows would execute it.
    let first = text.lines().next().unwrap_or("");
    if first.starts_with("#!") && first.chars().count() <= 256 {
        return Some((shebang_family(first), D::Shebang));
    }
    let first_significant = text
        .lines()
        .take(12)
        .map(str::trim)
        .find(|s| !s.is_empty())
        .unwrap_or("");
    let lower = first_significant.to_ascii_lowercase();
    if lower == "@echo off" || lower == "echo off" {
        return Some((F::WindowsBatch, D::BatchHeader));
    }
    if lower == "windows registry editor version 5.00" || lower == "regedit4" {
        return Some((F::RegistryFile, D::RegistryHeader));
    }
    if lower == "[internetshortcut]" {
        return Some((F::InternetShortcut, D::InternetShortcutHeader));
    }
    // #Requires is a PowerShell directive, not arbitrary occurrence in prose.
    if lower.starts_with("#requires ") || lower.starts_with("#requires\t") {
        return Some((F::PowerShell, D::PowerShellRequires));
    }
    let header = text
        .chars()
        .take(4096)
        .collect::<String>()
        .to_ascii_lowercase();
    let trimmed = header.trim_start();
    let markup_token = |s: &str, token: &str| {
        s.strip_prefix(token).is_some_and(|tail| {
            tail.starts_with(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
        })
    };
    let xml_root = if trimmed.starts_with("<?xml") {
        trimmed
            .split_once("?>")
            .map(|(_, tail)| tail.trim_start())
            .unwrap_or("")
    } else {
        trimmed
    };
    if (markup_token(xml_root, "<job") || markup_token(xml_root, "<package"))
        && header.contains("<script")
    {
        return Some((F::WindowsScriptHost, D::WindowsScriptMarkup));
    }
    if (markup_token(trimmed, "<html")
        || trimmed.starts_with("<!doctype html")
        || markup_token(trimmed, "<hta:application"))
        && header.contains("<hta:application")
    {
        return Some((F::HtmlApplication, D::HtmlApplicationMarkup));
    }
    None
}
const SCRIPT_TERMS: [(ScriptIndicator, &[&str]); 7] = [
    (
        ScriptIndicator::Network,
        &[
            "invoke-webrequest",
            "invoke-restmethod",
            "webclient",
            "httpclient",
            "requests.get",
            "urllib.request",
            "fetch",
            "curl",
            "wget",
        ],
    ),
    (
        ScriptIndicator::Process,
        &[
            "start-process",
            "system.diagnostics.process",
            "wscript.shell",
            "shellexecute",
            "subprocess",
            "child_process",
            "os.system",
            "cmd.exe",
            "powershell.exe",
        ],
    ),
    (
        ScriptIndicator::EncodedData,
        &[
            "frombase64string",
            "base64.b64decode",
            "atob",
            "decodebase64",
        ],
    ),
    (
        ScriptIndicator::DynamicEvaluation,
        &["invoke-expression", "eval", "exec", "scriptblock.create"],
    ),
    (
        ScriptIndicator::Persistence,
        &[
            "schtasks",
            "register-scheduledtask",
            "currentversion\\run",
            "reg add",
        ],
    ),
    (
        ScriptIndicator::CredentialWords,
        &[
            "cryptunprotectdata",
            "login data",
            "cookies.sqlite",
            "get-credential",
        ],
    ),
    (
        ScriptIndicator::FileMutation,
        &[
            "remove-item",
            "deletefile",
            "unlink",
            "writefile",
            "set-content",
            "move-item",
            "os.remove",
            "shutil.rmtree",
        ],
    ),
];
fn literal_term(line: &str, term: &str) -> bool {
    // Bounded ASCII identifier matching, not a lexer; avoid substring hits
    // like evaluate, prefetched or curlhelper. Strings remain vocabulary.
    let word = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-');
    line.match_indices(term).any(|(i, _)| {
        !i.checked_sub(1)
            .and_then(|p| line.as_bytes().get(p))
            .is_some_and(|&b| word(b))
            && !line
                .as_bytes()
                .get(i + term.len())
                .is_some_and(|&b| word(b))
    })
}
fn obvious_full_line_comment(line: &str, family: ScriptFamily) -> bool {
    use ScriptFamily::*;
    let t = line.trim_start();
    match family {
        PowerShell | Python | PosixShell | Ruby | Perl | UnknownInterpreter => t.starts_with('#'),
        JavaScript => t.starts_with("//"),
        VbScript | WindowsBatch => {
            let l = t.to_ascii_lowercase();
            l == "rem"
                || l.starts_with("rem ")
                || l.starts_with("rem\t")
                || l.starts_with("::")
                || (family == VbScript && l.starts_with('\''))
        }
        WindowsScriptHost | HtmlApplication => {
            t.starts_with("<!--") && t.trim_end().ends_with("-->")
        }
        _ => false,
    }
}
fn inspect_text(
    bytes: &[u8],
    file_size: u64,
    kind: Kind,
    extension: &str,
) -> Option<TextInspection> {
    if kind != Kind::Text && !has_text_bom(bytes) && !is_text_extension(extension) {
        return None;
    }
    let part = &bytes[..bytes.len().min(TEXT_METADATA_CAP)];
    let decoded = decode_text_prefix(part, file_size);
    let extension_family = script_family_for_extension(extension);
    let declared = decoded.text.as_deref().and_then(script_declaration);
    let declaration_family = declared.map(|(f, _)| f);
    let declaration = declared.map(|(_, d)| d);
    let mut out = TextInspection {
        encoding: decoded.encoding,
        status: decoded.status,
        inspected_bytes: part.len(),
        extension_family,
        declaration_family,
        declaration,
        script_vocabulary_checked: false,
        indicators: Vec::new(),
        combinations: Vec::new(),
    };
    let family = declaration_family.or(extension_family);
    let (Some(text), Some(family)) = (decoded.text, family) else {
        return Some(out);
    };
    if matches!(
        family,
        ScriptFamily::RegistryFile | ScriptFamily::InternetShortcut
    ) {
        return Some(out);
    }
    out.script_vocabulary_checked = true;
    let mut seen = [false; SCRIPT_TERMS.len()];
    for line in text.lines() {
        if obvious_full_line_comment(line, family) {
            continue;
        }
        let line = line.to_ascii_lowercase();
        for (i, (_, terms)) in SCRIPT_TERMS.iter().enumerate() {
            if !seen[i] && terms.iter().any(|term| literal_term(&line, term)) {
                seen[i] = true
            }
        }
        if seen.iter().all(|x| *x) {
            break;
        }
    }
    out.indicators = SCRIPT_TERMS
        .iter()
        .zip(seen)
        .filter_map(|((k, _), hit)| hit.then_some(*k))
        .collect();
    let has = |i| out.indicators.contains(&i);
    use ScriptCombination as C;
    use ScriptIndicator as I;
    for (a, b, c) in [
        (I::Network, I::Process, C::NetworkAndProcess),
        (
            I::EncodedData,
            I::DynamicEvaluation,
            C::EncodedAndEvaluation,
        ),
        (I::Persistence, I::Process, C::PersistenceAndProcess),
        (I::CredentialWords, I::Network, C::CredentialWordsAndNetwork),
    ] {
        if has(a) && has(b) {
            out.combinations.push(c)
        }
    }
    Some(out)
}

const SHELL_LINK_HEADER_SIZE: usize = 76;
const SHELL_LINK_PREFIX_CAP: usize = 128 * 1024;
// MS-SHLLINK fixed HeaderSize and binary, little-endian LinkCLSID.
fn shell_link_magic(bytes: &[u8]) -> bool {
    bytes.get(..20)
        == Some(&[
            0x4c, 0, 0, 0, 0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46,
        ])
}
fn shell_link_range(
    bytes: &[u8],
    file_size: u64,
    start: usize,
    len: usize,
) -> Result<&[u8], ShellLinkStatus> {
    let end = start.checked_add(len).ok_or(ShellLinkStatus::Malformed)?;
    if end as u64 > file_size {
        return Err(ShellLinkStatus::Malformed);
    }
    bytes.get(start..end).ok_or(ShellLinkStatus::OutsidePrefix)
}
fn shell_link_optional_lengths(
    out: &mut ShellLinkInspection,
    bytes: &[u8],
    file_size: u64,
) -> Result<(), ShellLinkStatus> {
    let mut pos = SHELL_LINK_HEADER_SIZE;
    let flags = out.header_flags.unwrap_or(0);
    if out.target_id_list {
        let length = u16_at(shell_link_range(bytes, file_size, pos, 2)?, 0)
            .ok_or(ShellLinkStatus::Malformed)? as usize;
        pos += 2;
        if length < 2 {
            return Err(ShellLinkStatus::Malformed);
        }
        let list = shell_link_range(bytes, file_size, pos, length)?;
        // Check only the declared outer range and terminal ID, never interpret
        // shell namespace items or perform target resolution.
        if list.get(length - 2..) != Some(&[0, 0]) {
            return Err(ShellLinkStatus::Malformed);
        }
        pos = pos.checked_add(length).ok_or(ShellLinkStatus::Malformed)?;
    }
    if out.link_info {
        let header = shell_link_range(bytes, file_size, pos, 12)?;
        let size = u32_at(header, 0).ok_or(ShellLinkStatus::Malformed)? as usize;
        let header_size = u32_at(header, 4).ok_or(ShellLinkStatus::Malformed)? as usize;
        let info_flags = u32_at(header, 8).ok_or(ShellLinkStatus::Malformed)?;
        if size < 0x1c || header_size > size || !(header_size == 0x1c || header_size >= 0x24) {
            return Err(ShellLinkStatus::Malformed);
        }
        shell_link_range(bytes, file_size, pos, size)?;
        out.network_location_declared = Some(info_flags & 2 != 0);
        // Do not read referenced paths, offsets, volumes or network strings.
        pos = pos.checked_add(size).ok_or(ShellLinkStatus::Malformed)?;
    }
    for bit in [2u32, 3, 4, 5, 6] {
        if flags & (1 << bit) == 0 {
            continue;
        }
        let count = u16_at(shell_link_range(bytes, file_size, pos, 2)?, 0)
            .ok_or(ShellLinkStatus::Malformed)?;
        pos += 2;
        let size = count as usize * if out.unicode_strings { 2 } else { 1 };
        shell_link_range(bytes, file_size, pos, size)?;
        if bit == 5 {
            out.argument_characters = Some(count)
        }
        pos = pos.checked_add(size).ok_or(ShellLinkStatus::Malformed)?;
    }
    // ExtraData, item details, string contents and target existence are outside
    // scope; this return says only the header/optional outer lengths were read.
    Ok(())
}
fn inspect_shell_link(
    bytes: &[u8],
    file_size: u64,
    extension: &str,
) -> Option<ShellLinkInspection> {
    let magic = shell_link_magic(bytes);
    if !magic && !extension.eq_ignore_ascii_case("lnk") {
        return None;
    }
    let bytes = &bytes[..bytes.len().min(SHELL_LINK_PREFIX_CAP)];
    let mut out = ShellLinkInspection {
        status: ShellLinkStatus::NotRecognized,
        inspected_bytes: bytes.len(),
        header_flags: None,
        target_id_list: false,
        link_info: false,
        relative_path: false,
        working_directory: false,
        arguments: false,
        icon_location: false,
        unicode_strings: false,
        network_location_declared: None,
        argument_characters: None,
        reserved_nonzero: false,
    };
    if !magic {
        return Some(out);
    }
    let header = match shell_link_range(bytes, file_size, 0, SHELL_LINK_HEADER_SIZE) {
        Ok(h) => h,
        Err(status) => {
            out.status = status;
            return Some(out);
        }
    };
    let Some(flags) = u32_at(header, 20) else {
        out.status = ShellLinkStatus::Malformed;
        return Some(out);
    };
    out.header_flags = Some(flags);
    out.target_id_list = flags & 1 != 0;
    out.link_info = flags & 2 != 0;
    out.relative_path = flags & 8 != 0;
    out.working_directory = flags & 16 != 0;
    out.arguments = flags & 32 != 0;
    out.icon_location = flags & 64 != 0;
    out.unicode_strings = flags & 128 != 0;
    out.reserved_nonzero = header[66..76].iter().any(|b| *b != 0);
    out.status = match shell_link_optional_lengths(&mut out, bytes, file_size) {
        Ok(()) => ShellLinkStatus::LengthChecked,
        Err(s) => s,
    };
    Some(out)
}
fn identify(bytes: &[u8], file_size: u64, parsed_pe: bool) -> Kind {
    match bytes {
        _ if parsed_pe => Kind::Pe,
        b if b.len() >= 76 && shell_link_magic(b) => Kind::ShellLink,
        b if b.starts_with(b"MZ") => Kind::Mz,
        b if [b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"]
            .iter()
            .any(|m| b.starts_with(*m)) =>
        {
            Kind::Zip
        }
        b if b.starts_with(b"%PDF-") => Kind::Pdf,
        b if b.starts_with(b"\x7fELF") => Kind::Elf,
        b if b.starts_with(b"\x89PNG\r\n\x1a\n") => Kind::Png,
        b if b.starts_with(b"\xff\xd8\xff") => Kind::Jpeg,
        b if b.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") => Kind::Ole,
        _ if decode_text_prefix(bytes, file_size).text.is_some() => Kind::Text,
        _ => Kind::Unknown,
    }
}

const SIGNATURES: [(&str, &[&str]); 5] = [
    ("network", &["winhttp", "wininet", "ws2_32.dll"]),
    (
        "process",
        &["createprocess", "shellexecute", "processstartinfo"],
    ),
    (
        "browser",
        &["login data", "cryptunprotectdata", "cookies.sqlite"],
    ),
    ("persistence", &["currentversion\\run", "schtasks.exe"]),
    ("packed", &["upx0", "upx1", "pyinstaller"]),
];
static MATCHER: LazyLock<(AhoCorasick, Vec<usize>)> = LazyLock::new(|| {
    let mut pats = Vec::new();
    let mut keys = Vec::new();
    for (index, (_, patterns)) in SIGNATURES.iter().enumerate() {
        for pattern in *patterns {
            let p = pattern.as_bytes();
            pats.push(p.to_vec());
            keys.push(index);
            pats.push(p.iter().flat_map(|&b| [b, 0]).collect());
            keys.push(index);
        }
    }
    (
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(pats)
            .expect("fixed valid patterns"),
        keys,
    )
});
fn add_tags(bytes: &[u8], tags: &mut [bool; SIGNATURES.len()]) {
    let (search, keys) = &*MATCHER;
    for m in search.find_overlapping_iter(bytes) {
        tags[keys[m.pattern().as_usize()]] = true;
    }
}

/// Exact local records from earlier analysis, not family heuristics. Digests
/// identify individual files; the linked child and parent are distinct files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KnownSampleId {
    FakeClaude,
    FakeClaudeComponent,
    NacreInstaller,
    NacreSalatStealer,
    PublicAdvisory(&'static crate::signatures::AdvisorySignature),
}
impl KnownSampleId {
    pub fn label(self) -> &'static str {
        match self {
            Self::FakeClaude => "ClaudeApp.exe / credential stealer",
            Self::FakeClaudeComponent => "llmai.exe / credential stealer",
            Self::NacreInstaller => "NacreVPN-Setup.exe / credential stealer",
            Self::NacreSalatStealer => "NacreVPN.exe / SalatStealer",
            Self::PublicAdvisory(record) => &record.label,
        }
    }
    /// Counts recorded in an earlier VirusTotal check; never a current scan.
    pub fn historical_detection_count(self) -> Option<(u8, u8)> {
        match self {
            Self::FakeClaude => Some((46, 70)),
            Self::FakeClaudeComponent => Some((38, 70)),
            Self::NacreInstaller => Some((42, 70)),
            Self::NacreSalatStealer => Some((38, 70)),
            Self::PublicAdvisory(_) => None,
        }
    }
}
pub fn known_sample_id(digest: &str) -> Option<KnownSampleId> {
    // Case of the textual hex encoding doesn't change the digest identity.
    if digest.eq_ignore_ascii_case(crate::signatures::LEGACY_HASHES[0]) {
        Some(KnownSampleId::FakeClaude)
    } else if digest.eq_ignore_ascii_case(crate::signatures::LEGACY_HASHES[1]) {
        Some(KnownSampleId::FakeClaudeComponent)
    } else if digest.eq_ignore_ascii_case(crate::signatures::LEGACY_HASHES[2]) {
        Some(KnownSampleId::NacreInstaller)
    } else if digest.eq_ignore_ascii_case(crate::signatures::LEGACY_HASHES[3]) {
        Some(KnownSampleId::NacreSalatStealer)
    } else {
        crate::signatures::lookup(digest)
            .ok()
            .flatten()
            .map(KnownSampleId::PublicAdvisory)
    }
}
pub fn known_sample(digest: &str) -> Option<&'static str> {
    known_sample_id(digest).map(KnownSampleId::label)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn put16(d: &mut [u8], at: usize, n: u16) {
        d[at..at + 2].copy_from_slice(&n.to_le_bytes());
    }
    fn put32(d: &mut [u8], at: usize, n: u32) {
        d[at..at + 4].copy_from_slice(&n.to_le_bytes());
    }
    /// Header-only synthetic fixture with zero-filled raw data. It is never
    /// executed and contains no executable instructions or valid signature.
    fn synthetic_pe(bitness: u8) -> (Vec<u8>, usize, usize) {
        let mut d = vec![0u8; 0x610];
        d[..2].copy_from_slice(b"MZ");
        put32(&mut d, 0x3c, 0x80);
        d[0x80..0x84].copy_from_slice(b"PE\0\0");
        put16(&mut d, 0x84, if bitness == 64 { 0x8664 } else { 0x014c });
        put16(&mut d, 0x86, 2);
        put32(&mut d, 0x88, 1_700_000_000);
        let optional = 0x98;
        let optional_size = if bitness == 64 { 240 } else { 224 };
        let dirs = if bitness == 64 { 112 } else { 96 };
        put16(&mut d, 0x94, optional_size as u16);
        put16(&mut d, 0x96, 2);
        put16(&mut d, optional, if bitness == 64 { 0x20b } else { 0x10b });
        put32(&mut d, optional + 16, 0x1000);
        put32(&mut d, optional + 32, 0x1000);
        put32(&mut d, optional + 36, 0x200);
        put32(&mut d, optional + 56, 0x3000);
        put32(&mut d, optional + 60, 0x200);
        put16(&mut d, optional + 68, 3);
        put16(&mut d, optional + 70, 0x4160);
        put32(&mut d, optional + dirs - 4, 16);
        put32(&mut d, optional + dirs + 8, 0x2000);
        put32(&mut d, optional + dirs + 12, 40);
        put32(&mut d, optional + dirs + 32, 0x600);
        put32(&mut d, optional + dirs + 36, 16);
        let sections = optional + optional_size;
        d[sections..sections + 5].copy_from_slice(b".text");
        put32(&mut d, sections + 8, 0x180);
        put32(&mut d, sections + 12, 0x1000);
        put32(&mut d, sections + 16, 0x200);
        put32(&mut d, sections + 20, 0x200);
        put32(&mut d, sections + 36, 0x6000_0020);
        let next = sections + 40;
        d[next..next + 5].copy_from_slice(b".data");
        put32(&mut d, next + 8, 0x180);
        put32(&mut d, next + 12, 0x2000);
        put32(&mut d, next + 16, 0x200);
        put32(&mut d, next + 20, 0x400);
        put32(&mut d, next + 36, 0xc000_0040);
        put32(&mut d, 0x40c, 0x2060);
        d[0x460..0x46b].copy_from_slice(b"fixture.dll");
        // Record shape only, no valid Authenticode data.
        put32(&mut d, 0x600, 12);
        put16(&mut d, 0x604, 0x0200);
        put16(&mut d, 0x606, 2);
        d[0x608..0x60c].copy_from_slice(b"TEST");
        (d, optional, sections)
    }
    fn zip_fixture(entries: &[(&[u8], u16, u32, u32, u32)]) -> Vec<u8> {
        // Small inert ZIP metadata fixture; zero-filled local data. No entry is extracted.
        let mut d = Vec::new();
        let mut cd = Vec::new();
        for &(name, flags, compressed, uncompressed, attrs) in entries {
            let offset = d.len() as u32;
            let mut local = [0u8; 30];
            local[..4].copy_from_slice(b"PK\x03\x04");
            put16(&mut local, 6, flags);
            put32(&mut local, 18, compressed);
            put32(&mut local, 22, uncompressed);
            put16(&mut local, 26, name.len() as u16);
            d.extend(local);
            d.extend(name);
            d.resize(d.len() + compressed as usize, 0);
            let mut header = [0u8; 46];
            header[..4].copy_from_slice(b"PK\x01\x02");
            put16(&mut header, 4, 3 << 8);
            put16(&mut header, 8, flags);
            put32(&mut header, 20, compressed);
            put32(&mut header, 24, uncompressed);
            put16(&mut header, 28, name.len() as u16);
            put32(&mut header, 38, attrs);
            put32(&mut header, 42, offset);
            cd.extend(header);
            cd.extend(name);
        }
        let mut end = [0u8; 22];
        end[..4].copy_from_slice(b"PK\x05\x06");
        put16(&mut end, 8, entries.len() as u16);
        put16(&mut end, 10, entries.len() as u16);
        put32(&mut end, 12, cd.len() as u32);
        put32(&mut end, 16, d.len() as u32);
        d.extend(cd);
        d.extend(end);
        d
    }
    fn scan_zip_fixture(bytes: &[u8]) -> ZipInventory {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("fixture.zip");
        std::fs::write(&p, bytes).unwrap();
        let result = inspect(&p).unwrap();
        assert_eq!(result.kind, Kind::Zip);
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 1);
        result.zip_inventory.unwrap()
    }
    #[test]
    fn text_encoding_boms_and_prefix_boundaries_are_distinguished() {
        let content = "A harmless line 🚀\n";
        let mut utf8 = vec![0xef, 0xbb, 0xbf];
        utf8.extend(content.as_bytes());
        let mut cases = vec![
            (content.as_bytes().to_vec(), TextEncoding::Utf8),
            (utf8, TextEncoding::Utf8Bom),
        ];
        for little in [true, false] {
            let mut utf16 = if little {
                vec![0xff, 0xfe]
            } else {
                vec![0xfe, 0xff]
            };
            for ch in content.encode_utf16() {
                utf16.extend(if little {
                    ch.to_le_bytes()
                } else {
                    ch.to_be_bytes()
                })
            }
            cases.push((
                utf16,
                if little {
                    TextEncoding::Utf16LeBom
                } else {
                    TextEncoding::Utf16BeBom
                },
            ));
            let mut utf32 = if little {
                vec![0xff, 0xfe, 0, 0]
            } else {
                vec![0, 0, 0xfe, 0xff]
            };
            for ch in content.chars() {
                let n = ch as u32;
                utf32.extend(if little {
                    n.to_le_bytes()
                } else {
                    n.to_be_bytes()
                })
            }
            cases.push((
                utf32,
                if little {
                    TextEncoding::Utf32LeBom
                } else {
                    TextEncoding::Utf32BeBom
                },
            ));
        }
        for (bytes, encoding) in cases {
            let decoded = decode_text_prefix(&bytes, bytes.len() as u64);
            assert_eq!(decoded.encoding, encoding);
            assert_eq!(decoded.status, TextStatus::Complete);
            assert_eq!(decoded.text.as_deref(), Some(content));
            assert_eq!(identify(&bytes, bytes.len() as u64, false), Kind::Text);
        }
        let truncated_utf8 = b"A \xf0\x9f";
        assert_eq!(
            decode_text_prefix(truncated_utf8, 20).status,
            TextStatus::PrefixLimit
        );
        assert_eq!(
            decode_text_prefix(truncated_utf8, 4).status,
            TextStatus::InvalidEncoding
        );
        let truncated_utf16 = [0xff, 0xfe, b'A', 0, 0x3d, 0xd8];
        assert_eq!(
            decode_text_prefix(&truncated_utf16, 12).status,
            TextStatus::PrefixLimit
        );
        assert_eq!(
            decode_text_prefix(&truncated_utf16, 6).status,
            TextStatus::InvalidEncoding
        );
        let malformed32 = [0, 0, 0xfe, 0xff, 0, 0x11, 0, 0];
        assert_eq!(
            decode_text_prefix(&malformed32, 8).status,
            TextStatus::InvalidEncoding
        );
        assert_eq!(
            decode_text_prefix(b"binary\0bytes", 12).status,
            TextStatus::NonText
        );
        let long = vec![b'x'; TEXT_METADATA_CAP + 100];
        let t = inspect_text(&long, long.len() as u64, Kind::Text, "txt").unwrap();
        assert_eq!(t.status, TextStatus::PrefixLimit);
        assert_eq!(t.inspected_bytes, TEXT_METADATA_CAP);
    }
    #[test]
    fn script_declaration_is_not_inferred_from_document_vocabulary() {
        let doc = b"Notes: curl start-process eval base64.b64decode are ordinary examples.";
        let info = inspect_text(doc, doc.len() as u64, Kind::Text, "txt").unwrap();
        assert!(!info.script_vocabulary_checked);
        assert!(info.indicators.is_empty());
        assert!(info.combinations.is_empty());
        // Inert strings/comments, no command is executed or evaluated.
        let script=b"#Requires -Version 5.1\n# curl start-process\n$example = 'curlhelper evaluation prefetched'\n";
        let info = inspect_text(script, script.len() as u64, Kind::Text, "ps1").unwrap();
        assert_eq!(
            info.declaration,
            Some(ScriptDeclaration::PowerShellRequires)
        );
        assert_eq!(info.extension_family, Some(ScriptFamily::PowerShell));
        assert!(info.script_vocabulary_checked);
        assert!(info.indicators.is_empty());
        let strings=b"# comments only\n$example = 'curl start-process frombase64string invoke-expression'\n";
        let info = inspect_text(strings, strings.len() as u64, Kind::Text, "ps1").unwrap();
        assert!(
            info.combinations
                .contains(&ScriptCombination::NetworkAndProcess)
        );
        assert!(
            info.combinations
                .contains(&ScriptCombination::EncodedAndEvaluation)
        );
        let python = b"#!/usr/bin/env -S python3.11\nprint('hello')\n";
        let info = inspect_text(python, python.len() as u64, Kind::Text, "txt").unwrap();
        assert_eq!(info.declaration_family, Some(ScriptFamily::Python));
        assert_eq!(info.extension_family, None);
        let fake = b"<?xml version='1.0'?><doc><!-- <job><script> --></doc>";
        assert!(script_declaration(std::str::from_utf8(fake).unwrap()).is_none());
        let config = b"Windows Registry Editor Version 5.00\n; example curl start-process\n";
        let info = inspect_text(config, config.len() as u64, Kind::Text, "reg").unwrap();
        assert_eq!(info.declaration_family, Some(ScriptFamily::RegistryFile));
        assert!(!info.script_vocabulary_checked);
        let shortcut = b"[InternetShortcut]\nURL=about:blank\n";
        let info = inspect_text(shortcut, shortcut.len() as u64, Kind::Text, "url").unwrap();
        assert_eq!(
            info.declaration_family,
            Some(ScriptFamily::InternetShortcut)
        );
        assert!(info.indicators.is_empty());
    }
    fn inert_shell_link(flags: u32) -> Vec<u8> {
        let mut bytes = vec![0u8; SHELL_LINK_HEADER_SIZE];
        bytes[..20].copy_from_slice(&[
            0x4c, 0, 0, 0, 0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46,
        ]);
        put32(&mut bytes, 20, flags);
        bytes
    }
    #[test]
    fn shell_link_declared_metadata_never_resolves_target_or_displays_args() {
        // Metadata-only synthetic structure, no valid target or usable shortcut.
        let mut link = inert_shell_link(2 | 8 | 32 | 128);
        let mut info = [0u8; 0x1c];
        put32(&mut info, 0, 0x1c);
        put32(&mut info, 4, 0x1c);
        put32(&mut info, 8, 2);
        link.extend(info);
        link.extend(1u16.to_le_bytes());
        link.extend((b'a' as u16).to_le_bytes());
        link.extend(5u16.to_le_bytes());
        for c in "hello".encode_utf16() {
            link.extend(c.to_le_bytes())
        }
        let r = inspect_shell_link(&link, link.len() as u64, "pdf").unwrap();
        assert_eq!(r.status, ShellLinkStatus::LengthChecked);
        assert!(r.arguments && r.relative_path && r.unicode_strings);
        assert_eq!(r.argument_characters, Some(5));
        assert_eq!(r.network_location_declared, Some(true));
        assert_eq!(identify(&link, link.len() as u64, false), Kind::ShellLink);
        assert_eq!(
            extension_status("pdf", Kind::ShellLink),
            ExtensionStatus::Mismatch
        );
        let serialized = serde_json::to_string(&r).unwrap();
        assert!(!serialized.contains("hello"));
        let mut malformed = link.clone();
        malformed.pop();
        assert_eq!(
            inspect_shell_link(&malformed, malformed.len() as u64, "lnk")
                .unwrap()
                .status,
            ShellLinkStatus::Malformed
        );
        assert_eq!(
            inspect_shell_link(&link[..20], 20, "lnk").unwrap().status,
            ShellLinkStatus::Malformed
        );
        assert_eq!(
            inspect_shell_link(&link[..76], link.len() as u64, "lnk")
                .unwrap()
                .status,
            ShellLinkStatus::OutsidePrefix
        );
        assert_eq!(
            inspect_shell_link(b"ordinary text", 13, "lnk")
                .unwrap()
                .status,
            ShellLinkStatus::NotRecognized
        );
        let mut bad = inert_shell_link(1);
        bad.extend(4u16.to_le_bytes());
        bad.extend([0, 0, 1, 0]);
        assert_eq!(
            inspect_shell_link(&bad, bad.len() as u64, "lnk")
                .unwrap()
                .status,
            ShellLinkStatus::Malformed
        );
    }
    #[test]
    fn shell_link_and_text_prefix_mutations_are_bounded() {
        let sample = inert_shell_link(0xffff_ffff);
        for i in 0..sample.len() {
            let mut b = sample.clone();
            b[i] ^= 0xff;
            let _ = inspect_shell_link(&b, b.len() as u64, "lnk");
            let _ = inspect_text(&b, b.len() as u64, Kind::Unknown, "ps1");
        }
        for n in 0..sample.len() {
            let b = &sample[..n];
            let _ = inspect_shell_link(b, sample.len() as u64, "lnk");
        }
    }
    #[test]
    fn declared_imports_are_exact_bounded_and_not_generic_string_matches() {
        for bits in [32, 64] {
            let (mut d, _, _) = synthetic_pe(bits);
            d[0x460..0x480].fill(0);
            d[0x460..0x46c].copy_from_slice(b"KERNEL32.dll");
            put32(&mut d, 0x400, 0x2080); // ILT separate from bound address table.
            put32(&mut d, 0x410, 0x21c0);
            d[0x502..0x510].copy_from_slice(b"CreateProcessW");
            if bits == 32 {
                put32(&mut d, 0x480, 0x2100);
                put32(&mut d, 0x484, 0x8000_0007);
            } else {
                d[0x480..0x488].copy_from_slice(&0x2100u64.to_le_bytes());
                d[0x488..0x490].copy_from_slice(&0x8000_0000_0000_0007u64.to_le_bytes());
            }
            let pe = parse_pe_detailed(&d, d.len() as u64).unwrap();
            assert_eq!(pe.import_functions.status, TableState::Present);
            assert_eq!(pe.import_functions.named_entries, 1);
            assert_eq!(pe.import_functions.ordinal_entries, 1);
            assert_eq!(
                pe.import_functions.observations,
                vec![ImportObservation {
                    library: "KERNEL32.dll".into(),
                    function: "CreateProcessW".into(),
                    class: ImportClass::Process
                }]
            );
            // Exported symbol case matters; no false category for similar names.
            d[0x502] = b'c';
            let pe = parse_pe_detailed(&d, d.len() as u64).unwrap();
            assert_eq!(pe.import_functions.named_entries, 1);
            assert!(pe.import_functions.observations.is_empty());
            // Bound IAT must not be interpreted as an independent lookup table.
            put32(&mut d, 0x400, 0);
            let pe = parse_pe_detailed(&d, d.len() as u64).unwrap();
            assert_eq!(pe.import_functions.status, TableState::Present);
            assert_eq!(pe.import_functions.libraries_without_lookup, 1);
            assert_eq!(pe.import_functions.named_entries, 0);
            // Lookup table outside image is not parsed.
            put32(&mut d, 0x400, 0x5000);
            assert_eq!(
                parse_pe_detailed(&d, d.len() as u64)
                    .unwrap()
                    .import_functions
                    .status,
                TableState::Malformed
            );
        }
    }
    #[test]
    fn import_ordinal_reserved_bits_and_entry_limit_fail_closed() {
        let mut bytes = vec![0u8; 0x4000];
        let section = PeSection {
            name: ".idata".into(),
            virtual_address: 0x1000,
            virtual_size: 0x3e00,
            raw_offset: 0x200,
            raw_size: 0x3e00,
            read: true,
            write: false,
            execute: false,
            entropy_hundredths: None,
        };
        put32(&mut bytes, 0x200, 0x1100);
        put32(&mut bytes, 0x20c, 0x1050);
        bytes[0x250..0x25b].copy_from_slice(b"fixture.dll");
        for i in 0..=PE_IMPORT_FUNCTION_LIMIT as usize {
            let off = 0x300 + i * 8;
            bytes[off..off + 8].copy_from_slice(&0x8000_0000_0000_0001u64.to_le_bytes());
        }
        let mut reader = PeReader::new(&bytes, bytes.len() as u64, None);
        let p = read_import_functions(
            &mut reader,
            0x200,
            0x5000,
            &[section.clone()],
            Some((0x1000, 40)),
            64,
        );
        assert_eq!(p.status, TableState::LimitReached);
        assert_eq!(p.ordinal_entries, 512);
        bytes[0x300..0x308].copy_from_slice(&0x8000_0000_0001_0001u64.to_le_bytes());
        let mut reader = PeReader::new(&bytes, bytes.len() as u64, None);
        let p = read_import_functions(
            &mut reader,
            0x200,
            0x5000,
            &[section],
            Some((0x1000, 40)),
            64,
        );
        assert_eq!(p.status, TableState::Malformed);
        assert_eq!(p.ordinal_entries, 0);
    }
    #[test]
    fn malformed_import_lookup_mutations_stay_bounded() {
        // Mutate only inert PE metadata, never execute. Deterministic input
        // coverage regression for the new lookup parser and its name bounds.
        let (mut base, _, _) = synthetic_pe(64);
        put32(&mut base, 0x400, 0x2080);
        base[0x480..0x488].copy_from_slice(&0x2100u64.to_le_bytes());
        base[0x502..0x50b].copy_from_slice(b"FixtureFn");
        for at in [
            0x400usize, 0x401, 0x402, 0x403, 0x40c, 0x40d, 0x480, 0x481, 0x482, 0x483, 0x484,
            0x485, 0x486, 0x487, 0x488, 0x489, 0x502, 0x50b,
        ] {
            for mask in [1u8, 0x7f, 0x80, 0xff] {
                let mut bytes = base.clone();
                bytes[at] ^= mask;
                if let Ok(pe) = parse_pe_detailed(&bytes, bytes.len() as u64) {
                    assert!(
                        pe.import_functions.named_entries + pe.import_functions.ordinal_entries
                            <= PE_IMPORT_FUNCTION_LIMIT
                    );
                    assert!(
                        pe.import_functions.observations.len() <= PE_IMPORT_FUNCTION_LIMIT as usize
                    );
                }
            }
        }
    }
    #[test]
    fn zip_header_consistency_collisions_expansion_and_overlap() {
        let entries: [(&[u8], u16, u32, u32, u32); 3] = [
            (b"Folder/A.txt", 0, 1, 16 * 1024 * 1024, 0),
            (b"folder\\a.TXT", 0, 1, 1, 0),
            (b"normal.txt", 0, 1, 1, 0),
        ];
        let z = scan_zip_fixture(&zip_fixture(&entries));
        assert_eq!(z.status, ZipStatus::Complete);
        assert_eq!(z.path_collisions, 1);
        assert_eq!(z.large_expansion_entries, 1);
        assert_eq!(z.local_headers.status, ZipLocalStatus::Complete);
        assert_eq!(z.local_headers.consistent_entries, 3);
        let mut bad = zip_fixture(&entries);
        bad[30] = b'X';
        let z = scan_zip_fixture(&bad);
        assert_eq!(z.status, ZipStatus::Complete);
        assert_eq!(z.local_headers.status, ZipLocalStatus::Inconsistent);
        assert_eq!(z.local_headers.mismatched_entries, 1);
        let mut overlap = zip_fixture(&[(b"same.txt", 0, 1, 1, 0), (b"same.txt", 0, 1, 1, 0)]);
        let eocd = overlap.len() - 22;
        let cd = u32_at(&overlap, eocd + 16).unwrap() as usize;
        put32(&mut overlap, cd + 46 + b"same.txt".len() + 42, 0);
        let z = scan_zip_fixture(&overlap);
        assert_eq!(z.local_headers.consistent_entries, 2);
        assert_eq!(z.local_headers.overlapping_ranges, 1);
        assert_eq!(z.local_headers.status, ZipLocalStatus::Inconsistent);
    }
    #[test]
    fn zip_local_budgets_and_streaming_fields_are_not_false_mismatches() {
        let mut streamed = zip_fixture(&[(b"data.txt", 8, 5, 9, 0)]);
        put32(&mut streamed, 18, 0);
        put32(&mut streamed, 22, 0);
        let z = scan_zip_fixture(&streamed);
        assert_eq!(z.local_headers.status, ZipLocalStatus::Complete); // descriptor bytes not validated
        let mut local_zip64 = zip_fixture(&[(b"data.txt", 0, 5, 5, 0)]);
        put32(&mut local_zip64, 18, u32::MAX);
        put32(&mut local_zip64, 22, u32::MAX);
        let z = scan_zip_fixture(&local_zip64);
        assert_eq!(z.status, ZipStatus::Complete);
        assert_eq!(z.local_headers.status, ZipLocalStatus::PartialLimit);
        assert_eq!(z.local_headers.mismatched_entries, 0);
        let names = (0..1000)
            .map(|i| format!("{}_{}.txt", "a".repeat(600), i))
            .collect::<Vec<_>>();
        let entries = names
            .iter()
            .map(|n| (n.as_bytes(), 0u16, 0u32, 0u32, 0u32))
            .collect::<Vec<_>>();
        let z = scan_zip_fixture(&zip_fixture(&entries));
        assert_eq!(z.status, ZipStatus::Complete);
        assert_eq!(z.local_headers.status, ZipLocalStatus::PartialLimit);
        assert!(z.local_headers.checked_entries < 1000);
        assert_eq!(z.local_headers.mismatched_entries, 0);
    }
    #[test]
    fn utf16_bom_text_is_distinguished_from_malformed_or_binary_data() {
        for little in [true, false] {
            let mut bytes = if little {
                vec![0xff, 0xfe]
            } else {
                vec![0xfe, 0xff]
            };
            for unit in "Readme 🚀\n".encode_utf16() {
                bytes.extend(if little {
                    unit.to_le_bytes()
                } else {
                    unit.to_be_bytes()
                });
            }
            assert_eq!(identify(&bytes, bytes.len() as u64, false), Kind::Text);
            assert_eq!(
                extension_status("txt", Kind::Text),
                ExtensionStatus::Matches
            );
            bytes.pop();
            assert_eq!(identify(&bytes, bytes.len() as u64, false), Kind::Unknown);
        }
        assert_eq!(identify(&[0xff, 0xfe, 0x00, 0xd8], 4, false), Kind::Unknown);
        assert!(zip_path_unsafe("COM¹.txt".as_bytes()));
        assert!(zip_path_unsafe("file\u{202e}.txt".as_bytes()));
        assert!(zip_path_unsafe(b"file?.txt"));
    }
    #[test]
    fn zip_inventory_counts_metadata_without_extracting() {
        let entries: [(&[u8], u16, u32, u32, u32); 4] = [
            (b"hello.txt", 0, 5, 5, 0),
            (b"../escape.txt", 1, 3, 10, 0),
            (b"folder/", 0, 0, 0, 0x10),
            (b"shortcut", 0, 8, 8, 0o120777 << 16),
        ];
        let z = scan_zip_fixture(&zip_fixture(&entries));
        assert_eq!(z.status, ZipStatus::Complete);
        assert_eq!(z.declared_entries, Some(4));
        assert_eq!(z.inspected_entries, 4);
        assert_eq!((z.compressed_bytes, z.uncompressed_bytes), (16, 23));
        assert_eq!(z.unsafe_paths, 1);
        assert_eq!(z.encrypted_entries, 1);
        assert_eq!(z.links_or_special, 1);
        assert_eq!(z.directories, 1);
        assert_eq!(z.displayed_entries[1].name, "../escape.txt");
        assert_eq!(
            scan_zip_fixture(&zip_fixture(&[])).status,
            ZipStatus::Complete
        );
    }
    #[test]
    fn zip_bounds_partial_zip64_and_multidisk_are_distinct() {
        let entries: [(&[u8], u16, u32, u32, u32); 1] = [(b"a.txt", 0, 0, 0, 0)];
        let base = zip_fixture(&entries);
        let n = base.len() - 22;
        let mut d = base.clone();
        put16(&mut d, n + 10, u16::MAX);
        assert_eq!(scan_zip_fixture(&d).status, ZipStatus::UnsupportedZip64);
        let mut d = base.clone();
        put16(&mut d, n + 4, 1);
        assert_eq!(scan_zip_fixture(&d).status, ZipStatus::UnsupportedMultiDisk);
        let mut d = base.clone();
        put32(&mut d, n + 16, 0x1000);
        assert_eq!(scan_zip_fixture(&d).status, ZipStatus::Malformed);
        let mut d = base.clone();
        let cd = u32_at(&d, n + 16).unwrap() as usize;
        put32(&mut d, cd + 20, 0x100000);
        assert_eq!(scan_zip_fixture(&d).status, ZipStatus::Malformed);
        let many = vec![(b"a".as_slice(), 0, 0, 0, 0); ZIP_ENTRY_CAP as usize + 1];
        let partial = scan_zip_fixture(&zip_fixture(&many));
        assert_eq!(partial.status, ZipStatus::PartialLimit);
        assert_eq!(partial.inspected_entries, ZIP_ENTRY_CAP);
        assert_eq!(partial.displayed_entries.len(), ZIP_DISPLAY_CAP);
        assert_eq!(scan_zip_fixture(b"PK\x03\x04").status, ZipStatus::Malformed);
    }
    #[test]
    fn zip_paths_and_extension_checks_are_conservative() {
        for raw in [
            b"../x".as_slice(),
            b"C:/a",
            b"\\\\host\\x",
            b"file:stream",
            b".",
            b"NUL.txt",
            b"dir/a. ",
            b"dir/a\0b",
        ] {
            assert!(zip_path_unsafe(raw), "{raw:?}");
        }
        assert!(!zip_path_unsafe(b"folder/file.txt"));
        assert!(zip_executable_suffix(b"folder/Sample.EXE"));
        assert!(!zip_executable_suffix(b"folder/exe"));
    }
    #[test]
    fn entry_mapping_distinguishes_raw_backing_and_ambiguous_ranges() {
        let (base, opt, sec) = synthetic_pe(64);
        for (entry, wanted) in [
            (0, EntryStatus::NotDeclared),
            (0x100, EntryStatus::InHeaders),
            (0x3000, EntryStatus::OutsideImage),
            (0x800, EntryStatus::Unmapped),
            (0x2000, EntryStatus::NonExecutableSection),
            (0x1000, EntryStatus::ExecutableRawBacked),
        ] {
            let mut d = base.clone();
            put32(&mut d, opt + 16, entry);
            let p = parse_pe_detailed(&d, d.len() as u64).unwrap();
            assert_eq!(p.entry_point_rva, entry);
            assert_eq!(p.entry_point_status, wanted);
            if wanted == EntryStatus::ExecutableRawBacked {
                assert_eq!(p.entry_point_section.as_deref(), Some(".text"));
                assert_eq!(p.entry_point_file_offset, Some(0x200));
            }
        }
        let mut d = base.clone();
        put32(&mut d, sec + 8, 0x300);
        put32(&mut d, opt + 16, 0x1250);
        let p = parse_pe_detailed(&d, d.len() as u64).unwrap();
        assert_eq!(p.entry_point_status, EntryStatus::VirtualOnly);
        assert_eq!(p.entry_point_file_offset, None);
        assert!(p.notes.contains(&PeNote::EntryPointNotRawBacked));
        let mut d = base.clone();
        put32(&mut d, sec + 40 + 12, 0x1000);
        let p = parse_pe_detailed(&d, d.len() as u64).unwrap();
        assert_eq!(p.entry_point_status, EntryStatus::Ambiguous);
        assert!(p.notes.contains(&PeNote::EntryPointAmbiguous));
        assert_eq!(rva_range(0x1000, p.header_size, &p.section_details), None);
        let mut later = base.clone();
        put32(&mut later, sec + 40 + 12, 0x1100);
        let p = parse_pe_detailed(&later, later.len() as u64).unwrap();
        assert_eq!(
            rva_range(0x1000, p.header_size, &p.section_details),
            Some((0x200, 0x100))
        );
        assert_eq!(rva_range(0x1100, p.header_size, &p.section_details), None);

        let mut d = base.clone();
        put32(&mut d, sec + 36, 0xe0000020);
        let p = parse_pe_detailed(&d, d.len() as u64).unwrap();
        assert!(p.notes.contains(&PeNote::WritableExecutableSection));
        assert!(p.section_details[0].execute && p.section_details[0].write);
    }
    /// A synthetic header and inert zero-filled data with import/certificate
    /// metadata moved past the prefix. No instructions or valid signatures.
    fn large_pe_fixture() -> (Vec<u8>, usize, usize, usize) {
        let (base, opt, sec) = synthetic_pe(64);
        let raw = MAX_PREFIX + 0x200;
        let overlay = raw + 0x200;
        let cert = overlay + 16;
        let mut d = vec![0u8; overlay + 256 * 1024 + 32];
        d[..0x400].copy_from_slice(&base[..0x400]);
        d[raw..raw + 0x200].copy_from_slice(&base[0x400..0x600]);
        put32(&mut d, sec + 40 + 20, raw as u32);
        put32(&mut d, opt + 112 + 32, cert as u32);
        d[overlay..overlay + 4].copy_from_slice(b"PK\x03\x04");
        d[cert..cert + 16].copy_from_slice(&base[0x600..0x610]);
        (d, overlay, cert, opt)
    }
    #[test]
    fn large_pe_targeted_reads_resolve_import_and_certificate_without_execution() {
        let (d, overlay, cert, _) = large_pe_fixture();
        let partial = parse_pe_detailed(&d[..MAX_PREFIX], d.len() as u64).unwrap();
        assert_eq!(partial.import_state, TableState::OutsidePrefix);
        assert_eq!(partial.certificate_state, TableState::OutsidePrefix);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("synthetic-large.exe");
        std::fs::write(&path, &d).unwrap();
        let r = inspect(&path).unwrap();
        assert_eq!(r.sha256, format!("{:x}", Sha256::digest(&d)));
        assert_eq!(r.inspected_prefix_bytes, MAX_PREFIX);
        let p = r.pe.unwrap();
        assert_eq!(p.import_state, TableState::Present);
        assert_eq!(p.import_libraries, vec!["fixture.dll"]);
        assert_eq!(p.certificate_state, TableState::Present);
        assert_eq!(p.certificate_range, Some((cert as u32, 16)));
        assert!(
            p.additional_metadata_bytes > 0 && p.additional_metadata_bytes <= PE_EXTRA_READ_BUDGET
        );
        assert!(
            p.additional_metadata_reads > 0 && p.additional_metadata_reads <= PE_EXTRA_READ_COUNT
        );
        let over = p.overlay.unwrap();
        assert_eq!(over.offset, overlay as u64);
        assert_eq!(over.size, (d.len() - overlay) as u64);
        assert_eq!(over.declared_certificate_bytes, Some(16));
        assert_eq!(
            over.bytes_outside_declared_certificate,
            Some(over.size - 16)
        );
        assert_eq!(over.sample_bytes, 2 * PE_OVERLAY_HALF_SAMPLE as u64);
        assert!(!over.sample_complete);
        assert_eq!(over.leading_magic, OverlayMagic::Zip);
        assert!(over.sample_entropy_hundredths.is_some());
        assert_eq!(std::fs::read(&path).unwrap(), d);
    }
    #[test]
    fn overlay_certificate_only_and_invalid_record_are_distinct() {
        let (base, _, _) = synthetic_pe(64);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fixture.exe");
        std::fs::write(&path, &base).unwrap();
        let p = inspect(&path).unwrap().pe.unwrap();
        let over = p.overlay.unwrap();
        assert_eq!(over.size, 16);
        assert_eq!(over.declared_certificate_bytes, Some(16));
        assert_eq!(over.bytes_outside_declared_certificate, Some(0));
        assert!(over.sample_complete);
        let (mut d, _, cert, _) = large_pe_fixture();
        put32(&mut d, cert, 0);
        std::fs::write(&path, &d).unwrap();
        let p = inspect(&path).unwrap().pe.unwrap();
        assert_eq!(p.certificate_state, TableState::Malformed);
        assert!(!p.certificate_table_present);
        let over = p.overlay.unwrap();
        assert_eq!(over.bytes_outside_declared_certificate, None);
        assert_eq!(over.declared_certificate_bytes, None);
    }
    #[test]
    fn targeted_metadata_budget_fails_closed_for_bytes_operations_and_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inert.bin");
        std::fs::write(&path, vec![0u8; PE_EXTRA_READ_BUDGET as usize + 1]).unwrap();
        let mut file = File::open(&path).unwrap();
        let mut r = PeReader::new(&[], PE_EXTRA_READ_BUDGET + 1, Some(&mut file));
        assert_eq!(
            r.read(PE_EXTRA_READ_BUDGET, 2, false).unwrap_err(),
            TableState::Malformed
        );
        assert_eq!(
            r.read(0, PE_EXTRA_READ_BUDGET as usize, false)
                .unwrap()
                .len(),
            PE_EXTRA_READ_BUDGET as usize
        );
        assert_eq!(r.read(0, 1, false).unwrap_err(), TableState::LimitReached);
        assert_eq!(r.bytes_read, PE_EXTRA_READ_BUDGET);
        let mut file = File::open(&path).unwrap();
        let mut r = PeReader::new(&[], PE_EXTRA_READ_BUDGET + 1, Some(&mut file));
        for _ in 0..PE_EXTRA_READ_COUNT {
            assert_eq!(r.read(0, 1, false).unwrap(), vec![0]);
        }
        assert_eq!(r.read(0, 1, false).unwrap_err(), TableState::LimitReached);
        let mut file = File::open(&path).unwrap();
        let mut r = PeReader::new(&[], PE_EXTRA_READ_BUDGET + 100, Some(&mut file));
        assert_eq!(
            r.read(PE_EXTRA_READ_BUDGET + 20, 8, false).unwrap_err(),
            TableState::ReadError
        );
        assert_eq!(r.bytes_read, 0);
    }
    #[test]
    fn filename_only_observations_preserve_evidence_without_hidden_characters() {
        assert_eq!(
            filename_observations("legitimate.exe"),
            vec![FilenameObservation::ExecutableLookingSuffix]
        );
        assert!(
            filename_observations("invoice.PDF.EXE")
                .contains(&FilenameObservation::DoubleExtension)
        );
        assert!(
            filename_observations("invoice\u{202e}.txt.exe")
                .contains(&FilenameObservation::HiddenFormatting)
        );
        assert!(!sanitize_display("invoice\u{202e}.txt.exe", 180).contains('\u{202e}'));
        assert!(filename_observations("readme.txt").is_empty());
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("invoice.pdf.exe");
        std::fs::write(&file, b"harmless educational text").unwrap();
        let r = inspect(&file).unwrap();
        assert_eq!(r.kind, Kind::Text);
        assert!(
            r.filename_observations
                .contains(&FilenameObservation::DoubleExtension)
        );
        assert!(r.known_sample.is_none());
    }
    #[test]
    fn pe32_and_pe64_bounded_static_tables() {
        for bitness in [32, 64] {
            let (d, _, _) = synthetic_pe(bitness);
            let p = parse_pe_detailed(&d, d.len() as u64).unwrap();
            assert_eq!(p.bitness, bitness);
            assert_eq!(p.sections, 2);
            assert_eq!(p.import_state, TableState::Present);
            assert_eq!(p.import_libraries, vec!["fixture.dll"]);
            assert_eq!(p.certificate_state, TableState::Present);
            assert!(p.certificate_table_present);
            assert_eq!(p.data_after_sections, Some(16));
            assert!(
                p.aslr_declared && p.nx_declared && p.cfg_declared && p.high_entropy_va_declared
            );
            assert_eq!(p.section_details[0].entropy_hundredths, Some(0));
            assert!(p.notes.is_empty());
        }
    }
    #[test]
    fn pe_malformed_headers_and_raw_overlap() {
        let (base, opt, sec) = synthetic_pe(64);
        for (at, n, wanted) in [
            (opt + 108, 17, PeProblem::InvalidDirectoryCount),
            (sec + 20, 0x100, PeProblem::InvalidSectionLayout),
            (sec + 16, u32::MAX, PeProblem::InvalidSectionLayout),
            (sec + 40 + 20, 0x200, PeProblem::OverlappingRawSections),
            (0x3c, u32::MAX, PeProblem::HeaderOutsideFile),
        ] {
            let mut d = base.clone();
            put32(&mut d, at, n);
            assert_eq!(parse_pe_detailed(&d, d.len() as u64).unwrap_err(), wanted);
        }
        let mut d = base.clone();
        put16(&mut d, 0x94, 96);
        assert_eq!(
            parse_pe_detailed(&d, d.len() as u64).unwrap_err(),
            PeProblem::InvalidOptionalHeader
        );
        let mut d = base.clone();
        put16(&mut d, 0x86, 97);
        assert_eq!(
            parse_pe_detailed(&d, d.len() as u64).unwrap_err(),
            PeProblem::InvalidSectionCount
        );
        let mut d = base[..64].to_vec();
        put32(&mut d, 0x3c, 0x150000);
        assert_eq!(
            parse_pe_detailed(&d, 0x200000).unwrap_err(),
            PeProblem::HeaderOutsidePrefix
        );
    }
    #[test]
    fn pe_partial_and_malformed_tables_remain_distinct() {
        let (d, opt, sec) = synthetic_pe(64);
        let partial = parse_pe_detailed(&d[..0x420], d.len() as u64).unwrap();
        assert_eq!(partial.import_state, TableState::OutsidePrefix);
        assert_eq!(partial.certificate_state, TableState::OutsidePrefix);
        assert_eq!(partial.section_details[1].entropy_hundredths, None);
        let mut broken = d.clone();
        put32(&mut broken, 0x600, 0);
        put32(&mut broken, 0x40c, 0x9999);
        let p = parse_pe_detailed(&broken, broken.len() as u64).unwrap();
        assert_eq!(p.import_state, TableState::Malformed);
        assert_eq!(p.certificate_state, TableState::Malformed);
        assert!(!p.certificate_table_present);
        let mut overlap = d.clone();
        put32(&mut overlap, opt + 112 + 32, 0x200);
        let p = parse_pe_detailed(&overlap, overlap.len() as u64).unwrap();
        assert_eq!(p.certificate_state, TableState::Malformed);
        let mut virtual_overlap = d.clone();
        put32(&mut virtual_overlap, sec + 40 + 12, 0x1000);
        let p = parse_pe_detailed(&virtual_overlap, virtual_overlap.len() as u64).unwrap();
        assert!(p.notes.contains(&PeNote::OverlappingVirtualSections));
        assert_eq!(p.import_state, TableState::Malformed);
    }
    #[test]
    fn pe_mutation_and_truncation_never_panic() {
        let (base, _, _) = synthetic_pe(64);
        for n in 0..base.len() {
            let _ = parse_pe_detailed(&base[..n], base.len() as u64);
        }
        let mut seed = 0x5eed_cafeu32;
        for _ in 0..1024 {
            let mut d = base.clone();
            for _ in 0..4 {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                let at = (seed as usize) % d.len();
                d[at] ^= (seed >> 24) as u8;
            }
            let _ = parse_pe_detailed(&d, d.len() as u64);
        }
    }
    #[test]
    fn entropy_counts_each_byte_once_and_empty_is_undefined() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("uniform.bin");
        let bytes: Vec<u8> = (0..CHUNK * 3 + 256).map(|n| n as u8).collect();
        std::fs::write(&p, &bytes).unwrap();
        let r = inspect(&p).unwrap();
        assert_eq!(r.entropy_hundredths, Some(800));
        assert_eq!(r.sha256, format!("{:x}", Sha256::digest(&bytes)));
        std::fs::write(&p, vec![0u8; CHUNK + 17]).unwrap();
        assert_eq!(inspect(&p).unwrap().entropy_hundredths, Some(0));
        std::fs::write(&p, []).unwrap();
        assert_eq!(inspect(&p).unwrap().entropy_hundredths, None);
    }
    #[test]
    fn extension_and_text_identification_are_bounded() {
        let (data, _, _) = synthetic_pe(32);
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("looks-like-text.txt");
        std::fs::write(&p, &data).unwrap();
        let r = inspect(&p).unwrap();
        assert_eq!(r.kind, Kind::Pe);
        assert_eq!(r.extension_status, ExtensionStatus::Mismatch);
        assert_eq!(identify(b"a\xc3", 3, false), Kind::Text);
        assert_eq!(identify(b"a\xc3", 2, false), Kind::Unknown);
        let mut text = vec![b'a'; 6000];
        text.push(0);
        assert_eq!(identify(&text, text.len() as u64, false), Kind::Unknown);
        assert_eq!(
            extension_status("docx", Kind::Zip),
            ExtensionStatus::Matches
        );
        assert_eq!(
            extension_status("bin", Kind::Pe),
            ExtensionStatus::Unrecognized
        );
    }
    #[test]
    fn valid_text_and_exact_hash() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("hello-bilingual.txt");
        std::fs::write(&p, b"hello\n").unwrap();
        let r = inspect(&p).unwrap();
        assert_eq!(r.kind, Kind::Text);
        assert_eq!(
            r.sha256,
            "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"
        );
        assert!(r.indicators.is_empty());
    }
    #[test]
    fn rejects_directories_and_large_file() {
        let d = tempfile::tempdir().unwrap();
        assert!(inspect(d.path()).is_err());
        let p = d.path().join("large.bin");
        File::create(&p).unwrap().set_len(MAX_FILE + 1).unwrap();
        assert!(inspect(&p).is_err());
    }
    #[test]
    fn bad_pe_no_panic() {
        let mut d = vec![0u8; 1024];
        d[..2].copy_from_slice(b"MZ");
        d[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse_pe(&d, d.len() as u64).is_none());
        for l in 0..128 {
            assert!(parse_pe(&d[..l], l as u64).is_none());
        }
    }
    #[test]
    fn utf16_indicator_bounded() {
        let b: Vec<_> = "CrypTUnProtectData".bytes().flat_map(|x| [x, 0]).collect();
        let mut tags = [false; SIGNATURES.len()];
        add_tags(&b, &mut tags);
        assert!(tags[2]);
    }
    #[test]
    fn full_scan_and_exact_copy() {
        let d = tempfile::tempdir().unwrap();
        let source = d.path().join("benign.bin");
        let mut src = vec![0u8; MAX_PREFIX + CHUNK - 2];
        src.extend_from_slice(b"WinHTTP");
        std::fs::write(&source, &src).unwrap();
        let r = inspect(&source).unwrap();
        assert!(r.indicators.contains(&"network"));
        let destination = d.path().join("copy.bin");
        copy_checked(&source, &destination, &r, false).unwrap();
        assert_eq!(std::fs::read(destination).unwrap(), src);
        std::fs::write(&source, b"another harmless text").unwrap();
        assert!(copy_checked(&source, &d.path().join("changed.bin"), &r, false).is_err());
    }
    #[test]
    fn exact_blacklist_only() {
        assert!(
            known_sample("713cac662e94db8068103976b8d71883d7ae7a94f46c35f3c024a2c0cf0c94b1")
                .is_some()
        );
        assert!(
            known_sample("a13cac662e94db8068103976b8d71883d7ae7a94f46c35f3c024a2c0cf0c94b1")
                .is_none()
        );
    }
    #[test]
    fn strips_fake_newlines_and_bidi() {
        assert_eq!(sanitize_display("a\n\r\u{202e}b\tc", 2), "ab");
    }
}
