//! Conservative mapping of documented scanner process results. No scanner
//! process is launched here. "NoAlert" is not a safe-file verdict.
use crate::locale::{Clam, Defender, DrWeb, Eset};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Seek, SeekFrom};

/// Versioned affirmative consent, not an inferred enabled setting.
pub const AUTO_CONSENT_ON: &[u8] = b"FRACTURE_AUTO_AV_V1=1\n";
pub const AUTO_CONSENT_OFF: &[u8] = b"FRACTURE_AUTO_AV_V1=0\n";
pub fn parse_auto_consent(bytes: &[u8]) -> Option<bool> {
    match bytes {
        AUTO_CONSENT_ON => Some(true),
        AUTO_CONSENT_OFF => Some(false),
        _ => None,
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AutoDecision {
    Disabled,
    SkipKnown,
    Scan,
}
/// Only a successful user-initiated inspection may call this with its captured
/// consent. Known malicious or malformed identities are not copied automatically.
pub fn automatic_decision(consented: bool, digest: &str) -> AutoDecision {
    if !consented || !crate::reputation::is_sha256(digest) {
        AutoDecision::Disabled
    } else if crate::analysis::known_sample_id(digest).is_some() {
        AutoDecision::SkipKnown
    } else {
        AutoDecision::Scan
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Exit {
    Code(i32),
    Error,
    Timeout,
    CleanupFailed,
    TrustUnconfirmed,
}
/// Conservative exact certificate organization allowlist. The OS trust check
/// is separate; a matching text field alone is never accepted. An unlisted
/// legitimate publisher/version fails closed rather than bypassing validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Publisher {
    Microsoft,
    CiscoClam,
    Eset,
    DoctorWeb,
}
pub fn expected_publisher(p: Publisher, organization: &str) -> bool {
    let candidates: &[&str] = match p {
        Publisher::Microsoft => &["Microsoft Corporation"],
        Publisher::CiscoClam => &["Cisco Systems, Inc.", "Cisco Systems Inc."],
        Publisher::Eset => &["ESET, spol. s r.o.", "ESET, spol. s r.o"],
        Publisher::DoctorWeb => &["Doctor Web, Ltd.", "Doctor Web, Ltd", "Doctor Web Ltd."],
    };
    candidates
        .iter()
        .any(|candidate| organization.eq_ignore_ascii_case(candidate))
}
/// Real scanner milestones. No estimated percentages or dummy detection results.
#[derive(Clone, Copy, Debug)]
pub enum Progress {
    Discovering,
    CheckingDefender,
    CheckingClam,
    CheckingEset,
    CheckingDrWeb,
    DefenderDone(Defender),
    ClamDone(Clam),
    EsetDone(Eset),
    DrWebDone(DrWeb),
}
/// Microsoft documents code 0 for either no malware or successful
/// remediation. The caller explicitly requests a report-only custom scan;
/// this mapping records the CLI's zero code, not proof of full coverage.
/// Code 2 can be detection, user action needed, or a scan failure.
pub fn defender(exit: Exit) -> Defender {
    match exit {
        Exit::Code(0) => Defender::NoAlert,
        Exit::Code(2) => Defender::AlertOrFailure,
        Exit::Timeout => Defender::TimedOut,
        Exit::CleanupFailed => Defender::CleanupFailed,
        Exit::TrustUnconfirmed => Defender::TrustUnconfirmed,
        _ => Defender::Error,
    }
}
/// The installed ClamAV CLI is invoked with --alert-exceeds-max=yes.
/// A code 1 may be an actual detection or a Heuristics.Limits.Exceeded
/// alert. The legacy Detected variant must be presented as ambiguous.
pub fn clam(exit: Exit) -> Clam {
    match exit {
        Exit::Code(0) => Clam::NoAlert,
        Exit::Code(1) => Clam::Detected,
        Exit::Timeout => Clam::TimedOut,
        Exit::CleanupFailed => Clam::CleanupFailed,
        Exit::TrustUnconfirmed => Clam::TrustUnconfirmed,
        _ => Clam::Error,
    }
}
pub fn eset(exit: Exit) -> Eset {
    // https://help.eset.com/esu/20/en-US/advanced_cmd.html
    match exit {
        Exit::Code(0) => Eset::NoAlert,
        Exit::Code(1 | 50) => Eset::Detected,
        Exit::Code(10) => Eset::Incomplete,
        // ESET explicitly documents >100 as not scanned, not a detection.
        Exit::Code(n) if n > 100 => Eset::Incomplete,
        Exit::Timeout => Eset::TimedOut,
        Exit::CleanupFailed => Eset::CleanupFailed,
        Exit::TrustUnconfirmed => Eset::TrustUnconfirmed,
        _ => Eset::Error,
    }
}

/// Dr.Web Security Space v12 Appendix A, report-only actions and explicit
/// bounded scope. The final single verified input path is appended separately.
pub const DRWEB_DETECT_ONLY_ARGS: &[&str] = &[
    "/AAD:R",
    "/AAR:R",
    "/ACN:R",
    "/ADL:R",
    "/AES:R",
    "/AHT:R",
    "/AIC:R",
    "/AIN:R",
    "/AJK:R",
    "/AML:R",
    "/ARW:R",
    "/ASU:R",
    "/DR-",
    "/REP-",
    "/LN-",
    "/TM-",
    "/TB-",
    "/TR-",
    "/W:60",
    "/ARL:12",
    "/ARS:262144",
    "/ARX:262144",
    "/SDC-",
];
pub fn drweb_v12_version(signature: u32, product_version_ms: u32, file_version_ms: u32) -> bool {
    signature == 0xFEEF04BD && (product_version_ms >> 16 == 12 || file_version_ms >> 16 == 12)
}

/// Dr.Web v12 Console Scanner documented return codes; an abort is
/// incomplete, not a confirmed negative result.
pub fn drweb(exit: Exit) -> DrWeb {
    match exit {
        Exit::Code(0) => DrWeb::NoAlert,
        Exit::Code(1) => DrWeb::Detected,
        Exit::Code(255) => DrWeb::Incomplete,
        Exit::Timeout => DrWeb::TimedOut,
        Exit::CleanupFailed => DrWeb::CleanupFailed,
        Exit::TrustUnconfirmed => DrWeb::TrustUnconfirmed,
        _ => DrWeb::Error,
    }
}

/// Minimal bounded PE image header inspection for a scanner *executable*.
/// This is a format check, not validation of a publisher or a trust verdict.
/// The caller holds a verified local file handle before any scanner launch.
/// No image is mapped or loaded, and no sections or instructions are read.
pub fn scanner_executable_header(mut input: impl Read + Seek) -> io::Result<bool> {
    let mut dos = [0u8; 64];
    input.seek(SeekFrom::Start(0))?;
    if let Err(e) = input.read_exact(&mut dos) {
        return if e.kind() == io::ErrorKind::UnexpectedEof {
            Ok(false)
        } else {
            Err(e)
        };
    }
    if &dos[..2] != b"MZ" {
        return Ok(false);
    }
    let offset = u32::from_le_bytes(dos[60..64].try_into().expect("fixed DOS field"));
    if !(64..=1_048_576).contains(&offset) {
        return Ok(false);
    }
    input.seek(SeekFrom::Start(u64::from(offset)))?;
    let mut pe = [0u8; 94];
    if let Err(e) = input.read_exact(&mut pe) {
        return if e.kind() == io::ErrorKind::UnexpectedEof {
            Ok(false)
        } else {
            Err(e)
        };
    }
    if &pe[..4] != b"PE\0\0" {
        return Ok(false);
    }
    let machine = u16::from_le_bytes([pe[4], pe[5]]);
    let sections = u16::from_le_bytes([pe[6], pe[7]]);
    let opt = u16::from_le_bytes([pe[20], pe[21]]);
    let characteristics = u16::from_le_bytes([pe[22], pe[23]]);
    let magic = u16::from_le_bytes([pe[24], pe[25]]);
    let subsystem = u16::from_le_bytes([pe[92], pe[93]]);
    // PE executable images may be x86 or x64; Windows on ARM supports
    // ARM64 images too. Reject DLLs, system images and truncated headers.
    let format = match (machine, magic) {
        (0x014c, 0x010b) => opt >= 96,
        (0x8664 | 0xaa64, 0x020b) => opt >= 112,
        _ => false,
    };
    if !format
        || !matches!(subsystem, 2 | 3)
        || sections == 0
        || sections > 96
        || characteristics & 0x0002 == 0
        || characteristics & (0x1000 | 0x2000) != 0
    {
        return Ok(false);
    }
    // Ensure optional-header and declared section table fit in the stream.
    let end_headers = u64::from(offset) + 24 + u64::from(opt) + 40 * u64::from(sections);
    let end_file = input.seek(SeekFrom::End(0))?;
    Ok(end_headers <= end_file)
}

/// Re-read the staged copy while its opened handle is pinned. Bound the
/// byte count by the accepted report size and reject both truncation and growth.
pub fn matches_capture(
    mut input: impl Read,
    expected_size: u64,
    expected_hash: &str,
) -> io::Result<bool> {
    if expected_size > crate::analysis::MAX_FILE
        || expected_hash.len() != 64
        || !expected_hash.as_bytes().iter().all(u8::is_ascii_hexdigit)
    {
        return Ok(false);
    }
    let mut hash = Sha256::new();
    let mut total = 0u64;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let cap = (expected_size.saturating_sub(total) + 1).min(buf.len() as u64) as usize;
        let n = input.read(&mut buf[..cap])?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > expected_size {
            return Ok(false);
        }
        hash.update(&buf[..n]);
    }
    Ok(total == expected_size
        && format!("{:x}", hash.finalize()).eq_ignore_ascii_case(expected_hash))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scanner_header_requires_bounded_pe_application_image() {
        use std::io::Cursor;
        fn fixture(machine: u16, magic: u16, flags: u16, opt: u16) -> Vec<u8> {
            let mut b = vec![0u8; 512];
            b[..2].copy_from_slice(b"MZ");
            b[60..64].copy_from_slice(&128u32.to_le_bytes());
            b[128..132].copy_from_slice(b"PE\0\0");
            b[132..134].copy_from_slice(&machine.to_le_bytes());
            b[134..136].copy_from_slice(&1u16.to_le_bytes());
            b[148..150].copy_from_slice(&opt.to_le_bytes());
            b[150..152].copy_from_slice(&flags.to_le_bytes());
            b[152..154].copy_from_slice(&magic.to_le_bytes());
            b[220..222].copy_from_slice(&3u16.to_le_bytes());
            b
        }
        for b in [
            fixture(0x014c, 0x010b, 2, 224),
            fixture(0x8664, 0x020b, 2, 240),
            fixture(0xaa64, 0x020b, 2, 240),
        ] {
            assert!(scanner_executable_header(Cursor::new(&b)).unwrap());
            assert!(!scanner_executable_header(Cursor::new(&b[..154])).unwrap());
        }
        for b in [
            vec![],
            b"not an executable".to_vec(),
            fixture(0x8664, 0x010b, 2, 224),
            fixture(0x8664, 0x020b, 0x2002, 240),
            fixture(0x8664, 0x020b, 0x1002, 240),
            fixture(0x8664, 0x020b, 0, 240),
            fixture(0x8664, 0x020b, 2, 2),
        ] {
            assert!(!scanner_executable_header(Cursor::new(&b)).unwrap());
        }
        let mut native = fixture(0x8664, 0x020b, 2, 240);
        native[220..222].copy_from_slice(&1u16.to_le_bytes());
        assert!(!scanner_executable_header(Cursor::new(native)).unwrap());
        let mut overflow = fixture(0x8664, 0x020b, 2, 240);
        overflow[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(!scanner_executable_header(Cursor::new(overflow)).unwrap());
    }

    #[test]
    fn automatic_scan_requires_exact_affirmative_consent_and_valid_unknown_hash() {
        assert_eq!(parse_auto_consent(AUTO_CONSENT_ON), Some(true));
        assert_eq!(parse_auto_consent(AUTO_CONSENT_OFF), Some(false));
        for bytes in [
            b"".as_slice(),
            b"yes",
            b"true",
            b"FRACTURE_AUTO_AV_V1=1",
            b"FRACTURE_AUTO_AV_V1=1\nextra",
            b"FRACTURE_AUTO_AV_V1=2\n",
        ] {
            assert_eq!(parse_auto_consent(bytes), None);
        }
        let known = [
            "713cac662e94db8068103976b8d71883d7ae7a94f46c35f3c024a2c0cf0c94b1",
            "73a5aa8f7e8f8efe47b0bdeb6d567ef6298052496d392c0d618b29c8aac059ef",
            "e3303fee384a44d65c45d16083247390d610457e9a92e0c88f851bc8965ae185",
            "3050d84a7b1cd6e5a40ae721a87d886288b9857715d8144e94e920bbe558f204",
        ];
        for hash in known {
            assert_eq!(automatic_decision(true, hash), AutoDecision::SkipKnown);
            assert_eq!(automatic_decision(false, hash), AutoDecision::Disabled);
        }
        assert_eq!(
            automatic_decision(false, &"a".repeat(64)),
            AutoDecision::Disabled
        );
        assert_eq!(
            automatic_decision(true, &"a".repeat(64)),
            AutoDecision::Scan
        );
        assert_eq!(automatic_decision(true, "invalid"), AutoDecision::Disabled);
    }
    #[test]
    fn drweb_v12_arguments_and_exit_codes_are_conservative() {
        assert!(drweb_v12_version(0xFEEF04BD, 12 << 16, 0));
        assert!(drweb_v12_version(0xFEEF04BD, 0, 12 << 16));
        assert!(!drweb_v12_version(0, 12 << 16, 12 << 16));
        assert!(!drweb_v12_version(0xFEEF04BD, 11 << 16, 11 << 16));
        for name in [
            "/AAD:R",
            "/AAR:R",
            "/ACN:R",
            "/ADL:R",
            "/AES:R",
            "/AHT:R",
            "/AIC:R",
            "/AIN:R",
            "/AJK:R",
            "/AML:R",
            "/ARW:R",
            "/ASU:R",
            "/DR-",
            "/LN-",
            "/TM-",
            "/TB-",
            "/TR-",
            "/W:60",
            "/ARL:12",
            "/ARS:262144",
            "/ARX:262144",
        ] {
            assert!(DRWEB_DETECT_ONLY_ARGS.contains(&name), "{name}");
        }
        for forbidden in ["/LS", "/GO", "/FULL", "/FAST"] {
            assert!(!DRWEB_DETECT_ONLY_ARGS.contains(&forbidden));
        }
        assert_eq!(drweb(Exit::Code(0)), DrWeb::NoAlert);
        assert_eq!(drweb(Exit::Code(1)), DrWeb::Detected);
        assert_eq!(drweb(Exit::Code(255)), DrWeb::Incomplete);
        for code in [-1, 2, 10, 11, 12, 100] {
            assert_eq!(drweb(Exit::Code(code)), DrWeb::Error);
        }
        assert_eq!(drweb(Exit::Timeout), DrWeb::TimedOut);
        assert_eq!(drweb(Exit::CleanupFailed), DrWeb::CleanupFailed);
    }
    #[test]
    fn capture_must_match_size_and_digest() {
        let b = b"benign three-engine fixture";
        let hash = format!("{:x}", Sha256::digest(b));
        assert!(matches_capture(&b[..], b.len() as u64, &hash).unwrap());
        assert!(!matches_capture(&b[..b.len() - 1], b.len() as u64, &hash).unwrap());
        assert!(!matches_capture(&b[..], b.len() as u64 - 1, &hash).unwrap());
        assert!(!matches_capture(&b[..], b.len() as u64, &"0".repeat(64)).unwrap());
        assert!(!matches_capture(&b[..], u64::MAX, &hash).unwrap());
    }
    #[test]
    fn return_codes_fail_closed() {
        assert!(matches!(defender(Exit::Code(0)), Defender::NoAlert));
        assert!(matches!(defender(Exit::Code(2)), Defender::AlertOrFailure));
        assert!(matches!(clam(Exit::Code(1)), Clam::Detected));
        assert!(matches!(eset(Exit::Code(1)), Eset::Detected));
        assert!(matches!(eset(Exit::Code(50)), Eset::Detected));
        assert!(matches!(eset(Exit::Code(0)), Eset::NoAlert));
        assert!(matches!(eset(Exit::Code(10)), Eset::Incomplete));
        for n in [101, 255, i32::MAX] {
            assert!(matches!(eset(Exit::Code(n)), Eset::Incomplete));
        }
        for n in [-1, 3, 100, 255, i32::MIN, i32::MAX] {
            assert!(matches!(defender(Exit::Code(n)), Defender::Error));
            assert!(matches!(clam(Exit::Code(n)), Clam::Error));
        }
        for n in [-1, 2, 3, 100, i32::MIN] {
            assert!(matches!(eset(Exit::Code(n)), Eset::Error));
        }
        assert!(matches!(clam(Exit::Code(0)), Clam::NoAlert));
        assert!(matches!(clam(Exit::Code(2)), Clam::Error));
        assert!(matches!(defender(Exit::Timeout), Defender::TimedOut));
        assert!(matches!(clam(Exit::Timeout), Clam::TimedOut));
        assert!(matches!(eset(Exit::Timeout), Eset::TimedOut));
        assert!(matches!(eset(Exit::Error), Eset::Error));
        assert!(matches!(
            defender(Exit::CleanupFailed),
            Defender::CleanupFailed
        ));
        assert!(matches!(clam(Exit::CleanupFailed), Clam::CleanupFailed));
        assert!(matches!(eset(Exit::CleanupFailed), Eset::CleanupFailed));
    }
}

#[cfg(test)]
mod publisher_tests {
    use super::*;
    #[test]
    fn exact_publisher_names_only() {
        assert!(expected_publisher(
            Publisher::Microsoft,
            "Microsoft Corporation"
        ));
        assert!(expected_publisher(
            Publisher::CiscoClam,
            "Cisco Systems, Inc."
        ));
        assert!(expected_publisher(Publisher::Eset, "ESET, spol. s r.o."));
        assert!(expected_publisher(Publisher::DoctorWeb, "Doctor Web, Ltd."));
        for bad in [
            "",
            "Microsoft",
            "Microsoft Corporation LLC",
            " Microsoft Corporation",
            "Microsoft Corporation\0",
            "Microsoft Corporation\n",
            "MICROSOFT CORP.",
            "ESET, spol. s r.o.",
        ] {
            assert!(!expected_publisher(Publisher::Microsoft, bad));
        }
        assert!(matches!(
            defender(Exit::TrustUnconfirmed),
            Defender::TrustUnconfirmed
        ));
        assert!(matches!(
            clam(Exit::TrustUnconfirmed),
            Clam::TrustUnconfirmed
        ));
        assert!(matches!(
            eset(Exit::TrustUnconfirmed),
            Eset::TrustUnconfirmed
        ));
        assert!(matches!(
            drweb(Exit::TrustUnconfirmed),
            DrWeb::TrustUnconfirmed
        ));
    }
}
