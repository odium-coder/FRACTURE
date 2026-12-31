//! FRACTURE's embedded, offline exact SHA-256 signature catalog.
//! Only digest metadata is embedded; there are no executable patterns, payloads,
//! network requests or user-supplied signature scripts. The entire catalog is
//! validated before lookup; an invalid or duplicate entry rejects the catalog.
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::LazyLock};

const EMBEDDED: &[u8] = include_bytes!("../assets/signatures.json");
const MAX_BYTES: usize = 512 * 1024;
const MAX_ENTRIES: usize = 1024;
const SCHEMA_VERSION: u32 = 1;
pub const LEGACY_HASHES: [&str; 4] = [
    "713cac662e94db8068103976b8d71883d7ae7a94f46c35f3c024a2c0cf0c94b1",
    "3050d84a7b1cd6e5a40ae721a87d886288b9857715d8144e94e920bbe558f204",
    "73a5aa8f7e8f8efe47b0bdeb6d567ef6298052496d392c0d618b29c8aac059ef",
    "e3303fee384a44d65c45d16083247390d610457e9a92e0c88f851bc8965ae185",
];
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Classification {
    Ransomware,
    InformationStealer,
    Destructive,
    Trojan,
    Webshell,
    Backdoor,
    LogTampering,
    IncidentMalware,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Evidence {
    MalwareAnalysisReport,
    AdvisoryIdentifiedSample,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisorySignature {
    pub sha256: String,
    pub label: String,
    pub classification: Classification,
    pub family: Option<String>,
    pub source_id: String,
    pub source_date: String,
    pub source_url: String,
    pub source_location: String,
    pub evidence: Evidence,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCatalog {
    schema_version: u32,
    version: String,
    catalog_date: String,
    entries: Vec<AdvisorySignature>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogError {
    SizeLimit,
    InvalidJson,
    InvalidCatalog,
    InvalidEntry,
    DuplicateDigest,
}
#[derive(Debug)]
pub struct Catalog {
    version: String,
    catalog_date: String,
    entries: BTreeMap<[u8; 32], AdvisorySignature>,
}
fn digest_key(s: &str) -> Option<[u8; 32]> {
    let s = s.as_bytes();
    if s.len() != 64 {
        return None;
    }
    fn hex(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    let mut out = [0; 32];
    for (i, pair) in s.chunks_exact(2).enumerate() {
        out[i] = (hex(pair[0])? << 4) | hex(pair[1])?;
    }
    Some(out)
}
fn safe_ascii(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes().all(|b| (b' '..=b'~').contains(&b))
        && s.trim() == s
}
fn valid_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10
        || b[4] != b'-'
        || b[7] != b'-'
        || !b
            .iter()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit())
    {
        return false;
    }
    let (Some(year), Some(month), Some(day)) = (
        s[..4].parse::<u32>().ok(),
        s[5..7].parse::<usize>().ok(),
        s[8..].parse::<u8>().ok(),
    ) else {
        return false;
    };
    if !(2000..=9999).contains(&year) || !(1..=12).contains(&month) {
        return false;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = [
        31,
        28 + u8::from(leap),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    (1..=days[month - 1]).contains(&day)
}
fn valid_source(s: &str) -> bool {
    let Some(path) = s.strip_prefix("https://www.cisa.gov/sites/default/files/") else {
        return false;
    };
    let path = path.replace("%20", "_");
    s.len() <= 240
        && path.ends_with(".pdf")
        && path.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
}
impl Catalog {
    fn parse(data: &[u8]) -> Result<Self, CatalogError> {
        if data.len() > MAX_BYTES {
            return Err(CatalogError::SizeLimit);
        }
        let raw: RawCatalog =
            serde_json::from_slice(data).map_err(|_| CatalogError::InvalidJson)?;
        if raw.schema_version != SCHEMA_VERSION
            || !valid_date(&raw.catalog_date)
            || !safe_ascii(&raw.version, 32)
            || !raw
                .version
                .strip_prefix(&format!("{}.", raw.catalog_date.replace('-', ".")))
                .is_some_and(|revision| {
                    !revision.is_empty()
                        && revision.len() <= 4
                        && revision.bytes().all(|b| b.is_ascii_digit())
                        && revision.as_bytes()[0] != b'0'
                })
            || raw.entries.is_empty()
            || raw.entries.len() > MAX_ENTRIES
        {
            return Err(CatalogError::InvalidCatalog);
        }
        let mut entries = BTreeMap::new();
        for entry in raw.entries {
            let key = digest_key(&entry.sha256).ok_or(CatalogError::InvalidEntry)?;
            if key == [0; 32]
                || !safe_ascii(&entry.label, 120)
                || !safe_ascii(&entry.source_id, 64)
                || !entry
                    .source_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
                || !valid_date(&entry.source_date)
                || entry.source_date > raw.catalog_date
                || !valid_source(&entry.source_url)
                || !safe_ascii(&entry.source_location, 120)
                || entry
                    .family
                    .as_deref()
                    .is_some_and(|family| !safe_ascii(family, 64))
                || match entry.evidence {
                    Evidence::MalwareAnalysisReport => !entry.source_id.starts_with("MAR-"),
                    Evidence::AdvisoryIdentifiedSample => !entry.source_id.starts_with("AA"),
                }
            {
                return Err(CatalogError::InvalidEntry);
            }
            if LEGACY_HASHES.iter().any(|d| digest_key(d) == Some(key))
                || entries.insert(key, entry).is_some()
            {
                return Err(CatalogError::DuplicateDigest);
            }
        }
        Ok(Self {
            version: raw.version,
            catalog_date: raw.catalog_date,
            entries,
        })
    }
    pub fn version(&self) -> &str {
        &self.version
    }
    pub fn catalog_date(&self) -> &str {
        &self.catalog_date
    }
    pub fn count(&self) -> usize {
        self.entries.len()
    }
    pub fn lookup(&self, digest: &str) -> Option<&AdvisorySignature> {
        self.entries.get(&digest_key(digest)?)
    }
}
static DATABASE: LazyLock<Result<Catalog, CatalogError>> =
    LazyLock::new(|| Catalog::parse(EMBEDDED));
pub fn catalog() -> Result<&'static Catalog, CatalogError> {
    DATABASE.as_ref().map_err(|e| *e)
}
/// An unknown digest is not a clean verdict; a catalog failure is not a miss.
pub fn lookup(digest: &str) -> Result<Option<&'static AdvisorySignature>, CatalogError> {
    Ok(catalog()?.lookup(digest))
}

#[cfg(test)]
mod tests {
    use super::*;
    const SAMPLE: &str = "0b5b31af5956158bfbd14f6cbf4f1bca23c5d16a40dbf3758f3289146c565f43";
    #[test]
    fn embedded_database_real_sources_and_exact_keys() {
        let db = catalog().unwrap();
        assert_eq!(db.version(), "2026.12.31.3");
        assert_eq!(db.count(), 100);
        let record = lookup(SAMPLE).unwrap().unwrap();
        assert_eq!(record.family.as_deref(), Some("Akira"));
        assert_eq!(record.classification, Classification::Ransomware);
        assert_eq!(record.source_id, "AA24-109A");
        let wiper = lookup("a196c6b8ffcb97ffb276d04f354696e2391311db3841ae16c8c9f56f36a38e92")
            .unwrap()
            .unwrap();
        assert_eq!(wiper.classification, Classification::Destructive);
        assert_eq!(wiper.source_id, "AA22-057A");
        let stealer = lookup("e2ef455e92b3cb5a4c0f3093191d0bfb4fe3ff961e2a403feaa26060a298c70f")
            .unwrap()
            .unwrap();
        assert_eq!(stealer.classification, Classification::InformationStealer);
        assert_eq!(stealer.family.as_deref(), Some("ICONICSTEALER"));
        // Mixed incident reports list legitimate/dual-use software too; explicit exclusions.
        assert!(
            lookup("df847abbfac55fb23715cde02ab52cbe59f14076f9e4bd15edbe28dcecb2a348")
                .unwrap()
                .is_none()
        );

        assert_eq!(lookup(&SAMPLE.to_ascii_uppercase()).unwrap(), Some(record));
        let mut modified = SAMPLE.to_owned();
        modified.replace_range(..1, "1");
        assert_eq!(lookup(&modified).unwrap(), None);
        for invalid in [
            "",
            "filename.exe",
            "12",
            &"g".repeat(64),
            &format!(" {SAMPLE}"),
        ] {
            assert!(lookup(invalid).unwrap().is_none());
        }
        for (key, record) in &db.entries {
            assert_eq!(digest_key(&record.sha256), Some(*key));
            assert_eq!(db.lookup(&record.sha256), Some(record));
            assert!(valid_source(&record.source_url));
        }
        for digest in LEGACY_HASHES {
            assert!(lookup(digest).unwrap().is_none());
        }
    }
    fn fixture() -> serde_json::Value {
        let mut data: serde_json::Value = serde_json::from_slice(EMBEDDED).unwrap();
        data["entries"].as_array_mut().unwrap().truncate(1);
        data
    }
    fn validate(data: &serde_json::Value) -> Result<Catalog, CatalogError> {
        Catalog::parse(&serde_json::to_vec(data).unwrap())
    }
    #[test]
    fn duplicates_and_legacy_conflicts_reject_whole_catalog() {
        let mut data = fixture();
        let mut extra = data["entries"][0].clone();
        extra["label"] = "Conflict".into();
        extra["sha256"] = extra["sha256"]
            .as_str()
            .unwrap()
            .to_ascii_uppercase()
            .into();
        data["entries"].as_array_mut().unwrap().push(extra);
        assert!(matches!(
            validate(&data),
            Err(CatalogError::DuplicateDigest)
        ));
        let mut data = fixture();
        data["entries"][0]["sha256"] = LEGACY_HASHES[1].into();
        assert!(matches!(
            validate(&data),
            Err(CatalogError::DuplicateDigest)
        ));
    }
    #[test]
    fn invalid_catalog_and_records_fail_closed() {
        assert!(matches!(
            Catalog::parse(&vec![b' '; MAX_BYTES + 1]),
            Err(CatalogError::SizeLimit)
        ));
        assert!(matches!(
            Catalog::parse(b"{\"schema_version\":1,\"schema_version\":1}"),
            Err(CatalogError::InvalidJson)
        ));
        let mut data = fixture();
        data["version"] = "2026.12.31.0".into();
        assert!(matches!(validate(&data), Err(CatalogError::InvalidCatalog)));
        let mut data = fixture();
        data["schema_version"] = 99.into();
        assert!(matches!(validate(&data), Err(CatalogError::InvalidCatalog)));
        for (field, value) in [
            ("source_url", "https://www.cisa.gov.evil.invalid/test.pdf"),
            (
                "source_url",
                "https://www.cisa.gov/sites/default/files/../private.pdf",
            ),
            ("sha256", "xx"),
            ("source_date", "2025-02-30"),
            ("source_date", "2099-01-01"),
            ("label", "name\nforged"),
            ("evidence", "unverified"),
        ] {
            let mut data = fixture();
            data["entries"][0][field] = value.into();
            assert!(validate(&data).is_err(), "accepted {field}={value}");
        }
        let mut data = fixture();
        data["entries"][0]["extra"] = true.into();
        assert!(matches!(validate(&data), Err(CatalogError::InvalidJson)));
        let mut data = fixture();
        data["entries"] = serde_json::json!([]);
        assert!(matches!(validate(&data), Err(CatalogError::InvalidCatalog)));
    }
}
