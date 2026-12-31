use crate::analysis::sanitize_display;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, MapAccess, Visitor},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    io::{self, Read},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

pub const MAX_JSON: usize = 2 * 1024 * 1024;
const MAX_ENGINES: usize = 500;

#[derive(Clone, Debug, Serialize)]
pub struct Reputation {
    pub source: Source,
    /// Identity is always retained so rendering can fail closed on stale evidence.
    pub sha256: String,
    pub analyzed_unix: Option<i64>,
    pub timestamp_status: TimestampStatus,
    pub engines: Vec<Engine>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TimestampStatus {
    Missing,
    Unusable,
    Reported,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Imported,
    VirusTotal,
}

#[derive(Clone, Debug, Serialize)]
pub struct Engine {
    pub name: String,
    pub category: Category,
    pub result: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Malicious,
    Suspicious,
    Undetected,
    Harmless,
    NotComparable,
}

#[derive(Deserialize)]
struct Api {
    data: ApiData,
}
#[derive(Deserialize)]
struct ApiData {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    attributes: Attrs,
}
#[derive(Deserialize)]
struct Attrs {
    sha256: String,
    last_analysis_date: Option<i64>,
    #[serde(deserialize_with = "unique_engine_map")]
    last_analysis_results: BTreeMap<String, ApiEngine>,
}
#[derive(Deserialize)]
struct ApiEngine {
    engine_name: Option<String>,
    category: String,
    result: Option<String>,
}

/// serde's default map deserialization overwrites duplicate keys. Reject them
/// instead and enforce the engine cap before retaining more entries.
fn unique_engine_map<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, ApiEngine>, D::Error> {
    struct Unique;
    impl<'de> Visitor<'de> for Unique {
        type Value = BTreeMap<String, ApiEngine>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a bounded map of uniquely named engine entries")
        }
        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut output = BTreeMap::new();
            let mut normalized = BTreeSet::new();
            while let Some(key) = map.next_key::<String>()? {
                if output.len() >= MAX_ENGINES {
                    return Err(de::Error::custom("too many engine entries"));
                }
                let normalized_key = sanitize_display(&key, 100).trim().to_lowercase();
                if normalized_key.is_empty() || !normalized.insert(normalized_key) {
                    return Err(de::Error::custom("empty or duplicate engine identity"));
                }
                let entry = map.next_value::<ApiEngine>()?;
                output.insert(key, entry);
            }
            Ok(output)
        }
    }
    deserializer.deserialize_map(Unique)
}
fn report_timestamp(value: Option<i64>) -> (Option<i64>, TimestampStatus) {
    let Some(value) = value else {
        return (None, TimestampStatus::Missing);
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|n| i64::try_from(n.as_secs()).ok());
    if value <= 0 || !now.is_some_and(|now| value <= now.saturating_add(86_400)) {
        return (None, TimestampStatus::Unusable);
    }
    (Some(value), TimestampStatus::Reported)
}

pub fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
pub fn parse_report(bytes: &[u8], want: &str, source: Source) -> Result<Reputation, &'static str> {
    if bytes.len() > MAX_JSON {
        return Err("oversize");
    }
    if !is_sha256(want) {
        return Err("hash");
    }
    let Api { data } = serde_json::from_slice(bytes).map_err(|_| "malformed")?;
    if data.kind != "file"
        || !data.id.eq_ignore_ascii_case(want)
        || !data.attributes.sha256.eq_ignore_ascii_case(want)
    {
        return Err("hash");
    }
    if !(1..=MAX_ENGINES).contains(&data.attributes.last_analysis_results.len()) {
        return Err("empty");
    }
    let (analyzed_unix, timestamp_status) = report_timestamp(data.attributes.last_analysis_date);
    let mut engines = Vec::with_capacity(data.attributes.last_analysis_results.len());
    let mut seen_labels = BTreeSet::new();
    for (key, e) in data.attributes.last_analysis_results {
        let name = sanitize_display(e.engine_name.as_deref().unwrap_or(&key), 100);
        let name = if name.trim().is_empty() {
            sanitize_display(&key, 100)
        } else {
            name
        };
        let name = name.trim().to_owned();
        if name.is_empty() || !seen_labels.insert(name.to_lowercase()) {
            return Err("malformed");
        }
        let result = e
            .result
            .map(|r| sanitize_display(&r, 160).trim().to_owned())
            .filter(|r| !r.is_empty());
        engines.push(Engine {
            name,
            category: match e.category.as_str() {
                "malicious" => Category::Malicious,
                "suspicious" => Category::Suspicious,
                "undetected" => Category::Undetected,
                "harmless" => Category::Harmless,
                _ => Category::NotComparable,
            },
            result,
        });
    }
    Ok(Reputation {
        source,
        sha256: want.to_ascii_lowercase(),
        analyzed_unix,
        timestamp_status,
        engines,
    })
}

pub fn load_report(path: &Path, want: &str) -> io::Result<Reputation> {
    let mut source = crate::analysis::open_input(path)?;
    let before = source.metadata()?;
    if before.len() > MAX_JSON as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "VirusTotal JSON exceeds the 2 MiB limit",
        ));
    }
    let mut bytes = Vec::new();
    (&mut source)
        .take(MAX_JSON as u64 + 1)
        .read_to_end(&mut bytes)?;
    let after = source.metadata()?;
    if bytes.len() as u64 != before.len()
        || bytes.len() as u64 != after.len()
        || before.modified().ok() != after.modified().ok()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "VirusTotal report changed while reading",
        ));
    }
    parse_report(&bytes, want, Source::Imported)
        .map_err(|tag| io::Error::new(io::ErrorKind::InvalidData, tag))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn json_with_entries(hash: &str, entries: &str) -> Vec<u8> {
        let mut s = format!(
            r#"{{"data":{{"id":"{hash}","type":"file","attributes":{{"sha256":"{hash}","last_analysis_results":{{"#
        );
        s.push_str(entries);
        s.push_str("}}}}");
        s.into_bytes()
    }
    #[test]
    fn duplicate_and_ambiguous_engine_identities_rejected() {
        let h = "a".repeat(64);
        for entries in [
            r#""Alpha":{"category":"malicious"},"Alpha":{"category":"undetected"}"#,
            r#""ALPHA":{"category":"malicious"},"Alpha":{"category":"undetected"}"#,
            r#""Alpha":{"engine_name":"Engine","category":"malicious"},"Beta":{"engine_name":"engine","category":"undetected"}"#,
            r#""Alpha":{"category":"malicious"},"Alp\u200bha":{"category":"undetected"}"#,
        ] {
            assert_eq!(
                parse_report(&json_with_entries(&h, entries), &h, Source::Imported).unwrap_err(),
                "malformed"
            );
        }
        let entries =
            r#""Alpha":{"engine_name":"\u200b","category":"timeout","result":" \u202e "}"#;
        let r = parse_report(&json_with_entries(&h, entries), &h, Source::Imported).unwrap();
        assert_eq!(r.engines[0].name, "Alpha");
        assert_eq!(r.engines[0].result, None);
        assert_eq!(r.engines[0].category, Category::NotComparable);
        assert_eq!(r.sha256, h);
        assert_eq!(r.timestamp_status, TimestampStatus::Missing);
    }
    #[test]
    fn capped_entries_and_unusable_external_dates() {
        let h = "a".repeat(64);
        let mut entries = serde_json::Map::new();
        for i in 0..MAX_ENGINES {
            entries.insert(
                format!("Engine {i:03}"),
                serde_json::json!({"category":"undetected"}),
            );
        }
        let mut value = serde_json::json!({"data":{"id":h,"type":"file","attributes":{
            "sha256":h,"last_analysis_results":entries,"last_analysis_date":i64::MAX
        }}});
        let r = parse_report(&serde_json::to_vec(&value).unwrap(), &h, Source::Imported).unwrap();
        assert_eq!(r.engines.len(), MAX_ENGINES);
        assert_eq!(r.timestamp_status, TimestampStatus::Unusable);
        assert_eq!(r.analyzed_unix, None);
        value["data"]["attributes"]["last_analysis_results"]["extra"] =
            serde_json::json!({"category":"malicious"});
        assert_eq!(
            parse_report(&serde_json::to_vec(&value).unwrap(), &h, Source::Imported).unwrap_err(),
            "malformed"
        );
        assert_eq!(
            report_timestamp(Some(-1)),
            (None, TimestampStatus::Unusable)
        );
        assert_eq!(report_timestamp(None), (None, TimestampStatus::Missing));
    }
    #[test]
    fn correlates_exact_hash_and_sanitizes_labels() {
        let hash = "a".repeat(64);
        let data = serde_json::json!({"data":{"id":hash,"type":"file","attributes":{
          "sha256":hash,"last_analysis_date":1760000000,"last_analysis_results":{
            "Alpha":{"engine_name":"Alpha","category":"malicious","result":"FAKE\nLABEL"},
            "Beta":{"engine_name":"Beta","category":"timeout","result":null}
          }
        }}});
        let bytes = serde_json::to_vec(&data).unwrap();
        let r = parse_report(&bytes, &hash, Source::Imported).unwrap();
        assert_eq!(r.engines[0].result.as_deref(), Some("FAKELABEL"));
        assert_eq!(r.engines[0].category, Category::Malicious);
        assert_eq!(r.engines[1].category, Category::NotComparable);
        assert_eq!(
            parse_report(&bytes, &"b".repeat(64), Source::VirusTotal).unwrap_err(),
            "hash"
        );
        assert!(parse_report(b"[]", &hash, Source::Imported).is_err());
        assert!(parse_report(&vec![0; MAX_JSON + 1], &hash, Source::Imported).is_err());
    }
}
