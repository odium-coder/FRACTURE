"""Independent offline structural check of FRACTURE's built-in IOC metadata.
No network, no sample loading, no malicious file or payload reconstruction.
The Rust engine also validates the catalog before inspecting any input.
"""
import datetime
import hashlib
import json
import re
from pathlib import Path

root = Path(__file__).resolve().parents[1]
db = root / "assets/signatures.json"
data = db.read_bytes()
if not (0 < len(data) <= 512 * 1024):
    raise ValueError("signature catalog size")
def unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("duplicate JSON field")
        result[k] = v
    return result
catalog = json.loads(data, object_pairs_hook=unique)
if set(catalog) != {"schema_version", "version", "catalog_date", "entries"} or catalog["schema_version"] != 1:
    raise ValueError("signature catalog schema")
catalog_date = datetime.date.fromisoformat(catalog["catalog_date"])
if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+", catalog["version"]):
    raise ValueError("signature catalog version")
entries = catalog["entries"]
if not 44 <= len(entries) <= 1024:
    raise ValueError("signature catalog count")
fields = {"sha256", "label", "classification", "family", "source_id", "source_date", "source_url", "source_location", "evidence"}
seen = set()
sources = set()
for row in entries:
    if set(row) != fields:
        raise ValueError("signature entry schema")
    sha = row["sha256"]
    if not re.fullmatch(r"[a-f0-9]{64}", sha) or sha in seen:
        raise ValueError("duplicate or invalid exact digest")
    seen.add(sha)
    source_date = datetime.date.fromisoformat(row["source_date"])
    if source_date > catalog_date:
        raise ValueError("advisory date after catalog date")
    if not re.fullmatch(r"https://www\.cisa\.gov/sites/default/files/(?:[A-Za-z0-9_.-]+/)+(?:[A-Za-z0-9_.-]|%20)+\.pdf", row["source_url"]):
        raise ValueError("source not a fixed official CISA document URL")
    if any(p in (".", "..") for p in row["source_url"].split("/")):
        raise ValueError("malformed source URL")
    for k in ["label", "source_id", "source_location"]:
        v = row[k]
        if not isinstance(v, str) or not v.strip() or not v.isascii():
            raise ValueError("invalid source metadata")
    sources.add(row["source_url"])
legacy_text = (root / "src/signatures.rs").read_text(encoding="utf-8")
legacy_section = legacy_text.split("pub const LEGACY_HASHES:", 1)[1].split("];", 1)[0]
legacy = set(re.findall(r'"([a-f0-9]{64})"', legacy_section))
if len(legacy) != 4 or seen & legacy:
    raise ValueError("legacy digest count or duplicate")
print(json.dumps({
    "signature_catalog_version": catalog["version"],
    "signature_catalog_date": catalog_date.isoformat(),
    "signature_catalog_sha256": hashlib.sha256(data).hexdigest(),
    "signature_catalog_public_records": len(seen),
    "signature_catalog_legacy_records": len(legacy),
    "signature_catalog_total_records": len(seen | legacy),
    "signature_catalog_distinct_public_documents": len(sources),
    "signature_catalog_validation": "offline structural and SHA-256 format check; advisory provenance is recorded, not a new malware execution test",
}, ensure_ascii=False))
