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
if not (0 < len(data) <= 2 * 1024 * 1024):
    raise ValueError("signature catalog size")
def unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("duplicate JSON field")
        result[k] = v
    return result
catalog = json.loads(data, object_pairs_hook=unique)
if set(catalog) != {"schema_version", "version", "catalog_date", "entries"} or catalog["schema_version"] != 2:
    raise ValueError("signature catalog schema")
catalog_date = datetime.date.fromisoformat(catalog["catalog_date"])
if not re.fullmatch(re.escape(catalog_date.isoformat().replace("-", ".")) + r"\.[1-9][0-9]{0,3}", catalog["version"]):
    raise ValueError("signature catalog version")
entries = catalog["entries"]
if not 101 <= len(entries) <= 2048:
    raise ValueError("signature catalog count")
fields = {"sha256", "label", "classification", "family", "source_id", "source_date", "source_url", "source_location", "evidence", "behavior"}
seen = set()
sources = set()
families = set()
with_behavior = 0
effects = set()
allowed_effects = {"file_encryption","data_destruction","data_theft","credential_theft","remote_access","additional_payloads","persistence","log_tampering","service_disruption","proxy_traffic","resource_abuse","system_discovery"}
allowed_classification = {"ransomware","information_stealer","destructive","trojan","webshell","backdoor","log_tampering","incident_malware"}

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
    url=row["source_url"]
    if not (
        re.fullmatch(r"https://www\.cisa\.gov/sites/default/files/(?:[A-Za-z0-9_.-]+/)+(?:[A-Za-z0-9_.-]|%20)+\.pdf",url)
        or re.fullmatch(r"https://www\.cisa\.gov/news-events/analysis-reports/[A-Za-z0-9-]+",url)
        or re.fullmatch(r"https://www\.ic3\.gov/CSA/[0-9]{4}/[A-Za-z0-9_.-]+\.pdf",url)
    ):
        raise ValueError("source not a fixed official CISA or IC3 document URL")
    if any(p in (".", "..") for p in row["source_url"].split("/")):
        raise ValueError("malformed source URL")
    for k in ["label", "source_id", "source_location"]:
        v = row[k]
        if not isinstance(v, str) or not v.strip() or not v.isascii():
            raise ValueError("invalid source metadata")
    if row["classification"] not in allowed_classification:
        raise ValueError("unknown classification")
    if row["evidence"] not in ("malware_analysis_report","advisory_identified_sample"):
        raise ValueError("unknown evidence")
    if row["evidence"] == "malware_analysis_report" and not row["source_id"].startswith("MAR-"):
        raise ValueError("invalid MAR identity")
    if row["evidence"] == "advisory_identified_sample" and not (row["source_id"].startswith("AA") or (row["source_id"].startswith("FLASH-") and url.startswith("https://www.ic3.gov/CSA/"))):
        raise ValueError("invalid advisory identity")
    family = row["family"]
    if family is not None:
        if not isinstance(family,str) or not 0 < len(family) <= 64 or not family.isascii() or family.strip()!=family:
            raise ValueError("invalid family")
        families.add(family.lower())
    behavior = row["behavior"]
    if behavior is not None:
        if not isinstance(behavior,dict) or set(behavior)!={"effects","source_location"}:
            raise ValueError("behavior schema")
        tags = behavior["effects"]
        ref = behavior["source_location"]
        if not isinstance(tags,list) or not all(isinstance(t,str) for t in tags) or not 0<len(tags)<=12 or len(set(tags))!=len(tags) or not set(tags)<=allowed_effects:
            raise ValueError("behavior effect tags")
        if not isinstance(ref,str) or not 0<len(ref)<=160 or not ref.isascii() or ref.strip()!=ref or any(not 32<=ord(c)<=126 for c in ref):
            raise ValueError("invalid behavior source locator")
        with_behavior += 1
        effects.update(tags)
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
    "signature_catalog_family_labels": len(families),
    "signature_catalog_source_reported_behavior_records": with_behavior,
    "signature_catalog_effect_types": len(effects),
    "signature_catalog_validation": "offline structural and SHA-256 format check; advisory provenance is recorded, not a new malware execution test",
}, ensure_ascii=False))
