"""Offline v0.6.2.5BugFix package assembly. Inputs must already be built and checked."""
from pathlib import Path
import hashlib
import json
import shutil
import zipfile
import tempfile
import os
import struct
from release_inputs import paths, fingerprint
if not __debug__:
    raise RuntimeError("Release checks require Python assertions to be enabled.")

ROOT = Path(__file__).resolve().parents[1]
FINAL_DIST = ROOT / "dist"
APP = ROOT / "target/x86_64-pc-windows-gnu/release/odium-fileguard.exe"
SETUP = ROOT / "installer/target/x86_64-pc-windows-gnu/release/fracture-setup.exe"
V = "v0.6.2.5BugFix"
# Publish only a completed, validated directory. Never overwrite an older
# release set during a retry. A failed stage is removed with its own TempDir.
if FINAL_DIST.exists():
    raise RuntimeError("dist already exists; preserve it and use a fresh source copy")
stage = tempfile.TemporaryDirectory(prefix=".fracture-release-", dir=ROOT)
DIST = Path(stage.name)
def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
def add(z,p,n=None):
    assert p.is_file(), p
    z.write(p,n or str(p.relative_to(ROOT)))
def metadata(p):
    return {"name":p.name,"size":p.stat().st_size,"sha256":digest(p)}
# QA is emitted by the release verification script; never copy historical
# test counts or assume that a failed/skipped check succeeded.
qa_results = json.loads((ROOT / "qa-results.json").read_text(encoding="utf-8"))
for key in ("app_tests_passed", "setup_tests_passed", "research_model_tests_passed", "cli_cases_passed"):
    assert isinstance(qa_results.get(key), int) and qa_results[key] > 0, key
assert qa_results.get("benign_cli_exact_hashes") is True
assert qa_results.get("report_no_overwrite") is True
assert qa_results["signature_catalog_sha256"] == digest(ROOT/"assets/signatures.json"), "Signature database changed after QA"
assert qa_results["signature_catalog_total_records"] > 104
assert qa_results["signature_catalog_source_reported_behavior_records"] > 0
audit=json.loads((ROOT/"docs/RUSTSEC-SNAPSHOT.json").read_text(encoding="utf-8"))
assert audit["manual_review_required"] == 0
for lock, recorded in audit["lock_sha256"].items():
    assert digest(ROOT/lock) == recorded, "Lockfile changed after advisory cross-check"
assert qa_results["source_fingerprint_sha256"] == fingerprint(), "Sources changed since QA"
app = APP.read_bytes()
setup = SETUP.read_bytes()
app_hash = digest(APP)
assert qa_results["app_sha256"] == app_hash and qa_results["setup_sha256"] == digest(SETUP), "Release inputs have changed since QA"
def verify_pe(data):
    assert data.startswith(b"MZ") and len(data) >= 128
    off = struct.unpack_from("<I", data, 0x3c)[0]
    assert 64 <= off <= len(data) - 96 and data[off:off+4] == b"PE\0\0"
    assert struct.unpack_from("<H", data, off+4)[0] == 0x8664
    optional = off + 24
    assert struct.unpack_from("<H", data, optional)[0] == 0x20b
    dll_flags = struct.unpack_from("<H", data, optional+70)[0]
    assert dll_flags & 0x40 and dll_flags & 0x100, "Missing declared ASLR/DEP flags"
    for name in ("WindowsSandbox.exe", "WHvCreatePartition", "WHvRunVirtualProcessor"):
        assert name.encode() not in data and name.encode("utf-16le") not in data, name
verify_pe(app)
verify_pe(setup)
assert setup.count(app) == 1, "Setup does not contain exactly one copy of final app payload"
assert app_hash.encode() in setup, "Final application digest not embedded"
native = DIST / f"FRACTURE-{V}-Setup-x64.exe"
shutil.copyfile(SETUP,native)
qa = DIST / f"FRACTURE-{V}-QA.md"
shutil.copyfile(ROOT/"docs/QA-v0.6.2.5BugFix.md",qa)
portable = DIST / f"FRACTURE-{V}-Portable-x64.zip"
with zipfile.ZipFile(portable,"w",zipfile.ZIP_DEFLATED,compresslevel=9) as z:
    add(z,APP,"FRACTURE.exe")
    for n in ("README.md","LICENSE","docs/SETUP.md","docs/LAB.md","docs/SECURITY.md","docs/DEPENDENCIES.json","docs/AV-VERIFICATION.md","docs/RUSTSEC-SNAPSHOT.json","docs/JSON-REPORT.md","docs/REPRODUCIBLE.md","docs/QA-v0.6.2.5BugFix.md","docs/STATIC-ANALYSIS-v055.md","docs/SIGNATURES.md","docs/DISASSEMBLY.md","docs/VIRUSTOTAL.md","docs/CLAMAV-SETUP.md","scripts/support/ClamAV-Download.ps1","assets/signatures.json","fixtures/hello.txt","assets/fracture-mark-black.png","qa-results.json"):
        add(z,ROOT/n)
source = DIST / f"FRACTURE-{V}-Source.zip"
with zipfile.ZipFile(source,"w",zipfile.ZIP_DEFLATED,compresslevel=9) as z:
    for p in paths():
        add(z,p)
    add(z,ROOT/"qa-results.json")
    add(z,ROOT/"docs/QA-v0.6.2.5BugFix.md")
for z in (source,portable):
    with zipfile.ZipFile(z) as opened:
        assert opened.testzip() is None
        assert all(not n.startswith("/") and ".." not in Path(n).parts for n in opened.namelist())
        if z == source:
            assert not any(n.lower().endswith((".exe",".dll",".msi",".sys",".wsb")) for n in opened.namelist())
        else:
            assert hashlib.sha256(opened.read("FRACTURE.exe")).hexdigest() == app_hash
assert qa_results["source_fingerprint_sha256"] == fingerprint(), "Sources changed during packaging"
manifest = DIST / f"FRACTURE-{V}-BUILD-MANIFEST.json"
manifest.write_text(json.dumps({
    "version":"0.6.2.5 BugFix",
    "target":"x86_64-pc-windows-gnu",
    "app":{"name":"FRACTURE.exe","size":len(app),"sha256":app_hash},
    "artifacts":[metadata(p) for p in (native,portable,source,qa)],
    "verified":{"setup_embedded_app_exact_count":setup.count(app),"sha256_present":True,"archives_crc_checked":True,"pe_x64_declared_aslr_dep":True,**qa_results},
    "provenance":"Local cross-build from the included Rust source. Not digitally signed.",
    "limitations":"No native Windows VM isolation test, unsigned preview; dynamic sample launch blocked. See QA for UI test scope.",
},indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
checks = DIST / f"SHA256SUMS-{V}.txt"
checks.write_text("".join(f"{digest(p)}  {p.name}\n" for p in (native,portable,source,qa,manifest)),encoding="utf-8")
assert qa_results["source_fingerprint_sha256"] == fingerprint(), "Sources changed before publication"
assert digest(APP) == qa_results["app_sha256"] and digest(SETUP) == qa_results["setup_sha256"]
if FINAL_DIST.exists():
    raise RuntimeError("dist appeared during packaging; refusing overwrite")
os.rename(DIST, FINAL_DIST)
print((FINAL_DIST / checks.name).read_text())
