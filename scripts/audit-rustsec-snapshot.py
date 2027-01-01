#!/usr/bin/env python3
"""Conservative offline lockfile cross-check against an official RustSec tar.gz.
Does not extract the archive or run code. Use a current trusted snapshot and
cargo-audit for broader analysis. Unknown semver syntax aborts for review.
"""
from pathlib import Path
import hashlib, json, re, sys, tarfile, tomllib

root = Path(__file__).resolve().parents[1]
locks = (root / "Cargo.lock", root / "installer/Cargo.lock")
if len(sys.argv) != 2:
    raise SystemExit("Usage: audit-rustsec-snapshot.py <official RustSec advisory-db tar.gz>")
archive = Path(sys.argv[1])
if not archive.is_file() or not 0 < archive.stat().st_size <= 32 * 1024 * 1024:
    raise SystemExit("Invalid archive size")
digest = hashlib.sha256(archive.read_bytes()).hexdigest()

def parse_version(version):
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError(f"Unsupported version: {version!r}; manual review required")
    return tuple(map(int, version.split(".")))

def matches_range(version, expression):
    # Snapshot predicates now include ed25519-dalek's >= 2 and rand_core's
    # ^ 0.3.1. Match these stable-version comparator rules as implemented in
    # the official semver crate (partial comparators compare the supplied
    # major/minor prefix; full caret stops at the first non-zero component).
    # Unknown or prerelease syntax still fails closed for manual review.
    v = parse_version(version)
    for part in expression.split(","):
        m = re.fullmatch(r"\s*(>=|<=|>|<|=|\^)\s*([0-9]+(?:\.[0-9]+){0,2})\s*", part)
        if not m:
            raise ValueError(f"Unsupported semver requirement {part!r}; manual review required")
        op = m.group(1)
        digits = m.group(2).split(".")
        if any(len(x)>1 and x.startswith("0") for x in digits):
            raise ValueError(f"Noncanonical semver requirement {part!r}; manual review required")
        bound = tuple(map(int,digits))
        if op == "^":
            if len(bound)!=3:
                raise ValueError(f"Unsupported partial caret {part!r}; manual review required")
            a,b,c=bound
            upper=(a+1,0,0) if a else ((0,b+1,0) if b else (0,0,c+1))
            ok=bound <= v < upper
        else:
            lhs=v[:len(bound)]
            ok={">":lhs>bound,"<":lhs<bound,">=":lhs>=bound,"<=":lhs<=bound,"=":lhs==bound}[op]
        if not ok:
            return False
    return True

# Stable comparator regression cases for the two newly encountered advisory
# expressions. Reject unsupported syntax rather than silently widening it.
assert matches_range("2.2.0",">= 2")
assert not matches_range("1.99.0",">= 2")
assert matches_range("0.3.9","^ 0.3.1")
assert not matches_range("0.4.0","^ 0.3.1")
assert matches_range("0.6.4",">= 0.4.2")
assert matches_range("1.8.0","<= 1")
assert not matches_range("1.9.0","> 1")

deps = {}
for lock in locks:
    for p in tomllib.loads(lock.read_text(encoding="utf-8"))["package"]:
        if p.get("source"):
            if not p["source"].startswith("registry+https://github.com/rust-lang/crates.io-index"):
                raise ValueError("Unrecognized registry")
            deps.setdefault(p["name"], set()).add(p["version"])

rows = []
seen = set()
with tarfile.open(archive, mode="r:gz") as db:
    for idx, member in enumerate(db):
        if idx >= 20000:
            raise ValueError("Archive member cap")
        if not member.isfile() or "/crates/" not in member.name or not member.name.endswith(".md"):
            continue
        name = member.name.split("/crates/", 1)[1].split("/", 1)[0]
        if name not in deps:
            continue
        if member.size > 512 * 1024:
            raise ValueError("Relevant advisory size cap")
        stream = db.extractfile(member)
        if stream is None:
            raise ValueError("Advisory file unreadable")
        text = stream.read().decode("utf-8")
        front = re.search(r"```toml\s*\n(.*?)\n```", text, re.S)
        if front is None:
            raise ValueError("Missing advisory metadata")
        data = tomllib.loads(front[1])
        a = data["advisory"]
        if a["package"] != name or not re.fullmatch(r"RUSTSEC-[0-9]{4}-[0-9]+",a["id"]):
            raise ValueError("Unexpected advisory identity")
        if a["id"] in seen:
            raise ValueError("Duplicate advisory")
        seen.add(a["id"])
        versions = data.get("versions", {})
        for version in sorted(deps[name]):
            patched = versions.get("patched", [])
            unaffected = versions.get("unaffected", [])
            if a.get("withdrawn"):
                status = "withdrawn"
            elif any(matches_range(version, req) for req in patched):
                status = "patched"
            elif any(matches_range(version, req) for req in unaffected):
                status = "unaffected"
            else:
                status = "manual-review-required"
            rows.append({"advisory":a["id"],"package":name,"version":version,
                         "status":status,"informational":a.get("informational"),"patched":patched,"unaffected":unaffected})
if not rows:
    raise ValueError("No matching advisory records; wrong or incomplete snapshot?")
rows.sort(key=lambda a:(a["package"],a["version"],a["advisory"]))
out={"scope":"Limited exact registry name/version metadata check; not comprehensive cargo-audit or security certification",
     "official_snapshot_url":"https://github.com/RustSec/advisory-db/archive/refs/heads/main.tar.gz",
     "snapshot_sha256":digest,
     "lock_sha256":{str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in locks},
     "distinct_lock_versions":sum(len(v) for v in deps.values()),
     "matching_advisory_version_pairs":len(rows),
     "manual_review_required":sum(x["status"]=="manual-review-required" for x in rows),
     "records":rows}
print(json.dumps(out,indent=2))
if out["manual_review_required"]:
    raise SystemExit(2)
