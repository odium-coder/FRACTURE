#!/usr/bin/env python3
"""Cloud QA: verify only the official pinned Debian trixie hello .deb as data.

No installation, subprocess from downloaded bytes, arbitrary URL, guest network,
proxy, credential, redirect, shared drive or system keyring mutation. The supplied
Debian archive keyrings are the already installed trusted distro keyrings.
"""
from __future__ import annotations
import argparse, datetime as dt, email.utils, hashlib, ipaddress, json, lzma, os
from pathlib import Path
import re, socket, subprocess, tempfile

HOST = "deb.debian.org"
INRELEASE = "/debian/dists/trixie/InRelease"
INDEX = "main/binary-amd64/Packages.xz"
PACKAGE_REL = "pool/main/h/hello/hello_2.10-5_amd64.deb"
PACKAGE_FILENAME = "hello_2.10-5_amd64.deb"
PACKAGE_SIZE = 53228
PACKAGE_SHA256 = "4536aabbb75ec21ffe161099ee4b97274945770bdb0682e25ec322421211ca5e"
ARCHIVE_FPR = "04B54C3CDCA79751B16BC6B5225629DF75B188BD"
STABLE_FPR = "41587F7DB8C774BCCF131416762F67A0B2C39DE4"
KEYRINGS = [
    Path("/usr/share/keyrings/debian-archive-trixie-automatic.pgp"),
    Path("/usr/share/keyrings/debian-archive-trixie-stable.pgp"),
]
HEX = re.compile(r"^[0-9a-f]{64}$")
INDEX_MAX = 32 * 1024 * 1024
# In addition to Python's global check, reject globally routed special services.
DENIED = tuple(ipaddress.IPv4Network(s) for s in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.0.2.0/24", "192.31.196.0/24", "192.52.193.0/24",
    "192.88.99.0/24", "192.168.0.0/16", "192.175.48.0/24",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4",
))
def public_ipv4(s: str) -> bool:
    try: a = ipaddress.IPv4Address(s)
    except ValueError: return False
    return a.is_global and not any(a in n for n in DENIED)
def choose_origin() -> str:
    # A-record lookup only. No IPv6 fallback. Reject a mixed/unknown answer,
    # pin one numeric IPv4 before any TLS connection and never re-resolve.
    results = sorted({a[4][0] for a in socket.getaddrinfo(HOST, 443, socket.AF_INET, socket.SOCK_STREAM)})
    if not results or len(results) > 8 or any(not public_ipv4(a) for a in results):
        raise ValueError("Official host A-record result not exclusively permitted public IPv4")
    return results[0]
def digest(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as r:
        for b in iter(lambda:r.read(65536), b""): h.update(b)
    return h.hexdigest()
def request(path: str, ip: str, out: Path, cap: int, expected: int | None = None) -> dict:
    # Immutable signed by-hash index, exact package/inrelease paths only.
    if not (path == INRELEASE or path == "/debian/"+PACKAGE_REL or
            re.fullmatch(r"/debian/dists/trixie/main/binary-amd64/by-hash/SHA256/[0-9a-f]{64}", path)):
        raise ValueError("Unexpected official repository path")
    if not public_ipv4(ip) or not 0 < cap <= INDEX_MAX or out.exists():
        raise ValueError("Invalid fetch preflight")
    hdr = out.with_suffix(out.suffix + ".headers")
    result = subprocess.run([
        "curl", "--disable", "--silent", "--show-error", "--fail",
        "--noproxy", "*", "--proto", "=https", "--proto-redir", "=https",
        "--max-redirs", "0", "--ipv4", "--tlsv1.2", "--http1.1",
        "--connect-timeout", "8", "--max-time", "90", "--max-filesize", str(cap),
        "--resolve", f"{HOST}:443:{ip}", "--header", "Accept-Encoding: identity",
        "--dump-header", str(hdr), "--output", str(out),
        "--write-out", "%{http_code} %{remote_ip} %{size_download}",
        f"https://{HOST}{path}",
    ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=100)
    status, peer, transferred = result.stdout.decode("ascii").split()
    if status != "200" or peer != ip or not public_ipv4(peer):
        raise ValueError("Pinned TLS peer/status differs")
    raw = hdr.read_bytes()
    if len(raw) > 32768 or not raw.startswith(b"HTTP/1.1 200 ") or raw.count(b"HTTP/") != 1:
        raise ValueError("Unexpected upstream response headers")
    fields: dict[str,list[str]] = {}
    for line in raw.decode("latin-1").split("\r\n")[1:]:
        if not line: continue
        k,v=line.split(":",1); fields.setdefault(k.lower(),[]).append(v.strip())
    if "location" in fields or "transfer-encoding" in fields or fields.get("content-encoding",["identity"]) != ["identity"]:
        raise ValueError("Unexpected redirect, transfer or content encoding")
    lengths = fields.get("content-length",[])
    n=out.stat().st_size
    if len(lengths)!=1 or not lengths[0].isdigit() or int(lengths[0])!=n or int(transferred)!=n or n>cap or (expected is not None and n!=expected):
        raise ValueError("Upstream length mismatch")
    return {"path":path,"bytes":n,"sha256":digest(out),"https_peer_pinned":True}
def check_keyring(ring: Path,fpr: str,home: Path) -> None:
    # Only read the preinstalled keyring; no import/fetch or trust override.
    p=subprocess.run(["gpg","--batch","--no-options","--homedir",str(home),"--with-colons","--show-keys",str(ring)],capture_output=True,check=True,timeout=15)
    lines=p.stdout.decode("utf-8",errors="strict").splitlines()
    pubs=[i for i,line in enumerate(lines) if line.startswith("pub:")]
    if len(pubs)!=1: raise ValueError("Unexpected archive keyring certificate count")
    first_fpr=next(line.split(":")[9] for line in lines[pubs[0]+1:] if line.startswith("fpr:"))
    if first_fpr!=fpr: raise ValueError("Debian keyring primary fingerprint differs")
def release_record(path: Path) -> tuple[str,int,dict]:
    raw=path.read_text("utf-8")
    if len(raw)>1048576: raise ValueError("Release too large")
    fields={}
    for line in raw.splitlines():
        if line.startswith((" ","\t")) or ":" not in line:continue
        k,v=line.split(":",1)
        if k in fields:raise ValueError("Duplicate Release field")
        fields[k]=v.strip()
    if fields.get("Origin")!="Debian" or fields.get("Codename")!="trixie" or fields.get("Suite")!="stable":
        raise ValueError("Unexpected signed Debian distribution")
    now=dt.datetime.now(dt.timezone.utc)
    date=email.utils.parsedate_to_datetime(fields["Date"])
    if date.tzinfo is None or not -dt.timedelta(days=1)<=now-date<=dt.timedelta(days=90):
        raise ValueError("Signed Release date out of reviewed 90-day window")
    valid=fields.get("Valid-Until")
    if valid:
        expires=email.utils.parsedate_to_datetime(valid)
        if expires.tzinfo is None or expires<=now:raise ValueError("Signed metadata expired")
    entries=[];sha=False
    for line in raw.splitlines():
        if not line.startswith((" ","\t")):
            sha=line=="SHA256:"
        elif sha:
            cols=line.split()
            if len(cols)==3 and cols[2]==INDEX: entries.append(cols)
    if len(entries)!=1:raise ValueError("Signed index absent or duplicated")
    h,n,_=entries[0]
    if not HEX.fullmatch(h) or not n.isdigit() or not 0<int(n)<=INDEX_MAX:
        raise ValueError("Signed index length/hash invalid")
    return h,int(n),{"origin":fields["Origin"],"suite":fields["Suite"],"codename":fields["Codename"],"release_date":date.isoformat(),"valid_until":valid or "not declared; verified date window plus exact immutable package pin"}
def package_stanza(index: Path) -> dict:
    found=[]; paragraph={}; total=0; count=0
    def finish(p):
        nonlocal count
        count+=1
        if p.get("Package")=="hello" and p.get("Version")=="2.10-5" and p.get("Architecture")=="amd64":
            found.append(p.copy())
    with lzma.open(index,"rb") as r:
        while True:
            line=r.readline(65537)
            if not line: break
            total+=len(line)
            if len(line)>65536 or total>128*1024*1024: raise ValueError("Index decompression limit")
            if line in (b"\n",b"\r\n"):
                if paragraph:finish(paragraph);paragraph={}
                continue
            if line.startswith((b" ",b"\t")):continue
            k,sep,v=line.rstrip(b"\r\n").partition(b":")
            if not sep: raise ValueError("Malformed package stanza")
            if len(paragraph)>128 or k.decode("ascii") in paragraph:raise ValueError("Duplicate/bounded package key")
            # Retain only bounded simple fields; values come from signed bytes.
            paragraph[k.decode("ascii")]=v.lstrip().decode("utf-8",errors="strict")
        if paragraph:finish(paragraph)
    if len(found)!=1: raise ValueError("Expected one immutable package record")
    p=found[0]
    if p.get("Filename")!=PACKAGE_REL or p.get("Size")!=str(PACKAGE_SIZE) or p.get("SHA256")!=PACKAGE_SHA256 or p.get("Depends")!="libc6 (>= 2.38)":
        raise ValueError("Signed .deb record differs from independently reviewed official package pin")
    return {k:p[k] for k in ("Package","Version","Architecture","Depends","Filename","Size","SHA256")}
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--qa-directory",required=True,type=Path)
    args=ap.parse_args();d=args.qa_directory
    if d.exists():raise SystemExit("Refuse existing QA directory")
    d.mkdir(mode=0o700,parents=False)
    ip=choose_origin()
    with tempfile.TemporaryDirectory(prefix="keycheck-",dir=d) as t:
        h=Path(t)
        for ring,fpr in zip(KEYRINGS,[ARCHIVE_FPR,STABLE_FPR]):check_keyring(ring,fpr,h)
    signed=d/"InRelease"; authenticated=d/"Release.authenticated"
    a=request(INRELEASE,ip,signed,1048576)
    check=subprocess.run(["sqv","--keyring",str(KEYRINGS[0]),"--keyring",str(KEYRINGS[1]),"--signatures","2","--output",str(authenticated),"--cleartext",str(signed)],capture_output=True,check=True,timeout=30)
    if not authenticated.is_file():raise ValueError("No authenticated Release output")
    idxhash,idxsize,meta=release_record(authenticated)
    idx=d/"Packages.xz"
    b=request("/debian/dists/trixie/main/binary-amd64/by-hash/SHA256/"+idxhash,ip,idx,idxsize,idxsize)
    if b["sha256"]!=idxhash:raise ValueError("Signed index hash mismatch")
    rec=package_stanza(idx)
    p=d/PACKAGE_FILENAME
    c=request("/debian/"+PACKAGE_REL,ip,p,PACKAGE_SIZE,PACKAGE_SIZE)
    if c["sha256"]!=PACKAGE_SHA256 or p.read_bytes()[:8]!=b"!<arch>\n":raise ValueError("Package SHA/magic differs")
    # Metadata inspection only: dpkg-deb --field never installs or runs contents.
    fields=subprocess.run(["dpkg-deb","--field",str(p),"Package","Version","Architecture","Depends"],capture_output=True,check=True,timeout=10).stdout.decode()
    for k in ("Package","Version","Architecture","Depends"):
        if f"{k}: {rec[k]}\n" not in fields:raise ValueError("Static package/control identity mismatch")
    receipt={"verified":True,"scope":"official package data-only QA, no package installation/execution, no guest network","official_host":HOST,
        "archive_primary_fingerprint":ARCHIVE_FPR,"stable_primary_fingerprint":STABLE_FPR,
        "sqv_two_signatures_verified":True,"signed_release":a,"release_metadata":meta,"signed_index":b,
        "package_record":rec,"exact_package":c,"static_control_metadata_verified":True,
        "transport":"one pinned public IPv4, HTTPS certificate/name verification, no proxy/redirect/IPv6 fallback"}
    (d/"receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
    print(json.dumps(receipt,indent=2))
if __name__=="__main__":main()
