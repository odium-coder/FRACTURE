#!/usr/bin/env python3
"""Verify a previously, separately authorized official Debian data-only fetch.

Accept only fixed filenames in one authorized local directory. Make bounded
fresh private copies, verify with local distro public keys, check Release
signatures and exact signed Packages index then the reviewed .deb. No network,
installation, execution of package contents, or guest/host configuration.
"""
from pathlib import Path
import argparse, hashlib, json, os, stat, subprocess, tempfile
from verify_debian_hello_pin import (
    HOST, INRELEASE, INDEX_MAX, KEYRINGS, ARCHIVE_FPR, STABLE_FPR,
    PACKAGE_FILENAME, PACKAGE_REL, PACKAGE_SIZE, PACKAGE_SHA256, check_keyring,
    digest, package_stanza, release_record
)

def copy_fixed(src_dir:Path,dst_dir:Path,name:str,limit:int)->Path:
    src=src_dir/name;dst=dst_dir/name
    if src.is_symlink() or not src.is_file() or not 0<src.stat().st_size<=limit or dst.exists():
        raise ValueError("Missing, linked or oversized fixed local data")
    # No links followed at final open on this cloud POSIX QA path.
    fd=os.open(src,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or not 0<s.st_size<=limit:
            raise ValueError("Unexpected fixed source identity")
        with os.fdopen(os.dup(fd),"rb") as r,dst.open("xb") as w:
            n=0
            while True:
                b=r.read(min(65536,limit+1-n))
                if not b:break
                n+=len(b)
                if n>limit:raise ValueError("Fixed source exceeds limit")
                w.write(b)
            w.flush();os.fsync(w.fileno())
        if n!=s.st_size or os.fstat(fd).st_size!=s.st_size:raise ValueError("Fixed source changed")
    finally:os.close(fd)
    return dst

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input-directory",required=True,type=Path)
    ap.add_argument("--qa-directory",required=True,type=Path)
    a=ap.parse_args();src=a.input_directory;d=a.qa_directory
    if src.is_symlink() or not src.is_dir() or d.exists():raise SystemExit("Expected existing authorized input and new QA directory")
    d.mkdir(mode=0o700,parents=False)
    signed=copy_fixed(src,d,"InRelease",1048576)
    authenticated=d/"Release.authenticated"
    with tempfile.TemporaryDirectory(prefix="keycheck-",dir=d) as t:
        for ring,fpr in zip(KEYRINGS,(ARCHIVE_FPR,STABLE_FPR)):check_keyring(ring,fpr,Path(t))
    subprocess.run(["sqv","--keyring",str(KEYRINGS[0]),"--keyring",str(KEYRINGS[1]),"--signatures","2","--output",str(authenticated),"--cleartext",str(signed)],
                   stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,timeout=30)
    h,n,meta=release_record(authenticated)
    index=copy_fixed(src,d,"Packages.xz",n)
    if index.stat().st_size!=n or digest(index)!=h:raise ValueError("Signed index bytes mismatch")
    rec=package_stanza(index)
    package=copy_fixed(src,d,PACKAGE_FILENAME,PACKAGE_SIZE)
    if package.stat().st_size!=PACKAGE_SIZE or digest(package)!=PACKAGE_SHA256 or package.read_bytes()[:8]!=b"!<arch>\n":raise ValueError("Exact reviewed package mismatch")
    fields=subprocess.run(["dpkg-deb","--field",str(package),"Package","Version","Architecture","Depends"],capture_output=True,check=True,timeout=10).stdout.decode()
    for k in ("Package","Version","Architecture","Depends"):
        if f"{k}: {rec[k]}\n" not in fields:raise ValueError("Static control metadata mismatch")
    receipt={"verified":True,"scope":"previously supplied data verified locally; no source transport attestation; no package install or execution; no guest network",
       "official_host":HOST,"archive_primary_fingerprint":ARCHIVE_FPR,"stable_primary_fingerprint":STABLE_FPR,
       "sqv_two_signatures_verified":True,"signed_release":{"bytes":signed.stat().st_size,"sha256":digest(signed)},
       "release_metadata":meta,"signed_index":{"bytes":n,"sha256":h},"package_record":rec,
       "exact_package":{"bytes":PACKAGE_SIZE,"sha256":PACKAGE_SHA256},"static_control_metadata_verified":True}
    (d/"receipt.json").write_text(json.dumps(receipt,indent=2)+"\n");print(json.dumps(receipt,indent=2))
if __name__=="__main__":main()
