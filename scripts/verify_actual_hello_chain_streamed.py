#!/usr/bin/env python3
"""Exact offline Debian hello chain verifier with bounded streaming Deb822.

The authentic full amd64 index can contain physical lines >64 KiB. Never
skip their bytes in the signed hash; retain only a bounded prefix and exact
reviewed package fields. No package execution, network, or guest operations.
"""
from __future__ import annotations
import argparse, hashlib, json, lzma, re, subprocess, tempfile
from pathlib import Path
from verify_debian_hello_pin import (
    ARCHIVE_FPR, STABLE_FPR, KEYRINGS, HOST, PACKAGE_FILENAME, PACKAGE_REL,
    PACKAGE_SHA256, PACKAGE_SIZE, check_keyring, release_record, digest,
)
from verify_local_hello_chain import copy_fixed

STREAM_CHUNK=65536
PREFIX_LIMIT=4096
PHYSICAL_LINE_LIMIT=4*1024*1024
UNCOMPRESSED_LIMIT=128*1024*1024
XZ_MEMORY_LIMIT=128*1024*1024
FIELD_LIMITS={b"Package":128,b"Version":128,b"Architecture":64,b"Depends":4096,
              b"Filename":512,b"Size":20,b"SHA256":64}

def signed_plain_record(path:Path)->tuple[str,int]:
    found=[];sha=False
    for line in path.read_text("utf-8").splitlines():
        if not line.startswith((" ","\t")):sha=line=="SHA256:"
        elif sha:
            cols=line.split()
            if len(cols)==3 and cols[2]=="main/binary-amd64/Packages":found.append(cols)
    if len(found)!=1:raise ValueError("Signed uncompressed index absent or duplicate")
    h,n,_=found[0]
    if not re.fullmatch(r"[0-9a-f]{64}",h) or not n.isdigit() or not 0<int(n)<=UNCOMPRESSED_LIMIT:
        raise ValueError("Signed uncompressed index size/hash invalid")
    return h,int(n)

class Parser:
    def __init__(self,size:int,sha:str):
        if not 0<size<=UNCOMPRESSED_LIMIT or not re.fullmatch(r"[0-9a-f]{64}",sha):
            raise ValueError("Invalid signed uncompressed bounds")
        self.expected_size=size;self.expected_sha=sha
        self.total=0;self.h=hashlib.sha256();self.prefix=bytearray();self.line_len=0
        self.max_line=0;self.long_lines=0;self.paragraphs=0
        self.fields={};self.seen=set();self.bad=set();self.last_key=None
        self.hello_mentioned=False;self.paragraph_present=False;self.found=[]
    def flush(self):
        if not self.paragraph_present:return
        self.paragraphs+=1
        if b"Package" not in self.seen or self.fields.get(b"Package") is None:
            raise ValueError("Package index stanza without bounded identity")
        if self.hello_mentioned:
            if self.bad:raise ValueError("Reviewed hello stanza has ambiguous/overflow/folded pin fields")
            if self.fields.get(b"Version")==b"2.10-5" and self.fields.get(b"Architecture")==b"amd64":
                self.found.append(self.fields.copy())
                if len(self.found)>1:raise ValueError("Duplicate reviewed package record")
        self.fields={};self.seen=set();self.bad=set();self.last_key=None
        self.hello_mentioned=False;self.paragraph_present=False
    def line(self):
        n=self.line_len;self.max_line=max(self.max_line,n)
        if n>STREAM_CHUNK:self.long_lines+=1
        p=bytes(self.prefix);complete=n==len(p)
        if complete and p.endswith(b"\r"):p=p[:-1]
        if complete and not p:
            self.flush()
        elif p.startswith((b" ",b"\t")):
            self.paragraph_present=True
            if self.last_key in FIELD_LIMITS:self.bad.add(self.last_key)
        else:
            self.paragraph_present=True
            key,sep,value=p.partition(b":")
            if not sep or not 0<len(key)<=128 or not re.fullmatch(rb"[A-Za-z0-9-]+",key):
                raise ValueError("Malformed bounded Deb822 field name")
            self.last_key=key
            if key in FIELD_LIMITS:
                if key in self.seen:self.bad.add(key)
                self.seen.add(key)
                # Never retain huge irrelevant values. The actual signed bytes
                # are already included in the full uncompressed SHA-256.
                if not complete or len(value.strip())>FIELD_LIMITS[key]:
                    self.bad.add(key)
                    if key==b"Package":raise ValueError("Overlong package identity")
                else:
                    value=value.strip()
                    if key==b"Package":
                        if value==b"hello":self.hello_mentioned=True
                        if key in self.fields:raise ValueError("Duplicate package identity")
                    if key not in self.fields:self.fields[key]=value
        self.prefix.clear();self.line_len=0
    def chunk(self,chunk:bytes):
        if len(chunk)>STREAM_CHUNK:raise ValueError("Decompressor output exceeded chunk cap")
        self.total+=len(chunk)
        if self.total>self.expected_size:raise ValueError("Uncompressed index exceeds signed size")
        self.h.update(chunk)
        parts=chunk.split(b"\n")
        for i,part in enumerate(parts):
            self.line_len+=len(part)
            if self.line_len>PHYSICAL_LINE_LIMIT:raise ValueError("Physical index line exceeds finite scan limit")
            free=PREFIX_LIMIT-len(self.prefix)
            if free>0:self.prefix.extend(part[:free])
            if i<len(parts)-1:self.line()
    def finish(self)->tuple[dict,dict]:
        if self.line_len:self.line()
        self.flush()
        actual=self.h.hexdigest()
        if self.total!=self.expected_size or actual!=self.expected_sha:
            raise ValueError("Uncompressed signed Packages size/SHA mismatch")
        if len(self.found)!=1:raise ValueError("Exactly one reviewed hello record required")
        d=self.found[0]
        want={b"Package":b"hello",b"Version":b"2.10-5",b"Architecture":b"amd64",
              b"Depends":b"libc6 (>= 2.38)",b"Filename":PACKAGE_REL.encode(),
              b"Size":str(PACKAGE_SIZE).encode(),b"SHA256":PACKAGE_SHA256.encode()}
        if d!=want:raise ValueError("Reviewed official package entry differs")
        return ({k.decode():v.decode() for k,v in d.items()},
                {"uncompressed_bytes":self.total,"uncompressed_sha256":actual,
                 "paragraphs":self.paragraphs,"max_physical_line_bytes":self.max_line,
                 "physical_lines_over_64KiB":self.long_lines,
                 "max_retained_line_prefix_bytes":PREFIX_LIMIT,
                 "physical_line_limit":PHYSICAL_LINE_LIMIT,
                 "xz_memory_limit":XZ_MEMORY_LIMIT})

def streamed_record(index:Path,expected_size:int,expected_sha:str)->tuple[dict,dict]:
    parser=Parser(expected_size,expected_sha)
    xz=lzma.LZMADecompressor(format=lzma.FORMAT_XZ,memlimit=XZ_MEMORY_LIMIT)
    with index.open("rb") as r:
        while not xz.eof:
            if xz.needs_input:
                data=r.read(STREAM_CHUNK)
                if not data:raise ValueError("Truncated XZ stream")
            else:data=b""
            out=xz.decompress(data,max_length=STREAM_CHUNK)
            if out:parser.chunk(out)
            if not data and not out and not xz.eof and not xz.needs_input:
                raise ValueError("Stalled XZ decompressor")
        if xz.unused_data or r.read(1):raise ValueError("Unexpected trailing data or additional XZ stream")
    return parser.finish()

def verify_local(src:Path,d:Path)->dict:
    if src.is_symlink() or not src.is_dir() or d.exists():raise ValueError("Expected authorized input and fresh QA directory")
    d.mkdir(mode=0o700,parents=False)
    signed=copy_fixed(src,d,"InRelease",1048576)
    authenticated=d/"Release.authenticated"
    with tempfile.TemporaryDirectory(prefix="keycheck-",dir=d) as t:
        for ring,fpr in zip(KEYRINGS,(ARCHIVE_FPR,STABLE_FPR)):check_keyring(ring,fpr,Path(t))
    sig=subprocess.run(["sqv","--keyring",str(KEYRINGS[0]),"--keyring",str(KEYRINGS[1]),"--signatures","2","--output",str(authenticated),"--cleartext",str(signed)],
                       stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,timeout=30)
    h,n,meta=release_record(authenticated)
    ph,pn=signed_plain_record(authenticated)
    index=copy_fixed(src,d,"Packages.xz",n)
    if index.stat().st_size!=n or digest(index)!=h:raise ValueError("Signed compressed index bytes mismatch")
    rec,stream=streamed_record(index,pn,ph)
    package=copy_fixed(src,d,PACKAGE_FILENAME,PACKAGE_SIZE)
    if package.stat().st_size!=PACKAGE_SIZE or digest(package)!=PACKAGE_SHA256 or package.read_bytes()[:8]!=b"!<arch>\n":raise ValueError("Exact reviewed package mismatch")
    fields=subprocess.run(["dpkg-deb","--field",str(package),"Package","Version","Architecture","Depends"],capture_output=True,check=True,timeout=10).stdout.decode()
    for k in ("Package","Version","Architecture","Depends"):
        if f"{k}: {rec[k]}\n" not in fields:raise ValueError("Static control metadata mismatch")
    # sqv success with --signatures 2 against only the exact local trusted
    # archive/stable keyrings. Keep public signer output in separate QA.
    (d/"sqv-signature-status.txt").write_bytes(sig.stdout+sig.stderr)
    receipt={"verified":True,"scope":"previously fetched official public data cryptographically verified; no .deb install/execution, no guest network",
       "official_host":HOST,"archive_primary_fingerprint":ARCHIVE_FPR,"stable_primary_fingerprint":STABLE_FPR,
       "sqv_two_signatures_verified":True,"signed_release":{"bytes":signed.stat().st_size,"sha256":digest(signed),"authenticated_release_sha256":digest(authenticated)},
       "release_metadata":meta,"signed_index":{"bytes":n,"sha256":h,"signed_uncompressed_bytes":pn,"signed_uncompressed_sha256":ph},
       "streaming_uncompressed_verification":stream,"package_record":rec,
       "exact_package":{"bytes":PACKAGE_SIZE,"sha256":PACKAGE_SHA256},"static_control_metadata_verified":True,
       "host_tls_transport_observation":"separately supplied by parent; this verifier has no networking"}
    (d/"receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
    return receipt

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input-directory",required=True,type=Path)
    ap.add_argument("--qa-directory",required=True,type=Path)
    a=ap.parse_args();print(json.dumps(verify_local(a.input_directory,a.qa_directory),indent=2))
if __name__=="__main__":main()
