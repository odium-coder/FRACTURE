#!/usr/bin/env python3
"""Independent, offline packaging check of publisher-signed raw app update.
Uses only the pinned public Ed25519 key. Never signs, installs, executes,
downloads or opens a private key. OpenSSL 3+ required on the build host.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

PUBLIC_KEY_HEX = '297e622d053e76f307134d434a6471123cea5e261a7f8ffa0eb95e37d6b341a4'
# RFC 8410 Ed25519 SubjectPublicKeyInfo AlgorithmIdentifier and 32-byte BIT STRING.
SPKI_PREFIX = bytes.fromhex('302a300506032b6570032100')
MAX_APP = 128 * 1024 * 1024
MAX_MANIFEST = 1024

def canonical(version: str, app_name: str, size: int, digest: str) -> bytes:
    parts=version.split('.')
    if len(parts)!=4 or any(not re.fullmatch(r'0|[1-9][0-9]{0,4}',x) or int(x)>65535 for x in parts):
        raise ValueError("Expected exactly four canonical numeric version components")
    if app_name!=f'FRACTURE-v{version}-App-x64.exe':
        raise ValueError("Unexpected raw application asset name")
    if not 0<size<=MAX_APP or not re.fullmatch(r'[0-9a-f]{64}',digest):
        raise ValueError("Invalid exact app size or lowercase SHA-256")
    return f"FRACTURE-UPDATE-V1\nversion={version}\nasset={app_name}\nsize={size}\nsha256={digest}\n".encode('ascii')

def verify_bytes(manifest: bytes, signature: bytes) -> bool:
    if len(signature)!=64 or len(manifest)>MAX_MANIFEST:
        return False
    with tempfile.TemporaryDirectory(prefix='fracture-public-verify-') as d:
        p=Path(d)
        (p/'publisher.der').write_bytes(SPKI_PREFIX+bytes.fromhex(PUBLIC_KEY_HEX))
        (p/'manifest').write_bytes(manifest);(p/'signature').write_bytes(signature)
        result=subprocess.run(['openssl','pkeyutl','-verify','-pubin','-keyform','DER',
            '-inkey',str(p/'publisher.der'),'-rawin','-in',str(p/'manifest'),'-sigfile',str(p/'signature')],
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=False,timeout=15)
        return result.returncode==0

def verify_files(version: str, app: Path, manifest_file: Path, sig_file: Path) -> dict:
    for p in (app,manifest_file,sig_file):
        if not p.is_file() or p.is_symlink():
            raise ValueError("Inputs must be ordinary local files")
    size=app.stat().st_size
    if not 0<size<=MAX_APP or manifest_file.stat().st_size>MAX_MANIFEST or sig_file.stat().st_size!=64:
        raise ValueError("Input sizes outside release policy")
    with app.open('rb') as f:
        h=hashlib.file_digest(f,'sha256').hexdigest()
    if app.stat().st_size!=size:
        raise ValueError("Application changed during verification")
    expected=canonical(version,app.name,size,h)
    manifest=manifest_file.read_bytes();signature=sig_file.read_bytes()
    if manifest!=expected or not verify_bytes(manifest,signature):
        raise ValueError("Canonical manifest, pinned Ed25519 signature or exact application mismatch")
    # Independently test tampering with actual immutable release data; no new key.
    altered=bytearray(signature);altered[-1]^=1
    if verify_bytes(manifest,bytes(altered)) or verify_bytes(manifest+b'\n',signature):
        raise ValueError("Tampering did not fail closed")
    return {'version':version,'asset':app.name,'size':size,'sha256':h,
            'manifest_sha256':hashlib.sha256(manifest).hexdigest(),
            'signature_sha256':hashlib.sha256(signature).hexdigest(),
            'signature_bytes':len(signature),'publisher_public_key_hex':PUBLIC_KEY_HEX,
            'canonical_manifest_exact':True,'independent_openssl_signature_verified':True,
            'tampered_signature_and_manifest_rejected':True,
            'authenticode_claim':False,'application_executed':False}

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument('version');a.add_argument('app',type=Path);a.add_argument('manifest',type=Path);a.add_argument('signature',type=Path)
    x=a.parse_args()
    print(json.dumps(verify_files(x.version,x.app,x.manifest,x.signature),indent=2))

if __name__=='__main__':
    main()
