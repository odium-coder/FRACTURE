#!/usr/bin/env python3
"""Offline identity and feature guard check; never execute the candidate."""
import struct,hashlib,json,sys
from pathlib import Path
p=Path(sys.argv[1]); n=int(sys.argv[2]); private=len(sys.argv)>3 and sys.argv[3]=='qa'
b=p.read_bytes();o=struct.unpack_from('<I',b,0x3c)[0]; assert b[:2]==b'MZ' and b[o:o+4]==b'PE\0\0' and struct.unpack_from('<H',b,o+4)[0]==0x8664
opt=o+24; assert struct.unpack_from('<H',b,opt)[0]==0x20b
flags=struct.unpack_from('<H',b,opt+70)[0];assert flags&0x40 and flags&0x100
assert struct.pack('<IIIIII',0xfeef04bd,0x10000,6,0x50000+n,6,0x50000+n) in b
assert ('0.6.5-preview.'+str(n)).encode('utf-16le') in b and b'asInvoker' in b
assert b'--managed-update-health' in b and b'--managed-update-helper' in b
assert not any(x in b for x in (b'--fixed-desktop-qa',b'native-fixed-desktop-qa.json',b'--windows-guest',b'--separately-licensed-clean-guest'))
assert (b'qa-fixture' in b and b'-update-qa-local' in b)==private
assert b'/workspace/scratch/' not in b and b'C:\\Users\\User\\' not in b
assert bytes.fromhex('297e622d053e76f307134d434a6471123cea5e261a7f8ffa0eb95e37d6b341a4') in b
print(json.dumps(dict(name=p.name,sha256=hashlib.sha256(b).hexdigest(),bytes=len(b),pe_numeric_version='0.6.5.'+str(n),x64=True,as_invoker=True,declared_aslr=True,declared_dep=True,managed_native_compiled=True,qa_local_feature=private,other_qa_guest_features_absent=True,source_private_paths_absent=True,publisher_pin_exact=True,native_transaction_verified=False),indent=2))
