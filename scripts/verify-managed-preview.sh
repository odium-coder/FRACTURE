#!/usr/bin/env bash
# Offline test and compilation of original fixed-guest development preview.
# Uses an already trusted Rust toolchain, GNU assembler and Windows GNU linker.
set -euo pipefail
export CARGO_NET_OFFLINE=true LC_ALL=C.UTF-8 CARGO_INCREMENTAL=0
cd "$(dirname "$0")/.."
root="$PWD"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/target}"
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS="${CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS:--C link-arg=-Wl,--no-insert-timestamp --remap-path-prefix=$root=/fracture-source}"
qa="$(mktemp -d)"
trap 'rm -rf "$qa"' EXIT
(
 cd guest_sources/fracture-mini-os-boot-v1
 python tools/build.py
 python -c 'from pathlib import Path; import hashlib,sys; b=Path("build/fracture-mini.img").read_bytes(); d=Path(sys.argv[1]); assert len(b)==1474560 and b[:8704]==(d/"fms.sectors").read_bytes() and not any(b[8704:]) and hashlib.sha256(b).hexdigest()==(d/"image.sha256").read_text().strip()' "$root/guest_runtime/fixed"
 python tools/test_build.py
)
(
 cd guest_sources/fracture-mini-os-boot-v1-design/graphics-variant
 python tools/build.py
 python -c 'from pathlib import Path; import hashlib,sys; b=Path("build/fracture-mini.img").read_bytes(); d=Path(sys.argv[1]); assert len(b)==1474560 and b[:8704]==(d/"fms-graphics.sectors").read_bytes() and not any(b[8704:]) and hashlib.sha256(b).hexdigest()==(d/"graphics.sha256").read_text().strip()' "$root/guest_runtime/fixed"
)
cargo test --offline --locked --all-targets --no-default-features --features managed-update-native -- --test-threads=1 | tee "$qa/app.log"
(
 cd guest_runtime
 cargo test --offline --locked --release --all-targets -- --test-threads=1 | tee "$qa/guest.log"
)
cargo build --offline --locked --release --no-default-features --features managed-update-native
cargo check --offline --locked --tests --no-default-features --features managed-update-native --target x86_64-pc-windows-gnu
cargo build --offline --locked --release --no-default-features --features managed-update-native --target x86_64-pc-windows-gnu
app="$CARGO_TARGET_DIR/x86_64-pc-windows-gnu/release/odium-fileguard.exe"
python scripts/verify-cli.py "$CARGO_TARGET_DIR/release/odium-fileguard" "$app" | tee "$qa/cli.json"
"$CARGO_TARGET_DIR/release/odium-fileguard" --mini-demo-self-test "$qa/mini-en.txt" en
"$CARGO_TARGET_DIR/release/odium-fileguard" --mini-demo-self-test "$qa/mini-ru.txt" ru
grep -F '5/5 frames matched' "$qa/mini-en.txt"
grep -F '5/5 кадров совпали' "$qa/mini-ru.txt"
# All new-report entry points must refuse overwrite, no app user configuration is written.
if "$CARGO_TARGET_DIR/release/odium-fileguard" --mini-demo-self-test "$qa/mini-en.txt" en; then
    echo "Expected self-test output overwrite refusal" >&2; exit 2
fi
python - "$qa" "$app" <<'PY'
import hashlib,json,re,struct,sys
from pathlib import Path
q=Path(sys.argv[1]); app=Path(sys.argv[2])
def counts(name):
 s=(q/name).read_text(); vals=re.findall(r'test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out',s)
 assert vals and not any(any(int(n) for n in v[1:]) for v in vals),name
 return sum(int(v[0]) for v in vals)
a=app.read_bytes(); assert a[:2]==b'MZ'
offset=int.from_bytes(a[0x3c:0x40],'little')
assert a[offset:offset+4]==b'PE\0\0' and int.from_bytes(a[offset+4:offset+6],'little')==0x8664
dll=int.from_bytes(a[offset+24+70:offset+24+72],'little')
assert dll&0x40 and dll&0x100
assert b'asInvoker' in a
cli=json.loads((q/'cli.json').read_text())
out=dict(app_unit_tests=counts('app.log'),fixed_guest_tests=counts('guest.log'),**cli,
         mini_self_test_frames_en=5,mini_self_test_frames_ru=5,mini_self_test_overwrite_refused=True,
         guest_images_reproduced=True,pe_x64_aslr_dep_asinvoker=True,
         actual_windows_gui_verified=False,external_guest_file_execution=False,
         app_sha256=hashlib.sha256(a).hexdigest())
Path('qa-results-mini.json').write_text(json.dumps(out,indent=2)+'\n')
Path('mini-demo-self-test-en.txt').write_text((q/'mini-en.txt').read_text())
Path('mini-demo-self-test-ru.txt').write_text((q/'mini-ru.txt').read_text())
print(json.dumps(out,indent=2))
PY
