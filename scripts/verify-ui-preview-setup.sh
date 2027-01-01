#!/usr/bin/env bash
# Build only from a newly verified exact UI Preview app; never reuse old Setup.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
Q="$ROOT/qa-ui-build"
mkdir -p "$Q"
APP="$ROOT/target/x86_64-pc-windows-gnu/release/odium-fileguard.exe"
export FRACTURE_APP_PATH="$APP"
export FRACTURE_APP_SHA256="$(sha256sum "$APP" | cut -d' ' -f1)"
python3 - "$FRACTURE_APP_PATH" "$FRACTURE_APP_SHA256" <<'PY'
import json,sys,tomllib
from pathlib import Path
q=json.load(open('qa-results-mini.json'))
v=tomllib.loads(Path('Cargo.toml').read_text())['package']['version']
assert v=='0.6.3-ui.preview.3' and q['app_unit_tests']>=108
assert q['app_sha256']==sys.argv[2]
assert Path(sys.argv[1]).stat().st_size<32*1024*1024
PY
export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 LC_ALL=C.UTF-8
export CARGO_TARGET_DIR="$ROOT/installer/target"
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS="-C link-arg=-Wl,--no-insert-timestamp --remap-path-prefix=$ROOT=/fracture-source"
# Existing fixture-only test stays ignored unless exact historical release
# fixture has been explicitly provided and verified. All other tests run.
cargo test --offline --locked --manifest-path installer/Cargo.toml --all-targets -- --test-threads=1 2>&1 | tee "$Q/setup-test.log"
if FRACTURE_APP_SHA256="$(printf '%064d' 0)" cargo check --offline --locked --manifest-path installer/Cargo.toml --target x86_64-pc-windows-gnu >"$Q/setup-wrong-digest.log" 2>&1; then
 echo "UNEXPECTED: setup accepted wrong app digest";exit 2
fi
grep -F "Application payload differs from recorded SHA-256" "$Q/setup-wrong-digest.log" >/dev/null
cargo check --offline --locked --manifest-path installer/Cargo.toml --tests --target x86_64-pc-windows-gnu 2>&1 |tee "$Q/setup-crosscheck.log"
cargo build --offline --locked --manifest-path installer/Cargo.toml --release --target x86_64-pc-windows-gnu 2>&1 |tee "$Q/setup-build.log"
python3 - "$APP" <<'PY'
from pathlib import Path
import json,hashlib,re,sys
app=Path(sys.argv[1]).read_bytes()
setup=Path('installer/target/x86_64-pc-windows-gnu/release/fracture-setup.exe').read_bytes()
sha=lambda b:hashlib.sha256(b).hexdigest()
assert setup.count(app)==1 and sha(app).encode() in setup
assert len(app)<=32*1024**2 and len(setup)<=32*1024**2
matches=re.findall(r'test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored',Path('qa-ui-build/setup-test.log').read_text())
assert matches and not any(int(v[1]) for v in matches)
out={'setup_tests_passed':sum(int(v[0]) for v in matches),'setup_tests_ignored':sum(int(v[2]) for v in matches),'setup_wrong_digest_rejected':True,'setup_embedded_app_exact_count':1,'setup_sha256':sha(setup),'app_sha256':sha(app),'setup_windows_x64_compile_checked':True,'native_windows_install_verified':False}
Path('qa-ui-build/setup-results.json').write_text(json.dumps(out,indent=2)+'\n')
print(json.dumps(out,indent=2))
PY
