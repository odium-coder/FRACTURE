#!/usr/bin/env bash
# Run from the source tree after toolchain configuration. No network or samples.
set -euo pipefail
export CARGO_NET_OFFLINE=true
export LC_ALL=C.UTF-8
cd "$(dirname "$0")/.."
ROOT="$PWD"
# Reproducible Windows PE build on the pinned toolchain. The epoch is a
# build input, not an assertion about the actual time of analysis.
export SOURCE_DATE_EPOCH=1798739000
export CARGO_INCREMENTAL=0
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS="-C link-arg=-Wl,--no-insert-timestamp --remap-path-prefix=$ROOT=/fracture-source"
rm -f qa-results.json
# Force fixed known target paths, even if an inherited cargo config specifies one.
export CARGO_TARGET_DIR="$ROOT/target"
python scripts/dependency-inventory.py
SIGNATURE_QA="$(python scripts/verify-signature-catalog.py)"
export SIGNATURE_QA
BEFORE="$(python scripts/release_inputs.py)"
export BEFORE
QA="$(mktemp -d)"
trap 'rm -rf "$QA"' EXIT
cargo test --offline --locked --all-targets -- --test-threads=1 2>&1 | tee "$QA/app.log"
cargo build --offline --locked --release
cargo build --offline --locked --release --target x86_64-pc-windows-gnu
APP="$ROOT/target/x86_64-pc-windows-gnu/release/odium-fileguard.exe"
export FRACTURE_APP_PATH="$APP"
export FRACTURE_APP_SHA256="$(sha256sum "$APP" | cut -d' ' -f1)"
(
 cd installer
 export CARGO_TARGET_DIR="$ROOT/installer/target"
 # Release verification needs a developer-prepared fixture of the exact prior
 # release (the fixture is not distributed as part of the source).
 if [[ -z "${FRACTURE_PRIOR_FIXTURE:-}" || ! -d "$FRACTURE_PRIOR_FIXTURE" ]]; then
     echo "FRACTURE_PRIOR_FIXTURE must point to the verified v0.6.2 payload fixture" >&2; exit 2
 fi
 cargo test --offline --locked --all-targets -- --test-threads=1 --include-ignored 2>&1 | tee "$QA/setup.log"
 # Prove the build script rejects an incorrect app digest, rather than
 # treating any build failure as a successful test.
 if FRACTURE_APP_SHA256="$(printf '%064d' 0)" cargo check --offline --locked --target x86_64-pc-windows-gnu >"$QA/bad-digest.log" 2>&1; then
     echo "Setup accepted a wrong digest" >&2; exit 2
 fi
 grep -F "Application payload differs from recorded SHA-256" "$QA/bad-digest.log" >/dev/null
 cargo build --offline --locked --release --target x86_64-pc-windows-gnu
)
rustc --edition 2024 --test research/vmm_model.rs -o "$QA/research-test"
"$QA/research-test" --test-threads=1 | tee "$QA/research.log"
python scripts/verify-cli.py target/release/odium-fileguard "$APP" | tee "$QA/cli.json"
AFTER="$(python scripts/release_inputs.py)"
if [[ "$BEFORE" != "$AFTER" ]]; then
    echo "Source inputs changed during the build; QA not published" >&2
    exit 2
fi
python - "$QA" <<'PY' 
import json, sys, re, hashlib, os, subprocess
from pathlib import Path
d=Path(sys.argv[1])
def count(name):
    text=(d/name).read_text()
    values=re.findall(r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out",text)
    if not values or any(int(f) or int(i) or int(m) or int(k) for _,f,i,m,k in values):
        raise RuntimeError(f"Missing passing test totals: {name}")
    return sum(int(n) for n,_,_,_,_ in values)
cli=json.loads((d/"cli.json").read_text())
out={"app_tests_passed":count("app.log"),"setup_tests_passed":count("setup.log"),**json.loads(os.environ["SIGNATURE_QA"]),
    "research_model_tests_passed":count("research.log"),**cli,
    "benign_cli_exact_hashes":True,"report_no_overwrite":True,
    "native_windows_tested":False,"dynamic_execution_enabled":False,"incorrect_setup_digest_rejected":True,
    "source_fingerprint_sha256":os.environ["BEFORE"],
    "toolchain": {"cargo":subprocess.check_output(["cargo","-V"],text=True).strip(),
                  "rustc":subprocess.check_output(["rustc","-Vv"],text=True).strip(),
                  "linker":subprocess.check_output([os.environ.get("CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER","x86_64-w64-mingw32-gcc"),"--version"],text=True).splitlines()[0],
                  "windres":subprocess.check_output([os.environ.get("RC","x86_64-w64-mingw32-windres"),"--version"],text=True).splitlines()[0]},
    "app_sha256":hashlib.sha256(Path("target/x86_64-pc-windows-gnu/release/odium-fileguard.exe").read_bytes()).hexdigest(),
    "setup_sha256":hashlib.sha256(Path("installer/target/x86_64-pc-windows-gnu/release/fracture-setup.exe").read_bytes()).hexdigest()}
tmp=Path("qa-results.json.tmp")
tmp.write_text(json.dumps(out, indent=2)+"\n")
tmp.replace("qa-results.json")
print(json.dumps(out,indent=2))
PY
