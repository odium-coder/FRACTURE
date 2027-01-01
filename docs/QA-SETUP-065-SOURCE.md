# FRACTURE 0.6.5-preview.1 Setup source
PE file/product numeric version 0.6.5.1. Windows user-level native custom installer.
No setup was executed. No laptop accessed. This is source preparation only until exact application executable is supplied.

- Separate default destination: %LOCALAPPDATA%\Programs\FRACTURE-v065-preview1.
- Separate HKCU Uninstall identity: OdiumFRACTURE-v065-preview1.
- Separate versioned shortcut and recovery journal. Old releases never selected automatically.
- Explicit historical cleanup remains limited to recognized exact immutable old releases. Any generic FRACTURE root is excluded from cleanup; no install/cleanup may nest inside FRACTURE product folders or OdiumFileGuard settings roots. Shared %LOCALAPPDATA%\FRACTURE\Systems is not touched.
- Same custom graphite/black UI, language choice, destination and optional shortcuts, read-only checking, transaction journal, no elevation/network/sample execution/auto-start. Debian provision is separate from Setup.
- Build payload guard requires SHA-256 independently supplied, Windows x64 executable PE32+, and exactly one expected fixed version record in .rsrc (numeric file/product version 0.6.5.1). It stages the verified bytes in OUT_DIR before embedding. The guard is not a signature or malware authenticity test.
- Linux core tests: 23 passed, 1 ignored (requires exact old v062 release archive fixture).
- Synthetic PE payload validation tests: 3 passed.
- Windows link and artifact QA still pending exact new app. No native Windows UI or installation verified.

## Final build
Copy installer source files (exclude target) into exact app project's installer/ directory; native.rs embeds root README.md/LICENSE/scripts/support/ClamAV-Download.ps1/docs/CLAMAV-SETUP.md. Use exact independently recorded app SHA, not a previous binary.

```bash
export FRACTURE_APP_PATH=/absolute/path/to/exact/0.6.5.1/FRACTURE.exe
export FRACTURE_APP_SHA256=<recorded-exact-app-sha256>
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=/tmp/fracture-mingw-dev.CeP9nG/extract/usr/bin/x86_64-w64-mingw32-gcc-posix
export RC=/tmp/fracture-mingw-dev.CeP9nG/extract/usr/bin/x86_64-w64-mingw32-windres
cargo build --manifest-path installer/Cargo.toml --release --locked --offline --target x86_64-pc-windows-gnu
```

Inspect PE resource manifest/version, compare SHA of embedded payload bytes to exact independently verified app, run final ClamAV (if available), record limitations. Do not claim native launch from cross-link.
