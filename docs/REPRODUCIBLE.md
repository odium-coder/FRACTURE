# Reproducible Windows build — FRACTURE 0.5.6

The final preview uses the same Rust 1.101.0 / MinGW-w64 GCC 14-posix and Binutils 2.44 as recorded in the build manifest. Windows target builds disable linker timestamps and remap the absolute source directory. The fixed SOURCE_DATE_EPOCH is an explicit build input, not the file analysis timestamp.

```sh
export SOURCE_DATE_EPOCH=1798739000
export CARGO_INCREMENTAL=0
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS="-C link-arg=-Wl,--no-insert-timestamp --remap-path-prefix=$PWD=/fracture-source"
bash scripts/verify-build.sh
python scripts/package-release.py
```

Verification: these exact flags produced identical binaries in two independent v0.5 builds. See the v0.5.6 release manifest for the current verification scope, not a claim of reproducibility based only on prior results. The build system checks the exact embedded app digest. See the final manifest for binary hashes. This says nothing about the correctness of the code, safety of a suspicious input, absence of unknown vulnerabilities, or authenticity of an unsigned binary. Other versions of Rust, MinGW, dependencies or build options may produce different binaries.
