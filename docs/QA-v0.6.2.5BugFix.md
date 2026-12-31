# FRACTURE 0.6.2.5 BugFix — public Preview release QA

## Scope
Installer-only bugfix: visible per-version opt-in removal after a successful new
installation, a paged list with four rows per page, selection count and separate
confirmation. All 13 historical registry key slots can be displayed; 12
independently verified native release payload variants are pinned, plus supported
legacy payloads. Unknown/altered/unreadable installations are retained, as are
user reports, settings, and directories. No legacy executable is launched.
0.6.2 user data directory is deliberately retained/shared.

## Verified
- 100 application tests, 22 setup tests,
  16 research-model tests, 496 CLI
  cases: **634 checks passed**, no failures.
- Exact historical v0.6.2 payload fixture test used inert copies from the
  released source, portable and setup archives. A modified README blocked removal;
  the original set was restored, then only the verified program files were
  removed, preserving personal-report.txt. Fixture was not executed.
- All 8192 discovery subsets were exercised for page navigation and button
  geometry; this is a layout model test, not a native Windows screenshot.
- Full offline Windows x64 cross-build passed, including rejection of an
  incorrect embedded application digest. Native Windows GUI, registry
  mutations, NTFS stream inspection and live install/uninstall were not tested.
- Hardlinks, reparse points, unknown named streams and unsafe paths are refused;
  strict historical manifest and hash matching is required. Concurrent same-user
  or administrator mutation is outside the guarantee.
- Catalog unchanged (255 exact hashes, 162 source-reported behavior records).
- RustSec advisory snapshot cross-check completed, no manual review required
  for the locked registry dependencies within that snapshot's scope.
- App SHA-256: e0de4820725f7c677ad80b5f50a1d2061d92efd11220012010c5bf34f3e43170
- Setup SHA-256: 253a9750d0d22e64ac369e5f21864f85ed6dd055121b86d9e03dbf6a69c4c9c0
- Source fingerprint: a30bb4d5fc80f4c2a29cd0c0e9225d61685fdddc2e8594a73a25739a767851b7

## Limitations
Unsigned preview, not a certified antivirus. No unknown program execution,
dynamic sandbox, or bundled ClamAV engine is introduced in this installer
bugfix. The native Windows checks above remain pending. Do not disable
Windows security in response to a warning. No installation was made on
the user's laptop.

## Independent antivirus check
Real ClamAV 1.4.6 (authenticated Debian package), with official signed CVDs
already downloaded and verified on 31 December 2026 (main v63, daily v28227,
bytecode v339), directly scanned both final Windows EXEs as inert files with
bounded size/recursion options. Both returned `OK`, actual exit code 0.
SHA-256 of both remained unchanged. No executable was launched or sent to a
third-party service. One engine's result does not disprove another antivirus
warning or guarantee file safety.

## Reproducing the exact prior fixture test
Using the published v0.6.2 source/portable and setup assets, verify their
SHA-256 checksums against the prior release manifest. In a fresh private
directory copy the exact files FRACTURE.exe from Portable, the exact Setup EXE
as Uninstall.exe, README.md, LICENSE, scripts/support/ClamAV-Download.ps1
(as ClamAV-Download.ps1), docs/CLAMAV-SETUP.md (as CLAMAV-SETUP.md), and an
installed-language.txt containing exactly the bytes `ru`. Construct the prior
installation.json with the original Rust Manifest shape and file order:
FRACTURE.exe, Uninstall.exe, README.md, LICENSE, installed-language.txt,
ClamAV-Download.ps1, CLAMAV-SETUP.md. Each file entry contains name and
sha256; the manifest has product FRACTURE, version 0.6.2, lang ru, desktop
and start booleans, then files. Use the original serde_json pretty format without
trailing newline. Set FRACTURE_PRIOR_FIXTURE to that directory when running
scripts/verify-build.sh. No historical program is executed.
