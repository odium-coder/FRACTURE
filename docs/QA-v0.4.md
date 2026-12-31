# FRACTURE v0.4 preview · QA and known limitations

## Scope
Only benign test fixtures and our own compiled executables were used. No suspicious EXE was run, no Windows security settings were changed, no VM was created or started, no file was uploaded to a scanner, and no administrator permission is needed by Setup.

Native Setup is an independent Rust executable with original GDI wizard and its own bundled payload. It contains no NSIS installer/uninstaller runtime. The native app and Setup are Windows x64 cross-builds. Previous v0.1–v0.3.1 release files are preserved; previous v0.3 and v0.3.1 published SHA256 lists verified unchanged.

## Tested
* Setup core: 8 tests for strict Windows path grammar, rejection/preservation of existing folders, hash validation before writes, exact owned manifest names, atomic nonreplacement publication in the portable test backend, foreign file preservation, changed-file refusal and staged restore.
* App: 12/12 tests on the integrated source, including bounded whole-file reading, hash matching, malformed PE, UTF-16 indicators, path grammar, stale/nonmatching reputation and unsupported lab execution states.
* CLI: generated Russian TXT report for `fixtures/hello.txt` and English report for a harmless self-compiled PE; both SHA-256 values matched independent hashing. An attempted overwrite returned exit 2 and left the existing report unchanged. Neither fixture executable was run. Reports explicitly say the local AV engines and behavioral analysis were not run.
* Both final Windows x64 release PEs cross-built from integrated source; inspected PE headers show DYNAMIC_BASE and NX_COMPAT, and native system DLL imports. Setup build deliberately rejected an incorrect supplied payload digest; the correct release payload is embedded exactly once with exact SHA-256. Runtime digest check is also implemented but not executed on Windows yet.
* Research-only lifecycle/address-range model: 6/6 synthetic tests. Separate source, not part of the installed application and not a VM.
* Three independent reviews covered installer transactions, static-analysis boundary, and usability/robustness, followed by fixes. This is code review, not external security certification.

## Not yet verified
* The new Setup has not been executed on user's real Windows computer. Installer pages, language/shortcut selection, real NTFS ACL semantics, registry install/uninstall and recovery after power loss remain unverified on Windows.
* The hardware VM boundary does not exist as a deployed FRACTURE guest in this release. A readiness check is not isolation attestation; dynamic launch remains disabled. See docs/LAB.md for the actual implementation.
* The user-visible app is unsigned. This release is a preview, not a production antivirus or a guarantee of safety.
* File/registry operations have explicit fail-closed checks, but same-account concurrent manipulation remains unsupported. Setup journal intentionally blocks additional transaction writes after interruption; recovery is manual, not a fully automatic filesystem+registry transaction.
* Installed Uninstall.exe itself remains on disk and its folder is preserved. To reinstall use a fresh dedicated child under a private local folder, or remove only that known leftover executable after the wizard closes and remove the folder only if empty. Keep user files and reports.

See docs/SETUP.md and docs/SECURITY.md.
