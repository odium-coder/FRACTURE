# FRACTURE Setup 0.6.3-ui.preview.3

Current native setup source and packaging contract. The historical BugFix installer reference remains in SETUP.md, not the executable for this version.

Identity:
- Cargo/display: 0.6.3-ui.preview.3; PE numeric file/product version 0.6.3.3; release tag v0.6.3.3 marked prerelease.
- New directory: FRACTURE-v063-ui-preview3, default below %LOCALAPPDATA%\Programs. HKCU uninstall registration: Software\Microsoft\Windows\CurrentVersion\Uninstall\OdiumFRACTURE-v063-ui-preview3. Unique shortcut and recovery log.
- Settings: %LOCALAPPDATA%\OdiumFileGuard-ui-preview-3. Portable and installed preview can use this new location; earlier versions and their reports/settings are untouched. A fallback installed-language.txt lives beside this exact preview EXE.
- Future separate system storage proposal: %LOCALAPPDATA%\FRACTURE\Systems. The independent Linux Qt overlay reference is not a Windows component of this release. Setup/app never install a system there or remove that directory.
- No elevation, network retrieval, self-launch, overwrite of existing target, or automatic cleanup. Exact app payload is embedded and SHA-256 verified. Historical cleanup only when a user selects eligible verified versions and reconfirms; v0.6.2.5 and other previews are protected from cleanup and ancestor nesting.
- Setup copies its own exact native executable as Uninstall.exe and uses the existing strict manifest, canonical private local destination, link and recovery checks.
- Optional updater checks only GitHub metadata. No automatic downloads/install or MSIX publisher pin is present. The actual semantic legacy preview tags are accepted only with prerelease=true, never stable installation candidates.

Build the app first with the locked Rust pipeline, then set FRACTURE_APP_PATH to that exact compiled app and FRACTURE_APP_SHA256 to its measured SHA-256. The installer's build script rejects a different hash. The final QA verifies that the setup contains exactly one verbatim final app payload and the same hash. Package via scripts/package-ui-preview.py after QA, not the old package-release.py for v0.6.2.5.

Native Windows UI, installation/rollback and AV execution on Windows must be tested separately; the Linux cloud cross-build and exact local ClamAV scan do not establish production readiness. Unsigned binaries are not evidence of maliciousness or safety. Never bypass Windows protections.
