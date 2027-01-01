**Current 0.6.5.2 managed Setup:** exact app PE/payload validated,
stable managed identity FRACTURE-managed-v1, separate version-neutral HKCU
registration, immutable initial installation receipt and marker. Future
authenticated newer applications use the signed current record for
uninstallation/ownership; only known verified files may be removed. Old
Preview1/Preview2 and shared Systems/settings are protected. The Windows
Setup itself is not Authenticode-signed; raw update manifest has independent
Ed25519 signature. See [managed source QA](QA-SETUP-MANAGED-SOURCE.md) and
[current transaction](MANAGED-UPDATE-V1.md). Previous per-version Setup
instructions below are historical.

**0.6.5-preview.2:** current exact matching Setup uses a separate `FRACTURE-v065-preview2` install identity and fails closed unless payload PE version is 0.6.5.2 and its independent SHA-256 matches. Preview1 and shared Systems/settings are protected from removal. See [current source QA](QA-SETUP-0652-SOURCE.md). No native installation test or privilege elevation is claimed.

## Previous Preview setup instructions (historical)

**0.6.5-preview.1:** the matching native Setup now uses a dedicated FRACTURE-v065-preview1 install identity and validates the exact Windows x64 app payload SHA-256 and PE version 0.6.5.1 at build time before embedding it. See [current Setup QA](QA-SETUP-065-SOURCE.md). Instructions below describe prior releases, not a guarantee of native installation testing for this preview. Systems and app settings directories stay separate; no automatic privileged installation or launch.

# FRACTURE Setup 0.6.2.5 BugFix · Native Rust preview

## What is actually implemented
An original Windows wizard using Win32/GDI and Rust, no NSIS, no bundled external install engine, no shell script execution. The installer is offline, per-user and asInvoker. It refuses an elevated token; it never starts FRACTURE or scans/runs a sample. Language selection controls the wizard and creates the installed RU/EN marker. Directory, desktop shortcut and Start menu shortcut are separate choices. The final review precedes mutation; Next on the prior-installation page is disabled while the asynchronous discovery runs. Older versions are kept by default. All 13 known registration keys can be discovered; exact independently released native payloads from 0.4–0.6.2 (including both 0.5.0 builds) or verified legacy 0.1–0.3 may be explicitly selected and separately confirmed for cleanup only after successful new installation. Incomplete, unreadable, unknown or changed installations remain untouched. No previous uninstaller is launched.

The original black Win32 wizard has increased text contrast, four full-width previous-installation rows per page (up to 13 registrations, four pages) with visible enabled opt-in controls for verified releases, disabled explanatory controls for unverified versions and persistent selection count, double-buffered drawing, restrained page and hover animations, and an explicit four-milestone progress display. Only actually verified milestones advance; it does not simulate installation percentage or infer elapsed time. Windows' client-area-animation preference is respected. Setup fits its actual outer frame to the active monitor work area using the reported monitor DPI and native non-client sizing, then verifies the resulting client rectangle before positioning controls. The layout and fonts are regenerated on monitor/display/DPI changes; a screen too small for readable confirmation blocks starting installation rather than clipping the controls. Display changes never cancel an ongoing file transaction.

The installer bundles the built app with its SHA-256. Before writes, it checks the embedded bytes. This is an integrity check, **not publisher signing**: the preview is unsigned.

## Optional ClamAV connection
The wizard offers an offline bilingual help button. It also installs the
hash-owned data files ClamAV-Download.ps1 and CLAMAV-SETUP.md. Neither is executed
by Setup. They describe a separate optional official ClamAV MSI, verified release
hash and detached vendor signature, manual installation and one-time FreshClam
database preparation. The helper only downloads pinned assets with explicit
confirmation; no MSI, scanner, service, database or protection settings are
installed or changed automatically. The vendor engine/database is not bundled;
this preserves the official distribution and license boundary. A user must
perform the vendor's installation/configuration steps and verify readiness.
See [CLAMAV-SETUP.md](CLAMAV-SETUP.md). The helper itself still requires Windows QA.

## File transaction boundaries
* A dedicated new **FRACTURE-v0625** child is required on a fixed local Windows drive. The folder picker chooses its parent; it never installs into an existing FRACTURE directory or inside a previous release, including a canonical-name alias. Short-name tilde alias components in installation/legacy cleanup paths are conservatively refused. The default is `%LOCALAPPDATA%\Programs\FRACTURE-v0625`. The preflight checks path syntax (including device names, ADS, bidirectional/hidden characters and excessive path length), native ancestors, private DACL and 128 MiB free space before mutation; an explicitly chosen parent must already exist. Setup can create the standard Programs directory only after validating LocalAppData. No existing folder is replaced, even if empty. A parent must have a private trusted DACL. System folders, device paths, UNC paths, special Win32 names, reparse points and untrusted writable ACLs are refused. Choose a different private parent if a folder cannot be verified.
* Existing ancestors are opened without following reparses and held without delete/write sharing during operations. A new sibling staging directory receives only named owned files; each file is hashed after writing, and a same-volume native non-replacing move publishes the new directory.
* The new HKCU uninstall key is `Software\Microsoft\Windows\CurrentVersion\Uninstall\OdiumFRACTURE-v0625`, and shortcuts are `FRACTURE v0.6.2.5 BugFix.lnk` with validated destination and no arguments. Windows Apps receives NoModify/NoRepair flags, a byte-derived estimated installed size, and the exact version-specific uninstall command; uninstall refuses a changed command registration. When the picker stored a different casing than the running executable reports, both directories are pinned and resolved to the exact same canonical path before removal; a distinct case-sensitive path is not accepted. These IDs, recovery journals, staging names and program directory differ from v0.6.2 and older. Unknown or conflicting files, links, and registrations are left in place. Inaccessible or dangling shortcut entries are treated as retained blockers rather than mistaken for missing entries.
* Old-release cleanup is opt-in, always after new registration, and revalidates the exact key/version/path/publisher/uninstall-command identity and complete immutable release payload immediately before moving owned files. Native manifests must reproduce exact canonical JSON with matching language marker and all hashes from one released build; cross-version/file mixing fails. Dist artifact hashes, portable app, source/portable docs and exact embedded Setup bytes were cross-checked when constructing the allowlist. Matching shortcut target and exact historical name are required; only shortcuts recorded by native manifests are eligible. Unknown or modified files and directories, settings and reports are preserved, and reparse points/hardlinks are refused. Alternate stream path syntax is forbidden; the Win32 stream inventory must show only the ordinary unnamed data stream and optionally a small Internet-zone marker (which is not stripped); unexpected or uninspectable streams block removal. Native ADS and ACL behavior still require live Windows tests. The old installation directory is not recursively deleted. For unverified entries the user may review Windows Apps or the retained files manually. BugFix uses the same 0.6.2 user-data directory; no older user data directory is removed or migrated. Native live installation/uninstall remains unverified.
* The own installed Uninstall.exe is the same verified native binary, run in place after explicit confirmation. It does not launch a copied helper. It leaves its own running executable and the product directory on disk; delete that file manually after the wizard closes if desired. The other verified program files, matching shortcuts and exact application registration are removed; user data and other files are left. To reinstall, select a new dedicated folder under a different private parent, or remove only the retained exact Uninstall.exe after closing and remove the previous product directory only if it is empty. Do not delete a directory containing reports or other data.
* During write/remove transactions, Setup records phase progress in the local per-user `FRACTURE-v0625-recovery.log` journal in LocalAppData. Staged removal has its own exact recovery manifest. Ordinary returned errors attempt rollback without overwriting existing files. A crash, interruption, changed files or a failure after a registry/shortcut action can leave partial artifacts. Subsequent mutation is blocked if the recovery journal remains. **Do not delete this journal blindly or use recursive deletion**: first review the exact transaction paths and retained backups with the source/manual recovery. There is no claim of automatic crash-safe recovery or atomicity across filesystem and registry.
* These conservative checks are not a sandbox and cannot protect a system already controlled by malicious code running as the same user or administrator. File verification and subsequent operations are not universally atomic; same-account concurrent modification is unsupported. Staging directories are retained on interrupted writes, never recursively removed. Windows-specific path, ACL, native layout across DPI settings, registration, shortcut and crash behavior require live Windows QA before a production rollout. Rust's portable tests cover version isolation, path rejection, manifest shape, four-row paged layout, every possible previous-registration subset, and protected registration state, confirmed milestones, DPI fit against simulated monitor work areas and real-sized frame metrics (100/125/150/200%), staged transaction and rollback; they do not prove native Windows behavior or absence of all vulnerabilities.

## Reproducible build procedure
Build on a trusted Rust environment with x86_64-pc-windows-gnu target, MinGW-w64 GCC and windres. From source root:
```sh
cargo test --locked
cargo build --locked --release --target x86_64-pc-windows-gnu
export FRACTURE_APP_PATH="$(realpath target/x86_64-pc-windows-gnu/release/odium-fileguard.exe)"
export FRACTURE_APP_SHA256="$(sha256sum "$FRACTURE_APP_PATH" | cut -d ' ' -f1)"
cd installer
cargo test --locked
cargo build --locked --release --target x86_64-pc-windows-gnu
```
The resulting native executable is `installer/target/x86_64-pc-windows-gnu/release/fracture-setup.exe`. The package manifest records exact SHA-256 values of supplied artifacts. On Windows check with `Get-FileHash -Algorithm SHA256 <file>`. Do not skip operating-system safety warnings. 
