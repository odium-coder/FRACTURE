# FRACTURE Desktop 0.6.4-desktop.preview.3

## Scope

This is a native Windows viewer/controller for one known benign Debian Live XFCE image with a pinned FRACTURE Field Edition companion. It is **not a newly written Windows-compatible OS**, behavioral malware sandbox, hypervisor security certification or authorization to launch unknown files. The current Debian guest boots the stock desktop; the read-only companion is attached but does not silently apply every theme or install the guest system. The fixed Mini OS remains a different, embedded original x86 demo. The future licensed Windows guest is blocked.

The application is portable-only (PE numeric 0.6.4.3); settings `%LOCALAPPDATA%\OdiumFileGuard-desktop-preview-1`. System data under `%LOCALAPPDATA%\FRACTURE\Systems` is independent of application location. No automatic provisioning, installer, privileged action, auto-update installation or prior data deletion occurs.

## 0.6.4.3 viewport presentation fix

The native viewer previously cleared and rendered on its visible device context and invalidated the whole viewport every 100 ms. The updated controller renders the guest frame and HUD into a reusable compatible GDI backbuffer and presents the completed image once. It suppresses redundant background erasure and uses bounded frame/state/HUD revisions to avoid repainting unchanged visible content. Resize, DPI/re-exposure, overlay visibility and fullscreen changes refresh the paint gate and invalidate stale input coordinates. If allocation fails, the last complete surface is retained where possible and retries back off. The pure policy tests exercise visible changes, static frame suppression, resize, re-exposure, and allocation-failure timing. Windows visual flicker and native viewer timing must still be independently retested; these are source and compile checks, not a claim of a measured native fix.

## 0.6.4.2 runtime cache fix

The previous native Windows fixed QA session succeeded, then the normal preflight correctly rejected unexpected runtime cache files. The observed QEMU working-directory/environment interaction resolved literal `%SystemDrive%` inside the verified runtime bin tree. The corrected controller uses a separate owned per-session working directory and child-only environment for mutable runtime data. Every allowed private subdirectory is joined as individual DOS path components (not a slash-containing string), preserving the strict Windows directory guard. The controller re-verifies the pinned runtime after its owned process exits. The complete pinned tree must still match; no extra objects are allowed and the app does not delete pre-existing unexpected files. Restore only the independently verified runtime package if an earlier session dirtied it; do not bypass validation. The separate native CacheFix2 fixed-guest QA passed with 361 runtime files before and after and 3 private cache files. That fixed BIOS evidence is not proof of Debian boot or the new viewport fix.

## Known local components

The controller requires the exact complete verified Windows QEMU tree, not an arbitrary QEMU executable or PATH match. The manifest is compiled into the app; it records 361 files totalling 540,450,871 bytes. Manifest SHA-256: `c216e03f2bd20edd51afc631101f09e7f053a3dba855d69f9a7e692ac474e170`. Distribution of the exact verified official-package runtime and its licenses/receipts is separate from this portable program. Missing, changed or extra runtime objects cause validation failure.

Expected tree root: `%LOCALAPPDATA%\FRACTURE\Systems\runtime\qemu-msys2-ucrt64-11.2.0-1`. It contains the exact `ucrt64` tree according to `src/desktop-runtime-manifest.json`. Provision the verified package separately; do not substitute arbitrary installers.

Expected media under `%LOCALAPPDATA%\FRACTURE\Systems\desktop`:

- `debian-live-13.8.0-amd64-xfce.iso` — 3,847,454,720 bytes, SHA-512 `71e9088e8ed73828d77c28a2f6da8b0d1885c0fe669ef359beb1aa92316358786e1cf15cfa9fe2fc84f1746dc38275acbe56f1aad67496b8e6be73c716fcbd45`.
- `fracture-desktop-kit-0.3.iso` — 1,210,368 bytes, SHA-256 `97f2c6cce418064a6562dd14486de95a5d72f78a2fb279f4ded0648aef9bf94c`, or the exact prior Field Edition `fracture-desktop-kit-0.2.iso` (1,191,936 bytes, SHA-256 `453641e6c913f69e21d07a5f570d8eea7368449b0cbcfa4730e1c840bc0c43ff`). These are fixed read-only media, not arbitrary files chosen by the user.

Use **Check environment** in Mini-system. Only a verified runtime + media + permitted memory choice enable **Open Desktop**. The separate controller rechecks pins and current RAM before process creation. It offers 2048–8192 MiB in 256 MiB steps within currently available host memory and the controller's 2816 MiB reserve policy. The QMP memory-size response must match the requested guest memory. The RAM preference is stored independently at `Systems\guest-memory.json` following successful session start. If validation fails, do not bypass it.

Normal runtime starts a known guest with no arbitrary image chooser, no guest network (`-nic none`), no shared folders, writable disk, clipboard transfer or sample execution. It uses a bounded QMP protocol and actual guest screenshot frames. Shift+Tab accesses the native control overlay; status/journal describe the controller's actual observed session events. Unsaved live changes are lost when the session ends. This is not assurance of safe execution of adversarial guests or current QEMU security.

## Developer-only native fixed guest test

The public portable is built without `desktop-qa`. A separate private QA build may use the exact authored firmware image `Systems\qa\fms-graphics.img` (1,474,560 bytes, SHA-256 `6288962653f742d6011ed39da5614ae731ada25d46c8665b4c2b17226d07ab1e`). The QMP/overlay smoke commands accept no file path. `--fixed-desktop-qa-selftest` creates a fresh fixed `Systems\qa\native-fixed-desktop-qa.json`, refusing overwrite. A passing report establishes only pinned BIOS fixture boot, QMP memory, observed frame change and owned-process teardown—not Debian desktop boot or sandbox security. `--fixed-desktop-qa` is the separate private viewer. Do not distribute the private QA EXE.

## Reproducible build

Use the locked Rust 2024 project and trusted MinGW-w64 GNU linker and resource compiler. Build regular EXE with `cargo build --offline --locked --release --target x86_64-pc-windows-gnu --no-default-features`. The optional private feature must not be packaged. Run `scripts/verify-mini-preview.sh` for full fixed guest and benign analyzer tests, `scripts/verify-mini-ui.py` for state/policy, and `scripts/verify-ui-polish.py` / `scripts/verify-update-ui.py` for portable geometry. `installer/src/ui.rs` retained only for the historical pure geometry test; no new setup manifest/build entry point is supplied. The actual independent runtime and ISO verification records are separate. Native Windows execution remains unverified until an actual native test is performed and reported with its precise scope.
