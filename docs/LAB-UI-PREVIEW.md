# FRACTURE Lab Preview 1 — developer snapshot (not a release installer)

This is a distinct portable development build based on published v0.6.2.5 BugFix.
No existing installation, Windows settings, user reports, antivirus protection,
or hypervisor settings are modified. The preview uses a separate per-user data
folder. The installer source in this snapshot is the preserved BugFix baseline;
**no Setup binary or verified guest image is included**.

New first-class Mini-system sidebar tab (Ctrl+4): host diagnostics;
session / file / ingress / guest events / guest report status; explicit disabled
start/transfer/export when no independently verified guest exists. Ordinary
host file actions and drops are denied on the guest page. A separate
"Protocol test (not VM)" performs actual integrity checks on an immutable
16-byte inert fixture and displays only explicitly marked model events.
It never reads a user-supplied file or starts a guest. Guest evidence cannot
be minted from the model result. Host capability diagnostics are not a
malware-behavior report.

The user requested an optional Setup choice: full FRACTURE plus mini-system
or FRACTURE only. This choice MUST be connected to a verified real guest
package and complete runtime; the preview does not offer a fake installation.
A legitimate Windows guest or separately proven Win32-compatible runtime is
needed to observe ordinary Windows executables. Microsoft WinPE is deployment
and recovery only, not a general-use redistributable miniature Windows.
WHP provides a low-level partition API rather than a complete PC/OS.
On the laptop the unprivileged WHP capability call returned 0x80070005
(Access denied); no verified guest was found. The user's no-UAC direction
was honored. Cloud Linux has no available native VM backend.

Remaining release gates: verified bootable guest, approved licensed image,
independent native VM isolation/host boundary verification using harmless
fixtures; read-only base image with session-owned disposable layer and
checked teardown; no shared host folders, clipboard, network or guest-written
filesystem on host; bounded one-way file ingress and untrusted numeric logs;
verified guest event coverage; accurate report of observed events, uncertainty
and cleanup state; no new session on unresolved teardown. These are
requirements, not claims of implemented capability.

## Verification
- 100 application unit tests and 496 static CLI cases passed in Linux.
- Separate Windows x64 compile/check passed; native GUI runtime not tested.
- 21 portable UI-state/layout model tests passed (not a native screenshot).
- The ingress research model passed 10/10 tests independently.
- Source-derived image supplied separately is clearly labeled a mockup, not
  a Windows runtime screenshot.
- No unknown files executed; no native dynamic analysis, guest disposal
  or Windows installation performed.

Official Microsoft references:
- https://learn.microsoft.com/en-us/virtualization/api/
- https://learn.microsoft.com/en-us/virtualization/api/hypervisor-platform/funcs/whvgetcapability
- https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/winpe-intro/
- https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise

Do not ignore antivirus warnings or disable protection. This is an unsigned
development build, not an antivirus or proof of safety.

Final exact preview EXE: SHA-256
`0b904d8f72d30e222b81c905f9254e72be1f15a94f8c73c4d40405e64fa53619`.
Direct real ClamAV 1.4.6 with the previously authenticated official databases:
**OK, exit 0**, hash unchanged. File was not executed or uploaded.
One engine's verdict does not disprove another vendor's detection.
