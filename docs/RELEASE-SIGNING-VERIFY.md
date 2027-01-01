# FRACTURE managed publisher authentication

The managed updater authenticates a raw application payload using a detached
**Ed25519 publisher signature**. This is application-level update trust, not
Windows Authenticode, SmartScreen reputation, independent malware scanning,
or a guarantee that the application is vulnerability-free. The native Setup
itself is not described as Authenticode-signed.

## Initial trust and future releases

A one-time manual transition from older portable/per-version previews is
necessary. Download the matching official Setup from the project's authorized
GitHub release; verify its published SHA-256 and provenance before choosing
installation. Do not bypass Windows trust warnings merely because a product
claims to be safe. The managed Setup creates an exact owned installation
receipt and stable managed marker; older previews/other applications are not
adopted automatically.

The managed application contains this independent public update key:

`297e622d053e76f307134d434a6471123cea5e261a7f8ffa0eb95e37d6b341a4`

The corresponding private signing key is never stored in the repository,
Setup, Portable, guest, public artifact, manifest, or build/test logs. Only an
authorized release signer creates signatures for final application bytes. A
key replacement or loss requires a separate independently trusted manual
migration; a network-discovered key cannot replace the trusted pin.

## Exact release contract

For example version 0.6.5.2, the three update assets are:

- `FRACTURE-v0.6.5.2-App-x64.exe`: exact ordinary application bytes,
  not a ZIP, helper, developer QA executable, or Setup.
- `FRACTURE-v0.6.5.2-Update.manifest`: canonical exact ASCII/UTF-8 data.
- `FRACTURE-v0.6.5.2-Update.sig`: detached 64-byte Ed25519 signature.

Manifest format, LF line endings and final LF, no BOM or extra lines;
size and hash below are illustrative placeholders, not a release signature:

```text
FRACTURE-UPDATE-V1
version=0.6.5.2
asset=FRACTURE-v0.6.5.2-App-x64.exe
size=<exact positive decimal byte count, no leading zeros>
sha256=<64 lowercase hexadecimal characters>
```

Verify the actual release assets independently (OpenSSL 3+ on the build
host; no network, signing, installation, or execution):

```sh
python3 scripts/verify-signed-release.py 0.6.5.2 \
  FRACTURE-v0.6.5.2-App-x64.exe \
  FRACTURE-v0.6.5.2-Update.manifest \
  FRACTURE-v0.6.5.2-Update.sig
```

A GitHub status/digest provides transport and catalog evidence but does not
replace the independent publisher signature. Unsigned, malformed, wrong-key,
wrong-size, wrong-hash, alternate-channel or non-newer candidates must not be
installed by the managed updater. Discovery by older clients does not make
those older clients capable of a new transaction.

## Ownership and health boundary

Automatic replacement is restricted to an actual verified managed
installation and the explicitly consented update. A portable program or
unrelated old installation is not a managed target. Before deleting a previous
application backup, the updater must verify the exact new version, owned
child initialization/health handshake, signed current ownership record, and
registration state. Failure must restore known old state where unambiguously
possible or preserve evidence and refuse unsafe cleanup. Never recursively
delete an arbitrary application folder. Shared Systems and per-user settings
remain separate.

Native end-to-end test results and the currently enabled feature scope must
be taken from the release-specific QA report, not inferred from this
protocol description.
