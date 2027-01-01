# FRACTURE 0.6.5-preview.2 Setup source
PE and SxS assembly identity version 0.6.5.2. No native installation, Windows linking, laptop, publication, or sample execution occurred in this source-only phase.

- Separate default destination: %LOCALAPPDATA%\Programs\FRACTURE-v065-preview2.
- Separate HKCU Uninstall registration: OdiumFRACTURE-v065-preview2.
- Versioned shortcut, recovery journal and setup temporary file prefix. Prior preview1 is not an eligible cleanup record and neither its folder nor its descendants may be selected as the new installation destination; prior settings and shared Systems remain protected.
- Explicit historical cleanup is limited to recognized verified exact old release records; default selection remains clear. No generic FRACTURE root cleanup, no UAC, network activity, automatic launch or deletion of preview1.
- SHA-256 still must be supplied independently. Build payload must have exact Windows x64 PE32+ executable fixed file and product version 0.6.5.2; a verified staged byte copy is embedded.
- All 24 portable core tests passed, 1 known exact old v062 fixture ignored. Tests include disjoint prior preview identity and path protections.
- All 3 synthetic PE payload tests passed, including rejection of previous preview1 versions and inconsistent version fields.
- Source is frozen in installer/ and checksummed in SOURCE-SHA256SUMS.txt.
- Final Windows Setup must be linked from the exact preview2 app checkout using the recorded app SHA and application payload. Do not reuse prior Setup.
