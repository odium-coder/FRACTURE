# FRACTURE offline signature catalog

Catalog version: **2026.12.31.3** (compiled 2026-12-31).
Embedded public catalog: **100 unique SHA-256 records**; four previous repository records remain separate, **104 total**.
JSON SHA-256: `bad8e0d317d47ae343dea91da2eae2ff03f7bf5f394c2fc9100f431a58fc5b1f`.

## Scope and evidence

This is a small local exact-digest signature engine, not a complete antivirus or a current threat feed. It compares the SHA-256 calculated across the entire selected file with an immutable validated catalog compiled into the executable. No sample download, execution, unpacking, file/hash upload, network request, secret, executable detection script, or automatic catalog update is involved in this lookup. Files beyond the application size limit are not analyzed. A no-match result is not evidence of safety: modified, packed, unseen, or unrelated malware can evade exact-hash matching. An exact match gives provenance to the same digest, not proof of execution or compromise on the current device.

The public entries are factual SHA-256 indicators with source IDs, publication dates, document URLs and locations, and source-supported labels. Sources explicitly allow public redistribution (TLP:CLEAR or older TLP:WHITE). These are **not** automatically copied mixed incident IOC lists: public dual-use utilities, legitimate software, ambiguous configurations, logs and certificate-only artifacts are excluded. No external report text, YARA rules, commands, domains, code or sample binaries are embedded. Families are named only where the source supports the attribution; otherwise the catalog uses an incident-level label. CISA does not endorse FRACTURE.

The original four exact local records remain separately attributed in the report to historical observations, never represented as fresh VirusTotal detections or CISA indicators. A public advisory match does not invent an AV vote count. Third-party installed scans and optional explicitly requested hash-only reputation retrieval are independent evidence sources.

## Source audit

| Official report | Date | Included | Selection |
|---|---:|---:|---|
| [AA22-057A](https://www.cisa.gov/sites/default/files/publications/AA22-057A_Destructive_Malware_Targeting_Organizations_in_Ukraine.pdf) | 2022-04-28 revised | 2 | WhisperGate stages explicitly identified as destructive malware; table 1 only, no MD5/SHA-1 or utility artifacts. |
| [AA23-131A](https://www.cisa.gov/sites/default/files/2023-05/aa23-131a_joint_csa_malicious_actors_exploit_cve-2023-27350_in_papercut_mf_and_ng.pdf) | 2023-05-11 | 1 | Only explicitly identified TrueBot payload row (table 6); no tunneling or dual-use tools. |
| [AA23-319A](https://www.cisa.gov/sites/default/files/2025-04/aa23-319a-stopransomware-rhysida-ransomware_2.pdf) | 2025-04-30 | 1 | Only Rhysida ransomware binary retained in 2025 update, table 2; no storage client or staging scripts. |
| [AA24-109A](https://www.cisa.gov/sites/default/files/2024-04/aa24-109a-stopransomware-akira-ransomware_2.pdf) | 2024-04-18 | 18 | Ransomware rows of table 2 and explicit Windows/ELF sample tables 3–4; exclude utilities and unrelated IOC rows. |
| [MAR-10365227.r1.v1](https://www.cisa.gov/sites/default/files/publications/MAR-10365227.r1.v1.WHITE.pdf) | 2022-09-20 | 3 | Only three findings explicitly identified as CovalentStealer malware or its obfuscated sample; no logs/configs/open-source utilities. |
| [MAR-10365227.r2.v1](https://www.cisa.gov/sites/default/files/2023-06/mar-10365227.r2.v1.clear_.pdf) | 2022-09-21 | 1 | Explicit HyperBro malicious DLL only; no legitimate loader or configuration. |
| [MAR-10369127.r1.v1](https://www.cisa.gov/sites/default/files/publications/MAR-10369127-1.v1%20MuddyWater.pdf) | 2022-02-24 | 23 | All 23 malware samples explicitly described in report (including embedded scripts); named subclasses only where verified. |
| [MAR-10382580.r1.v1](https://www.cisa.gov/sites/default/files/publications/MAR-10382580.r1.v1.WHITE.pdf) | 2022-06-03 | 8 | All eight files identified as malicious loader/RAT or webshell. |
| [MAR-10410305.r1.v1](https://www.cisa.gov/sites/default/files/publications/MAR-10410305.r1.v1.CLEAR_0.pdf) | 2022-11-10 | 3 | Three analyzed JSP webshells. |
| [MAR-10430311.c1.v1](https://www.cisa.gov/sites/default/files/2023-08/MAR-10430311.c1.v1.pdf) | 2023-08-15 | 2 | Two explicit malicious ASPX webshells; excluded Meterpreter executables because open-source tool context is dual-use. |
| [MAR-10435108.r1.v1](https://www.cisa.gov/sites/default/files/2023-04/MAR-10435108.r1.v1.WHITE_.pdf) | 2023-04-18 | 1 | Specifically identified ICONICSTEALER browser-data-stealing DLL. |
| [MAR-10443863.r1.v1](https://www.cisa.gov/sites/default/files/2023-06/MAR-10443863.r1.v1.CLEAR_.pdf) | 2023-06-15 | 3 | Three analyzed malicious webshells. |
| [MAR-10454006.r2.v1](https://www.cisa.gov/sites/default/files/2023-07/MAR-10454006.r2.v1.CLEAR_.pdf) | 2023-07-27 | 2 | Two explicitly identified SEASPY malware samples. |
| [MAR-10454006.r3.v1](https://www.cisa.gov/sites/default/files/2023-07/MAR-10454006.r3.v1.CLEAR_.pdf) | 2023-07-27 | 14 | Fourteen samples explicitly described as exploit payloads/reverse shells; incident labels rather than unverified families. |
| [MAR-10454006.r4.v2](https://www.cisa.gov/sites/default/files/2023-08/MAR-10454006.r4.v2.CLEAR_.pdf) | 2023-08-08 | 3 | Only the three binaries explicitly identified as SEASPY or WHIRLPOOL; excluded script named like root certificate. |
| [MAR-10454006.r5.v1](https://www.cisa.gov/sites/default/files/2023-09/MAR-10454006.r5.v1.CLEAR_.pdf) | 2023-09-05 | 5 | Five samples explicitly identified as incident malware; no individual family inference. |
| [MAR-251132.c1.v1](https://www.cisa.gov/sites/default/files/2025-08/MAR-251132.c1.v1.CLEAR_.pdf) | 2025-08-06 | 8 | Eight identified SharePoint ToolShell incident malware files including the two additional decoded artifacts. |
| [MAR-25993211.r1.v1](https://www.cisa.gov/sites/default/files/2025-03/MAR-25993211.r1.v1.CLEAR_.pdf) | 2025-03-28 | 2 | RESURGE and SPAWNSLOTH only; excluded embedded BusyBox utility artifact. |

## Validation and updates

- The public catalog is bounded to 512 KiB / 1024 records. Strict JSON schema requires known fields, source metadata, evidence type and valid calendar dates. Hex digests decode to 32-byte keys; case-only duplicates, any conflicting duplicate, collision with the four legacy entries, zero or malformed digests, invalid source URL or unsupported format are rejected. Source URLs are restricted to official `https://www.cisa.gov/sites/default/files/` HTTPS PDF paths. The entire public catalog fails closed on validation error; static analysis stops before opening the selected input, rather than reporting a silent signature miss.
- Actual source compilation date and catalog count are shown through `--signatures <new-output.txt> ru|en`. This is independent of installed AV engines. Overview and full analysis reports include the catalog version and exact match/no-match. A match includes original advisory date, source URL and evidence class; no-match retains uncertainty.
- Updating this catalog requires review of authorized source material, explicit evidence, revision/date bump, uniqueness and schema tests, and a new build. There is no unsafe arbitrary signature import or unsigned online updater. Format validation detects malformed/conflicting data, not publisher authenticity: an unsigned modified executable cannot attest its own integrity.

## Tests

- Embedded catalogue checked for exact digest matches, case handling, distinct records, legacy collision, malformed inputs, bounded size, and source metadata.
- Synthetic report tests provide known hashes as inert strings only, checking public provenance, independent historical evidence and no fabricated detections in both languages; benign fixtures check no-match output.
- Disassembly uses separate bounded already-hashed PE windows. It provides static mnemonic/flow observations only, not detection by signature or reconstructed source code. No malware was fetched, loaded or executed in validation.

## Static inspection coverage added in v0.6.0

- PE function metadata uses the declared independent import lookup table (ILT), at most 128 DLL descriptors and 512 named/ordinal entries, 256 bytes per name; existing secondary PE metadata budget remains 256 KiB and 512 read operations. Exact function names and source DLL names are matched to a small set of documented API categories; names indicate declared imports, never actual calls or malware. An absent independent ILT, limits, invalid mapping or read errors are explicitly reported; bound IAT values are not interpreted as name RVAs. Image-relative ranges are clamped to the declared image. See [Microsoft PE format, .idata](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#the-idata-section).
- ZIP central-directory inventory adds read-only bounded local-header consistency checks: 512 KiB total secondary reads, 2000 operations and 4096 bytes per name. The check compares file-name bytes, method, relevant flags and (where applicable) declared sizes/CRC fields. It checks minimum declared data ranges for overlap, not descriptor bytes, payload CRC, extraction or decompression. Unsupported masked/ZIP64 local metadata and budget omissions remain partial. See [PKWARE ZIP APPNOTE §§4.3.7, 4.3.12, 4.3.16](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT).
- ZIP path collision count is an ASCII case-fold/separator normalization approximation, not full filesystem or Unicode equivalence. Declared large expansion entries use 16 MiB minimum uncompressed and >=100:1 ratio (including zero compressed); this is an observed declaration, not proof of a decompression bomb.
- Valid UTF-16 LE/BE BOM text is recognized without mistaking unpaired surrogates/odd-length complete files for text. All new evidence is separate from exact-digest or external AV detections.
