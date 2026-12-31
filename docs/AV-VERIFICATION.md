# Antivirus evidence verification / Проверка антивирусных сведений

## What the application does

FRACTURE 0.6.2 invokes separately installed vendor command-line tools only
on request (including previously explicitly enabled automatic checking).
It validates candidate local executable paths, PE headers and offline Windows
publisher trust, stages a bounded byte-for-byte copy of the selected file,
checks the original report's size and SHA-256 against the copy, and waits for
process completion. It does not execute the inspected file. It requests
report-only scanning, not remediation. Existing platform/vendor real-time
protection and cloud policies remain independent of FRACTURE.

The code is not the same as a real-time protection event, sample-family name,
engine/database age, complete coverage, or a guarantee of safety. Antivirus
tools may skip inaccessible, encrypted, unsupported, or oversized content.
FRACTURE does not retain vendor stdout/stderr in this version. An absent
raw code is **not** code zero. Raw codes accompany interpreted statuses in
the single-file report, including the saved TXT, after the scan request
concludes. An actual exit code can coexist with a cleanup failure; cleanup
failure still takes precedence over claiming a completed scan. A worker
interruption may leave only partial statuses. No raw code is fabricated for
unavailable tools, unconfirmed trust, launch failure or timeout.
Batch static inspection does not run these engines or fabricate their results.

## Interpreting the four vendors' documented codes

| Engine and invocation | Raw exit | Conservative app interpretation |
| --- | ---: | --- |
| Microsoft Defender, custom `-ScanType 3 -DisableRemediation` | 0 | CLI returned zero in report-only mode; no safety guarantee. General Microsoft documentation permits zero for no malware *or* successfully handled malware. |
| | 2 | Possible detection, remediation-required state, or scanner failure; exact cause unknown from the code alone. |
| | other | Error / no confirmed result. |
| ClamAV, `clamscan --alert-exceeds-max=yes` | 0 | No alert reported within limits; not complete coverage. |
| | 1 | Alert **or scan limit**. A positive numeric return does not distinguish either. |
| | 2 / other | Error / no confirmed result. |
| ESET `ecls.exe /clean-mode=none /no-quarantine` | 0 | No threat reported in the requested scan; no safety guarantee. |
| | 1 | Detection and cleaning reported by the vendor's documented code. FRACTURE requested no cleaning; this exit alone can't prove the copy was unchanged. |
| | 50 | Detection reported. |
| | 10 or >100 | Some/all content unscanned; incomplete. |
| | 100 / other | Error / no confirmed result. |
| Dr.Web Security Space **v12 workstation console scanner** `dwscancl.exe` | 0 | No threat reported in scan scope. |
| | 1 | Detection reported. |
| | 255 | Aborted / incomplete. |
| | 10, 11, 12 / other | Error / no confirmed result. |

Negative signed process values (e.g. Windows exception status) are not
successful scans. Dr.Web enterprise agent and other products may have other
code semantics; this table covers only the workstation v12 console interface
the adapter targets. ESET code 1 is not the same as a report-only alert code
50, but remains detection evidence. ClamAV's legacy Rust enum name
`Detected` is presented as ambiguous instead of a confirmed malware match.

Microsoft's report-only custom scan does **not** write detection events to
Windows Security UI/event logs (it puts detections in command output), so
the absence of a Windows Security alert is not valid confirmation here.
Since this version does not store output, it does not claim to have identified
the exact reason for a Defender code 2. It also does not claim to have
identified a particular malware family from ESET or Dr.Web exit code alone.

Official primary references (vendor documentation, accessed for this release):
- [Microsoft Learn: MpCmdRun scan, return codes and DisableRemediation](https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus)
- [Cisco Talos: clamscan manual source, return codes and heuristic limits](https://github.com/Cisco-Talos/clamav/blob/main/docs/man/clamscan.1.in)
- [ClamAV: Scanning and options](https://docs.clamav.net/manual/Usage/Scanning.html)
- [ESET Endpoint Antivirus 13: command-line scanner](https://help.eset.com/eea/13/en-US/advanced_cmd.html)
- [ESET NOD32 Antivirus 19: command-line scanner](https://help.eset.com/eav/19/en-US/advanced_cmd.html)
- [Dr.Web Security Space 12: console scanner](https://cdn-download.drweb.com/pub/drweb/windows/workstation/12.0/documentation/html/ss/en/scanner_console.html)
- [Dr.Web Security Space 12: appendix A, parameters](https://cdn-download.drweb.com/pub/drweb/windows/workstation/12.0/documentation/html/ss/en/appendixa_commandparams_switches.html)

## Real ClamAV CLI test (Linux cloud, harmless generated fixtures)

A genuine Debian ClamAV **1.4.6** executable was extracted without installation
from APT packages authenticated through the official signed Debian trixie
repository. Its supporting libraries were extracted to the same private
temporary tree. No privileges, daemon, antivirus settings changes, malicious
samples, MZ executables, third-party signature downloads, or user computer were
involved. The test used only a locally created hash signature database
(`FRACTURE.QA.Harmless-Test` matching one ordinary text file) so this
is not a malware detection accuracy benchmark.

Package provenance (SHA-256):
- `clamav_1.4.6+dfsg-1~deb13u1_amd64.deb`: `cd23850f8893d881f540cc7cb741699fcd73338e5f7b9730c0fd587b63b428a8`
- `libclamav12_1.4.6+dfsg-1~deb13u1_amd64.deb`: `0f3cccaf5d425f1e2ffc19469889d02e1a8fa0c79404d6bc7c5b9d4f78e98685`
- `libmspack0t64_0.11-1.1+b1_amd64.deb`: `b6039006e2758fa91a0e02ea1cbeded53ae0a5955298e1b0dddbe5a91784b510`

The direct command used app-equivalent `--no-summary --max-filesize=256M
--max-scansize=256M --max-recursion=12 --max-files=10000
--alert-exceeds-max=yes -- <single path>`, with the explicit local test DB.
For the limit test only, the maximum file size was reduced to 1K to avoid
generating a 256 MiB fixture. For the database error test only, the DB path
was nonexistent.

Observed real process responses (fixture bytes checked before and after):

| Case | Raw exit | Actual vendor output (path shortened) | Input unchanged |
| --- | ---: | --- | --- |
| Ordinary text, no signature match | 0 | `benign.txt: OK` | yes |
| Intentional harmless hash signature match | 1 | `match.txt: FRACTURE.QA.Harmless-Test.UNOFFICIAL FOUND` | yes |
| Benign text beyond configured size | 1 | `limit.txt: Heuristics.Limits.Exceeded.MaxFileSize FOUND` | yes |
| Missing signature database | 2 | `ERROR: Can't get file status` | yes |

The engine's return **1 for both a known harmless signature match and a
size-limit heuristic** confirms that interpreting all ClamAV code 1 events
as malware is incorrect.

This test was conducted directly on Linux; it does not validate the Windows
FRACTURE launcher, Windows Authenticode trust, the other three vendors,
production signature freshness, or dynamic execution. Windows native
Defender/ESET/Dr.Web responses remain unverified in this environment.
