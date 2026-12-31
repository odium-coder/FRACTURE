# FRACTURE · Optional ClamAV connection / Подключение ClamAV

**FRACTURE Setup is completely offline; ClamAV is optional.** FRACTURE does not
redistribute or automatically install ClamAV, its signature databases, ESET,
Dr.Web or Microsoft Defender. The application's bundled original signature
checks are distinct from external antivirus products. A detected CLI is not
proof of an active, licensed, up-to-date or correctly configured external engine.

**Установка FRACTURE полностью офлайн.** Чтобы подключить внешний ClamAV,
скачай официальную версию отдельно и установи её вручную. Это не подмена
встроенных проверок FRACTURE и не обещание, что внешний антивирус уже готов.
Другие продукты устанавливаются только из официальных источников и согласно
их лицензии. Не отключай защиту Windows и не обходи SmartScreen.

## 1 · Obtain and verify / Скачай и проверь

Official page: https://www.clamav.net/downloads

FRACTURE v0.6.2 pins the official **ClamAV 1.5.5 Windows x64 MSI** release for
this optional guide. Security releases supersede this pin; consult the official
downloads/release page for later updates. Do not use an untrusted mirror.

- MSI: https://github.com/Cisco-Talos/clamav/releases/download/clamav-1.5.5/clamav-1.5.5.win.x64.msi
- Detached signature: https://github.com/Cisco-Talos/clamav/releases/download/clamav-1.5.5/clamav-1.5.5.win.x64.msi.sig
- Official release assets: https://github.com/Cisco-Talos/clamav/releases/expanded_assets/clamav-1.5.5
- MSI size: 224510215 bytes; SHA-256: `58876d43d212bef67c104c8d1a1caf59834e03bc3571a7bb418a27d196726d79`
- Signature size: 801 bytes; SHA-256: `3ade6c5a86008b263e1dc28eb9cb1dca64f4f73fa6fafdb24811f65de2181413`

Optional helper, from the FRACTURE installation directory (or portable support
folder), in an ordinary non-elevated PowerShell:
```powershell
.\ClamAV-Download.ps1 -GuideOnly -Language ru
.\ClamAV-Download.ps1 -Download -Language ru
```
The first invocation (also available without any parameters) only displays guidance, in Russian or English. The default language follows Windows UI language; use -Language ru or -Language en to choose explicitly. Windows PowerShell 5.1 or newer is required. The second requests explicit
DOWNLOAD confirmation, contacts official HTTPS GitHub asset hosts, verifies the tiny detached signature asset before downloading the MSI, writes to
a fresh user-local Temp folder with protected ACL, bounds size, reports real bytes downloaded, matches pinned hashes, preserves
Internet zone marking, and stops. It never starts the MSI or antivirus. If
PowerShell policy blocks the helper, use the official browser links above;
do not bypass the policy. Downloading requires network access and approximately 215 MiB of transfer, with at least 250 MiB free space (plus installation/database space). On failure, do not run partial files. The helper refuses an untrusted download-folder owner, unsuitable directory permissions and insufficient disk space. Use the browser path instead if necessary.

Альтернатива: скачай MSI и его подпись в браузере по официальным ссылкам.
Проверь SHA-256 без запуска:
```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath '.\clamav-1.5.5.win.x64.msi'
```
Сравни хеш с указанным выше. Если не совпал, не запускай файл.
Once both files have been downloaded manually, the optional helper can also
check their exact sizes and pinned hashes offline, without network or execution:
```powershell
.\ClamAV-Download.ps1 -VerifyFolder 'C:\Users\YourName\Downloads'
```
Укажи реальную папку, где лежат оба файла. Имена MSI и .sig должны быть
оригинальными. Это проверка контрольных сумм, а не Authenticode; для
независимой проверки подписи используй GPG, как описано ниже.

Preparation evidence: FRACTURE's release preparation downloaded the exact MSI
and signature, matched both pinned hashes and sizes, and verified the detached
signature with GnuPG against the public key linked in the upstream installation
manual. GnuPG returned GOODSIG and VALIDSIG, exit 0; key fingerprint:
`5BADCA2665EF59DCF8A23D8B707F0DB480836771`. Upstream key:
https://docs.clamav.net/manual/Installing.html and
https://raw.githubusercontent.com/Cisco-Talos/clamav-documentation/main/src/manual/cisco-talos.gpg
The key was obtained through upstream HTTPS documentation; independent web-of-trust
certification and Windows Authenticode/SmartScreen trust were **not** established.
For independent verification use trusted GnuPG and verify the key fingerprint from
upstream documentation before importing the public key and checking both files:
```text
gpg --verify clamav-1.5.5.win.x64.msi.sig clamav-1.5.5.win.x64.msi
```
This is not permission to override Windows security warnings.

## 2 · Manual installation / Ручная установка

If the verified MSI is accepted by Windows and you agree to the vendor's license,
open it manually via normal Windows UI; select the default protected
`%ProgramFiles%\ClamAV` directory. This is a separate product with its own
installation requirements; FRACTURE does not launch it or accept prompts on
your behalf. No clamd service or scheduled task is needed to use clamscan.
Do not weaken folder ACLs, change Defender configuration, or disable protection.

Если Windows покажет предупреждение или не разрешит установку, остановись.
FRACTURE не запускает MSI, не запрашивает администраторские права и не меняет
параметры защиты.

## 3 · Initial signatures / Первичная загрузка баз

Official instructions:
https://docs.clamav.net/manual/Usage/Configuration.html
https://docs.clamav.net/manual/Usage/SignatureManagement.html

ClamAV requires signature databases. Follow the official configuration guidance:
in the installed ClamAV directory, if `freshclam.conf` is absent, copy
`conf_examples\freshclam.conf.sample` as `freshclam.conf`; **do not overwrite an
existing configuration**. Open it manually and remove the standalone `Example`
line. Confirm the official mirror configuration and database directory
(default `%ProgramFiles%\ClamAV\database`, unless the upstream installation
uses another registered location). With your separate consent to network access,
run the official FreshClam updater once from the installed directory:
```powershell
Set-Location "$env:ProgramFiles\ClamAV"
.\freshclam.exe --config-file=".\freshclam.conf"
```
Use normal vendor-required permissions; if access is denied, follow upstream
guidance, never weaken access controls. FreshClam downloads and verifies
the signed databases. Wait for successful completion, then reopen FRACTURE.
It is possible for the vendor CDN or database update to fail; no readiness claim
is made until configuration, database and scanner have been independently tested.
Do not use scripted curl/wget downloads of CVD files or bypass rate limits.
https://docs.clamav.net/faq/faq-freshclam.html

После успешного обновления базы открой FRACTURE. Если FreshClam сообщил об
ошибке, внешний движок ещё не готов. Наличие clamscan.exe само по себе ничего
не говорит о состоянии базы. Этот шаг необязательный.

## Third-party notice / Лицензии сторонних продуктов

ClamAV is a separate open-source antivirus toolkit, distributed under GPLv2;
the official source distribution, license and dependencies are available from
https://www.clamav.net/downloads and https://github.com/Cisco-Talos/clamav.
FRACTURE's helper and guide do not contain or redistribute the ClamAV binaries,
libraries, signature databases or proprietary antivirus products. No direct
database mirroring occurs. Consult upstream license and documentation; product
names are used for identification only.

The upstream MSI and detached signature were verified during preparation of the pinned release, as described above,
without executing either. The optional helper's Windows behavior, actual MSI
installation, FreshClam update and scanning success require separate live QA;
this guide does not establish those results.
