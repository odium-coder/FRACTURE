# VirusTotal · optional historical reputation lookup

## Использование / Use

1. Obtain **your own** key in the VirusTotal account's API-key page: <https://www.virustotal.com/gui/my-apikey>. Do not send a key in chat, include it in source, or share it with others.
2. Inspect a file locally. On the Report page, choose **Запрос VT… / VT lookup…** (also available in Settings). This is separate from **Import VT…**, which still accepts an existing local JSON without a network request.
3. Review the exact SHA-256 and the data-sharing disclosure. Only for a personal, non-commercial query, enter the key in the masked field and click **Authorize lookup**. Cancel sends nothing. Keys are one-shot: re-enter your own key for a subsequent request. No key is saved, exported, or printed by FRACTURE.
4. The result is an **already existing historical VirusTotal report**, not a new antivirus scan, file upload, malware detonation or a safety certificate. A matching SHA-256 is required; unavailable, invalid, unauthorized, quota-exhausted and not-found results remain separate from detections. A 404 does not establish safety. No automatic retry, scheduled request or background lookup. The current file’s request state (not requested, pending, matched historical result, failed or interrupted) is shown in the report and included in TXT export; it does not preserve a key or server error text.

Отправляются **SHA-256 и ключ аутентификации**, а не содержимое, имя или путь файла. VirusTotal может связать запрос с учётной записью и IP. Не запрашивайте конфиденциальные или чувствительные хеши. Ключ не хранится на диске и используется только для одного подтверждённого запроса; не передавайте его разработчику. При отмене запроса предыдущий результат остаётся, при подтверждении новый запрос очищает старые внешние сведения; ошибка не подменяется фиктивным отчётом.

## Service policy

The public API is for non-commercial/personal and academic use, not commercial products, services or as a substitute for antivirus. A user must have their own applicable account permissions and follow VirusTotal's current terms. If you want commercial distribution/integration, obtain appropriate licensing directly from VirusTotal; this feature does not grant commercial rights. Public API documented default quotas are 4 requests/minute and 500 requests/day. Actual account-specific allowances may differ. No account registration, keys, quota or premium access are provided by FRACTURE. A process-local rolling limiter refuses further attempts before any network operation at four per minute or 500 per 24 hours. The server still controls account-wide quotas across app instances, restarts and devices. HTTP 429 quota errors and unexpected HTTP 204 empty responses are reported separately, without retry.

Official primary references:
- [Get file report](https://docs.virustotal.com/reference/file-info): read-only GET using a file hash as the identifier.
- [Authentication](https://docs.virustotal.com/reference/authentication): personal x-apikey header over HTTPS.
- [Public vs Premium API](https://docs.virustotal.com/reference/public-vs-premium-api) and [Getting started](https://docs.virustotal.com/reference/intro/getting-started): limitations and permitted use.
- [Consumption quotas](https://docs.virustotal.com/docs/consumption-quotas-handled): HTTP 429 for exhausted API v3 quota.

## Technical boundary

The implementation has one network entry point: a user-confirmed lookup of the already computed, validated 64-hex SHA-256. It constructs only:

    GET https://www.virustotal.com/api/v3/files/<64-hex SHA-256>

No upload endpoint, request body, rescan, downloaded sample, arbitrary URL/host, shell, automatic lookup or additional data sent by FRACTURE are implemented. The key is not in the URL. The built-in Windows WinHTTP client uses direct HTTPS, TLS 1.2/1.3, standard certificate-chain/hostname validation, redirects/cookies/automatic credentials disabled; inability to apply these options blocks the request. No custom proxy, certificate bypass or HTTP fallback. OS networking and certificate policies remain under Windows control. This narrow client may be unavailable on networks requiring a proxy.

The client sets 5-second DNS/connect/send/receive and response-header timeout options. It also checks a 25-second elapsed budget between synchronous WinHTTP operations; a blocking operating-system call and scheduling may add time (not an absolute real-world timing guarantee). The worker keeps the GUI responsive. Response headers are limited to 32 KiB; a successful 200 response is read up to 2 MiB and 512 body-read operations, exceeding either rejects it. HTTP errors are mapped to local messages without copying server error content. The same bounded, duplicate-aware JSON parser used for local import checks the report's SHA-256 and maintains recorded timestamp and source. Raw server response content is never exported. A response that echoes the key is rejected.

A masked native key input is cleared after submission/cancel; application-owned key/header buffers and bounded HTTP response buffers are cleared best-effort on drop. This is **not** a guarantee about the OS control's internal buffers, WinHTTP memory, pagefile, crash dumps, compromised OS or privileged software. The app does not intentionally persist a key, expose it as a CLI argument, add it to settings, report or history, or publish it. Do not use the integration on an untrusted host.

Relevant Microsoft documentation:
- [About WinHTTP](https://learn.microsoft.com/en-us/windows/win32/winhttp/about-winhttp)
- [WinHttpSetOption](https://learn.microsoft.com/en-us/windows/win32/api/winhttp/nf-winhttp-winhttpsetoption)
- [WinHTTP option flags](https://learn.microsoft.com/en-us/windows/win32/winhttp/option-flags)
- [WinHttpSetTimeouts](https://learn.microsoft.com/en-us/windows/win32/api/winhttp/nf-winhttp-winhttpsettimeouts)

## QA scope

Portable unit tests use only mocked JSON, synthetic credentials, fixed-URL validation and HTTP status classification. No real API key or live VirusTotal request is used in development QA. Windows x64 cross-compilation checks the native client; actual TLS/HTTP responses, dialog interaction and account permissions require separate user-authorized testing on Windows. Nothing in this functionality creates a virtual machine or enables dynamic sample execution.
