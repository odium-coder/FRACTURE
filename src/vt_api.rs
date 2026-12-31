//! Optional, explicitly requested VirusTotal historical lookup by SHA-256.
//! No upload, no rescan, no file path, no background requests and no persisted key.
//! The API key has no Debug/Display/Serialize implementation.
use crate::locale::Lang;
#[cfg(any(windows, test))]
use crate::reputation::{self, Reputation, Source};

#[cfg(windows)]
const HOST: &str = "www.virustotal.com";
const MAX_KEY: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookupError {
    InvalidHash,
    InvalidKey,
    Unavailable,
    Network,
    TimedOut,
    Unauthorized,
    NotFound,
    Quota,
    LocalRateLimited,
    EmptyResponse,
    RedirectBlocked,
    Http(u32),
    ResponseLimit,
    InvalidResponse,
}

impl LookupError {
    pub fn message(self, l: Lang) -> String {
        let t = |ru, en| l.t(ru, en);
        match self {
            Self::InvalidHash => t("Не удалось подтвердить SHA-256.", "SHA-256 could not be validated.").into(),
            Self::InvalidKey => t("Проверьте личный ключ VirusTotal.", "Check your personal VirusTotal key.").into(),
            Self::Unavailable => t("Безопасный сетевой клиент недоступен. Запрос не выполнен.", "The secure network client is unavailable. No lookup was completed.").into(),
            Self::Network => t("Не удалось выполнить HTTPS-запрос. Проверьте соединение; проверка сертификата не отключается.", "The HTTPS lookup failed. Check connectivity; certificate validation is not disabled.").into(),
            Self::TimedOut => t("Истёк бюджет ожидания запроса. Повтор автоматически не выполняется.", "The lookup time budget expired. No automatic retry.").into(),
            Self::Unauthorized => t("VirusTotal отказал в доступе (401/403). Проверьте ключ и права.", "VirusTotal denied access (401/403). Check your key and permissions.").into(),
            Self::NotFound => t("Исторический отчёт для SHA-256 не найден (404). Это не подтверждает безопасность файла.", "No historical report found for SHA-256 (404). This does not establish file safety.").into(),
            Self::Quota => t("VirusTotal сообщил ограничение квоты (429). Повтор автоматически не выполняется.", "VirusTotal reported a quota limit (429). No automatic retry.").into(),
            Self::LocalRateLimited => t("Локальный предел FRACTURE достигнут: до 4 попыток в минуту и 500 за 24 часа в текущем процессе. Запрос не отправлен. Общая квота аккаунта учитывается VirusTotal.", "FRACTURE's local guard reached 4 attempts per minute or 500 per 24 hours in this process. No request was sent. VirusTotal enforces your account-wide quota.").into(),
            Self::EmptyResponse => t("VirusTotal вернул пустой ответ (204); исторические сведения отсутствуют.", "VirusTotal returned an empty response (204); no historical data was accepted.").into(),
            Self::RedirectBlocked => t("Перенаправление заблокировано. Запрос не перенесён на другой адрес.", "Redirect blocked. The lookup was not forwarded to another address.").into(),
            Self::Http(status) => format!("{} ({status}).", t("VirusTotal вернул ошибку HTTP", "VirusTotal returned an HTTP error")),
            Self::ResponseLimit => t("Ответ превысил предел размера или операций чтения. Исторические сведения не получены.", "Response exceeded the size or read-operation limit. No historical data was accepted.").into(),
            Self::InvalidResponse => t("Ответ не прошёл проверку формата, SHA-256 или независимости записей. Исторические сведения не приняты.", "Response failed format, SHA-256, or record-uniqueness validation. No historical data was accepted.").into(),
        }
    }
}

/// Borrow an ordinary native password-edit buffer; no key String is created.
/// Only a restricted visible ASCII alphabet is allowed in the header.
pub struct ApiKey {
    bytes: [u8; MAX_KEY],
    len: usize,
}
impl ApiKey {
    pub fn from_utf16(input: &[u16]) -> Result<Self, LookupError> {
        if !(16..=MAX_KEY).contains(&input.len())
            || !input
                .iter()
                .all(|&n| matches!(n, 45 | 48..=57 | 65..=90 | 95 | 97..=122))
        {
            return Err(LookupError::InvalidKey);
        }
        let mut bytes = [0u8; MAX_KEY];
        for (b, &n) in bytes.iter_mut().zip(input) {
            *b = n as u8;
        }
        Ok(Self {
            bytes,
            len: input.len(),
        })
    }
    #[cfg(any(windows, test))]
    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}
impl Drop for ApiKey {
    fn drop(&mut self) {
        // Best effort on buffers owned by this code. This is not an erasure
        // claim for Windows' native edit control, WinHTTP, swap or crash dumps.
        for b in &mut self.bytes {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        self.len = 0;
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(any(windows, test))]
fn fixed_path(hash: &str) -> Result<String, LookupError> {
    if !reputation::is_sha256(hash) {
        return Err(LookupError::InvalidHash);
    }
    Ok(format!("/api/v3/files/{}", hash.to_ascii_lowercase()))
}

#[cfg(any(windows, test))]
fn classify_status(status: u32) -> Result<(), LookupError> {
    match status {
        200 => Ok(()),
        429 => Err(LookupError::Quota),
        204 => Err(LookupError::EmptyResponse),
        401 | 403 => Err(LookupError::Unauthorized),
        404 => Err(LookupError::NotFound),
        300..=399 => Err(LookupError::RedirectBlocked),
        _ => Err(LookupError::Http(status)),
    }
}
#[cfg(any(windows, test))]
fn parse_response(body: &[u8], hash: &str, key: &ApiKey) -> Result<Reputation, LookupError> {
    if body.len() > reputation::MAX_JSON {
        return Err(LookupError::ResponseLimit);
    }
    // Never accidentally retain echoed authentication material in the report.
    if body.windows(key.len).any(|part| part == key.as_bytes()) {
        return Err(LookupError::InvalidResponse);
    }
    let rep = reputation::parse_report(body, hash, Source::VirusTotal)
        .map_err(|_| LookupError::InvalidResponse)?;
    let key_text = std::str::from_utf8(key.as_bytes()).map_err(|_| LookupError::InvalidKey)?;
    if rep.engines.iter().any(|e| {
        e.name.contains(key_text) || e.result.as_deref().is_some_and(|v| v.contains(key_text))
    }) {
        return Err(LookupError::InvalidResponse);
    }
    Ok(rep)
}

#[cfg(any(windows, test))]
#[derive(Default)]
struct RateWindow {
    sent: std::collections::VecDeque<std::time::Instant>,
}
#[cfg(any(windows, test))]
impl RateWindow {
    // The server still enforces account-wide quotas (including other devices,
    // app instances, or restarts). Count attempts conservatively in memory only.
    fn reserve(&mut self, now: std::time::Instant) -> bool {
        use std::time::Duration;
        if self.sent.back().is_some_and(|last| now < *last) {
            return false;
        }
        while self
            .sent
            .front()
            .is_some_and(|old| now.duration_since(*old) >= Duration::from_secs(86_400))
        {
            self.sent.pop_front();
        }
        if self.sent.len() >= 500
            || self
                .sent
                .iter()
                .rev()
                .take_while(|old| now.duration_since(**old) < Duration::from_secs(60))
                .count()
                >= 4
        {
            return false;
        }
        self.sent.push_back(now);
        true
    }
}
#[cfg(windows)]
static RATE_WINDOW: std::sync::LazyLock<std::sync::Mutex<RateWindow>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(RateWindow::default()));

/// The local client exposes no transport for any endpoint besides the read-only
/// file-report lookup. No caller-supplied host, URL, method, query or body.
#[cfg(windows)]
pub fn lookup(hash: &str, key: ApiKey) -> Result<Reputation, LookupError> {
    // Fail before any network operation. There is no waiting/retry queue.
    fixed_path(hash)?;
    let reserved = RATE_WINDOW
        .lock()
        .map_err(|_| LookupError::Unavailable)?
        .reserve(std::time::Instant::now());
    if !reserved {
        return Err(LookupError::LocalRateLimited);
    }
    windows::request(hash, &key)
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::{
        ffi::c_void,
        ptr::{null, null_mut},
        time::{Duration, Instant},
    };
    use windows_sys::Win32::{Foundation::GetLastError, Networking::WinHttp::*};

    const REQUEST_BUDGET: Duration = Duration::from_secs(25);
    const IO_TIMEOUT: i32 = 5_000;
    const MAX_BODY_READS: usize = 512;

    struct Handle(*mut c_void);
    impl Handle {
        fn new(raw: *mut c_void) -> Result<Self, LookupError> {
            if raw.is_null() {
                Err(net_error())
            } else {
                Ok(Self(raw))
            }
        }
        fn set(&self, option: u32, value: u32) -> Result<(), LookupError> {
            if unsafe { WinHttpSetOption(self.0, option, (&value as *const u32).cast(), 4) } == 0 {
                Err(LookupError::Unavailable)
            } else {
                Ok(())
            }
        }
    }
    impl Drop for Handle {
        fn drop(&mut self) {
            unsafe {
                WinHttpCloseHandle(self.0);
            }
        }
    }
    // The authenticated peer must not echo a key. Wipe buffers even if it
    // does; capacity is allocated up front so no old heap allocation is freed
    // halfway through receiving the bounded response.
    struct SensitiveBody(Vec<u8>);
    impl Drop for SensitiveBody {
        fn drop(&mut self) {
            for v in &mut self.0 {
                unsafe { std::ptr::write_volatile(v, 0) };
            }
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        }
    }
    struct SensitiveBlock([u8; 8192]);
    impl Drop for SensitiveBlock {
        fn drop(&mut self) {
            for v in &mut self.0 {
                unsafe { std::ptr::write_volatile(v, 0) };
            }
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        }
    }
    struct SecretHeader(Vec<u16>);
    impl Drop for SecretHeader {
        fn drop(&mut self) {
            for v in &mut self.0 {
                unsafe { std::ptr::write_volatile(v, 0) };
            }
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        }
    }
    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }
    fn net_error() -> LookupError {
        // ERROR_WINHTTP_TIMEOUT = 12002. Never display response text,
        // request headers, URLs supplied by peers, or account credentials.
        if unsafe { GetLastError() } == 12002 {
            LookupError::TimedOut
        } else {
            LookupError::Network
        }
    }
    fn time_left(deadline: Instant) -> Result<(), LookupError> {
        if Instant::now() < deadline {
            Ok(())
        } else {
            Err(LookupError::TimedOut)
        }
    }
    pub fn request(hash: &str, key: &ApiKey) -> Result<Reputation, LookupError> {
        let path = wide(&fixed_path(hash)?);
        let host = wide(HOST);
        let ua = wide("FRACTURE personal historical reputation lookup");
        let get = wide("GET");
        let accept = wide("application/json");
        let accepts = [accept.as_ptr(), null()];
        let deadline = Instant::now() + REQUEST_BUDGET;
        // Explicit direct HTTPS: no browser session, automatic proxy discovery
        // or arbitrary user-provided endpoint. A configured proxy is not used.
        let session = Handle::new(unsafe {
            WinHttpOpen(ua.as_ptr(), WINHTTP_ACCESS_TYPE_NO_PROXY, null(), null(), 0)
        })?;
        session.set(
            WINHTTP_OPTION_SECURE_PROTOCOLS,
            WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3,
        )?;
        // A single direct TCP connection attempt per address selection, and
        // explicitly disallow fallback to an older insecure TLS protocol.
        session.set(WINHTTP_OPTION_CONNECT_RETRIES, 1)?;
        session.set(WINHTTP_OPTION_TLS_PROTOCOL_INSECURE_FALLBACK, 0)?;
        if unsafe { WinHttpSetTimeouts(session.0, IO_TIMEOUT, IO_TIMEOUT, IO_TIMEOUT, IO_TIMEOUT) }
            == 0
        {
            return Err(LookupError::Unavailable);
        }
        time_left(deadline)?;
        let connect = Handle::new(unsafe { WinHttpConnect(session.0, host.as_ptr(), 443, 0) })?;
        let request = Handle::new(unsafe {
            WinHttpOpenRequest(
                connect.0,
                get.as_ptr(),
                path.as_ptr(),
                null(),
                null(),
                accepts.as_ptr(),
                WINHTTP_FLAG_SECURE,
            )
        })?;
        // All these security options must succeed before sending the key.
        request.set(
            WINHTTP_OPTION_DISABLE_FEATURE,
            WINHTTP_DISABLE_REDIRECTS
                | WINHTTP_DISABLE_COOKIES
                | WINHTTP_DISABLE_AUTHENTICATION
                | WINHTTP_DISABLE_KEEP_ALIVE,
        )?;
        request.set(
            WINHTTP_OPTION_REDIRECT_POLICY,
            WINHTTP_OPTION_REDIRECT_POLICY_NEVER,
        )?;
        request.set(
            WINHTTP_OPTION_AUTOLOGON_POLICY,
            WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH,
        )?;
        request.set(WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE, 32 * 1024)?;
        request.set(WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT, IO_TIMEOUT as u32)?;
        // Windows' normal server-chain/hostname/date checks are left intact.
        // No SECURITY_FLAG_IGNORE_* options and no certificate-validation retry.
        let mut headers = SecretHeader(Vec::with_capacity(MAX_KEY + 30));
        headers.0.extend("x-apikey: ".encode_utf16());
        headers
            .0
            .extend(key.as_bytes().iter().map(|b| u16::from(*b)));
        headers.0.extend("\r\n".encode_utf16());
        let header_len = headers.0.len() as u32;
        time_left(deadline)?;
        let sent = unsafe {
            WinHttpSendRequest(request.0, headers.0.as_ptr(), header_len, null(), 0, 0, 0)
        };
        // Clear our header buffer immediately; WinHTTP may keep its own copy.
        if sent == 0 {
            return Err(net_error());
        }
        drop(headers);
        time_left(deadline)?;
        if unsafe { WinHttpReceiveResponse(request.0, null_mut()) } == 0 {
            return Err(net_error());
        }
        time_left(deadline)?;
        let mut status = 0u32;
        let mut status_len = 4u32;
        if unsafe {
            WinHttpQueryHeaders(
                request.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                null(),
                (&mut status as *mut u32).cast(),
                &mut status_len,
                null_mut(),
            )
        } == 0
        {
            return Err(net_error());
        }
        if status_len != 4 {
            return Err(LookupError::InvalidResponse);
        }
        // 3xx, 4xx, quota and server errors: do not read arbitrary response bodies.
        classify_status(status)?;
        let mut body = SensitiveBody(Vec::with_capacity(reputation::MAX_JSON));
        let mut block = SensitiveBlock([0u8; 8192]);
        for _ in 0..MAX_BODY_READS {
            time_left(deadline)?;
            // Bound the next receive by the smaller of the normal per-call
            // timeout and remaining overall application budget.
            let remaining = deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(IO_TIMEOUT as u128) as u32;
            if remaining == 0 {
                return Err(LookupError::TimedOut);
            }
            request.set(WINHTTP_OPTION_RECEIVE_TIMEOUT, remaining)?;
            // Read one additional byte to reject a body exceeding the cap.
            let cap = (reputation::MAX_JSON.saturating_sub(body.0.len()) + 1).min(block.0.len());
            let mut count = 0u32;
            if unsafe {
                WinHttpReadData(
                    request.0,
                    block.0.as_mut_ptr().cast(),
                    cap as u32,
                    &mut count,
                )
            } == 0
            {
                return Err(net_error());
            }
            time_left(deadline)?;
            let n = count as usize;
            if n > cap || n > reputation::MAX_JSON.saturating_sub(body.0.len()) {
                return Err(LookupError::ResponseLimit);
            }
            if n == 0 {
                return parse_response(&body.0, hash, key);
            }
            body.0.extend_from_slice(&block.0[..n]);
        }
        Err(LookupError::ResponseLimit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture_key() -> ApiKey {
        ApiKey::from_utf16(
            &"FAKE_ONLY_KEY_1234567890"
                .encode_utf16()
                .collect::<Vec<_>>(),
        )
        .unwrap()
    }
    #[test]
    fn only_hash_path_and_no_header_injection() {
        assert_eq!(
            fixed_path(&"AB".repeat(32)).unwrap(),
            format!("/api/v3/files/{}", "ab".repeat(32))
        );
        for bad in [
            "x",
            "https://example.invalid/file",
            "../files",
            "a/b",
            "a\r\n",
        ] {
            assert_eq!(fixed_path(bad), Err(LookupError::InvalidHash));
        }
        for bad in [
            "",
            "fake\r\nInjected: test1234567890",
            "bad key 123456789000",
            "a=b?c123456789000",
            "ключ_0123456789012345678",
        ] {
            assert!(ApiKey::from_utf16(&bad.encode_utf16().collect::<Vec<_>>()).is_err());
        }
    }
    #[test]
    fn local_rate_window_is_bounded_and_has_no_queue() {
        use std::time::{Duration, Instant};
        let start = Instant::now();
        let mut rate = RateWindow::default();
        for i in 0..4 {
            assert!(rate.reserve(start + Duration::from_secs(i)));
        }
        assert!(!rate.reserve(start + Duration::from_secs(4)));
        assert!(!rate.reserve(start + Duration::from_secs(59)));
        assert!(rate.reserve(start + Duration::from_secs(60)));
        // Fill one rolling day with sparse attempts. Reject the 501st;
        // recover only after the oldest attempt actually leaves the window.
        let mut daily = RateWindow::default();
        for i in 0..500 {
            assert!(daily.reserve(start + Duration::from_secs(i * 120)));
        }
        assert!(!daily.reserve(start + Duration::from_secs(500 * 120)));
        assert!(daily.reserve(start + Duration::from_secs(86_400)));
        assert!(!daily.reserve(start + Duration::from_secs(1))); // rollback
        assert!(daily.sent.len() <= 500);
    }

    #[test]
    fn status_errors_distinct_and_never_evidence() {
        assert_eq!(classify_status(200), Ok(()));
        for s in [401, 403] {
            assert_eq!(classify_status(s), Err(LookupError::Unauthorized));
        }
        assert_eq!(classify_status(429), Err(LookupError::Quota));
        assert_eq!(classify_status(204), Err(LookupError::EmptyResponse));
        assert_eq!(classify_status(404), Err(LookupError::NotFound));
        for s in [301, 302, 307, 308] {
            assert_eq!(classify_status(s), Err(LookupError::RedirectBlocked));
        }
        assert_eq!(classify_status(500), Err(LookupError::Http(500)));
    }
    #[test]
    fn mocked_historical_response_bounded_hash_matched_and_key_not_retained() {
        let hash = "a".repeat(64);
        let key = fixture_key();
        let v = serde_json::json!({"data":{"type":"file","id":hash,"attributes":{"sha256":hash,
            "last_analysis_results":{"Demo":{"category":"undetected","engine_name":"Demo","result":null}}}}});
        let raw = serde_json::to_vec(&v).unwrap();
        let rep = parse_response(&raw, &hash, &key).unwrap();
        assert!(matches!(rep.source, Source::VirusTotal));
        assert_eq!(rep.sha256, hash);
        assert!(parse_response(&raw, &"b".repeat(64), &key).is_err());
        assert!(parse_response(b"{}", &hash, &key).is_err());
        assert_eq!(
            parse_response(&vec![0; reputation::MAX_JSON + 1], &hash, &key).err(),
            Some(LookupError::ResponseLimit)
        );
        let mut echo = v.clone();
        echo["data"]["attributes"]["last_analysis_results"]["Demo"]["result"] =
            serde_json::Value::String("FAKE_ONLY_KEY_1234567890".into());
        assert!(parse_response(&serde_json::to_vec(&echo).unwrap(), &hash, &key).is_err());
    }
}
