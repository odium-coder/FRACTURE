use crate::analysis::{
    EntryStatus, ExtensionStatus, FilenameObservation, ImportClass, Kind, KnownSampleId,
    OverlayMagic, PeNote, PeProblem, Report, TableState, ZipEntryKind, ZipLocalStatus, ZipStatus,
    known_sample_id,
};
use crate::reputation::{Category, Reputation, Source, TimestampStatus};
use std::fmt::Write;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Lang {
    Ru,
    #[default]
    En,
}
impl Lang {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "ru" => Some(Self::Ru),
            "en" => Some(Self::En),
            _ => None,
        }
    }
    pub fn code(self) -> &'static str {
        self.t("ru", "en")
    }
    pub fn t<'a>(self, ru: &'a str, en: &'a str) -> &'a str {
        match self {
            Self::Ru => ru,
            Self::En => en,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Defender {
    NotRun,
    Unavailable,
    TrustUnconfirmed,
    NoAlert,
    AlertOrFailure,
    Error,
    TimedOut,
    CleanupFailed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Clam {
    NotRun,
    Unavailable,
    TrustUnconfirmed,
    NoAlert,
    Detected,
    Error,
    TimedOut,
    CleanupFailed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Eset {
    NotRun,
    Unavailable,
    TrustUnconfirmed,
    NoAlert,
    Detected,
    Incomplete,
    Error,
    TimedOut,
    CleanupFailed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrWeb {
    NotRun,
    Unavailable,
    TrustUnconfirmed,
    NoAlert,
    Detected,
    Incomplete,
    Error,
    TimedOut,
    CleanupFailed,
}

fn entropy_label(value: u16) -> String {
    format!("{}.{:02}", value / 100, value % 100)
}
/// UTC conversion of a bounded Unix timestamp; no timezone libraries or locale
/// assumptions. Reject dates above 9999 rather than unbounded looping.
fn utc_timestamp(unix: u64) -> Option<String> {
    if unix > 253_402_300_799 {
        return None;
    }
    let days = unix / 86_400;
    let rem = unix % 86_400;
    let mut left = days;
    let mut year = 1970u32;
    let leap = |y: u32| y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    loop {
        let n = if leap(year) { 366 } else { 365 };
        if left < n {
            break;
        }
        left -= n;
        year += 1;
    }
    let months = [
        31,
        if leap(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut month = 1;
    for n in months {
        if left < n {
            break;
        }
        left -= n;
        month += 1;
    }
    Some(format!(
        "{year:04}-{month:02}-{:02} {:02}:{:02}:{:02} UTC",
        left + 1,
        rem / 3600,
        (rem / 60) % 60,
        rem % 60
    ))
}

/// Priority is evidence strength, not a made-up risk percentage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceLevel {
    KnownSample,
    LocalDetection,
    LocalAlert,
    HistoricalMalicious,
    HistoricalSuspicious,
    StaticIndicators,
    Incomplete,
    NoAlerts,
    Insufficient,
}
impl EvidenceLevel {
    pub fn headline(self, l: Lang) -> &'static str {
        match self {
            Self::KnownSample => l.t(
                "Высокая степень риска: точное совпадение SHA-256 с известным вредоносным образцом",
                "High risk: exact SHA-256 match to a known malicious sample",
            ),
            Self::LocalDetection => l.t(
                "Высокая степень риска: локальный антивирус сообщил об обнаружении",
                "High risk: local antivirus reported a detection",
            ),
            Self::LocalAlert => l.t(
                "Неопределённый результат: предупреждение или ошибка проверки",
                "Inconclusive result: scanner alert or failure",
            ),
            Self::HistoricalMalicious => l.t(
                "Исторические данные: внешние движки сообщили об обнаружениях",
                "Historical evidence: external engines reported detections",
            ),
            Self::HistoricalSuspicious => l.t(
                "Исторические данные: подозрительные результаты",
                "Historical evidence: suspicious results",
            ),
            Self::StaticIndicators => l.t(
                "Статические наблюдения: вредоносность не подтверждена",
                "Static observations: maliciousness not established",
            ),
            Self::Incomplete => l.t(
                "Проверка не завершена: результат не подтверждён",
                "Incomplete scan: result unconfirmed",
            ),
            Self::NoAlerts => l.t(
                "В доступных кодах и отчётах обнаружения явно не указаны",
                "No explicit detections reported in available return codes and reports",
            ),
            Self::Insufficient => l.t(
                "Недостаточно данных для вывода о безопасности",
                "Insufficient evidence for a safety assessment",
            ),
        }
    }
}
fn matching_reputation<'a>(r: &Report, rep: Option<&'a Reputation>) -> Option<&'a Reputation> {
    rep.filter(|p| {
        crate::reputation::is_sha256(&r.sha256) && p.sha256.eq_ignore_ascii_case(&r.sha256)
    })
}
fn has_structural_findings(r: &Report) -> bool {
    r.extension_status == ExtensionStatus::Mismatch
        || r.filename_observations.iter().any(|n| {
            matches!(
                n,
                FilenameObservation::DoubleExtension | FilenameObservation::HiddenFormatting
            )
        })
        || r.pe_problem
            .is_some_and(|p| p != PeProblem::HeaderOutsidePrefix)
        || r.pe.as_ref().is_some_and(|p| {
            !p.notes.is_empty()
                || p.certificate_state == TableState::Malformed
                || p.import_state == TableState::Malformed
                || p.import_functions.status == TableState::Malformed
        })
        || r.text_inspection.as_ref().is_some_and(|x| {
            (x.script_vocabulary_checked
                && (!x.indicators.is_empty() || !x.combinations.is_empty()))
                || matches!((x.extension_family,x.declaration_family),(Some(a),Some(b)) if a!=b)
        })
        || r.shell_link.as_ref().is_some_and(|x| {
            matches!(
                x.status,
                crate::analysis::ShellLinkStatus::Malformed
                    | crate::analysis::ShellLinkStatus::NotRecognized
            ) || x.reserved_nonzero
        })
        || r.zip_inventory.as_ref().is_some_and(|z| {
            z.unsafe_paths > 0
                || z.links_or_special > 0
                || z.executable_suffixes > 0
                || z.encrypted_entries > 0
                || z.path_collisions > 0
                || z.large_expansion_entries > 0
                || z.local_headers.mismatched_entries > 0
                || z.local_headers.overlapping_ranges > 0
                || z.status == ZipStatus::Malformed
                || z.local_headers.status == ZipLocalStatus::Inconsistent
        })
}
/// Parsing limits are coverage gaps, not structural anomalies or malware evidence.
/// Keep them visible even when a higher-priority AV result determines the assessment.
fn pe_metadata_limit_findings(l: Lang, r: &Report) -> String {
    if r.pe_problem == Some(PeProblem::HeaderOutsidePrefix) {
        return format!("{}\n",l.t(
            "Заголовок PE находится за пределами проверенного префикса; сведения о секциях и коде недоступны. Это ограничение анализа, а не обнаружение вредоносности.",
            "The PE header lies outside the inspected prefix; section and code metadata are unavailable. This is a coverage limitation, not a malware detection."
        ));
    }
    let Some(pe) = &r.pe else {
        return String::new();
    };
    let t = |ru, en| l.t(ru, en);
    let mut gaps = Vec::new();
    for (label, state) in [
        (
            t("таблица сертификата", "certificate table"),
            pe.certificate_state,
        ),
        (t("импорт библиотек", "library imports"), pe.import_state),
        (
            t("импорт функций", "function imports"),
            pe.import_functions.status,
        ),
    ] {
        let reason = match state {
            TableState::OutsidePrefix => t("вне проверенного диапазона", "outside inspected range"),
            TableState::LimitReached => t("достигнут предел разбора", "parsing limit reached"),
            TableState::ReadError => t("ошибка чтения", "read error"),
            _ => continue,
        };
        gaps.push(format!("{label} — {reason}"));
    }
    if gaps.is_empty() {
        return String::new();
    }
    format!(
        "{}: {}. {}\n",
        t("Неполные метаданные PE", "Incomplete PE metadata"),
        gaps.join("; "),
        t(
            "Это ограничение глубины анализа, а не обнаружение вредоносности.",
            "This is an analysis coverage limitation, not a malware detection."
        )
    )
}
pub fn assessment_level(
    r: &Report,
    rep: Option<&Reputation>,
    d: Defender,
    c: Clam,
    e: Eset,
    w: DrWeb,
) -> EvidenceLevel {
    let rep = matching_reputation(r, rep);
    if known_sample_id(&r.sha256).is_some() {
        EvidenceLevel::KnownSample
    } else if e == Eset::Detected || w == DrWeb::Detected {
        EvidenceLevel::LocalDetection
    } else if rep.is_some_and(|p| {
        matches!(p.source, Source::VirusTotal)
            && p.engines.iter().any(|e| e.category == Category::Malicious)
    }) {
        // A retrieved historical positive is stronger than a return code that
        // can mean failure. Imported JSON remains unverified and distinct.
        EvidenceLevel::HistoricalMalicious
    } else if d == Defender::AlertOrFailure || c == Clam::Detected {
        EvidenceLevel::LocalAlert
    } else if rep.is_some_and(|p| p.engines.iter().any(|e| e.category == Category::Malicious)) {
        EvidenceLevel::HistoricalMalicious
    } else if rep.is_some_and(|p| p.engines.iter().any(|e| e.category == Category::Suspicious)) {
        EvidenceLevel::HistoricalSuspicious
    } else if crate::signatures::catalog().is_err()
        || matches!(
            d,
            Defender::Error
                | Defender::TimedOut
                | Defender::CleanupFailed
                | Defender::TrustUnconfirmed
        )
        || matches!(
            c,
            Clam::Error | Clam::TimedOut | Clam::CleanupFailed | Clam::TrustUnconfirmed
        )
        || matches!(
            e,
            Eset::Incomplete
                | Eset::Error
                | Eset::TimedOut
                | Eset::CleanupFailed
                | Eset::TrustUnconfirmed
        )
        || matches!(
            w,
            DrWeb::Incomplete
                | DrWeb::Error
                | DrWeb::TimedOut
                | DrWeb::CleanupFailed
                | DrWeb::TrustUnconfirmed
        )
    {
        EvidenceLevel::Incomplete
    } else if !r.indicators.is_empty() || has_structural_findings(r) {
        EvidenceLevel::StaticIndicators
    } else if matches!(d, Defender::NoAlert)
        || matches!(c, Clam::NoAlert)
        || matches!(e, Eset::NoAlert)
        || matches!(w, DrWeb::NoAlert)
        || rep.is_some_and(|p| {
            // An unauthenticated imported negative must not establish even
            // the favorable no-alert headline.
            matches!(p.source, Source::VirusTotal)
                && p.engines
                    .iter()
                    .any(|e| matches!(e.category, Category::Undetected | Category::Harmless))
        })
    {
        EvidenceLevel::NoAlerts
    } else {
        EvidenceLevel::Insufficient
    }
}
#[derive(Clone, Copy)]
enum Outcome {
    Detection,
    Ambiguous,
    NoAlert,
    Failed,
    Unavailable,
    NotRequested,
    Untrusted,
    Cleanup,
}
#[derive(Default, Debug, PartialEq, Eq)]
struct EngineTally {
    detected: u8,
    ambiguous: u8,
    no_alert: u8,
    failed: u8,
    unavailable: u8,
    not_requested: u8,
    trust_unconfirmed: u8,
    cleanup_failed: u8,
}
fn local_tally(d: Defender, c: Clam, e: Eset, w: DrWeb) -> EngineTally {
    use Outcome as O;
    let results = [
        match d {
            Defender::NotRun => O::NotRequested,
            Defender::Unavailable => O::Unavailable,
            Defender::TrustUnconfirmed => O::Untrusted,
            Defender::NoAlert => O::NoAlert,
            Defender::AlertOrFailure => O::Ambiguous,
            Defender::Error | Defender::TimedOut => O::Failed,
            Defender::CleanupFailed => O::Cleanup,
        },
        match c {
            Clam::NotRun => O::NotRequested,
            Clam::Unavailable => O::Unavailable,
            Clam::TrustUnconfirmed => O::Untrusted,
            Clam::NoAlert => O::NoAlert,
            Clam::Detected => O::Ambiguous,
            Clam::Error | Clam::TimedOut => O::Failed,
            Clam::CleanupFailed => O::Cleanup,
        },
        match e {
            Eset::NotRun => O::NotRequested,
            Eset::Unavailable => O::Unavailable,
            Eset::TrustUnconfirmed => O::Untrusted,
            Eset::NoAlert => O::NoAlert,
            Eset::Detected => O::Detection,
            Eset::Incomplete | Eset::Error | Eset::TimedOut => O::Failed,
            Eset::CleanupFailed => O::Cleanup,
        },
        match w {
            DrWeb::NotRun => O::NotRequested,
            DrWeb::Unavailable => O::Unavailable,
            DrWeb::TrustUnconfirmed => O::Untrusted,
            DrWeb::NoAlert => O::NoAlert,
            DrWeb::Detected => O::Detection,
            DrWeb::Incomplete | DrWeb::Error | DrWeb::TimedOut => O::Failed,
            DrWeb::CleanupFailed => O::Cleanup,
        },
    ];
    let mut v = EngineTally::default();
    for result in results {
        match result {
            O::Detection => v.detected += 1,
            O::Ambiguous => v.ambiguous += 1,
            O::NoAlert => v.no_alert += 1,
            O::Failed => v.failed += 1,
            O::Unavailable => v.unavailable += 1,
            O::NotRequested => v.not_requested += 1,
            O::Untrusted => v.trust_unconfirmed += 1,
            O::Cleanup => v.cleanup_failed += 1,
        }
    }
    v
}
fn engine_coverage(l: Lang, d: Defender, c: Clam, e: Eset, w: DrWeb) -> String {
    let t = |ru, en| l.t(ru, en);
    let v = local_tally(d, c, e, w);
    if v.not_requested == 4 {
        return format!(
            "{}\n",
            t(
                "Локальные антивирусы: отдельная проверка не запрошена (4 движка).",
                "Local antivirus: separate scan not requested (4 engines)."
            )
        );
    }
    let mut s = format!(
        "{}: {} · {}: {} · {}: {}. {}: {} · {}: {} · {}: {}.\n",
        t("Обнаружения движков", "Engine-reported detections"),
        v.detected,
        t("неоднозначные коды", "ambiguous results"),
        v.ambiguous,
        t(
            "коды без явного обнаружения",
            "codes without explicit detection"
        ),
        v.no_alert,
        t("незавершённые / ошибки", "incomplete / errors"),
        v.failed,
        t("недоступны", "unavailable"),
        v.unavailable,
        t("не запрошены", "not requested"),
        v.not_requested
    );
    if v.trust_unconfirmed > 0 {
        let _ = writeln!(
            s,
            "{}: {}.",
            t(
                "Не подтверждён издатель, запуска не было",
                "Publisher trust unconfirmed, not launched"
            ),
            v.trust_unconfirmed
        );
    }
    if v.cleanup_failed > 0 {
        let _ = writeln!(
            s,
            "{}: {}.",
            t(
                "Ошибки очистки, результат не подтверждён",
                "Cleanup failures, result unconfirmed"
            ),
            v.cleanup_failed
        );
    }
    let _ = writeln!(
        s,
        "{}",
        t(
            "FRACTURE учитывает коды завершения CLI; текстовый вывод сканеров не сохраняется. Запрошен режим без устранения угроз, но полнота проверки и действия движка только по коду не подтверждаются.",
            "FRACTURE uses CLI exit codes; scanner text output is not retained. A report-only scan is requested, but completeness and engine actions cannot be confirmed from the code alone."
        )
    );
    let _ = writeln!(
        s,
        "{}",
        t(
            "Перед запуском CLI требуется автономная проверка Authenticode и точное совпадение организации издателя с ожидаемой. Актуальный отзыв сертификата не проверяется; это не подтверждение безопасности исследуемого файла.",
            "CLI launch requires offline Authenticode verification and an exact expected signer organization match. Current certificate revocation is not checked; this does not authenticate the analyzed file."
        )
    );
    s
}
fn coverage_section(l: Lang, r: &Report) -> String {
    let t = |ru, en| l.t(ru, en);
    let mut s = format!(
        "\n{}\n{}: {}.\n{}: {} {}. {}: {} / {} {}.\n",
        t("ОБЪЁМ ПРОВЕРКИ", "INSPECTION COVERAGE"),
        t("Формат по содержимому", "Content-identified format"),
        match r.kind {
            Kind::Pe => "Windows PE",
            Kind::Mz => t("MZ; PE не подтверждён", "MZ; PE unconfirmed"),
            Kind::Zip => t("ZIP / контейнер на базе ZIP", "ZIP / ZIP-based container"),
            Kind::Pdf => "PDF",
            Kind::Elf => "ELF",
            Kind::Png => "PNG",
            Kind::Jpeg => "JPEG",
            Kind::Ole => t("OLE / MSI", "OLE / MSI"),
            Kind::ShellLink => t("Ярлык Windows (Shell Link)", "Windows Shell Link"),
            Kind::Text => t("Текст", "Text"),
            Kind::Unknown => t("неизвестно", "unknown"),
        },
        t(
            "SHA-256, распределение байтов и ограниченные строки",
            "SHA-256, byte distribution and limited strings"
        ),
        r.size,
        t("байт", "bytes"),
        t("Префикс для структуры", "Structural prefix"),
        r.inspected_prefix_bytes,
        r.size,
        t("байт", "bytes")
    );
    if let Some(pe) = &r.pe {
        let _ = writeln!(
            s,
            "{}: {} {} · {} {}.",
            t(
                "Дополнительные чтения метаданных PE",
                "Additional PE metadata reads"
            ),
            pe.additional_metadata_bytes,
            t("байт", "bytes"),
            pe.additional_metadata_reads,
            t("операций", "operations")
        );
    }
    let _ = writeln!(
        s,
        "{}",
        t(
            "Статический анализ не проверяет все функции программы и не наблюдает выполнение.",
            "Static inspection does not examine every program function or observe execution."
        )
    );
    s
}
fn recommendations(
    l: Lang,
    r: &Report,
    level: EvidenceLevel,
    rep: Option<&Reputation>,
    d: Defender,
    c: Clam,
    e: Eset,
    w: DrWeb,
) -> String {
    let t = |ru, en| l.t(ru, en);
    let mut s = format!("\n{}\n", t("РЕКОМЕНДАЦИИ", "RECOMMENDATIONS"));
    let action = match level {
        EvidenceLevel::KnownSample => t(
            "Ограничить запуск. Дополнительная временная копия не требуется. При необходимости использовать карантин действующего антивируса; не создавать исключений.",
            "Restrict execution. No additional temporary copy is required. Use installed-antivirus quarantine if appropriate; do not add exclusions.",
        ),
        EvidenceLevel::LocalDetection => t(
            "Запуск не рекомендуется. Для уточнения названия угрозы обратиться к доверенному антивирусу и его диагностике, если она доступна; вывод CLI FRACTURE не сохраняет. Повторное сканирование не требуется для первичных мер предосторожности.",
            "Execution is not recommended. Consult the trusted antivirus and its diagnostics if available for the threat name; FRACTURE does not retain CLI output. A repeat scan is not required for initial precautions.",
        ),
        EvidenceLevel::LocalAlert => t(
            "Запуск отложить: код Defender или ClamAV может означать обнаружение, сбой либо лимит. Текстовый вывод не сохранён; при необходимости уточнить результат через отдельную диагностику доверенного антивируса. Сохранять защиту активной без исключений.",
            "Defer execution: the Defender or ClamAV code can indicate a detection, failure or limit. Text output was not retained; use separate trusted-antivirus diagnostics if clarification is needed. Keep protection active without exclusions.",
        ),
        EvidenceLevel::HistoricalMalicious | EvidenceLevel::HistoricalSuspicious => t(
            "Запуск отложить. Проверить происхождение и дату внешней записи; при необходимости обратиться к доверенному антивирусу. Исторические метки не подтверждают текущую активность файла.",
            "Defer execution. Verify the source and date of the external record; consult a trusted antivirus if necessary. Historical labels do not establish current file activity.",
        ),
        EvidenceLevel::Incomplete => t(
            "Результат не подтверждён. Проверить доступность движка и причину сбоя; повторная проверка имеет смысл только после устранения причины. Запуск неизвестного файла отложить.",
            "The result is unconfirmed. Check engine availability and the cause of failure; repeat only after resolving it. Defer execution of unknown files.",
        ),
        EvidenceLevel::StaticIndicators => t(
            "Проверить происхождение файла, заявленного издателя и опубликованный контрольный хеш. При необходимости выполнить отдельную проверку доверенным антивирусом. Наблюдения сами по себе не доказывают вредоносность.",
            "Verify the file's origin, claimed publisher and published checksum. Request a separate trusted antivirus scan if needed. Observations alone do not establish maliciousness.",
        ),
        EvidenceLevel::NoAlerts => t(
            "Доступный результат без срабатываний не является разрешением на запуск. Для неизвестного файла рекомендуется проверить происхождение, издателя и контрольный хеш.",
            "Available no-alert results are not permission to execute a file. Verify the origin, publisher and published checksum of unknown files.",
        ),
        EvidenceLevel::Insufficient => t(
            "Проверить происхождение и издателя файла. Если остаются сомнения, выполнить отдельную проверку установленным антивирусом. Статического анализа недостаточно для разрешения запуска.",
            "Verify the file's origin and publisher. If concerns remain, request a separate scan using installed antivirus. Static inspection is insufficient to authorize execution.",
        ),
    };
    let _ = writeln!(s, "{action}");
    if rep.is_some_and(|p| matches!(p.source, Source::Imported)) {
        let _ = writeln!(
            s,
            "{}",
            t(
                "Импортированный JSON не удостоверен; его положительные и отрицательные метки следует сверить с исходным сервисом.",
                "Imported JSON is unauthenticated; its positive and negative labels should be checked against the original service."
            )
        );
    }
    if r.extension_status == ExtensionStatus::Mismatch
        || r.filename_observations.iter().any(|n| {
            matches!(
                n,
                FilenameObservation::DoubleExtension | FilenameObservation::HiddenFormatting
            )
        })
    {
        let _ = writeln!(
            s,
            "{}",
            t(
                "Имя и содержимое требуют сверки: включить отображение расширений в Windows, проверить фактический тип и официальный источник, не открывать файл только по его внешнему имени.",
                "Verify the filename and content: show file extensions in Windows, confirm the actual type and official source, and do not open a file based solely on its displayed name."
            )
        );
    }
    if let Some(z) = &r.zip_inventory {
        if z.unsafe_paths > 0
            || z.links_or_special > 0
            || z.path_collisions > 0
            || z.local_headers.mismatched_entries > 0
            || z.local_headers.overlapping_ranges > 0
        {
            let _ = writeln!(
                s,
                "{}",
                t(
                    "Архив содержит потенциально небезопасные пути, специальные записи либо несогласованные метаданные. Извлечение и открытие вложений рекомендуется отложить до проверки доверенным инструментом или получения исправной копии из официального источника.",
                    "The archive has potentially unsafe paths, special entries or inconsistent metadata. Defer extraction and opening attachments until a trusted tool checks the archive or a verified copy is obtained from the official source."
                )
            );
        }
        if z.large_expansion_entries > 0 {
            let _ = writeln!(
                s,
                "{}",
                t(
                    "Есть записи с большим заявленным размером после распаковки. Избегать извлечения без проверки размеров и свободного места; это не подтверждает наличие ZIP-бомбы.",
                    "Some entries declare a large extracted size. Avoid extraction without checking sizes and available disk space; this does not establish a ZIP bomb."
                )
            );
        }
    }
    if let Some(x) = &r.text_inspection {
        use crate::analysis::ScriptFamily as F;
        let family = x.declaration_family.or(x.extension_family);
        if matches!(family, Some(F::InternetShortcut)) {
            let _ = writeln!(
                s,
                "{}",
                t(
                    "Интернет-ярлык может открывать внешние ресурсы. Не рекомендуется переходить по неизвестной ссылке; назначение следует подтвердить по доверенному источнику.",
                    "An internet shortcut may open external resources. Avoid unknown links and verify the intended destination through a trusted source."
                )
            );
        } else if matches!(family, Some(F::RegistryFile)) {
            let _ = writeln!(
                s,
                "{}",
                t(
                    "Файл конфигурации реестра может изменять настройки при импорте. Не рекомендуется импортировать неподтверждённый файл; требуется проверить источник.",
                    "A registry configuration file can change settings when imported. Avoid importing an unverified file; verify its source."
                )
            );
        } else if family.is_some() {
            let _ = writeln!(
                s,
                "{}",
                t(
                    "Файл может интерпретироваться как сценарий. Изучать его следует как текст, без запуска или импорта; при наличии сомнений проверить происхождение и назначение.",
                    "The file may be interpreted as a script. Review it as text without execution or import; if uncertain, verify its origin and intended purpose."
                )
            );
        }
    }
    if r.shell_link.is_some() {
        let _ = writeln!(
            s,
            "{}",
            t(
                "Ярлык может передавать управление другому объекту. Не рекомендуется открывать неизвестный ярлык; следует подтвердить назначение через доверенный источник. Целевой путь не определялся, целевой файл не исследовался.",
                "A shortcut may transfer control to another object. Avoid opening an unknown shortcut; verify its intended destination through a trusted source. FRACTURE did not resolve the destination or inspect the target file."
            )
        );
    }
    let tally = local_tally(d, c, e, w);
    if tally.cleanup_failed > 0 {
        let _ = writeln!(
            s,
            "{}",
            t(
                "ВНИМАНИЕ: временная копия может сохраняться после ошибки очистки. Открывать, переносить или запускать её не рекомендуется; следует обратиться к действующему антивирусу или администратору.",
                "CAUTION: a cleanup failure can leave a temporary file behind. Opening, moving or executing it is not recommended; consult the installed antivirus or an administrator."
            )
        );
    }
    if tally.trust_unconfirmed > 0 {
        let _ = writeln!(
            s,
            "{}",
            t(
                "Подлинность одного или нескольких CLI не подтверждена. Не обходить проверку издателя; восстановить утилиту из официального источника либо обратиться к администратору.",
                "Publisher trust for one or more CLIs is unconfirmed. Do not bypass publisher verification; obtain the utility from the official vendor or consult an administrator."
            )
        );
    }
    if matches!(
        level,
        EvidenceLevel::KnownSample
            | EvidenceLevel::LocalDetection
            | EvidenceLevel::HistoricalMalicious
    ) {
        let _ = writeln!(
            s,
            "{}",
            t(
                "Если файл уже запускался и есть основания подозревать компрометацию, рекомендуется изоляция устройства от сети, полная проверка доверенным антивирусом и обращение к специалисту. Если есть признаки компрометации учётных данных, сменить пароли и завершить сессии с чистого устройства. Наличие ущерба этим отчётом не установлено.",
                "If the file already ran and compromise is suspected, isolate the device from the network, perform a full trusted-antivirus scan and consult a specialist. If there are signs of credential compromise, change passwords and revoke sessions from a clean device. This report does not establish actual compromise."
            )
        );
    }
    if let Some(id) = known_sample_id(&r.sha256) {
        s.push_str(&known_sample_precautions(l, id));
    }
    let _ = writeln!(
        s,
        "{}",
        t(
            "FRACTURE не удаляет выбранный файл автоматически. Подлинность цифровой подписи исследуемого файла этим отчётом не удостоверяется.",
            "FRACTURE does not automatically delete the selected file. This report does not authenticate the analyzed file's digital signature."
        )
    );
    s
}

/// Actual raw return codes, independently of the normalized evidence status.
/// A missing code may mean the scanner never ran, timed out, or was interrupted.
/// Callers append this section only when a vendor scan was requested.
pub fn describe_raw_scanner_exits(l: Lang, codes: [Option<i32>; 4]) -> String {
    let t = |ru, en| l.t(ru, en);
    let mut s = format!("\n{}\n", t("КОДЫ ЗАВЕРШЕНИЯ CLI", "RAW SCANNER EXIT CODES"));
    for (name, code) in ["Microsoft Defender", "ClamAV", "ESET", "Dr.Web"]
        .iter()
        .zip(codes)
    {
        match code {
            Some(value) => {
                let _ = writeln!(s, "{name}: {value}");
            }
            None => {
                let _ = writeln!(
                    s,
                    "{name}: {}",
                    t("код не получен", "no exit code observed")
                );
            }
        }
    }
    let _ = writeln!(
        s,
        "{}",
        t(
            "Это фактические коды завершения процессов, если они получены. Отсутствие кода может означать недоступность, прерывание или отсутствие запуска; это не отрицательный результат. Текстовый вывод stdout/stderr сканеров не сохраняется. Один код не подтверждает полноту проверки, фактические действия движка или безопасность файла.",
            "These are actual process exit codes, when observed. A missing code may indicate an unavailable, interrupted or unlaunched scanner; it is not a clean verdict. Scanner stdout/stderr is not retained. An exit code does not establish full coverage, engine actions or file safety."
        )
    );
    s
}

/// Independent offline signature-catalog diagnostics. No lookup leaves the process.
pub fn describe_database(l: Lang) -> String {
    let t = |ru, en| l.t(ru, en);
    let mut s = format!(
        "{}\n",
        t("ЛОКАЛЬНАЯ БАЗА СИГНАТУР", "LOCAL SIGNATURE DATABASE")
    );
    match crate::signatures::catalog() {
        Ok(db) => {
            let _ = writeln!(
                s,
                "{}: {} | {}: {}",
                t("Версия", "Version"),
                db.version(),
                t("Дата сборки каталога", "Catalog compilation date"),
                db.catalog_date()
            );
            let _ = writeln!(
                s,
                "{}: {} ({}: {}; {}: {}).",
                t("Точных SHA-256 записей", "Exact SHA-256 records"),
                db.count() + crate::signatures::LEGACY_HASHES.len(),
                t(
                    "Публичные записи CISA / FBI IC3",
                    "Public CISA / FBI IC3 records"
                ),
                db.count(),
                t("Прежние локальные записи", "Prior local records"),
                crate::signatures::LEGACY_HASHES.len()
            );
            let _ = writeln!(
                s,
                "{}: {}. {}: {}. {}",
                t(
                    "Публичных записей с описанными источником последствиями",
                    "Public records with source-reported effects"
                ),
                db.behavior_count(),
                t(
                    "Различных наименований семейств в публичных записях",
                    "Distinct family labels in public records"
                ),
                db.family_label_count(),
                t(
                    "Разные наименования могут быть алиасами одного семейства.",
                    "Different labels may be aliases for the same family."
                )
            );
            let _ = writeln!(
                s,
                "{}",
                t(
                    "Встроенный каталог прошёл проверку формата и уникальности. Публичная часть содержит только явно обозначенные вредоносные образцы из официальных общедоступных материалов CISA и FBI IC3; сведения об источнике каждой записи доступны при точном совпадении.",
                    "The embedded catalog passed format and uniqueness validation. Its public portion contains only samples explicitly identified as malicious in official public CISA and FBI IC3 materials; per-record provenance is shown on an exact match."
                )
            );
        }
        Err(_) => {
            let _ = writeln!(
                s,
                "{}",
                t(
                    "Ошибка проверки встроенного каталога. Анализ остановлен; требуется исправная сборка FRACTURE.",
                    "Embedded catalog validation failed. Analysis is stopped pending a valid FRACTURE build."
                )
            );
        }
    }
    let _ = writeln!(
        s,
        "{}",
        t(
            "Сопоставление выполняется локально только по SHA-256 целого файла. Отсутствие совпадения не подтверждает безопасность. Каталог не обновляется автоматически и не является полной антивирусной базой. Файлы и хеши для этой проверки не отправляются во внешние сервисы.",
            "Matching is local and uses only the whole-file SHA-256. No match does not establish safety. The catalog does not update automatically and is not a comprehensive antivirus database. Neither files nor hashes are sent to external services for this check."
        )
    );
    s
}
fn signature_check_line(l: Lang, r: &Report) -> String {
    let t = |ru, en| l.t(ru, en);
    match crate::signatures::catalog() {
        Ok(db) => format!(
            "{} {} ({} {}): {}. {}\n",
            t("Локальные сигнатуры FRACTURE", "FRACTURE local signatures"),
            db.version(),
            db.count() + crate::signatures::LEGACY_HASHES.len(),
            t("записей SHA-256", "SHA-256 records"),
            if known_sample_id(&r.sha256).is_some() {
                t("точное совпадение", "exact match")
            } else if crate::reputation::is_sha256(&r.sha256) {
                t("совпадения нет", "no match")
            } else {
                t("SHA-256 не подтверждён", "SHA-256 unconfirmed")
            },
            t(
                "Поиск по полному хешу; отсутствие совпадения не подтверждает безопасность.",
                "Whole-file hash matching; no match does not establish safety."
            )
        ),
        Err(_) => format!(
            "{}\n",
            t(
                "Ошибка локальной базы сигнатур; результат не подтверждён.",
                "Local signature database error; result unconfirmed."
            )
        ),
    }
}
fn effect_explanation(l: Lang, effect: crate::signatures::Effect) -> &'static str {
    use crate::signatures::Effect as F;
    match effect {
        F::FileEncryption => l.t(
            "Шифрование файлов: документы и другие данные могут стать недоступными владельцу.",
            "File encryption: documents and other data may become inaccessible to their owner.",
        ),
        F::DataDestruction => l.t(
            "Уничтожение данных: файлы или системные данные могут быть повреждены либо утрачены.",
            "Data destruction: files or system data may be damaged or lost.",
        ),
        F::DataTheft => l.t(
            "Кража данных: личные или рабочие сведения могут оказаться доступны посторонним.",
            "Data theft: personal or work information may be exposed to unauthorized parties.",
        ),
        F::CredentialTheft => l.t(
            "Кража учётных данных: пароли, данные входа или сессии могут оказаться скомпрометированы.",
            "Credential theft: passwords, sign-in information or sessions may be compromised.",
        ),
        F::RemoteAccess => l.t(
            "Несанкционированный доступ: посторонний может получить доступ к устройству или его ресурсам.",
            "Unauthorized remote access: an outside party may gain access to the device or its resources.",
        ),
        F::AdditionalPayloads => l.t(
            "Дополнительное вредоносное ПО: на устройстве могут появиться другие опасные компоненты.",
            "Additional malware: other harmful components may appear on the device.",
        ),
        F::Persistence => l.t(
            "Сохранение активности: нежелательный компонент может оставаться в системе и после обычного перезапуска.",
            "Persistence: an unwanted component may remain on the system after an ordinary restart.",
        ),
        F::LogTampering => l.t(
            "Нарушение целостности журналов: история событий может стать неполной или недостоверной.",
            "Log tampering: event history may become incomplete or unreliable.",
        ),
        F::ServiceDisruption => l.t(
            "Нарушение работы сервисов: программы или службы могут стать недоступными.",
            "Service disruption: legitimate applications or services may become unavailable.",
        ),
        F::ProxyTraffic => l.t(
            "Использование сетевого соединения: соединение устройства может использоваться для чужого трафика без согласия владельца.",
            "Proxy traffic: the device's connection may be used for another party's traffic without consent.",
        ),
        F::ResourceAbuse => l.t(
            "Злоупотребление ресурсами: вычислительные или сетевые ресурсы могут расходоваться без разрешения, снижая производительность.",
            "Resource abuse: computing or network resources may be used without authorization, reducing performance.",
        ),
        F::SystemDiscovery => l.t(
            "Сбор сведений о системе: могут собираться данные об устройстве и его окружении; передача этих сведений не установлена.",
            "System discovery: information about the device and its environment may be collected; transfer of that information is not established.",
        ),
    }
}

/// Advice is conditional on suspected prior execution, never on a mere download.
/// Class-general steps are conservative; documented effects refine them without
/// inventing a mechanism or asserting that harm occurred here.
fn known_sample_precautions(l: Lang, id: KnownSampleId) -> String {
    use crate::signatures::{Classification as C, Effect as F};
    let t = |ru, en| l.t(ru, en);
    let mut s = String::new();
    let (credential, data, damage, intrusion, logs) = match id {
        KnownSampleId::PublicAdvisory(record) => {
            let effects = record
                .behavior
                .as_ref()
                .map(|b| b.effects.as_slice())
                .unwrap_or_default();
            (
                effects.contains(&F::CredentialTheft),
                record.classification == C::InformationStealer || effects.contains(&F::DataTheft),
                matches!(record.classification, C::Ransomware | C::Destructive)
                    || effects.contains(&F::FileEncryption)
                    || effects.contains(&F::DataDestruction),
                matches!(record.classification, C::Backdoor | C::Webshell)
                    || effects.iter().any(|e| {
                        matches!(
                            e,
                            F::RemoteAccess
                                | F::Persistence
                                | F::AdditionalPayloads
                                | F::ProxyTraffic
                        )
                    }),
                record.classification == C::LogTampering || effects.contains(&F::LogTampering),
            )
        }
        KnownSampleId::NacreInstaller
        | KnownSampleId::NacreSalatStealer
        | KnownSampleId::FakeClaude
        | KnownSampleId::FakeClaudeComponent => (true, true, false, false, false),
    };
    if credential {
        let _ = writeln!(
            s,
            "{}",
            t(
                "Для угроз, связанных с учётными данными: если файл уже запускался и есть подозрение на заражение, с чистого устройства сменить важные пароли, завершить неизвестные сессии и проверить недавние входы.",
                "For credential-related threats: if the file ran and infection is suspected, change important passwords from a clean device, revoke unfamiliar sessions and review recent sign-ins."
            )
        );
    } else if data {
        let _ = writeln!(
            s,
            "{}",
            t(
                "При подозрении на запуск похитителя информации: определить вместе с администратором, какие личные или рабочие данные могли быть доступны, и проверить признаки утечки.",
                "If execution of an information stealer is suspected, work with an administrator to identify personal or work data that may have been accessible and check for signs of exposure."
            )
        );
    }
    if damage {
        let _ = writeln!(
            s,
            "{}",
            t(
                "При подозрении на запуск шифровальщика или разрушительного ПО: изолировать устройство, не подключать резервные копии к подозрительной системе, сохранить имеющиеся данные и обратиться к специалисту. Восстановление выполнять из проверенной чистой копии после устранения угрозы.",
                "If execution of encrypting or destructive malware is suspected, isolate the device, keep backups disconnected from the suspect system, preserve available data and consult a specialist. Restore from a verified clean backup after remediation."
            )
        );
    }
    if intrusion {
        let _ = writeln!(
            s,
            "{}",
            t(
                "При подозрении на несанкционированный доступ: не полагаться только на удаление одного файла. Изолировать устройство и попросить администратора проверить всю систему и неизвестные сеансы доступа.",
                "If unauthorized access is suspected, do not rely on deleting a single file. Isolate the device and ask an administrator to assess the whole system and unfamiliar access sessions."
            )
        );
    }
    if logs {
        let _ = writeln!(
            s,
            "{}",
            t(
                "Если такой компонент запускался, для расследования желательно сохранить доступные журналы и сверить их с независимыми журналами безопасности; локальная история может быть неполной.",
                "If such a component ran, preserve available logs and compare them with independent security records during investigation; local event history may be incomplete."
            )
        );
    }
    s
}

pub fn legacy_signature_details(l: Lang, id: KnownSampleId, sha: &str, detailed: bool) -> String {
    let t = |ru, en| l.t(ru, en);
    let (identity, effects) = match id {
        KnownSampleId::NacreInstaller => (
            t(
                "Конкретный установщик Nacre ранее классифицирован в локальной записи как пакет, связанный с похитителем учётных данных. При прежней проверке отдельно идентифицирован NacreVPN.exe (SalatStealer, другой SHA-256).",
                "This exact Nacre installer was previously classified in a local record as a package associated with a credential stealer. Earlier analysis separately identified NacreVPN.exe (SalatStealer, a different SHA-256).",
            ),
            t(
                "Возможный риск при запуске такого пакета — компрометация паролей и сессий через связанный компонент. Какие именно функции выполняет сам установщик, этим отчётом не установлено.",
                "Potential risk if the package runs: compromise of passwords and sessions through an associated component. This report does not establish the specific functions of the installer itself.",
            ),
        ),
        KnownSampleId::NacreSalatStealer => (
            t(
                "Это отдельная локальная запись NacreVPN.exe, ранее идентифицированного как SalatStealer, семейство похитителей учётных данных.",
                "This is the separate local NacreVPN.exe record, previously identified as SalatStealer, a credential-stealer family.",
            ),
            t(
                "Потенциальные последствия по классу: доступ посторонних к сохранённым данным входа и сессиям, если угроза была активна.",
                "Class-general potential consequences: unauthorized access to saved sign-in information and sessions if the threat was active.",
            ),
        ),
        KnownSampleId::FakeClaude => (
            t(
                "Этот неофициальный ClaudeApp.exe ранее классифицирован как пакет, связанный с похитителем учётных данных. Отдельный компонент llmai.exe имеет другой SHA-256.",
                "This exact unofficial ClaudeApp.exe was previously classified as a package associated with a credential stealer. Its separately identified llmai.exe component has a different SHA-256.",
            ),
            t(
                "Риск класса связан с возможной компрометацией данных входа и сессий. Это не доказывает, что сам пакет выполняет все функции отдельного компонента.",
                "The class-related risk is possible compromise of sign-in information and sessions. This does not establish that the package performs all functions of the separate component.",
            ),
        ),
        KnownSampleId::FakeClaudeComponent => (
            t(
                "Отдельная запись llmai.exe ранее идентифицирована как компонент поддельного ClaudeApp из категории похитителей учётных данных.",
                "This distinct llmai.exe record was previously identified as a credential-stealer component of the fake ClaudeApp.",
            ),
            t(
                "Потенциальные последствия по классу: сохранённые данные входа или сессии могут быть скомпрометированы, если компонент был активен.",
                "Class-general potential consequences: saved sign-in information or sessions may be compromised if the component was active.",
            ),
        ),
        KnownSampleId::PublicAdvisory(_) => return String::new(),
    };
    let mut s = format!(
        "{}: {}\n{identity}\n{}\n{effects}\n",
        t("Происхождение записи", "Record provenance"),
        t(
            "прежняя локальная проверка; не новый анализ поведения",
            "previous local analysis; not a new behavioral assessment"
        ),
        t("ВОЗМОЖНЫЕ ПОСЛЕДСТВИЯ", "POTENTIAL CONSEQUENCES")
    );
    let _ = writeln!(
        s,
        "{}",
        t(
            "Это сведения прежней записи и общее объяснение класса, а не доказательство запуска, кражи данных или фактического ущерба. Выполнение здесь не наблюдалось.",
            "These are previous-record details and class-general explanations, not proof of execution, data theft or actual harm. Execution was not observed here."
        )
    );
    if let Some((detected, total)) = id.historical_detection_count() {
        let _ = writeln!(
            s,
            "{}: {detected}/{total}. {}",
            t(
                "Историческая проверка VirusTotal этого SHA",
                "Historical VirusTotal check of this SHA"
            ),
            t(
                "Это ранее зафиксированные результаты, не текущий запуск движков.",
                "Previously recorded results, not current engine scans."
            )
        );
        if detailed && crate::reputation::is_sha256(sha) && known_sample_id(sha) == Some(id) {
            let _ = writeln!(
                s,
                "{}: https://www.virustotal.com/gui/file/{sha}",
                t(
                    "Ссылка на запись (не запрашивалась автоматически)",
                    "Record link (not automatically fetched)"
                )
            );
        }
    }
    s
}

pub fn public_signature_details(l: Lang, record: &crate::signatures::AdvisorySignature) -> String {
    use crate::signatures::{Classification as C, Evidence as E};
    let t = |ru, en| l.t(ru, en);
    let class = match record.classification {
        C::InformationStealer => t(
            "Похититель информации — класс ПО, способного собирать данные пользователя. Название класса не определяет вид данных и не доказывает запуск.",
            "Information stealer: a class of software that may collect user data. The class name does not identify the data or establish execution.",
        ),
        C::Destructive => t(
            "Разрушительное вредоносное ПО: предназначено для повреждения или уничтожения данных. Это не обязательно вымогатель.",
            "Destructive malware: intended to damage or erase data. It is not necessarily ransomware.",
        ),
        C::Ransomware => t(
            "Вымогатель: может шифровать данные и нарушать их доступность.",
            "Ransomware: may encrypt data and disrupt availability.",
        ),
        C::Trojan => t(
            "Троян: вредоносная программа, способная скрывать свои функции.",
            "Trojan: malware that can conceal its functions.",
        ),
        C::Webshell => t(
            "Веб-шелл: вредоносный серверный код для несанкционированного доступа.",
            "Webshell: malicious server-side code enabling unauthorized access.",
        ),
        C::Backdoor => t(
            "Бэкдор: вредоносный компонент для несанкционированного доступа.",
            "Backdoor: malicious component enabling unauthorized access.",
        ),
        C::LogTampering => t(
            "Компонент нарушения целостности журналов: может скрывать действия на системе.",
            "Log-tampering component: may obscure actions on the affected system.",
        ),
        C::IncidentMalware => t(
            "Вредоносный образец, установленный исследованием инцидента; более узкое семейство этой записи не присвоено.",
            "Malicious sample established by incident analysis; no narrower family is assigned to this record.",
        ),
    };
    let source_agency = if record.source_url.starts_with("https://www.ic3.gov/") {
        "FBI IC3"
    } else {
        "CISA"
    };
    let evidence = match record.evidence {
        E::MalwareAnalysisReport => format!(
            "{} ({source_agency})",
            t(
                "Официальный публичный отчёт анализа вредоносного ПО",
                "Official public malware analysis report"
            )
        ),
        E::AdvisoryIdentifiedSample => format!(
            "{} ({source_agency})",
            t(
                "Образец, явно идентифицированный в официальном публичном бюллетене",
                "Sample explicitly identified in an official public advisory"
            )
        ),
    };
    let mut s = format!(
        "{}: {}\n{}\n",
        t("Происхождение записи", "Record provenance"),
        evidence,
        class
    );
    if let Some(family) = &record.family {
        let _ = writeln!(
            s,
            "{}: {family}",
            t("Наименование в источнике", "Name in source")
        );
    }
    let _ = writeln!(
        s,
        "{}",
        t("ВОЗМОЖНЫЕ ПОСЛЕДСТВИЯ", "POTENTIAL CONSEQUENCES")
    );
    match record.behavior.as_ref().filter(|b| !b.effects.is_empty()) {
        Some(behavior) => {
            let _ = writeln!(
                s,
                "{}",
                t(
                    "В указанном публичном источнике описаны следующие потенциальные последствия для данного семейства или образца. Это сведения источника, а не наблюдения на текущем устройстве.",
                    "The cited public source reports the following potential consequences for this family or sample. These are source-reported effects, not observations on the current device."
                )
            );
            for &effect in &behavior.effects {
                let _ = writeln!(s, "• {}", effect_explanation(l, effect));
            }
            let _ = writeln!(
                s,
                "{}: {} | {}. {}",
                t("Источник сведений о последствиях", "Behavior source"),
                record.source_id,
                behavior.source_location,
                t(
                    "Ссылка на тот же источник приведена ниже.",
                    "The link to the same source is provided below."
                )
            );
        }
        None => {
            let _ = writeln!(
                s,
                "{}",
                t(
                    "Для этой записи в локальном каталоге нет отдельного подтверждённого описания последствий. Ниже приведено только общее пояснение класса; конкретные действия этого файла неизвестны.",
                    "This catalog record has no separately source-reported effects. The following describes only the general class; this file's specific actions are unknown."
                )
            );
            let general = match record.classification {
                C::Ransomware => t(
                    "Для вымогателей типичен риск потери доступа к данным и нарушения работы; наличие шифрования этим отчётом не установлено.",
                    "Ransomware generally risks loss of access to data and disruption; this report does not establish encryption.",
                ),
                C::Destructive => t(
                    "Разрушительное ПО может повреждать данные или нарушать работу системы; конкретный ущерб неизвестен.",
                    "Destructive malware can damage data or disrupt a system; specific harm is unknown.",
                ),
                C::InformationStealer => t(
                    "Похитители информации могут собирать личные или рабочие данные; какие именно сведения затрагивает этот файл, неизвестно.",
                    "Information stealers may collect personal or work data; which information this file targets is unknown.",
                ),
                C::Webshell | C::Backdoor => t(
                    "Такие классы могут предоставлять посторонним несанкционированный доступ к системе; подключение и конкретные действия не подтверждены.",
                    "These classes may enable unauthorized system access; connections and specific actions are not established.",
                ),
                C::LogTampering => t(
                    "Нарушение целостности журналов может затруднять расследование; конкретные записи и изменения неизвестны.",
                    "Log tampering may hinder investigation; specific records and changes are unknown.",
                ),
                C::Trojan => t(
                    "Троян — широкий класс, скрывающий своё назначение. Одно это название не определяет последствий.",
                    "Trojan is a broad class that conceals its purpose. The class name alone does not establish consequences.",
                ),
                C::IncidentMalware => t(
                    "Конкретные функции и возможные последствия неизвестны. Идентификация по SHA-256 не позволяет их реконструировать.",
                    "Specific functions and potential consequences are unknown. A SHA-256 identification does not reconstruct them.",
                ),
            };
            let _ = writeln!(s, "{general}");
        }
    }
    let _ = writeln!(
        s,
        "{}: {} ({}) | {}\n{}",
        t("Источник", "Source"),
        record.source_id,
        record.source_date,
        record.source_location,
        record.source_url
    );
    let _ = writeln!(
        s,
        "{}",
        if source_agency == "FBI IC3" {
            t(
                "Совпадение SHA-256 связывает файл с конкретной публичной записью. Это не новый анализ FBI IC3 или VirusTotal, не подтверждает запуск и не устанавливает фактический ущерб на устройстве. Ссылка на источник не открывалась автоматически.",
                "The SHA-256 match links the file to this specific public record. This is not a fresh FBI IC3 or VirusTotal analysis and does not establish execution or actual impact on the device. The source link was not opened automatically.",
            )
        } else {
            t(
                "Совпадение SHA-256 связывает файл с конкретной публичной записью. Это не новый скан CISA или VirusTotal, не подтверждает запуск и не устанавливает фактический ущерб на устройстве. Для проверки источника используется указанная ссылка; она не открывалась автоматически.",
                "The SHA-256 match links the file to this specific public record. This is not a fresh CISA or VirusTotal scan and does not establish execution or actual impact on the device. The displayed source link was not opened automatically.",
            )
        }
    );
    s
}
fn render_summary(
    l: Lang,
    r: &Report,
    rep: Option<&Reputation>,
    d: Defender,
    c: Clam,
    e: Eset,
    w: DrWeb,
) -> String {
    let t = |ru, en| l.t(ru, en);
    let mut s = String::new();
    let level = assessment_level(r, rep, d, c, e, w);
    let _ = writeln!(s, "{}\n{}", t("ОЦЕНКА", "ASSESSMENT"), level.headline(l));
    let _ = writeln!(
        s,
        "{}",
        match level {
            EvidenceLevel::KnownSample => t(
                "SHA-256 совпал с конкретной записью локальной базы. Это не совпадение по названию или строкам.",
                "SHA-256 matches a specific local record, not a filename or string heuristic."
            ),
            EvidenceLevel::LocalDetection => t(
                "Локальный ESET либо Dr.Web вернул код обнаружения. Название угрозы и семейство этим кодом не установлены; текстовый вывод сканера не сохранялся.",
                "Local ESET or Dr.Web returned a detection code. The code does not identify a threat name or family; scanner text output was not retained."
            ),
            EvidenceLevel::LocalAlert => t(
                "Defender или ClamAV вернул предупреждение, которое может означать обнаружение, сбой либо лимит проверки. Это не идентификация семейства.",
                "Defender or ClamAV returned an alert that can also indicate scan failure or a limit. It is not a family identification."
            ),
            EvidenceLevel::HistoricalMalicious => t(
                "Во внешнем отчёте ровно для этого SHA есть отметки malicious. Это история движков, а не новый запуск антивируса.",
                "The external report for this exact SHA has malicious entries. These are historical engine labels, not fresh AV results."
            ),
            EvidenceLevel::HistoricalSuspicious => t(
                "Во внешнем отчёте ровно для этого SHA есть предупреждения suspicious, которые не равны доказанному обнаружению.",
                "The external report for this exact SHA includes suspicious entries; those are not confirmed detections."
            ),
            EvidenceLevel::StaticIndicators => t(
                "Найдены строки или особенности структуры. Даже обычная программа может содержать такие признаки; вредоносность не доказана.",
                "String or structural findings were observed. Ordinary software can exhibit them; maliciousness is not established."
            ),
            EvidenceLevel::Incomplete => t(
                "Хотя бы одна проверка закончилась ошибкой, лимитом или не подтверждена. Отсутствие результата не равно отсутствию угроз.",
                "At least one check failed, timed out, or is unconfirmed. Missing results do not mean no threats."
            ),
            EvidenceLevel::NoAlerts => t(
                "Есть результаты без срабатывания, но не все движки обязательно запускались. Это не доказательство безопасности.",
                "Some available results have no alerts, but not every engine necessarily ran. This does not establish safety."
            ),
            EvidenceLevel::Insufficient => t(
                "Статический анализ сам по себе не подтвердил вредоносность или безопасность. Подтверждённого результата антивируса нет.",
                "Static inspection alone established neither maliciousness nor safety. No confirmed AV result is available."
            ),
        }
    );
    s.push_str(&signature_check_line(l, r));
    s.push_str(&engine_coverage(l, d, c, e, w));
    s.push_str(&recommendations(
        l,
        r,
        level,
        matching_reputation(r, rep),
        d,
        c,
        e,
        w,
    ));
    if let Some(id) = known_sample_id(&r.sha256) {
        let _ = writeln!(
            s,
            "\n{}: {}",
            t("Идентификация файла", "File identity"),
            id.label()
        );
        if let KnownSampleId::PublicAdvisory(record) = id {
            s.push_str(&public_signature_details(l, record));
        } else {
            s.push_str(&legacy_signature_details(l, id, &r.sha256, true));
        }
    }
    if let Some(p) = matching_reputation(r, rep) {
        let red = p
            .engines
            .iter()
            .filter(|e| e.category == Category::Malicious)
            .count();
        let amber = p
            .engines
            .iter()
            .filter(|e| e.category == Category::Suspicious)
            .count();
        let provenance = match p.source {
            Source::Imported => t(
                "Подлинность импортированного JSON не проверена.",
                "Imported JSON authenticity is unverified.",
            ),
            Source::VirusTotal => t(
                "Получена существующая запись по SHA-256; результаты исторические, новый скан не выполнялся.",
                "Retrieved an existing SHA-256 record; results are historical, no new scan was performed.",
            ),
        };
        let _ = writeln!(
            s,
            "{}: {red} malicious, {amber} suspicious / {}. {provenance}",
            t("Загруженный внешний отчёт", "Loaded external report"),
            p.engines.len()
        );
    }
    s
}
/// Vendor token explanation, not an independent detection.
fn detection_class_explanation(l: Lang, label: Option<&str>) -> &'static str {
    let t = |ru, en| l.t(ru, en);
    let Some(name) = label else {
        return t(
            "Движок не указал название угрозы; класс и действия неизвестны.",
            "No threat name supplied; class and actions are unknown.",
        );
    };
    let lower = name.to_ascii_lowercase();
    let tokens: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    let has = |terms: &[&str]| terms.iter().any(|term| tokens.contains(term));
    if lower.contains("salatstealer") {
        t(
            "Метка указывает на SalatStealer, семейство похитителей учётных данных. Название движка само по себе не подтверждает семейство или кражу.",
            "The label points to SalatStealer, a credential-stealer family. The vendor label alone does not establish family identity or theft.",
        )
    } else if lower.contains("infostealer")
        || lower.contains("stealer")
        || has(&["pws", "psw", "credential", "password"])
    {
        t(
            "Метка похожа на похитителя данных: такой класс может собирать пароли и сессионные данные. Конкретные действия не проверены.",
            "The label suggests an information/credential stealer: this class may collect passwords and session data. Actual actions were not verified.",
        )
    } else if lower.contains("ransomware") || has(&["ransom", "cryptolocker"]) {
        t(
            "Метка похожа на шифровальщик: этот класс может блокировать файлы и требовать выкуп. Шифрование на данном устройстве не подтверждено.",
            "The label suggests ransomware: this class may lock files and demand payment. Encryption on this device is not established.",
        )
    } else if lower.contains("backdoor") || has(&["rat", "remoteadmin"]) {
        t(
            "Метка похожа на бэкдор или троян удалённого доступа: такой класс может дать постороннему контроль. Подключение и действия не подтверждены.",
            "The label suggests a backdoor or remote-access trojan: this class may enable unauthorized control. Connections and actions were not established.",
        )
    } else if lower.contains("downloader") || lower.contains("dropper") {
        t(
            "Метка указывает на класс загрузчика/установщика дополнительного вредоносного ПО. Наличие или запуск конкретного компонента не доказаны.",
            "The label suggests a downloader/dropper class that may introduce other malware. A particular component or its execution was not established.",
        )
    } else if lower.contains("keylogger") || lower.contains("spyware") {
        t(
            "Метка похожа на шпионскую программу: класс может наблюдать за действиями пользователя или вводом. Фактический сбор не подтверждён.",
            "The label suggests spyware/keylogging, a class that may monitor activity or input. Actual collection was not verified.",
        )
    } else if has(&["worm"]) {
        t(
            "Метка похожа на червя — класс самораспространяющегося вредоносного ПО. Распространение не наблюдалось.",
            "The label suggests a worm, a malware class that can spread itself. No propagation was observed.",
        )
    } else if has(&["pua", "pup", "adware", "riskware", "hacktool", "unwanted"]) {
        t(
            "Метка похожа на нежелательное или рискованное ПО. Такие инструменты не всегда являются вредоносными; нужен контекст.",
            "The label suggests unwanted or risky software. Such tools are not always malware; context matters.",
        )
    } else if has(&[
        "heur",
        "heuristic",
        "generic",
        "gen",
        "ml",
        "ai",
        "agent",
        "suspicious",
        "malware",
    ]) || lower.contains("heuristic")
    {
        t(
            "Обобщённое или эвристическое название. Оно отражает предупреждение движка, но не объясняет точное семейство или действия.",
            "Generic or heuristic naming reflects an engine warning but does not identify the exact family or actions.",
        )
    } else if lower.contains("trojan") {
        t(
            "Метка похожа на троян: это широкий класс вредоносного ПО, часто выдающего себя за обычную программу. Название не определяет точное поведение.",
            "The label suggests a trojan: a broad class of malware often disguised as ordinary software. The label does not establish exact behavior.",
        )
    } else if has(&["virus"]) {
        t(
            "Метка относится к вирусному классу по терминологии движка. Способ заражения и фактические действия из строки не определяются.",
            "The label uses the vendor's virus category. Infection method and actual actions cannot be inferred from the name.",
        )
    } else {
        t(
            "По этой метке поставщика класс достоверно не определяется. Для уточнения требуется документация движка; функциональность не установлена.",
            "This vendor label is insufficient to reliably determine the class. Clarification requires vendor documentation; capabilities are not established.",
        )
    }
}
fn filename_findings(l: Lang, r: &Report) -> String {
    let mut s = String::new();
    if r.extension_status == ExtensionStatus::Mismatch {
        let _=writeln!(s,"• {}",l.t(
            "Расширение не соответствует распознанному содержимому. Имя не является доказательством формата; несоответствие не подтверждает вредоносность.",
            "The extension does not match the recognized content. A filename does not establish format; the mismatch does not establish maliciousness."
        ));
    }
    for finding in &r.filename_observations {
        let text=match finding {
            FilenameObservation::ExecutableLookingSuffix=>l.t("Расширение имени относится к исполняемым, сценарным, установочным или ссылочным типам; содержимое и безопасность этим не подтверждаются.","The filename suffix is associated with executable, script, installer or link types; contents and safety are not established by it."),
            FilenameObservation::DoubleExtension=>l.t("Обнаружено двойное расширение: перед исполняемым или сценарным суффиксом указано расширение обычного документа, изображения или архива. Это наблюдение имени, не доказательство вредоносности.","A double extension was observed: a document, image or archive suffix precedes an executable-looking suffix. This is a filename observation, not proof of maliciousness."),
            FilenameObservation::HiddenFormatting=>l.t("Имя содержит управляющие или невидимые символы форматирования. Они исключены из отображаемого имени; фактическое расширение может быть визуально замаскировано.","The name contains control or invisible formatting characters. They are omitted from display; the actual suffix may be visually obscured."),
        };
        let _ = writeln!(s, "• {text}");
    }
    s
}
pub fn render_indicators(l: Lang, r: &Report) -> String {
    let t = |ru, en| l.t(ru, en);
    let mut s = String::new();
    let _ = writeln!(
        s,
        "\n{}\n{} {}",
        t("СТАТИЧЕСКИЕ НАБЛЮДЕНИЯ", "STATIC OBSERVATIONS"),
        r.size,
        t(
            "байт проверено на ограниченный набор ASCII/UTF-16LE строк.",
            "bytes inspected for a limited set of ASCII/UTF-16LE strings."
        )
    );
    if r.indicators.is_empty() {
        let _ = writeln!(
            s,
            "{}",
            t(
                "Совпадений по встроенным строкам нет. Это не означает, что вредоносных функций нет.",
                "No built-in string patterns matched. This does not establish absence of malicious functions."
            )
        );
    }
    for tag in &r.indicators {
        let desc = match *tag {
            "network" => t(
                "Сетевые библиотеки: найдены строки их имён. Это нормально для многих программ и не доказывает отправку данных.",
                "Network library names: common in legitimate software; not proof of data transfer.",
            ),
            "process" => t(
                "Запуск процессов: найдены соответствующие строки. Установщики тоже используют такие функции; выполнение не наблюдалось.",
                "Process-launch strings: installers use these too; no execution was observed.",
            ),
            "browser" => t(
                "Пароли/cookies/защищённые данные: найдены соответствующие термины. Это не подтверждает чтение или кражу данных.",
                "Credential/cookie/protected-data terms: not proof that data was read or stolen.",
            ),
            "persistence" => t(
                "Автозапуск/задания: найдены соответствующие строки. Они бывают у обновлений и обычных приложений; изменение системы не наблюдалось.",
                "Autostart/task strings: also used by legitimate updates and apps; no system modification observed.",
            ),
            "packed" => t(
                "Упаковка: найдены строки известных упаковщиков. Обычные установщики тоже упаковывают данные; упаковка сама не является вирусом.",
                "Packer strings: ordinary installers also package data; packing alone is not malware.",
            ),
            _ => tag,
        };
        let _ = writeln!(s, "• {desc}");
    }
    s.push_str(&filename_findings(l, r));
    s.push_str(&text_script_findings(l, r));
    s.push_str(&shell_link_findings(l, r, true));
    s.push_str(&pe_metadata_limit_findings(l, r));
    s.push_str(&import_function_findings(l, r, true));
    s.push_str(&zip_local_findings(l, r, true));
    if has_structural_findings(r) {
        let _ = writeln!(
            s,
            "{}",
            t(
                "Зафиксированы структурные особенности или ограничения разбора; сведения приведены в техническом разделе отчёта.",
                "Structural findings or parsing limitations were recorded; details are provided in the technical report section."
            )
        );
    }
    let _ = writeln!(
        s,
        "{}",
        t(
            "Перечисленные наблюдения не являются антивирусными обнаружениями. Совпадения строк не подтверждают фактическое поведение и не образуют самостоятельного заключения о вредоносности.",
            "These observations are not antivirus detections. String matches do not establish actual behavior or independently determine maliciousness."
        )
    );
    s
}

fn script_family_label(l: Lang, f: crate::analysis::ScriptFamily) -> &'static str {
    use crate::analysis::ScriptFamily as F;
    match f {
        F::PowerShell => "PowerShell",
        F::WindowsBatch => l.t("Командный файл Windows", "Windows batch"),
        F::JavaScript => "JavaScript",
        F::VbScript => "VBScript",
        F::WindowsScriptHost => "Windows Script Host",
        F::HtmlApplication => "HTML Application (HTA)",
        F::Python => "Python",
        F::PosixShell => l.t("Оболочка POSIX", "POSIX shell"),
        F::RegistryFile => l.t("Файл конфигурации реестра", "Registry configuration"),
        F::InternetShortcut => l.t("Интернет-ярлык", "Internet shortcut"),
        F::Ruby => "Ruby",
        F::Perl => "Perl",
        F::UnknownInterpreter => l.t("Неопознанный интерпретатор", "Unknown interpreter"),
    }
}
fn text_script_findings(l: Lang, r: &Report) -> String {
    use crate::analysis::{
        ScriptCombination as C, ScriptDeclaration as D, ScriptIndicator as I, TextEncoding as E,
        TextStatus as S,
    };
    let Some(x) = &r.text_inspection else {
        return String::new();
    };
    let t = |ru, en| l.t(ru, en);
    let encoding = match x.encoding {
        E::Utf8 => "UTF-8",
        E::Utf8Bom => "UTF-8 BOM",
        E::Utf16LeBom => "UTF-16 LE BOM",
        E::Utf16BeBom => "UTF-16 BE BOM",
        E::Utf32LeBom => "UTF-32 LE BOM",
        E::Utf32BeBom => "UTF-32 BE BOM",
        E::Unknown => t("не определена", "unconfirmed"),
    };
    let status = match x.status {
        S::Complete => t(
            "доступный текст проверен в пределах лимита",
            "text inspected within limit",
        ),
        S::PrefixLimit => t(
            "проверен только префикс; дальнейшее содержимое не разобрано",
            "prefix only; remaining content not inspected",
        ),
        S::InvalidEncoding => t(
            "некорректное или неподдерживаемое кодирование",
            "invalid or unsupported encoding",
        ),
        S::NonText => t(
            "текстовое содержимое не подтверждено",
            "text content unconfirmed",
        ),
    };
    let mut s = format!(
        "{}: {status}. {}: {encoding}; {}: {} / {} {}.\n",
        t("ТЕКСТ И СЦЕНАРИИ", "TEXT & SCRIPTS"),
        t("кодировка", "encoding"),
        t("текстовое окно (до 128 КиБ)", "text window (up to 128 KiB)"),
        x.inspected_bytes,
        r.size,
        t("байт", "bytes")
    );
    if let Some(f) = x.extension_family {
        let _ = writeln!(
            s,
            "{}: {}.",
            t(
                "Предполагаемый тип по расширению",
                "Possible family by filename extension"
            ),
            script_family_label(l, f)
        );
    }
    if let Some(f) = x.declaration_family {
        let decl = match x.declaration {
            Some(D::Shebang) => "shebang",
            Some(D::PowerShellRequires) => l.t("директива PowerShell", "PowerShell directive"),
            Some(D::BatchHeader) => l.t("заголовок командного файла", "batch header"),
            Some(D::RegistryHeader) => l.t(
                "заголовок конфигурации реестра",
                "registry configuration header",
            ),
            Some(D::InternetShortcutHeader) => {
                l.t("заголовок интернет-ярлыка", "internet shortcut header")
            }
            Some(D::WindowsScriptMarkup) => {
                l.t("разметка Windows Script Host", "Windows Script Host markup")
            }
            Some(D::HtmlApplicationMarkup) => l.t("разметка HTA", "HTA markup"),
            None => l.t("маркер не указан", "marker not supplied"),
        };
        let _ = writeln!(
            s,
            "{}: {} ({decl}).",
            t("Маркер формата в содержимом", "Format marker in content"),
            script_family_label(l, f)
        );
    }
    if matches!((x.extension_family,x.declaration_family),(Some(a),Some(b)) if a!=b) {
        let _ = writeln!(
            s,
            "{}",
            t(
                "Тип по имени отличается от маркера в тексте. Это ориентир для ручной проверки, не определение фактического интерпретатора.",
                "The filename family differs from the text marker. This warrants review, not a determination of the actual interpreter."
            )
        );
    }
    if !x.script_vocabulary_checked {
        let _ = writeln!(
            s,
            "{}",
            t(
                "Словарь сценариев не применялся к этому типу текста или кодировке. Отсутствие перечисленных индикаторов не является отрицательным результатом проверки.",
                "The script vocabulary was not applied to this text type or encoding. No listed indicators is not a negative scan result."
            )
        );
        if x.extension_family.is_none() && x.declaration_family.is_none() {
            return s;
        }
    } else {
        let _ = writeln!(
            s,
            "{}",
            t(
                "Ограниченный лексический поиск: учитываются буквальные совпадения в проверенном тексте; очевидные полнострочные комментарии пропускаются. Это не синтаксический или семантический анализ.",
                "Bounded vocabulary search: literal matches in inspected text; obvious full-line comments are skipped. This is not syntactic or semantic analysis."
            )
        );
        if x.indicators.is_empty() {
            let _ = writeln!(
                s,
                "{}",
                t(
                    "Совпадений по проверенному словарю сценариев нет; иные выражения или скрытое содержимое могут быть не видны.",
                    "No matches in the inspected script vocabulary; other expressions or concealed content may not be visible."
                )
            );
        }
        for signal in &x.indicators {
            let desc = match signal {
                I::Network => t(
                    "Сеть: найдены термины сетевых обращений; загрузка или передача данных не наблюдалась.",
                    "Network: terms associated with network requests; downloads or transfers were not observed.",
                ),
                I::Process => t(
                    "Запуск процессов: найдены соответствующие термины; запуск или команды не подтверждены.",
                    "Process launch: relevant terms; execution or commands were not verified.",
                ),
                I::EncodedData => t(
                    "Кодированные данные: термины преобразования/кодирования; сокрытие полезной нагрузки не доказано.",
                    "Encoded data: conversion/encoding terms; concealment of a payload is not established.",
                ),
                I::DynamicEvaluation => t(
                    "Динамическое вычисление: термины интерпретации кода; выполнение не наблюдалось.",
                    "Dynamic evaluation: code interpretation terms; execution was not observed.",
                ),
                I::Persistence => t(
                    "Автозапуск или настройки: соответствующие термины; изменение системы не подтверждено.",
                    "Autostart or settings: related terms; system modification is not established.",
                ),
                I::CredentialWords => t(
                    "Учётные данные: слова о паролях, токенах или сессиях; доступ к ним или кража не подтверждены.",
                    "Credentials: words related to passwords, tokens or sessions; access or theft is not established.",
                ),
                I::FileMutation => t(
                    "Изменение файлов: термины записи или удаления; изменения файлов не наблюдались.",
                    "File modification: write/delete terms; file changes were not observed.",
                ),
            };
            let _ = writeln!(s, "  • {desc}");
        }
        for combo in &x.combinations {
            let desc = match combo {
                C::NetworkAndProcess => t(
                    "сетевые обращения + запуск процессов",
                    "network requests + process launch",
                ),
                C::EncodedAndEvaluation => t(
                    "кодированные данные + динамическое вычисление",
                    "encoded data + dynamic evaluation",
                ),
                C::PersistenceAndProcess => t(
                    "автозапуск/настройки + запуск процессов",
                    "autostart/settings + process launch",
                ),
                C::CredentialWordsAndNetwork => t(
                    "учётные данные + сетевые обращения",
                    "credential words + network requests",
                ),
            };
            let _ = writeln!(
                s,
                "{}: {desc}.",
                t("Совместное совпадение словаря", "Vocabulary co-occurrence")
            );
        }
    }
    let _ = writeln!(
        s,
        "{}",
        t(
            "Лексические признаки и маркеры формата встречаются в обычных сценариях. Код не выполнялся, интерпретатор не вызывался, выражения и данные не реконструировались.",
            "Vocabulary clues and format markers can occur in ordinary scripts. No code was executed, interpreter invoked, or expressions/data reconstructed."
        )
    );
    s
}
fn shell_link_findings(l: Lang, r: &Report, detailed: bool) -> String {
    use crate::analysis::ShellLinkStatus as S;
    let Some(x) = &r.shell_link else {
        return String::new();
    };
    let t = |ru, en| l.t(ru, en);
    let status = match x.status {
        S::NotRecognized => t(
            "заголовок Shell Link не распознан",
            "Shell Link header unrecognized",
        ),
        S::LengthChecked => t(
            "заголовок и заявленные длины в пределах префикса",
            "header and declared lengths within prefix",
        ),
        S::OutsidePrefix => t(
            "структура выходит за проверенный префикс",
            "structure extends beyond inspected prefix",
        ),
        S::Malformed => t(
            "структура неполна или некорректна",
            "structure truncated or malformed",
        ),
    };
    let mut s = format!(
        "{}: {status}. {}: {} / {} {}.\n",
        t("ЯРЛЫК WINDOWS", "WINDOWS SHORTCUT"),
        t(
            "окно метаданных (до 128 КиБ)",
            "metadata window (up to 128 KiB)"
        ),
        x.inspected_bytes,
        r.size,
        t("байт", "bytes")
    );
    if let Some(flags) = x.header_flags {
        let presence = |b: bool| {
            if b {
                t("заявлено", "declared")
            } else {
                t("не заявлено", "not declared")
            }
        };
        let _ = writeln!(
            s,
            "{}: {} · {}: {} · {}: {}.",
            t("Аргументы", "Arguments"),
            presence(x.arguments),
            t("относительный путь", "relative path"),
            presence(x.relative_path),
            t("рабочая папка", "working directory"),
            presence(x.working_directory)
        );
        if detailed {
            let _ = writeln!(
                s,
                "{}: 0x{flags:08X}; {}: {}; {}: {}; {}: {}; {}: {}.",
                t("Флаги заголовка", "Header flags"),
                t("IDList", "IDList"),
                presence(x.target_id_list),
                t("LinkInfo", "LinkInfo"),
                presence(x.link_info),
                t("значок", "icon location"),
                presence(x.icon_location),
                t("Unicode-строки", "Unicode strings"),
                presence(x.unicode_strings)
            );
        }
        let location = match x.network_location_declared {
            Some(true) => t("заявлено в LinkInfo", "declared in LinkInfo"),
            Some(false) => t(
                "не заявлено в разобранном LinkInfo",
                "not declared in parsed LinkInfo",
            ),
            None => t("не подтверждено", "unconfirmed"),
        };
        let _ = writeln!(
            s,
            "{}: {location}.",
            t("Сетевое расположение", "Network location")
        );
        if let Some(n) = x.argument_characters {
            let _ = writeln!(
                s,
                "{}: {n}.",
                t(
                    "Заявленная длина аргументов (единиц строки)",
                    "Declared argument length (string units)"
                )
            );
        }
        if x.reserved_nonzero {
            let _ = writeln!(
                s,
                "{}",
                t(
                    "Зарезервированные поля ненулевые: несоответствие метаданных, не доказательство вредоносности.",
                    "Reserved fields are nonzero: a metadata anomaly, not proof of maliciousness."
                )
            );
        }
    }
    let _ = writeln!(
        s,
        "{}",
        t(
            "Только проверка фиксированного заголовка и заявленных длин: действительность ярлыка не подтверждена. Целевой объект, адреса, пути и содержимое аргументов не разрешались и не отображаются; целевой файл не открывался.",
            "Fixed header and declared lengths only: shortcut validity is not established. Destinations, addresses, paths and argument contents were not resolved or displayed; the target file was not opened."
        )
    );
    s
}

fn import_class_label(l: Lang, c: ImportClass) -> &'static str {
    match c {
        ImportClass::Network => l.t("сеть", "network"),
        ImportClass::Process => l.t("процессы", "processes"),
        ImportClass::ProtectedData => l.t("защищённые данные", "protected data"),
        ImportClass::Registry => l.t("реестр", "registry"),
        ImportClass::FileOperations => l.t("файлы", "file operations"),
    }
}
fn import_function_findings(l: Lang, r: &Report, detailed: bool) -> String {
    let Some(pe) = &r.pe else {
        return String::new();
    };
    let t = |ru, en| l.t(ru, en);
    let f = &pe.import_functions;
    let status = match f.status {
        TableState::Absent => t("таблица не заявлена", "table not declared"),
        TableState::Present => t("метаданные разобраны", "metadata parsed"),
        TableState::OutsidePrefix => t("вне доступного диапазона", "outside available range"),
        TableState::Malformed => t("структура некорректна", "malformed structure"),
        TableState::LimitReached => t("достигнут предел разбора", "parsing limit reached"),
        TableState::ReadError => t("ошибка чтения", "read error"),
    };
    let mut s = format!(
        "{}: {status}. {}: {}; {}: {}; {}: {}.\n",
        t("ИМПОРТ ФУНКЦИЙ PE", "PE FUNCTION IMPORTS"),
        t("именных записей", "named entries"),
        f.named_entries,
        t("по ординалам", "ordinal entries"),
        f.ordinal_entries,
        t(
            "библиотек без доступной таблицы поиска",
            "libraries without lookup"
        ),
        f.libraries_without_lookup
    );
    for class in [
        ImportClass::Network,
        ImportClass::Process,
        ImportClass::ProtectedData,
        ImportClass::Registry,
        ImportClass::FileOperations,
    ] {
        let n = f.observations.iter().filter(|x| x.class == class).count();
        if n > 0 {
            let _ = writeln!(s, "  • {}: {n}", import_class_label(l, class));
        }
    }
    if f.libraries_without_lookup > 0 {
        let _ = writeln!(
            s,
            "{}",
            t(
                "Для части библиотек независимая таблица поиска недоступна; связанная IAT не интерпретируется как надёжный список имён.",
                "Some libraries lack an independent lookup table; a bound IAT is not treated as a reliable name list."
            )
        );
    }
    if detailed {
        let _ = writeln!(
            s,
            "{}",
            t(
                "Ограничение разбора: до 128 библиотек и 512 именных/ординальных записей, общий лимит дополнительных чтений PE; показаны выбранные категории точных имён.",
                "Parsing bounds: up to 128 libraries and 512 named/ordinal entries, shared PE extra-read budget; listed names are selected exact-name categories."
            )
        );
    }
    if detailed {
        for obs in &f.observations {
            let _ = writeln!(
                s,
                "  {}!{} — {}",
                crate::analysis::sanitize_display(&obs.library, 96),
                crate::analysis::sanitize_display(&obs.function, 128),
                import_class_label(l, obs.class)
            );
        }
    }
    let _ = writeln!(
        s,
        "{}",
        t(
            "Это заявленные имена из таблицы импорта, а не произвольные совпадения строк. Они указывают на возможные зависимости, но не доказывают вызов функций. Динамическая загрузка и неизвестные имена могут быть не видны.",
            "These are declared names from the import lookup table, not arbitrary string matches. They indicate possible dependencies, not observed API calls. Dynamically loaded or unknown names may be absent."
        )
    );
    s
}
fn zip_local_findings(l: Lang, r: &Report, detailed: bool) -> String {
    let Some(z) = &r.zip_inventory else {
        return String::new();
    };
    let t = |ru, en| l.t(ru, en);
    let v = &z.local_headers;
    let directory_status = match z.status {
        ZipStatus::Complete => t("каталог разобран", "directory parsed"),
        ZipStatus::PartialLimit => t("частично, предел разбора", "partial, parsing limit"),
        ZipStatus::UnsupportedZip64 => t("ZIP64 не поддерживается", "ZIP64 unsupported"),
        ZipStatus::UnsupportedMultiDisk => t(
            "многотомный ZIP не поддерживается",
            "multi-disk ZIP unsupported",
        ),
        ZipStatus::UnsupportedDirectory => t(
            "вариант каталога не поддерживается",
            "directory variant unsupported",
        ),
        ZipStatus::Malformed => t("структура каталога некорректна", "directory malformed"),
        ZipStatus::ReadError => t("ошибка чтения", "read error"),
    };
    let status = match v.status {
        ZipLocalStatus::NotChecked => t("не проверялись", "not checked"),
        ZipLocalStatus::Complete => t("проверка метаданных завершена", "metadata check complete"),
        ZipLocalStatus::PartialLimit => t(
            "частично: предел разбора или неподдерживаемый локальный формат",
            "partial: parsing limit or unsupported local format",
        ),
        ZipLocalStatus::Inconsistent => t("обнаружены несоответствия", "inconsistencies observed"),
        ZipLocalStatus::ReadError => t("ошибка чтения", "read error"),
    };
    let mut s = format!(
        "{}: {directory_status}. {}: {}.\n{}: {status}. {}: {} / {}; {}: {}; {}: {}; {}: {}.\n",
        t("Центральный каталог ZIP", "ZIP central directory"),
        t("прочитано записей", "entries read"),
        z.inspected_entries,
        t("ЛОКАЛЬНЫЕ ЗАГОЛОВКИ ZIP", "ZIP LOCAL HEADERS"),
        t("проверено записей", "entries checked"),
        v.checked_entries,
        z.inspected_entries,
        t("согласованы", "consistent"),
        v.consistent_entries,
        t("несоответствия", "mismatches"),
        v.mismatched_entries,
        t("пересечения диапазонов", "overlapping ranges"),
        v.overlapping_ranges
    );
    if v.checked_entries < z.inspected_entries {
        let _ = writeln!(
            s,
            "{}",
            t(
                "Объём локальных проверок неполон, даже если уже выявлены несоответствия.",
                "Local-header coverage is incomplete, even if inconsistencies have already been found."
            )
        );
    }
    let _ = writeln!(
        s,
        "{}: {}; {}: {}.",
        t("Коллизии путей", "Path collisions"),
        z.path_collisions,
        t(
            "Записи с большим заявленным расширением",
            "Entries with high declared expansion"
        ),
        z.large_expansion_entries
    );
    if detailed || z.path_collisions > 0 || z.large_expansion_entries > 0 {
        let _ = writeln!(
            s,
            "{}",
            t(
                "Коллизии по ASCII-регистру и нормализации разделителей; большое расширение — заявленный исходный размер от 16 МиБ при отношении не менее 100:1 или нулевом сжатом размере. Это не доказательство ZIP-бомбы.",
                "Collisions use ASCII case folding and separator normalization; high expansion means a declared uncompressed size of at least 16 MiB with a ratio of at least 100:1 or a zero compressed size. This does not establish a ZIP bomb."
            )
        );
    }
    let _ = writeln!(
        s,
        "{}",
        t(
            "Только сопоставление метаданных, включая поля CRC там, где они доступны. Данные не распаковывались, CRC содержимого и дескрипторы данных не проверялись; пересечения относятся к диапазонам записей. Безопасность извлечения не подтверждена.",
            "Metadata consistency only, including available CRC fields. Contents were not decompressed, payload CRC and data descriptors were not checked; overlaps refer to entry ranges. Safe extraction is not established."
        )
    );
    s
}

/// Static instruction observations do not establish reachability or behavior.
fn disassembly_findings(l: Lang, r: &Report, detailed: bool) -> String {
    use crate::disasm::{DisasmStatus as D, FlowClass as F, StopReason as S};
    let Some(report) = &r.disassembly else {
        return String::new();
    };
    let t = |ru, en| l.t(ru, en);
    let mut out = String::new();
    if detailed {
        let _ = writeln!(
            out,
            "\n{}",
            t(
                "СТАТИЧЕСКОЕ ДЕКОДИРОВАНИЕ ТОЧКИ ВХОДА",
                "STATIC ENTRY-POINT DECODING"
            )
        );
    }
    let status = match report.status {
        D::Available if report.instructions.is_empty() => t(
            "окно получено, ни одной корректной инструкции не декодировано",
            "window available, no valid instruction decoded",
        ),
        D::Available => t(
            "получены инструкции из ограниченного окна",
            "instructions decoded from a bounded window",
        ),
        D::UnsupportedArchitecture => t(
            "архитектура или разрядность не поддерживается",
            "architecture or bitness unsupported",
        ),
        D::EntryUnavailable => t(
            "точка входа отсутствует или недоступна",
            "entry point absent or unavailable",
        ),
        D::InvalidMapping => t(
            "однозначное расположение в исполняемой секции не подтверждено",
            "unambiguous executable-section mapping not confirmed",
        ),
        D::OutsidePrefix => t(
            "точка входа вне проверенного префикса",
            "entry point outside inspected prefix",
        ),
    };
    let _ = writeln!(
        out,
        "{}: {status}.",
        t("Локальный декодер инструкций", "Local instruction decoder")
    );
    if report.status == D::Available {
        let stop = match report.stop {
            Some(S::WindowEnd) => t("граница окна", "window boundary"),
            Some(S::InstructionLimit) => t("лимит инструкций", "instruction limit"),
            Some(S::TerminalTransfer) => t(
                "завершающая передача управления",
                "terminal control transfer",
            ),
            Some(S::InvalidInstruction) => t("некорректное кодирование", "invalid encoding"),
            Some(S::TruncatedInstruction) => t("неполная инструкция", "truncated instruction"),
            None => t("не подтверждена", "unconfirmed"),
        };
        let _ = writeln!(
            out,
            "{} / {} {}; {}: {}. {}: {stop}.",
            report.decoded_bytes,
            report.window_bytes,
            t("байт декодировано", "bytes decoded"),
            t("Инструкций", "Instructions"),
            report.instructions.len(),
            t("Причина остановки", "Stop reason")
        );
        if detailed {
            let _ = writeln!(
                out,
                "RVA 0x{:08X}; {}: {}; {}: {}",
                report.entry_rva,
                t("Смещение в файле", "File offset"),
                report
                    .file_offset
                    .map(|v| format!("0x{v:X}"))
                    .unwrap_or_else(|| t("недоступно", "unavailable").into()),
                t("Разрядность", "Bitness"),
                report.bitness.map(|v| v.to_string()).unwrap_or_else(|| t(
                    "не подтверждена",
                    "unconfirmed"
                )
                .into())
            );
            let _ = writeln!(
                out,
                "{}",
                t(
                    "RVA | Длина | Мнемоника | Тип управления",
                    "RVA | Length | Mnemonic | Flow class"
                )
            );
            for obs in report
                .instructions
                .iter()
                .take(crate::disasm::MAX_INSTRUCTIONS)
            {
                let flow = match obs.flow {
                    F::Sequential => t("последовательная", "sequential"),
                    F::ConditionalBranch => t("условный переход", "conditional branch"),
                    F::UnconditionalBranch => t("безусловный переход", "unconditional branch"),
                    F::IndirectBranch => t("косвенный переход", "indirect branch"),
                    F::Call => t("вызов", "call"),
                    F::IndirectCall => t("косвенный вызов", "indirect call"),
                    F::Return => t("возврат", "return"),
                    F::Interrupt => t("прерывание", "interrupt"),
                    F::Exception => t("исключение", "exception"),
                    F::Transaction => t("транзакция", "transaction"),
                };
                let _ = writeln!(
                    out,
                    "0x{:08X} | {} | {} | {flow}",
                    obs.rva, obs.length, obs.mnemonic
                );
            }
        }
    }
    if report.executable_raw_sections > 0 {
        let supplied = report
            .section_samples
            .iter()
            .filter(|sample| sample.status == D::Available)
            .count();
        let _ = writeln!(
            out,
            "{}: {} / {}; {}: {}; {}: {}.",
            t(
                "Выборочные начала исполняемых секций",
                "Sampled executable section starts"
            ),
            report.section_samples.len(),
            report.executable_raw_sections,
            t("окон доступно", "windows available"),
            supplied,
            t("пропущено по лимиту", "omitted by limit"),
            report.section_samples_omitted
        );
        if detailed {
            for sample in report
                .section_samples
                .iter()
                .take(crate::disasm::MAX_SECTION_SAMPLES)
            {
                let status = match sample.status {
                    D::Available if sample.instructions.is_empty() => {
                        t("нет декодированных инструкций", "no decoded instruction")
                    }
                    D::Available => t("окно доступно", "window available"),
                    D::UnsupportedArchitecture => {
                        t("архитектура не поддерживается", "architecture unsupported")
                    }
                    D::EntryUnavailable | D::InvalidMapping => t(
                        "однозначное отображение не подтверждено",
                        "unambiguous mapping unconfirmed",
                    ),
                    D::OutsidePrefix => t("вне проверенного префикса", "outside inspected prefix"),
                };
                let _ = writeln!(
                    out,
                    "  {} | RVA 0x{:08X} | {} 0x{:X} | {status}",
                    sample.section_name,
                    sample.rva,
                    t("смещение", "offset"),
                    sample.file_offset
                );
                if sample.entry_reused {
                    let _ = writeln!(
                        out,
                        "    {}",
                        t(
                            "Использовано то же окно точки входа, повторный список не приводится.",
                            "Same entry-point window reused; duplicate listing omitted."
                        )
                    );
                    continue;
                }
                if sample.status != D::Available {
                    continue;
                }
                let stop = match sample.stop {
                    Some(S::WindowEnd) => t("граница окна", "window boundary"),
                    Some(S::InstructionLimit) => t("лимит инструкций", "instruction limit"),
                    Some(S::TerminalTransfer) => t(
                        "завершающая передача управления",
                        "terminal control transfer",
                    ),
                    Some(S::InvalidInstruction) => {
                        t("некорректное кодирование", "invalid encoding")
                    }
                    Some(S::TruncatedInstruction) => {
                        t("неполная инструкция", "truncated instruction")
                    }
                    None => t("не подтверждена", "unconfirmed"),
                };
                let _ = writeln!(
                    out,
                    "    {} / {} {}; {}: {}. {}: {stop}.",
                    sample.decoded_bytes,
                    sample.window_bytes,
                    t("байт декодировано", "bytes decoded"),
                    t("Инструкций", "Instructions"),
                    sample.instructions.len(),
                    t("Причина остановки", "Stop reason")
                );
                for obs in sample
                    .instructions
                    .iter()
                    .take(crate::disasm::MAX_INSTRUCTIONS)
                {
                    let flow = match obs.flow {
                        F::Sequential => t("последовательная", "sequential"),
                        F::ConditionalBranch => t("условный переход", "conditional branch"),
                        F::UnconditionalBranch => t("безусловный переход", "unconditional branch"),
                        F::IndirectBranch => t("косвенный переход", "indirect branch"),
                        F::Call => t("вызов", "call"),
                        F::IndirectCall => t("косвенный вызов", "indirect call"),
                        F::Return => t("возврат", "return"),
                        F::Interrupt => t("прерывание", "interrupt"),
                        F::Exception => t("исключение", "exception"),
                        F::Transaction => t("транзакция", "transaction"),
                    };
                    let _ = writeln!(
                        out,
                        "    0x{:08X} | {} | {} | {flow}",
                        obs.rva, obs.length, obs.mnemonic
                    );
                }
            }
        }
        let _ = writeln!(
            out,
            "{}",
            t(
                "Окна могут перекрываться; суммы прочитанных байтов не отражают уникальную долю кода.",
                "Windows may overlap; summed byte counts are not unique code coverage."
            )
        );
    }
    let count_valid = usize::from(!report.instructions.is_empty())
        + report
            .section_samples
            .iter()
            .filter(|sample| !sample.entry_reused && !sample.instructions.is_empty())
            .count();
    let _ = writeln!(
        out,
        "{}: {count_valid}. {}",
        t(
            "Окон с декодированными инструкциями (повтор точки входа исключён)",
            "Windows with decoded instructions (exact entry reuse excluded)"
        ),
        t(
            "Количество окон и мнемоники не являются признаком безопасности или вредоносности.",
            "Window counts and mnemonics are not indicators of safety or maliciousness."
        )
    );
    let _ = writeln!(
        out,
        "{}",
        t(
            "Только статическое последовательное декодирование (точка входа и до 8 начал секций, каждое окно до 256 байт / 64 инструкций). Переходы не прослеживались, код не запускался; распознанные байты могут оказаться данными. Это не восстановление исходного кода и не доказательство поведения.",
            "Static sequential decoding only (entry point and up to 8 section starts; each window up to 256 bytes / 64 instructions). Branches were not followed and code was not executed; decoded bytes may be data. This is not source-code recovery or proof of behavior."
        )
    );
    out
}

/// Local report reference derived from the recorded hash prefix and analysis
/// timestamp. It is an identifier, not a signature, certification or registry ID.
fn report_preamble(l: Lang, r: &Report) -> String {
    let t = |ru, en| l.t(ru, en);
    let sha_prefix = if crate::reputation::is_sha256(&r.sha256) {
        r.sha256[..12].to_ascii_uppercase()
    } else {
        "UNAVAILABLE".into()
    };
    let reference = format!("FR-{sha_prefix}-{}", r.analyzed_unix);
    let time = if r.analyzed_unix == 0 {
        None
    } else {
        utc_timestamp(r.analyzed_unix)
    };
    let time = time.unwrap_or_else(|| t("недоступно", "unavailable").into());
    let name = crate::analysis::sanitize_display(&r.filename, 180);
    format!(
        "{}\nFRACTURE {}\n{}: {reference}\n{}: {time}\n{}: {name}\n{}: {} {}\n{}\n\n",
        t("ОТЧЁТ ОБ АНАЛИЗЕ ФАЙЛА", "FILE ANALYSIS REPORT"),
        "0.6.3 Update Center Preview 2",
        t("Локальный идентификатор отчёта", "Local report reference"),
        t("Дата и время анализа (UTC)", "Analysis date and time (UTC)"),
        t("Объект исследования", "Analyzed file"),
        t("Размер файла", "File size"),
        r.size,
        t("байт", "bytes"),
        t(
            "Область исследования: локальный статический анализ и доступные результаты антивирусов. Идентификатор сформирован из префикса SHA-256 и времени анализа.",
            "Scope: local static analysis and available antivirus results. The reference is derived from the SHA-256 prefix and analysis timestamp."
        )
    )
}
/// Compact, human-first view. Complete metadata and all raw engine entries
/// remain in render(); this view never changes the underlying assessment.
pub fn render_overview(
    l: Lang,
    r: &Report,
    rep: Option<&Reputation>,
    d: Defender,
    c: Clam,
    e: Eset,
    w: DrWeb,
) -> String {
    let t = |ru, en| l.t(ru, en);
    let level = assessment_level(r, rep, d, c, e, w);
    let mut s = report_preamble(l, r);
    let _ = writeln!(s, "{}\n{}", t("ОЦЕНКА", "ASSESSMENT"), level.headline(l));
    let _ = writeln!(
        s,
        "{}",
        match level {
            EvidenceLevel::KnownSample => t(
                "Совпал SHA-256 конкретного вредоносного файла в локальной базе.",
                "Exact SHA-256 match to a known malicious file in the local database."
            ),
            EvidenceLevel::LocalDetection => t(
                "Локальный ESET либо Dr.Web сообщил об обнаружении; точное семейство не получено.",
                "Local ESET or Dr.Web reported a detection; no confirmed family name was returned."
            ),
            EvidenceLevel::LocalAlert => t(
                "Предупреждение Defender или ClamAV может означать обнаружение, сбой либо лимит проверки.",
                "Defender or ClamAV reported an alert, failure or scan limit; exact cause is unconfirmed."
            ),
            EvidenceLevel::HistoricalMalicious => t(
                "Во внешнем отчёте для этого SHA есть отметки malicious, не новый скан.",
                "The external report for this SHA has malicious entries, not fresh scans."
            ),
            EvidenceLevel::HistoricalSuspicious => t(
                "Во внешнем отчёте есть подозрения, но не подтверждённое обнаружение.",
                "The external report has suspicious entries, not confirmed detections."
            ),
            EvidenceLevel::StaticIndicators => t(
                "Строки и особенности структуры не доказывают вредоносность.",
                "String and structural clues do not establish maliciousness."
            ),
            EvidenceLevel::Incomplete => t(
                "Результат одной или нескольких проверок не подтверждён.",
                "One or more scan results are unconfirmed."
            ),
            EvidenceLevel::NoAlerts => t(
                "Доступные результаты без срабатываний не гарантируют безопасность.",
                "Available results without alerts do not guarantee safety."
            ),
            EvidenceLevel::Insufficient => t(
                "Проверка содержимого не даёт вердикта антивируса.",
                "Static inspection alone does not provide an antivirus verdict."
            ),
        }
    );
    s.push_str(&signature_check_line(l, r));
    s.push_str(&engine_coverage(l, d, c, e, w));
    s.push_str(&recommendations(
        l,
        r,
        level,
        matching_reputation(r, rep),
        d,
        c,
        e,
        w,
    ));
    if let Some(id) = known_sample_id(&r.sha256) {
        let _ = writeln!(
            s,
            "\n{}: {}",
            t("Известный образец", "Known sample"),
            id.label()
        );
        if let KnownSampleId::PublicAdvisory(record) = id {
            s.push_str(&public_signature_details(l, record));
        } else {
            s.push_str(&legacy_signature_details(l, id, &r.sha256, false));
        }
    }
    let not_requested = t("Проверка не запрошена", "Scan not requested");
    let unavailable = t(
        "Движок недоступен; результата нет",
        "Engine unavailable; no result",
    );
    let no_alert = t(
        "Не сообщил об угрозе; не гарантия безопасности",
        "No alert; not a safety guarantee",
    );
    let timed_out = t("Лимит ожидания; результата нет", "Timed out; no result");
    let error = t(
        "Ошибка; результат не подтверждён",
        "Error; result unconfirmed",
    );
    let cleanup = t(
        "Результат не подтверждён; временная копия может сохраняться. Открытие такой копии не рекомендуется.",
        "Result unconfirmed; a temporary copy may remain. Opening it is not recommended.",
    );
    let _ = writeln!(
        s,
        "\n{}\nMicrosoft Defender: {}\nClamAV: {}\nESET: {}",
        t("РЕЗУЛЬТАТЫ АНТИВИРУСНОЙ ПРОВЕРКИ", "ANTIVIRUS RESULTS"),
        match d {
            Defender::NotRun => t(
                "Проверка не запрошена; это не означает, что защита Windows выключена.",
                "Scan not requested; this does not mean Windows protection is disabled."
            ),
            Defender::Unavailable => unavailable,
            Defender::TrustUnconfirmed => t(
                "Подлинность издателя CLI не подтверждена; сканер не запускался",
                "CLI publisher trust not confirmed; scanner was not launched"
            ),
            Defender::NoAlert => t(
                "CLI вернул код 0 в запрошенной проверке без устранения; не гарантия безопасности",
                "CLI returned code 0 in a requested report-only scan; not a safety guarantee"
            ),
            Defender::AlertOrFailure => t(
                "Код 2: возможное обнаружение или сбой; вывод CLI не сохранён",
                "Code 2: possible detection or failure; CLI output not retained"
            ),
            Defender::Error => error,
            Defender::TimedOut => timed_out,
            Defender::CleanupFailed => cleanup,
        },
        match c {
            Clam::NotRun => not_requested,
            Clam::Unavailable => unavailable,
            Clam::TrustUnconfirmed => t(
                "Подлинность издателя CLI не подтверждена; сканер не запускался",
                "CLI publisher trust not confirmed; scanner was not launched"
            ),
            Clam::NoAlert => no_alert,
            Clam::Detected => t(
                "Срабатывание или превышен лимит",
                "Alert or scan limit exceeded"
            ),
            Clam::Error => error,
            Clam::TimedOut => timed_out,
            Clam::CleanupFailed => cleanup,
        },
        match e {
            Eset::NotRun => not_requested,
            Eset::Unavailable => unavailable,
            Eset::TrustUnconfirmed => t(
                "Подлинность издателя CLI не подтверждена; сканер не запускался",
                "CLI publisher trust not confirmed; scanner was not launched"
            ),
            Eset::NoAlert => no_alert,
            Eset::Detected => t(
                "Код обнаружения движка; название угрозы из кода неизвестно",
                "Detection reported by exit code; the threat name is unknown"
            ),
            Eset::Incomplete => t("Не завершена; результата нет", "Incomplete; no result"),
            Eset::Error => error,
            Eset::TimedOut => timed_out,
            Eset::CleanupFailed => cleanup,
        }
    );
    let _ = writeln!(
        s,
        "Dr.Web: {}",
        match w {
            DrWeb::NotRun => not_requested,
            DrWeb::Unavailable => unavailable,
            DrWeb::TrustUnconfirmed => t(
                "Подлинность издателя CLI не подтверждена; сканер не запускался",
                "CLI publisher trust not confirmed; scanner was not launched"
            ),
            DrWeb::NoAlert => t(
                "Нет срабатывания в пределах проверки; не гарантия безопасности",
                "No alert within scan limits; not a safety guarantee"
            ),
            DrWeb::Detected => t(
                "Код обнаружения движка; название угрозы из кода неизвестно",
                "Detection reported by exit code; the threat name is unknown"
            ),
            DrWeb::Incomplete => t(
                "Проверка не завершена; результата нет",
                "Incomplete scan; no result"
            ),
            DrWeb::Error => error,
            DrWeb::TimedOut => timed_out,
            DrWeb::CleanupFailed => cleanup,
        }
    );
    match matching_reputation(r, rep) {
        None if rep.is_some() => {
            let _ = writeln!(
                s,
                "VirusTotal: {}",
                t(
                    "отчёт отклонён: SHA-256 не совпадает",
                    "report rejected: SHA-256 mismatch"
                )
            );
        }
        None => {
            let _ = writeln!(
                s,
                "VirusTotal: {}",
                t("нет загруженного отчёта", "no report loaded")
            );
        }
        Some(p) => {
            let malicious = p
                .engines
                .iter()
                .filter(|e| e.category == Category::Malicious)
                .count();
            let suspicious = p
                .engines
                .iter()
                .filter(|e| e.category == Category::Suspicious)
                .count();
            let comparable = p
                .engines
                .iter()
                .filter(|e| e.category != Category::NotComparable)
                .count();
            let _ = writeln!(
                s,
                "VirusTotal: {malicious} {}, {suspicious} {} / {} {} ({})",
                t("вредоносных", "malicious"),
                t("подозрительных", "suspicious"),
                p.engines.len(),
                t("записей", "entries"),
                t("исторические данные", "historical results")
            );
            let _ = writeln!(
                s,
                "{}: {comparable}/{}. {}",
                t("Сопоставимых результатов", "Comparable results"),
                p.engines.len(),
                match p.source {
                    Source::Imported => t(
                        "Подлинность импортированного JSON не проверена.",
                        "Imported JSON authenticity not verified."
                    ),
                    Source::VirusTotal => t(
                        "Это не новый запуск движков.",
                        "These are not new engine scans."
                    ),
                }
            );
            let date = match p.timestamp_status {
                TimestampStatus::Reported => p
                    .analyzed_unix
                    .and_then(|v| u64::try_from(v).ok())
                    .and_then(utc_timestamp),
                _ => None,
            };
            let _ = writeln!(
                s,
                "{}: {}.",
                t(
                    "Дата внешнего анализа (UTC)",
                    "External analysis date (UTC)"
                ),
                date.unwrap_or_else(|| t("не подтверждена", "unconfirmed").into())
            );
            // Show a few actual vendor entries, retaining raw labels. Never count
            // the different labels as distinct viruses. Full render has every entry.
            for entry in p
                .engines
                .iter()
                .filter(|e| matches!(e.category, Category::Malicious | Category::Suspicious))
                .take(3)
            {
                let name = crate::analysis::sanitize_display(&entry.name, 52);
                let label = entry
                    .result
                    .as_deref()
                    .map(|x| crate::analysis::sanitize_display(x, 80))
                    .unwrap_or_else(|| t("название не указано", "no name supplied").into());
                let category = match entry.category {
                    Category::Malicious => "malicious",
                    _ => "suspicious",
                };
                let _ = writeln!(
                    s,
                    "• {name}: {label} ({category}). {}",
                    detection_class_explanation(l, entry.result.as_deref())
                );
            }
            if malicious + suspicious > 3 {
                let _ = writeln!(
                    s,
                    "{}",
                    t(
                        "Показаны первые 3 предупреждения; все записи в расширенном отчёте.",
                        "First 3 alerts shown; all entries in the detailed report."
                    )
                );
            }
            if malicious + suspicious > 0 {
                let _ = writeln!(
                    s,
                    "{}",
                    t(
                        "Названия разных движков не равны числу отдельных вирусов.",
                        "Different vendor labels are not a count of distinct viruses."
                    )
                );
            }
        }
    }
    s.push_str(&coverage_section(l, r));
    let _ = writeln!(
        s,
        "\n{}",
        t("СТАТИЧЕСКИЕ НАБЛЮДЕНИЯ", "STATIC OBSERVATIONS")
    );
    if r.indicators.is_empty() {
        let _ = writeln!(
            s,
            "{}",
            t(
                "Совпадений по ограниченному списку строк нет.",
                "No matches in the limited string list."
            )
        );
    } else {
        let tags = r
            .indicators
            .iter()
            .map(|tag| match *tag {
                "network" => t("сетевые библиотеки", "network library names"),
                "process" => t("запуск процессов", "process-launch terms"),
                "browser" => t("пароли/cookies", "credential/cookie terms"),
                "persistence" => t("автозапуск/задания", "autostart/task terms"),
                "packed" => t("упаковка", "packer strings"),
                _ => t("другие строки", "other strings"),
            })
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(
            s,
            "{}: {tags}. {}",
            t("Строки", "Strings"),
            t(
                "Встречаются и в обычных программах; действий не доказывают.",
                "Also found in legitimate software; not proof of actions."
            )
        );
    }
    s.push_str(&filename_findings(l, r));
    s.push_str(&text_script_findings(l, r));
    s.push_str(&shell_link_findings(l, r, false));
    s.push_str(&pe_metadata_limit_findings(l, r));
    s.push_str(&import_function_findings(l, r, false));
    s.push_str(&zip_local_findings(l, r, false));
    s.push_str(&disassembly_findings(l, r, false));
    if let Some(pe) = &r.pe {
        if !matches!(
            pe.entry_point_status,
            EntryStatus::NotDeclared | EntryStatus::ExecutableRawBacked
        ) {
            let _ = writeln!(
                s,
                "{}",
                t(
                    "Заявленная точка входа не подтверждена как однозначная исполняемая секция с файловыми байтами.",
                    "The declared entry point was not confirmed as an unambiguous executable, file-backed section."
                )
            );
        }
        if let Some(overlay) = &pe.overlay {
            let _ = writeln!(
                s,
                "{}: {} {}. {}",
                t("Данные после секций", "Data after sections"),
                overlay.size,
                t("байт", "bytes"),
                t(
                    "Такие данные могут быть легитимной подписью, ресурсами или установочным содержимым; подробности в расширенном отчёте.",
                    "Such data may be a legitimate signature, resources or installer data; see the detailed report."
                )
            );
        }
    }
    if has_structural_findings(r) {
        let _ = writeln!(
            s,
            "{}",
            t(
                "Зафиксированы структурные особенности или ограничения разбора; сведения приведены в расширенном отчёте.",
                "Structural findings or parsing limitations were recorded in the detailed report."
            )
        );
    }
    let _ = writeln!(
        s,
        "\n{}\n{}",
        t("ОГРАНИЧЕНИЯ АНАЛИЗА", "ANALYSIS LIMITATIONS"),
        t(
            "Файл не запускался; динамический анализ не проводился. Заключение сформировано локально и не является сертификатом безопасности.",
            "The file was not executed; dynamic analysis was not performed. This locally generated assessment is not a safety certificate."
        )
    );
    let _ = writeln!(
        s,
        "{}",
        t(
            "Полные метаданные и исходные метки движков доступны в расширенном отчёте.",
            "Complete metadata and raw vendor labels remain in the detailed report."
        )
    );
    s
}

pub fn render(
    l: Lang,
    r: &Report,
    rep: Option<&Reputation>,
    d: Defender,
    c: Clam,
    e: Eset,
    w: DrWeb,
) -> String {
    let t = |ru: &'static str, en: &'static str| l.t(ru, en);
    let mut s = String::new();
    let label = match r.kind {
        Kind::Pe => t("Windows PE", "Windows PE"),
        Kind::Mz => t(
            "MZ, заголовок PE не подтверждён",
            "MZ, PE header not validated",
        ),
        Kind::Zip => t("ZIP / документ на базе ZIP", "ZIP / ZIP-based document"),
        Kind::Pdf => "PDF",
        Kind::Elf => "ELF",
        Kind::Png => "PNG",
        Kind::Jpeg => "JPEG",
        Kind::Ole => t(
            "Составной документ OLE / MSI",
            "Compound OLE document / MSI",
        ),
        Kind::ShellLink => t("Ярлык Windows (Shell Link)", "Windows Shell Link"),
        Kind::Text => t(
            "Текст (UTF-8 / UTF-16 или UTF-32 с BOM)",
            "Text (UTF-8 / BOM-marked UTF-16 or UTF-32)",
        ),
        Kind::Unknown => t("Неизвестно", "Unknown"),
    };
    s.push_str(&report_preamble(l, r));
    s.push_str(&render_summary(l, r, rep, d, c, e, w));
    s.push_str(&coverage_section(l, r));
    s.push_str(&render_indicators(l, r));
    let _ = writeln!(
        s,
        "\n{}\nMicrosoft Defender: {}",
        t("РЕЗУЛЬТАТЫ АНТИВИРУСНОЙ ПРОВЕРКИ", "ANTIVIRUS RESULTS"),
        match d {
            Defender::NotRun => t(
                "Проверка не запрошена: отдельное сканирование Microsoft Defender в рамках анализа данного файла не инициировалось. Из этого статуса не следует, что системная защита Windows отключена или что файл безопасен.",
                "Scan not requested: a separate Microsoft Defender scan was not initiated for this file. This status does not indicate that Windows protection is disabled or that the file is safe."
            ),
            Defender::TrustUnconfirmed => t(
                "Подлинность издателя CLI не подтверждена; сканер не запускался",
                "CLI publisher trust not confirmed; scanner was not launched"
            ),
            Defender::Unavailable => t(
                "локальная утилита недоступна; результата проверки нет",
                "scan utility unavailable; no scan result"
            ),
            Defender::NoAlert => t(
                "CLI вернул код 0 при запросе проверки без устранения. Полнота проверки, конкретные действия движка и безопасность файла не подтверждены.",
                "CLI scan returned code 0 in a requested report-only scan. Full coverage, engine actions and file safety are not established."
            ),
            Defender::AlertOrFailure => t(
                "код 2: возможно обнаружение либо ошибка; текстовый вывод CLI не сохранён. Один код не позволяет различить причины",
                "code 2: possible detection or scan failure; CLI output was not retained, and this code alone cannot distinguish the causes"
            ),
            Defender::Error => t(
                "проверка не выполнена; доступ, политика или сбой",
                "scan incomplete; permission, policy or failure"
            ),
            Defender::TimedOut => t(
                "истёк лимит ожидания; нет подтверждённого результата",
                "timed out; no confirmed result"
            ),
            Defender::CleanupFailed => t(
                "результат не подтверждён: временная копия могла остаться. Открытие копии не рекомендуется; требуется безопасная очистка либо содействие администратора.",
                "result uncertain: a temporary copy may remain. Opening the copy is not recommended; safe cleanup or administrator assistance is required."
            ),
        }
    );
    let _ = writeln!(
        s,
        "ClamAV: {}",
        match c {
            Clam::NotRun => t(
                "Проверка не запрошена: отдельное сканирование данного файла не инициировалось",
                "Scan not requested: no separate scan was initiated for this file"
            ),
            Clam::TrustUnconfirmed => t(
                "Подлинность издателя CLI не подтверждена; сканер не запускался",
                "CLI publisher trust not confirmed; scanner was not launched"
            ),
            Clam::Unavailable => t(
                "установленный движок не найден или недоступен; результата нет",
                "installed engine not found or unavailable; no scan result"
            ),
            Clam::NoAlert => t(
                "движок не сообщил о срабатывании в пределах проверки; безопасность не подтверждена",
                "engine reported no alert within the scan scope; safety is not established"
            ),
            Clam::Detected => t(
                "срабатывание движка или превышение лимита",
                "engine alert or scan limit exceeded"
            ),
            Clam::Error => t(
                "проверка не выполнена; требуется независимая диагностика движка и локальной базы",
                "scan incomplete; separate engine and local database diagnostics are needed"
            ),
            Clam::TimedOut => t(
                "истёк лимит ожидания; нет подтверждённого результата",
                "timed out; no confirmed result"
            ),
            Clam::CleanupFailed => t(
                "результат не подтверждён: временная копия могла остаться. Открытие копии не рекомендуется; требуется безопасная очистка либо содействие администратора.",
                "result uncertain: a temporary copy may remain. Opening the copy is not recommended; safe cleanup or administrator assistance is required."
            ),
        }
    );
    let _ = writeln!(
        s,
        "ESET: {}",
        match e {
            Eset::NotRun => t(
                "Проверка не запрошена: отдельное сканирование данного файла не инициировалось",
                "Scan not requested: no separate scan was initiated for this file"
            ),
            Eset::TrustUnconfirmed => t(
                "Подлинность издателя CLI не подтверждена; сканер не запускался",
                "CLI publisher trust not confirmed; scanner was not launched"
            ),
            Eset::Unavailable => t(
                "локальный CLI-движок недоступен; результата нет",
                "installed CLI engine unavailable; no scan result"
            ),
            Eset::NoAlert => t(
                "CLI вернул код 0 без явного обнаружения; безопасность и полнота проверки не подтверждены",
                "CLI returned code 0 without an explicit detection; safety and full coverage are not established"
            ),
            Eset::Detected => t(
                "код обнаружения получен; название угрозы и фактические действия движка не установлены, вывод CLI не сохранён",
                "engine returned a detection code; threat name and actual engine actions are unconfirmed, CLI output was not retained"
            ),
            Eset::Incomplete => t(
                "проверка не завершена; результат не подтверждён",
                "incomplete scan; result not confirmed"
            ),
            Eset::Error => t(
                "проверка не выполнена: политика, доступ или ошибка",
                "scan failed: policy, permission, or error"
            ),
            Eset::TimedOut => t(
                "истёк лимит ожидания; нет подтверждённого результата",
                "timed out; no confirmed result"
            ),
            Eset::CleanupFailed => t(
                "результат не подтверждён: временная копия могла остаться. Открытие копии не рекомендуется; требуется безопасная очистка либо содействие администратора.",
                "result uncertain: a temporary copy may remain. Opening the copy is not recommended; safe cleanup or administrator assistance is required."
            ),
        }
    );
    let _ = writeln!(
        s,
        "Dr.Web: {}",
        match w {
            DrWeb::NotRun => t(
                "Проверка не запрошена: отдельное сканирование данного файла не инициировалось",
                "Scan not requested: no separate scan was initiated for this file"
            ),
            DrWeb::TrustUnconfirmed => t(
                "Подлинность издателя CLI не подтверждена; сканер не запускался",
                "CLI publisher trust not confirmed; scanner was not launched"
            ),
            DrWeb::Unavailable => t(
                "Совместимый локальный Console Scanner v12 недоступен; результата проверки нет",
                "Compatible installed v12 Console Scanner unavailable; no scan result"
            ),
            DrWeb::NoAlert => t(
                "Движок вернул код 0: обнаружения не сообщены в пределах проверки; безопасность не подтверждена",
                "Engine returned code 0: no alerts reported within scan limits; safety is not established"
            ),
            DrWeb::Detected => t(
                "код обнаружения получен; название угрозы не установлено, вывод CLI не сохранён",
                "engine returned a detection code; threat name unconfirmed, CLI output was not retained"
            ),
            DrWeb::Incomplete => t(
                "Сканирование прервано, результат не подтверждён",
                "Scan aborted; result unconfirmed"
            ),
            DrWeb::Error => t(
                "Проверка не выполнена; возможны ошибка движка, совместимости или лицензии",
                "Scan failed; engine, compatibility or licensing error possible"
            ),
            DrWeb::TimedOut => t(
                "Истёк лимит ожидания; подтверждённого результата нет",
                "Timed out; no confirmed result"
            ),
            DrWeb::CleanupFailed => t(
                "Результат не подтверждён: временная копия могла остаться. Открытие копии не рекомендуется; требуется безопасная очистка либо содействие администратора.",
                "Result uncertain: a temporary copy may remain. Opening the copy is not recommended; safe cleanup or administrator assistance is required."
            ),
        }
    );
    match rep {
        Some(rep) if matching_reputation(r, Some(rep)).is_none() => {
            let _ = writeln!(
                s,
                "VirusTotal: {}",
                t(
                    "отчёт отклонён: SHA-256 не совпадает",
                    "report rejected: SHA-256 mismatch"
                )
            );
        }
        None => {
            let _ = writeln!(
                s,
                "VirusTotal: {}",
                t("нет загруженного отчёта", "no report loaded")
            );
        }
        Some(rep) => {
            let red = rep
                .engines
                .iter()
                .filter(|e| e.category == Category::Malicious)
                .count();
            let amber = rep
                .engines
                .iter()
                .filter(|e| e.category == Category::Suspicious)
                .count();
            let n = rep.engines.len();
            let _ = writeln!(
                s,
                "VirusTotal: {red} {}, {amber} {}, {n} {}",
                t("вредоносных", "malicious"),
                t("подозрительных", "suspicious"),
                t("результатов движков", "engine entries")
            );
            let _ = writeln!(
                s,
                "{}",
                match rep.source {
                    Source::Imported => t(
                        "Источник: импорт JSON; подлинность не проверена.",
                        "Source: imported JSON; authenticity not verified."
                    ),
                    Source::VirusTotal => t(
                        "Источник: HTTPS-запрос только по SHA-256.",
                        "Source: HTTPS lookup by SHA-256 only."
                    ),
                }
            );
            match rep.timestamp_status {
                TimestampStatus::Reported => {
                    if let Some(ts) = rep
                        .analyzed_unix
                        .and_then(|ts| u64::try_from(ts).ok())
                        .and_then(utc_timestamp)
                    {
                        let _ = writeln!(
                            s,
                            "{}  {ts}",
                            t("Дата по внешнему отчёту:", "External analysis date:")
                        );
                    }
                }
                TimestampStatus::Missing => {
                    let _ = writeln!(
                        s,
                        "{}",
                        t(
                            "Дата внешнего анализа не указана.",
                            "External analysis date not supplied."
                        )
                    );
                }
                TimestampStatus::Unusable => {
                    let _ = writeln!(
                        s,
                        "{}",
                        t(
                            "Дата внешнего анализа недостоверна или в будущем.",
                            "External analysis date invalid or in the future."
                        )
                    );
                }
            }
            let _ = writeln!(
                s,
                "{}",
                t(
                    "Исторические результаты, не новый запуск движков.",
                    "Historical results, not fresh engine scans."
                )
            );
            let _ = writeln!(
                s,
                "{}",
                t(
                    "Malicious — движок классифицировал файл как вредоносный; suspicious — подозрение; undetected — не сработал; harmless — считает безвредным; остальные — нет сопоставимого результата. Один файл может иметь много разных названий у разных движков: это не число отдельных вирусов.",
                    "Malicious — engine classified the file as malicious; suspicious — suspicion; undetected — no alert; harmless — engine considered it harmless; other categories — no comparable result. Different engines may name the same file differently: these are not counts of distinct viruses."
                )
            );
            for e in &rep.engines {
                let desc = match e.category {
                    Category::Malicious => t("вредоносный", "malicious"),
                    Category::Suspicious => t("подозрительный", "suspicious"),
                    Category::Undetected => t("не обнаружено", "undetected"),
                    Category::Harmless => t("безвредный по оценке движка", "harmless per engine"),
                    Category::NotComparable => {
                        t("нет сопоставимого результата", "no comparable result")
                    }
                };
                let _ = writeln!(
                    s,
                    "  {}: {desc}{}",
                    crate::analysis::sanitize_display(&e.name, 160),
                    e.result
                        .as_ref()
                        .map(|x| format!(" ({})", crate::analysis::sanitize_display(x, 240)))
                        .unwrap_or_default()
                );
                if matches!(e.category, Category::Malicious | Category::Suspicious) {
                    let _ = writeln!(
                        s,
                        "    {}",
                        detection_class_explanation(l, e.result.as_deref())
                    );
                }
            }
        }
    };

    let _ = writeln!(s, "\n{}", t("СВЕДЕНИЯ О ФАЙЛЕ", "FILE DETAILS"));
    let _ = writeln!(
        s,
        "{}  {label}\n{}  {} {}\nSHA-256  {}",
        t("Тип:", "Type:"),
        t("Размер:", "Size:"),
        r.size,
        t("байт", "bytes"),
        r.sha256
    );
    if let Some(ts) = utc_timestamp(r.analyzed_unix) {
        let _ = writeln!(s, "{}  {ts}", t("Время анализа:", "Analysis time:"));
    }
    let extension = if r.filename_extension.is_empty() {
        t("нет", "none").into()
    } else {
        format!(".{}", r.filename_extension)
    };
    let extension_note = match r.extension_status {
        ExtensionStatus::Matches => t(
            "совместимо с определённым типом",
            "consistent with identified type",
        ),
        ExtensionStatus::Mismatch => t(
            "ВНИМАНИЕ: не соответствует определённому типу; это не вердикт",
            "NOTICE: differs from identified type; not a verdict",
        ),
        ExtensionStatus::Unvalidated => t(
            "не удалось подтвердить по содержимому",
            "not validated by content",
        ),
        ExtensionStatus::Unrecognized => t("нет правила сопоставления", "no comparison rule"),
        ExtensionStatus::NoExtension => t("не указано", "not supplied"),
    };
    let _ = writeln!(
        s,
        "{}  {extension} — {extension_note}",
        t("Расширение:", "Extension:")
    );
    if let Some(v) = r.entropy_hundredths {
        let _ = writeln!(
            s,
            "{}  {} / 8 {}
{}",
            t("Энтропия всего файла:", "Whole-file entropy:"),
            entropy_label(v),
            t("бит/байт", "bits/byte"),
            t(
                "Распределение байтов: высокий показатель возможен у обычных архивов и медиа.",
                "Byte distribution: ordinary archives and media can have high entropy."
            )
        );
    } else {
        let _ = writeln!(
            s,
            "{}  {}",
            t("Энтропия всего файла:", "Whole-file entropy:"),
            t("не определена (нет байтов)", "undefined (no bytes)")
        );
    }
    let _ = writeln!(
        s,
        "{}  {} / {} {}. {}",
        t("Формат и заголовки:", "Format and headers:"),
        r.inspected_prefix_bytes,
        r.size,
        t("байт", "bytes"),
        t(
            "Ограниченный анализ структуры, не проверка загрузчиком.",
            "Bounded structural inspection, not loader validation."
        )
    );
    if let Some(problem) = r.pe_problem {
        let reason = match problem {
            PeProblem::DosHeaderTruncated => t("заголовок MZ обрезан", "truncated DOS/MZ header"),
            PeProblem::InvalidPeOffset => t("некорректное смещение PE", "invalid PE offset"),
            PeProblem::HeaderOutsideFile => t(
                "заявленные заголовки выходят за файл",
                "declared headers exceed file bounds",
            ),
            PeProblem::HeaderOutsidePrefix => t(
                "заголовки за пределами анализируемого префикса",
                "headers outside inspected prefix",
            ),
            PeProblem::InvalidPeSignature => t(
                "сигнатура PE не найдена по указанному смещению",
                "PE signature absent at declared offset",
            ),
            PeProblem::InvalidOptionalHeader => t(
                "некорректный опциональный заголовок PE32/PE32+",
                "invalid PE32/PE32+ optional header",
            ),
            PeProblem::InvalidDirectoryCount => t(
                "число таблиц превышает границы заголовка",
                "directory count exceeds optional-header bounds",
            ),
            PeProblem::InvalidSectionCount => t(
                "число секций вне допустимого диапазона",
                "section count outside supported range",
            ),
            PeProblem::InvalidSectionLayout => t(
                "некорректный диапазон заголовков или секций",
                "invalid header or section bounds",
            ),
            PeProblem::OverlappingRawSections => t(
                "файловые диапазоны секций пересекаются",
                "overlapping raw-section ranges",
            ),
        };
        let _ = writeln!(
            s,
            "{}: {reason}. {}",
            t("Структура PE не подтверждена", "PE structure not validated"),
            t(
                "Это не доказательство вредоносности.",
                "Not proof of maliciousness."
            )
        );
    }
    if let Some(pe) = &r.pe {
        let machine = match pe.machine {
            0x8664 => "x86-64",
            0x014c => "x86",
            0xaa64 => "ARM64",
            _ => t("другая", "other"),
        };
        let _ = writeln!(
            s,
            "PE  {machine} / {}-bit / {} / {} {}",
            pe.bitness,
            if pe.dll { "DLL" } else { "EXE" },
            pe.sections,
            t("секций", "sections")
        );
        let entry_status = match pe.entry_point_status {
            EntryStatus::NotDeclared => t("не заявлена", "not declared"),
            EntryStatus::InHeaders => t(
                "указывает в заголовки, не в обычную секцию",
                "points into headers rather than a normal section",
            ),
            EntryStatus::OutsideImage => t(
                "вне заявленного размера образа",
                "outside the declared image size",
            ),
            EntryStatus::Unmapped => t("не сопоставлена с секцией", "not mapped to a section"),
            EntryStatus::Ambiguous => t(
                "неоднозначное сопоставление виртуальных диапазонов",
                "ambiguous virtual-range mapping",
            ),
            EntryStatus::NonExecutableSection => t(
                "секция не заявлена как исполняемая",
                "section is not declared executable",
            ),
            EntryStatus::VirtualOnly => t(
                "виртуальный диапазон без файловых байтов",
                "virtual range without file-backed bytes",
            ),
            EntryStatus::ExecutableRawBacked => t(
                "однозначная исполняемая секция с файловыми байтами",
                "unambiguous executable, file-backed section",
            ),
        };
        let _ = writeln!(
            s,
            "{} RVA 0x{:08X}: {entry_status}. {}",
            t("Заявленная точка входа:", "Declared entry point:"),
            pe.entry_point_rva,
            t(
                "Проверено сопоставление метаданных, не выполнение.",
                "Metadata mapping checked, not execution."
            )
        );
        if let Some(name) = &pe.entry_point_section {
            let _ = write!(
                s,
                "  {} {}",
                t("Секция:", "Section:"),
                if name.is_empty() {
                    t("(без имени)", "(unnamed)")
                } else {
                    name
                }
            );
            if let Some(offset) = pe.entry_point_file_offset {
                let _ = write!(
                    s,
                    " · {} 0x{offset:X}",
                    t("смещение в файле:", "file offset:")
                );
            }
            let _ = writeln!(s);
        }
        let _ = writeln!(
            s,
            "{} {}. {} {} {} / {} {}.",
            t("Флаг исполняемого образа:", "Executable-image flag:"),
            if pe.executable_image_declared {
                t("заявлен", "declared")
            } else {
                t("не заявлен", "not declared")
            },
            t(
                "Дополнительные ограниченные чтения метаданных:",
                "Additional bounded metadata reads:"
            ),
            pe.additional_metadata_bytes,
            t("байт", "bytes"),
            pe.additional_metadata_reads,
            t("попыток чтения", "read attempts")
        );
        let subsystem = match pe.subsystem {
            1 => t("Native", "Native"),
            2 => t("Windows GUI", "Windows GUI"),
            3 => t("Windows Console", "Windows Console"),
            10 => t("EFI приложение", "EFI application"),
            11 | 12 => t("EFI драйвер", "EFI driver"),
            _ => t("другой / неизвестный", "other / unknown"),
        };
        let _ = writeln!(
            s,
            "{}  {subsystem} ({}); {} {} {}",
            t("Подсистема:", "Subsystem:"),
            pe.subsystem,
            t("Размер образа:", "Image size:"),
            pe.size_of_image,
            t("байт", "bytes")
        );
        if pe.timestamp != 0 && pe.timestamp != u32::MAX {
            if let Some(ts) = utc_timestamp(pe.timestamp as u64) {
                let _ = writeln!(
                    s,
                    "{}  {ts}. {}",
                    t("Метка времени в PE:", "PE header timestamp:"),
                    t(
                        "Заявлена в файле, может быть фиктивной.",
                        "File-declared, may be synthetic."
                    )
                );
            }
        } else {
            let _ = writeln!(
                s,
                "{}  {}",
                t("Метка времени в PE:", "PE header timestamp:"),
                t("не указана или зарезервирована", "unset or reserved")
            );
        }
        let yes_no = |value| {
            if value {
                t("заявлен", "declared")
            } else {
                t("не заявлен", "not declared")
            }
        };
        let _ = writeln!(
            s,
            "{}\n  ASLR: {}   DEP/NX: {}   CFG: {}\n  High entropy VA: {}\n{}",
            t(
                "Флаги защиты в заголовке (не подтверждают состояние при запуске):",
                "Declared mitigation flags (not verified runtime settings):"
            ),
            yes_no(pe.aslr_declared),
            yes_no(pe.nx_declared),
            yes_no(pe.cfg_declared),
            yes_no(pe.high_entropy_va_declared),
            t(
                "Наличие или отсутствие флага не определяет безопасность.",
                "A flag's presence or absence does not determine safety."
            )
        );
        let cert = match pe.certificate_state {
            TableState::Absent => t("не заявлена в заголовке", "not declared in headers"),
            TableState::Present => t(
                "структура заголовков записей распознана",
                "record-header structure recognized",
            ),
            TableState::OutsidePrefix => t(
                "заявлена; записи вне проверенного префикса",
                "declared; records outside inspected prefix",
            ),
            TableState::Malformed => t(
                "заявленный диапазон или записи некорректны",
                "invalid declared range or records",
            ),
            TableState::LimitReached => t(
                "достигнут лимит записей; частичная проверка",
                "record limit reached; partial inspection",
            ),
            TableState::ReadError => t(
                "ошибка чтения; структура не подтверждена",
                "read error; structure not confirmed",
            ),
        };
        let _ = writeln!(
            s,
            "{}  {cert}. {}",
            t("Таблица сертификата:", "Certificate table:"),
            t(
                "Authenticode, доверие к издателю и цепочка не проверялись.",
                "Authenticode, publisher trust, and certificate chain were not verified."
            )
        );
        if let Some((offset, size)) = pe.certificate_range {
            let _ = writeln!(
                s,
                "  {} {offset}, {} {size} {}",
                t("Заявленное смещение:", "Declared offset:"),
                t("размер:", "size:"),
                t("байт", "bytes")
            );
        }
        let _ = writeln!(
            s,
            "{} {}",
            t("Импорт библиотек:", "Library imports:"),
            match pe.import_state {
                TableState::Absent => t("таблица не заявлена", "directory not declared"),
                TableState::Present => t(
                    "записи прочитаны в пределах бюджета метаданных",
                    "entries read within metadata budget"
                ),
                TableState::OutsidePrefix => t(
                    "частично: диапазон вне префикса",
                    "partial: range outside prefix"
                ),
                TableState::Malformed => t(
                    "частично: некорректный или неподдерживаемый диапазон",
                    "partial: malformed or unsupported range"
                ),
                TableState::LimitReached => t(
                    "частично: лимит 128 дескрипторов",
                    "partial: 128-descriptor or metadata budget limit"
                ),
                TableState::ReadError =>
                    t("частично: ошибка чтения", "partial: metadata read error"),
            }
        );
        for library in &pe.import_libraries {
            let _ = writeln!(s, "  • {library}");
        }
        let _ = writeln!(
            s,
            "{}",
            t(
                "Перечень заявленных библиотек не описывает фактические действия файла.",
                "Declared libraries do not describe actual file behavior."
            )
        );
        let _ = writeln!(
            s,
            "\n{}\n{}",
            t("ТАБЛИЦА СЕКЦИЙ PE", "PE SECTION TABLE"),
            t(
                "R/W/X — заявленные права; энтропия секции только для полного диапазона в префиксе.",
                "R/W/X — declared permissions; section entropy only for complete ranges within prefix."
            )
        );
        let executable = pe.section_details.iter().filter(|p| p.execute).count();
        let writable = pe.section_details.iter().filter(|p| p.write).count();
        let both = pe
            .section_details
            .iter()
            .filter(|p| p.write && p.execute)
            .count();
        let _ = writeln!(
            s,
            "{}: X={executable}, W={writable}, W+X={both}. {}",
            t("Заявленные права секций", "Declared section permissions"),
            t(
                "Флаги не подтверждают фактические права памяти при запуске.",
                "Flags do not establish actual runtime memory permissions."
            )
        );
        for section in &pe.section_details {
            let name = if section.name.is_empty() {
                t("(без имени)", "(unnamed)")
            } else {
                &section.name
            };
            let entropy = section
                .entropy_hundredths
                .map(entropy_label)
                .unwrap_or_else(|| t("нет данных", "unavailable").into());
            let perms: String = [
                (section.read, 'R'),
                (section.write, 'W'),
                (section.execute, 'X'),
            ]
            .into_iter()
            .map(|(on, c)| if on { c } else { '-' })
            .collect();
            let _ = writeln!(
                s,
                "  {name}  [{perms}] RVA=0x{:X}  {}=0x{:X}  {}={}  {}={}  H={entropy}",
                section.virtual_address,
                t("смещение", "offset"),
                section.raw_offset,
                t("файл", "raw"),
                section.raw_size,
                t("вирт.", "virtual"),
                section.virtual_size
            );
        }
        if !pe.notes.is_empty() {
            let _ = writeln!(
                s,
                "{}:",
                t(
                    "Наблюдения структуры (не вердикт)",
                    "Structural observations (not a verdict)"
                )
            );
            for note in &pe.notes {
                let text = match note {
                    PeNote::UnusualAlignment => t(
                        "Необычное выравнивание секций или заголовка.",
                        "Unusual header or section alignment.",
                    ),
                    PeNote::VirtualRangeOutsideImage => t(
                        "Заявленный виртуальный диапазон вне образа.",
                        "Declared virtual range outside image.",
                    ),
                    PeNote::OverlappingVirtualSections => t(
                        "Виртуальные диапазоны секций пересекаются.",
                        "Virtual section ranges overlap.",
                    ),
                    PeNote::EntryPointOutsideExecutableSection => t(
                        "Точка входа не подтверждена как адрес в заявленной исполняемой секции.",
                        "Entry point is not confirmed within a declared executable section.",
                    ),
                    PeNote::EntryPointNotRawBacked => t(
                        "Точка входа в виртуальном диапазоне без файловых байтов.",
                        "Entry point in a virtual-only range without file-backed bytes.",
                    ),
                    PeNote::EntryPointAmbiguous => t(
                        "Точка входа неоднозначна из-за пересекающихся виртуальных диапазонов.",
                        "Entry point mapping is ambiguous due to overlapping virtual ranges.",
                    ),
                    PeNote::WritableExecutableSection => t(
                        "Секция допускает и запись, и исполнение. Это встречается у легитимных программ.",
                        "A section declares both write and execute; this can occur in legitimate programs.",
                    ),
                };
                let _ = writeln!(s, "  • {text}");
            }
        }
        if let Some(overlay) = &pe.overlay {
            let _ = writeln!(
                s,
                "\n{}\n{} 0x{:X}; {} {} {}",
                t("ДАННЫЕ ПОСЛЕ ФАЙЛОВЫХ СЕКЦИЙ", "PE OVERLAY"),
                t("Смещение:", "Offset:"),
                overlay.offset,
                t("размер:", "size:"),
                overlay.size,
                t("байт", "bytes")
            );
            if let (Some(cert), Some(other)) = (
                overlay.declared_certificate_bytes,
                overlay.bytes_outside_declared_certificate,
            ) {
                let _ = writeln!(
                    s,
                    "{}: {cert} {}; {}: {other} {}. {}",
                    t(
                        "Пересечение с заявленным диапазоном сертификата",
                        "Intersection with declared certificate range"
                    ),
                    t("байт", "bytes"),
                    t("вне этого диапазона", "outside that range"),
                    t("байт", "bytes"),
                    t(
                        "Физическое пересечение не подтверждает действительность подписи.",
                        "Physical overlap does not establish signature validity."
                    )
                );
            } else {
                let _ = writeln!(
                    s,
                    "{}",
                    t(
                        "Состав данных после секций не определён из-за некорректного диапазона/структуры сертификата.",
                        "Overlay partition is undetermined due to invalid certificate range or structure."
                    )
                );
            }
            let magic = match overlay.leading_magic {
                OverlayMagic::NotRead => t("не прочитано", "not read"),
                OverlayMagic::Mz => "MZ",
                OverlayMagic::Zip => "ZIP",
                OverlayMagic::Pdf => "PDF",
                OverlayMagic::Elf => "ELF",
                OverlayMagic::Gzip => "GZIP",
                OverlayMagic::SevenZip => "7z",
                OverlayMagic::Rar => "RAR",
                OverlayMagic::Other => t(
                    "нет совпадения по поддерживаемым сигнатурам",
                    "no supported magic match",
                ),
            };
            let _ = writeln!(
                s,
                "{}: {magic}. {}",
                t("Начальные байты", "Leading bytes"),
                t(
                    "Вложенные объекты не извлекались и не проверялись как самостоятельные файлы.",
                    "Nested objects were not extracted or validated as standalone files."
                )
            );
            let entropy = overlay
                .sample_entropy_hundredths
                .map(entropy_label)
                .unwrap_or_else(|| t("нет данных", "unavailable").into());
            let _ = writeln!(
                s,
                "{}: {} / {} {} · {} {entropy}. {}",
                t("Выборка после секций", "Overlay sample"),
                overlay.sample_bytes,
                overlay.size,
                t("байт", "bytes"),
                t("энтропия:", "entropy:"),
                if overlay.sample_complete {
                    t("Прочитан полный диапазон.", "Complete range read.")
                } else {
                    t(
                        "Ограниченная выборка начала и конца (до 128 КиБ); не полный диапазон.",
                        "Bounded head/tail sample (up to 128 KiB); not the complete range.",
                    )
                }
            );
            if overlay.sample_state != TableState::Present {
                let _ = writeln!(
                    s,
                    "{}",
                    t(
                        "Выборочное чтение не завершено из-за ошибки или лимита метаданных.",
                        "Sample reading incomplete due to read error or metadata limit."
                    )
                );
            }
            let _ = writeln!(
                s,
                "{}",
                t(
                    "Данные после секций могут быть обычной подписью, символами отладки или установочным содержимым. Наличие данных и энтропия выборки не подтверждают вредоносность, шифрование или упаковку.",
                    "Data after sections may be an ordinary signature, debug symbols or installer content. Presence and sampled entropy do not establish maliciousness, encryption, or packing."
                )
            );
        }
    }
    s.push_str(&disassembly_findings(l, r, true));
    if let Some(zip) = &r.zip_inventory {
        let status = match zip.status {
            ZipStatus::Complete => t(
                "записи центрального каталога прочитаны",
                "central directory entries read",
            ),
            ZipStatus::PartialLimit => t(
                "частично: достигнут лимит записей/байтов",
                "partial: entry/byte budget reached",
            ),
            ZipStatus::UnsupportedZip64 => t(
                "неполный результат: ZIP64 не поддерживается",
                "incomplete: ZIP64 not supported",
            ),
            ZipStatus::UnsupportedMultiDisk => t(
                "неполный результат: многотомный ZIP не поддерживается",
                "incomplete: multi-disk ZIP not supported",
            ),
            ZipStatus::UnsupportedDirectory => t(
                "структура центрального каталога не поддерживается",
                "unsupported central-directory structure",
            ),
            ZipStatus::Malformed => t(
                "некорректный или неоднозначный центральный каталог",
                "malformed or ambiguous central directory",
            ),
            ZipStatus::ReadError => t("ошибка чтения метаданных", "metadata read error"),
        };
        let _ = writeln!(
            s,
            "\n{}\n{} {status}",
            t("КАТАЛОГ ZIP", "ZIP INVENTORY"),
            t("Статус:", "Status:")
        );
        let _ = writeln!(
            s,
            "{}",
            t(
                "Только метаданные центрального каталога (до 2 МиБ и 1000 записей). Вложенные данные не распаковывались, не проверялись по CRC и не запускались.",
                "Central-directory metadata only (up to 2 MiB and 1,000 entries). Contents were not decompressed, CRC-checked, or executed."
            )
        );
        let declared = zip
            .declared_entries
            .map(|n| n.to_string())
            .unwrap_or_else(|| t("неизвестно", "unknown").into());
        let _ = writeln!(
            s,
            "{} {declared}; {} {}",
            t("Записей заявлено:", "Declared entries:"),
            t("прочитано:", "inspected:"),
            zip.inspected_entries
        );
        let _ = writeln!(
            s,
            "{} {} / {} {}",
            t(
                "Заявленные сжатые / исходные байты прочитанных записей:",
                "Declared compressed / uncompressed bytes for inspected entries:"
            ),
            zip.compressed_bytes,
            zip.uncompressed_bytes,
            t("байт", "bytes")
        );
        let _ = writeln!(
            s,
            "{} {}   {} {}",
            t("Папок:", "Directories:"),
            zip.directories,
            t("зашифрованных записей:", "encrypted entries:"),
            zip.encrypted_entries
        );
        let _ = writeln!(
            s,
            "{} {}   {} {}",
            t(
                "Потенциально небезопасных путей:",
                "Potentially unsafe paths:"
            ),
            zip.unsafe_paths,
            t("ссылок/особых объектов:", "links/special entries:"),
            zip.links_or_special
        );
        let _ = writeln!(
            s,
            "{} {}   {} {}",
            t(
                "Файлов с исполняемым/скриптовым расширением:",
                "Executable/script-looking suffixes:"
            ),
            zip.executable_suffixes,
            t("приблизительных имён:", "approximate names:"),
            zip.approximate_names
        );
        if !zip.displayed_entries.is_empty() {
            let _ = writeln!(
                s,
                "{} {} / {}. {}",
                t("Имена записей:", "Entry names:"),
                zip.displayed_entries.len(),
                zip.inspected_entries,
                t(
                    "Расширение и заявленный тип не подтверждают содержимое.",
                    "Suffix and declared type do not validate contents."
                )
            );
            for entry in &zip.displayed_entries {
                let name = if entry.name.is_empty() {
                    t("(нечитаемое имя)", "(unreadable name)")
                } else {
                    &entry.name
                };
                let kind = match entry.kind {
                    ZipEntryKind::File => t("файл", "file"),
                    ZipEntryKind::Directory => t("папка", "directory"),
                    ZipEntryKind::Link => t("ссылка", "link"),
                    ZipEntryKind::Special => t("особый объект", "special entry"),
                };
                let _ = write!(
                    s,
                    "  • {name} [{kind}] {} / {} {}",
                    entry.compressed,
                    entry.uncompressed,
                    t("байт", "bytes")
                );
                if entry.encrypted {
                    let _ = write!(s, " · {}", t("шифрование заявлено", "encryption declared"));
                }
                if entry.unsafe_path {
                    let _ = write!(s, " · {}", t("опасность пути", "path hazard"));
                }
                if entry.executable_suffix {
                    let _ = write!(
                        s,
                        " · {}",
                        t("исполняемое расширение", "executable-looking suffix")
                    );
                }
                if entry.approximate_name {
                    let _ = write!(s, " · {}", t("имя приблизительно", "approximate name"));
                }
                let _ = writeln!(s);
            }
        }
        let _ = writeln!(
            s,
            "{}",
            t(
                "Показатели заявлены архивом; отсутствие предупреждений не гарантирует безопасную распаковку.",
                "Values are archive-declared; absence of warnings does not guarantee safe extraction."
            )
        );
    }
    let _ = writeln!(
        s,
        "\n{}\n{}",
        t("ОГРАНИЧЕНИЯ АНАЛИЗА", "ANALYSIS LIMITATIONS"),
        t(
            "Динамический анализ в данной версии недоступен; файл не запускался. Подлинность подписи не удостоверялась. Результаты отражают доступные локальные и исторические сведения. Отчёт сформирован локально и не является сертификатом безопасности.",
            "Dynamic analysis is unavailable in this release; the file was not executed. Signature authenticity was not established. Results reflect available local and historical evidence. This locally generated report is not a safety certificate."
        )
    );
    let _ = writeln!(
        s,
        "\n{}",
        t(
            "Отсутствие обнаружений не означает, что файл безопасен.",
            "No detections does not mean this file is safe."
        )
    );
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    fn harmless_report() -> Report {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), b"neutral fixture").unwrap();
        crate::analysis::inspect(file.path()).unwrap()
    }
    fn report_with_hash(hash: &str) -> Report {
        // Synthetic report only: no malware file is read, copied or executed.
        let mut r = harmless_report();
        r.sha256 = hash.into();
        r.known_sample = crate::analysis::known_sample(hash);
        r
    }
    // Synthetic record only: no real sample, no invented catalog entry,
    // no network request, and no file execution.
    fn synthetic_behavior_record(
        classification: crate::signatures::Classification,
        effects: Option<Vec<crate::signatures::Effect>>,
    ) -> crate::signatures::AdvisorySignature {
        use crate::signatures::{AdvisorySignature, Behavior, Evidence};
        AdvisorySignature {
            sha256: "a".repeat(64),
            label: "Synthetic report-render fixture".into(),
            classification,
            family: None,
            source_id: "SYNTHETIC-TEST".into(),
            source_date: "2026-12-31".into(),
            source_url: "https://www.cisa.gov/sites/default/files/synthetic-test.pdf".into(),
            source_location: "Synthetic identity test location".into(),
            evidence: Evidence::MalwareAnalysisReport,
            behavior: effects.map(|effects| Behavior {
                effects,
                source_location: "Synthetic behavior test location".into(),
            }),
        }
    }
    #[test]
    fn raw_scanner_exits_preserve_codes_and_absence() {
        for l in [Lang::Ru, Lang::En] {
            let out = describe_raw_scanner_exits(l, [Some(2), None, Some(-1), Some(0)]);
            assert!(out.contains("Microsoft Defender: 2"));
            assert!(out.contains(&format!(
                "ClamAV: {}",
                l.t("код не получен", "no exit code observed")
            )));
            assert!(out.contains("ESET: -1") && out.contains("Dr.Web: 0"));
            assert!(out.contains(l.t(
                "stdout/stderr сканеров не сохраняется",
                "stdout/stderr is not retained"
            )));
        }
    }

    #[test]
    fn documented_behavior_renders_only_high_level_effects_with_provenance() {
        use crate::signatures::{Classification as C, Effect as F};
        let effects = vec![
            F::FileEncryption,
            F::DataDestruction,
            F::DataTheft,
            F::CredentialTheft,
            F::RemoteAccess,
            F::AdditionalPayloads,
            F::Persistence,
            F::LogTampering,
            F::ServiceDisruption,
            F::ProxyTraffic,
            F::ResourceAbuse,
            F::SystemDiscovery,
        ];
        let record = synthetic_behavior_record(C::IncidentMalware, Some(effects.clone()));
        for l in [Lang::Ru, Lang::En] {
            let out = public_signature_details(l, &record);
            assert!(out.contains(l.t("ВОЗМОЖНЫЕ ПОСЛЕДСТВИЯ", "POTENTIAL CONSEQUENCES")));
            assert!(out.contains(l.t(
                "а не наблюдения на текущем устройстве",
                "not observations on the current device"
            )));
            assert!(
                out.contains("Synthetic behavior test location")
                    && out.contains("Synthetic identity test location")
            );
            assert_eq!(out.matches(&record.source_url).count(), 1);
            for &effect in &effects {
                assert!(out.contains(effect_explanation(l, effect)));
            }
            assert!(!out.contains(l.t(
                "нет отдельного подтверждённого описания",
                "no separately source-reported effects"
            )));
        }
    }
    #[test]
    fn behavior_absence_and_incident_class_are_unknown_not_invented() {
        use crate::signatures::{Classification as C, Effect as F};
        let record = synthetic_behavior_record(C::IncidentMalware, None);
        for l in [Lang::Ru, Lang::En] {
            let out = public_signature_details(l, &record);
            assert!(out.contains(l.t(
                "конкретные действия этого файла неизвестны",
                "this file's specific actions are unknown"
            )));
            assert!(!out.contains(effect_explanation(l, F::CredentialTheft)));
            assert!(!out.contains(effect_explanation(l, F::FileEncryption)));
            assert!(!out.contains("Synthetic behavior test location"));
            assert!(out.contains(&record.source_url));
        }
    }
    #[test]
    fn exact_metadata_selects_conditional_remediation_without_runtime_inference() {
        use crate::signatures::{Classification as C, Effect as F};
        let damage = Box::leak(Box::new(synthetic_behavior_record(
            C::Ransomware,
            Some(vec![F::FileEncryption, F::DataDestruction]),
        )));
        let credentials = Box::leak(Box::new(synthetic_behavior_record(
            C::InformationStealer,
            Some(vec![F::CredentialTheft]),
        )));
        let remote = Box::leak(Box::new(synthetic_behavior_record(
            C::Backdoor,
            Some(vec![F::RemoteAccess, F::Persistence]),
        )));
        for l in [Lang::Ru, Lang::En] {
            let d = known_sample_precautions(l, KnownSampleId::PublicAdvisory(damage));
            let c = known_sample_precautions(l, KnownSampleId::PublicAdvisory(credentials));
            let b = known_sample_precautions(l, KnownSampleId::PublicAdvisory(remote));
            assert!(d.contains(l.t("резервные копии", "backups")));
            assert!(
                c.contains(l.t("пароли", "passwords"))
                    && !c.contains(l.t("резервные копии", "backups"))
            );
            assert!(b.contains(l.t("проверить всю систему", "assess the whole system")));
            assert!(d.contains(l.t("При подозрении на запуск", "If execution")));
            assert!(c.contains(l.t("если файл уже запускался", "if the file ran")));
            assert!(b.contains(l.t("При подозрении", "If unauthorized access is suspected")));
        }
    }

    #[test]
    fn script_vocabulary_is_contextual_and_not_a_behavior_verdict() {
        use crate::analysis::{
            ScriptCombination as C, ScriptDeclaration as D, ScriptFamily as F,
            ScriptIndicator as I, TextEncoding as E, TextInspection, TextStatus as S,
        };
        let mut r = harmless_report();
        r.text_inspection = Some(TextInspection {
            encoding: E::Utf8,
            status: S::Complete,
            inspected_bytes: r.size as usize,
            extension_family: None,
            declaration_family: None,
            declaration: None,
            script_vocabulary_checked: false,
            indicators: vec![],
            combinations: vec![],
        });
        assert_eq!(
            assessment_level(
                &r,
                None,
                Defender::NotRun,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun
            ),
            EvidenceLevel::Insufficient
        );
        let x = r.text_inspection.as_mut().unwrap();
        x.extension_family = Some(F::PowerShell);
        x.declaration_family = Some(F::PowerShell);
        x.declaration = Some(D::PowerShellRequires);
        x.script_vocabulary_checked = true;
        x.indicators = vec![I::Network, I::Process];
        x.combinations = vec![C::NetworkAndProcess];
        assert_eq!(
            assessment_level(
                &r,
                None,
                Defender::NotRun,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun
            ),
            EvidenceLevel::StaticIndicators
        );
        for l in [Lang::Ru, Lang::En] {
            for report in [
                render(
                    l,
                    &r,
                    None,
                    Defender::NotRun,
                    Clam::NotRun,
                    Eset::NotRun,
                    DrWeb::NotRun,
                ),
                render_overview(
                    l,
                    &r,
                    None,
                    Defender::NotRun,
                    Clam::NotRun,
                    Eset::NotRun,
                    DrWeb::NotRun,
                ),
            ] {
                assert!(report.contains(l.t("ТЕКСТ И СЦЕНАРИИ", "TEXT & SCRIPTS")));
                assert!(
                    report
                        .contains(l.t("Совместное совпадение словаря", "Vocabulary co-occurrence"))
                );
                assert!(report.contains(l.t("Код не выполнялся", "No code was executed")));
                assert!(report.contains(l.t("Изучать его следует как текст", "Review it as text")));
                assert!(!report.contains(EvidenceLevel::LocalDetection.headline(l)));
            }
        }
    }
    #[test]
    fn shortcut_flags_are_metadata_and_not_target_inspection() {
        use crate::analysis::{ShellLinkInspection, ShellLinkStatus as S};
        let mut r = harmless_report();
        r.kind = Kind::ShellLink;
        r.shell_link = Some(ShellLinkInspection {
            status: S::LengthChecked,
            inspected_bytes: 30,
            header_flags: Some(0x0082),
            target_id_list: false,
            link_info: true,
            relative_path: false,
            working_directory: false,
            arguments: true,
            icon_location: false,
            unicode_strings: true,
            network_location_declared: Some(true),
            argument_characters: Some(4),
            reserved_nonzero: false,
        });
        assert_eq!(
            assessment_level(
                &r,
                None,
                Defender::NotRun,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun
            ),
            EvidenceLevel::Insufficient
        );
        for l in [Lang::Ru, Lang::En] {
            let full = render(
                l,
                &r,
                None,
                Defender::NotRun,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun,
            );
            let brief = render_overview(
                l,
                &r,
                None,
                Defender::NotRun,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun,
            );
            assert!(full.contains("0x00000082") && !brief.contains("0x00000082"));
            for report in [full, brief] {
                assert!(report.contains(l.t("ЯРЛЫК WINDOWS", "WINDOWS SHORTCUT")));
                assert!(report.contains(l.t(
                    "действительность ярлыка не подтверждена",
                    "shortcut validity is not established"
                )));
                assert!(report.contains(l.t(
                    "целевой файл не открывался",
                    "the target file was not opened"
                )));
            }
        }
        r.shell_link.as_mut().unwrap().status = S::Malformed;
        assert_eq!(
            assessment_level(
                &r,
                None,
                Defender::NotRun,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun
            ),
            EvidenceLevel::StaticIndicators
        );
    }

    #[test]
    fn trust_block_is_never_scan_success_and_remediation_is_early() {
        let r = harmless_report();
        let tally = local_tally(
            Defender::TrustUnconfirmed,
            Clam::NoAlert,
            Eset::NotRun,
            DrWeb::CleanupFailed,
        );
        assert_eq!(tally.trust_unconfirmed, 1);
        assert_eq!(tally.no_alert, 1);
        assert_eq!(tally.not_requested, 1);
        assert_eq!(tally.cleanup_failed, 1);
        assert_eq!(tally.detected, 0);
        for l in [Lang::Ru, Lang::En] {
            for report in [
                render(
                    l,
                    &r,
                    None,
                    Defender::TrustUnconfirmed,
                    Clam::TrustUnconfirmed,
                    Eset::TrustUnconfirmed,
                    DrWeb::TrustUnconfirmed,
                ),
                render_overview(
                    l,
                    &r,
                    None,
                    Defender::TrustUnconfirmed,
                    Clam::TrustUnconfirmed,
                    Eset::TrustUnconfirmed,
                    DrWeb::TrustUnconfirmed,
                ),
            ] {
                assert!(report.contains(EvidenceLevel::Incomplete.headline(l)));
                assert_eq!(
                    report
                        .matches(l.t("сканер не запускался", "scanner was not launched"))
                        .count(),
                    4
                );
                assert!(report.contains(l.t(
                    "Актуальный отзыв сертификата не проверяется",
                    "Current certificate revocation is not checked"
                )));
                assert!(
                    report.find(l.t("РЕКОМЕНДАЦИИ", "RECOMMENDATIONS")).unwrap()
                        < report
                            .find(l.t("РЕЗУЛЬТАТЫ АНТИВИРУСНОЙ ПРОВЕРКИ", "ANTIVIRUS RESULTS"))
                            .unwrap()
                );
            }
        }
    }
    #[test]
    fn imported_negative_cannot_raise_headline_and_live_positive_outranks_ambiguous_code() {
        let r = harmless_report();
        let mut rep = Reputation {
            source: Source::Imported,
            sha256: r.sha256.clone(),
            analyzed_unix: None,
            timestamp_status: TimestampStatus::Missing,
            engines: vec![crate::reputation::Engine {
                name: "Test".into(),
                category: Category::Undetected,
                result: None,
            }],
        };
        let assess = |p: &Reputation, d: Defender| {
            assessment_level(&r, Some(p), d, Clam::NotRun, Eset::NotRun, DrWeb::NotRun)
        };
        assert_eq!(assess(&rep, Defender::NotRun), EvidenceLevel::Insufficient);
        rep.source = Source::VirusTotal;
        assert_eq!(assess(&rep, Defender::NotRun), EvidenceLevel::NoAlerts);
        rep.engines[0].category = Category::Malicious;
        assert_eq!(
            assess(&rep, Defender::AlertOrFailure),
            EvidenceLevel::HistoricalMalicious
        );
        rep.source = Source::Imported;
        assert_eq!(
            assess(&rep, Defender::AlertOrFailure),
            EvidenceLevel::LocalAlert
        );
    }

    #[test]
    fn parsed_import_categories_are_declared_dependencies_not_a_detection() {
        let mut r = harmless_report();
        let mut bytes = vec![0u8; 0x400];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        for (at, value) in [
            (0x84, 0x8664u16),
            (0x86, 1),
            (0x94, 240),
            (0x96, 2),
            (0x98, 0x20b),
            (0x98 + 68, 3),
        ] {
            bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
        }
        for (at, value) in [
            (0x98 + 32, 0x1000u32),
            (0x98 + 36, 0x200),
            (0x98 + 56, 0x2000),
            (0x98 + 60, 0x200),
            (0x98 + 240 + 8, 0x180),
            (0x98 + 240 + 12, 0x1000),
            (0x98 + 240 + 16, 0x200),
            (0x98 + 240 + 20, 0x200),
            (0x98 + 240 + 36, 0x60000020),
        ] {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        let mut pe = crate::analysis::parse_pe_detailed(&bytes, bytes.len() as u64).unwrap();
        pe.import_functions = crate::analysis::PeImportFunctions {
            status: TableState::Present,
            named_entries: 2,
            ordinal_entries: 1,
            libraries_without_lookup: 1,
            observations: vec![crate::analysis::ImportObservation {
                library: "WINHTTP.dll".into(),
                function: "WinHttpOpen".into(),
                class: ImportClass::Network,
            }],
        };
        r.pe = Some(pe);
        assert_eq!(
            assessment_level(
                &r,
                None,
                Defender::NotRun,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun
            ),
            EvidenceLevel::Insufficient
        );
        for l in [Lang::Ru, Lang::En] {
            let full = render(
                l,
                &r,
                None,
                Defender::NotRun,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun,
            );
            let brief = render_overview(
                l,
                &r,
                None,
                Defender::NotRun,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun,
            );
            assert!(
                full.contains("WINHTTP.dll!WinHttpOpen")
                    && !brief.contains("WINHTTP.dll!WinHttpOpen")
            );
            for text in [brief, full] {
                assert!(text.contains(l.t("ИМПОРТ ФУНКЦИЙ PE", "PE FUNCTION IMPORTS")));
                assert!(
                    text.contains(l.t("не доказывают вызов функций", "not observed API calls"))
                );
                assert!(text.contains(l.t(
                    "библиотек без доступной таблицы поиска: 1",
                    "libraries without lookup: 1"
                )));
            }
        }
    }

    #[test]
    fn zip_local_inconsistency_and_incomplete_coverage_are_distinct() {
        let dir = tempfile::tempdir().unwrap();
        let zip = dir.path().join("empty.zip");
        let mut bytes = b"PK\x05\x06".to_vec();
        bytes.extend([0u8; 18]);
        std::fs::write(&zip, bytes).unwrap();
        let mut r = crate::analysis::inspect(&zip).unwrap();
        let z = r.zip_inventory.as_mut().unwrap();
        z.inspected_entries = 3;
        z.local_headers.status = ZipLocalStatus::Inconsistent;
        z.local_headers.checked_entries = 2;
        z.local_headers.consistent_entries = 1;
        z.local_headers.mismatched_entries = 1;
        z.path_collisions = 1;
        z.large_expansion_entries = 1;
        assert_eq!(
            assessment_level(
                &r,
                None,
                Defender::NotRun,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun
            ),
            EvidenceLevel::StaticIndicators
        );
        for l in [Lang::Ru, Lang::En] {
            for text in [
                render(
                    l,
                    &r,
                    None,
                    Defender::NotRun,
                    Clam::NotRun,
                    Eset::NotRun,
                    DrWeb::NotRun,
                ),
                render_overview(
                    l,
                    &r,
                    None,
                    Defender::NotRun,
                    Clam::NotRun,
                    Eset::NotRun,
                    DrWeb::NotRun,
                ),
            ] {
                assert!(text.contains(l.t(
                    "Объём локальных проверок неполон",
                    "Local-header coverage is incomplete"
                )));
                assert!(text.contains(l.t("Коллизии путей: 1", "Path collisions: 1")));
                assert!(text.contains(l.t(
                    "не доказательство ZIP-бомбы",
                    "does not establish a ZIP bomb"
                )));
                assert!(text.contains(l.t("CRC содержимого", "payload CRC")));
            }
        }
    }

    #[test]
    fn public_signature_provenance_and_no_fabricated_av_count() {
        let digest = "0b5b31af5956158bfbd14f6cbf4f1bca23c5d16a40dbf3758f3289146c565f43";
        let r = report_with_hash(digest);
        assert!(matches!(
            known_sample_id(digest),
            Some(KnownSampleId::PublicAdvisory(_))
        ));
        assert_eq!(
            known_sample_id(digest)
                .unwrap()
                .historical_detection_count(),
            None
        );
        for l in [Lang::Ru, Lang::En] {
            for text in [
                render(
                    l,
                    &r,
                    None,
                    Defender::NotRun,
                    Clam::NotRun,
                    Eset::NotRun,
                    DrWeb::NotRun,
                ),
                render_overview(
                    l,
                    &r,
                    None,
                    Defender::NotRun,
                    Clam::NotRun,
                    Eset::NotRun,
                    DrWeb::NotRun,
                ),
            ] {
                assert!(text.contains(EvidenceLevel::KnownSample.headline(l)));
                assert!(
                    text.contains("Akira")
                        && text.contains("AA24-109A")
                        && text.contains("2024-04-18")
                );
                assert!(text.contains("https://www.cisa.gov/sites/default/files/2024-04/aa24-109a-stopransomware-akira-ransomware_2.pdf"));
                assert!(!text.contains("42/70") && !text.contains("46/70"));
                assert!(!text.contains(l.t(
                    "Историческая проверка VirusTotal этого SHA",
                    "Historical VirusTotal check of this SHA"
                )));
                assert!(!text.contains(l.t(
                    "Похитители учётных данных могут",
                    "Credential stealers may collect"
                )));
                assert!(
                    text.contains(l.t("это не новый скан", "not a fresh CISA or VirusTotal scan"))
                        || text.contains(
                            l.t("Это не новый скан", "not a fresh CISA or VirusTotal scan")
                        )
                );
            }
            let db = describe_database(l);
            let catalog = crate::signatures::catalog().unwrap();
            assert!(db.contains(catalog.version()));
            assert!(
                db.contains(
                    &(catalog.count() + crate::signatures::LEGACY_HASHES.len()).to_string()
                )
            );
            assert!(db.contains(&catalog.count().to_string()));
            let harmless = harmless_report();
            let brief = render_overview(
                l,
                &harmless,
                None,
                Defender::NotRun,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun,
            );
            assert!(brief.contains(l.t("совпадения нет", "no match")));
            assert!(brief.contains(l.t(
                "отсутствие совпадения не подтверждает безопасность",
                "no match does not establish safety"
            )));
            assert_eq!(
                assessment_level(
                    &harmless,
                    None,
                    Defender::NotRun,
                    Clam::NotRun,
                    Eset::NotRun,
                    DrWeb::NotRun
                ),
                EvidenceLevel::Insufficient
            );
        }
    }
    #[test]
    fn disassembly_overview_reports_limits_and_full_lists_observations() {
        // Synthetic evidence from ordinary static x86 instruction names only.
        let mut r = harmless_report();
        use crate::disasm::{
            DisasmReport, DisasmStatus, FlowClass, InstructionObservation, SectionSample,
            StopReason,
        };
        let entry = InstructionObservation {
            rva: 0x1000,
            length: 1,
            mnemonic: "ret".into(),
            flow: FlowClass::Return,
        };
        let section = InstructionObservation {
            rva: 0x2000,
            length: 1,
            mnemonic: "nop".into(),
            flow: FlowClass::Sequential,
        };
        r.disassembly = Some(DisasmReport {
            status: DisasmStatus::Available,
            bitness: Some(64),
            entry_rva: 0x1000,
            file_offset: Some(0x200),
            window_bytes: 256,
            decoded_bytes: 1,
            instructions: vec![entry.clone()],
            stop: Some(StopReason::TerminalTransfer),
            executable_raw_sections: 3,
            section_samples_omitted: 1,
            section_samples: vec![
                SectionSample {
                    section_name: ".text".into(),
                    rva: 0x1000,
                    file_offset: 0x200,
                    status: DisasmStatus::Available,
                    window_bytes: 256,
                    decoded_bytes: 1,
                    instructions: vec![entry],
                    stop: Some(StopReason::TerminalTransfer),
                    entry_reused: true,
                },
                SectionSample {
                    section_name: ".code".into(),
                    rva: 0x2000,
                    file_offset: 0x400,
                    status: DisasmStatus::Available,
                    window_bytes: 1,
                    decoded_bytes: 1,
                    instructions: vec![section],
                    stop: Some(StopReason::WindowEnd),
                    entry_reused: false,
                },
            ],
        });
        for l in [Lang::Ru, Lang::En] {
            let brief = render_overview(
                l,
                &r,
                None,
                Defender::NotRun,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun,
            );
            let full = render(
                l,
                &r,
                None,
                Defender::NotRun,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun,
            );
            assert!(brief.contains(l.t("пропущено по лимиту: 1", "omitted by limit: 1")));
            assert!(!brief.contains("0x00001000 | 1 | ret"));
            assert!(full.contains("0x00001000 | 1 | ret") && full.contains("0x00002000 | 1 | nop"));
            assert_eq!(full.matches("0x00001000 | 1 | ret").count(), 1);
            assert!(full.contains(l.t("Окна могут перекрываться", "Windows may overlap")));
            assert!(full.contains(l.t("код не запускался", "code was not executed")));
            assert_eq!(
                assessment_level(
                    &r,
                    None,
                    Defender::NotRun,
                    Clam::NotRun,
                    Eset::NotRun,
                    DrWeb::NotRun
                ),
                EvidenceLevel::Insufficient
            );
        }
    }
    #[test]
    fn pe_table_limits_visible_without_changing_detection_hierarchy() {
        let mut r = harmless_report();
        // Inert PE-shaped fixture with one zero-filled raw section, no code.
        let mut bytes = vec![0u8; 0x400];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        for (at, value) in [
            (0x84, 0x8664u16),
            (0x86, 1),
            (0x94, 240),
            (0x96, 2),
            (0x98, 0x20b),
            (0x98 + 68, 3),
        ] {
            bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
        }
        for (at, value) in [
            (0x98 + 32, 0x1000u32),
            (0x98 + 36, 0x200),
            (0x98 + 56, 0x2000),
            (0x98 + 60, 0x200),
            (0x98 + 240 + 8, 0x180),
            (0x98 + 240 + 12, 0x1000),
            (0x98 + 240 + 16, 0x200),
            (0x98 + 240 + 20, 0x200),
            (0x98 + 240 + 36, 0x60000020),
        ] {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        let mut pe = crate::analysis::parse_pe_detailed(&bytes, bytes.len() as u64).unwrap();
        assert!(pe.notes.is_empty());
        pe.certificate_state = TableState::OutsidePrefix;
        pe.import_state = TableState::LimitReached;
        r.pe = Some(pe);
        assert!(!has_structural_findings(&r));
        for l in [Lang::Ru, Lang::En] {
            for report in [
                render(
                    l,
                    &r,
                    None,
                    Defender::NoAlert,
                    Clam::NotRun,
                    Eset::NotRun,
                    DrWeb::NotRun,
                ),
                render_overview(
                    l,
                    &r,
                    None,
                    Defender::NoAlert,
                    Clam::NotRun,
                    Eset::NotRun,
                    DrWeb::NotRun,
                ),
            ] {
                assert!(report.contains(l.t("Неполные метаданные PE", "Incomplete PE metadata")));
                assert!(report.contains(l.t(
                    "таблица сертификата — вне проверенного диапазона",
                    "certificate table — outside inspected range"
                )));
                assert!(report.contains(l.t(
                    "импорт библиотек — достигнут предел разбора",
                    "library imports — parsing limit reached"
                )));
                assert!(
                    report.contains(l.t("не обнаружение вредоносности", "not a malware detection"))
                );
                assert!(report.contains(EvidenceLevel::NoAlerts.headline(l)));
                assert!(!report.contains(EvidenceLevel::StaticIndicators.headline(l)));
            }
            assert!(
                render_overview(
                    l,
                    &r,
                    None,
                    Defender::NotRun,
                    Clam::NotRun,
                    Eset::Detected,
                    DrWeb::NotRun
                )
                .contains(EvidenceLevel::LocalDetection.headline(l))
            );
        }
    }
    #[test]
    fn filename_observation_is_not_a_malware_verdict_in_either_view() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("invoice.pdf.exe");
        std::fs::write(&path, b"educational harmless text").unwrap();
        let r = crate::analysis::inspect(&path).unwrap();
        assert_eq!(
            assessment_level(
                &r,
                None,
                Defender::NotRun,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun
            ),
            EvidenceLevel::StaticIndicators
        );
        for l in [Lang::Ru, Lang::En] {
            for report in [
                render(
                    l,
                    &r,
                    None,
                    Defender::NotRun,
                    Clam::NotRun,
                    Eset::NotRun,
                    DrWeb::NotRun,
                ),
                render_overview(
                    l,
                    &r,
                    None,
                    Defender::NotRun,
                    Clam::NotRun,
                    Eset::NotRun,
                    DrWeb::NotRun,
                ),
            ] {
                assert!(report.contains(l.t("двойное расширение", "double extension")));
                assert!(report.contains(l.t(
                    "не доказательство вредоносности",
                    "not proof of maliciousness"
                )));
                assert!(report.contains(EvidenceLevel::StaticIndicators.headline(l)));
                assert!(!report.contains(EvidenceLevel::KnownSample.headline(l)));
            }
        }
    }
    #[test]
    fn fourth_engine_is_independent_and_never_invents_a_family() {
        let r = harmless_report();
        assert_eq!(
            assessment_level(
                &r,
                None,
                Defender::NotRun,
                Clam::Unavailable,
                Eset::Unavailable,
                DrWeb::Detected
            ),
            EvidenceLevel::LocalDetection
        );
        assert_eq!(
            assessment_level(
                &r,
                None,
                Defender::NotRun,
                Clam::Unavailable,
                Eset::Unavailable,
                DrWeb::Incomplete
            ),
            EvidenceLevel::Incomplete
        );
        assert_eq!(
            assessment_level(
                &r,
                None,
                Defender::NotRun,
                Clam::Unavailable,
                Eset::Unavailable,
                DrWeb::NoAlert
            ),
            EvidenceLevel::NoAlerts
        );
        for lang in [Lang::Ru, Lang::En] {
            for text in [
                render(
                    lang,
                    &r,
                    None,
                    Defender::NotRun,
                    Clam::Unavailable,
                    Eset::Unavailable,
                    DrWeb::Detected,
                ),
                render_overview(
                    lang,
                    &r,
                    None,
                    Defender::NotRun,
                    Clam::Unavailable,
                    Eset::Unavailable,
                    DrWeb::Detected,
                ),
            ] {
                assert!(text.contains(EvidenceLevel::LocalDetection.headline(lang)));
                assert!(text.lines().any(|line| line.starts_with("Dr.Web:")
                    && line.to_lowercase().contains(lang.t("обнаруж", "detection"))));
                assert!(text.lines().any(|line| line.starts_with("ESET:")
                    && line.contains(lang.t("недоступен", "unavailable"))));
                assert!(!text.contains("SalatStealer"));
            }
        }
    }
    #[test]
    fn formal_report_identity_and_scope_match_both_views() {
        let mut r =
            report_with_hash("73a5aa8f7e8f8efe47b0bdeb6d567ef6298052496d392c0d618b29c8aac059ef");
        r.filename = "NacreVPN-Setup.exe".into();
        r.analyzed_unix = 1_735_689_600;
        r.size = 123_456;
        for l in [Lang::Ru, Lang::En] {
            let full = render(
                l,
                &r,
                None,
                Defender::NotRun,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun,
            );
            let overview = render_overview(
                l,
                &r,
                None,
                Defender::NotRun,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun,
            );
            for text in [&full, &overview] {
                assert!(text.starts_with(l.t("ОТЧЁТ ОБ АНАЛИЗЕ ФАЙЛА", "FILE ANALYSIS REPORT")));
                assert!(text.contains("FR-73A5AA8F7E8F-1735689600"));
                assert!(text.contains("2025-01-01 00:00:00 UTC"));
                assert!(text.contains("NacreVPN-Setup.exe") && text.contains("123456"));
                assert!(text.contains(EvidenceLevel::KnownSample.headline(l)));
                assert!(text.contains(l.t("Область исследования:", "Scope:")));
                assert!(text.contains(l.t("ОЦЕНКА", "ASSESSMENT")));
                assert!(text.contains(l.t("РЕКОМЕНДАЦИИ", "RECOMMENDATIONS")));
                assert!(text.contains(l.t("ОГРАНИЧЕНИЯ АНАЛИЗА", "ANALYSIS LIMITATIONS")));
                assert!(text.contains(l.t(
                    "не является сертификатом безопасности",
                    "not a safety certificate"
                )));
                assert!(text.contains("42/70") && text.contains("SalatStealer"));
                assert!(text.contains(l.t("Проверка не запрошена", "Scan not requested")));
            }
        }
    }
    #[test]
    fn formal_assessment_does_not_use_informal_commands_or_false_safety() {
        for heuristic in [false, true] {
            let mut r = harmless_report();
            if heuristic {
                r.indicators.push("network");
            }
            for l in [Lang::Ru, Lang::En] {
                for text in [
                    render(
                        l,
                        &r,
                        None,
                        Defender::NotRun,
                        Clam::Unavailable,
                        Eset::CleanupFailed,
                        DrWeb::NotRun,
                    ),
                    render_overview(
                        l,
                        &r,
                        None,
                        Defender::NotRun,
                        Clam::Unavailable,
                        Eset::CleanupFailed,
                        DrWeb::NotRun,
                    ),
                    render(
                        l,
                        &r,
                        None,
                        Defender::NotRun,
                        Clam::Unavailable,
                        Eset::NotRun,
                        DrWeb::NotRun,
                    ),
                    render_overview(
                        l,
                        &r,
                        None,
                        Defender::NotRun,
                        Clam::Unavailable,
                        Eset::NotRun,
                        DrWeb::NotRun,
                    ),
                ] {
                    let lower = text.to_lowercase();
                    for forbidden in [
                        "не запускай",
                        "нажми",
                        "смотри",
                        "не открывай",
                        "проверь",
                        "обратись",
                        "отключи",
                        "do not run:",
                        "do not open it",
                        "ask your installed antivirus",
                    ] {
                        assert!(!lower.contains(forbidden), "informal text: {forbidden}");
                    }
                    assert!(text.contains(l.t("ОГРАНИЧЕНИЯ АНАЛИЗА", "ANALYSIS LIMITATIONS")));
                    assert!(!lower.contains("файл безопасен.") || lower.contains("не следует"));
                    assert!(
                        !lower.contains("file is safe.") || lower.contains("does not indicate")
                    );
                }
            }
        }
        let r = harmless_report();
        assert_eq!(
            assessment_level(
                &r,
                None,
                Defender::NotRun,
                Clam::Unavailable,
                Eset::NotRun,
                DrWeb::NotRun
            ),
            EvidenceLevel::Insufficient
        );
        assert_eq!(
            assessment_level(
                &r,
                None,
                Defender::NoAlert,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun
            ),
            EvidenceLevel::NoAlerts
        );
    }
    #[test]
    fn overview_preserves_known_identity_and_historical_context_without_technical_tables() {
        let r =
            report_with_hash("73a5aa8f7e8f8efe47b0bdeb6d567ef6298052496d392c0d618b29c8aac059ef");
        for l in [Lang::Ru, Lang::En] {
            let brief = render_overview(
                l,
                &r,
                None,
                Defender::NotRun,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun,
            );
            let full = render(
                l,
                &r,
                None,
                Defender::NotRun,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun,
            );
            assert!(
                brief.contains("NacreVPN-Setup.exe")
                    && brief.contains("SalatStealer")
                    && brief.contains("42/70")
            );
            assert!(brief.contains(l.t("другой SHA-256", "a different SHA-256")));
            assert!(brief.contains(l.t("Проверка не запрошена", "Scan not requested")));
            assert!(brief.contains(l.t(
                "Дополнительная временная копия не требуется",
                "No additional temporary copy is required"
            )));
            assert!(!brief.contains(l.t("СВЕДЕНИЯ О ФАЙЛЕ", "FILE DETAILS")));
            assert!(!brief.contains(&r.sha256));
            assert!(full.contains(&r.sha256));
            assert!(full.contains(l.t("СВЕДЕНИЯ О ФАЙЛЕ", "FILE DETAILS")));
            assert!(full.len() > brief.len());
        }
    }
    #[test]
    fn overview_hides_zip_tables_but_full_report_retains_them() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("empty.zip");
        let mut bytes = b"PK\x05\x06".to_vec();
        bytes.extend([0u8; 18]);
        std::fs::write(&path, &bytes).unwrap();
        let r = crate::analysis::inspect(&path).unwrap();
        assert_eq!(
            r.zip_inventory.as_ref().unwrap().status,
            ZipStatus::Complete
        );
        for l in [Lang::Ru, Lang::En] {
            let brief = render_overview(
                l,
                &r,
                None,
                Defender::NotRun,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun,
            );
            let full = render(
                l,
                &r,
                None,
                Defender::NotRun,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun,
            );
            assert!(full.contains(l.t("КАТАЛОГ ZIP", "ZIP INVENTORY")));
            assert!(!brief.contains(l.t("КАТАЛОГ ZIP", "ZIP INVENTORY")));
        }
    }
    #[test]
    fn overview_limits_historical_entries_only_not_full_export() {
        let r = harmless_report();
        let rep = Reputation {
            source: Source::Imported,
            sha256: r.sha256.clone(),
            analyzed_unix: None,
            timestamp_status: TimestampStatus::Missing,
            engines: (0..5)
                .map(|i| crate::reputation::Engine {
                    name: format!("Vendor-{i}"),
                    category: Category::Malicious,
                    result: Some(format!("Trojan.Generic.Test-{i}")),
                })
                .collect(),
        };
        let brief = render_overview(
            Lang::En,
            &r,
            Some(&rep),
            Defender::AlertOrFailure,
            Clam::NotRun,
            Eset::NotRun,
            DrWeb::NotRun,
        );
        let full = render(
            Lang::En,
            &r,
            Some(&rep),
            Defender::AlertOrFailure,
            Clam::NotRun,
            Eset::NotRun,
            DrWeb::NotRun,
        );
        assert!(
            brief.contains("5 malicious")
                && brief.contains("First 3 alerts shown")
                && brief.contains("possible detection or failure")
        );
        assert!(brief.contains("Vendor-0") && brief.contains("Trojan.Generic.Test-2"));
        assert!(!brief.contains("Vendor-4"));
        assert!(full.contains("Vendor-4") && full.contains("Trojan.Generic.Test-4"));
        assert!(brief.contains("Imported JSON authenticity not verified"));
        let wrong = report_with_hash(&"b".repeat(64));
        let stale = render_overview(
            Lang::En,
            &wrong,
            Some(&rep),
            Defender::NotRun,
            Clam::NotRun,
            Eset::NotRun,
            DrWeb::NotRun,
        );
        assert!(stale.contains("report rejected") && !stale.contains("Vendor-0"));
    }
    #[test]
    fn overview_keeps_unknown_noalert_and_cleanup_distinct() {
        let r = harmless_report();
        let missing = render_overview(
            Lang::En,
            &r,
            None,
            Defender::NotRun,
            Clam::Unavailable,
            Eset::Unavailable,
            DrWeb::NotRun,
        );
        assert!(missing.contains(EvidenceLevel::Insufficient.headline(Lang::En)));
        assert!(!missing.contains("No alert; not a safety guarantee"));
        let no_alert = render_overview(
            Lang::En,
            &r,
            None,
            Defender::NoAlert,
            Clam::NotRun,
            Eset::NotRun,
            DrWeb::NotRun,
        );
        assert!(no_alert.contains(EvidenceLevel::NoAlerts.headline(Lang::En)));
        assert!(no_alert.contains("not a safety guarantee"));
        let failed = render_overview(
            Lang::En,
            &r,
            None,
            Defender::NoAlert,
            Clam::CleanupFailed,
            Eset::NotRun,
            DrWeb::NotRun,
        );
        assert!(
            failed.contains(EvidenceLevel::Incomplete.headline(Lang::En))
                && failed.contains("temporary copy may remain")
        );
    }
    #[test]
    fn exact_nacre_record_priority_and_historical_counts_are_separate() {
        let r =
            report_with_hash("73a5aa8f7e8f8efe47b0bdeb6d567ef6298052496d392c0d618b29c8aac059ef");
        assert_eq!(
            assessment_level(
                &r,
                None,
                Defender::NotRun,
                Clam::NotRun,
                Eset::NoAlert,
                DrWeb::NotRun
            ),
            EvidenceLevel::KnownSample
        );
        for l in [Lang::Ru, Lang::En] {
            let out = render(
                l,
                &r,
                None,
                Defender::NotRun,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun,
            );
            assert!(out.contains("42/70") && out.contains("SalatStealer"));
            assert!(out.contains(l.t("другой SHA-256", "a different SHA-256")));
            assert!(out.contains(l.t("Историческая проверка", "Historical VirusTotal")));
            assert!(out.contains(l.t("Проверка не запрошена", "Scan not requested")));
            assert!(out.contains(l.t("не доказательство", "not proof")));
            assert!(
                out.find(l.t("ОЦЕНКА", "ASSESSMENT")).unwrap()
                    < out.find(l.t("СВЕДЕНИЯ О ФАЙЛЕ", "FILE DETAILS")).unwrap()
            );
        }
        let component =
            report_with_hash("3050d84a7b1cd6e5a40ae721a87d886288b9857715d8144e94e920bbe558f204");
        let out = render(
            Lang::En,
            &component,
            None,
            Defender::NotRun,
            Clam::NotRun,
            Eset::NotRun,
            DrWeb::NotRun,
        );
        assert!(
            out.contains("llmai.exe") && out.contains("38/70") && out.contains("fake ClaudeApp")
        );
        let mut fake_name = harmless_report();
        fake_name.filename = "NacreVPN-Setup.exe".into();
        assert_ne!(
            assessment_level(
                &fake_name,
                None,
                Defender::NotRun,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun
            ),
            EvidenceLevel::KnownSample
        );
    }
    #[test]
    fn priority_distinguishes_incomplete_heuristic_and_no_alert() {
        let mut r = harmless_report();
        assert_eq!(
            assessment_level(
                &r,
                None,
                Defender::NotRun,
                Clam::Unavailable,
                Eset::Unavailable,
                DrWeb::NotRun
            ),
            EvidenceLevel::Insufficient
        );
        assert_eq!(
            assessment_level(
                &r,
                None,
                Defender::NoAlert,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun
            ),
            EvidenceLevel::NoAlerts
        );
        r.indicators.push("network");
        assert_eq!(
            assessment_level(
                &r,
                None,
                Defender::NoAlert,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun
            ),
            EvidenceLevel::StaticIndicators
        );
        assert_eq!(
            assessment_level(
                &r,
                None,
                Defender::NoAlert,
                Clam::CleanupFailed,
                Eset::NotRun,
                DrWeb::NotRun
            ),
            EvidenceLevel::Incomplete
        );
        assert_eq!(
            assessment_level(
                &r,
                None,
                Defender::AlertOrFailure,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun
            ),
            EvidenceLevel::LocalAlert
        );
        assert_eq!(
            assessment_level(
                &r,
                None,
                Defender::NotRun,
                Clam::Detected,
                Eset::NotRun,
                DrWeb::NotRun
            ),
            EvidenceLevel::LocalAlert
        );
        assert_eq!(
            assessment_level(
                &r,
                None,
                Defender::AlertOrFailure,
                Clam::NotRun,
                Eset::Detected,
                DrWeb::NotRun
            ),
            EvidenceLevel::LocalDetection
        );
    }
    #[test]
    fn historical_engine_names_explained_without_inventing_families() {
        let r = harmless_report();
        let rep = Reputation {
            source: Source::Imported,
            sha256: r.sha256.clone(),
            analyzed_unix: None,
            timestamp_status: TimestampStatus::Missing,
            engines: vec![
                crate::reputation::Engine {
                    name: "Vendor A".into(),
                    category: Category::Malicious,
                    result: Some("Trojan:Win32/SalatStealer".into()),
                },
                crate::reputation::Engine {
                    name: "Vendor B".into(),
                    category: Category::Suspicious,
                    result: Some("HEUR.Generic".into()),
                },
                crate::reputation::Engine {
                    name: "Vendor C".into(),
                    category: Category::Malicious,
                    result: Some("Opaque.SomeLabel".into()),
                },
                crate::reputation::Engine {
                    name: "Vendor D".into(),
                    category: Category::Undetected,
                    result: Some("strange-tag".into()),
                },
            ],
        };
        assert_eq!(
            assessment_level(
                &r,
                Some(&rep),
                Defender::NotRun,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun
            ),
            EvidenceLevel::HistoricalMalicious
        );
        assert_eq!(
            assessment_level(
                &r,
                Some(&rep),
                Defender::AlertOrFailure,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun
            ),
            EvidenceLevel::LocalAlert
        );
        let out = render(
            Lang::En,
            &r,
            Some(&rep),
            Defender::AlertOrFailure,
            Clam::NotRun,
            Eset::NotRun,
            DrWeb::NotRun,
        );
        assert!(
            out.contains("Trojan:Win32/SalatStealer")
                && out.contains("label alone does not establish")
        );
        assert!(out.contains("HEUR.Generic") && out.contains("Generic or heuristic"));
        assert!(
            out.contains("Opaque.SomeLabel") && out.contains("insufficient to reliably determine")
        );
        assert!(
            out.contains("not counts of distinct viruses")
                && out.contains("code 2: possible detection or scan failure")
        );
        let wrong = report_with_hash("b".repeat(64).as_str());
        assert_eq!(
            assessment_level(
                &wrong,
                Some(&rep),
                Defender::NotRun,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun
            ),
            EvidenceLevel::Insufficient
        );
    }
    #[test]
    fn utc_display_handles_epoch_leap_year_and_upper_bound() {
        assert_eq!(utc_timestamp(0).as_deref(), Some("1970-01-01 00:00:00 UTC"));
        assert_eq!(
            utc_timestamp(951782400).as_deref(),
            Some("2000-02-29 00:00:00 UTC")
        );
        assert_eq!(
            utc_timestamp(253402300799).as_deref(),
            Some("9999-12-31 23:59:59 UTC")
        );
        assert_eq!(utc_timestamp(u64::MAX), None);
    }
    #[test]
    fn stale_reputation_is_never_rendered_for_other_hash() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), b"not the imported file").unwrap();
        let r = crate::analysis::inspect(file.path()).unwrap();
        let rep = Reputation {
            source: Source::Imported,
            sha256: "a".repeat(64),
            analyzed_unix: None,
            timestamp_status: TimestampStatus::Missing,
            engines: vec![crate::reputation::Engine {
                name: "TEST-STALE-ENGINE".into(),
                category: Category::Malicious,
                result: Some("TEST-STALE-RESULT".into()),
            }],
        };
        for lang in [Lang::Ru, Lang::En] {
            let out = render(
                lang,
                &r,
                Some(&rep),
                Defender::NotRun,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun,
            );
            assert!(!out.contains("TEST-STALE"));
            assert!(out.contains("SHA-256"));
            assert!(out.contains(lang.t("отчёт отклонён", "report rejected")));
        }
    }
    #[test]
    fn cleanup_failure_never_reports_scan_success() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), b"benign").unwrap();
        let r = crate::analysis::inspect(file.path()).unwrap();
        for lang in [Lang::Ru, Lang::En] {
            let out = render(
                lang,
                &r,
                None,
                Defender::CleanupFailed,
                Clam::CleanupFailed,
                Eset::CleanupFailed,
                DrWeb::NotRun,
            );
            assert_eq!(
                out.matches(lang.t(
                    "временная копия могла остаться",
                    "a temporary copy may remain"
                ))
                .count(),
                3
            );
            assert!(!out.contains(lang.t("угрозы не обнаружены", "no threats detected")));
        }
    }
    #[test]
    fn eset_status_is_separate_and_incomplete_not_success() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), b"benign").unwrap();
        let r = crate::analysis::inspect(file.path()).unwrap();
        for lang in [Lang::Ru, Lang::En] {
            let out = render(
                lang,
                &r,
                None,
                Defender::NotRun,
                Clam::Detected,
                Eset::Incomplete,
                DrWeb::NotRun,
            );
            assert!(out.lines().any(|line| line.starts_with("ESET:")
                && line.contains(lang.t("не завершена", "incomplete"))));
            assert!(out.lines().any(|line| line.starts_with("ClamAV:")
                && line.contains(lang.t("срабатывание", "alert"))));
            assert!(
                out.lines()
                    .any(|line| line.starts_with("Microsoft Defender:")
                        && line.contains(lang.t("Проверка не запрошена", "Scan not requested")))
            );
            assert!(out.contains(lang.t("не означает", "does not mean")));
        }
    }
    #[test]
    fn both_languages_label_absence() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), b"neutral sample").unwrap();
        let r = crate::analysis::inspect(file.path()).unwrap();
        let ru = render(
            Lang::Ru,
            &r,
            None,
            Defender::NotRun,
            Clam::NotRun,
            Eset::NotRun,
            DrWeb::NotRun,
        );
        let en = render(
            Lang::En,
            &r,
            None,
            Defender::NotRun,
            Clam::NotRun,
            Eset::NotRun,
            DrWeb::NotRun,
        );
        assert!(ru.contains("Проверка не запрошена") && ru.contains("не означает"));
        assert!(en.contains("Scan not requested") && en.contains("does not mean"));
    }
}
