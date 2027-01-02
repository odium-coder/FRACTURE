#![cfg_attr(windows, windows_subsystem = "windows")]
use odium_fileguard::{
    analysis,
    locale::{self, Clam, Defender, DrWeb, Eset, Lang},
};
use std::{ffi::OsStr, io, path::Path};
mod mini_demo_cli;

#[cfg(windows)]
mod lab_win;
#[cfg(windows)]
mod platform;
#[cfg(windows)]
mod win;
#[cfg(windows)]
mod update_win;
#[cfg(all(windows,feature="windows-guest-admin"))]
mod clean_windows_guest_win;
#[cfg(windows)]
mod managed_update_win;

/// All CLI entry points use a new report file and never overwrite it.
fn validate_output_name(out: &Path) -> io::Result<()> {
    let good_output = out.file_name().and_then(OsStr::to_str).is_some_and(|name| {
        !name.chars().any(char::is_control) && name.to_ascii_lowercase().ends_with(".txt")
    });
    if !good_output {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Output must be a new .txt file",
        ));
    }
    Ok(())
}

/// Write only a new, explicitly selected JSON report. The Windows path
/// guard rejects reparse points, ADS and non-local devices.
fn write_json_report(out: &Path, report: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let valid = out.file_name().and_then(OsStr::to_str).is_some_and(|name| {
        !name.chars().any(char::is_control) && name.to_ascii_lowercase().ends_with(".json")
    });
    if !valid {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Output must be a new .json file",
        ));
    }
    #[cfg(windows)]
    let mut dest = odium_fileguard::paths::create_local_file(out)?;
    #[cfg(not(windows))]
    let mut dest = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(out)?;
    dest.write_all(report)?;
    dest.flush()?;
    dest.sync_all()
}

/// Versioned, locale-neutral machine-readable local static analysis.
/// No external scanners, reputation lookup, dynamic execution or safety verdict.
fn static_json(path: &Path, out: &Path) -> io::Result<()> {
    if !out.file_name().and_then(OsStr::to_str).is_some_and(|name| {
        !name.chars().any(char::is_control) && name.to_ascii_lowercase().ends_with(".json")
    }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Output must be a new .json file",
        ));
    }
    let r = analysis::inspect(path)?;
    let db = odium_fileguard::signatures::catalog()
        .map_err(|_| io::Error::other("Invalid local catalog"))?;
    let exact_match = r.known_sample.is_some();
    let local_advisory = odium_fileguard::signatures::lookup(&r.sha256)
        .map_err(|_| io::Error::other("Invalid local catalog"))?;
    let doc = serde_json::json!({
        "schema_version": 1,
        "application": "FRACTURE",
        "application_version": env!("CARGO_PKG_VERSION"),
        "analysis_mode": "static_only",
        "execution": "not_performed",
        "external_scanners": "not_requested",
        "external_reputation": "not_requested",
        "safety_verdict": "not_established",
        "catalog_version": db.version(),
        "catalog_public_record_count": db.count(),
        "catalog_source_reported_behavior_records": db.behavior_count(),
        "catalog_distinct_family_labels": db.family_label_count(),
        "exact_known_sha256_match": exact_match,
        "public_advisory": local_advisory,
        "limitations": [
            "Exact hash match is one indicator; absence of a match does not establish safety.",
            "Structural, lexical and instruction observations are bounded and are not runtime behavior.",
            "No sample was loaded as code, executed, extracted or uploaded."
        ],
        "report": r
    });
    let mut bytes = serde_json::to_vec_pretty(&doc).map_err(io::Error::other)?;
    bytes.push(b'\n');
    // Keep output size explicit and bounded even with new evidence fields.
    if bytes.len() > 2 * 1024 * 1024 {
        return Err(io::Error::other("JSON report exceeds its 2 MiB limit"));
    }
    write_json_report(out, &bytes)
}

/// Offline exact integrity verification. Read only file bytes; do not invoke
/// format parsers, third-party scanners, systems or a network. Expected digest
/// is supplied explicitly and must come from a trusted source.
fn verify_hash(path: &Path, expected: &str, out: &Path, l: Lang) -> io::Result<bool> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    validate_output_name(out)?;
    if !odium_fileguard::reputation::is_sha256(expected) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected SHA-256 must have 64 hexadecimal digits",
        ));
    }
    let mut f = analysis::open_input(path)?;
    let initial = f.metadata()?;
    let modified = initial.modified()?;
    let mut total = 0u64;
    let mut digest = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| io::Error::other("File size overflow"))?;
        if total > analysis::MAX_FILE {
            return Err(io::Error::other("File exceeds the 256 MiB limit"));
        }
        digest.update(&buffer[..n]);
    }
    let after = f.metadata()?;
    if total != initial.len() || after.len() != total || after.modified()? != modified {
        return Err(io::Error::other("File changed while hashing"));
    }
    let actual = format!("{:x}", digest.finalize());
    let expected = expected.to_ascii_lowercase();
    let matched = actual == expected;
    let filename =
        analysis::sanitize_display(&path.file_name().unwrap_or_default().to_string_lossy(), 160);
    let report=format!("{} · FRACTURE {}\n{}: {}\n{}: {}\n{}: {}\n{}: {}\n\n{}\n{}",
        l.t("ПРОВЕРКА ЦЕЛОСТНОСТИ SHA-256", "SHA-256 INTEGRITY CHECK"),
        env!("CARGO_PKG_VERSION"),l.t("Файл","File"),filename,
        l.t("Байт","Bytes"), total,l.t("Ожидаемый SHA-256","Expected SHA-256"),expected,
        l.t("Фактический SHA-256","Actual SHA-256"),actual,
        if matched {l.t("Хеши совпали.","Hashes match.")} else {l.t("Хеши НЕ совпали. Не запускайте этот файл.","Hashes DO NOT match. Do not run this file.")},
        l.t("Только целостность относительно указанного хеша; источник хеша, издатель и безопасность не подтверждены. Файл не запускался.",
            "Integrity only relative to the supplied hash; hash provenance, publisher and safety are not attested. File was not executed."));
    write_report(out, &report)?;
    Ok(matched)
}

fn write_report(out: &Path, report: &str) -> io::Result<()> {
    use std::io::Write;
    validate_output_name(out)?;
    #[cfg(windows)]
    let mut dest = platform::create_report(out)?;
    #[cfg(not(windows))]
    let mut dest = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(out)?;
    dest.write_all(report.as_bytes())?;
    dest.flush()?;
    dest.sync_all()
}

fn static_report(path: &Path, out: &Path, l: Lang) -> io::Result<()> {
    validate_output_name(out)?;
    let r = analysis::inspect(path)?;
    let report = locale::render(
        l,
        &r,
        None,
        Defender::NotRun,
        Clam::NotRun,
        Eset::NotRun,
        DrWeb::NotRun,
    );
    write_report(out, &report)
}

/// An explicitly consented optional scanner pass, distinct from the
/// default offline CLI. Calls the same guarded scan path as the GUI.
/// Known exact indicators are never staged automatically by this entry point.
fn vendor_report(path: &Path, out: &Path, l: Lang) -> io::Result<()> {
    validate_output_name(out)?;
    #[cfg(not(windows))]
    {
        let _ = (path, l);
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "External scanner CLI requires Windows",
        ));
    }
    #[cfg(windows)]
    {
        // No report overwrite, including before any optional vendor activity.
        match std::fs::symlink_metadata(out) {
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "Report already exists",
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let r = analysis::inspect(path)?;
        let (d, c, e, w, raw) = if r.known_sample.is_some() {
            (
                Defender::NotRun,
                Clam::NotRun,
                Eset::NotRun,
                DrWeb::NotRun,
                [None; 4],
            )
        } else {
            platform::scan_av(path, &r, |_| {})
        };
        let mut report = locale::render(l, &r, None, d, c, e, w);
        report.push_str(&locale::describe_raw_scanner_exits(l, raw));
        report.push_str(l.t("\n\nЯвное согласие на проверку внешними установленными CLI передано в командной строке. Каждый поставщик может применять собственную облачную политику. FRACTURE не запускает образец.",
            "\n\nExplicit consent for installed external CLI scanning was supplied on the command line. Each vendor may apply its own cloud policy. FRACTURE does not execute the sample."));
        if r.known_sample.is_some() {
            report.push_str(l.t("\nСовпадение с известным хешем: внешняя проверка пропущена, копия подозрительного файла не создавалась.",
                "\nExact known hash match: external scanning skipped; no suspicious copy was created."));
        }
        write_report(out, &report)
    }
}

/// Explicit batch of regular local files; no folder traversal, wildcard
/// expansion, archive extraction, external scanner or execution. Every
/// successfully analyzed object receives its own full report.
const MAX_BATCH: usize = odium_fileguard::paths::MAX_BATCH_FILES;

fn multiple_report(paths: &[std::ffi::OsString], out: &Path, l: Lang) -> io::Result<bool> {
    use std::fmt::Write;
    validate_output_name(out)?;
    if paths.is_empty() || paths.len() > MAX_BATCH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Select 1–8 files",
        ));
    }
    // Avoid needless reads if a report already exists. The final write still
    // independently requests exclusive creation as the actual safety guard.
    match std::fs::symlink_metadata(out) {
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Report already exists",
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut details = String::new();
    let mut completed = 0;
    let mut exact = 0;
    for (i, name) in paths.iter().enumerate() {
        let path = Path::new(name);
        let display = analysis::sanitize_display(
            &path.file_name().unwrap_or_default().to_string_lossy(),
            160,
        );
        let _ = writeln!(
            details,
            "\n========== {}/{}: {} ==========\n",
            i + 1,
            paths.len(),
            display
        );
        match analysis::inspect(path) {
            Ok(r) => {
                completed += 1;
                exact += usize::from(r.known_sample.is_some());
                details.push_str(&locale::render(
                    l,
                    &r,
                    None,
                    Defender::NotRun,
                    Clam::NotRun,
                    Eset::NotRun,
                    DrWeb::NotRun,
                ));
                details.push('\n');
            }
            Err(e) => {
                // Typed error, no untrusted error message/path content.
                let _ = writeln!(
                    details,
                    "{} ({:?}). {}",
                    l.t("Анализ не выполнен", "Analysis not completed"),
                    e.kind(),
                    l.t(
                        "Нет заключения по этому файлу.",
                        "No assessment for this file."
                    )
                );
            }
        }
    }
    let report = format!(
        "{} · FRACTURE {}\n{}: {} / {}\n{}: {}\n{}: {}\n\n{}\n{}",
        l.t("ПАКЕТНЫЙ СТАТИЧЕСКИЙ АНАЛИЗ", "BATCH STATIC ANALYSIS"),
        env!("CARGO_PKG_VERSION"),
        l.t("Файлов проверено", "Files inspected"), completed, paths.len(),
        l.t("Не проверено", "Not inspected"), paths.len()-completed,
        l.t("Точных совпадений SHA-256", "Exact SHA-256 matches"), exact,
        l.t("Только выбранные файлы (до 8, по 256 МиБ каждый); без запуска, облака и внешних антивирусов. Отсутствие совпадений не означает безопасность.",
            "Only explicitly selected files (up to 8, 256 MiB each); no execution, cloud or external antivirus scans. No match does not mean safe."),
        details,
    );
    write_report(out, &report)?;
    Ok(completed == paths.len())
}

/// Readiness self-check uses known public SHA-256 test vector, valid local
/// catalog and exact metadata lookup. No input file, vendor process or network.
fn self_check(out: &Path, l: Lang) -> io::Result<()> {
    use sha2::{Digest, Sha256};
    let db = odium_fileguard::signatures::catalog()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Embedded catalog invalid"))?;
    let digest = format!("{:x}", Sha256::digest(b"abc"));
    if digest != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        || odium_fileguard::signatures::lookup(&digest)
            .ok()
            .flatten()
            .is_some()
        || odium_fileguard::signatures::LEGACY_HASHES
            .iter()
            .any(|h| analysis::known_sample_id(h).is_none())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Local self-check failed",
        ));
    }
    let report = format!(
        "{} · FRACTURE {}\n\n{}\n{}\n{}\n\n{}",
        l.t("САМОПРОВЕРКА", "SELF-CHECK"), env!("CARGO_PKG_VERSION"),
        l.t("Контрольный вектор SHA-256: совпал", "SHA-256 test vector: passed"),
        l.t("Проверка четырёх исторических записей и отсутствия совпадения с безвредным вектором: пройдена",
            "Lookup of four historical record identities and absence of a benign vector match: passed"),
        locale::describe_database(l),
        l.t("Самопроверка не проверяет все угрозы, внешние антивирусы и изоляцию; неизвестные файлы не открывались.",
            "Self-check does not validate all threats, external antivirus engines or isolation; no unknown files were opened.")
    );
    // The db was validated independently before result rendering.
    if db.count() == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Empty catalog"));
    }
    write_report(out, &report)
}

/// Explicit read-only offline discovery. No sample or engine process is run.
fn engine_report_text(l: Lang, evidence: Option<[bool; 4]>) -> String {
    use std::fmt::Write;
    let mut s = format!(
        "{} · FRACTURE {}\n\n",
        l.t(
            "ДИАГНОСТИКА АНТИВИРУСНЫХ ДВИЖКОВ",
            "ANTIVIRUS ENGINE DISCOVERY"
        ),
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(s, "{}", l.t(
        "Объём: поиск возможных CLI в фиксированных каталогах Windows и проверка PE-заголовка; сканирование не выполнялось.",
        "Scope: discovery of candidate CLI files in fixed Windows locations and header check; no scan was performed."));
    if let Some(values) = evidence {
        let _ = writeln!(
            s,
            "{}: {}/4",
            l.t("Найдено CLI", "CLI files found"),
            values.iter().filter(|v| **v).count()
        );
    } else {
        let _ = writeln!(
            s,
            "{}",
            l.t(
                "Поиск CLI в Windows недоступен на этой платформе.",
                "Windows CLI discovery is not available on this platform."
            )
        );
    }
    for (i, name) in ["Microsoft Defender", "ClamAV", "ESET", "Dr.Web v12"]
        .iter()
        .enumerate()
    {
        let state = match evidence.map(|v| v[i]) {
            Some(true) => l.t(
                "найден кандидат CLI (проверен только заголовок)",
                "candidate CLI found (header check only)",
            ),
            Some(false) => l.t(
                "кандидат CLI не найден или недоступен",
                "candidate CLI not found or inaccessible",
            ),
            None => l.t("не проверялся", "not checked"),
        };
        let _ = writeln!(s, "{name}: {state}");
    }
    let _ = writeln!(s, "\n{}", l.t(
        "Результат не подтверждает лицензию, подлинность издателя, совместимость, актуальность баз или активность защиты. Отсутствие CLI не означает отсутствие продукта. Ни образец, ни сканеры не запускались.",
        "Discovery does not verify licensing, publisher authenticity, compatibility, database freshness or active protection. A missing CLI does not prove a product is absent. No sample or scanner process was launched."));
    s
}

fn engine_report(out: &Path, l: Lang) -> io::Result<()> {
    validate_output_name(out)?;
    #[cfg(windows)]
    let evidence = Some(platform::engine_readiness());
    #[cfg(not(windows))]
    let evidence = None;
    write_report(out, &engine_report_text(l, evidence))
}

/// Actual local Authenticode trust check, distinct from header discovery.
fn engine_trust_report(out: &Path, l: Lang) -> io::Result<()> {
    use std::fmt::Write;
    validate_output_name(out)?;
    #[cfg(windows)]
    let states = Some(platform::engine_trust_readiness());
    #[cfg(not(windows))]
    let states: Option<[Option<bool>; 4]> = None;
    let mut text = format!(
        "{} · FRACTURE {}\n\n",
        l.t(
            "ПОДЛИННОСТЬ УСТАНОВЛЕННЫХ CLI",
            "INSTALLED CLI PUBLISHER TRUST"
        ),
        env!("CARGO_PKG_VERSION")
    );
    if states.is_none() {
        text.push_str(l.t(
            "Проверка Windows Authenticode недоступна на этой платформе.\n",
            "Windows Authenticode verification is not available on this platform.\n",
        ));
    }
    for (i, vendor) in ["Microsoft Defender", "ClamAV", "ESET", "Dr.Web v12"]
        .iter()
        .enumerate()
    {
        let status = match states {
            None => l.t("не проверялся", "not checked"),
            Some(values) => match values[i] {
                None => l.t(
                    "кандидат CLI не найден или недоступен",
                    "candidate CLI not found or inaccessible",
                ),
                Some(false) => l.t(
                    "подлинность издателя не подтверждена; запуск запрещён",
                    "publisher trust not confirmed; launch blocked",
                ),
                Some(true) => l.t(
                    "локальная проверка подписи и организации пройдена",
                    "local signature and organization check passed",
                ),
            },
        };
        let _ = writeln!(text, "{vendor}: {status}");
    }
    text.push_str(l.t("\nЛокальная политика доверия Windows, без сетевого получения сертификатов и без актуальной проверки отзыва. Не подтверждает безопасность зависимостей, лицензию, состояние базы или результат сканирования. Ни один сканер не запускался.",
        "\nLocal Windows trust policy, without network certificate retrieval or current revocation checking. Does not attest dependencies, license, database status or scanning result. No scanner was launched."));
    write_report(out, &text)
}

/// Read-only lab readiness, independent of a selected file. This does not
/// prepare/start a VM, change host configuration, or execute any sample.
fn lab_report(out: &Path, l: Lang) -> io::Result<()> {
    validate_output_name(out)?;
    #[cfg(windows)]
    let evidence = Some(lab_win::check_host());
    #[cfg(not(windows))]
    let evidence = None;
    let mut text = format!(
        "{} · FRACTURE {}\n\n",
        l.t("ДИАГНОСТИКА ЛАБОРАТОРИИ", "LAB READINESS DIAGNOSTICS"),
        env!("CARGO_PKG_VERSION")
    );
    #[cfg(not(windows))]
    text.push_str(l.t(
        "Windows не используется; готовность хоста Windows не проверена.\n\n",
        "Not running on Windows; Windows host readiness was not checked.\n\n",
    ));
    text.push_str(&odium_fileguard::lab::describe(l, evidence));
    write_report(out, &text)
}

/// Search trusted local metadata directly, without scanning a file or
/// inferring a detection from a name. Entire output is user-local.
fn catalog_search(query: &str, out: &Path, l: Lang) -> io::Result<()> {
    use std::fmt::Write;
    validate_output_name(out)?;
    let db =
        odium_fileguard::signatures::catalog().map_err(|_| io::Error::other("Invalid catalog"))?;
    let (count, rows) = db.search(query).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Specify 2–80 printable ASCII characters or exact SHA-256",
        )
    })?;
    let mut s=format!("{} · FRACTURE {}\n{}: {}\n{}: {}\n{}: {} / {}\n\n{}\n",
        l.t("СПРАВОЧНИК ИЗВЕСТНЫХ УГРОЗ","LOCAL THREAT CATALOG"),env!("CARGO_PKG_VERSION"),
        l.t("Версия базы","Catalog version"),db.version(),l.t("Запрос","Query"),query,
        l.t("Показано публичных записей","Public records displayed"),rows.len(),count,
        l.t("Поиск по локальному каталогу. Файл не анализировался. Наименование семейства и совпадение по строке не являются детектом.",
            "Local metadata search. No file analyzed. Family/name search matches are not detections."));
    for (i, r) in rows.iter().enumerate() {
        let _ = writeln!(s, "\n--- {}. {} ---\nSHA-256: {}", i + 1, r.label, r.sha256);
        s.push_str(&locale::public_signature_details(l, r));
    }
    if count == 0 {
        if odium_fileguard::signatures::LEGACY_HASHES
            .iter()
            .any(|h| h.eq_ignore_ascii_case(query))
        {
            let _ = writeln!(
                s,
                "\n{}: {}",
                l.t(
                    "Прежняя локальная точная запись (внешняя история, не новая проверка)",
                    "Prior local exact record (historical external evidence, not a new scan)"
                ),
                analysis::known_sample(query).unwrap_or("SHA-256")
            );
            let lower = query.to_ascii_lowercase();
            if let Some(id) = analysis::known_sample_id(&lower) {
                s.push_str(&locale::legacy_signature_details(l, id, &lower, true));
            }
        } else {
            s.push_str(l.t(
                "\nСовпадающих публичных записей нет. Это не свидетельствует о безопасности.",
                "\nNo matching public records. This does not establish safety.",
            ));
        }
    }
    if count > rows.len() {
        s.push_str(l.t(
            "\nПоказаны первые 24 записи. Уточните семейство или поставьте точный SHA-256.",
            "\nFirst 24 entries displayed. Refine the family label or use an exact SHA-256.",
        ));
    }
    write_report(out, &s)
}

fn signature_report(out: &Path, l: Lang) -> io::Result<()> {
    validate_output_name(out)?;
    let report = locale::describe_database(l);
    write_report(out, &report)
}

fn main() {
    #[cfg(windows)]
    if let Err(error) = platform::harden_dll_loading() {
        eprintln!("Unable to restrict DLL loading: {error}");
        std::process::exit(2);
    }
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    #[cfg(all(windows,feature="managed-update-qa"))]
    if args.len()==1&&args[0]=="--managed-update-qa-local" {
        if let Err(e)=managed_update_win::prepare_qa_local(){eprintln!("{e}");std::process::exit(2)}return;
    }
    #[cfg(windows)]
    if args.first().is_some_and(|v|v=="--managed-update-helper"||v=="--managed-update-recover"){
        let result=(||->io::Result<()>{
            if args.len()!=3{return Err(io::Error::other("Invalid updater entry"))}
            let nonce=args[1].to_str().ok_or_else(||io::Error::other("Invalid nonce"))?;
            let pid=args[2].to_str().and_then(|s|s.parse::<u32>().ok()).ok_or_else(||io::Error::other("Invalid parent PID"))?;
            managed_update_win::helper(nonce,pid,args[0]=="--managed-update-recover")
        })();if let Err(e)=result{eprintln!("{e}");std::process::exit(2)}return;
    }
    #[cfg(windows)]
    if args.len()==1&&args[0]=="--managed-update-recover-offline" {
        if let Err(e)=managed_update_win::recover_offline(){eprintln!("{e}");std::process::exit(2)}return;
    }
    #[cfg(windows)]
    if args.first().is_some_and(|v|v=="--managed-update-health"){
        if args.len()!=2||managed_update_win::health_entry(args[1].to_str().unwrap_or("")).is_err(){std::process::exit(2)}
        win::run();return;
    }

    #[cfg(feature="windows-guest-admin")]
    if args.first().is_some_and(|arg|arg=="--windows-guest") {
        if args.len()==2 && args[1]=="help" {
            println!("{}",odium_fileguard::clean_windows_guest::HELP);return;
        }
        #[cfg(windows)]
        match clean_windows_guest_win::cli(&args[1..]) {
            Ok(true)=>return,Ok(false)=>std::process::exit(3),
            Err(e)=>{eprintln!("{e}");std::process::exit(2)}
        }
        #[cfg(not(windows))]
        {
            use odium_fileguard::clean_windows_guest as guest;
            let result=(||->io::Result<()>{
                let req=guest::parse(&args[1..])?;
                let result=guest::Observation::blocked(req.action,"native_windows_hyperv_required");
                write_json_report(&req.report,&serde_json::to_vec_pretty(&result).map_err(io::Error::other)?)
            })();
            match result {Ok(())=>std::process::exit(3),Err(e)=>{eprintln!("{e}");std::process::exit(2)}}
        }
    }

    #[cfg(all(windows,feature="debian-whpx-live-menu-qa"))]
    if args.first().is_some_and(|a|a==odium_fileguard::debian_live_menu_prompt::CLI){
        if !odium_fileguard::debian_live_menu_prompt::exact_command(&args){eprintln!("Fixed private reviewed Live menu QA takes no arguments");std::process::exit(2)}
        match win::run_fixed_debian_whpx_live_menu_qa(){
            Ok(report)=>println!("Private one-reviewed-Live-Enter QA report (visual desktop confirmation required; file read not asserted): {}",report.display()),
            Err(e)=>{eprintln!("{e}");std::process::exit(1)}
        }
        return;
    }

    #[cfg(all(windows,feature="debian-whpx-ingress-qa"))]
    if args.first().is_some_and(|a|a==odium_fileguard::debian_whpx_ingress_qa::CLI){
        if !odium_fileguard::debian_whpx_ingress_qa::exact_command(&args){eprintln!("Fixed private Debian QA takes no arguments");std::process::exit(2)}
        match win::run_fixed_debian_whpx_ingress_qa(){
            Ok(report)=>println!("Private fixed 1GiB Debian optical QA report (guest read not asserted): {}",report.display()),
            Err(e)=>{eprintln!("{e}");std::process::exit(1)}
        }
        return;
    }

    #[cfg(all(windows,feature="qemu-windows-clean-qa"))]
    if args.len()==1 && args[0]=="--fixed-whpx-bios-qa" {
        if let Err(e)=win::run_fixed_whpx_bios_qa(){eprintln!("{e}");std::process::exit(1)}return;
    }
    #[cfg(all(windows,feature="qemu-windows-clean-qa"))]
    if args.first().is_some_and(|a|a=="--qa-official-win10-optical-boot"||a=="--qa-official-win10-optical-boot-uefi"||a=="--qa-official-win10-optical-boot-uefi-confirm-reviewed-prompt") {
        // Explicit private command. Reviewed media identity and absolute local
        // ISO path only; no writable disk, no automated setup/acceptance.
        let result=(||->std::io::Result<std::path::PathBuf>{
            if args.len()!=3{return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput,"Expected exact Windows 10 media token and local ISO path"))}
            let media=args[1].to_str().and_then(odium_fileguard::windows_guest_plan::MediaKey::from_backend_token).filter(|m|m.is_win10()).ok_or_else(||std::io::Error::new(std::io::ErrorKind::InvalidInput,"Reviewed Windows 10 token required"))?;
            let firmware=if args[0]=="--qa-official-win10-optical-boot"{odium_fileguard::windows_optical_diag::Firmware::LegacyBios}else{odium_fileguard::windows_optical_diag::Firmware::Edk2Uefi};
            let mode=if args[0]=="--qa-official-win10-optical-boot-uefi-confirm-reviewed-prompt"{odium_fileguard::windows_optical_prompt::Mode::OneReviewedCdPrompt}else{odium_fileguard::windows_optical_prompt::Mode::ObserveOnly};
            if mode.enabled()&&media!=odium_fileguard::windows_guest_plan::MediaKey::RetailWin10RuX64{return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput,"Prompt confirmation is pinned to the observed Russian official Win10 ISO only"))}
            win::run_official_whpx_iso_probe(std::path::Path::new(&args[2]),media,firmware,mode)
        })();
        match result{Ok(report)=>println!("Private optical diagnostic report (visual Setup confirmation required): {}",report.display()),Err(e)=>{eprintln!("{e}");std::process::exit(1)}}
        return;
    }
    #[cfg(all(windows,feature="qemu-windows-clean-qa"))]
    if args.len()==1 && args[0]=="--fixed-whpx-ingress-qa" {
        if let Err(e)=win::run_fixed_whpx_ingress_qa(){eprintln!("{e}");std::process::exit(1)}return;
    }
    #[cfg(all(windows,feature="desktop-qa"))]
    if args.len()==1 && args[0]=="--fixed-desktop-qa-selftest" {
        if let Err(e)=win::run_fixed_desktop_selftest(){eprintln!("{e}");std::process::exit(1)} return;
    }
    #[cfg(all(windows,feature="desktop-qa"))]
    if args.len()==1 && args[0]=="--fixed-desktop-qa" {
        if let Err(e)=win::run_fixed_desktop_qa(){eprintln!("{e}");std::process::exit(1)}
        return;
    }
    if args.first().is_some_and(|arg| arg == "--inspect-many") {
        if args.len() < 4 || args.len() > 3 + MAX_BATCH {
            eprintln!("FRACTURE --inspect-many <new-output.txt> <en|ru> <file1> [file2 ... file8]");
            std::process::exit(2);
        }
        let result = args[2]
            .to_str()
            .and_then(Lang::parse)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Use en or ru"))
            .and_then(|l| multiple_report(&args[3..], Path::new(&args[1]), l));
        match result {
            Ok(true) => return,
            Ok(false) => std::process::exit(3), // report exists, incomplete analysis
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(2);
            }
        }
    }
    if args.first().is_some_and(|a|a=="--check-updates") {
        let result=(||->io::Result<()>{
            if args.len()!=4{return Err(io::Error::other("Expected: --check-updates app|desktop new-report.txt en|ru"))}
            use odium_fileguard::updates::Component;
            let component=match args[1].to_str(){Some("app")=>Component::App,Some("desktop")=>Component::Desktop,_=>return Err(io::Error::other("Invalid component"))};
            let l=args[3].to_str().and_then(Lang::parse).ok_or_else(||io::Error::other("Use en or ru"))?;
            let path=Path::new(&args[2]);validate_output_name(path)?;
            #[cfg(windows)] {
                let found=update_win::fetch(component).map_err(|e|io::Error::other(e.describe(l)))?;
                write_report(path,&found.describe(component,update_win::installed(component),l))
            }
            #[cfg(not(windows))] { let _=(component,l);Err(io::Error::other("Live update metadata is queried by the native Windows client only")) }
        })();
        if let Err(e)=result{eprintln!("{e}");std::process::exit(2)}return;
    }
    if args.len() == 3 && args[0] == "--mini-demo-self-test" {
        let result=args[2].to_str().and_then(Lang::parse)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput,"Use en or ru"))
            .and_then(|l|mini_demo_cli::check(Path::new(&args[1]),l));
        if let Err(e)=result { eprintln!("{e}"); std::process::exit(2); }
        return;
    }
    if args.len() == 3 && args[0] == "--self-test" {
        let result = args[2]
            .to_str()
            .and_then(Lang::parse)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Use en or ru"))
            .and_then(|l| self_check(Path::new(&args[1]), l));
        if let Err(e) = result {
            eprintln!("{e}");
            std::process::exit(2);
        }
        return;
    }
    if args.len() == 5 && args[0] == "--inspect-av" && args[4] == "--consent-vendor-policy" {
        let result = args[3]
            .to_str()
            .and_then(Lang::parse)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Use en or ru"))
            .and_then(|l| vendor_report(Path::new(&args[1]), Path::new(&args[2]), l));
        if let Err(e) = result {
            eprintln!("{e}");
            std::process::exit(2);
        }
        return;
    }
    if args.len() == 3 && args[0] == "--inspect-json" {
        if let Err(e) = static_json(Path::new(&args[1]), Path::new(&args[2])) {
            eprintln!("{e}");
            std::process::exit(2);
        }
        return;
    }
    if args.len() == 5 && args[0] == "--verify-hash" {
        let result = args[4]
            .to_str()
            .and_then(Lang::parse)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Use en or ru"))
            .and_then(|l| {
                args[2]
                    .to_str()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Invalid SHA-256"))
                    .and_then(|expected| {
                        verify_hash(Path::new(&args[1]), expected, Path::new(&args[3]), l)
                    })
            });
        match result {
            Ok(true) => return,
            Ok(false) => std::process::exit(3),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(2);
            }
        }
    }
    if args.len() == 4 && args[0] == "--inspect" {
        let result = args[3]
            .to_str()
            .and_then(Lang::parse)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Use en or ru"))
            .and_then(|l| static_report(Path::new(&args[1]), Path::new(&args[2]), l));
        if let Err(e) = result {
            eprintln!("{e}");
            std::process::exit(2);
        }
        return;
    }
    if args.len() == 3 && args[0] == "--engines" {
        let result = args[2]
            .to_str()
            .and_then(Lang::parse)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Use en or ru"))
            .and_then(|l| engine_report(Path::new(&args[1]), l));
        if let Err(e) = result {
            eprintln!("{e}");
            std::process::exit(2);
        }
        return;
    }
    if args.len() == 3 && args[0] == "--engine-trust" {
        let result = args[2]
            .to_str()
            .and_then(Lang::parse)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Use en or ru"))
            .and_then(|l| engine_trust_report(Path::new(&args[1]), l));
        if let Err(e) = result {
            eprintln!("{e}");
            std::process::exit(2);
        }
        return;
    }
    if args.len() == 3 && args[0] == "--lab-status" {
        let result = args[2]
            .to_str()
            .and_then(Lang::parse)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Use en or ru"))
            .and_then(|l| lab_report(Path::new(&args[1]), l));
        if let Err(e) = result {
            eprintln!("{e}");
            std::process::exit(2);
        }
        return;
    }
    if args.len() == 4 && args[0] == "--catalog-search" {
        let result = args[3]
            .to_str()
            .and_then(Lang::parse)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Use en or ru"))
            .and_then(|l| {
                args[1]
                    .to_str()
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "Invalid catalog query")
                    })
                    .and_then(|query| catalog_search(query, Path::new(&args[2]), l))
            });
        if let Err(e) = result {
            eprintln!("{e}");
            std::process::exit(2);
        }
        return;
    }
    if args.len() == 3 && args[0] == "--signatures" {
        let result = args[2]
            .to_str()
            .and_then(Lang::parse)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Use en or ru"))
            .and_then(|l| signature_report(Path::new(&args[1]), l));
        if let Err(e) = result {
            eprintln!("{e}");
            std::process::exit(2);
        }
        return;
    }
    if args.len() == 1 && args[0] == OsStr::new("--help") {
        println!(
            "FRACTURE: --inspect <input> <new-output.txt> <en|ru>\nFRACTURE: --inspect-json <input> <new-output.json>\nFRACTURE: --verify-hash <input> <expected-sha256> <new-output.txt> <en|ru>\nFRACTURE: --inspect-av <input> <new-output.txt> <en|ru> --consent-vendor-policy\nFRACTURE: --engines <new-output.txt> <en|ru>\nFRACTURE: --engine-trust <new-output.txt> <en|ru>\nFRACTURE: --lab-status <new-output.txt> <en|ru>\nFRACTURE: --signatures <new-output.txt> <en|ru>\nFRACTURE: --catalog-search <family-or-sha256> <new-output.txt> <en|ru>\nFRACTURE: --self-test <new-output.txt> <en|ru>\nFRACTURE: --mini-demo-self-test <new-output.txt> <en|ru>\nFRACTURE: --inspect-many <new-output.txt> <en|ru> <file1> [file2 ... file8]"
        );
        return;
    }
    #[cfg(windows)]
    {
        if args.is_empty() {
            win::run();
        } else {
            std::process::exit(2);
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!("GUI requires Windows. Offline CLI: --inspect <input> <new-output.txt> <en|ru>");
        std::process::exit(2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readiness_evidence_is_discovery_not_scan() {
        for l in [Lang::Ru, Lang::En] {
            let unknown = engine_report_text(l, None);
            assert_eq!(
                unknown.matches(l.t("не проверялся", "not checked")).count(),
                4
            );
            let mixed = engine_report_text(l, Some([true, false, true, false]));
            assert!(mixed.contains("2/4"));
            assert_eq!(
                mixed
                    .matches(l.t(
                        "найден кандидат CLI (проверен только заголовок)",
                        "candidate CLI found (header check only)"
                    ))
                    .count(),
                2
            );
            assert_eq!(
                mixed
                    .matches(l.t(
                        "кандидат CLI не найден или недоступен",
                        "candidate CLI not found or inaccessible"
                    ))
                    .count(),
                2
            );
        }
    }
}
