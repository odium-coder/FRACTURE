#![cfg_attr(windows, windows_subsystem = "windows")]
use odium_fileguard::{
    analysis,
    locale::{self, Clam, Defender, DrWeb, Eset, Lang},
};
use std::{ffi::OsStr, io, path::Path};

#[cfg(windows)]
mod lab_win;
#[cfg(windows)]
mod platform;
#[cfg(windows)]
mod win;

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
        let (d, c, e, w) = if r.known_sample.is_some() {
            (Defender::NotRun, Clam::NotRun, Eset::NotRun, DrWeb::NotRun)
        } else {
            platform::scan_av(path, &r, |_| {})
        };
        let mut report = locale::render(l, &r, None, d, c, e, w);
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
const MAX_BATCH: usize = 8;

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
            "FRACTURE: --inspect <input> <new-output.txt> <en|ru>\nFRACTURE: --inspect-av <input> <new-output.txt> <en|ru> --consent-vendor-policy\nFRACTURE: --engines <new-output.txt> <en|ru>\nFRACTURE: --engine-trust <new-output.txt> <en|ru>\nFRACTURE: --lab-status <new-output.txt> <en|ru>\nFRACTURE: --signatures <new-output.txt> <en|ru>\nFRACTURE: --self-test <new-output.txt> <en|ru>\nFRACTURE: --inspect-many <new-output.txt> <en|ru> <file1> [file2 ... file8]"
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
