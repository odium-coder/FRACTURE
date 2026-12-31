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
            "FRACTURE: --inspect <input> <new-output.txt> <en|ru>\nFRACTURE: --engines <new-output.txt> <en|ru>\nFRACTURE: --lab-status <new-output.txt> <en|ru>\nFRACTURE: --signatures <new-output.txt> <en|ru>"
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
