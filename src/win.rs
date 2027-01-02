//! Native Win32 UI. Only the UI/OS integration modules use FFI.
#[path = "win_guest_demo.rs"]
mod guest_demo;
// Separate controller for the pinned benign Linux Desktop, never arbitrary files.
#[path = "win_desktop.rs"]
mod desktop_win;
#[path = "debian_provision_win.rs"]
mod debian_win;
#[path = "win_guest_settings.rs"]
mod guest_settings;
#[path = "win_dark_dialog.rs"]
mod dark_dialog;
#[path = "win_debian_package_status.rs"]
mod debian_package_status;
#[path = "native_button_state.rs"]
mod native_button_state;
#[path = "win_language_dialog.rs"]
mod language_dialog;
#[cfg(feature="qemu-windows-clean-dev")]
#[path="win_qemu_clean_runtime.rs"] mod qemu_clean_rt;
#[cfg(feature="qemu-windows-clean-dev")]
#[path="win_qemu_clean_ui.rs"] mod qemu_clean_ui;
#[cfg(feature="windows-uefi-manager-prototype")]
#[path="win_uefi_manager.rs"] mod uefi_manager_ui;
#[cfg(feature="qemu-windows-clean-dev")]
#[path="win_qemu_tool_install.rs"] mod qemu_tool_install;
#[path = "win_windows_media.rs"]
mod windows_media_ui;
#[path = "win_volume_picker.rs"]
mod win_volume_picker;
#[path = "win_iso_preflight.rs"]
mod iso_preflight_ui;
#[path = "win_source_choices.rs"]
mod source_choices_ui;
#[path = "win_iso_download_transport.rs"]
mod iso_download_win;
#[path = "win_iso_download.rs"]
mod iso_download_ui;
#[cfg(feature="windows-guest-admin")]
#[path = "win_clean_guest.rs"]
mod clean_guest_ui;
use odium_fileguard::{debian_provision as dp,desktop_verify as dv};
use odium_fileguard::windows_mini_access::{self as mini,View as MiniView,SelectorLayout};
#[allow(dead_code)]
#[path = "../research/ingress_protocol_model.rs"]
mod protocol_model;
use crate::{
    lab_win,
    platform::{self, wide},
};
use odium_fileguard::{
    analysis::{self, Report},
    av::{self, AutoDecision, Progress},
    desktop::{Readiness as DesktopReadiness, MIN_RAM, MAX_RAM, STEP},
    lab::{self, HostEvidence},
    windows_guest_plan as wgp, readiness_text, lab_host_bridge,
    locale::{self, Clam, Defender, DrWeb, Eset, EvidenceLevel, Lang},
    reputation::{self, Reputation},
    vt_api::{self, ApiKey, LookupError},
};
use std::{
    cell::{Cell, RefCell},
    io::Write,
    path::PathBuf,
    ptr::{null, null_mut},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Instant,
};
use windows_sys::Win32::{
    Foundation::*,
    Graphics::{Dwm::DwmSetWindowAttribute, Gdi::*},
    System::LibraryLoader::{GetModuleHandleW, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
    UI::{
        Controls::{
            DRAWITEMSTRUCT, EM_GETFIRSTVISIBLELINE, EM_GETLINECOUNT, EM_LINESCROLL, EM_SETMARGINS,
            EM_SETREADONLY, EM_SETSEL, ODS_DISABLED, ODS_FOCUS, ODS_SELECTED, ShowScrollBar,
            WM_MOUSELEAVE,
        },
        HiDpi::{
            DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForWindow,
            SetProcessDpiAwarenessContext,
        },
        Input::KeyboardAndMouse::{
            EnableWindow, GetFocus, GetKeyState, IsWindowEnabled, ReleaseCapture, SetCapture,
            SetFocus, TME_LEAVE, TRACKMOUSEEVENT, TrackMouseEvent, VK_CONTROL, VK_MENU, VK_RETURN,
        },
        Shell::{
            DefSubclassProc, DragAcceptFiles, DragFinish, DragQueryFileW, HDROP,
            RemoveWindowSubclass, SetWindowSubclass,
        },
        WindowsAndMessaging::*,
    },
};

const PICK: usize = 101;
const AV: usize = 102;
const IMPORT: usize = 103;
const LAB_CHECK: usize = 104;
const SAVE: usize = 105;
const LANGUAGE: usize = 106;
const RESET: usize = 107;
const SCAN: usize = 108;
const DETAILS: usize = 109;
const SETTINGS_BACK: usize = 110;
const AUTO_AV: usize = 111;
const ENGINE_CHECK: usize = 112;
const CLEAR_RECENT: usize = 113;
const VT_LOOKUP: usize = 114;
const BATCH_PICK: usize = 115;
// LAB_START opens only the built-in demo; transfer and Windows guest report stay blocked.
const LAB_START: usize = 116;
const LAB_TRANSFER: usize = 117;
const LAB_REPORT: usize = 118;
const LAB_PROTOCOL_TEST: usize = 119;
const UPDATE_APP: usize=120;
const UPDATE_DESKTOP: usize=121;
const DESKTOP_CHECK: usize = 122;
const DESKTOP_OPEN: usize = 123;
const DEBIAN_ACTION: usize = 124;
const MINI_TOOLS: usize = 125;
const UPDATE_SIDEBAR: usize = 126;
const UPDATE_AUTO: usize = 127;
const WINDOWS_ADVANCED: usize = 128;
const WINDOWS_PREPARE: usize = 129;
const MINI_DEBIAN: usize = 130;
const MINI_DIAGNOSTICS: usize = 131;
const ENGINE_NAMES: [&str; 4] = ["Microsoft Defender", "ClamAV", "ESET", "Dr.Web"];
const N_ANALYSIS: usize = 201;
const N_BEHAVIOR: usize = 202;
const N_REPORT: usize = 203;
const N_SETTINGS: usize = 204;
const WID: i32 = 1200;
const HEI: i32 = 780;
const BG: u32 = rgb(0, 0, 0);
const SIDEBAR: u32 = rgb(7, 7, 7);
const SURFACE: u32 = rgb(13, 13, 13);
const INSET: u32 = rgb(10, 10, 10);
const CARD: u32 = rgb(22, 22, 22);
const HOVER: u32 = rgb(32, 32, 32);
const BORDER: u32 = rgb(41, 41, 41);
const TEXT: u32 = rgb(242, 242, 242);
const DIM: u32 = rgb(173, 173, 173);
const DISABLED: u32 = rgb(126, 126, 126);
const PRIMARY_INK: u32 = rgb(10, 10, 10);
const REPORT_BG: u32 = SURFACE;
const CAUTION: u32 = rgb(233, 187, 111);
const ALERT: u32 = rgb(255, 116, 108);
// RichEdit messages and CHARFORMATW from the Windows SDK richedit.h.
const EM_SETBKGNDCOLOR_RICH: u32 = WM_USER + 67;
const EM_SETCHARFORMAT_RICH: u32 = WM_USER + 68;
const EM_EXLIMITTEXT_RICH: u32 = WM_USER + 53;
const CFM_COLOR_RICH: u32 = 0x40000000;
const CFM_BOLD_RICH: u32 = 1;
const CFM_SIZE_RICH: u32 = 0x80000000;
const CFE_BOLD_RICH: u32 = 1;
const SCF_ALL_RICH: usize = 4;
const SCF_SELECTION_RICH: usize = 1;
const EM_FINDTEXTEXW_RICH: u32 = WM_USER + 124;
const FR_DOWN_RICH: usize = 1;
const FR_MATCHCASE_RICH: usize = 4;
#[repr(C)]
struct CharRange {
    min: i32,
    max: i32,
}
#[repr(C)]
struct FindTextExW {
    range: CharRange,
    text: *const u16,
    found: CharRange,
}
fn emphasis(color: u32, bold: bool) -> CharFormatW {
    CharFormatW {
        cb_size: std::mem::size_of::<CharFormatW>() as u32,
        mask: CFM_COLOR_RICH | CFM_BOLD_RICH | CFM_SIZE_RICH,
        effects: if bold { CFE_BOLD_RICH } else { 0 },
        height: 225,
        offset: 0,
        text_color: color,
        charset: 0,
        family: 0,
        face: [0; 32],
    }
}
fn rich_emphasize(hwnd: HWND, phrase: &str, color: u32) {
    rich_format(hwnd, phrase, color, 225);
}
fn rich_format(hwnd: HWND, phrase: &str, color: u32, height_twips: i32) {
    if phrase.is_empty() {
        return;
    }
    let phrase = wide(phrase);
    let mut query = FindTextExW {
        range: CharRange { min: 0, max: -1 },
        text: phrase.as_ptr(),
        found: CharRange { min: -1, max: -1 },
    };
    // The RichEdit itself returns UTF-16 character ranges; this avoids
    // assuming how it normalized CR/LF and supplementary characters.
    unsafe {
        if SendMessageW(
            hwnd,
            EM_FINDTEXTEXW_RICH,
            FR_DOWN_RICH | FR_MATCHCASE_RICH,
            (&mut query as *mut FindTextExW) as isize,
        ) >= 0
            && query.found.min >= 0
            && query.found.max > query.found.min
            && query.found.max <= 1_048_576
        {
            SendMessageW(
                hwnd,
                EM_SETSEL,
                query.found.min as usize,
                query.found.max as isize,
            );
            let mut f = emphasis(color, true);
            f.height = height_twips.clamp(225, 285);
            SendMessageW(
                hwnd,
                EM_SETCHARFORMAT_RICH,
                SCF_SELECTION_RICH,
                (&f as *const CharFormatW) as isize,
            );
        }
    }
}
fn evidence_color(level: EvidenceLevel) -> u32 {
    match level {
        EvidenceLevel::KnownSample | EvidenceLevel::LocalDetection => ALERT,
        EvidenceLevel::LocalAlert
        | EvidenceLevel::HistoricalMalicious
        | EvidenceLevel::HistoricalSuspicious
        | EvidenceLevel::StaticIndicators
        | EvidenceLevel::Incomplete => CAUTION,
        EvidenceLevel::NoAlerts | EvidenceLevel::Insufficient => TEXT,
    }
}
#[repr(C)]
struct CharFormatW {
    cb_size: u32,
    mask: u32,
    effects: u32,
    height: i32,
    offset: i32,
    text_color: u32,
    charset: u8,
    family: u8,
    face: [u16; 32],
}
fn set_report_theme(hwnd: HWND) {
    let fmt = emphasis(TEXT, false);
    unsafe {
        SendMessageW(hwnd, EM_SETREADONLY, 0, 0);
        SendMessageW(hwnd, EM_SETBKGNDCOLOR_RICH, 0, REPORT_BG as isize);
        SendMessageW(
            hwnd,
            EM_SETCHARFORMAT_RICH,
            SCF_ALL_RICH,
            (&fmt as *const CharFormatW) as isize,
        );
        SendMessageW(
            hwnd,
            EM_SETCHARFORMAT_RICH,
            0,
            (&fmt as *const CharFormatW) as isize,
        );
        // No themed native scrollbar to flash white; the parent draws its own track.
        ShowScrollBar(hwnd, SB_VERT, 0);
        ShowScrollBar(hwnd, SB_HORZ, 0);
        SendMessageW(hwnd, EM_SETREADONLY, 1, 0);
    }
}
unsafe extern "system" fn report_subclass(
    hwnd: HWND,
    message: u32,
    w: WPARAM,
    l: LPARAM,
    _id: usize,
    _ref: usize,
) -> LRESULT {
    if message == WM_KEYDOWN && w == b'A' as usize && unsafe { GetKeyState(VK_CONTROL as i32) } < 0
    {
        unsafe {
            SendMessageW(hwnd, EM_SETSEL, 0, -1);
        }
        return 0;
    }
    if message == WM_MOUSEWHEEL {
        let delta = ((w >> 16) & 0xffff) as u16 as i16 as i32;
        if delta != 0 {
            let lines = -delta.signum() * (delta.abs() / 120).max(1) * 3;
            unsafe {
                SendMessageW(hwnd, EM_LINESCROLL, 0, lines as isize);
            }
            return 0;
        }
    }
    if message == WM_NCDESTROY {
        unsafe {
            RemoveWindowSubclass(hwnd, Some(report_subclass), 1);
        }
    }
    unsafe { DefSubclassProc(hwnd, message, w, l) }
}

const fn rgb(r: u32, g: u32, b: u32) -> u32 {
    r | (g << 8) | (b << 16)
}

thread_local! {
    static STATE:RefCell<Option<App>>=const{RefCell::new(None)};
    // Owner-drawn controls can synchronously request a paint during MoveWindow,
    // SetWindowText, or EnableWindow. Keep immutable paint inputs available
    // even while the parent App is temporarily being handled.
    static PAINT: Cell<Option<ButtonPaint>> = const { Cell::new(None) };
    static HOVER_TRACK: RefCell<Vec<HoverTransition>> = const { RefCell::new(Vec::new()) };
}
#[derive(Clone, Copy)]
struct ButtonPaint {
    dpi: u32,
    bold: HFONT,
    brush: HBRUSH,
    page: Page,
    lang: Lang,
    has_file: bool,
    show_details: bool,
    auto_av: bool,
    batch_running: bool,
    mini_tools_caption: &'static str,
    update_button: &'static str,
    update_auto: bool,
    update_available: bool,
    motion: NavMotion,
}
struct Ui {
    icon: HICON,
    hwnd: HWND,
    report: HWND,
    report_text: String,
    scroll_track: Option<RECT>,
    last_scroll: (i32, i32),
    scroll_dragging: bool,
    buttons: Vec<(usize, HWND)>,
    brush: HBRUSH,
    font: HFONT,
    small: HFONT,
    bold: HFONT,
    title: HFONT,
    dpi: u32,
}
enum Work {
    Updates(odium_fileguard::updates::Component,odium_fileguard::updates::Installed,Result<odium_fileguard::updates::Catalog,odium_fileguard::updates::Error>),
    Inspect(PathBuf, Result<Report, String>, bool),
    Av(Defender, Clam, Eset, DrWeb, [Option<i32>; 4]),
    AvProgress(Progress),
    Import(Result<Reputation, String>),
    VtLookup(Result<Reputation, LookupError>),
    BatchStarted(usize),
    BatchItem(usize, Result<BatchEvidence, String>),
    BatchFinished(bool),
    Lab(HostEvidence),
    LabProtocol(protocol_model::Report),
    DesktopReady(DesktopReadiness, Vec<u32>),
    DebianProgress(dp::Progress),
    DebianCheckProgress(dv::Progress),
    DebianVerifying,
    DebianCommitted,
    DebianDone(dp::Local, bool),
    Readiness([bool; 4]),
    AutoConsentChanged,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum EngineReadiness {
    #[default]
    Unchecked,
    Checking,
    Checked([bool; 4]),
    Interrupted,
}
impl EngineReadiness {
    fn label(self, l: Lang, i: usize) -> &'static str {
        match self {
            Self::Unchecked => l.t("Не проверялся", "Not checked"),
            Self::Checking => l.t("Поиск CLI…", "Looking for CLI…"),
            Self::Checked(found) if found.get(i).copied() == Some(true) => {
                l.t("Путь-кандидат найден", "Candidate path found")
            }
            Self::Checked(_) => l.t("Не найден / недоступен", "Not found / inaccessible"),
            Self::Interrupted => l.t("Не завершено", "Incomplete"),
        }
    }
    fn color(self, i: usize) -> u32 {
        match self {
            Self::Checked(found) if found.get(i).copied() == Some(true) => TEXT,
            Self::Interrupted => CAUTION,
            _ => DIM,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct RecentInspection {
    name: String,
    sha256: String,
    bytes: u64,
}
#[derive(Default)]
struct RecentChecks {
    entries: Vec<RecentInspection>,
}
impl RecentChecks {
    fn record(&mut self, r: &Report) {
        // Only a sanitized basename, digest and size. No path,
        // file content, external transfer, disk persistence or AV verdict.
        self.record_metadata(&r.filename, &r.sha256, r.size);
    }
    fn record_metadata(&mut self, filename: &str, sha256: &str, bytes: u64) {
        let entry = RecentInspection {
            name: analysis::sanitize_display(filename, 96),
            sha256: sha256.to_owned(),
            bytes,
        };
        self.entries.retain(|old| old != &entry);
        self.entries.insert(0, entry);
        self.entries.truncate(5);
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
enum VtRequest {
    #[default]
    NotRequested,
    Requested,
    Complete,
    Failed(LookupError),
    Interrupted,
}
impl VtRequest {
    fn context(self, l: Lang) -> String {
        let state = match self {
            Self::NotRequested => l.t("не запрашивался", "not requested").into(),
            Self::Requested => l.t("ожидается исторический HTTPS-ответ; результат ещё не получен",
                                  "waiting for historical HTTPS response; no result yet").into(),
            Self::Complete => l.t("получены проверенные по SHA-256 исторические сведения; новый скан не выполнялся",
                                 "historical records matched to SHA-256; no new scan was performed").into(),
            Self::Failed(err) => err.message(l),
            Self::Interrupted => l.t("запрос прерван без подтверждённого результата",
                                    "lookup interrupted without a confirmed result").into(),
        };
        format!(
            "{}: {state}. {}",
            l.t(
                "Отдельный запрос VirusTotal по SHA-256",
                "Separate VirusTotal SHA-256 lookup"
            ),
            l.t(
                "Отсутствие ответа не подтверждает безопасность.",
                "Absence of a response does not establish safety."
            )
        )
    }
}
// Sequential, explicitly selected static batch. A batch owns no file bytes,
// disassembly export, vendor scanner request, API key, or network capability.
#[derive(Clone, Debug)]
struct BatchEvidence {
    name: String,
    sha256: String,
    bytes: u64,
    kind: String,
    level: EvidenceLevel,
    known: Option<String>,
}
impl BatchEvidence {
    fn from_report(r: Report) -> Self {
        let level = locale::assessment_level(
            &r,
            None,
            Defender::NotRun,
            Clam::NotRun,
            Eset::NotRun,
            DrWeb::NotRun,
        );
        Self {
            name: analysis::sanitize_display(&r.filename, 140),
            sha256: r.sha256,
            bytes: r.size,
            kind: format!("{:?}", r.kind),
            level,
            known: r.known_sample.map(|n| analysis::sanitize_display(n, 180)),
        }
    }
}
#[derive(Debug)]
enum BatchRowState {
    Pending,
    Running,
    Complete(BatchEvidence),
    Failed(String),
    Skipped,
    Interrupted,
}
struct BatchRow {
    name: String,
    state: BatchRowState,
}
struct BatchReport {
    rows: Vec<BatchRow>,
    running: bool,
    stop_requested: bool,
    cancel: Arc<AtomicBool>,
}
impl BatchReport {
    fn new(paths: &[PathBuf]) -> Option<Self> {
        if paths.is_empty() || paths.len() > odium_fileguard::paths::MAX_BATCH_FILES {
            return None;
        }
        Some(Self {
            rows: paths
                .iter()
                .map(|p| BatchRow {
                    name: p
                        .file_name()
                        .map(|n| analysis::sanitize_display(&n.to_string_lossy(), 140))
                        .unwrap_or_default(),
                    state: BatchRowState::Pending,
                })
                .collect(),
            running: true,
            stop_requested: false,
            cancel: Arc::new(AtomicBool::new(false)),
        })
    }
    fn start(&mut self, index: usize) {
        if self.running {
            if let Some(row) = self.rows.get_mut(index) {
                if matches!(row.state, BatchRowState::Pending) {
                    row.state = BatchRowState::Running;
                }
            }
        }
    }
    fn completed(
        &mut self,
        index: usize,
        result: Result<BatchEvidence, String>,
    ) -> Option<&BatchEvidence> {
        if !self.running {
            return None;
        }
        let row = self.rows.get_mut(index)?;
        if !matches!(row.state, BatchRowState::Running) {
            return None;
        }
        row.state = match result {
            Ok(evidence) => BatchRowState::Complete(evidence),
            Err(error) => BatchRowState::Failed(analysis::sanitize_display(&error, 220)),
        };
        if let BatchRowState::Complete(evidence) = &row.state {
            Some(evidence)
        } else {
            None
        }
    }
    fn stop(&mut self) {
        if self.running {
            self.stop_requested = true;
            self.cancel.store(true, Ordering::Release);
        }
    }
    fn finish(&mut self, cancelled: bool) {
        // Only a confirmed worker cancellation marks a waiting file skipped.
        // A missing result/worker disconnect is not presented as success.
        for row in &mut self.rows {
            match row.state {
                BatchRowState::Pending if cancelled => row.state = BatchRowState::Skipped,
                BatchRowState::Pending | BatchRowState::Running => {
                    row.state = BatchRowState::Interrupted
                }
                _ => (),
            }
        }
        self.running = false;
    }
    fn counts(&self) -> [usize; 7] {
        // complete, failed, skipped, interrupted, running, pending, exact
        let mut count = [0; 7];
        for row in &self.rows {
            match &row.state {
                BatchRowState::Complete(e) => {
                    count[0] += 1;
                    count[6] += usize::from(e.level == EvidenceLevel::KnownSample);
                }
                BatchRowState::Failed(_) => count[1] += 1,
                BatchRowState::Skipped => count[2] += 1,
                BatchRowState::Interrupted => count[3] += 1,
                BatchRowState::Running => count[4] += 1,
                BatchRowState::Pending => count[5] += 1,
            }
        }
        count
    }
    fn status(&self, l: Lang) -> String {
        let n = self.counts();
        if self.running {
            if self.stop_requested {
                l.t(
                    "Остановка после текущего файла…",
                    "Stopping after the current file…",
                )
                .into()
            } else {
                format!(
                    "{}: {}/{}",
                    l.t("Обработано", "Processed"),
                    n[0] + n[1],
                    self.rows.len()
                )
            }
        } else {
            format!(
                "{}: {}/{} · {} {} · {} {}",
                l.t("Статический анализ завершён", "Static batch ended"),
                n[0],
                self.rows.len(),
                n[1],
                l.t("ошибок", "errors"),
                n[2] + n[3],
                l.t("не проверено", "not inspected")
            )
        }
    }
    fn render(&self, l: Lang) -> String {
        use std::fmt::Write as _;
        let t = |ru, en| l.t(ru, en);
        let n = self.counts();
        let mut out = format!(
            "{}\n{}\n{}\n\n",
            t("ПАКЕТНЫЙ СТАТИЧЕСКИЙ АНАЛИЗ", "STATIC BATCH INSPECTION"),
            self.status(l),
            t(
                "Только выбранные файлы. Антивирусы, VirusTotal и исполнение файлов для пакета отключены, даже при включённой автоматической AV-проверке.",
                "Only selected files. Vendor antivirus scans, VirusTotal and file execution are disabled for the batch, even with automatic AV enabled."
            )
        );
        let _ = writeln!(
            out,
            "{}: {} · {}: {} · {}: {} · {}: {} · {}: {} · {}: {}\n{}: {}\n",
            t("Всего", "Total"),
            self.rows.len(),
            t("Завершено", "Completed"),
            n[0],
            t("Ошибки", "Errors"),
            n[1],
            t("Пропущено", "Skipped"),
            n[2],
            t("Прервано", "Interrupted"),
            n[3],
            t("Ожидают / проверяются", "Waiting / inspecting"),
            n[4] + n[5],
            t(
                "Точные совпадения с известными SHA-256",
                "Exact known malicious SHA-256 matches"
            ),
            n[6]
        );
        for (i, row) in self.rows.iter().enumerate() {
            let name = if row.name.is_empty() {
                t("(имя недоступно)", "(name unavailable)")
            } else {
                &row.name
            };
            let _ = writeln!(out, "{}. {name}", i + 1);
            match &row.state {
                BatchRowState::Complete(e) => {
                    let _ = writeln!(
                        out,
                        "   {}: {} {} · {}: {}\n   SHA-256: {}\n   {}",
                        t("Размер", "Size"),
                        e.bytes,
                        t("байт", "bytes"),
                        t("Тип", "Type"),
                        e.kind,
                        e.sha256,
                        e.level.headline(l)
                    );
                    if let Some(known) = &e.known {
                        let _ = writeln!(
                            out,
                            "   {}: {known}",
                            t(
                                "Точная запись локальной базы",
                                "Exact local database record"
                            )
                        );
                    }
                }
                BatchRowState::Failed(error) => {
                    let _ = writeln!(
                        out,
                        "   {}: {error}",
                        t(
                            "Ошибка локального анализа; вердикт отсутствует",
                            "Static inspection failed; no verdict"
                        )
                    );
                }
                BatchRowState::Pending => {
                    let _ = writeln!(out, "   {}", t("Ожидает анализа", "Waiting for inspection"));
                }
                BatchRowState::Running => {
                    let _ = writeln!(
                        out,
                        "   {}",
                        t(
                            "Чтение файла… результат ещё не получен",
                            "Reading file… no result yet"
                        )
                    );
                }
                BatchRowState::Skipped => {
                    let _ = writeln!(
                        out,
                        "   {}",
                        t("Пропущен после остановки", "Skipped after cancellation")
                    );
                }
                BatchRowState::Interrupted => {
                    let _ = writeln!(
                        out,
                        "   {}",
                        t(
                            "Анализ прерван без результата",
                            "Interrupted without a result"
                        )
                    );
                }
            }
            out.push('\n');
        }
        let _ = writeln!(
            out,
            "{}",
            t(
                "Это сводка, не заключение о безопасности. Для подробного отчёта выберите файл отдельно. Имена, размеры и SHA-256 относятся к прочитанным данным на момент анализа.",
                "This is a summary, not a safety verdict. Select a file individually for its detailed report. Names, sizes and SHA-256 refer to the data inspected at the time of analysis."
            )
        );
        out
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum LabCheckState {
    #[default]
    Unchecked,
    Checking,
    Completed,
    Interrupted,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LabNotice {
    TransferBlocked,
    GuestActionBlocked,
    UseStaticTabs,
    DesktopOpened,
    DesktopCheckRequired,
    DesktopOpenFailed,
}
const LAB_CARD_COUNT: usize = 3;
fn guest_control(id: usize) -> bool {
    matches!(id, LAB_TRANSFER | LAB_REPORT)
}
fn lab_notice_text(l: Lang, notice: LabNotice) -> &'static str {
    match notice {
        LabNotice::TransferBlocked => l.t(
            "Передача в диагностическую лабораторию недоступна. Чистый Debian имеет отдельный входной CD; для статического анализа откройте «Главная».",
            "Import into the diagnostic lab is unavailable. Clean Debian has a separate inbound CD; open Home for static file inspection.",
        ),
        LabNotice::GuestActionBlocked => l.t(
            "Действие недоступно в диагностической лаборатории: проверенной среды поведенческого анализа нет.",
            "Action unavailable in the diagnostic lab: no verified behavioral-analysis environment is available.",
        ),
        LabNotice::UseStaticTabs => l.t(
            "Действие с обычным файлом доступно на «Главная» или «Отчёт», не в мини-системе.",
            "Ordinary file actions belong to Home or Report, not the Mini-system.",
        ),
        LabNotice::DesktopOpened => l.t(
            "Открыт контроллер Desktop. Это ещё не подтверждение загрузки гостя.",
            "Desktop controller opened. This does not establish a guest boot.",
        ),
        LabNotice::DesktopCheckRequired => l.t(
            "Запуск Desktop требует успешной проверки локальной среды.",
            "Desktop requires a successful check of the local environment.",
        ),
        LabNotice::DesktopOpenFailed => l.t(
            "Контроллер Desktop не открыт. Проверьте среду заново.",
            "Desktop controller not opened. Check the environment again.",
        ),
    }
}
fn lab_block_reason(l: Lang, state: LabCheckState, evidence: Option<HostEvidence>) -> String {
    match state {
        LabCheckState::Unchecked => l.t(
            "Проверка хоста ещё не запрошена. Проверенной изолированной Windows нет.",
            "Host check not requested. No verified isolated Windows guest is available.",
        ).into(),
        LabCheckState::Checking => l.t(
            "Выполняется чтение возможностей Windows. Изолированная Windows не запускается.",
            "Reading Windows capabilities. No isolated Windows guest is being started.",
        ).into(),
        LabCheckState::Interrupted => l.t(
            "Проверка хоста не завершена. Изолированная Windows остаётся заблокированной.",
            "Host check incomplete. The isolated Windows guest remains blocked.",
        ).into(),
        LabCheckState::Completed => match evidence.map(|e| e.whp) {
            Some(lab::Whp::CapabilityQueryFailed(hr)) if hr as u32 == 0x80070005 => l.t(
                "WHP: Windows отказала в доступе (0x80070005). Проверенной изолированной Windows нет.",
                "WHP: Windows denied access (0x80070005). No verified isolated Windows guest is available.",
            ).into(),
            Some(lab::Whp::HypervisorReported) => l.t(
                "Windows сообщает о гипервизоре. Это не подтверждение гостевой системы или её изоляции.",
                "Windows reports a hypervisor. This does not verify a guest or its isolation.",
            ).into(),
            Some(lab::Whp::CapabilityQueryFailed(hr)) => format!(
                "{} (0x{:08X}). {}",
                l.t("WHP: запрос не удался", "WHP: query failed"), hr as u32,
                l.t("Запуск изолированной Windows заблокирован.","Isolated Windows launch is blocked.")
            ),
            Some(_) => l.t(
                "Проверка хоста завершена. Изолированная Windows и проверенный обмен отсутствуют.",
                "Host check completed. A verified isolated Windows guest and transfer boundary are missing.",
            ).into(),
            None => l.t(
                "Результат хоста отсутствует. Запуск изолированной Windows заблокирован.",
                "Host evidence missing. Isolated Windows launch is blocked.",
            ).into(),
        }
    }
}
// A successful cached validation merely enables the controller. Its open/launch
// path must check the fixed local runtime and image again before execution.
// No path from file selection, drag/drop, package metadata or analysis reaches it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
enum DesktopCheckState {
    #[default]
    Unchecked,
    Checking,
    Checked { readiness: DesktopReadiness, ram: Vec<u32> },
    Interrupted,
}
impl DesktopCheckState {
    fn checked(readiness: DesktopReadiness, mut ram: Vec<u32>) -> Self {
        ram.sort_unstable();
        ram.dedup();
        // Match controller policy instead of inventing a second RAM range; the
        // list is only informational, and the controller owns selection.
        let readiness = if readiness == DesktopReadiness::Ready && !Self::valid_ram(&ram) {
            DesktopReadiness::RamUnavailable
        } else { readiness };
        if readiness != DesktopReadiness::Ready { ram.clear(); }
        Self::Checked { readiness, ram }
    }
    fn valid_ram(ram: &[u32]) -> bool {
        !ram.is_empty() && ram.len() <= ((MAX_RAM-MIN_RAM)/STEP + 1) as usize
            && ram.iter().all(|n| (MIN_RAM..=MAX_RAM).contains(n) && n % STEP == 0)
    }
    fn can_open(&self) -> bool {
        matches!(self, Self::Checked { readiness: DesktopReadiness::Ready, ram } if Self::valid_ram(ram))
    }
    fn label(&self, l: Lang) -> &'static str {
        match self {
            Self::Unchecked => l.t("Не проверено", "Not checked"),
            Self::Checking => l.t("Проверяется…", "Checking…"),
            Self::Interrupted => l.t("Не завершено", "Incomplete"),
            Self::Checked { readiness: DesktopReadiness::RuntimeUnavailable, .. } => l.t("Среда не подтверждена", "Runtime not verified"),
            Self::Checked { readiness: DesktopReadiness::MediaUnavailable, .. } => l.t("Образ не подтверждён", "Image not verified"),
            Self::Checked { readiness: DesktopReadiness::RamUnavailable, .. } => l.t("Недоступна память", "RAM unavailable"),
            Self::Checked { readiness: DesktopReadiness::Ready, .. } if self.can_open() => l.t("Проверка пройдена", "Local check passed"),
            Self::Checked { .. } => l.t("Запуск недоступен", "Launch blocked"),
        }
    }
    fn description(&self, l: Lang) -> String {
        let t = |ru, en| l.t(ru,en);
        let mut out = match self {
            Self::Unchecked => t("Локальные компоненты ещё не проверялись. Нажмите «Проверить среду».", "Local components have not been checked. Select Check environment."),
            Self::Checking => t("Проверяются локальные компоненты. Ни гостевая система, ни установка не запущены.", "Checking local components. No guest or installation has been started."),
            Self::Interrupted => t("Проверка не завершена; открытие контроллера заблокировано.", "Validation incomplete; opening the controller is blocked."),
            Self::Checked { readiness: DesktopReadiness::RuntimeUnavailable, .. } => t("Точный локальный комплект QEMU не подтверждён. Отсутствующие, изменённые и лишние файлы также блокируют запуск. Сначала проверьте комплект; программа не удаляет файлы и не запускает установку.", "The exact local QEMU package was not confirmed. Missing, changed or extra files also block launch. Validate the package first; the app does not delete files or start an installer."),
            Self::Checked { readiness: DesktopReadiness::MediaUnavailable, .. } => t("Требуемый официальный образ Linux или подготовленные компоненты Desktop не подтверждены. Произвольные образы и файлы не принимаются.", "The required official Linux image or prepared Desktop components were not confirmed. Arbitrary images and files are not accepted."),
            Self::Checked { readiness: DesktopReadiness::RamUnavailable, .. } => t("Нет подтверждённого доступного варианта объёма RAM с резервом памяти хоста. Запуск заблокирован.", "No RAM option with the required host memory reserve was confirmed. Launch is blocked."),
            Self::Checked { readiness: DesktopReadiness::Ready, .. } if self.can_open() => t("Локальные компоненты прошли проверку. Можно открыть отдельный контроллер, который повторно проверит среду и предложит объём RAM. Это не доказательство загрузки гостя или надёжности изоляции.", "Local components passed validation. Open the separate controller, which revalidates the environment and offers RAM choices. This is not proof of guest boot or isolation security."),
            Self::Checked { .. } => t("Нет полного результата проверки; запуск заблокирован.", "No complete validation result; launch blocked."),
        }.to_owned();
        if self.can_open() {
            if let Self::Checked { ram, .. } = self {
                let sizes = if ram.len() > 6 && ram.windows(2).all(|w| w[1]-w[0] == STEP) {
                    format!("{}–{} {} {} {}", ram[0], ram[ram.len()-1], t("МиБ", "MiB"), t("шаг", "step"), STEP)
                } else {
                    format!("{} {}", ram.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(", "), t("МиБ", "MiB"))
                };
                out.push_str(&format!("\n{}: {}.", t("Доступные при проверке варианты RAM", "RAM options at validation"), sizes));
            }
        }
        out
    }
}
// A completed *read-only* probe contributes only measured host facts.
// Every uncollected prerequisite remains unknown. No download/install or
// hypervisor permission, local ISO, license or consent is inferred.
fn windows_guest_assessment_for(state: LabCheckState, evidence: Option<HostEvidence>, profile: odium_fileguard::windows_guest_resources::Resources) -> wgp::GuestAssessment {
    let host = if state == LabCheckState::Completed {
        evidence.as_ref().map(lab_host_bridge::from_readonly_lab).unwrap_or_default()
    } else { wgp::HostEvidence::default() };
    let plan = wgp::GuestPlan {
        generation: 2, vcpus: 2, ram_mib: u64::from(profile.ram_mib), disk_bytes: u64::from(profile.disk_gib) * wgp::GIB,
        data_slot: "windows-guest-01".to_owned(),
        ..Default::default()
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs()).unwrap_or(0);
    wgp::assess_guest(&host, &Default::default(), &Default::default(), &plan,
        &Default::default(), &Default::default(), now)
}
#[cfg(test)]
fn windows_guest_assessment(state:LabCheckState,evidence:Option<HostEvidence>)->wgp::GuestAssessment{
 windows_guest_assessment_for(state,evidence,odium_fileguard::windows_guest_resources::Resources::default())
}
fn windows_guest_card_status(l:Lang,state:LabCheckState,evidence:Option<HostEvidence>)->&'static str {
    match state {
        LabCheckState::Unchecked => l.t("Не проверено","Not checked"),
        LabCheckState::Checking => l.t("Проверяется…","Checking…"),
        LabCheckState::Interrupted => l.t("Не завершено","Incomplete"),
        LabCheckState::Completed => {
            if evidence.as_ref().map(lab_host_bridge::from_readonly_lab).is_some_and(|h|
                h.backend == wgp::BackendObservation::WhpAccessDenied) {
                l.t("WHP: отказано в доступе","WHP: access denied")
            } else { l.t("Требования не подтверждены","Requirements unverified") }
        }
    }
}
fn windows_guest_policy_text(l:Lang,state:LabCheckState,evidence:Option<HostEvidence>)->String {
    let t=|ru,en|l.t(ru,en);
    let ru=matches!(l,Lang::Ru);
    let saved=platform::read_guest_resources();
    let profile=saved.as_ref().copied().unwrap_or_default();
    let assessment=windows_guest_assessment_for(state,evidence,profile);
    let mut out=String::new();
    out.push_str(t("ПЛАН И ГОТОВНОСТЬ WINDOWS\n","WINDOWS PLAN AND READINESS\n"));
    let whpx_preview=cfg!(feature="qemu-windows-clean-dev");
    out.push_str(if whpx_preview{t(
        "Windows 10 · экспериментальный QEMU/WHPX контроллер: фактический запуск Setup только после проверок и явного согласия. Динамический QCOW2 64–256 ГиБ, RAM 4–16 ГиБ; для нового слота при 4 ГиБ RAM нужен резерв 44 ГиБ после сохранения ISO. Это плановый порог, не жёсткая квота и не доказательство установки. Выбор тома и текущий резерв — в менеджере Windows. Полноценная установка пока не подтверждена.\n",
        "Windows 10 · experimental QEMU/WHPX controller: actual Setup launch only after checks and explicit consent. Dynamic 64–256 GiB QCOW2, 4–16 GiB RAM; a fresh slot with 4 GiB RAM requires 44 GiB free after the ISO is saved. This is a planning threshold, not a hard quota or installation proof. Choose the volume and inspect current reserves in the Windows manager. Full installation is not yet confirmed.\n")
    }else{t(
        "План отдельного Hyper-V QA: Gen2, Secure Boot, виртуальный TPM 2.0, 2 vCPU. RAM 4–16 ГиБ и виртуальный диск 64–256 ГиБ; динамический VHDX растёт по мере записи. Для профиля 4 ГиБ RAM порог подготовки: 44 ГиБ физического места + точный ISO; это не гарантия установки. Текущая диагностика не подтверждает границу изоляции. Наличие WHP DLL не означает разрешение создания ВМ.\n",
        "Separate Hyper-V QA plan: Gen2, Secure Boot, virtual TPM 2.0, 2 vCPU. 4–16 GiB RAM and a 64–256 GiB virtual disk; dynamic VHDX grows as data is written. For 4 GiB RAM the preparation budget is 44 GiB physical space + exact ISO; it does not guarantee installation. Current diagnostics do not attest isolation. A WHP DLL does not establish VM creation access.\n")});
    #[cfg(feature="windows-uefi-manager-prototype")]
    out.push_str(if odium_fileguard::windows_uefi_manager::native_enabled(){t("Отдельный менеджер UEFI предназначен для закрытой приёмки, не для анализа файлов.\n","Separate UEFI manager is for private acceptance, not file analysis.\n")}else{t("Новый менеджер UEFI: запуск отключён до отдельной нативной приёмки. Открыть его можно в «Ресурсы». Для чистой Windows при 4 ГиБ RAM: минимум 44 ГиБ + 16 МиБ после сохранения ISO; требуется отдельное право использования. Старый BIOS-слот не заменяется.\n","New UEFI manager: launch disabled pending separate native acceptance. Open its status in Resources. Clean Windows with 4 GiB RAM requires at least 44 GiB + 16 MiB after saving ISO and separate entitlement. Existing BIOS slot is not replaced.\n")});
    out.push_str(t("Отдельная нативная проверка официального ISO Windows 10 22H2: наблюдался начальный экран Setup в UEFI/WHPX без записываемого диска и сети. Полная установка и рабочий стол не подтверждены.\n","Separate native optical QA of official Windows 10 22H2 ISO observed the initial UEFI/WHPX Setup screen without writable guest disk or network. Full installation and desktop remain unconfirmed.\n"));
    if saved.is_ok(){
        let planned=profile.pause_floor().unwrap_or(0)/wgp::GIB + odium_fileguard::windows_guest_resources::INSTALL_WORK_BUDGET_GIB;
        out.push_str(&format!("{} {} GiB · RAM {} GiB · {} {} GiB {}.\n",
           t("Выбранный виртуальный диск:","Selected virtual disk:"),profile.disk_gib, profile.ram_mib/1024,
           t("Физический бюджет:","Physical preparation budget:"),planned,
           if whpx_preview{t("после сохранения ISO","after saving the ISO")}else{"+ ISO"}));
    }else{
        out.push_str(t("Сохранённый профиль недоступен; подготовка заблокирована до исправления настроек.\n","Saved resource profile unavailable; preparation blocked until settings are corrected.\n"));
    }
    out.push_str(odium_fileguard::windows_media_ux::workflow(l));out.push_str("\n");
    out.push_str(odium_fileguard::windows_media_ux::win10_warning(l));out.push_str("\n");
    out.push_str(odium_fileguard::windows_media_ux::acquisition_steps(l));out.push_str("\n");
    out.push_str(if whpx_preview{t("Ниже отдельная диагностическая оценка подготовки носителя и Hyper-V; она не подтверждает запуск гостя QEMU: ","The following separate media/Hyper-V planning assessment does not establish QEMU guest boot: ")}else{t("Запуск Windows из обычной сборки без WHPX Preview недоступен. Этап подготовки носителя: ","Windows launch unavailable in the ordinary build without WHPX Preview. Media preparation stage: ")});
    out.push_str(readiness_text::readiness_label(assessment.readiness,ru));
    out.push_str(".\n");
    out.push_str(t("Требования хоста, которые не подтверждены:\n","Host requirements not confirmed:\n"));
    for b in &assessment.host_blockers {
        out.push_str(" • ");out.push_str(readiness_text::blocker_label(*b,ru));out.push_str("\n");
    }
    out.push_str(t("Требования к носителю и лицензии:\n","Media and licensing requirements:\n"));
    for b in &assessment.media_blockers {
        out.push_str(" • ");out.push_str(readiness_text::blocker_label(*b,ru));out.push_str("\n");
    }
    out.push_str(if whpx_preview{t(
        "Подготовка официального ISO — отдельная добровольная загрузка с проверкой полного SHA-256. WHPX Preview не включает автоматически компоненты Windows, не просит UAC и не перезагружает ПК. Лицензию и установку подтверждает пользователь; неизвестные файлы не запускаются. Даже запущенный QMP не доказывает видимый экран Setup или границу изоляции.\n",
        "Official ISO preparation is a separate, consented data download with a whole SHA-256 check. WHPX Preview does not automatically enable Windows components, request elevation or restart the PC. The user controls licensing and installation; unknown files are not executed. Even a running QMP session does not prove a visible Setup screen or isolation boundary.\n")
    }else{t(
        "Обычная предпроверка может принять официальный локальный ISO или отдельно подтверждённую официальную загрузку данных. Она не создаёт и не запускает гостя; отдельное право использования обязательно. Диагностика хоста не доказывает изоляцию.\n",
        "Ordinary preflight can accept an official local ISO or a separately approved official data download. Preflight does not create or launch a guest; separate use entitlement is required. Host checks do not attest isolation.\n")});
    if cfg!(feature="windows-guest-admin"){out.push_str(t("Отдельный закрытый Hyper-V QA требует явного разрешения и подходящего административного сеанса; это не автоматическое действие.\n","Separate private Hyper-V QA requires explicit authorization and a suitable administrator session; it is not an automatic action.\n"));}
    out.push_str(&format!("{}\n{}\n{}\n{}\n{}\n{}\n\n",
        t("Официальные сведения (можно скопировать):","Official references (copyable):"),
        wgp::MS_WIN10_ISO_LANDING,wgp::MS_WIN10_LIFECYCLE,wgp::MS_WIN10_ESU,wgp::MS_ISO_LANDING,wgp::MS_HYPERV_GUIDE));
    out
}
fn lab_card_text(l: Lang, i: usize, desktop: &DesktopCheckState, state:LabCheckState,evidence:Option<HostEvidence>) -> (&'static str, &'static str, u32) {
    match i {
        0 => ("Desktop · Linux", desktop.label(l), if desktop.can_open(){TEXT}else{DIM}),
        1 => ("Mini OS", l.t("Встроенное демо", "Built-in demo"), TEXT),
        _ => (l.t("Windows · готовность", "Windows · readiness"), windows_guest_card_status(l,state,evidence), CAUTION),
    }
}
fn lab_workspace_contents(
    l: Lang,
    desktop: &DesktopCheckState,
    state: LabCheckState,
    evidence: Option<HostEvidence>,
    protocol_state: LabCheckState,
    protocol: Option<&protocol_model::Report>,
) -> String {
    let t = |ru, en| l.t(ru, en);
    let mut s = format!(
        "{}\n{}\n{}\n{}\n\n{}\n{}\n",
        "FRACTURE DESKTOP · LINUX PREVIEW",
        if odium_fileguard::desktop::RUNTIME.is_none() {
            t("В этой сборке пока не закреплён проверенный комплект QEMU для Windows. Запуск отключён; установка произвольного QEMU не разблокирует его.",
              "This build does not yet pin an independently verified Windows QEMU package. Launch is blocked; installing arbitrary QEMU will not enable it.")
        } else {
            t("Проверяется только предусмотренный сборкой комплект, без запуска компонентов.", "Only the build-pinned package is checked, without starting components.")
        },
        desktop.description(l),
        t("Только подготовленная доброкачественная среда Desktop. Выбор RAM и просмотр сеанса доступны в отдельном контроллере после проверки. В чистом демонстрационном сеансе оверлей поддерживает один входной CD только для чтения (до 8 безопасных UTF-8 .txt, всего 4 MiB); обратной передачи нет. Сеть и динамическое исследование неизвестных файлов заблокированы. Вернитесь к Debian, чтобы проверить или явно запросить загрузку официального Live-образа. QEMU и CD оформления отдельно проверяются; обновление приложения лишь получает метаданные. Системная папка: %LOCALAPPDATA%\\FRACTURE\\Systems (отдельно от приложения). Проверка не удаляет её.",
          "Prepared benign Desktop environment only. RAM selection and session display are in the separate controller after validation. The clean demo overlay supports one read-only inbound CD (up to 8 known-benign UTF-8 .txt, 4 MiB total); no return transfer. Networking and dynamic analysis of unknown files are blocked. Return to Debian to validate or explicitly request the official Live image download. QEMU and the companion CD are validated separately; the app update check reads metadata only. System folder: %LOCALAPPDATA%\\FRACTURE\\Systems (separate from the app). Validation does not delete it."),
        t("MINI OS · ВСТРОЕННОЕ ДЕМО", "MINI OS · BUILT-IN DEMO"),
        t("«Mini OS (демо)» запускает фиксированный x86-образ в программном интерпретаторе, с настоящим гостевым экраном и журналом собственных действий. Только встроенный инертный образец; это не Windows, не антивирус и не проверенная песочница.",
          "Mini OS (demo) runs a fixed x86 guest image in a software interpreter, with its actual display and journal of its own actions. Inert embedded fixture only; not Windows, antivirus or a verified sandbox.")
    );
    if cfg!(feature="desktop-large-ingress-dev"){
        s.push_str(t("\nОтдельный приватный режим CD для выбранных безопасных данных до 1 GiB всего. Потоковая проверка, отмена до подключения, без обратной передачи и запуска файлов. Отдельная нативная проверка подтвердила подключение точного CD, его значок в госте и удаление, не чтение файла гостем.\n","Separate private CD mode for up to 1 GiB total of selected known-benign data. Streamed verification, cancellation before mount, no return transfer or file execution. Separate native QA proved exact CD attachment, visible guest optical icon and cleanup, not a guest file read.\n"));
    }
    if cfg!(feature="debian-whpx-qa"){
        s.push_str(t("\nВ отдельной нативной проверке WHPX рабочий стол XFCE наблюдался на отметке 120 секунд после подтверждения пункта Live. TCG остаётся выбором по умолчанию; этот сеанс проверяется отдельно, без автоматического переключения.\n","Separate native WHPX QA observed XFCE at the 120-second checkpoint after confirming the Live entry. TCG remains default; this session is checked separately without automatic fallback.\n"));
    }
    if cfg!(feature="debian-offline-package-dev")&&odium_fileguard::debian_offline_package::available(){
        s.push_str(t("\nОтдельный чистый профиль для точного проверенного GNU hello: выбрать «Пакет Debian…» до запуска Desktop. Только локальный официальный пакет, CD только для чтения, без сети и обычного импорта. Установка в госте ещё не подтверждена; только вручную.\n","Separate clean profile for the exact reviewed GNU hello: select Debian package… before Desktop starts. Exact local official package, read-only CD, no network or generic import. Guest installation not yet confirmed; manual guest-only action.\n"));
    }
    s.push_str("\n\n");
    s.push_str(t("WINDOWS · ПОВЕДЕНЧЕСКАЯ ЛАБОРАТОРИЯ (НЕДОСТУПНА)\n", "WINDOWS · BEHAVIORAL LAB (UNAVAILABLE)\n"));
    s.push_str(&lab_block_reason(l, state, evidence));
    s.push_str("\n\n");
    s.push_str(&windows_guest_policy_text(l,state,evidence));
    s.push_str(t(
        "Для отдельного гостя нужна легальная Windows, подтверждённый загрузочный образ, проверенная граница изоляции и контроль завершения сеанса. Эта диагностика их не подтверждает. Запуск внешних файлов для анализа недоступен.\n\nФАЙЛ И ПЕРЕДАЧА\nВ эту лабораторию файл не передан. Канал приёма здесь закрыт; файл, выбранный для статического анализа, не считается файлом гостя. В лаборатории Windows общие папки, буфер и сеть гостя не создавались.\n\nЖУРНАЛ ГОСТЯ\nСобытия изолированной Windows в этой диагностике не получены; она не наблюдает отдельные чистые гостевые сеансы. Журнал встроенного демо отображается только в его отдельном окне.\n\nОТЧЁТ ГОСТЯ\nПоведенческих наблюдений нет. Обнаружение, отсутствие угроз или итог изоляции не установлены. Сохранение гостевого отчёта недоступно.\n\n",
        "A separate guest requires a licensed Windows environment, a verified boot image, verified isolation boundary and session teardown control. These prerequisites are not established by diagnostics. External file execution for analysis is unavailable.\n\nFILE AND INGRESS\nNo file has been transferred into this lab. Inbound transfer here is closed; a file selected for static inspection is not a guest file. No Windows guest shared folders, clipboard or network were created.\n\nGUEST LOG\nNo isolated Windows guest events have been received by this diagnostic view; it does not observe separate clean guest sessions. The built-in demo journal is displayed in its own window.\n\nGUEST REPORT\nNo behavioral observations exist. Detection, absence of threats and isolation outcome are unestablished. Guest report export is unavailable.\n\n"
    ));
    s.push_str(t(
        "САМОТЕСТ ПРОТОКОЛА (НЕ VM)\n",
        "PROTOCOL SELF-TEST (NOT A VM)\n",
    ));
    s.push_str(t(
        "Отдельная проверка модели на фиксированной инертной строке. Временные метки логические, не события гостя. Пользовательские файлы не используются.\n",
        "Separate model check of a fixed inert string. Timestamps are logical, not guest events. User files are not used.\n",
    ));
    match protocol_state {
        LabCheckState::Unchecked => s.push_str(t(
            "Тест не запрошен. Нажмите «Тест протокола (не VM)».\n",
            "Test not requested. Select Protocol test (not VM).\n",
        )),
        LabCheckState::Checking => s.push_str(t(
            "Идёт самотест модели. Изолированная Windows остаётся недоступной.\n",
            "Model self-test in progress. Isolated Windows remains unavailable.\n",
        )),
        LabCheckState::Interrupted => s.push_str(t(
            "Тест не завершён. Результата нет.\n",
            "Test incomplete. No result.\n",
        )),
        LabCheckState::Completed => {
            if let Some(proof) = protocol {
                s.push_str(&proof.render(match l {
                    Lang::Ru => protocol_model::Language::Russian,
                    Lang::En => protocol_model::Language::English,
                }));
            } else {
                s.push_str(t(
                    "Результат теста отсутствует.\n",
                    "No test result available.\n",
                ));
            }
        }
    }
    s.push_str("\n");
    s.push_str(t(
        "ДИАГНОСТИКА ХОСТА (НЕ ЖУРНАЛ ГОСТЯ)\n",
        "HOST DIAGNOSTICS (NOT GUEST LOG)\n",
    ));
    if state == LabCheckState::Checking {
        s.push_str(t(
            "Сведения Windows собираются. Результат ещё не получен.\n",
            "Windows information is being collected. No result received yet.\n",
        ));
    } else {
        s.push_str(&lab::describe(l, evidence));
    }
    s.push_str(t("\n\nСведения хоста можно выделить и скопировать. Они не разрешают запуск и не являются поведенческим отчётом.\n",
        "\n\nHost evidence can be selected and copied. It does not authorize execution or constitute a behavioral report.\n"));
    s
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
enum DebianScreen { Initial, Probe, Local(dp::Local), Download(dp::Progress), Verify, CheckingComponents, Complete(dp::Local) }
impl DebianScreen {
    fn caption(self,l:Lang,stopping:bool)->&'static str {
        use dp::Local;
        match self{
            Self::Initial=>l.t("Проверить","Check"),
            Self::Probe|Self::CheckingComponents|Self::Download(_)|Self::Verify=>if stopping{l.t("Отменяем…","Cancelling…")}else{l.t("Отменить","Cancel")},
            Self::Complete(_)=>l.t("Готово","Done"),
            Self::Local(Local::Missing)=>l.t("Скачать образ","Download image"),
            Self::Local(Local::Failed(f)) if f.retry_download()=>l.t("Повторить загрузку","Retry download"),
            Self::Local(Local::Failed(_))=>l.t("Проверить снова","Check again"),
            Self::Local(Local::Image(DesktopReadiness::Ready))=>l.t("Запустить","Launch"),
            Self::Local(Local::Image(_))=>l.t("Проверить компоненты","Check components"),
        }
    }
}
type AppReleaseResult=Result<odium_fileguard::updates::Catalog,odium_fileguard::updates::Error>;
type AppStageResult=Result<PathBuf,odium_fileguard::updates::Error>;
enum UpdateEvent{Checked(odium_fileguard::updates::Installed,AppReleaseResult,bool),Staged(odium_fileguard::updates::Version,AppStageResult),Prepared(Result<(),String>),CleanupDone(bool,bool)}
struct Host {
    auto_update: bool,
    update_schedule: odium_fileguard::updates::HourlyChecks,
    update_clock: Instant,
    update_job: Option<mpsc::Receiver<UpdateEvent>>,
    update_downloading: bool,
    managed_eligible:bool,
    previous_update_failure:Option<String>,
    managed_busy:bool,
    update_restarting:bool,
    recovery_pending:bool,
    cleanup_retry:Instant,
    cleanup_attempts:u8,
    staged_update: Option<(odium_fileguard::updates::Version,PathBuf)>,
    stage_failed: bool,
    debian: DebianScreen,
    debian_cancel: Option<Arc<AtomicBool>>,
    debian_check:Option<dv::Progress>,
    debian_check_started:Instant,
    debian_check_alive:Instant,
    debian_check_ui_second:u64,

    updates: [Option<(odium_fileguard::updates::Installed,Result<odium_fileguard::updates::Catalog,odium_fileguard::updates::Error>)>;2],
    path: Option<PathBuf>,
    selection_size: Option<u64>,
    report: Option<Report>,
    batch: Option<BatchReport>,
    reputation: Option<Reputation>,
    vt_request: VtRequest,
    defender: Defender,
    clam: Clam,
    eset: Eset,
    drweb: DrWeb,
    av_exits: [Option<i32>; 4],
    av_origin: AvOrigin,
    av_live: Option<AvLive>,
    av_request: AvRequest,
    desktop: DesktopCheckState,
    lab_evidence: Option<HostEvidence>,
    lab_check: LabCheckState,
    lab_notice: Option<LabNotice>,
    lab_protocol_state: LabCheckState,
    lab_protocol_latest: bool,
    lab_protocol: Option<protocol_model::Report>,
    readiness: EngineReadiness,
    recent: RecentChecks,
    work: Option<mpsc::Receiver<Work>>,
}
impl Default for Host {
    fn default() -> Self {
        Self {
            updates: [None,None],
            auto_update:false,update_schedule:odium_fileguard::updates::HourlyChecks::new(0,false),update_clock:Instant::now(),
            update_job:None,update_downloading:false,managed_eligible:false,previous_update_failure:None,managed_busy:false,update_restarting:false,recovery_pending:false,cleanup_retry:Instant::now(),cleanup_attempts:0,staged_update:None,stage_failed:false,
            debian: DebianScreen::Initial,
            debian_cancel: None,
            debian_check:None,debian_check_started:Instant::now(),debian_check_alive:Instant::now(),debian_check_ui_second:0,
            path: None,
            selection_size: None,
            report: None,
            batch: None,
            reputation: None,
            vt_request: VtRequest::NotRequested,
            defender: Defender::NotRun,
            clam: Clam::NotRun,
            eset: Eset::NotRun,
            drweb: DrWeb::NotRun,
            av_exits: [None; 4],
            av_origin: AvOrigin::None,
            av_live: None,
            av_request: AvRequest::NotRequested,
            desktop: DesktopCheckState::Unchecked,
            lab_evidence: None,
            lab_check: LabCheckState::Unchecked,
            lab_notice: None,
            lab_protocol_state: LabCheckState::Unchecked,
            lab_protocol_latest: false,
            lab_protocol: None,
            readiness: EngineReadiness::Unchecked,
            recent: RecentChecks::default(),
            work: None,
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AvRequest {
    NotRequested,
    SkippedKnown,
    SkippedConsent,
    Requested,
    Finished,
    Interrupted,
}
impl AvRequest {
    fn label(self, l: Lang, known: bool) -> &'static str {
        match self {
            Self::NotRequested if known => l.t(
                "Антивирусная проверка не запрошена. При точном совпадении SHA-256 повторная проверка не обязательна.",
                "Antivirus scan not requested. A further check is optional for an exact SHA-256 match.",
            ),
            Self::NotRequested => l.t(
                "Антивирусная проверка не запрошена. Доступна отдельная проверка.",
                "Antivirus scan not requested. A separate check is available.",
            ),
            Self::SkippedKnown => l.t(
                "Автопроверка пропущена: точное совпадение SHA-256 с известным вредоносным образцом. Дополнительная копия не создана.",
                "Automatic scan skipped: exact known malicious SHA-256 match. No additional copy was created.",
            ),
            Self::SkippedConsent => l.t(
                "Автопроверка пропущена: сохранённое согласие изменилось или недоступно. Авто AV отключено в этом сеансе. Копия для проверки не создана.",
                "Automatic scan skipped: saved consent changed or is unavailable. Auto AV is disabled in this session. No scan copy was created.",
            ),
            Self::Requested => l.t(
                "Антивирусная проверка выполняется. Результаты движков поступают отдельно.",
                "Antivirus scan in progress. Engine results are received separately.",
            ),
            Self::Finished => l.t(
                "Попытки проверок завершены; смотрите статусы и фактически полученные коды. Безопасность файла не подтверждена.",
                "Scan attempts concluded; see statuses and actual exit codes. File safety is not established.",
            ),
            Self::Interrupted => l.t(
                "Антивирусная проверка прервана. Результаты могут быть неполными.",
                "Antivirus scan interrupted; results may be incomplete.",
            ),
        }
    }
}
// An explicit current-session opt-in and the captured request are BOTH
// necessary. A missing, invalid, revoked or unreadable record fails closed.
// This predicate never turns a local OFF state back on.
fn automatic_permitted(captured: bool, session: bool, persisted: Option<bool>) -> bool {
    captured && session && persisted == Some(true)
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AvOrigin {
    None,
    Manual,
    Automatic,
}
impl AvOrigin {
    fn label(self, l: Lang) -> &'static str {
        match self {
            Self::None => l.t("не запрошена", "not requested"),
            Self::Manual => l.t(
                "отдельный запрос пользователя",
                "separately requested by user",
            ),
            Self::Automatic => l.t(
                "автоматический режим после анализа",
                "configured automatic mode after inspection",
            ),
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AvPhase {
    Pending,
    Discovering,
    Checking(usize),
    Received(usize),
}
struct AvLive {
    phase: AvPhase,
    received: u8,
    updated: Instant,
}
impl AvLive {
    fn new() -> Self {
        Self {
            phase: AvPhase::Pending,
            received: 0,
            updated: Instant::now(),
        }
    }
    fn accept(&mut self, progress: Progress) {
        self.phase = match progress {
            Progress::Discovering => AvPhase::Discovering,
            Progress::CheckingDefender => AvPhase::Checking(0),
            Progress::CheckingClam => AvPhase::Checking(1),
            Progress::CheckingEset => AvPhase::Checking(2),
            Progress::CheckingDrWeb => AvPhase::Checking(3),
            Progress::DefenderDone(_) => {
                self.received |= 1;
                AvPhase::Received(0)
            }
            Progress::ClamDone(_) => {
                self.received |= 2;
                AvPhase::Received(1)
            }
            Progress::EsetDone(_) => {
                self.received |= 4;
                AvPhase::Received(2)
            }
            Progress::DrWebDone(_) => {
                self.received |= 8;
                AvPhase::Received(3)
            }
        };
        self.updated = Instant::now();
    }
    fn received(&self, engine: usize) -> bool {
        self.received & (1u8 << engine) != 0
    }
    fn count(&self) -> u32 {
        self.received.count_ones()
    }
    fn pending_label<'a>(&self, engine: usize, l: Lang, resolved: &'a str) -> &'a str {
        if self.received(engine) {
            resolved
        } else if self.phase == AvPhase::Checking(engine) {
            l.t("проверка выполняется", "checking")
        } else {
            l.t("ожидает результата", "awaiting result")
        }
    }
    fn label(&self, l: Lang) -> &'static str {
        match self.phase {
            AvPhase::Pending => l.t(
                "Подготовка антивирусной проверки…",
                "Preparing antivirus checks…",
            ),
            AvPhase::Discovering => l.t(
                "Поиск установленных антивирусов…",
                "Discovering installed antivirus engines…",
            ),
            AvPhase::Checking(0) => l.t(
                "Microsoft Defender · проверка…",
                "Microsoft Defender · checking…",
            ),
            AvPhase::Checking(1) => l.t("ClamAV · проверка…", "ClamAV · checking…"),
            AvPhase::Checking(2) => l.t("ESET · проверка…", "ESET · checking…"),
            AvPhase::Checking(3) => l.t("Dr.Web · проверка…", "Dr.Web · checking…"),
            AvPhase::Received(0) => l.t(
                "Получен статус Microsoft Defender",
                "Microsoft Defender status received",
            ),
            AvPhase::Received(1) => l.t("Получен статус ClamAV", "ClamAV status received"),
            AvPhase::Received(2) => l.t("Получен статус ESET", "ESET status received"),
            AvPhase::Received(3) => l.t("Получен статус Dr.Web", "Dr.Web status received"),
            _ => l.t(
                "Идёт проверка антивирусами…",
                "Antivirus checks in progress…",
            ),
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Analysis,
    Behavior,
    Report,
    Settings,
}
#[derive(Clone, Copy)]
struct NavMotion {
    from: Page,
    to: Page,
    started: Instant,
    animated: bool,
}
fn nav_page(page: Page) -> Page {
    page
}
impl NavMotion {
    fn new(page: Page) -> Self {
        Self {
            from: page,
            to: page,
            started: Instant::now(),
            animated: false,
        }
    }
    fn begin(from: Page, to: Page) -> Self {
        Self {
            from,
            to,
            started: Instant::now(),
            animated: animation_allowed(),
        }
    }
    fn fraction(&self) -> f32 {
        if !self.animated {
            return 1.0;
        }
        let t = (self.started.elapsed().as_secs_f32() / 0.2).clamp(0.0, 1.0);
        1.0 - (1.0 - t).powi(3)
    }
    fn highlight(&self, page: Page) -> f32 {
        let (from, to) = (nav_page(self.from), nav_page(self.to));
        if from == to {
            return if to == page { 1.0 } else { 0.0 };
        }
        let t = self.fraction();
        if page == to {
            t
        } else if page == from {
            1.0 - t
        } else {
            0.0
        }
    }
}
struct App {
    ui: Ui,
    l: Lang,
    host: Host,
    status: String,
    page: Page,
    mini_view: MiniView,
    show_details: bool,
    auto_av: bool,
    motion: NavMotion,
}

pub fn run() {
    unsafe {
        if SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) == 0 {
            SetProcessDPIAware();
        }
    }
    // Read an existing installed language/installer marker without changing it.
    // The standalone clean-guest DEV's explicit language choice is session-only.
    let lang=match platform::read_language(){
        Some(l)=>l,
        None=>{
            let Some(l)=language_dialog::choose(null_mut(),None)else{return};
            if !cfg!(feature="qemu-windows-clean-dev")&&!cfg!(feature="private-gui-acceptance"){let _=platform::save_language(l);}
            l
        }
    };
    create(lang)
}
fn msg(hwnd: HWND, title: &str, body: &str, flags: u32) -> i32 {
    let title = wide(title);
    let body = wide(body);
    unsafe { MessageBoxW(hwnd, body.as_ptr(), title.as_ptr(), flags) }
}
// Native one-shot password dialog. No key field is retained in App or Host.
const VT_KEY_EDIT: i32 = 501;
struct VtPrompt {
    lang: Lang,
    key: Option<ApiKey>,
}
unsafe extern "system" fn vt_prompt_proc(hwnd: HWND, message: u32, w: WPARAM, l: LPARAM) -> isize {
    unsafe {
        if message == WM_INITDIALOG {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, l);
            let edit = GetDlgItem(hwnd, VT_KEY_EDIT);
            if edit.is_null() {
                EndDialog(hwnd, IDCANCEL as isize);
                return 1;
            }
            SendMessageW(
                edit,
                windows_sys::Win32::UI::Controls::EM_SETLIMITTEXT,
                128,
                0,
            );
            SetFocus(edit);
            return 0;
        }
        let state = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut VtPrompt;
        match message {
            WM_COMMAND if (w & 0xffff) as i32 == IDOK && !state.is_null() => {
                let mut raw = [0u16; 129];
                let n =
                    GetDlgItemTextW(hwnd, VT_KEY_EDIT, raw.as_mut_ptr(), raw.len() as i32) as usize;
                let parsed = raw
                    .get(..n)
                    .ok_or(LookupError::InvalidKey)
                    .and_then(ApiKey::from_utf16);
                // Best effort for our buffer and the native control; not an
                // erasure guarantee for pages or internal Windows buffers.
                for v in &mut raw {
                    std::ptr::write_volatile(v, 0);
                }
                let edit = GetDlgItem(hwnd, VT_KEY_EDIT);
                SetWindowTextW(edit, wide("").as_ptr());
                SendMessageW(
                    edit,
                    windows_sys::Win32::UI::Controls::EM_EMPTYUNDOBUFFER,
                    0,
                    0,
                );
                match parsed {
                    Ok(key) => {
                        (*state).key = Some(key);
                        EndDialog(hwnd, IDOK as isize);
                    }
                    Err(_) => {
                        msg(hwnd, "FRACTURE / VirusTotal", (*state).lang.t(
                            "Введите действительный личный ключ без пробелов или переносов. Ключ не сохранён.",
                            "Enter a valid personal key without spaces or line breaks. No key was saved."),
                            MB_OK | MB_ICONWARNING);
                        SetFocus(edit);
                    }
                }
                1
            }
            WM_CLOSE | WM_COMMAND if message == WM_CLOSE || (w & 0xffff) as i32 == IDCANCEL => {
                let edit = GetDlgItem(hwnd, VT_KEY_EDIT);
                if !edit.is_null() {
                    SetWindowTextW(edit, wide("").as_ptr());
                    SendMessageW(
                        edit,
                        windows_sys::Win32::UI::Controls::EM_EMPTYUNDOBUFFER,
                        0,
                        0,
                    );
                }
                EndDialog(hwnd, IDCANCEL as isize);
                1
            }
            _ => 0,
        }
    }
}

fn vt_prompt(owner: HWND, lang: Lang, hash: &str) -> Option<ApiKey> {
    if !reputation::is_sha256(hash) {
        return None;
    }
    // Standard DLGTEMPLATE + DLGITEMTEMPLATE, encoded in DWORD-aligned words.
    fn dw(dst: &mut Vec<u16>, n: u32) {
        dst.extend([n as u16, (n >> 16) as u16]);
    }
    fn txt(dst: &mut Vec<u16>, s: &str) {
        dst.extend(s.encode_utf16());
        dst.push(0);
    }
    fn item(
        dst: &mut Vec<u16>,
        style: u32,
        x: u16,
        y: u16,
        cx: u16,
        cy: u16,
        id: u16,
        class: u16,
        title: &str,
    ) {
        if dst.len() % 2 != 0 {
            dst.push(0);
        }
        dw(dst, style);
        dw(dst, 0);
        dst.extend([x, y, cx, cy, id, 0xffff, class]);
        txt(dst, title);
        dst.push(0);
    }
    let text = lang.t(
        "Личный некоммерческий запрос исторического отчёта VirusTotal. На www.virustotal.com через HTTPS передаются SHA-256 и личный ключ аутентификации. Файл, имя и путь не отправляются. Сервис может связать хеш с аккаунтом и IP: не запрашивайте конфиденциальные файлы. Новое сканирование не запускается. Публичный API: до 4 запросов/мин и 500/день, не замена антивирусу. Ключ используется однократно и не сохраняется.",
        "Personal, non-commercial historical VirusTotal lookup. SHA-256 and the personal authentication key are sent over HTTPS to www.virustotal.com. File contents, name and path are not sent. The service may associate the hash with your account and IP: do not query confidential files. No new scan. Public API: up to 4/min and 500/day, not a substitute for antivirus. The key is used once and not saved.");
    let mut d = Vec::<u16>::new();
    dw(
        &mut d,
        WS_POPUP
            | WS_CAPTION
            | WS_SYSMENU
            | DS_MODALFRAME as u32
            | DS_CENTER as u32
            | DS_SETFONT as u32,
    );
    dw(&mut d, 0);
    d.extend([6, 0, 0, 360, 174, 0, 0]); // control count, DLU bounds, no menu/default class
    txt(&mut d, "FRACTURE / VirusTotal");
    d.push(9);
    txt(&mut d, "Segoe UI");
    // SS_NOPREFIX = 0x0080 (Win32 static-control style).
    let label = WS_CHILD | WS_VISIBLE | 0x0080;
    item(&mut d, label, 12, 10, 336, 68, 0xffff, 0x0082, text);
    item(
        &mut d,
        label,
        12,
        81,
        336,
        18,
        0xffff,
        0x0082,
        &format!("SHA-256: {hash}"),
    );
    item(
        &mut d,
        label,
        12,
        103,
        336,
        12,
        0xffff,
        0x0082,
        lang.t("Личный API-ключ (скрытый):", "Personal API key (masked):"),
    );
    item(
        &mut d,
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER | ES_PASSWORD as u32 | ES_AUTOHSCROLL as u32,
        12,
        118,
        336,
        16,
        VT_KEY_EDIT as u16,
        0x0081,
        "",
    );
    item(
        &mut d,
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
        148,
        145,
        99,
        19,
        IDOK as u16,
        0x0080,
        lang.t("Разрешить запрос", "Authorize lookup"),
    );
    item(
        &mut d,
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
        254,
        145,
        94,
        19,
        IDCANCEL as u16,
        0x0080,
        lang.t("Отмена", "Cancel"),
    );
    if d.len() % 2 != 0 {
        d.push(0);
    }
    let aligned: Vec<u32> = d
        .chunks_exact(2)
        .map(|p| u32::from(p[0]) | (u32::from(p[1]) << 16))
        .collect();
    let mut state = VtPrompt { lang, key: None };
    let result = unsafe {
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            aligned.as_ptr().cast(),
            owner,
            Some(vt_prompt_proc),
            (&mut state as *mut VtPrompt) as LPARAM,
        )
    };
    if result == -1 {
        msg(
            owner,
            "FRACTURE / VirusTotal",
            lang.t(
                "Не удалось открыть скрытое поле ввода. Запрос не отправлен.",
                "Could not open the masked input. No lookup was sent.",
            ),
            MB_OK | MB_ICONWARNING,
        );
    }
    if result == IDOK as isize {
        state.key.take()
    } else {
        None
    }
}

fn wtext(hwnd: HWND, s: &str) {
    let w = wide(s.replace("\r\n", "\n").replace('\n', "\r\n"));
    unsafe {
        SetWindowTextW(hwnd, w.as_ptr());
    }
}
fn shade(hdc: HDC, rect: RECT, color: u32) {
    unsafe {
        let brush = CreateSolidBrush(color);
        FillRect(hdc, &rect, brush);
        DeleteObject(brush);
    }
}
fn font(dpi: u32, h: i32, weight: i32) -> HFONT {
    font_named(dpi, h, weight, "Segoe UI")
}
fn font_named(dpi: u32, h: i32, weight: i32, face: &str) -> HFONT {
    let name = wide(face);
    unsafe {
        CreateFontW(
            -scale(dpi, h),
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            1,
            0,
            0,
            5,
            0,
            name.as_ptr(),
        )
    }
}
fn coords(v: LPARAM) -> (i32, i32) {
    (
        (v & 0xffff) as u16 as i16 as i32,
        ((v >> 16) & 0xffff) as u16 as i16 as i32,
    )
}
fn scale(dpi: u32, n: i32) -> i32 {
    (n * dpi as i32 + 48) / 96
}
fn draw(hdc: HDC, f: HFONT, s: &str, mut r: RECT, color: u32, flags: u32) {
    let w = wide(s);
    unsafe {
        let old = SelectObject(hdc, f);
        SetBkMode(hdc, TRANSPARENT as i32);
        SetTextColor(hdc, color);
        DrawTextW(
            hdc,
            w.as_ptr(),
            (w.len() - 1) as i32,
            &mut r,
            flags | DT_NOPREFIX,
        );
        SelectObject(hdc, old);
    }
}
// Calculate a baseline from the actual vertical black-box bounds relative
// to the baseline. Positive top and negative bottom are GDI coordinates.
fn centered_baseline(rect: RECT, ink_top: i32, ink_bottom: i32) -> i32 {
    ((rect.top as i64 + rect.bottom as i64 + ink_top as i64 + ink_bottom as i64) / 2) as i32
}
fn draw_caption(hdc: HDC, f: HFONT, text: &str, rect: RECT, color: u32, left_aligned: bool) {
    if rect.right <= rect.left || rect.bottom <= rect.top || text.is_empty() {
        return;
    }
    unsafe {
        let old = SelectObject(hdc, f);
        let old_mode = SetBkMode(hdc, TRANSPARENT as i32);
        let old_color = SetTextColor(hdc, color);
        let room = rect.right - rect.left;
        let measure = |units: &[u16]| -> Option<SIZE> {
            let mut size: SIZE = std::mem::zeroed();
            (GetTextExtentPoint32W(hdc, units.as_ptr(), units.len() as i32, &mut size) != 0)
                .then_some(size)
        };
        let mut chars: Vec<char> = text.chars().collect();
        let mut units: Vec<u16> = text.encode_utf16().collect();
        let mut size = measure(&units);
        // Ellipsize the visible caption only; the native accessible button text
        // remains complete. Work in Unicode scalar boundaries, not raw bytes.
        if size.is_some_and(|v| v.cx > room) {
            loop {
                if chars.pop().is_none() {
                    break;
                }
                let display: String = chars.iter().chain(std::iter::once(&'…')).collect();
                units = display.encode_utf16().collect();
                size = measure(&units);
                if size.is_some_and(|v| v.cx <= room) {
                    break;
                }
            }
        }
        if let Some(size) = size.filter(|v| v.cx <= room && v.cx >= 0) {
            if !units.is_empty() {
                let mut tm: TEXTMETRICW = std::mem::zeroed();
                if GetTextMetricsW(hdc, &mut tm) != 0 {
                    // Outline metrics describe painted glyph pixels. For e.g.
                    // Cyrillic caps vs. words with descenders, this centers the
                    // visible ink rather than the font's line box.
                    let one = FIXED { fract: 0, value: 1 };
                    let zero = FIXED { fract: 0, value: 0 };
                    let matrix = MAT2 {
                        eM11: one,
                        eM12: zero,
                        eM21: zero,
                        eM22: one,
                    };
                    let (mut top, mut bottom, mut found) = (i32::MIN, i32::MAX, false);
                    for ch in &units {
                        let mut metrics: GLYPHMETRICS = std::mem::zeroed();
                        if GetGlyphOutlineW(
                            hdc,
                            u32::from(*ch),
                            GGO_METRICS,
                            &mut metrics,
                            0,
                            null_mut(),
                            &matrix,
                        ) != GDI_ERROR as u32
                            && metrics.gmBlackBoxY > 0
                            && metrics.gmBlackBoxY <= 512
                        {
                            let y = metrics.gmptGlyphOrigin.y;
                            if (-512..=512).contains(&y) {
                                top = top.max(y);
                                bottom = bottom.min(y - metrics.gmBlackBoxY as i32);
                                found = true;
                            }
                        }
                    }
                    if !found || top < bottom || top - bottom > 512 {
                        top = tm.tmAscent - tm.tmInternalLeading;
                        bottom = -tm.tmDescent;
                    }
                    let baseline = centered_baseline(rect, top, bottom);
                    let x = if left_aligned {
                        rect.left
                    } else {
                        rect.left + (room - size.cx) / 2
                    };
                    let old_align = SetTextAlign(hdc, TA_LEFT | TA_BASELINE);
                    let drawn = old_align != GDI_ERROR as u32
                        && ExtTextOutW(
                            hdc,
                            x,
                            baseline,
                            ETO_CLIPPED,
                            &rect,
                            units.as_ptr(),
                            units.len() as u32,
                            null(),
                        ) != 0;
                    if old_align != GDI_ERROR as u32 {
                        SetTextAlign(hdc, old_align);
                    }
                    if !drawn {
                        let mut bounds = rect;
                        DrawTextW(
                            hdc,
                            units.as_ptr(),
                            units.len() as i32,
                            &mut bounds,
                            DT_SINGLELINE
                                | DT_VCENTER
                                | DT_NOPREFIX
                                | DT_END_ELLIPSIS
                                | if left_aligned { DT_LEFT } else { DT_CENTER },
                        );
                    }
                } else {
                    let mut bounds = rect;
                    DrawTextW(
                        hdc,
                        units.as_ptr(),
                        units.len() as i32,
                        &mut bounds,
                        DT_SINGLELINE
                            | DT_VCENTER
                            | DT_NOPREFIX
                            | if left_aligned { DT_LEFT } else { DT_CENTER },
                    );
                }
            }
        } else {
            let units = wide(text);
            let mut bounds = rect;
            DrawTextW(
                hdc,
                units.as_ptr(),
                (units.len() - 1) as i32,
                &mut bounds,
                DT_SINGLELINE
                    | DT_VCENTER
                    | DT_NOPREFIX
                    | DT_END_ELLIPSIS
                    | if left_aligned { DT_LEFT } else { DT_CENTER },
            );
        }
        SetBkMode(hdc, old_mode);
        SetTextColor(hdc, old_color);
        SelectObject(hdc, old);
    }
}
fn create(l: Lang) {
    unsafe {
        let instance = GetModuleHandleW(null());
        let class = wide("FractureDesktopPreview65");
        let mut wc: WNDCLASSW = std::mem::zeroed();
        wc.hInstance = instance;
        wc.lpfnWndProc = Some(wnd);
        wc.lpszClassName = class.as_ptr();
        wc.hCursor = LoadCursorW(null_mut(), IDC_ARROW);
        wc.hIcon = LoadIconW(instance, 101usize as *const u16);
        wc.style = CS_HREDRAW | CS_VREDRAW;
        if RegisterClassW(&wc) == 0 {
            return;
        }
        let title = wide(&format!("FRACTURE · {}",odium_fileguard::updates::APP_DISPLAY));
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            WID,
            HEI,
            null_mut(),
            null_mut(),
            instance,
            null(),
        );
        if hwnd.is_null() {
            return;
        }
        // Only the app window's title-bar appearance is changed.
        let dark = 1i32;
        let _ = DwmSetWindowAttribute(hwnd, 20, (&dark as *const i32).cast(), 4);
        let black = SIDEBAR;
        let ink = TEXT;
        let _ = DwmSetWindowAttribute(hwnd, 35, (&black as *const u32).cast(), 4);
        let _ = DwmSetWindowAttribute(hwnd, 36, (&ink as *const u32).cast(), 4);
        let dpi = GetDpiForWindow(hwnd).max(96);
        let area = monitor_work_area(hwnd);
        let (max_w, max_h) = available_window_size(hwnd);
        let width = scale(dpi, WID).min(max_w);
        let height = scale(dpi, HEI).min(max_h);
        SetWindowPos(
            hwnd,
            null_mut(),
            area.left + (area.right - area.left - width) / 2,
            area.top + (area.bottom - area.top - height) / 2,
            width,
            height,
            SWP_NOZORDER | SWP_NOACTIVATE,
        );
        // Load only the Windows system RichEdit. Its explicit background covers
        // the whole client, unlike legacy readonly EDIT WM_CTLCOLOR painting.
        let rich = LoadLibraryExW(
            wide("Msftedit.dll").as_ptr(),
            null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if rich.is_null() {
            DestroyWindow(hwnd);
            return;
        }
        let report = CreateWindowExW(
            0,
            wide("RICHEDIT50W").as_ptr(),
            null(),
            WS_CHILD
                | WS_VISIBLE
                | WS_TABSTOP
                | ES_LEFT as u32
                | ES_MULTILINE as u32
                | ES_AUTOVSCROLL as u32
                | ES_READONLY as u32,
            0,
            0,
            0,
            0,
            hwnd,
            200usize as HMENU,
            instance,
            null(),
        );
        if report.is_null() {
            DestroyWindow(hwnd);
            return;
        }
        let ui = Ui {
            icon: LoadImageW(
                instance,
                102usize as *const u16,
                IMAGE_ICON,
                scale(dpi, 36),
                scale(dpi, 36),
                0,
            ) as HICON,

            hwnd,
            report,
            report_text: String::new(),
            scroll_track: None,
            last_scroll: (-1, -1),
            scroll_dragging: false,
            buttons: Vec::new(),
            brush: CreateSolidBrush(REPORT_BG),
            font: font(dpi, 15, 400),
            small: font(dpi, 13, 400),
            bold: font(dpi, 15, 650),
            title: font(dpi, 28, 650),
            dpi,
        };
        SendMessageW(report, WM_SETFONT, ui.font as usize, 1);
        SendMessageW(report, EM_EXLIMITTEXT_RICH, 0, 1_048_576);
        let _ = SetWindowSubclass(report, Some(report_subclass), 1, 0);
        set_report_theme(report);
        SendMessageW(
            report,
            EM_SETMARGINS,
            (EC_LEFTMARGIN | EC_RIGHTMARGIN) as usize,
            (scale(dpi, 12) | (scale(dpi, 12) << 16)) as isize,
        );
        let persisted_auto = platform::read_auto_antivirus();
        let auto_av = persisted_auto.as_ref().is_ok_and(|v| *v);
        let initial_status = if persisted_auto.is_err() {
            l.t(
                "Автопроверка отключена: сохранённое согласие недоступно или некорректно.",
                "Automatic scan disabled: saved consent is unavailable or invalid.",
            )
            .into()
        } else {
            String::new()
        };
        let update_preference=platform::read_update_preference();
        let mut app = App {
            ui,
            l,
            host: Host::default(),
            status: initial_status,
            page: Page::Analysis,
            mini_view: MiniView::Choose,
            show_details: false,
            auto_av,
            motion: NavMotion::new(Page::Analysis),
        };
        app.host.auto_update=odium_fileguard::updates::hourly_enabled(update_preference);
        // An update restart just checked releases. Do not reprompt or write
        // update preferences during its actual health session.
        app.host.update_schedule=odium_fileguard::updates::HourlyChecks::new(0,crate::managed_update_win::is_health_entry());
        app.host.recovery_pending=crate::managed_update_win::recovery_pending();
        app.host.previous_update_failure=crate::managed_update_win::previous_failure();
        let ids: &[usize] = &[
            N_ANALYSIS,
            N_REPORT,
            N_BEHAVIOR,
            N_SETTINGS,
            UPDATE_SIDEBAR,
            UPDATE_AUTO,
            PICK,
            SCAN,
            AV,
            BATCH_PICK,
            RESET,
            LANGUAGE,
            DETAILS,
            SAVE,
            IMPORT,
            VT_LOOKUP,
            CLEAR_RECENT,
            AUTO_AV,
            ENGINE_CHECK,
            DESKTOP_CHECK,
            DESKTOP_OPEN,
            DEBIAN_ACTION,
            MINI_TOOLS,
            WINDOWS_ADVANCED,
            WINDOWS_PREPARE,
            MINI_DEBIAN,
            MINI_DIAGNOSTICS,
            UPDATE_DESKTOP,
            LAB_START,
            LAB_CHECK,
            LAB_PROTOCOL_TEST,
            UPDATE_APP,
        ];
        for &id in ids {
            let caption = wide(app.caption(id));
            let child = CreateWindowExW(
                0,
                wide("BUTTON").as_ptr(),
                caption.as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                0,
                0,
                0,
                0,
                hwnd,
                id as HMENU,
                instance,
                null(),
            );
            if !child.is_null() {
                SendMessageW(child, WM_SETFONT, app.ui.bold as usize, 1);
                let _ = SetWindowSubclass(child, Some(button_subclass), 2, hwnd as usize);
                app.ui.buttons.push((id, child));
            }
        }
        SetWindowPos(
            report,
            HWND_BOTTOM,
            0,
            0,
            0,
            0,
            SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE,
        );
        DragAcceptFiles(hwnd, 1);
        app.refresh();
        STATE.with(|s| *s.borrow_mut() = Some(app));
        SetTimer(hwnd, 1, 150, None);
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
        if crate::managed_update_win::health_pending(){
            let controls_ok=STATE.with(|s|s.borrow().as_ref().is_some_and(|a|!a.ui.report.is_null()&&IsWindow(a.ui.report)!=0&&[N_ANALYSIS,N_REPORT,N_BEHAVIOR,N_SETTINGS,UPDATE_SIDEBAR].iter().all(|id|a.button(*id).is_some_and(|b|IsWindow(b)!=0))));
            if IsWindowVisible(hwnd)==0||!controls_ok||crate::managed_update_win::gui_ready().is_err(){std::process::exit(2);}
        }
        if let Some(b) = STATE.with(|s| s.borrow().as_ref().and_then(|a| a.button(PICK))) {
            SetFocus(b);
        }
        let mut m: MSG = std::mem::zeroed();
        while GetMessageW(&mut m, null_mut(), 0, 0) > 0 {
            // Tab/Shift+Tab work across native controls.
            if desktop_win::dispatch(&m) || guest_demo::dispatch(&m) {
                continue;
            }
            if !shortcut(hwnd, &m) && IsDialogMessageW(hwnd, &m) == 0 {
                TranslateMessage(&m);
                DispatchMessageW(&m);
            }
        }
        PAINT.with(|p| p.set(None));
        HOVER_TRACK.with(|v| v.borrow_mut().clear());
        STATE.with(|s| {
            if let Some(a) = s.borrow_mut().take() {
                for f in [a.ui.font, a.ui.small, a.ui.bold, a.ui.title] {
                    DeleteObject(f);
                }
                DeleteObject(a.ui.brush);
                if !a.ui.icon.is_null() {
                    DestroyIcon(a.ui.icon);
                }
            }
        });
    }
}
unsafe extern "system" fn wnd(hwnd: HWND, message: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    if let Some(visual) = PAINT.with(Cell::get) {
        if message == WM_DRAWITEM && l != 0 {
            visual.draw_button(unsafe { &*(l as *const DRAWITEMSTRUCT) });
            return 1;
        }
        if matches!(message, WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT) {
            unsafe {
                SetTextColor(w as HDC, TEXT);
                SetBkColor(w as HDC, REPORT_BG);
            }
            return visual.brush as LRESULT;
        }
    }
    let state = STATE.with(|slot| slot.borrow_mut().take());
    if let Some(mut app) = state {
        let reply = app.handle(message, w, l);
        STATE.with(|slot| *slot.borrow_mut() = Some(app));
        if let Some(r) = reply {
            return r;
        }
    }
    // No mutable Rust state/borrow remains across a reentrant window message.
    unsafe { DefWindowProcW(hwnd, message, w, l) }
}
impl App {
    fn s(&self, p: i32) -> i32 {
        scale(self.ui.dpi, p)
    }
    fn t<'a>(&self, a: &'a str, b: &'a str) -> &'a str {
        self.l.t(a, b)
    }
    fn button(&self, id: usize) -> Option<HWND> {
        self.ui
            .buttons
            .iter()
            .find_map(|(n, b)| (*n == id).then_some(*b))
    }
    fn sync_paint(&self) {
        PAINT.with(|p| {
            p.set(Some(ButtonPaint {
                dpi: self.ui.dpi,
                bold: self.ui.bold,
                brush: self.ui.brush,
                page: self.page,
                lang: self.l,
                has_file: self.host.path.is_some(),
                show_details: self.show_details,
                auto_av: self.auto_av,
                batch_running: self.host.batch.as_ref().is_some_and(|b| b.running),
                mini_tools_caption: self.mini_tools_caption(),
                update_button:self.update_button_caption(),
                update_auto:self.host.auto_update,
                update_available:self.pending_signed().is_some()||self.pending_portable().is_some(),
                motion: self.motion,
            }))
        });
    }
    fn debian_caption(&self)->&'static str {
        self.host.debian.caption(self.l,self.host.debian_cancel.as_ref().is_some_and(|c|c.load(Ordering::Acquire)))
    }
    fn debian_center(&self) -> bool { self.page == Page::Behavior && self.mini_view == MiniView::Debian }
    fn mini_chooser(&self) -> bool { self.page == Page::Behavior && self.mini_view == MiniView::Choose }
    fn mini_update_blocked(&self)->bool {
        self.host.managed_busy||self.host.update_restarting||self.host.update_downloading||crate::managed_update_win::health_pending()
    }
    fn debian_busy(&self) -> bool {
        matches!(self.host.debian, DebianScreen::Probe | DebianScreen::Download(_) | DebianScreen::Verify | DebianScreen::CheckingComponents)
            && self.host.work.is_some()
    }
    fn mini_tools_visible(&self) -> bool { odium_fileguard::windows_mini_access::tools_visible(self.page == Page::Behavior) }
    fn windows_advanced_access(&self) -> odium_fileguard::windows_mini_access::Access {
        odium_fileguard::windows_mini_access::advanced_access(
            self.page == Page::Behavior,
            self.mini_update_blocked(),
            self.host.work.is_some(),self.debian_busy(),
        )
    }
    fn mini_tools_caption(&self) -> &'static str {
        self.t("К выбору системы", "Choose system")
    }
    fn signed_candidate(&self)->Option<&odium_fileguard::updates::SignedAssets>{
        let (local,cat)=self.host.updates[0].as_ref()?;
        cat.as_ref().ok()?.available_signed(*local)
    }
    fn pending_signed(&self)->Option<&odium_fileguard::updates::SignedAssets>{
        if self.host.managed_eligible&&cfg!(feature="managed-update-native")&&!self.host.recovery_pending{self.signed_candidate()}else{None}
    }
    fn pending_portable(&self)->Option<&odium_fileguard::updates::Portable>{
        let (local,cat)=self.host.updates[0].as_ref()?;
        let p=cat.as_ref().ok()?.available_portable(*local)?;
        if self.host.staged_update.as_ref().is_some_and(|(v,_)|*v==p.version()){None}else{Some(p)}
    }
    fn update_button_caption(&self)->&'static str{
        if self.host.update_restarting||crate::managed_update_win::health_pending()||(self.host.recovery_pending&&crate::managed_update_win::cleanup_pending()&&self.host.cleanup_attempts<10){self.t("Завершение…","Finishing…")}
        else if self.host.update_job.is_some(){
            if self.host.update_downloading{self.t("Загрузка…","Downloading…")}else{self.t("Проверка…","Checking…")}
        }else if self.host.recovery_pending{self.t("Восстановить","Recover")}
        else if self.pending_signed().is_some(){self.t("Обновить","Update")}
        else if self.signed_candidate().is_some(){self.t("Обновления","Updates")}
        else if self.pending_portable().is_some(){self.t("Скачать ZIP","Download ZIP")}
        else{self.t("Обновления","Updates")}
    }
    fn update_status_text(&self)->String{
        use odium_fileguard::updates::Installed;
        if self.host.update_restarting||crate::managed_update_win::health_pending(){return self.t("Проверяем новый запуск…","Checking new launch…").into()}
        if self.host.recovery_pending&&self.host.update_job.is_none(){return self.t("Нужно завершить / восстановить","Recovery required").into()}
        if self.host.update_job.is_some(){return if self.host.update_downloading{if self.host.managed_busy{self.t("Проверка подписанного пакета…","Verifying signed package…")}else{self.t("Загрузка ZIP…","Downloading ZIP…")}}else{self.t("Проверяем GitHub…","Checking GitHub…")}.into()}
        if self.host.stage_failed{return self.t("Загрузка не удалась","Download failed").into()}
        if self.pending_signed().is_some(){return format!("{} v{}",self.t("Доступна","Available"),self.pending_signed().unwrap().version())}
        if self.signed_candidate().is_some()&&!self.host.managed_eligible{return self.t("Нужна проверенная установка","Managed install needed").into()}
        if self.pending_portable().is_none(){if let Some((v,_))=&self.host.staged_update{return format!("ZIP {v} · {}",self.t("сохранён","staged"))}}
        match &self.host.updates[0]{
            Some((Installed::Version(local),Ok(cat)))=>match &cat.latest{
                Some(f)if f.version>*local=>format!("{} v{}",self.t("Доступна","Available"),f.version),
                Some(f)if f.version==*local=>self.t("Версия актуальна","Up to date").into(),
                Some(_)=>self.t("Локальная версия новее","Local version newer").into(),
                None=>self.t("Нет релизов","No releases").into(),
            },
            Some((_,Err(_)))=>self.t("Ошибка проверки","Check failed").into(),
            Some((_,Ok(_)))=>self.t("Версия не подтверждена","Version not verified").into(),
            None=>if self.host.auto_update{format!("{} · {}",odium_fileguard::updates::APP_DISPLAY,self.t("Авто","Auto"))}else{self.t("Автопроверка выкл.","Auto check off").into()},
        }
    }
    fn caption(&self, id: usize) -> &'static str {
        if id==UPDATE_SIDEBAR {self.update_button_caption()}
        else if id==UPDATE_AUTO {
            if self.host.auto_update {self.t("GitHub каждый час: вкл.","Hourly GitHub: on")}else{self.t("GitHub каждый час: выкл.","Hourly GitHub: off")}
        } else if id == DEBIAN_ACTION {
            self.debian_caption()
        } else if id == WINDOWS_ADVANCED {
            // Same native label used by owner drawing and accessibility.
            let g=self.geometry();
            let bounds=if self.mini_chooser(){g.mini_tools_control()}else{g.advanced_control()};
            odium_fileguard::ui_labels::windows_resource(self.l,bounds.map_or(0,|(_,_,w,_)|w))
        } else if id == MINI_TOOLS {
            self.mini_tools_caption()
        } else if id == RESET && self.host.batch.as_ref().is_some_and(|b| b.running) {
            self.t("Стоп", "Stop")
        } else if id == AUTO_AV {
            auto_caption(self.l, self.auto_av)
        } else if id == SCAN && self.auto_av {
            self.t("Анализ + AV", "Inspect + AV")
        } else {
            caption_for(self.l, id, self.show_details)
        }
    }
    fn client(&self) -> RECT {
        let mut r: RECT = unsafe { std::mem::zeroed() };
        unsafe {
            GetClientRect(self.ui.hwnd, &mut r);
        }
        r
    }
    fn geometry(&self) -> Layout {
        let c = self.client();
        Layout::new(
            c.right * 96 / self.ui.dpi as i32,
            c.bottom * 96 / self.ui.dpi as i32,
            self.page,
        )
    }
    fn file_evidence(&self) -> Option<EvidenceLevel> {
        let h = &self.host;
        h.report.as_ref().map(|r| {
            locale::assessment_level(
                r,
                h.reputation.as_ref(),
                h.defender,
                h.clam,
                h.eset,
                h.drweb,
            )
        })
    }
    fn report_header_height(&self, g: Layout) -> i32 {
        if matches!(self.page, Page::Analysis | Page::Report) && self.host.report.is_some() {
            if g.h >= 520 { 68 } else { 42 }
        } else if self.page == Page::Settings {
            g.settings_header_height()
        } else if self.page == Page::Behavior {
            g.lab_header_height()
        } else {
            42
        }
    }
    fn av_note(&self) -> &'static str {
        let h = &self.host;
        h.av_request.label(
            self.l,
            h.report
                .as_ref()
                .is_some_and(|r| analysis::known_sample_id(&r.sha256).is_some()),
        )
    }
    fn av_top_status(&self) -> String {
        let h = &self.host;
        if !matches!(h.av_request, AvRequest::Finished | AvRequest::Interrupted) {
            return self.av_note().into();
        }
        let d = match h.defender {
            Defender::NotRun => self.t("не запрошен", "not requested"),
            Defender::Unavailable => self.t("недоступен", "unavailable"),
            Defender::TrustUnconfirmed => self.t("доверие не подтверждено", "trust not confirmed"),
            Defender::NoAlert => self.t("код 0", "code 0"),
            Defender::AlertOrFailure => self.t("сраб. или сбой", "alert or error"),
            Defender::Error => self.t("ошибка", "error"),
            Defender::TimedOut => self.t("тайм-аут", "timeout"),
            Defender::CleanupFailed => self.t("копия могла остаться", "cleanup failed"),
        };
        let c = match h.clam {
            Clam::NotRun => self.t("не запрошен", "not requested"),
            Clam::Unavailable => self.t("недоступен", "unavailable"),
            Clam::TrustUnconfirmed => self.t("доверие не подтверждено", "trust not confirmed"),
            Clam::NoAlert => self.t("нет сраб.", "no alert"),
            Clam::Detected => self.t("сраб. или лимит", "alert or limit"),
            Clam::Error => self.t("ошибка", "error"),
            Clam::TimedOut => self.t("тайм-аут", "timeout"),
            Clam::CleanupFailed => self.t("копия могла остаться", "cleanup failed"),
        };
        let e = match h.eset {
            Eset::NotRun => self.t("не запрошен", "not requested"),
            Eset::Unavailable => self.t("недоступен", "unavailable"),
            Eset::TrustUnconfirmed => self.t("доверие не подтверждено", "trust not confirmed"),
            Eset::NoAlert => self.t("нет сраб.", "no alert"),
            Eset::Detected => self.t("обнаружение", "detection"),
            Eset::Incomplete => self.t("не завершён", "incomplete"),
            Eset::Error => self.t("ошибка", "error"),
            Eset::TimedOut => self.t("тайм-аут", "timeout"),
            Eset::CleanupFailed => self.t("копия могла остаться", "cleanup failed"),
        };
        let w = match h.drweb {
            DrWeb::NotRun => self.t("не запрошен", "not requested"),
            DrWeb::Unavailable => self.t("недоступен", "unavailable"),
            DrWeb::TrustUnconfirmed => self.t("доверие не подтверждено", "trust not confirmed"),
            DrWeb::NoAlert => self.t("нет сраб.", "no alert"),
            DrWeb::Detected => self.t("обнаружение", "detection"),
            DrWeb::Incomplete => self.t("не завершён", "incomplete"),
            DrWeb::Error => self.t("ошибка", "error"),
            DrWeb::TimedOut => self.t("тайм-аут", "timeout"),
            DrWeb::CleanupFailed => self.t("копия могла остаться", "cleanup failed"),
        };
        format!("Defender: {d} · ClamAV: {c} · ESET: {e} · Dr.Web: {w}")
    }
    fn layout(&mut self) {
        self.sync_paint();
        let g = self.geometry();
        let (x, y, xx, yy) = (
            g.left + 13,
            g.report_top + self.report_header_height(g),
            g.right - 13,
            (g.bottom - 9).max(g.report_top + self.report_header_height(g) + 1),
        );
        let debian_center = self.debian_center();
        let tools_visible = self.mini_tools_visible();
        let choosing=self.mini_chooser();
        let simple=debian_center||choosing;
        self.ui.scroll_track = (!simple).then(||self.r(xx - 15, y, xx, yy));
        if simple && self.ui.scroll_dragging {
            self.ui.scroll_dragging = false;
            unsafe { ReleaseCapture(); }
        }
        self.ui.last_scroll = (-1, -1);
        unsafe {
            // Absolute bounds derived from one common layout; the GDI labels
            // and native controls cannot drift between DPI/resizing passes.
            MoveWindow(
                self.ui.report,
                self.s(x),
                self.s(y),
                self.s((xx - x - 15).max(1)),
                self.s((yy - y).max(1)),
                1,
            );
            ShowWindow(self.ui.report, if simple {SW_HIDE}else{SW_SHOW});
            for (id, b) in &self.ui.buttons {
                let bounds=if *id==MINI_TOOLS {
                    if tools_visible&&!choosing { g.mini_tools_control() } else { None }
                } else if *id==WINDOWS_ADVANCED {
                    if tools_visible {if choosing{g.mini_tools_control()}else{g.advanced_control()}}else{None}
                } else if matches!(*id,WINDOWS_PREPARE|MINI_DEBIAN|MINI_DIAGNOSTICS) {
                    if choosing { let e=SelectorLayout::new(g.left,g.right,g.h);let n=match *id{WINDOWS_PREPARE=>0,MINI_DEBIAN=>1,_=>2};let q=e.buttons[n];Some((q.x,q.y,q.w,q.h)) }else{None}
                } else if choosing {
                    if matches!(*id,N_ANALYSIS|N_REPORT|N_BEHAVIOR|N_SETTINGS|UPDATE_SIDEBAR){g.control(*id)}else{None}
                } else if debian_center {
                    if *id==DEBIAN_ACTION {Some(dp::Layout::new(g.left,g.right,g.h).button)}
                    else if matches!(*id,N_ANALYSIS|N_REPORT|N_BEHAVIOR|N_SETTINGS|UPDATE_SIDEBAR){g.control(*id)}
                    else{None}
                } else if *id==DEBIAN_ACTION {None} else {g.control(*id)};
                if let Some((x, y, ww, hh)) = bounds {
                    if *id==WINDOWS_ADVANCED{
                        let expected=odium_fileguard::ui_labels::windows_resource(self.l,ww);
                        let active=IsWindowEnabled(*b)!=0;
                        let _=native_button_state::sync(*b,expected,active);
                    }
                    MoveWindow(*b, self.s(x), self.s(y), self.s(ww.max(1)), self.s(hh), 1);
                    ShowWindow(*b, SW_SHOW);
                } else {
                    ShowWindow(*b, SW_HIDE);
                }
                InvalidateRect(*b, null(), 0);
            }
            let focus = GetFocus();
            if simple && focus == self.ui.report {
                if let Some(b) = self.button(if choosing {WINDOWS_PREPARE}else{DEBIAN_ACTION}).filter(|b| IsWindowEnabled(*b)!=0) { SetFocus(b); }
                else if let Some(b) = self.button(N_BEHAVIOR) { SetFocus(b); }
            } else if !focus.is_null()
                && focus != self.ui.report
                && self.ui.buttons.iter().any(|(_, b)| *b == focus)
                && (IsWindowVisible(focus) == 0 || IsWindowEnabled(focus) == 0)
            {
                if let Some(b) = self.button(page_id(self.page)) {
                    SetFocus(b);
                }
            }
        }
        self.paint_now();
    }
    fn update_dpi(&mut self, dpi: u32, suggested: RECT) {
        let dpi = dpi.max(96);
        if dpi != self.ui.dpi {
            let old = [self.ui.font, self.ui.small, self.ui.bold, self.ui.title];
            self.ui.dpi = dpi;
            self.ui.font = font(dpi, 15, 400);
            self.ui.small = font(dpi, 13, 400);
            self.ui.bold = font(dpi, 15, 650);
            self.ui.title = font(dpi, 28, 650);
            self.sync_paint();
            unsafe {
                SendMessageW(self.ui.report, WM_SETFONT, self.ui.font as usize, 1);
                SendMessageW(
                    self.ui.report,
                    EM_SETMARGINS,
                    (EC_LEFTMARGIN | EC_RIGHTMARGIN) as usize,
                    (self.s(12) | (self.s(12) << 16)) as isize,
                );
                for (_, b) in &self.ui.buttons {
                    SendMessageW(*b, WM_SETFONT, self.ui.bold as usize, 1);
                }
                for f in old {
                    DeleteObject(f);
                }
            }
        }
        unsafe {
            SetWindowPos(
                self.ui.hwnd,
                null_mut(),
                suggested.left,
                suggested.top,
                suggested.right - suggested.left,
                suggested.bottom - suggested.top,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
        self.layout();
    }
    fn paint_now(&self) {
        unsafe {
            InvalidateRect(self.ui.hwnd, null(), 0);
        }
    }
    fn r(&self, x: i32, y: i32, xx: i32, yy: i32) -> RECT {
        RECT {
            left: self.s(x),
            top: self.s(y),
            right: self.s(xx),
            bottom: self.s(yy),
        }
    }
    fn panel(&self, dc: HDC, x: i32, y: i32, xx: i32, yy: i32, bg: u32) {
        if xx <= x || yy <= y {
            return;
        }
        unsafe {
            let b = CreateSolidBrush(bg);
            let p = CreatePen(PS_SOLID, self.s(1), BORDER);
            let ob = SelectObject(dc, b);
            let op = SelectObject(dc, p);
            RoundRect(
                dc,
                self.s(x),
                self.s(y),
                self.s(xx),
                self.s(yy),
                self.s(12),
                self.s(12),
            );
            SelectObject(dc, ob);
            SelectObject(dc, op);
            DeleteObject(b);
            DeleteObject(p);
        }
    }

    fn paint_engine_cards(&self, dc: HDC, g: Layout) {
        // At compact screen sizes, the same four textual statuses remain
        // the first lines of the selectable RichEdit. Larger settings views
        // also get a quiet visual dashboard; discovery is not a safety badge.
        let state = self.host.readiness;
        for (index, name) in ENGINE_NAMES.iter().enumerate() {
            let Some((x, y, w, h)) = g.engine_card(index) else {
                return;
            };
            self.panel(dc, x, y, x + w, y + h, INSET);
            draw(
                dc,
                self.ui.small,
                name,
                self.r(x + 9, y + 3, x + w - 8, y + 21),
                TEXT,
                DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
            );
            let color = state.color(index);
            shade(dc, self.r(x + 9, y + 29, x + 13, y + 33), color);
            draw(
                dc,
                self.ui.small,
                state.label(self.l, index),
                self.r(x + 19, y + 21, x + w - 8, y + h - 3),
                color,
                DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
            );
        }
    }

    fn icon(&self, dc: HDC, x: i32, y: i32, size: i32) {
        if !self.ui.icon.is_null() {
            unsafe {
                DrawIconEx(
                    dc,
                    self.s(x),
                    self.s(y),
                    self.ui.icon,
                    self.s(size),
                    self.s(size),
                    0,
                    null_mut(),
                    DI_NORMAL,
                );
            }
        }
    }
    fn document_mark(&self, dc: HDC, x: i32, y: i32) {
        self.panel(dc, x, y, x + 38, y + 38, CARD);
        unsafe {
            let pen = CreatePen(PS_SOLID, self.s(1).max(1), DIM);
            let old = SelectObject(dc, pen);
            let pts = [(11, 8), (22, 8), (28, 14), (28, 30), (11, 30), (11, 8)];
            MoveToEx(dc, self.s(x + pts[0].0), self.s(y + pts[0].1), null_mut());
            for (px, py) in pts.into_iter().skip(1) {
                LineTo(dc, self.s(x + px), self.s(y + py));
            }
            MoveToEx(dc, self.s(x + 22), self.s(y + 8), null_mut());
            LineTo(dc, self.s(x + 22), self.s(y + 14));
            LineTo(dc, self.s(x + 28), self.s(y + 14));
            SelectObject(dc, old);
            DeleteObject(pen);
        }
    }
    fn paint_mini_chooser(&self,dc:HDC,g:Layout){
        let q=SelectorLayout::new(g.left,g.right,g.h);
        let rect=|r:mini::Bounds|self.r(r.x,r.y,r.x+r.w,r.y+r.h);
        let single=DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS;
        draw(dc,self.ui.title,self.t("Мини-система","Mini-system"),rect(q.header),TEXT,single);
        draw(dc,self.ui.small,self.t("Выберите систему. Автозапуска нет.","Select a system. No auto-launch."),rect(q.subtitle),DIM,single);
        let access=self.windows_advanced_access();
        let win_state=match access{
          mini::Access::Full=>if cfg!(feature="windows-uefi-manager-prototype"){self.t("Официальный ISO · нужны место и приёмка","Official ISO · space and acceptance needed")}else{self.t("ISO от Microsoft · лицензия","Official ISO · license needed")},
          mini::Access::ReadOnly=>self.t("Debian занят · только просмотр","Debian busy · view only"),
          mini::Access::Closed=>self.t("Операция ещё идёт","Operation in progress"),
        };
        let linux_state=if self.debian_busy(){self.t("Проверка или загрузка уже идёт","Check or download in progress")}else{
          self.t("Проверка образа при выборе","Image checked when selected")
        };
        let rows=[
          ("Windows 10 · x64",self.t("Подготовка чистой Windows, источники и ISO","Prepare clean Windows, sources and ISO"),win_state,if access.can_open(){TEXT}else{CAUTION}),
          ("Debian · Linux",self.t("FRACTURE Desktop · Live-система XFCE","FRACTURE Desktop · XFCE live system"),linux_state,DIM),
          (self.t("Диагностика","Diagnostics"),self.t("Mini OS и проверки хоста","Mini OS and host checks"),self.t("Mini OS · без чужих файлов","Mini OS · no external files"),DIM),
        ];
        for (i,(title,desc,status,color)) in rows.into_iter().enumerate(){
          let r=q.rows[i];
          self.panel(dc,r.x,r.y,r.x+r.w,r.y+r.h,SURFACE);
          shade(dc,self.r(r.x+1,r.y+8,r.x+4,r.y+r.h-8),if i==0{TEXT}else{BORDER});
          draw(dc,self.ui.bold,title,rect(q.titles[i]),TEXT,single);
          if let Some(d)=q.descriptions[i]{draw(dc,self.ui.small,desc,rect(d),DIM,single);}
          draw(dc,self.ui.small,status,rect(q.statuses[i]),color,single);
        }
    }
    fn paint_debian(&self,dc:HDC,g:Layout){
        use dp::Local;
        let a=dp::Layout::new(g.left,g.right,g.h);
        let (x,y,w)=(a.x,a.y,a.width);
        let t=|ru,en|self.t(ru,en);
        let center=DT_SINGLELINE|DT_VCENTER|DT_CENTER|DT_END_ELLIPSIS;
        let state=self.host.debian;
        // Real byte count, not an animated or simulated percentage.
        let (title,subtitle,warning)=match state{
            DebianScreen::Initial if self.host.work.is_some()=>(t("Подождите…","Please wait…"),t("Завершается другая операция.","Another operation is finishing."),false),
            DebianScreen::Initial|DebianScreen::Probe=>(t("Проверка Debian","Checking Debian"),t("Проверяем официальный образ и локальные компоненты.","Checking the official image and local components."),false),
            DebianScreen::Local(Local::Missing)=>(t("Подготовить Linux Debian?","Prepare Linux Debian?"),t("Debian XFCE · Live-образ 3,85 ГБ","Debian XFCE · 3.85 GB live image"),false),
            DebianScreen::Download(_)=>(t("Загрузка Linux Debian","Downloading Linux Debian"),t("Официальный образ Debian 13.8 XFCE","Official Debian 13.8 XFCE image"),false),
            DebianScreen::Verify=>(t("Проверка образа","Verifying image"),t("SHA-512 · проверяем временный файл","SHA-512 · checking temporary file"),false),
            DebianScreen::CheckingComponents=>(t("Образ Debian сохранён","Debian image saved"),t("ISO уже сохранён · проверяем остальные компоненты","ISO already saved · checking other components"),false),
            DebianScreen::Complete(Local::Image(r))=>(t("Образ Debian сохранён","Debian image saved"),t("Размер и SHA-512 подтверждены","Size and SHA-512 verified"),r!=DesktopReadiness::Ready),
            DebianScreen::Local(Local::Image(DesktopReadiness::Ready))=>(t("Debian готов к запуску","Debian ready to launch"),t("Образ, QEMU и CD подтверждены при проверке","Image, QEMU and CD verified at check"),false),
            DebianScreen::Local(Local::Image(_))=>(t("Образ Debian проверен","Debian image verified"),t("Для запуска нужны все компоненты","All components are required to launch"),true),
            DebianScreen::Local(Local::Failed(f))|DebianScreen::Complete(Local::Failed(f))=>(f.heading(self.l),f.subtitle(self.l),true),
            DebianScreen::Complete(Local::Missing)=>(t("Образ не найден","Image not found"),"",true),
        };
        let title_font=if w<360 {self.ui.bold}else{self.ui.title};
        draw(dc,title_font,title,self.r(x,y,x+w,y+42),TEXT,center);
        draw(dc,self.ui.font,subtitle,self.r(x,y+44,x+w,y+68),DIM,center);
        match state{
            DebianScreen::Download(p)=>{
                let (amount,eta)=p.labels(self.l);
                shade(dc,self.r(x,y+80,x+w,y+88),CARD);
                let n=(w as u64*p.bytes/dp::TOTAL)as i32;
                if n>0{shade(dc,self.r(x,y+80,x+n,y+88),TEXT);}
                draw(dc,self.ui.small,&amount,self.r(x,y+89,x+w,y+109),TEXT,center);
                let exact=format!("{} / {} {}",p.bytes,dp::TOTAL,t("байт","bytes"));
                draw(dc,self.ui.small,&exact,self.r(x,y+110,x+w,y+127),DIM,center);
                let time=if p.bytes==0{t("Соединяемся с официальным зеркалом…","Connecting to the official mirror…")}else{&eta};
                draw(dc,self.ui.small,time,self.r(x,y+127,x+w,y+146),DIM,center);
            }
            DebianScreen::Probe|DebianScreen::Verify|DebianScreen::CheckingComponents=>{
                if let Some(p)=self.host.debian_check {
                    let (amount,_)=p.labels(self.l);
                    let sec=self.host.debian_check_started.elapsed().as_secs();
                    let silence=self.host.debian_check_alive.elapsed().as_secs();
                    let elapsed=if silence>=4{format!("{} {:02}:{:02} · {} {silence} {}",t("Прошло","Elapsed"),sec/60,sec%60,t("Нет чтения","No read"),t("с","s"))}else{format!("{} {:02}:{:02}",t("Прошло","Elapsed"),sec/60,sec%60)};
                    shade(dc,self.r(x,y+80,x+w,y+88),CARD);
                    if p.total>0 {
                        let n=(w as u64*p.bytes/p.total)as i32;
                        if n>0{shade(dc,self.r(x,y+80,x+n,y+88),TEXT);}
                    }
                    draw(dc,self.ui.small,p.phase.title(self.l),self.r(x,y+90,x+w,y+109),TEXT,center);
                    draw(dc,self.ui.small,&amount,self.r(x,y+111,x+w,y+130),TEXT,center);
                    draw(dc,self.ui.small,&elapsed,self.r(x,y+130,x+w,y+148),DIM,center);
                }else{
                    draw(dc,self.ui.small,t("Ожидаем ответ чтения с диска…","Waiting for disk read…"),self.r(x,y+80,x+w,y+108),DIM,center);
                    let sec=self.host.debian_check_started.elapsed().as_secs();
                    draw(dc,self.ui.small,&format!("{} {sec} {} · {}",t("Прошло","Elapsed"),t("с","s"),t("Можно отменить","Cancel available")),self.r(x,y+110,x+w,y+140),DIM,center);
                }
            }
            DebianScreen::Complete(Local::Image(r))=>{
                shade(dc,self.r(x,y+77,x+w,y+85),TEXT);
                draw(dc,self.ui.small,t("ISO: 100% · размер и хеш проверены","ISO: 100% · size and hash verified"),self.r(x,y+87,x+w,y+106),TEXT,center);
                draw(dc,self.ui.small,dp::readiness_detail(r,self.l),self.r(x,y+107,x+w,y+153),if warning{CAUTION}else{DIM},DT_CENTER|DT_WORDBREAK|DT_END_ELLIPSIS);
            }
            DebianScreen::Local(Local::Failed(e))|DebianScreen::Complete(Local::Failed(e))=>{
                draw(dc,self.ui.small,e.text(self.l),self.r(x,y+76,x+w,y+146),if warning{CAUTION}else{DIM},DT_CENTER|DT_WORDBREAK|DT_END_ELLIPSIS);
            }
            DebianScreen::Local(Local::Image(r)) if r!=DesktopReadiness::Ready=>{
                draw(dc,self.ui.small,dp::readiness_detail(r,self.l),self.r(x,y+76,x+w,y+147),CAUTION,DT_CENTER|DT_WORDBREAK|DT_END_ELLIPSIS);
            }
            DebianScreen::Local(Local::Missing)=>{
                draw(dc,self.ui.small,t("Скачивается только ISO. Проверка SHA-512 после загрузки. Ничего не запускается автоматически.","Only the ISO is downloaded, then SHA-512 verified. Nothing starts automatically."),self.r(x,y+80,x+w,y+143),DIM,DT_CENTER|DT_WORDBREAK|DT_END_ELLIPSIS);
            }
            _=>{}
        }
        let footer=if matches!(state,DebianScreen::Local(Local::Image(DesktopReadiness::Ready))){
            t("Перед запуском повторная проверка · Live-система","Revalidated before launch · live system")
        }else{
            t("Папка образа: FRACTURE\\Systems\\desktop","Image folder: FRACTURE\\Systems\\desktop")
        };
        draw(dc,self.ui.small,footer,self.r(x,y+200,x+w,y+220),DIM,center);
    }
    fn paint_lab_hub(&self, dc: HDC, g: Layout) {
        let l = g.left;
        let r = g.right;
        let y = g.body_top;
        self.panel(dc, l, y, r, g.report_top - 12, SURFACE);
        let check = g.control(DESKTOP_CHECK).unwrap_or((r - 120, y + 8, 108, 32));
        let compact = r - l < 370;
        let desktop_color = if self.host.desktop.can_open() && odium_fileguard::desktop::RUNTIME.is_some() { TEXT } else { CAUTION };
        shade(dc, self.r(l + 13, y + 15, l + 17, y + 29), desktop_color);
        draw(
            dc,
            self.ui.bold,
            if compact { "Desktop · Linux" } else { "FRACTURE Desktop · Linux Preview" },
            self.r(l + 23, y + 8, check.0 - 9, y + 32),
            TEXT,
            DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
        );
        let reason = if self.host.work.is_some() && self.host.desktop != DesktopCheckState::Checking {
            self.t(
                "Обработка другой задачи; дождитесь завершения.",
                "Another task is active; wait until it finishes.",
            )
            .to_owned()
        } else if self.host.desktop == DesktopCheckState::Unchecked && odium_fileguard::desktop::RUNTIME.is_none() {
            self.t("Комплект среды не подтверждён", "Runtime package not verified").to_owned()
        } else {
            self.host.desktop.label(self.l).to_owned()
        };
        draw(
            dc,
            self.ui.small,
            &reason,
            self.r(l + 14, y + 31, check.0 - 9, y + 49),
            DIM,
            DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
        );
        if let Some((_, row, _, _)) = g.control(DESKTOP_OPEN) {
            shade(dc, self.r(l + 14, row - 5, r - 14, row - 4), BORDER);
        }
    }
    fn paint_lab_cards(&self, dc: HDC, g: Layout) {
        for i in 0..LAB_CARD_COUNT {
            let Some((x, y, w, h)) = g.lab_card(i) else {
                return;
            };
            let (title, status, color) = lab_card_text(self.l, i, &self.host.desktop, self.host.lab_check, self.host.lab_evidence);
            self.panel(dc, x, y, x + w, y + h, INSET);
            draw(
                dc,
                self.ui.small,
                title,
                self.r(x + 9, y + 3, x + w - 8, y + 21),
                TEXT,
                DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
            );
            shade(dc, self.r(x + 9, y + 29, x + 13, y + 33), color);
            draw(
                dc,
                self.ui.small,
                status,
                self.r(x + 19, y + 21, x + w - 8, y + h - 3),
                color,
                DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
            );
        }
    }

    fn banner(&self, hdc: HDC) {
        let client = self.client();
        let g = self.geometry();
        let (l, r, w, h) = (g.left, g.right, g.w, g.h);
        let host = &self.host;
        shade(hdc, client, BG);
        // Persistent navigation rail: four first-class destinations.
        shade(hdc, self.r(0, 0, g.sidebar, h), SIDEBAR);
        shade(hdc, self.r(0, 0, w, 48), SIDEBAR);
        shade(hdc, self.r(g.sidebar, 48, g.sidebar + 1, h), BORDER);
        shade(hdc, self.r(0, 47, w, 48), BORDER);
        if g.sidebar >= 154 {
            self.icon(hdc,17,10,28);
            draw(hdc,self.ui.bold,"FRACTURE",self.r(55,0,g.sidebar-10,48),TEXT,
                DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS);
        } else {
            // At narrow logical widths the window title still supplies the
            // full name; don't cut off the wordmark.
            self.icon(hdc,(g.sidebar-28)/2,10,28);
        }
        // Actual installed version and update state always stay in the rail.
        let update_status=self.update_status_text();
        if g.control(UPDATE_SIDEBAR).is_some(){
            if h>=360 {
                draw(hdc,self.ui.small,&update_status,self.r(13,h-90,g.sidebar-8,h-65),if self.pending_portable().is_some(){TEXT}else{DIM},
                    DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS);
            }
            draw(hdc,self.ui.small,odium_fileguard::updates::APP_DISPLAY,self.r(14,h-24,g.sidebar-8,h-4),DIM,
                DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS);
        }
        if self.mini_chooser(){self.paint_mini_chooser(hdc,g);return}
        if self.debian_center() {
            self.paint_debian(hdc,g);
            return;
        }
        // Quiet top bar. Keep enough room for real activity status.
        let status_width=if r-l>=420 {144}else{110};
        if self.page!=Page::Behavior||!self.mini_tools_visible(){draw(
            hdc,
            self.ui.small,
            self.t("Локальная проверка файлов", "Local file inspection"),
            self.r(l,0,(r-status_width-12).max(l+1),48),
            DIM,
            DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
        );}
        if r - l >= 240 && !self.mini_tools_visible() {
            let text = if self.page == Page::Behavior {
                if host.work.is_some() {
                    self.t("Проверяется…", "Checking…")
                } else if desktop_win::is_open() {
                    self.t("Контроллер открыт", "Controller open")
                } else if guest_demo::is_open() {
                    self.t("Mini OS открыта", "Mini OS open")
                } else {
                    self.t("Гостевые среды", "Guest environments")
                }
            } else if host.work.is_some() {
                self.t("Выполняется", "Working")
            } else {
                self.t("Без запуска", "No execution")
            };
            let color = if self.page != Page::Behavior && host.work.is_some() && animation_allowed()
            {
                let wave = (self.motion.started.elapsed().as_secs_f32() * std::f32::consts::TAU
                    / 1.2)
                    .sin();
                blend(DIM, TEXT, (wave + 1.0) * 0.5)
            } else {
                DIM
            };
            shade(hdc, self.r(r-status_width+3,21,r-status_width+9,27), color);
            draw(
                hdc,
                self.ui.small,
                text,
                self.r(r-status_width+17,0,r,48),
                color,
                DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
            );
        }
        let (title, sub, heading) = match self.page {
            Page::Analysis => (
                self.t("Проверка файлов", "File inspection"),
                self.t(
                    "Статический анализ одного файла или пакета до 8 файлов без исполнения.",
                    "Static inspection of one file or up to 8 files without execution.",
                ),
                self.t("Результаты анализа", "Analysis results"),
            ),
            Page::Report => (
                self.t("Отчёт", "Report"),
                if host.batch.is_some() {
                    self.t(
                        "Сводка пакета. Только статический анализ; экспорт TXT.",
                        "Batch summary. Static inspection only; TXT export.",
                    )
                } else if self.show_details {
                    self.t(
                        "Расширенный отчёт. Экспорт и внешние сведения доступны здесь.",
                        "Extended report. Export and external evidence are available here.",
                    )
                } else {
                    self.t(
                        "Аналитический отчёт. Расширенные сведения и экспорт в настройках.",
                        "Analysis report. Extended details and export in Settings.",
                    )
                },
                self.t("Аналитическая сводка", "Analysis summary"),
            ),
            Page::Settings => (
                self.t("Настройки", "Settings"),
                self.t(
                    "Параметры интерфейса и дополнительные инструменты.",
                    "Interface settings and additional tools.",
                ),
                if r - l >= 430 {
                    self.t("Сведения и службы", "Details & services")
                } else {
                    self.t("Движки", "Engines")
                },
            ),
            Page::Behavior => (
                self.t("Мини-система", "Mini-system"),
                self.t(
                    "Desktop (Linux), встроенная Mini OS и будущая лаборатория Windows — разные среды.",
                    "Desktop (Linux), built-in Mini OS and the future Windows lab are distinct environments.",
                ),
                self.t("Состояние среды", "Environment status"),
            ),
        };
        let title_color = blend(DIM, TEXT, self.motion.fraction());
        draw(
            hdc,
            self.ui.title,
            title,
            self.r(l, g.title_y, r, g.title_y + 32),
            title_color,
            DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
        );
        if !g.tiny {
            draw(
                hdc,
                self.ui.small,
                sub,
                self.r(l, g.title_y + 35, r, g.title_y + 55),
                DIM,
                DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
        if self.page == Page::Analysis {
            let y = g.body_top;
            self.panel(hdc, l, y, r, g.report_top - 12, SURFACE);
            let pick = g.control(PICK).unwrap_or((r - 152, y + 12, 140, 38));
            let wide_card = r - l >= 420;
            if wide_card {
                self.document_mark(hdc, l + 16, y + 13);
            }
            let tx = l + if wide_card { 66 } else { 13 };
            let name = if let Some(batch) = &host.batch {
                format!(
                    "{}: {}",
                    self.t("Пакет файлов", "Batch files"),
                    batch.rows.len()
                )
            } else {
                host.path
                    .as_ref()
                    .and_then(|p| p.file_name())
                    .map(|s| analysis::sanitize_display(&s.to_string_lossy(), 140))
                    .unwrap_or_else(|| self.t("Выберите файл для анализа", "Choose a file to inspect").into())
            };
            let detail = if let Some(batch) = &host.batch {
                batch.status(self.l)
            } else if let Some(bytes) = host.selection_size {
                format!(
                    "{bytes} {} · {}",
                    self.t("байт", "bytes"),
                    if host.report.is_some() {
                        self.t("анализ выполнен", "inspection complete")
                    } else {
                        self.t("ожидает проверки", "ready to inspect")
                    }
                )
            } else {
                self.t(
                    "Перетащите сюда или выберите через кнопку · до 256 МиБ",
                    "Drop here or choose a file · up to 256 MiB",
                )
                .into()
            };
            draw(
                hdc,
                self.ui.bold,
                &name,
                self.r(tx, y + 11, pick.0 - 8, y + 32),
                TEXT,
                DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            draw(
                hdc,
                self.ui.small,
                &detail,
                self.r(tx, y + 34, pick.0 - 8, y + 53),
                DIM,
                DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            shade(
                hdc,
                self.r(l + 14, g.hero_row - 8, r - 14, g.hero_row - 7),
                BORDER,
            );
        }
        if self.page == Page::Settings {
            self.panel(hdc, l, g.body_top, r, g.report_top - 12, SURFACE);
            if !g.compact {
                let groups = [
                    (
                        self.t("Интерфейс", "Interface"),
                        self.t("Язык и объём отчёта", "Language and report detail"),
                    ),
                    (
                        self.t("Отчёты и данные", "Reports & data"),
                        self.t("Импорт, экспорт, журнал", "Import, export, recent checks"),
                    ),
                    (
                        self.t("Защита и обновления", "Protection & updates"),
                        self.t("Проверка только по запросу", "Checks on request only"),
                    ),
                ];
                for (i, (label, detail)) in groups.into_iter().enumerate() {
                    let y = g.body_top + 4 + g.settings_group_row(i) * g.settings_stride;
                    let left_width = if r - l >= 560 {
                        (r - l) / 2
                    } else {
                        r - l - 28
                    };
                    draw_caption(
                        hdc,
                        self.ui.small,
                        label,
                        self.r(l + 14, y, l + 14 + left_width, y + 16),
                        TEXT,
                        true,
                    );
                    if r - l >= 560 {
                        draw(
                            hdc,
                            self.ui.small,
                            detail,
                            self.r(l + 14 + left_width, y, r - 14, y + 16),
                            DIM,
                            DT_SINGLELINE | DT_VCENTER | DT_RIGHT | DT_END_ELLIPSIS,
                        );
                    }
                }
            }
            for group in 1..3 {
                let row = g.body_top + g.settings_group_row(group) * g.settings_stride;
                shade(hdc,self.r(l+14,row,r-14,row+1),BORDER);
            }
        }
        if self.page == Page::Behavior {
            self.paint_lab_hub(hdc, g);
        }
        self.panel(hdc, l, g.report_top, r, g.bottom, SURFACE);
        let live = host
            .av_live
            .as_ref()
            .filter(|_| matches!(self.page, Page::Analysis | Page::Report));
        let assessment = if matches!(self.page, Page::Analysis | Page::Report) {
            self.file_evidence()
        } else {
            None
        };
        let header_height = self.report_header_height(g);
        let live_count = live.map(|a| a.count());
        let header_right = if self.page == Page::Settings {
            g.control(ENGINE_CHECK).map_or(r - 16, |b| b.0 - 9)
        } else if self.page == Page::Behavior {
            g.control(LAB_PROTOCOL_TEST).map_or(r - 16, |b| b.0 - 9)
        } else if live_count.is_some() && r - l >= 430 {
            r - 126
        } else {
            r - 16
        };
        let (header, header_color) = assessment.map_or((heading, TEXT), |level| {
            (level.headline(self.l), evidence_color(level))
        });
        if assessment.is_some() && header_color != TEXT {
            shade(
                hdc,
                self.r(
                    l + 1,
                    g.report_top + 10,
                    l + 4,
                    g.report_top + header_height - 9,
                ),
                header_color,
            );
        }
        draw(
            hdc,
            self.ui.bold,
            header,
            self.r(l + 16, g.report_top + 9, header_right, g.report_top + 33),
            header_color,
            DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
        );
        if let Some(live) = live.filter(|_| r - l >= 430) {
            let count = format!("{} {}/4", self.t("Статусы", "Statuses"), live.count());
            draw(
                hdc,
                self.ui.small,
                &count,
                self.r(r - 130, g.report_top + 9, r - 51, g.report_top + 33),
                DIM,
                DT_SINGLELINE | DT_VCENTER | DT_RIGHT | DT_END_ELLIPSIS,
            );
            for engine in 0..4 {
                let x = r - 46 + engine as i32 * 9;
                let active = live.phase == AvPhase::Checking(engine) && !live.received(engine);
                let color = if live.received(engine) {
                    TEXT
                } else if active {
                    if animation_allowed() {
                        let phase =
                            live.updated.elapsed().as_secs_f32() * std::f32::consts::TAU / 1.2;
                        blend(DIM, TEXT, (phase.sin() + 1.0) * 0.5)
                    } else {
                        DIM
                    }
                } else {
                    BORDER
                };
                shade(
                    hdc,
                    self.r(x, g.report_top + 18, x + 6, g.report_top + 24),
                    color,
                );
            }
        }
        if self.page == Page::Settings {
            self.paint_engine_cards(hdc, g);
        } else if self.page == Page::Behavior {
            self.paint_lab_cards(hdc, g);
        } else if header_height > 42 {
            // A human-readable independent AV status, not a safety claim.
            draw(
                hdc,
                self.ui.small,
                &self.av_top_status(),
                self.r(l + 16, g.report_top + 36, r - 16, g.report_top + 59),
                DIM,
                DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
            );
        }
        shade(
            hdc,
            self.r(
                l + 16,
                g.report_top + header_height - 5,
                r - 16,
                g.report_top + header_height - 4,
            ),
            BORDER,
        );
        // Actual current activity remains visible even if a report is scrolled.
        let lab_footer;
        let status = if self.page == Page::Behavior {
            lab_footer = host
                .lab_notice
                .map(|n| lab_notice_text(self.l, n).to_owned())
                .unwrap_or_else(|| {
                    match if host.lab_protocol_latest {
                        host.lab_protocol_state
                    } else {
                        LabCheckState::Unchecked
                    } {
                        LabCheckState::Checking => self
                            .t(
                                "Самотест модели выполняется; изолированная Windows недоступна.",
                                "Model self-test running; isolated Windows unavailable.",
                            )
                            .into(),
                        LabCheckState::Completed => self
                            .t(
                                "Самотест выполнен. Это не проверка VM; изолированная Windows недоступна.",
                                "Model self-test completed. Not a VM check; isolated Windows unavailable.",
                            )
                            .into(),
                        LabCheckState::Interrupted => self
                            .t(
                                "Самотест прерван; изолированная Windows недоступна.",
                                "Model self-test interrupted; isolated Windows unavailable.",
                            )
                            .into(),
                        LabCheckState::Unchecked => {
                            if host.lab_check == LabCheckState::Checking {
                                lab_block_reason(self.l, host.lab_check, host.lab_evidence)
                            } else {
                                host.desktop.label(self.l).to_owned()
                            }
                        }
                    }
                });
            lab_footer.as_str()
        } else if self.status.is_empty() {
            self.t(
                "FRACTURE не загружает файлы",
                "FRACTURE does not upload files",
            )
        } else {
            &self.status
        };
        draw(
            hdc,
            self.ui.small,
            status,
            self.r(l, h - 30, r, h - 3),
            DIM,
            DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
        );
    }
    fn scroll_state(&self) -> (i32, i32, i32) {
        let (total, first) = unsafe {
            (
                SendMessageW(self.ui.report, EM_GETLINECOUNT, 0, 0).max(1) as i32,
                SendMessageW(self.ui.report, EM_GETFIRSTVISIBLELINE, 0, 0).max(0) as i32,
            )
        };
        let viewport = self
            .ui
            .scroll_track
            .map(|r| (r.bottom - r.top).max(1))
            .unwrap_or(1);
        let visible = (viewport / self.s(20).max(1)).max(1);
        (total, first, visible)
    }
    fn thumb(&self, track: RECT) -> Option<RECT> {
        let (total, first, visible) = self.scroll_state();
        if total <= visible && first == 0 {
            return None;
        }
        let h = (track.bottom - track.top - self.s(8)).max(1);
        let n = (h as i64 * visible as i64 / total.max(1) as i64) as i32;
        let n = n.max(self.s(22)).min(h);
        let range = (total - visible).max(first).max(1);
        let step = (h - n) as i64 * first.min(range) as i64 / range as i64;
        let top = track.top + self.s(4) + step as i32;
        Some(RECT {
            left: track.left + self.s(4),
            top,
            right: track.right - self.s(3),
            bottom: top + n,
        })
    }
    fn paint_scrollbar(&self, dc: HDC) {
        let Some(track) = self.ui.scroll_track else {
            return;
        };
        shade(dc, track, REPORT_BG);
        let groove = RECT {
            left: track.left + self.s(3),
            right: track.right - self.s(2),
            top: track.top,
            bottom: track.bottom,
        };
        shade(dc, groove, CARD);
        if let Some(thumb) = self.thumb(track) {
            shade(
                dc,
                thumb,
                if self.ui.scroll_dragging {
                    rgb(112, 112, 112)
                } else {
                    rgb(74, 74, 74)
                },
            );
        }
    }
    fn refresh_scrollbar(&mut self) {
        let Some(track) = self.ui.scroll_track else {
            return;
        };
        let (total, first, _) = self.scroll_state();
        if self.ui.last_scroll != (total, first) {
            self.ui.last_scroll = (total, first);
            unsafe {
                InvalidateRect(self.ui.hwnd, &track, 0);
            }
        }
    }
    fn scroll_to_y(&mut self, y: i32) {
        let Some(track) = self.ui.scroll_track else {
            return;
        };
        let Some(thumb) = self.thumb(track) else {
            return;
        };
        let (total, first, visible) = self.scroll_state();
        let span = (track.bottom - track.top - self.s(8) - (thumb.bottom - thumb.top)).max(1);
        let new = ((y - track.top - self.s(4) - (thumb.bottom - thumb.top) / 2).clamp(0, span)
            as i64
            * (total - visible).max(1) as i64
            / span as i64) as i32;
        unsafe {
            SendMessageW(self.ui.report, EM_LINESCROLL, 0, (new - first) as isize);
            InvalidateRect(self.ui.hwnd, &track, 0);
        }
    }
    fn av_context(&self, g: &Host) -> String {
        format!(
            "{}: {}. {}",
            self.t("Инициирование антивирусной проверки", "Antivirus request"),
            g.av_origin.label(self.l),
            g.av_request.label(
                self.l,
                g.report
                    .as_ref()
                    .is_some_and(|r| analysis::known_sample_id(&r.sha256).is_some())
            )
        )
    }
    /// Only a requested scan may expose raw engine exit evidence.
    /// Static-only and canceled consent paths have no vendor result.
    fn raw_exit_context(l: Lang, g: &Host) -> String {
        if matches!(g.av_request, AvRequest::Finished | AvRequest::Interrupted) {
            locale::describe_raw_scanner_exits(l, g.av_exits)
        } else {
            String::new()
        }
    }
    fn report_contents(&self, g: &Host) -> String {
        if let Some(batch) = &g.batch {
            return batch.render(self.l);
        }
        let Some(r) = &g.report else {
            let heading = if g.work.is_some() {
                self.status.as_str()
            } else if g.path.is_some() {
                self.t(
                    "Файл выбран. Анализ доступен на главной странице.",
                    "File selected. Analysis is available on Home.",
                )
            } else {
                self.t(
                    "После проверки здесь появится аналитическая сводка.",
                    "An analysis summary will appear here after inspection.",
                )
            };
            let size = g
                .selection_size
                .map(|n| {
                    format!(
                        "{}: {n} {}\n",
                        self.t("Размер", "Size"),
                        self.t("байт", "bytes")
                    )
                })
                .unwrap_or_default();
            return format!("{heading}\n{size}\n{}", self.t(
                "Статический анализ не предусматривает исполнения файла.\nАнтивирусная проверка выполняется отдельно по запросу либо после анализа при включённой настройке.",
                "Static inspection does not execute the file.\nAntivirus scans are separate, requested manually or after inspection when enabled."
            ));
        };
        let mut preview = String::new();
        if let Some(live) = &g.av_live {
            let d = live.pending_label(0, self.l, self.t("статус получен", "status received"));
            let c = live.pending_label(1, self.l, self.t("статус получен", "status received"));
            let e = live.pending_label(2, self.l, self.t("статус получен", "status received"));
            let w = live.pending_label(3, self.l, self.t("статус получен", "status received"));
            preview = format!("{} · {}: {}/4\n{}\nMicrosoft Defender: {d}\nClamAV: {c}\nESET: {e}\nDr.Web: {w}\n{}\n\n",
                self.t("ПРЕДВАРИТЕЛЬНЫЕ РЕЗУЛЬТАТЫ", "PROVISIONAL RESULTS"),
                self.t("Получено статусов", "Engine statuses received"), live.count(),
                live.label(self.l),
                self.t("Отчёт предварительный. Результаты незавершённых проверок отсутствуют. Экспорт доступен после завершения.",
                       "The report below is provisional. Unfinished engines have no result yet. Export is available after completion."));
        }
        let rendered = if self.page == Page::Report && self.show_details {
            locale::render(
                self.l,
                r,
                g.reputation.as_ref(),
                g.defender,
                g.clam,
                g.eset,
                g.drweb,
            )
        } else {
            locale::render_overview(
                self.l,
                r,
                g.reputation.as_ref(),
                g.defender,
                g.clam,
                g.eset,
                g.drweb,
            )
        };
        let context = format!(
            "{}\n{}\n{}",
            self.av_context(g),
            g.vt_request.context(self.l),
            Self::raw_exit_context(self.l, g)
        );
        if g.av_live.is_some()
            || g.av_request == AvRequest::Interrupted
            || matches!(
                g.vt_request,
                VtRequest::Requested | VtRequest::Interrupted | VtRequest::Failed(_)
            )
        {
            format!("{context}\n\n{preview}{rendered}")
        } else if matches!(
            g.av_request,
            AvRequest::SkippedKnown | AvRequest::SkippedConsent
        ) {
            // Keep the skip reason visible without implying any engine ran.
            format!("{context}\n\n{rendered}")
        } else {
            format!("{rendered}\n{context}\n")
        }
    }
    fn style_report(&self) {
        // Styling is additive to the read-only report. Section names are
        // generated by us; no markup or commands are interpreted from a sample.
        let hw = self.ui.report;
        unsafe {
            SendMessageW(hw, EM_SETREADONLY, 0, 0);
        }
        let sections = [
            self.t("ЦЕНТР ОБНОВЛЕНИЙ · GITHUB", "UPDATE CENTER · GITHUB"),
            "FRACTURE DESKTOP · LINUX PREVIEW",
            self.t("MINI OS · ВСТРОЕННОЕ ДЕМО", "MINI OS · BUILT-IN DEMO"),
            self.t("WINDOWS · ЛАБОРАТОРИЯ (НЕДОСТУПНА)", "WINDOWS · LAB (UNAVAILABLE)"),
            self.t("ПЛАН И ГОТОВНОСТЬ WINDOWS", "WINDOWS PLAN AND READINESS"),
            self.t("ФАЙЛ И ПЕРЕДАЧА", "FILE AND INGRESS"),
            self.t("ЖУРНАЛ ГОСТЯ", "GUEST LOG"),
            self.t(
                "САМОТЕСТ ПРОТОКОЛА (НЕ VM)",
                "PROTOCOL SELF-TEST (NOT A VM)",
            ),
            self.t("ОТЧЁТ ГОСТЯ", "GUEST REPORT"),
            self.t(
                "ДИАГНОСТИКА ХОСТА (НЕ ЖУРНАЛ ГОСТЯ)",
                "HOST DIAGNOSTICS (NOT GUEST LOG)",
            ),
            self.t("ПАКЕТНЫЙ СТАТИЧЕСКИЙ АНАЛИЗ", "STATIC BATCH INSPECTION"),
            self.t("ОБЪЁМ ПРОВЕРКИ", "INSPECTION COVERAGE"),
            self.t("ИМПОРТ ФУНКЦИЙ PE", "PE FUNCTION IMPORTS"),
            self.t("ЛОКАЛЬНЫЕ ЗАГОЛОВКИ ZIP", "ZIP LOCAL HEADERS"),
            self.t("ОЦЕНКА", "ASSESSMENT"),
            self.t("РЕКОМЕНДАЦИИ", "RECOMMENDATIONS"),
            self.t("СТАТИЧЕСКИЕ НАБЛЮДЕНИЯ", "STATIC OBSERVATIONS"),
            self.t("РЕЗУЛЬТАТЫ АНТИВИРУСНОЙ ПРОВЕРКИ", "ANTIVIRUS RESULTS"),
            self.t("КОДЫ ЗАВЕРШЕНИЯ CLI", "RAW SCANNER EXIT CODES"),
            self.t("СВЕДЕНИЯ О ФАЙЛЕ", "FILE DETAILS"),
            self.t("ОГРАНИЧЕНИЯ АНАЛИЗА", "ANALYSIS LIMITATIONS"),
            self.t("ТАБЛИЦА СЕКЦИЙ PE", "PE SECTION TABLE"),
            self.t("КАТАЛОГ ZIP", "ZIP INVENTORY"),
            self.t("ПРЕДВАРИТЕЛЬНЫЕ РЕЗУЛЬТАТЫ", "PROVISIONAL RESULTS"),
            self.t("КЛАВИАТУРА", "KEYBOARD"),
            self.t("ЛОКАЛЬНЫЙ РЕЖИМ", "LOCAL MODE"),
            self.t("ОТЧЁТЫ", "REPORTS"),
            self.t("ДОСТУПНОСТЬ CLI", "CLI AVAILABILITY"),
            self.t("ПОСЛЕДНИЕ ПРОВЕРКИ", "RECENT INSPECTIONS"),
            self.t("ПАРАМЕТРЫ", "PREFERENCES"),
            "FRACTURE LAB",
        ];
        for section in sections {
            rich_format(hw, section, TEXT, 245);
        }
        rich_format(
            hw,
            self.t("ОТЧЁТ ОБ АНАЛИЗЕ ФАЙЛА", "FILE ANALYSIS REPORT"),
            TEXT,
            280,
        );
        for label in [
            "Microsoft Defender:",
            "ClamAV:",
            "ESET:",
            "Dr.Web:",
            "VirusTotal:",
        ] {
            rich_emphasize(hw, label, TEXT);
        }
        if matches!(self.page, Page::Analysis | Page::Report) {
            if let Some(level) = self.file_evidence() {
                rich_format(hw, level.headline(self.l), evidence_color(level), 250);
            }
            let h = &self.host;
            if h.report
                .as_ref()
                .is_some_and(|r| analysis::known_sample_id(&r.sha256).is_some())
            {
                rich_emphasize(
                    hw,
                    self.t(
                        "ТОЧНОЕ СОВПАДЕНИЕ С ИЗВЕСТНЫМ ВРЕДОНОСНЫМ ОБРАЗЦОМ",
                        "EXACT MATCH TO A KNOWN MALICIOUS SAMPLE",
                    ),
                    ALERT,
                );
            }
            if matches!(
                h.defender,
                Defender::AlertOrFailure | Defender::CleanupFailed | Defender::TrustUnconfirmed
            ) {
                rich_emphasize(hw, "Microsoft Defender:", CAUTION);
            }
            if matches!(
                h.clam,
                Clam::Detected | Clam::CleanupFailed | Clam::TrustUnconfirmed
            ) {
                rich_emphasize(hw, "ClamAV:", CAUTION);
            }
            if matches!(h.eset, Eset::Detected) {
                rich_emphasize(hw, "ESET:", ALERT);
            } else if matches!(
                h.eset,
                Eset::CleanupFailed | Eset::Incomplete | Eset::TrustUnconfirmed
            ) {
                rich_emphasize(hw, "ESET:", CAUTION);
            }
            if matches!(h.drweb, DrWeb::Detected) {
                rich_emphasize(hw, "Dr.Web:", ALERT);
            } else if matches!(
                h.drweb,
                DrWeb::CleanupFailed | DrWeb::Incomplete | DrWeb::TrustUnconfirmed
            ) {
                rich_emphasize(hw, "Dr.Web:", CAUTION);
            }
        }
        unsafe {
            SendMessageW(hw, EM_SETSEL, 0, 0);
            SendMessageW(hw, EM_SETREADONLY, 1, 0);
        }
    }
    fn settings_contents(&self, g: &Host) -> String {
        let mut text = locale::describe_database(self.l);
        text.push_str(&format!(
            "\n{}\n",
            self.t("ДОСТУПНОСТЬ CLI", "CLI AVAILABILITY")
        ));
        for (index, name) in ENGINE_NAMES.iter().enumerate() {
            let separator = if index == 1 || index == 3 {
                "\n"
            } else {
                "  ·  "
            };
            text.push_str(&format!(
                "{name}: {}{separator}",
                g.readiness.label(self.l, index)
            ));
        }
        text.push_str(self.t(
            "\nСтатусы относятся к последнему поиску в этом сеансе. Ищутся файлы-кандидаты CLI по известным путям, без запуска движков. Наличие пути не подтверждает доверие к издателю, совместимость, активную защиту, лицензию, актуальность баз или работоспособность. Это не результат анализа файла. «Не найден / недоступен» не означает, что антивирус не установлен.\n",
            "\nStatuses refer to the most recent discovery in this session. CLI candidate files are sought in known locations, without starting engines. Finding a path does not confirm publisher trust, compatibility, active protection, licensing, current definitions, or operation. This is not a file scan result. “Not found / inaccessible” does not mean the product is not installed.\n",
        ));
        text.push_str(&format!(
            "\n{}\n",
            self.t("ПОСЛЕДНИЕ ПРОВЕРКИ", "RECENT INSPECTIONS")
        ));
        if g.recent.entries.is_empty() {
            text.push_str(self.t(
                "В этом сеансе пока нет завершённых статических анализов.\n",
                "No completed static inspections in this session.\n",
            ));
        }
        for entry in &g.recent.entries {
            text.push_str(&format!(
                "• {}  ·  {} {}  ·  SHA-256 {}…\n",
                entry.name,
                entry.bytes,
                self.t("байт", "bytes"),
                entry.sha256.chars().take(12).collect::<String>()
            ));
        }
        text.push_str(self.t(
            "До пяти файлов; только статический анализ, без оценки безопасности. Журнал не сохраняется на диск и очищается при закрытии приложения.\n",
            "Up to five files; static inspections only, not safety verdicts. The list is not saved to disk and clears on app close.\n",
        ));
        text.push_str(&format!(
            "\n{}\n{} · {}\n{} · {}\n{} · {}\n\n",
            self.t("ПАРАМЕТРЫ", "PREFERENCES"),
            self.t("Язык", "Language"),
            self.t("Русский", "English"),
            self.t("Технические детали в отчёте", "Technical report details"),
            if self.show_details {
                self.t("показаны", "shown")
            } else {
                self.t("скрыты", "hidden")
            },
            self.t(
                "Автоматическая антивирусная проверка",
                "Automatic antivirus checks"
            ),
            if self.auto_av {
                self.t("включена", "enabled")
            } else {
                self.t("отключена", "disabled")
            },
        ));
        text.push_str(self.t(
            "Автопроверка по умолчанию отключена. При согласии она выполняется после каждого инициированного пользователем анализа файла; известные вредоносные SHA-256 пропускаются. Фоновой проверки компьютера нет. Для настройки сохраняется явное локальное согласие.\n\nПоказ технических деталей действует в этом сеансе. TXT всегда сохраняет полный отчёт. Импорт VT принимает существующий JSON с совпадающим SHA-256. Необязательный запрос VT — однократный личный некоммерческий HTTPS-запрос истории по SHA-256; ключ вводится скрыто и не сохраняется.\n\nКЛАВИАТУРА\nCtrl+1 — главная. Ctrl+2 — отчёт. Ctrl+3 — настройки. Ctrl+4 — мини-система. Ctrl+O — файл; Ctrl+Enter — анализ; Ctrl+S — полный TXT. Tab / Shift+Tab — фокус; Пробел — кнопка. Ctrl+A / Ctrl+C — выделение и копирование.\n\nЛОКАЛЬНЫЙ РЕЖИМ\nFRACTURE не отправляет проверяемые файлы в облако. Defender, ClamAV, ESET и Dr.Web — отдельные программы, если установлены. FRACTURE не управляет их облачной политикой.\n\nМИНИ-СИСТЕМА\n",
            "Automatic scans are off by default. When enabled by consent, they run after each user-initiated file inspection; known malicious SHA-256 matches are skipped. No background or host-wide scan. Explicit local consent is stored.\n\nThe technical-details switch applies to this session. TXT export always includes the full report. VT import reads existing JSON with a matching SHA-256. Optional VT lookup is a one-shot personal non-commercial HTTPS historical query by SHA-256; the key is entered masked and not saved.\n\nKEYBOARD\nCtrl+1 — Home; Ctrl+2 — Report; Ctrl+3 — Settings; Ctrl+4 — Mini-system. Ctrl+O — file; Ctrl+Enter — inspect; Ctrl+S — full TXT. Tab / Shift+Tab — focus; Space — button. Ctrl+A / Ctrl+C — select and copy.\n\nLOCAL MODE\nFRACTURE does not upload inspected files. Defender, ClamAV, ESET and Dr.Web are separate installed tools. FRACTURE does not control their cloud policies.\n\nMINI-SYSTEM\n"
        ));
        text.push_str(&odium_fileguard::ui_labels::mini_system_guidance(self.l,odium_fileguard::ui_labels::GuestUiFeatures::this_build()));

        text
    }
    fn update_text(&self, component:odium_fileguard::updates::Component)->String{
        use odium_fileguard::updates::Component;
        let i=usize::from(component==Component::Desktop);
        let head=self.t("ЦЕНТР ОБНОВЛЕНИЙ · GITHUB","UPDATE CENTER · GITHUB");
        let body=match &self.host.updates[i]{
           Some((ins,Ok(cat)))=>cat.describe(component,*ins,self.l),
           Some((_,Err(e)))=>e.describe(self.l),
           None if i==0=>self.t("Кнопка «Обновления» проверяет выпуски FRACTURE. Проверка публичных метаданных при запуске и каждый час; отключается в настройках. Загрузка только по команде.","The Updates button checks FRACTURE releases. Public metadata checks on open and hourly; disable in Settings. Downloads require explicit action.").into(),
           None=>self.t("FRACTURE Desktop — отдельный необязательный пакет. Кнопка «Пакет ОС» проверяет доступность в GitHub. Встроенная Mini OS остаётся демо.","FRACTURE Desktop is an optional separate package. The OS package button checks GitHub availability. Built-in Mini OS remains a demo.").into()
        }; format!("{head}\n{body}\n\n")
    }
    fn refresh_report(&mut self, preserve_scroll: bool) {
        if self.debian_center(){return}
        let g = &self.host;
        let text = match self.page {
            Page::Analysis | Page::Report => self.report_contents(g),
            Page::Behavior => lab_workspace_contents(
                self.l,
                &g.desktop,
                g.lab_check,
                g.lab_evidence,
                g.lab_protocol_state,
                g.lab_protocol.as_ref(),
            ) + "\n\n" + &self.update_text(odium_fileguard::updates::Component::Desktop),
            Page::Settings => {
                let mut t=self.update_text(odium_fileguard::updates::Component::App);
                if let Some((version,path))=&g.staged_update {
                    t+=&format!("\nZIP {version}: {}\n{}\n",path.display(),self.t("Только данные; установка не выполнена. Ctrl+A/C — копирование пути. Для ручного перехода закройте программу, сделайте отдельную копию архива, уберите .stage только с копии и сверьте опубликованный SHA-256. Извлекайте в новую папку, не поверх текущего EXE или Systems. Либо используйте официальный Setup по ссылке релиза, после проверки. Не запускайте неподтверждённые файлы.","Data only; not installed. Ctrl+A/C copies the path. For manual migration, close FRACTURE, make a separate archive copy, remove .stage from the copy and check the published SHA-256. Extract only to a new directory, not over the running EXE or Systems. Alternatively choose the verified official Setup from the release link. Do not execute unverified files."));
                }
                if let Some(failure)=&g.previous_update_failure{
                  t+=&format!("\n{}\n{}\n",self.t("Предыдущая неудачная попытка установки","Previous failed installation attempt"),analysis::sanitize_display(failure,3000));
                }
                t+="\nhttps://github.com/odium-coder/FRACTURE/releases\n";
                t+=&format!("\n{}\n",if g.auto_update{self.t("Автопроверка включена: при запуске и каждый час, пока открыта программа; только публичные метаданные GitHub.","Automatic check enabled: on open and hourly while open; public GitHub metadata only.")}else{self.t("Ежечасная автопроверка выключена.","Hourly check disabled.")});
                t+&self.settings_contents(g)
            },
        };
        if text == self.ui.report_text {
            return;
        }
        let first = if preserve_scroll {
            unsafe { SendMessageW(self.ui.report, EM_GETFIRSTVISIBLELINE, 0, 0).max(0) as i32 }
        } else {
            0
        };
        unsafe {
            SendMessageW(self.ui.report, WM_SETREDRAW, 0, 0);
        }
        wtext(self.ui.report, &text);
        set_report_theme(self.ui.report);
        self.style_report();
        unsafe {
            if preserve_scroll {
                let now = SendMessageW(self.ui.report, EM_GETFIRSTVISIBLELINE, 0, 0).max(0) as i32;
                SendMessageW(self.ui.report, EM_LINESCROLL, 0, (first - now) as isize);
            }
            SendMessageW(self.ui.report, WM_SETREDRAW, 1, 0);
            InvalidateRect(self.ui.report, null(), 0);
        }
        self.ui.report_text = text;
    }
    fn invalidate_live(&self) {
        let g = self.geometry();
        let footer = self.r(g.left, g.h - 30, g.right, g.h);
        unsafe {
            InvalidateRect(self.ui.hwnd, &footer, 0);
        }
        if matches!(self.page, Page::Analysis | Page::Report) {
            let header = self.r(
                g.left,
                g.report_top,
                g.right,
                g.report_top + self.report_header_height(g),
            );
            unsafe {
                InvalidateRect(self.ui.hwnd, &header, 0);
            }
        }
    }
    fn refresh(&mut self) {
        let previous_focus=unsafe{GetFocus()};
        let keep_action_focus=self.debian_center()&&self.button(DEBIAN_ACTION)==Some(previous_focus);
        self.sync_paint();
        self.refresh_report(false);
        let g = &self.host;
        for (id, b) in &self.ui.buttons {
            let active = if g.managed_busy||g.update_restarting||crate::managed_update_win::health_pending(){false}
            else if *id==UPDATE_SIDEBAR||*id==UPDATE_APP {g.update_job.is_none()}
            else if *id==UPDATE_AUTO {g.update_job.is_none()}
            else if *id==DEBIAN_ACTION {
                self.debian_center()
                  && if matches!(g.debian,DebianScreen::Probe|DebianScreen::CheckingComponents|DebianScreen::Download(_)|DebianScreen::Verify){g.debian_cancel.as_ref().is_some_and(|c|!c.load(Ordering::Acquire))}else{g.work.is_none()&&!self.mini_update_blocked()}
            } else if *id==MINI_TOOLS {
                self.mini_tools_visible()&&!self.mini_chooser()
            } else if *id==WINDOWS_ADVANCED {
                self.windows_advanced_access().can_open()
            } else if *id==WINDOWS_PREPARE {
                self.mini_chooser()&&self.windows_advanced_access().can_open()
            } else if matches!(*id,MINI_DEBIAN|MINI_DIAGNOSTICS) {
                self.mini_chooser()
            } else if guest_control(*id) {
                false // No external ingress or isolated Windows report channel exists.
            } else if matches!(*id, N_ANALYSIS | N_BEHAVIOR | N_REPORT | N_SETTINGS) {
                true
            } else if g.work.is_some() {
                *id == RESET
                    && g.batch
                        .as_ref()
                        .is_some_and(|b| b.running && !b.stop_requested)
            } else {
                match *id {
                    PICK | BATCH_PICK | LANGUAGE | LAB_CHECK | LAB_START | LAB_PROTOCOL_TEST | UPDATE_APP | UPDATE_DESKTOP | AUTO_AV
                    | ENGINE_CHECK | DESKTOP_CHECK => true,
                    DESKTOP_OPEN => g.desktop.can_open() && odium_fileguard::desktop::RUNTIME.is_some() && !desktop_win::is_open(),
                    DETAILS => g.batch.is_none(),
                    SAVE => g.report.is_some() || g.batch.as_ref().is_some_and(|b| !b.running),
                    CLEAR_RECENT => !g.recent.entries.is_empty(),
                    SCAN => g.path.is_some(),
                    RESET => g.path.is_some() || g.batch.is_some(),
                    _ => g.report.is_some(),
                }
            };
            let synced=native_button_state::sync(*b,self.caption(*id),active);
            // Do not let a stale native name authorize a different action.
            // Backend command gates remain independent; button is disabled if
            // the real Win32 name could not be confirmed.
            if !synced.name_verified{unsafe{EnableWindow(*b,0);}}
            unsafe{InvalidateRect(*b,null(),0);}
        }
        self.layout();
        if keep_action_focus{
            if let Some(b)=self.button(DEBIAN_ACTION){
                if unsafe{IsWindowEnabled(b)!=0&&IsWindowVisible(b)!=0}&&unsafe{GetForegroundWindow()}==self.ui.hwnd{
                    unsafe{if GetFocus()!=b{SetFocus(b);}}
                }
            }
        }
    }
    fn update_check(&mut self){
        if self.host.update_job.is_some(){return}
        self.host.update_schedule.checked(self.host.update_clock.elapsed().as_secs());
        let(tx,rx)=mpsc::channel();
        self.host.update_job=Some(rx);self.host.update_downloading=false;self.host.stage_failed=false;
        let spawn=std::thread::Builder::new().name("fracture-release-check".into()).spawn(move||{
            use odium_fileguard::updates::Component::App;
            let _=tx.send(UpdateEvent::Checked(crate::update_win::installed(App),crate::update_win::fetch(App),crate::managed_update_win::eligible()));
        });
        if spawn.is_err(){self.host.update_job=None;self.host.updates[0]=Some((odium_fileguard::updates::Installed::Version(odium_fileguard::updates::APP_VERSION),Err(odium_fileguard::updates::Error::Local)))}
        self.refresh();
    }
    fn update_stage(&mut self){
        if self.host.update_job.is_some()||self.host.update_restarting||crate::managed_update_win::health_pending(){return}
        if self.host.recovery_pending {
            if crate::managed_update_win::cleanup_pending(){self.host.cleanup_attempts=0;self.host.cleanup_retry=Instant::now()-std::time::Duration::from_secs(2);return}
            if self.host.work.is_some()||desktop_win::is_open()||guest_demo::is_open(){msg(self.ui.hwnd,"FRACTURE",self.t("Сначала завершите работу с файлами и гостем.","Finish file tasks and guest sessions first."),MB_OK|MB_ICONWARNING);return}
            if msg(self.ui.hwnd,"FRACTURE",self.t("Восстановить незавершённое обновление? Программа закроется; сохраняются подписанные и ранее проверенные файлы. Неизвестные файлы не удаляются.","Recover the unfinished update? The app will close; authenticated files are preserved. Unknown files are never deleted."),MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2)==IDYES {
                self.start_managed(None);
            }
            return
        }
        if let Some(a)=self.pending_signed().cloned(){
            if self.host.work.is_some()||desktop_win::is_open()||guest_demo::is_open(){msg(self.ui.hwnd,"FRACTURE",self.t("Сначала завершите работу с файлами и гостем.","Finish file tasks and guest sessions first."),MB_OK|MB_ICONWARNING);return}
            let prompt=format!("{} v{}?\n\n{}",self.t("Установить обновление","Install update"),a.version(),self.t("После проверки цифровой подписи и точного файла FRACTURE закроется и запустит новую версию. Старый проверенный EXE сохраняется до подтверждения работы новой версии; затем удаляется. При сбое выполняется откат. Отчёты, настройки и Systems не затрагиваются.","After verifying the digital signature and exact file, FRACTURE closes and restarts into the new version. The verified old EXE is kept until the new version proves healthy, then removed. Failure rolls back. Reports, settings and Systems are untouched."));
            if msg(self.ui.hwnd,"FRACTURE",&prompt,MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2)==IDYES{self.start_managed(Some(a))}
            return
        }
        if self.signed_candidate().is_some(){
            msg(self.ui.hwnd,"FRACTURE",self.t("Автоустановка требует управляемой установки FRACTURE и проверенного нативного механизма. Эта сборка не запускает неподтверждённое обновление.","Automatic installation requires a managed FRACTURE installation and a verified native transaction. This build never launches an unverified update."),MB_OK|MB_ICONINFORMATION);return
        }
        let Some(p)=self.pending_portable().cloned()else{self.update_check();return};
        let prompt=format!("{}\n\n{} · {} {}\n\n{}",
            self.t("Загрузить архив новой версии из официального репозитория?","Download the new version archive from the official repository?"),
            p.name(),p.size(),self.t("байт","bytes"),
            self.t("Будут проверены размер и SHA-256 GitHub. Это не подпись издателя. Архив сохраняется как данные; установка, распаковка и запуск не выполняются.","Size and GitHub SHA-256 will be checked. This is not a publisher signature. The archive is staged as data; no installation, extraction or execution."));
        if msg(self.ui.hwnd,"FRACTURE",&prompt,MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2)!=IDYES{return}
        let(tx,rx)=mpsc::channel();
        self.host.update_job=Some(rx);self.host.update_downloading=true;self.host.stage_failed=false;
        let spawn=std::thread::Builder::new().name("fracture-release-stage".into()).spawn(move||{
            let result=crate::update_win::stage(&p);let _=tx.send(UpdateEvent::Staged(p.version(),result));
        });
        if spawn.is_err(){self.host.update_job=None;self.host.update_downloading=false;self.host.stage_failed=true}
        self.refresh();
    }
    fn start_managed(&mut self,a:Option<odium_fileguard::updates::SignedAssets>){
        let(tx,rx)=mpsc::channel();self.host.update_job=Some(rx);self.host.update_downloading=true;self.host.managed_busy=true;self.host.stage_failed=false;
        let spawn=std::thread::Builder::new().name("fracture-signed-update".into()).spawn(move||{
            let r=if let Some(a)=a{crate::managed_update_win::prepare_and_start(&a)}else{crate::managed_update_win::recover_start()};
            let _=tx.send(UpdateEvent::Prepared(r.map_err(|e|e.to_string())));
        });
        if spawn.is_err(){self.host.update_job=None;self.host.update_downloading=false;self.host.managed_busy=false;self.host.stage_failed=true}
        self.refresh();
    }
    fn update_preference(&mut self,enabled:bool){
        let saved=platform::save_update_preference(enabled);
        self.host.auto_update=enabled&&saved.is_ok();
        if self.host.auto_update{self.host.update_schedule.enabled_now(self.host.update_clock.elapsed().as_secs());}
        if saved.is_err(){msg(self.ui.hwnd,"FRACTURE",self.t("Не удалось сохранить выбор. Автопроверка отключена в этом сеансе; предыдущая запись могла сохраниться.","Could not save preference. Auto check is disabled for this session; the prior record may remain."),MB_OK|MB_ICONWARNING);}
        self.refresh();
    }
    fn tick_updates(&mut self){
        // No high-frequency hashing: only retry verified cleanup of observed
        // stage end-state every two seconds. This is gated native-only.
        if self.host.cleanup_retry.elapsed()>=std::time::Duration::from_secs(2) {
            self.host.cleanup_retry=Instant::now();
            if crate::managed_update_win::cleanup_pending()&&self.host.update_job.is_none()&&self.host.cleanup_attempts<10 {
                self.host.cleanup_attempts+=1;
                let(tx,rx)=mpsc::channel();
                if std::thread::Builder::new().name("fracture-update-cleanup".into()).spawn(move||{
                    let ok=crate::managed_update_win::cleanup_finished().is_ok();
                    let eligible=ok&&crate::managed_update_win::eligible();
                    let _=tx.send(UpdateEvent::CleanupDone(ok,eligible));
                }).is_ok(){self.host.update_job=Some(rx);}
            }
            let prev=self.host.recovery_pending;self.host.recovery_pending=crate::managed_update_win::recovery_pending();
            if prev!=self.host.recovery_pending{self.refresh();}
        }
        if crate::managed_update_win::health_pending(){return}
        // No white startup dialog and no auto-download. One public metadata
        // check on open, then every hour while this process is actually open.
        // Re-read exact explicit preference before starting an automatic
        // request. A missing preference is the documented default ON.
        let now=self.host.update_clock.elapsed().as_secs();
        if self.host.update_schedule.due(now,self.host.auto_update,self.host.update_job.is_some()||self.host.managed_busy||self.host.update_restarting) {
            if odium_fileguard::updates::hourly_enabled(platform::read_update_preference()){
                self.update_check();
            }else{self.host.auto_update=false;self.refresh();}
        }
        let Some(r)=self.host.update_job.as_ref().map(|rx|rx.try_recv())else{return};
        let event=match r{Ok(e)=>Some(e),Err(mpsc::TryRecvError::Empty)=>return,Err(mpsc::TryRecvError::Disconnected)=>None};
        self.host.update_job=None;
        let was_download=self.host.update_downloading;self.host.update_downloading=false;
        match event{
            Some(UpdateEvent::Checked(local,result,eligible))=>{self.host.updates[0]=Some((local,result));self.host.managed_eligible=eligible;}
            Some(UpdateEvent::CleanupDone(ok,eligible))=>{
                if ok{self.host.recovery_pending=crate::managed_update_win::recovery_pending();self.host.managed_eligible=eligible;self.host.cleanup_attempts=0;}
            }
            Some(UpdateEvent::Prepared(Ok(())))=>{
                self.host.managed_busy=false;self.host.update_restarting=true;
                unsafe{PostMessageW(self.ui.hwnd,WM_CLOSE,0,0);}
                self.refresh();return
            }
            Some(UpdateEvent::Prepared(Err(e)))=>{
                self.host.managed_busy=false;self.host.stage_failed=true;self.host.recovery_pending=crate::managed_update_win::recovery_pending();
                msg(self.ui.hwnd,"FRACTURE",&format!("{}\n\n{}",self.t("Обновление не началось. Текущая версия сохранена.","Update not started. The current app is preserved."),analysis::sanitize_display(&e,240)),MB_OK|MB_ICONWARNING);
            }
            Some(UpdateEvent::Staged(v,Ok(path)))=>{
                self.host.staged_update=Some((v,path.clone()));self.host.stage_failed=false;
                msg(self.ui.hwnd,"FRACTURE",&format!("{}\n\n{}\n\n{}",self.t("ZIP сохранён и проверен по SHA-256 GitHub.","ZIP staged and checked against GitHub SHA-256."),path.display(),self.t("Подпись издателя не подтверждена. Обновление не установлено; текущая программа и данные не изменены. Путь можно скопировать из Настроек. Для ручного перехода используй официальный релиз GitHub и проверь его контрольную сумму.","Publisher signature is not verified. No update was installed; the current app and data are unchanged. Copy the path from Settings. For a manual migration, use the official GitHub release and verify its checksum.")),MB_OK|MB_ICONINFORMATION);
            }
            Some(UpdateEvent::Staged(_,Err(e)))=>{
                self.host.stage_failed=true;msg(self.ui.hwnd,"FRACTURE",&e.describe(self.l),MB_OK|MB_ICONWARNING);
            }
            None=>if was_download{self.host.stage_failed=true;self.host.managed_busy=false;}else{self.host.updates[0]=Some((odium_fileguard::updates::Installed::Version(odium_fileguard::updates::APP_VERSION),Err(odium_fileguard::updates::Error::Local)))},
        }
        self.refresh();
    }
    fn run_work<F: FnOnce(&mpsc::Sender<Work>) -> Work + Send + 'static>(
        &mut self,
        info: &str,
        f: F,
    ) {
        let h = &mut self.host;
        let (tx, rx) = mpsc::channel();
        h.work = Some(rx);
        match std::thread::Builder::new()
            .name("fileguard-worker".into())
            .spawn(move || {
                let result = f(&tx);
                let _ = tx.send(result);
            }) {
            Ok(_) => self.status = info.into(),
            Err(_) => {
                h.work = None;
                if h.av_request == AvRequest::Requested {
                    h.av_request = AvRequest::Interrupted;
                }
                h.av_live = None;
                if let Some(batch) = h.batch.as_mut().filter(|b| b.running) {
                    batch.finish(false);
                }
                if h.vt_request == VtRequest::Requested {
                    h.vt_request = VtRequest::Interrupted;
                }
                if h.readiness == EngineReadiness::Checking {
                    h.readiness = EngineReadiness::Interrupted;
                }
                if h.lab_check == LabCheckState::Checking {
                    h.lab_check = LabCheckState::Interrupted;
                }
                if h.lab_protocol_state == LabCheckState::Checking {
                    h.lab_protocol_state = LabCheckState::Interrupted;
                }
                if h.desktop == DesktopCheckState::Checking {
                    h.desktop = DesktopCheckState::Interrupted;
                }
                self.status = self
                    .t("Не удалось начать проверку.", "Could not start the task.")
                    .into();
            }
        }
        self.refresh();
    }
    fn select_path(&mut self, p: PathBuf) {
        let g = &mut self.host;
        if g.work.is_some() {
            return;
        }
        let l = self.l;
        let hwnd = self.ui.hwnd;
        let size = match analysis::open_input(&p).and_then(|f| f.metadata()) {
            Ok(md) => md.len(),
            Err(e) => {
                msg(
                    hwnd,
                    "FRACTURE",
                    &format!(
                        "{}\n\n{}",
                        l.t(
                            "Файл отклонён. Предыдущий выбор (если был) сохранён. Выбери обычный локальный файл до 256 МиБ.",
                            "File rejected. Any previous selection has been kept. Select a regular local file up to 256 MiB."
                        ),
                        analysis::sanitize_display(&e.to_string(), 220)
                    ),
                    MB_OK | MB_ICONWARNING,
                );
                return;
            }
        };
        g.batch = None;
        g.path = Some(p);
        g.selection_size = Some(size);
        g.report = None;
        g.reputation = None;
        g.vt_request = VtRequest::NotRequested;
        g.defender = Defender::NotRun;
        g.clam = Clam::NotRun;
        g.eset = Eset::NotRun;
        g.drweb = DrWeb::NotRun;
        g.av_exits = [None; 4];
        g.av_origin = AvOrigin::None;
        g.av_request = AvRequest::NotRequested;
        self.status = l
            .t(
                "Файл выбран · содержимое ещё не сканировалось",
                "File selected · contents not scanned yet",
            )
            .into();
        if self.page != Page::Analysis {
            self.navigate(Page::Analysis);
        } else {
            self.refresh();
        }
    }
    fn dropped(&mut self, handle: HDROP) {
        if self.page == Page::Behavior {
            // Never enumerate/open/inspect paths dropped into a blocked guest.
            unsafe {
                DragFinish(handle);
            }
            self.host.lab_notice = Some(LabNotice::TransferBlocked);
            self.paint_now();
            return;
        }
        if self.host.work.is_some() {
            unsafe {
                DragFinish(handle);
            }
            return;
        }
        let count = unsafe { DragQueryFileW(handle, u32::MAX, null_mut(), 0) };
        let path = if count == 1 {
            let size = unsafe { DragQueryFileW(handle, 0, null_mut(), 0) };
            if size > 0 && size <= 32767 {
                let mut w = vec![0u16; size as usize + 1];
                let got = unsafe { DragQueryFileW(handle, 0, w.as_mut_ptr(), w.len() as u32) };
                (got == size).then(|| PathBuf::from(platform::from_wide(&w)))
            } else {
                None
            }
        } else {
            None
        };
        unsafe {
            DragFinish(handle);
        }
        if let Some(p) = path {
            self.select_path(p);
        } else {
            self.status = self
                .t(
                    "Допускается выбор одного обычного файла.",
                    "Select exactly one regular file.",
                )
                .into();
            self.paint_now();
        }
    }
    fn navigate(&mut self, next: Page) {
        if self.page == next {
            if next==Page::Behavior&&!self.mini_chooser(){self.mini_view=MiniView::Choose;self.refresh();}
            return;
        }
        self.motion = NavMotion::begin(self.page, next);
        self.page = next;
        if next == Page::Behavior {
            // The inert selector is the default. Debian is never hashed merely
            // by entering this tab.
            self.mini_view = MiniView::Choose;
            self.host.lab_notice = None;
        }
        if self.motion.animated {
            unsafe {
                if SetTimer(self.ui.hwnd, 3, 16, None) == 0 {
                    self.motion.animated = false;
                }
            }
        }
        self.refresh();
        self.maybe_debian_probe();
    }
    fn maybe_debian_probe(&mut self) {
        if mini::should_probe(self.page==Page::Behavior,self.mini_view,
            self.host.debian==DebianScreen::Initial,self.host.work.is_some(),self.mini_update_blocked()){self.debian_probe();}
    }
    fn debian_probe(&mut self){
        if self.host.work.is_some() || self.mini_update_blocked() || !self.debian_center() { return; }
        self.host.debian=DebianScreen::Probe;
        let cancel=Arc::new(AtomicBool::new(false));self.host.debian_cancel=Some(cancel.clone());self.reset_debian_check();
        self.run_work(self.t("Проверяем Debian…","Checking Debian…"),move|tx|Work::DebianDone(debian_win::probe(&cancel,|p|{let _=tx.send(Work::DebianCheckProgress(p));}),false));
        if self.host.work.is_none(){self.host.debian_cancel=None;self.host.debian=DebianScreen::Local(dp::Local::Failed(dp::Fault::Local));self.refresh();}
    }
    fn reset_debian_check(&mut self){
        self.host.debian_check=None;self.host.debian_check_started=Instant::now();self.host.debian_check_alive=Instant::now();self.host.debian_check_ui_second=0;
    }
    fn abandon_debian_read_only(&mut self,exit:dv::Exit){
        // Never call while a transfer, publish or cleanup still owns a stage.
        if !matches!(self.host.debian,DebianScreen::Probe|DebianScreen::CheckingComponents){return}
        if let Some(c)=self.host.debian_cancel.take(){c.store(true,Ordering::Release);}
        self.host.work=None; // drops this job's private receiver; stale completions cannot authorize a later check
        self.reset_debian_check();
        self.host.debian=DebianScreen::Local(dp::Local::Failed(match exit{dv::Exit::Cancel=>dp::Fault::CheckCancelled,dv::Exit::Timeout=>dp::Fault::CheckTimeout}));
        self.host.desktop=DesktopCheckState::Interrupted;
        self.status=self.t("Проверка не завершена. Запуск заблокирован.","Check did not complete. Launch blocked.").into();self.refresh();
    }
    fn debian_action(&mut self){
        use dp::{Local,Fault};
        if !self.debian_center(){return}
        if matches!(self.host.debian,DebianScreen::Probe|DebianScreen::CheckingComponents){
            self.abandon_debian_read_only(dv::Exit::Cancel);return
        }
        if matches!(self.host.debian,DebianScreen::Download(_)|DebianScreen::Verify){
            if let Some(c)=&self.host.debian_cancel{c.store(true,Ordering::Release);self.refresh();}
            return
        }
        if self.host.work.is_some()||self.mini_update_blocked(){return}
        match self.host.debian{
            DebianScreen::Complete(local)=>{self.host.debian=DebianScreen::Local(local);self.refresh();}
            DebianScreen::Local(Local::Image(DesktopReadiness::Ready))=>{
                if let Err(e)=desktop_win::open(self.ui.hwnd,self.l){
                    self.host.debian=DebianScreen::Initial;
                    msg(self.ui.hwnd,"FRACTURE Desktop",&analysis::sanitize_display(&e,240),MB_OK|MB_ICONWARNING);
                    self.refresh();
                    self.maybe_debian_probe();
                }
            }
            DebianScreen::Local(local) if matches!(local,Local::Missing)||matches!(local,Local::Failed(f) if f.retry_download())=>{
                let question=self.t(
                    "Загрузить официальный Debian 13.8 XFCE Live ISO (3 847 454 720 байт, около 3,85 ГБ) в отдельную папку Systems\\desktop?

После загрузки проверим SHA-512. Существующий образ не заменяется; Linux не запускается автоматически.",
                    "Download the official Debian 13.8 XFCE Live ISO (3,847,454,720 bytes, about 3.85 GB) to the separate Systems\\desktop folder?

SHA-512 is verified after transfer. Existing media is not replaced; Linux is not launched automatically."
                );
                if msg(self.ui.hwnd,"FRACTURE Desktop",question,MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2)!=IDYES{return;}
                let cancel=Arc::new(AtomicBool::new(false));
                self.host.debian=DebianScreen::Download(dp::Progress{bytes:0,elapsed_ms:0});self.host.debian_cancel=Some(cancel.clone());self.reset_debian_check();
                self.run_work(self.t("Загрузка Debian…","Downloading Debian…"),move|tx|{
                    let result=debian_win::download(&cancel,|p|{let _=tx.send(Work::DebianProgress(p));},||{let _=tx.send(Work::DebianVerifying);},||{let _=tx.send(Work::DebianCommitted);},|p|{let _=tx.send(Work::DebianCheckProgress(p));});
                    Work::DebianDone(result,true)
                });
                if self.host.work.is_none(){self.host.debian_cancel=None;self.host.debian=DebianScreen::Local(Local::Failed(Fault::Local));self.refresh();}
            }
            DebianScreen::Probe|DebianScreen::CheckingComponents=>{},
            _=>self.debian_probe(),
        }
    }
    fn invalidate_nav(&self) {
        let g = self.geometry();
        unsafe {
            for id in [N_ANALYSIS, N_REPORT, N_BEHAVIOR, N_SETTINGS] {
                if let Some(b) = self.button(id) {
                    InvalidateRect(b, null(), 0);
                }
            }
            let title = self.r(g.left, g.title_y, g.right, g.title_y + 34);
            InvalidateRect(self.ui.hwnd, &title, 0);
        }
    }
    fn revalidate_auto(&mut self, captured: bool) -> bool {
        if !captured || !self.auto_av {
            return false;
        }
        let allowed =
            automatic_permitted(captured, self.auto_av, platform::read_auto_antivirus().ok());
        // A revoked/unreadable consent record disables this session. Never
        // write a record here and never restore a local OFF state.
        if !allowed {
            self.auto_av = false;
        }
        allowed
    }
    fn start_av_work(&mut self, p: PathBuf, r: Report, origin: AvOrigin, captured_auto: bool) {
        if self.host.work.is_some() {
            return;
        }
        if origin == AvOrigin::Automatic {
            if !self.revalidate_auto(captured_auto) {
                self.auto_av = false;
                self.host.av_origin = AvOrigin::Automatic;
                self.host.av_request = AvRequest::SkippedConsent;
                self.status = self.host.av_request.label(self.l, false).into();
                self.refresh();
                return;
            }
            if av::automatic_decision(true, &r.sha256) != AutoDecision::Scan {
                self.host.av_origin = AvOrigin::Automatic;
                self.host.av_request = if analysis::known_sample_id(&r.sha256).is_some() {
                    AvRequest::SkippedKnown
                } else {
                    AvRequest::NotRequested
                };
                self.status = self.host.av_request.label(self.l, false).into();
                self.refresh();
                return;
            }
        }
        let session_auto = self.auto_av;
        let h = &mut self.host;
        h.defender = Defender::NotRun;
        h.clam = Clam::NotRun;
        h.eset = Eset::NotRun;
        h.drweb = DrWeb::NotRun;
        h.av_exits = [None; 4];
        h.av_origin = origin;
        h.av_live = Some(AvLive::new());
        h.av_request = AvRequest::Requested;
        let info = if origin == AvOrigin::Automatic {
            self.l.t(
                "Подготовка автоматической антивирусной проверки…",
                "Preparing automatic antivirus checks…",
            )
        } else {
            self.l.t(
                "Подготовка антивирусной проверки…",
                "Preparing antivirus checks…",
            )
        };
        self.run_work(info, move |tx| {
            // The worker might have been scheduled after another instance
            // revoked consent. Check again before the actual AV call, which
            // would otherwise create a verified copy. Already authorized
            // active calls can finish without being interrupted.
            if origin == AvOrigin::Automatic
                && !automatic_permitted(
                    captured_auto,
                    session_auto,
                    platform::read_auto_antivirus().ok(),
                )
            {
                return Work::AutoConsentChanged;
            }
            let (d, c, e, w, exits) = platform::scan_av(&p, &r, |event| {
                let _ = tx.send(Work::AvProgress(event));
            });
            Work::Av(d, c, e, w, exits)
        });
    }
    fn host_command(&mut self, id: usize) {
        if self.host.managed_busy||self.host.update_restarting||crate::managed_update_win::health_pending(){return}
        let l = self.l;
        let t = |a: &'static str, b: &'static str| l.t(a, b);
        let hw = self.ui.hwnd;
        let page = match id {
            N_ANALYSIS => Some(Page::Analysis),
            N_BEHAVIOR => Some(Page::Behavior),
            N_REPORT => Some(Page::Report),
            N_SETTINGS => Some(Page::Settings),
            _ => None,
        };
        if let Some(page) = page {
            self.navigate(page);
            return;
        }
        if id==UPDATE_SIDEBAR {self.update_stage();return}
        if id==UPDATE_APP&&self.page==Page::Settings {self.update_check();return}
        if id==UPDATE_AUTO&&self.page==Page::Settings&&self.host.update_job.is_none() {
            self.update_preference(!self.host.auto_update);return
        }
        if id==DEBIAN_ACTION {self.debian_action();return}
        if id==WINDOWS_ADVANCED {
            let access=self.windows_advanced_access();
            if access.can_open(){
                match guest_settings::open(hw,l,!access.allows_mutation()||cfg!(feature="windows-uefi-manager-prototype")||cfg!(feature="private-gui-acceptance")){
                    Ok(true)=>self.status=t("Параметры Windows по умолчанию сохранены.","Windows defaults saved.").into(),
                    Ok(false)=>(),
                    Err(error)=>{msg(hw,"FRACTURE",&error,MB_OK|MB_ICONWARNING);},
                }
                self.refresh();
            }
            return
        }
        if id==WINDOWS_PREPARE {
            let access=self.windows_advanced_access();
            if self.mini_chooser()&&access.can_open(){
                let profile=if cfg!(feature="private-gui-acceptance")||!access.allows_mutation(){platform::preview_guest_resources()}else{platform::read_guest_resources()};
                match profile{
                    Ok(profile)=>{
                        // The actual Windows mini-system entry opens the owned
                        // lifecycle controller, not a repeated ISO wizard.
                        // Read-only Debian-work mode retains source inspection.
                        #[cfg(all(feature="qemu-windows-clean-dev",not(feature="windows-uefi-manager-prototype")))]
                        let result=if access.allows_mutation(){qemu_clean_ui::open(hw,l,profile,None)}else{iso_preflight_ui::open(hw,l,profile,false)};
                        #[cfg(any(not(feature="qemu-windows-clean-dev"),feature="windows-uefi-manager-prototype"))]
                        let result=iso_preflight_ui::open(hw,l,profile,access.allows_mutation());
                        if let Err(e)=result{msg(hw,"FRACTURE",&e,MB_OK|MB_ICONWARNING);}
                    },
                    Err(_)=>{msg(hw,"FRACTURE",t("Проверьте сохранённые параметры Windows в настройках ресурсов.","Check the saved Windows resource settings."),MB_OK|MB_ICONWARNING);},
                }
                self.refresh();
            }
            return
        }
        if id==MINI_TOOLS {
            if self.mini_tools_visible()&&!self.mini_chooser(){self.mini_view=MiniView::Choose;self.refresh();}
            return;
        }
        if matches!(id,MINI_DEBIAN|MINI_DIAGNOSTICS){
            if self.mini_chooser(){self.mini_view=if id==MINI_DEBIAN{MiniView::Debian}else{MiniView::Diagnostics};self.refresh();self.maybe_debian_probe();}
            return;
        }
        if (self.debian_center()||self.mini_chooser())&&matches!(id,DESKTOP_OPEN|DESKTOP_CHECK|UPDATE_DESKTOP|LAB_START|LAB_CHECK|LAB_PROTOCOL_TEST){return}
        // The disabled controls also fail closed at dispatch, independently
        // of ENABLE/DISABLE or synthetic keyboard/window messages.
        if guest_control(id) {
            self.host.lab_notice = Some(LabNotice::GuestActionBlocked);
            self.paint_now();
            return;
        }
        if self.page == Page::Behavior
            && matches!(
                id,
                PICK | BATCH_PICK | SCAN | AV | SAVE | IMPORT | VT_LOOKUP | RESET
            )
        {
            // Ctrl+O / Ctrl+Enter / Ctrl+S must not act like guest ingress,
            // execution or guest report export. User can explicitly leave tab.
            self.host.lab_notice = Some(LabNotice::UseStaticTabs);
            self.paint_now();
            return;
        }
        if self.host.work.is_some() {
            if id == RESET {
                if let Some(batch) = self.host.batch.as_mut().filter(|b| b.running) {
                    batch.stop();
                    self.status = batch.status(l);
                    self.refresh();
                }
            }
            return;
        }
        let h = &mut self.host;
        match id {
            UPDATE_APP | UPDATE_DESKTOP => {
                use odium_fileguard::updates::Component;
                let c=if id==UPDATE_APP&&self.page==Page::Settings {Component::App}
                      else if id==UPDATE_DESKTOP&&self.page==Page::Behavior {Component::Desktop}
                      else{return};
                h.updates[usize::from(c==Component::Desktop)]=None;
                self.run_work(t("Проверяю выпуски GitHub…","Checking GitHub releases…"),move |_| Work::Updates(c,crate::update_win::installed(c),crate::update_win::fetch(c)));
            }
            PICK => {
                if let Some(p) = platform::choose_file(hw, false, false, l) {
                    self.select_path(p);
                }
            }
            BATCH_PICK => {
                match platform::choose_files(hw, l) {
                    Ok(None) => (),
                    Err(_) => {
                        msg(
                            hw,
                            "FRACTURE",
                            t(
                                "Выберите от одного до восьми обычных локальных файлов. Недопустимый выбор или ошибка диалога; прежний результат сохранён.",
                                "Select one to eight ordinary local files. Invalid selection or picker error; previous result retained.",
                            ),
                            MB_OK | MB_ICONWARNING,
                        );
                    }
                    Ok(Some(paths)) => {
                        if let Some(batch) = BatchReport::new(&paths) {
                            // Explicit selection is the only entry point. The worker
                            // never invokes automatic or manual AV/VT handlers.
                            let cancel = batch.cancel.clone();
                            h.path = None;
                            h.selection_size = None;
                            h.report = None;
                            h.reputation = None;
                            h.vt_request = VtRequest::NotRequested;
                            h.defender = Defender::NotRun;
                            h.clam = Clam::NotRun;
                            h.eset = Eset::NotRun;
                            h.drweb = DrWeb::NotRun;
                            h.av_exits = [None; 4];
                            h.av_origin = AvOrigin::None;
                            h.av_request = AvRequest::NotRequested;
                            h.av_live = None;
                            h.batch = Some(batch);
                            self.run_work(
                                t(
                                    "Пакетный статический анализ · без AV или сети",
                                    "Static batch inspection · no AV scans or network",
                                ),
                                move |tx| {
                                    for (index, path) in paths.into_iter().enumerate() {
                                        if cancel.load(Ordering::Acquire) {
                                            return Work::BatchFinished(true);
                                        }
                                        if tx.send(Work::BatchStarted(index)).is_err() {
                                            return Work::BatchFinished(false);
                                        }
                                        let result = analysis::inspect(&path)
                                            .map(BatchEvidence::from_report)
                                            .map_err(|error| error.to_string());
                                        if tx.send(Work::BatchItem(index, result)).is_err() {
                                            return Work::BatchFinished(false);
                                        }
                                    }
                                    Work::BatchFinished(false)
                                },
                            );
                        }
                    }
                }
            }
            SCAN => {
                if let Some(p) = h.path.clone() {
                    // Results describe the current scan, never previous evidence from a changed file.
                    h.report = None;
                    h.reputation = None;
                    h.vt_request = VtRequest::NotRequested;
                    h.defender = Defender::NotRun;
                    h.clam = Clam::NotRun;
                    h.eset = Eset::NotRun;
                    h.drweb = DrWeb::NotRun;
                    h.av_exits = [None; 4];
                    h.av_origin = AvOrigin::None;
                    h.av_request = AvRequest::NotRequested;
                    let automatic = self.auto_av;
                    self.run_work(
                        t(
                            "Выполняется локальный статический анализ…",
                            "Local static analysis in progress…",
                        ),
                        move |_| {
                            let r = analysis::inspect(&p).map_err(|e| e.to_string());
                            Work::Inspect(p, r, automatic)
                        },
                    );
                }
            }
            AV => {
                if let (Some(p), Some(r)) = (h.path.clone(), h.report.clone()) {
                    let known_warning = if analysis::known_sample_id(&r.sha256).is_some() {
                        t(
                            "Установлено точное совпадение SHA-256 с известным вредоносным образцом. Не открывайте файл. Дополнительная проверка на этом компьютере не обязательна и, как правило, не требуется.\n\n",
                            "SHA-256 is an exact match to a known malicious sample. Do not open the file. A further host scan is optional and usually unnecessary.\n\n",
                        )
                    } else {
                        ""
                    };
                    let question = format!(
                        "{known_warning}{}",
                        t(
                            "Выполнить отдельную проверку временной копии установленными Defender, ClamAV, ESET и Dr.Web? Исходный файл не передаётся движкам. Их облачные компоненты могут обращаться к сети. FRACTURE не отправляет файлы самостоятельно. При ошибке очистки временная копия может сохраниться; не открывайте её.",
                            "Scan a verified temporary copy with installed Defender, ClamAV, ESET and Dr.Web? The original is not passed to engines. An engine is not launched if its executable trust is unconfirmed. Their own cloud policies may use the network. FRACTURE itself uploads nothing. If cleanup fails, a temporary copy may remain; do not open it."
                        )
                    );
                    if msg(
                        hw,
                        "FRACTURE",
                        &question,
                        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
                    ) == IDYES
                    {
                        self.start_av_work(p, r, AvOrigin::Manual, false);
                    }
                }
            }
            IMPORT => {
                if let Some(r) = h.report.as_ref() {
                    let hash = r.sha256.clone();
                    if let Some(p) = platform::choose_file(hw, false, true, l) {
                        h.reputation = None;
                        h.vt_request = VtRequest::NotRequested;
                        self.run_work(
                            t(
                                "Проверка JSON по SHA-256…",
                                "Checking JSON against SHA-256…",
                            ),
                            move |_| {
                                Work::Import(
                                    reputation::load_report(&p, &hash).map_err(|e| e.to_string()),
                                )
                            },
                        );
                    }
                }
            }
            VT_LOOKUP => {
                if let Some(r) = h.report.as_ref() {
                    let hash = r.sha256.clone();
                    // Cancel preserves previous evidence. One authorized
                    // request clears older external evidence before lookup.
                    if let Some(key) = vt_prompt(hw, l, &hash) {
                        h.reputation = None;
                        h.vt_request = VtRequest::Requested;
                        self.run_work(
                            t(
                                "Запрос исторического отчёта по SHA-256…",
                                "Retrieving historical report by SHA-256…",
                            ),
                            move |_| Work::VtLookup(vt_api::lookup(&hash, key)),
                        );
                    }
                }
            }
            ENGINE_CHECK => {
                // Read-only installed-path discovery. No sample, process,
                // antivirus call, cloud operation or implicit scan consent.
                h.readiness = EngineReadiness::Checking;
                self.run_work(
                    t("Поиск совместимых CLI…", "Looking for compatible CLIs…"),
                    |_| Work::Readiness(platform::engine_readiness()),
                );
            }
            CLEAR_RECENT => {
                h.recent.entries.clear();
                self.status = t("Журнал сеанса очищен.", "Session list cleared.").into();
                self.refresh();
            }
            DESKTOP_CHECK => {
                if self.page != Page::Behavior { return; }
                h.desktop = DesktopCheckState::Checking;
                h.lab_notice = None;
                h.lab_protocol_latest = false;
                self.run_work(t("Проверяется локальная среда Desktop…", "Checking local Desktop components…"), |_| {
                    let readiness = desktop_win::readiness();
                    let ram = if readiness == DesktopReadiness::Ready { desktop_win::ram_choices() } else { Vec::new() };
                    Work::DesktopReady(readiness, ram)
                });
            }
            DESKTOP_OPEN => {
                if self.page != Page::Behavior { return; }
                if desktop_win::is_open() || !h.desktop.can_open() || odium_fileguard::desktop::RUNTIME.is_none() {
                    h.lab_notice = Some(if desktop_win::is_open() { LabNotice::DesktopOpened } else { LabNotice::DesktopCheckRequired });
                    self.refresh();
                    return;
                }
                // Cached readiness only gates this UI action. It never authorizes
                // launch; the controller validates again and owns all RAM inputs.
                h.desktop = DesktopCheckState::Unchecked;
                match desktop_win::open(hw, l) {
                    Ok(()) => { self.host.lab_notice = Some(LabNotice::DesktopOpened); }
                    Err(error) => {
                        self.host.lab_notice = Some(LabNotice::DesktopOpenFailed);
                        msg(hw, "FRACTURE Desktop", &format!("{}\n\n{}", t("Контроллер Desktop не открыт.", "Desktop controller not opened."), analysis::sanitize_display(&error, 360)), MB_OK | MB_ICONWARNING);
                    }
                }
                self.refresh();
            }
            LAB_START => {
                if self.page != Page::Behavior { return; }
                match guest_demo::open(hw, l) {
                    Ok(()) => { self.host.lab_notice=None; self.paint_now(); }
                    Err(error) => {
                        msg(hw, "FRACTURE Mini OS", &format!("{}\n\n{}", t("Встроенное демо не запустилось. Запуск внешних файлов недоступен.", "Built-in demo failed to start. External file execution remains unavailable."), error), MB_OK | MB_ICONWARNING);
                    }
                }
            }
            LAB_PROTOCOL_TEST => {
                if self.page != Page::Behavior {
                    return;
                }
                h.lab_protocol = None;
                h.lab_protocol_state = LabCheckState::Checking;
                h.lab_protocol_latest = true;
                h.lab_notice = None;
                // No path/selection is captured. The only executable logic is
                // the safe fixed-fixture Rust model, never a guest or sample.
                self.run_work(
                    t(
                        "Самотест протокола (не VM)…",
                        "Protocol self-test (not VM)…",
                    ),
                    |_| {
                        Work::LabProtocol(protocol_model::run_fixed_demo(
                            protocol_model::Fixture::TrainingMarker,
                        ))
                    },
                );
            }
            LAB_CHECK => {
                // Read-only query independent of the selected sample.
                if self.page != Page::Behavior {
                    return;
                }
                h.lab_evidence = None;
                h.lab_check = LabCheckState::Checking;
                h.lab_protocol_latest = false;
                h.lab_notice = None;
                self.run_work(
                    t(
                        "Выполняется диагностика виртуализации…",
                        "Checking virtualization…",
                    ),
                    |_| Work::Lab(lab_win::check_host()),
                );
            }
            SAVE => {
                if let Some(batch) = h.batch.as_ref() {
                    if batch.running {
                        return;
                    }
                    if let Some(out) = platform::choose_file(hw, true, false, l) {
                        let report = batch.render(l);
                        let wrote = platform::create_report(&out).and_then(|mut f| {
                            f.write_all(report.as_bytes())?;
                            f.flush()?;
                            f.sync_all()
                        });
                        if wrote.is_err() {
                            msg(
                                hw,
                                "FRACTURE",
                                t(
                                    "Сводка не сохранена. Укажите новое имя TXT в локальной папке.",
                                    "Batch summary was not saved. Choose a new TXT filename in a local folder.",
                                ),
                                MB_OK | MB_ICONWARNING,
                            );
                        } else {
                            self.status =
                                t("Сводка пакета экспортирована.", "Batch summary exported.")
                                    .into();
                            self.paint_now();
                        }
                    }
                } else if let Some(r) = h.report.as_ref() {
                    if let Some(out) = platform::choose_file(hw, true, false, l) {
                        let report = locale::render(
                            l,
                            r,
                            h.reputation.as_ref(),
                            h.defender,
                            h.clam,
                            h.eset,
                            h.drweb,
                        );
                        let context = format!(
                            "{}: {}. {}",
                            t("Инициирование антивирусной проверки", "Antivirus request"),
                            h.av_origin.label(l),
                            h.av_request
                                .label(l, analysis::known_sample_id(&r.sha256).is_some())
                        );
                        let report = format!(
                            "{report}\n{context}\n{}\n{}\n",
                            h.vt_request.context(l),
                            Self::raw_exit_context(l, h)
                        );
                        let wrote = platform::create_report(&out).and_then(|mut f| {
                            f.write_all(report.as_bytes())?;
                            f.flush()?;
                            f.sync_all()
                        });
                        if wrote.is_err() {
                            msg(
                                hw,
                                "FRACTURE",
                                t(
                                    "Экспорт не выполнен. Укажите новое имя файла в локальной папке. Перезапись существующего файла не выполняется.",
                                    "Report not saved. Choose a new name in a local folder. Existing files are never overwritten.",
                                ),
                                MB_OK | MB_ICONWARNING,
                            );
                        } else {
                            self.status = t("Отчёт экспортирован.", "Report exported.").into();
                            self.paint_now();
                        }
                    }
                }
            }
            AUTO_AV => {
                let enable = !self.auto_av;
                if enable
                    && msg(
                        hw,
                        "FRACTURE",
                        t(
                            "Включить автоматическую антивирусную проверку после каждого успешного анализа файла, инициированного пользователем?\n\nДля установленных Defender, ClamAV, ESET и Dr.Web могут создаваться проверенные временные копии. Сканер не запускается при неподтверждённом доверии. Собственные облачные компоненты антивирусов могут обращаться к сети и передавать данные согласно их настройкам; FRACTURE не управляет ими и сама файлы не загружает. При ошибке очистки временная копия может сохраниться. Не открывайте её.\n\nТочные известные вредоносные SHA-256 пропускаются. Фонового или полного сканирования компьютера и запуска файла не будет. Согласие сохраняется локально; отключить можно в настройках.",
                            "Enable automatic antivirus checks after each successful file inspection initiated by the user?\n\nVerified temporary copies may be created for installed Defender, ClamAV, ESET and Dr.Web. An engine is not launched if trust is unconfirmed. Vendor cloud components may use the network or transfer data under their own policies; FRACTURE does not control them and uploads nothing itself. If cleanup fails, a temporary copy may remain; do not open it.\n\nExact known malicious SHA-256 matches are skipped. There is no background or whole-computer scan and no sample execution. Consent is stored locally and can be disabled in Settings.",
                        ),
                        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
                    ) != IDYES
                {
                    return;
                }
                // Fail closed for this session even when the persistence attempt fails.
                self.auto_av = false;
                match platform::save_auto_antivirus(enable) {
                    Ok(()) => {
                        self.auto_av = enable;
                        self.status = if enable {
                            t(
                                "Автопроверка включена. Согласие сохранено.",
                                "Automatic checks enabled. Consent saved.",
                            )
                        } else {
                            t("Автопроверка отключена.", "Automatic checks disabled.")
                        }
                        .into();
                    }
                    Err(_) => {
                        self.status=t("Автопроверка отключена для текущего сеанса. Сохранение настройки не подтверждено.","Automatic checks disabled for this session. Setting persistence is unconfirmed.").into();
                        msg(
                            hw,
                            "FRACTURE",
                            t(
                                "Сохранение согласия не подтверждено. В этом сеансе автопроверка отключена. При следующем запуске проверьте состояние настройки: ранее сохранённое значение могло остаться.",
                                "Consent persistence was not confirmed. Automatic checks are disabled in this session. Verify the setting on next launch: a previous saved value may remain.",
                            ),
                            MB_OK | MB_ICONWARNING,
                        );
                    }
                }
                self.refresh();
            }
            DETAILS => {
                self.show_details = !self.show_details;
                self.status = if self.show_details {
                    t(
                        "Активирован расширенный аналитический отчёт.",
                        "Technical report details enabled.",
                    )
                } else {
                    t(
                        "Активирован краткий аналитический отчёт.",
                        "Compact report overview enabled.",
                    )
                }
                .into();
                self.refresh();
            }
            LANGUAGE => {
                let Some(chosen)=language_dialog::choose(self.ui.hwnd,Some(l))else{return};
                self.l=chosen;
                if cfg!(feature="qemu-windows-clean-dev")||cfg!(feature="private-gui-acceptance"){
                    self.status=self.t("Язык изменён для текущей приёмки. Настройки установленной версии сохранены.","Language changed for this acceptance session. Installed settings unchanged.").into();
                }else if platform::save_language(self.l).is_err(){
                    self.status=self.t("Язык изменён для текущего сеанса. Сохранение параметров недоступно.","Language changed for this session. Settings unavailable.").into();
                }else{self.status.clear();}
                self.refresh();
            }
            RESET => {
                h.batch = None;
                h.path = None;
                h.selection_size = None;
                h.report = None;
                h.reputation = None;
                h.vt_request = VtRequest::NotRequested;
                h.defender = Defender::NotRun;
                h.clam = Clam::NotRun;
                h.eset = Eset::NotRun;
                h.drweb = DrWeb::NotRun;
                h.av_exits = [None; 4];
                h.av_origin = AvOrigin::None;
                h.av_request = AvRequest::NotRequested;
                self.status.clear();
                self.refresh();
            }
            _ => {}
        }
    }
    fn receive_av_progress(&mut self, event: Progress) {
        let h = &mut self.host;
        let Some(live) = h.av_live.as_mut() else {
            return;
        };
        match event {
            Progress::DefenderDone(result) => h.defender = result,
            Progress::ClamDone(result) => h.clam = result,
            Progress::EsetDone(result) => h.eset = result,
            Progress::DrWebDone(result) => h.drweb = result,
            _ => {}
        }
        live.accept(event);
        self.status = live.label(self.l).into();
    }
    fn tick(&mut self) {
        if self.host.work.is_none() {
            self.maybe_debian_probe();
            return;
        }
        let mut latest_progress = false;
        let mut debian_progress_changed = false;
        let mut debian_phase_changed = false;
        let mut terminal = None;
        // At most a few AV milestones per engine; drain them without issuing
        // layouts or a full control refresh for each event.
        for _ in 0..16 {
            let received = self.host.work.as_ref().map(|rx| rx.try_recv());
            match received {
                Some(Ok(Work::DebianProgress(progress)))=>{
                    if matches!(self.host.debian,DebianScreen::Download(old) if progress.bytes>=old.bytes && progress!=old) {
                        self.host.debian=DebianScreen::Download(progress);latest_progress=true;debian_progress_changed=true;
                    }
                }
                Some(Ok(Work::DebianCheckProgress(progress)))=>{
                    if matches!(self.host.debian,DebianScreen::Probe|DebianScreen::Verify|DebianScreen::CheckingComponents)
                        && self.host.debian_check.is_none_or(|old|old.accepts(progress)&&progress!=old){
                        self.host.debian_check=Some(progress);self.host.debian_check_alive=Instant::now();latest_progress=true;debian_progress_changed=true;
                    }
                }
                Some(Ok(Work::DebianVerifying))=>{
                    if matches!(self.host.debian,DebianScreen::Download(_)) {
                        self.host.debian=DebianScreen::Verify;self.reset_debian_check();latest_progress=true;debian_progress_changed=true;
                    }
                }
                Some(Ok(Work::DebianCommitted))=>{
                    if matches!(self.host.debian,DebianScreen::Verify|DebianScreen::Download(_)) {
                        self.host.debian=DebianScreen::CheckingComponents;
                        self.reset_debian_check(); // only read-only component check remains; cancellation never deletes committed image
                        latest_progress=true;debian_progress_changed=true;debian_phase_changed=true;
                    }
                }
                Some(Ok(Work::AvProgress(event))) => {
                    self.receive_av_progress(event);
                    latest_progress = true;
                }
                Some(Ok(Work::BatchStarted(index))) => {
                    if let Some(batch) = self.host.batch.as_mut() {
                        batch.start(index);
                        self.status = batch.status(self.l);
                    }
                    latest_progress = true;
                }
                Some(Ok(Work::BatchItem(index, result))) => {
                    let h = &mut self.host;
                    if let Some(batch) = h.batch.as_mut() {
                        if let Some(evidence) = batch.completed(index, result) {
                            h.recent.record_metadata(
                                &evidence.name,
                                &evidence.sha256,
                                evidence.bytes,
                            );
                        }
                        self.status = batch.status(self.l);
                    }
                    latest_progress = true;
                }
                Some(Ok(result)) => {
                    terminal = Some(Some(result));
                    break;
                }
                Some(Err(mpsc::TryRecvError::Empty)) => break,
                Some(Err(mpsc::TryRecvError::Disconnected)) | None => {
                    terminal = Some(None);
                    break;
                }
            }
        }
        let Some(work) = terminal else {
            if matches!(self.host.debian,DebianScreen::Probe|DebianScreen::CheckingComponents){
                if let Some(exit)=dv::abandon(self.host.debian_cancel.as_ref().is_some_and(|c|c.load(Ordering::Acquire)),
                    self.host.debian_check_started.elapsed(),self.host.debian_check_alive.elapsed()){
                    self.abandon_debian_read_only(exit);return
                }
            }
            if self.host.debian==DebianScreen::Verify&&dv::abandon(false,self.host.debian_check_started.elapsed(),self.host.debian_check_alive.elapsed()).is_some(){
                // Commit/cleanup worker may still own an exclusive partial.
                // Request cancellation; never drop the mutation receiver.
                if let Some(c)=&self.host.debian_cancel{if !c.swap(true,Ordering::AcqRel){self.status=self.t("Проверка записи превысила срок; ждём безопасной отмены.","Staged verification timed out; waiting for safe cancellation.").into();self.refresh();}}
            }
            if matches!(self.host.debian,DebianScreen::Probe|DebianScreen::Verify|DebianScreen::CheckingComponents){
                let second=self.host.debian_check_started.elapsed().as_secs();
                if second!=self.host.debian_check_ui_second{self.host.debian_check_ui_second=second;latest_progress=true;debian_progress_changed=true;}
            }
            if latest_progress {
                if debian_phase_changed {
                    self.refresh(); // update cancel -> noncancellable verification once
                } else if self.debian_center() {
                    if debian_progress_changed {
                        let g=self.geometry();let a=dp::Layout::new(g.left,g.right,g.h);
                        let r=self.r(a.x,a.y,a.x+a.width,a.y+148);unsafe{InvalidateRect(self.ui.hwnd,&r,0);}
                    }
                } else {
                    self.refresh_report(true);
                    if self.host.batch.as_ref().is_some_and(|b| b.running) {self.paint_now();}
                    else {self.invalidate_live();}
                }
            }
            return;
        };
        // A different window may revoke consent during static inspection.
        // Re-read before queuing any automatic task, including the known-hash
        // skip path. Current or captured OFF can never enable an automatic scan.
        let auto_requested = matches!(&work, Some(Work::Inspect(_, Ok(_), true)));
        let auto_allowed = auto_requested && self.revalidate_auto(true);
        let h = &mut self.host;
        h.work = None;
        if let Some(batch) = h.batch.as_mut().filter(|b| b.running) {
            if !matches!(&work, Some(Work::BatchFinished(_))) {
                batch.finish(false);
            }
        }
        if h.av_request == AvRequest::Requested && !matches!(&work, Some(Work::Av(..))) {
            h.av_request = AvRequest::Interrupted;
        }
        h.av_live = None;
        if h.vt_request == VtRequest::Requested && !matches!(&work, Some(Work::VtLookup(_))) {
            h.vt_request = VtRequest::Interrupted;
        }
        if h.readiness == EngineReadiness::Checking && !matches!(&work, Some(Work::Readiness(_))) {
            h.readiness = EngineReadiness::Interrupted;
        }
        if h.lab_check == LabCheckState::Checking && !matches!(&work, Some(Work::Lab(_))) {
            h.lab_check = LabCheckState::Interrupted;
            h.lab_evidence = None;
        }
        if h.lab_protocol_state == LabCheckState::Checking
            && !matches!(&work, Some(Work::LabProtocol(_)))
        {
            h.lab_protocol_state = LabCheckState::Interrupted;
        }
        if h.desktop == DesktopCheckState::Checking && !matches!(&work, Some(Work::DesktopReady(..))) {
            h.desktop = DesktopCheckState::Interrupted;
        }
        if matches!(h.debian,DebianScreen::Probe|DebianScreen::Download(_)|DebianScreen::Verify|DebianScreen::CheckingComponents)&&!matches!(&work,Some(Work::DebianDone(..))){
            h.debian=DebianScreen::Local(dp::Local::Failed(dp::Fault::Local));h.debian_cancel=None;
        }
        let mut detail = None;
        let mut next_auto = None;
        let l = self.l;
        let t = |a: &'static str, b: &'static str| l.t(a, b);
        self.status = match work {
            Some(Work::Inspect(p, Ok(r), requested_auto)) => {
                let decision = av::automatic_decision(requested_auto && auto_allowed, &r.sha256);
                if decision == AutoDecision::Scan {
                    next_auto = Some((p.clone(), r.clone(), requested_auto));
                }
                h.path = Some(p);
                h.selection_size = Some(r.size);
                h.recent.record(&r);
                h.report = Some(r);
                h.reputation = None;
                h.vt_request = VtRequest::NotRequested;
                h.defender = Defender::NotRun;
                h.clam = Clam::NotRun;
                h.eset = Eset::NotRun;
                h.drweb = DrWeb::NotRun;
                h.av_exits = [None; 4];
                h.av_origin = AvOrigin::None;
                h.av_request = AvRequest::NotRequested;
                if requested_auto && !auto_allowed {
                    // The request captured ON before static analysis, but
                    // current authorization is no longer affirmative.
                    self.auto_av = false;
                    h.av_origin = AvOrigin::Automatic;
                    h.av_request = AvRequest::SkippedConsent;
                    h.av_request.label(l, false)
                } else if decision == AutoDecision::SkipKnown {
                    h.av_origin = AvOrigin::Automatic;
                    h.av_request = AvRequest::SkippedKnown;
                    t(
                        "Автопроверка пропущена: известный вредоносный SHA-256. Копия не создана.",
                        "Automatic check skipped: known malicious SHA-256. No copy created.",
                    )
                } else {
                    t(
                        "Локальный анализ завершён · образец не запускался",
                        "Local analysis complete · sample not executed",
                    )
                }
            }
            Some(Work::Inspect(_, Err(e), _)) => {
                detail = Some(e);
                t("Не удалось прочитать файл.", "Could not read the file.")
            }
            Some(Work::Av(d, c, e, w, exits)) => {
                h.defender = d;
                h.clam = c;
                h.eset = e;
                h.drweb = w;
                h.av_exits = exits;
                h.av_request = AvRequest::Finished;
                t(
                    "Попытки антивирусных проверок завершены. Статусы и полученные коды показаны отдельно.",
                    "Antivirus scan attempts concluded. Individual statuses and observed exit codes are shown.",
                )
            }
            Some(Work::Import(Ok(r))) => {
                h.reputation = Some(r);
                t(
                    "Внешний отчёт импортирован · SHA-256 совпадает",
                    "External report imported · SHA-256 matches",
                )
            }
            Some(Work::Import(Err(e))) => {
                detail = Some(e);
                t(
                    "Импорт отклонён. Требуется JSON VirusTotal с соответствующим SHA-256.",
                    "Report rejected. Use the VT file JSON for this SHA-256.",
                )
            }
            Some(Work::BatchFinished(cancelled)) => {
                if let Some(batch) = h.batch.as_mut() {
                    batch.finish(cancelled);
                    if cancelled {
                        t(
                            "Пакет остановлен. Непроверенные файлы отмечены.",
                            "Batch stopped. Uninspected files are marked.",
                        )
                    } else {
                        t(
                            "Пакет завершён. Сводка доступна для экспорта.",
                            "Batch ended. The summary is available for export.",
                        )
                    }
                } else {
                    t(
                        "Результат пакета отсутствует.",
                        "No batch result available.",
                    )
                }
            }
            Some(Work::VtLookup(Ok(rep))) => {
                if h.report
                    .as_ref()
                    .is_some_and(|r| r.sha256.eq_ignore_ascii_case(&rep.sha256))
                {
                    h.reputation = Some(rep);
                    h.vt_request = VtRequest::Complete;
                    t(
                        "Исторический отчёт VirusTotal получен по SHA-256. Файл не отправлялся.",
                        "Historical VirusTotal report retrieved by SHA-256. The file was not sent.",
                    )
                } else {
                    h.vt_request = VtRequest::Failed(LookupError::InvalidResponse);
                    detail = Some(LookupError::InvalidResponse.message(l));
                    t(
                        "Ответ VirusTotal отклонён.",
                        "VirusTotal response rejected.",
                    )
                }
            }
            Some(Work::VtLookup(Err(error))) => {
                h.vt_request = VtRequest::Failed(error);
                detail = Some(error.message(l));
                t(
                    "Исторические сведения VirusTotal не получены.",
                    "No historical VirusTotal data was accepted.",
                )
            }
            Some(Work::AutoConsentChanged) => {
                self.auto_av = false;
                h.av_origin = AvOrigin::Automatic;
                h.av_request = AvRequest::SkippedConsent;
                h.av_request.label(l, false)
            }
            Some(Work::Readiness(found)) => {
                h.readiness = EngineReadiness::Checked(found);
                t(
                    "Поиск CLI завершён. Это не проверка файла или активной защиты.",
                    "CLI discovery finished. This is not a file scan or protection check.",
                )
            }
            Some(Work::Updates(c, local, result)) => {
                use odium_fileguard::updates::Component;
                let title = if c == Component::App {
                    t("Обновления FRACTURE", "FRACTURE updates")
                } else {
                    t("Пакет FRACTURE Desktop", "FRACTURE Desktop package")
                };
                let body = match &result {
                    Ok(catalog) => catalog.describe(c, local, l),
                    Err(error) => error.describe(l),
                };
                h.updates[usize::from(c == Component::Desktop)] = Some((local, result));
                msg(self.ui.hwnd, title, &body, MB_OK | MB_ICONINFORMATION);
                t("Проверка завершена. Установка не запускалась.", "Check finished. No installation was started.")
            }
            Some(Work::DebianDone(local,was_download))=>{
                h.debian_cancel=None;
                h.debian=if was_download&&matches!(local,dp::Local::Image(_)){DebianScreen::Complete(local)}else{DebianScreen::Local(local)};
                t("Проверка Debian завершена.","Debian check finished.")
            }
            Some(Work::DesktopReady(readiness, ram)) => {
                h.desktop = DesktopCheckState::checked(readiness, ram);
                h.lab_notice = None;
                if !matches!(h.debian,DebianScreen::Complete(_)) { h.debian=DebianScreen::Initial; }
                h.desktop.label(l)
            }
            Some(Work::LabProtocol(proof)) => {
                h.lab_protocol = Some(proof);
                h.lab_protocol_state = LabCheckState::Completed;
                h.lab_notice = None;
                t("Самотест модели завершён; VM не запускалась.", "Model self-test completed; no VM was started.")
            }
            Some(Work::Lab(evidence)) => {
                h.lab_evidence = Some(evidence);
                h.lab_check=LabCheckState::Completed;
                h.lab_notice=None;
                t(
                    "Проверка компьютера завершена. Запуск файлов отключён.",
                    "Host check finished. File execution is disabled.",
                )
            }
            None
            | Some(Work::AvProgress(_))
            | Some(Work::DebianProgress(_))
            | Some(Work::DebianCheckProgress(_))
            | Some(Work::DebianVerifying)
            | Some(Work::DebianCommitted)
            | Some(Work::BatchStarted(_))
            | Some(Work::BatchItem(..)) => t(
                "Задача прервана. Полученные результаты могут быть неполными.",
                "Task interrupted. Received results may be incomplete.",
            ),
        }
        .into();
        if let Some((p, r, captured)) = next_auto {
            self.start_av_work(p, r, AvOrigin::Automatic, captured);
            return;
        }
        self.refresh_report(true);
        self.refresh();
        if let Some(d) = detail {
            msg(
                self.ui.hwnd,
                "FRACTURE",
                &format!("{}\n\n{}", self.status, analysis::sanitize_display(&d, 240)),
                MB_OK | MB_ICONWARNING,
            );
        }
    }
    fn handle(&mut self, m: u32, w: WPARAM, l: LPARAM) -> Option<LRESULT> {
        let hwnd = self.ui.hwnd;
        match m {
            WM_ERASEBKGND => Some(1),
            WM_SIZE => {
                if w != SIZE_MINIMIZED as usize {
                    self.layout();
                }
                Some(0)
            }
            WM_GETMINMAXINFO => {
                if l != 0 {
                    unsafe {
                        let p = &mut *(l as *mut MINMAXINFO);
                        let (w, h) = available_window_size(hwnd);
                        p.ptMinTrackSize.x = self.s(600).min(w);
                        p.ptMinTrackSize.y = self.s(435).min(h);
                    }
                }
                Some(0)
            }
            WM_DPICHANGED if l != 0 => {
                self.update_dpi((w & 0xffff) as u32, unsafe { *(l as *const RECT) });
                Some(0)
            }
            WM_PAINT => {
                unsafe {
                    let mut ps: PAINTSTRUCT = std::mem::zeroed();
                    let dc = BeginPaint(hwnd, &mut ps);
                    let c = self.client();
                    let mem = CreateCompatibleDC(dc);
                    let bitmap = if !mem.is_null() && c.right > 0 && c.bottom > 0 {
                        CreateCompatibleBitmap(dc, c.right, c.bottom)
                    } else {
                        null_mut()
                    };
                    if !bitmap.is_null() {
                        let old = SelectObject(mem, bitmap);
                        self.banner(mem);
                        self.paint_scrollbar(mem);
                        BitBlt(dc, 0, 0, c.right, c.bottom, mem, 0, 0, SRCCOPY);
                        SelectObject(mem, old);
                        DeleteObject(bitmap);
                    } else {
                        self.banner(dc);
                        self.paint_scrollbar(dc);
                    }
                    if !mem.is_null() {
                        DeleteDC(mem);
                    }
                    EndPaint(hwnd, &ps);
                }
                Some(0)
            }

            WM_LBUTTONDOWN => {
                let (x, y) = coords(l);
                if self
                    .ui
                    .scroll_track
                    .is_some_and(|r| x >= r.left && x < r.right && y >= r.top && y < r.bottom)
                {
                    self.ui.scroll_dragging = true;
                    unsafe {
                        SetCapture(hwnd);
                    }
                    self.scroll_to_y(y);
                    return Some(0);
                }
                None
            }
            WM_MOUSEMOVE if self.ui.scroll_dragging => {
                self.scroll_to_y(coords(l).1);
                Some(0)
            }
            WM_LBUTTONUP if self.ui.scroll_dragging => {
                self.ui.scroll_dragging = false;
                unsafe {
                    ReleaseCapture();
                }
                Some(0)
            }
            WM_CAPTURECHANGED => {
                self.ui.scroll_dragging = false;
                None
            }
            WM_MOUSEWHEEL => {
                let delta = ((w >> 16) & 0xffff) as u16 as i16 as i32;
                if self.ui.scroll_track.is_some() && delta != 0 {
                    unsafe {
                        SendMessageW(
                            self.ui.report,
                            EM_LINESCROLL,
                            0,
                            (-delta.signum() * (delta.abs() / 120).max(1) * 3) as isize,
                        );
                    }
                    self.refresh_scrollbar();
                    return Some(0);
                }
                None
            }
            WM_DROPFILES => {
                if self.host.managed_busy||self.host.update_restarting||crate::managed_update_win::health_pending(){
                    unsafe{DragFinish(w as HDROP);}return Some(0);
                }
                self.dropped(w as HDROP);
                Some(0)
            }
            WM_COMMAND => {
                let id = w & 0xffff;
                if ((w >> 16) & 0xffff) == 0 && l != 0 {
                    self.host_command(id);
                }
                Some(0)
            }
            WM_TIMER => {
                if w == 1 {
                    self.tick_updates();
                    self.tick();
                    self.refresh_scrollbar();
                    if self
                        .host
                        .av_live
                        .as_ref()
                        .is_some_and(|a| matches!(a.phase, AvPhase::Checking(_)))
                        && matches!(self.page, Page::Analysis | Page::Report)
                        && animation_allowed()
                    {
                        self.invalidate_live();
                    }
                    if self.host.work.is_some() && animation_allowed() {
                        let g = self.geometry();
                        let bar = self.r(g.left, 0, g.right, 48);
                        unsafe {
                            InvalidateRect(hwnd, &bar, 0);
                        }
                    }
                } else if w == 2 {
                    tick_hover(hwnd);
                } else if w == 3 {
                    if !animation_allowed() || self.motion.fraction() >= 0.999 {
                        self.motion.animated = false;
                        self.sync_paint();
                        unsafe {
                            KillTimer(hwnd, 3);
                        }
                    }
                    self.invalidate_nav();
                }
                Some(0)
            }
            WM_CLOSE => {
                // A separate controller can own a live prepared guest. Never
                // destroy the parent or quit its message loop while that window
                // still owns teardown. Request its explicit close first; the
                // user may close this main window afterward.
                if desktop_win::is_open() {
                    desktop_win::close();
                    return Some(0);
                }
                if self.host.work.is_some() || self.host.update_downloading {
                    if matches!(self.host.debian,DebianScreen::Probe|DebianScreen::CheckingComponents)&&self.host.debian_cancel.is_some(){
                        if msg(hwnd,"FRACTURE Desktop",self.t("Отменить чтение и закрыть после отмены? Сохранённые файлы не изменяются.","Cancel this read-only check? Saved files will not be changed."),MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2)==IDYES{self.abandon_debian_read_only(dv::Exit::Cancel);}
                        return Some(0);
                    }
                    if matches!(self.host.debian,DebianScreen::Download(_)|DebianScreen::Verify) && self.host.debian_cancel.is_some() {
                        if msg(hwnd,"FRACTURE Desktop",self.t(
                            "Отменить загрузку Debian? Временный файл будет закрыт и удалён, если это возможно; уже сохранённый образ не удаляется. Закройте программу после завершения отмены.",
                            "Cancel the Debian download? Its owned temporary file will be closed and removed when possible; any already saved image is kept. Close the app after cancellation completes."),MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2)==IDYES {
                            if let Some(c)=&self.host.debian_cancel {c.store(true,Ordering::Release);}
                            self.refresh();
                        }
                        return Some(0);
                    }
                    msg(
                        hwnd,
                        "FRACTURE",
                        self.t(
                            "Дождитесь завершения текущей операции. Запросы выполняются в отдельном рабочем потоке.",
                            "Wait for the current task to finish. Requests run on a separate worker thread.",
                        ),
                        MB_OK | MB_ICONINFORMATION,
                    );
                    return Some(0);
                }
                unsafe {
                    DestroyWindow(hwnd);
                    PostQuitMessage(0);
                }
                Some(0)
            }
            WM_DESTROY => {
                unsafe {
                    PostQuitMessage(0);
                }
                Some(0)
            }
            _ => None,
        }
    }
}

impl ButtonPaint {
    fn s(&self, p: i32) -> i32 {
        scale(self.dpi, p)
    }
    fn nav_weight(&self, id: usize) -> f32 {
        let page = match id {
            N_ANALYSIS => Page::Analysis,
            N_REPORT => Page::Report,
            N_BEHAVIOR => Page::Behavior,
            N_SETTINGS => Page::Settings,
            _ => return 0.0,
        };
        self.motion.highlight(page)
    }
    fn nav_icon(&self, dc: HDC, id: usize, x: i32, y: i32, color: u32) {
        unsafe {
            let pen = CreatePen(PS_SOLID, self.s(1).max(1), color);
            let oldp = SelectObject(dc, pen);
            let oldb = SelectObject(dc, GetStockObject(NULL_BRUSH));
            let line = |pts: &[(i32, i32)]| {
                if let Some(&(a, b)) = pts.first() {
                    MoveToEx(dc, x + self.s(a), y + self.s(b), null_mut());
                }
                for &(a, b) in pts.iter().skip(1) {
                    LineTo(dc, x + self.s(a), y + self.s(b));
                }
            };
            match id {
                N_ANALYSIS => {
                    for (a, b) in [(0, 0), (9, 0), (0, 9), (9, 9)] {
                        Rectangle(
                            dc,
                            x + self.s(a),
                            y + self.s(b),
                            x + self.s(a + 7),
                            y + self.s(b + 7),
                        );
                    }
                }
                N_BEHAVIOR => {
                    // Guest display outline (not a live status or host trace).
                    line(&[(1, 1), (15, 1), (15, 11), (1, 11), (1, 1)]);
                    line(&[(8, 11), (8, 15)]);
                    line(&[(4, 15), (12, 15)]);
                }
                N_REPORT => {
                    line(&[(2, 0), (11, 0), (15, 4), (15, 16), (2, 16), (2, 0)]);
                    line(&[(11, 0), (11, 4), (15, 4)]);
                    line(&[(5, 8), (12, 8)]);
                    line(&[(5, 12), (12, 12)]);
                }
                N_SETTINGS => {
                    Ellipse(
                        dc,
                        x + self.s(1),
                        y + self.s(1),
                        x + self.s(15),
                        y + self.s(15),
                    );
                    Ellipse(
                        dc,
                        x + self.s(6),
                        y + self.s(6),
                        x + self.s(10),
                        y + self.s(10),
                    );
                    for (a, b, c, d) in
                        [(8, 0, 8, -2), (8, 16, 8, 18), (0, 8, -2, 8), (16, 8, 18, 8)]
                    {
                        line(&[(a, b), (c, d)]);
                    }
                }
                _ => {}
            }
            SelectObject(dc, oldp);
            SelectObject(dc, oldb);
            DeleteObject(pen);
        }
    }
    fn draw_button(&self, p: &DRAWITEMSTRUCT) {
        let id = p.CtlID as usize;
        let mut r = p.rcItem;
        let disabled = p.itemState & ODS_DISABLED != 0;
        let pressed = p.itemState & ODS_SELECTED != 0;
        let focus = p.itemState & ODS_FOCUS != 0;
        let nav = matches!(id, N_ANALYSIS | N_REPORT | N_BEHAVIOR | N_SETTINGS);
        let weight = if nav { self.nav_weight(id) } else { 0.0 };
        let selected = weight > 0.001;
        let backdrop = if nav {
            SIDEBAR
        } else if self.page == Page::Report {
            BG
        } else {
            SURFACE
        };
        shade(p.hDC, r, backdrop);
        let primary = (id == PICK && !self.has_file)
            || (id == SCAN && self.has_file)
            || matches!(id, DESKTOP_OPEN|DEBIAN_ACTION|WINDOWS_PREPARE)
            || (id==UPDATE_SIDEBAR && self.update_available);
        // AV is always an optional secondary action. Export is in Settings.
        let edge = if focus {
            TEXT
        } else if nav {
            blend(SIDEBAR, BORDER, weight)
        } else {
            BORDER
        };
        let hover = if disabled || pressed {
            0.0
        } else {
            hover_value(p.hwndItem)
        };
        let fill = if disabled {
            INSET
        } else if primary {
            if pressed {
                rgb(204, 202, 198)
            } else {
                blend(TEXT, rgb(255, 255, 255), hover)
            }
        } else if pressed {
            HOVER
        } else if nav {
            blend(blend(SIDEBAR, HOVER, weight), HOVER, hover * 0.55)
        } else {
            blend(CARD, HOVER, hover)
        };
        unsafe {
            let brush = CreateSolidBrush(fill);
            let pen = CreatePen(PS_SOLID, self.s(if focus { 2 } else { 1 }).max(1), edge);
            let ob = SelectObject(p.hDC, brush);
            let op = SelectObject(p.hDC, pen);
            RoundRect(
                p.hDC,
                r.left,
                r.top,
                r.right,
                r.bottom,
                self.s(12),
                self.s(12),
            );
            SelectObject(p.hDC, ob);
            SelectObject(p.hDC, op);
            DeleteObject(brush);
            DeleteObject(pen);
        }
        if focus && primary && !disabled {
            let mut inner = p.rcItem;
            let gap = self.s(4);
            inner.left += gap;
            inner.top += gap;
            inner.right -= gap;
            inner.bottom -= gap;
            unsafe {
                DrawFocusRect(p.hDC, &inner);
            }
        }
        if selected {
            shade(
                p.hDC,
                RECT {
                    left: r.left + 1,
                    top: r.top + self.s(7),
                    right: r.left + self.s(4),
                    bottom: r.bottom - self.s(7),
                },
                blend(SIDEBAR, TEXT, weight),
            );
        }
        let control_width = r.right - r.left;
        // The longer Mini-system label remains readable on a narrow rail:
        // prioritize its full text over decorative icon.
        let nav_with_icon =
            nav && control_width >= self.s(if id == N_BEHAVIOR { 174 } else { 110 });
        if nav_with_icon {
            self.nav_icon(
                p.hDC,
                id,
                r.left + self.s(15),
                r.top + ((r.bottom - r.top) - self.s(16)) / 2,
                blend(DIM, TEXT, weight),
            );
            r.left += self.s(42);
            r.right -= self.s(9);
        } else {
            let margin = if control_width < self.s(92) {
                self.s(4)
            } else {
                self.s(9)
            };
            r.left += margin;
            r.right -= margin;
        }
        r.top += self.s(2);
        r.bottom -= self.s(2);
        let native=if matches!(id,DEBIAN_ACTION|WINDOWS_ADVANCED){native_button_state::text(p.hwndItem)}else{None};
        let caption = if matches!(id,DEBIAN_ACTION|WINDOWS_ADVANCED){
            native.as_deref().filter(|s|!s.is_empty()).unwrap_or(self.lang.t("Недоступно","Unavailable"))
        } else if id==UPDATE_SIDEBAR {self.update_button}
        else if id==UPDATE_AUTO {
            if control_width<self.s(155){
                if self.update_auto{self.lang.t("GitHub: вкл.","GitHub: on")}else{self.lang.t("GitHub: выкл.","GitHub: off")}
            }else if self.update_auto{self.lang.t("GitHub каждый час: вкл.","Hourly GitHub: on")}else{self.lang.t("GitHub каждый час: выкл.","Hourly GitHub: off")}
        }
        else if id==MINI_TOOLS {
            if control_width<self.s(145) && self.mini_tools_caption=="Windows / Mini OS" { self.lang.t("Другие среды", "Other systems") }
            else { self.mini_tools_caption }
        } else if id == RESET && self.batch_running {
            self.lang.t("Стоп", "Stop")
        } else if id == AUTO_AV {
            auto_caption(self.lang, self.auto_av)
        } else if id == SCAN && self.auto_av {
            self.lang.t("Анализ + AV", "Inspect + AV")
        } else if nav && id == N_BEHAVIOR && control_width < self.s(120) {
            self.lang.t("Мини-ОС", "Mini-system")
        } else if !nav && control_width < self.s(96) {
            match id {
                DESKTOP_OPEN => self.lang.t("ОС…", "OS…"),
                DESKTOP_CHECK => self.lang.t("Проверить", "Check"),
                LAB_START => self.lang.t("Демо", "Demo"),
                LAB_TRANSFER => self.lang.t("Файл", "File"),
                LAB_REPORT => self.lang.t("Отчёт", "Report"),
                LAB_CHECK => "Windows",
                UPDATE_DESKTOP => self.lang.t("Пакет", "OS"),
                UPDATE_APP => self.lang.t("Обновл.", "Update"),
                _ => compact_caption_for(self.lang,id,self.show_details),
            }
        } else if !nav
            && (control_width < self.s(124)
                || (matches!(
                    id,
                    ENGINE_CHECK
                        | CLEAR_RECENT
                        | LAB_PROTOCOL_TEST
                        | DESKTOP_CHECK
                        | DESKTOP_OPEN
                        | LAB_START
                        | LAB_TRANSFER
                        | LAB_REPORT
                        | UPDATE_APP
                        | UPDATE_DESKTOP
                ) && control_width < self.s(184))
                || (id == LAB_CHECK && control_width < self.s(170))
                || (id == PICK && control_width < self.s(180))
                || (id == LAB_PROTOCOL_TEST && control_width < self.s(232))
                || (id == LAB_START && control_width < self.s(228))
                || (matches!(id,UPDATE_APP|UPDATE_DESKTOP) && control_width<self.s(218)))
        {
            compact_caption_for(self.lang, id, self.show_details)
        } else {
            caption_for(self.lang, id, self.show_details)
        };
        draw_caption(
            p.hDC,
            self.bold,
            caption,
            r,
            if disabled {
                DISABLED
            } else if primary {
                PRIMARY_INK
            } else if nav {
                blend(DIM, TEXT, weight)
            } else {
                TEXT
            },
            nav_with_icon,
        );
    }
}

fn auto_caption(l: Lang, enabled: bool) -> &'static str {
    if enabled {
        l.t("Авто AV: вкл.", "Auto AV: on")
    } else {
        l.t("Авто AV: выкл.", "Auto AV: off")
    }
}
fn caption_for(l: Lang, id: usize, details: bool) -> &'static str {
    match id {
        PICK => l.t("Выбрать файл…", "Choose file…"),
        BATCH_PICK => l.t("Пакет файлов…", "Batch files…"),
        SCAN => l.t("Анализ файла", "Inspect file"),
        N_ANALYSIS => l.t("Главная", "Home"),
        N_BEHAVIOR => l.t("Мини-система", "Mini-system"),
        N_REPORT => l.t("Отчёт", "Report"),
        N_SETTINGS => l.t("Настройки", "Settings"),
        AV => l.t("Антивирусы", "Antivirus"),
        DESKTOP_CHECK => l.t("Проверить среду", "Check environment"),
        DESKTOP_OPEN => l.t("Открыть Desktop…", "Open Desktop…"),
        LAB_CHECK => l.t("Проверить Windows", "Check Windows"),
        WINDOWS_ADVANCED => odium_fileguard::ui_labels::windows_resource(l,174),
        WINDOWS_PREPARE => if cfg!(feature="qemu-windows-clean-dev"){l.t("Windows 10…","Windows 10…")}else{l.t("Источники ISO…", "ISO sources…")},
        MINI_DEBIAN => l.t("Выбрать Linux", "Choose Linux"),
        MINI_DIAGNOSTICS => l.t("Открыть", "Open"),
        UPDATE_APP => l.t("Проверить обновления", "Check updates"),
        UPDATE_DESKTOP => l.t("Проверить пакет ОС", "Check OS package"),
        LAB_PROTOCOL_TEST => l.t("Тест протокола (не VM)", "Protocol test (not VM)"),
        LAB_START => l.t("Запустить Mini OS (демо)", "Start Mini OS demo"),
        LAB_TRANSFER => l.t("Передать файл", "Transfer file"),
        LAB_REPORT => l.t("Сохранить отчёт гостя", "Export guest report"),
        ENGINE_CHECK => l.t("Проверить наличие CLI", "Check installed CLIs"),
        CLEAR_RECENT => l.t("Очистить журнал", "Clear recent list"),
        IMPORT => l.t("Импорт VT…", "Import VT…"),
        VT_LOOKUP => l.t("Запрос VT…", "VT lookup…"),
        SAVE => l.t("Экспорт TXT…", "Export TXT…"),
        LANGUAGE => l.t("Язык…", "Language…"),
        DETAILS => {
            if details {
                l.t("Детали: включены", "Details: enabled")
            } else {
                l.t("Детали: скрыты", "Details: hidden")
            }
        }
        SETTINGS_BACK => l.t("Назад", "Back"),
        RESET => l.t("Сброс", "Clear"),
        _ => "",
    }
}
fn compact_caption_for(l: Lang, id: usize, details: bool) -> &'static str {
    match id {
        PICK => l.t("Выбрать…", "Choose…"),
        BATCH_PICK => l.t("Пакет…", "Batch…"),
        AV => l.t("AV", "AV"),
        RESET => l.t("Сбр.", "Clear"),
        SCAN => l.t("Анализ", "Inspect"),
        LANGUAGE => l.t("Язык", "Lang"),
        SAVE => l.t("TXT…", "TXT…"),
        IMPORT => l.t("Импорт VT…", "VT import…"),
        VT_LOOKUP => l.t("Запрос VT…", "VT lookup…"),
        DESKTOP_CHECK => l.t("Проверить", "Check"),
        DESKTOP_OPEN => l.t("Desktop…", "Desktop…"),
        WINDOWS_ADVANCED => l.t("Ресурсы", "Resources"),
        WINDOWS_PREPARE => if cfg!(feature="qemu-windows-clean-dev"){l.t("Windows…","Windows…")}else{l.t("ISO…", "ISO…")},
        MINI_DEBIAN => "Debian",
        MINI_DIAGNOSTICS => l.t("Открыть", "Open"),
        LAB_CHECK => l.t("Windows", "Windows"),
        UPDATE_APP => l.t("Обновления", "Updates"),
        UPDATE_DESKTOP => l.t("Пакет ОС", "OS pack"),
        LAB_PROTOCOL_TEST => l.t("Тест (не VM)", "Test (not VM)"),
        LAB_START => l.t("Mini OS (демо)", "Mini OS demo"),
        LAB_TRANSFER => l.t("Передача", "Transfer"),
        LAB_REPORT => l.t("Отчёт", "Guest report"),
        ENGINE_CHECK => l.t("Поиск CLI", "Check CLIs"),
        CLEAR_RECENT => l.t("Очистить", "Clear list"),
        DETAILS => {
            if details {
                l.t("Детали: да", "Details: on")
            } else {
                l.t("Детали: нет", "Details: off")
            }
        }
        _ => caption_for(l, id, details),
    }
}
fn page_id(p: Page) -> usize {
    match p {
        Page::Analysis => N_ANALYSIS,
        Page::Behavior => N_BEHAVIOR,
        Page::Report => N_REPORT,
        Page::Settings => N_SETTINGS,
    }
}
fn monitor_work_area(hwnd: HWND) -> RECT {
    unsafe {
        let monitor = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        let mut info: MONITORINFO = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
        if !monitor.is_null() && GetMonitorInfoW(monitor, &mut info) != 0 {
            info.rcWork
        } else {
            RECT {
                left: 0,
                top: 0,
                right: GetSystemMetrics(SM_CXSCREEN),
                bottom: GetSystemMetrics(SM_CYSCREEN),
            }
        }
    }
}
fn available_window_size(hwnd: HWND) -> (i32, i32) {
    let area = monitor_work_area(hwnd);
    (
        (area.right - area.left - 8).max(1),
        (area.bottom - area.top - 8).max(1),
    )
}
fn shortcut(hwnd: HWND, m: &MSG) -> bool {
    // Match only our window and children; dialogs use their native keys.
    if m.message != WM_KEYDOWN || (m.hwnd != hwnd && unsafe { IsChild(hwnd, m.hwnd) } == 0) {
        return false;
    }
    let (ctrl, alt) = unsafe {
        (
            GetKeyState(VK_CONTROL as i32) < 0,
            GetKeyState(VK_MENU as i32) < 0,
        )
    };
    if alt {
        return false;
    }
    let id = if ctrl {
        match m.wParam as u16 {
            0x4F => Some(PICK),
            0x53 => Some(SAVE),
            VK_RETURN => Some(SCAN),
            0x31 => Some(N_ANALYSIS),
            0x32 => Some(N_REPORT),
            0x33 => Some(N_SETTINGS),
            0x34 => Some(N_BEHAVIOR),
            _ => None,
        }
    } else if m.wParam as u16 == VK_RETURN {
        STATE.with(|s| {
            s.borrow().as_ref().and_then(|a| {
                a.ui.buttons
                    .iter()
                    .find_map(|(id, b)| (*b == m.hwnd).then_some(*id))
            })
        })
    } else {
        None
    };
    let Some(id) = id else {
        return false;
    };
    // Do not trigger repeated picker/scan/save if a key is held down.
    if (m.lParam as usize & (1 << 30)) != 0 {
        return true;
    }
    let child = STATE.with(|s| s.borrow().as_ref().and_then(|a| a.button(id)));
    if let Some(child) = child {
        if unsafe { IsWindowEnabled(child) } != 0 {
            unsafe {
                SendMessageW(hwnd, WM_COMMAND, id, child as isize);
            }
        }
    }
    true
}
#[derive(Clone, Copy)]
struct Layout {
    w: i32,
    h: i32,
    sidebar: i32,
    left: i32,
    right: i32,
    title_y: i32,
    body_top: i32,
    report_top: i32,
    bottom: i32,
    compact: bool,
    tiny: bool,
    hero_row: i32,
    settings_stride: i32,
    page: Page,
}
impl Layout {
    fn new(w: i32, h: i32, page: Page) -> Self {
        let compact = h < 560;
        let tiny = h < 440;
        let sidebar = if w >= 1050 {
            234
        } else if w >= 820 {
            198
        } else if w >= 620 {
            162
        } else if w >= 510 {
            146
        } else {
            120
        };
        let margin = if w >= 850 { 24 } else { 14 };
        let left = sidebar + margin;
        let right = (w - margin).max(left + 1);
        let title_y = if h < 350 {
            50
        } else if tiny {
            56
        } else {
            68
        };
        let body_top = if h < 350 {
            85
        } else if tiny {
            98
        } else if compact {
            126
        } else {
            144
        };
        let hero_row = body_top + if tiny { 61 } else { 70 };
        let settings_stride = if h < 350 {
            34
        } else if tiny {
            38
        } else if compact {
            44
        } else {
            57
        };
        let settings_split = Self::split_settings(right-left,h);
        let lab_split = Self::split_lab(right-left,h);
        let report_top = body_top
            + match page {
                Page::Analysis => {
                    if tiny {
                        108
                    } else {
                        128
                    }
                }
                Page::Report => {
                    if right - left >= 500 {
                        44
                    } else {
                        72
                    }
                }
                Page::Settings => settings_stride * (3 + i32::from(settings_split)) + 16,
                Page::Behavior => {
                    (if h < 350 {100} else if tiny {106} else {118})
                    + if lab_split {if tiny {38} else {44}} else {0}
                }
            };
        let bottom = h - 36;
        Self {
            w,
            h,
            sidebar,
            left,
            right,
            title_y,
            body_top,
            report_top,
            bottom,
            compact,
            tiny,
            hero_row,
            settings_stride,
            page,
        }
    }
    fn split_settings(content:i32,h:i32)->bool { content < 620 && h >= 455 }
    fn split_lab(content:i32,h:i32)->bool { content < 640 && h >= 390 }
    fn settings_group_row(&self, group:usize)->i32 {
        group as i32 + i32::from(group==2 && Self::split_settings(self.right-self.left,self.h))
    }
    fn engine_columns(&self) -> i32 {
        let content = self.right - self.left;
        let remaining = self.bottom - self.report_top;
        if self.page != Page::Settings || remaining < 210 || content < 525 {
            0
        } else if content >= 800 {
            4
        } else if remaining >= 275 {
            2
        } else {
            0
        }
    }
    fn settings_header_height(&self) -> i32 {
        match self.engine_columns() {
            4 => 94,
            2 => 142,
            _ => 42,
        }
    }
    fn engine_card(&self, i: usize) -> Option<(i32, i32, i32, i32)> {
        let columns = self.engine_columns();
        if columns == 0 || i >= ENGINE_NAMES.len() {
            return None;
        }
        let w = ((self.right - self.left - 28 - (columns - 1) * 8) / columns).max(1);
        Some((
            self.left + 14 + (i as i32 % columns) * (w + 8),
            self.report_top + 42 + (i as i32 / columns) * 48,
            w,
            42,
        ))
    }
    fn lab_columns(&self) -> i32 {
        let content = self.right - self.left;
        let remaining = self.bottom - self.report_top;
        if self.page == Page::Behavior && remaining >= 195 && content >= 510 { 3 } else { 0 }
    }
    fn lab_header_height(&self) -> i32 {
        if self.lab_columns() == 3 { 94 } else { 42 }
    }
    fn lab_card(&self, i: usize) -> Option<(i32, i32, i32, i32)> {
        let columns = self.lab_columns();
        if columns == 0 || i >= LAB_CARD_COUNT {
            return None;
        }
        let w = ((self.right - self.left - 28 - (columns - 1) * 8) / columns).max(1);
        Some((
            self.left + 14 + (i as i32 % columns) * (w + 8),
            self.report_top + 42 + (i as i32 / columns) * 48,
            w,
            42,
        ))
    }
    fn mini_tools_control(&self) -> Option<(i32,i32,i32,i32)> {
        if self.page!=Page::Behavior { return None; }
        let content=(self.right-self.left).max(1);
        let width=((content-6)/2).clamp(70,174).min(content);
        Some((self.right-width,8,width,31))
    }
    fn advanced_control(&self)->Option<(i32,i32,i32,i32)>{
        if self.page!=Page::Behavior{return None}
        let (x,y,_,h)=self.mini_tools_control()?;
        if x-self.left<=7{return None}
        let width=(x-self.left-6).clamp(1,174);
        Some((x-width-6,y,width,h))
    }
    fn control(&self, id: usize) -> Option<(i32, i32, i32, i32)> {
        let (l, r, y) = (self.left, self.right, self.body_top);
        let content = r - l;
        let nav_x = 10;
        let nav_w = (self.sidebar - 20).max(1);
        let (nav_y, nav_h, nav_stride) = if self.h < 320 {
            (54, 36, 41)
        } else {
            (65, 42, 49)
        };
        let bounds = match id {
            N_ANALYSIS => (nav_x, nav_y, nav_w, nav_h),
            N_REPORT => (nav_x, nav_y + nav_stride, nav_w, nav_h),
            N_BEHAVIOR => (nav_x, nav_y + 2 * nav_stride, nav_w, nav_h),
            N_SETTINGS => (nav_x, nav_y + 3 * nav_stride, nav_w, nav_h),
            UPDATE_SIDEBAR if self.h>=nav_y+3*nav_stride+nav_h+65 => (nav_x,self.h-62,nav_w,33),
            PICK if self.page == Page::Analysis => {
                let width = (content / 3).clamp(104, 188);
                (r - 14 - width, y + 10, width, 42)
            }
            SCAN | AV | BATCH_PICK | RESET if self.page == Page::Analysis => {
                let inner = content - 28;
                let gap = 8;
                let clear = (inner / 7).clamp(46, 104);
                let group = (inner-clear-3*gap).max(3).min(760);
                // The primary action gets slightly more space than secondary
                // checks; a tight group remains on wide monitors.
                let scan = (group*38/100).max(1);
                let av = (group*31/100).max(1);
                let batch = (group-scan-av).max(1);
                let hh = if self.tiny { 31 } else { 38 };
                match id {
                    SCAN => (l + 14, self.hero_row, scan, hh),
                    AV => (l + 14 + scan + gap, self.hero_row, av, hh),
                    BATCH_PICK => (l + 14 + scan + av + 2*gap, self.hero_row, batch, hh),
                    _ => (r - 14 - clear, self.hero_row, clear, hh),
                }
            }
            DETAILS | SAVE | IMPORT | VT_LOOKUP if self.page == Page::Report => {
                let columns = if content >= 500 { 4 } else { 2 };
                let slot = match id {
                    DETAILS => 0,
                    SAVE => 1,
                    IMPORT => 2,
                    _ => 3,
                };
                let gap = 8;
                let width = ((content - (columns - 1) * gap).max(columns) / columns).min(220);
                let height = if self.tiny { 28 } else { 32 };
                (
                    l + (slot % columns) * (width + gap),
                    y + (slot / columns) * 34,
                    width,
                    height,
                )
            }
            ENGINE_CHECK if self.page == Page::Settings => {
                let width = (content * 2 / 5).clamp(92, 174);
                (r - 13 - width, self.report_top + 5, width, 33)
            }
            LANGUAGE | DETAILS | SAVE | IMPORT | VT_LOOKUP | CLEAR_RECENT | AUTO_AV | UPDATE_APP | UPDATE_AUTO
                if self.page == Page::Settings =>
            {
                let split = Self::split_settings(content,self.h);
                let (row, slot, columns) = match id {
                    LANGUAGE => (0, 0, 2),
                    DETAILS => (0, 1, 2),
                    SAVE => (1, 0, if split{2}else{4}),
                    IMPORT => (1, 1, if split{2}else{4}),
                    VT_LOOKUP if split => (2,0,2),
                    CLEAR_RECENT if split => (2,1,2),
                    VT_LOOKUP => (1, 2, 4),
                    CLEAR_RECENT => (1, 3, 4),
                    AUTO_AV => (self.settings_group_row(2), 0, 3),
                    UPDATE_AUTO => (self.settings_group_row(2), 1, 3),
                    _ => (self.settings_group_row(2), 2, 3),
                };
                let col = ((content - 28).min(920) - (columns - 1) * 10).max(columns) / columns;
                let dy = if self.compact { 4 } else { 21 };
                let hh = if self.tiny {
                    30
                } else if self.compact {
                    34
                } else {
                    34
                };
                (
                    l + 14 + slot * (col + 10),
                    y + row * self.settings_stride + dy,
                    col,
                    hh,
                )
            }
            LAB_PROTOCOL_TEST if self.page == Page::Behavior => {
                let width = (content * 2 / 5).clamp(108, 198);
                (r - 13 - width, self.report_top + 5, width, 33)
            }
            DESKTOP_CHECK if self.page == Page::Behavior => {
                let width = (content / 3).clamp(98, 188);
                (
                    r - 14 - width,
                    y + 8,
                    width,
                    if self.tiny { 32 } else { 36 },
                )
            }
            DESKTOP_OPEN | LAB_START | LAB_CHECK | UPDATE_DESKTOP if self.page == Page::Behavior => {
                let split=Self::split_lab(content,self.h);
                let columns=if split{2}else{4};
                let width=((content-28-(columns-1)*8)/columns).clamp(1,270);
                let slot=match id {
                    DESKTOP_OPEN=>0,
                    UPDATE_DESKTOP=>1,
                    LAB_START=>2,
                    _=>3,
                };
                let hh=if self.tiny{30}else{36};
                let row=if self.tiny{y+53}else{y+59};
                (l+14+(slot%columns)*(width+8),row+(slot/columns)*(hh+8),width,hh)
            }
            _ => return None,
        };
        Some(bounds)
    }
}

// Animated hover only: no simulated scan progress, no continuous animations.
// The idle timer is stopped when every transition has reached its target.
struct HoverTransition {
    hwnd: HWND,
    start: f32,
    target: f32,
    since: Instant,
}
impl HoverTransition {
    fn value(&self) -> f32 {
        let t = (self.since.elapsed().as_secs_f32() / 0.14).clamp(0.0, 1.0);
        self.start + (self.target - self.start) * t * (2.0 - t)
    }
    fn finished(&self) -> bool {
        (self.value() - self.target).abs() < 0.002
    }
}
fn hover_value(hwnd: HWND) -> f32 {
    HOVER_TRACK.with(|v| {
        v.borrow()
            .iter()
            .find(|e| e.hwnd == hwnd)
            .map_or(0.0, |e| e.value())
    })
}
fn animation_allowed() -> bool {
    let mut allowed: BOOL = 0;
    unsafe {
        SystemParametersInfoW(
            SPI_GETCLIENTAREAANIMATION,
            0,
            (&mut allowed as *mut BOOL).cast(),
            0,
        ) != 0
            && allowed != 0
    }
}
fn move_hover(hwnd: HWND, parent: HWND, on: bool) {
    let target = if on { 1.0 } else { 0.0 };
    let already = HOVER_TRACK.with(|v| {
        let v = v.borrow();
        v.iter()
            .find(|e| e.hwnd == hwnd)
            .map_or(!on, |e| e.target == target)
    });
    if already {
        return;
    }
    let enabled = animation_allowed();
    let changed = HOVER_TRACK.with(|v| {
        let mut v = v.borrow_mut();
        let start = v.iter().find(|e| e.hwnd == hwnd).map_or(0.0, |e| e.value());
        if v.iter().any(|e| e.hwnd == hwnd && e.target == target)
            || (start == target && target == 0.0)
        {
            return false;
        }
        v.retain(|e| e.hwnd != hwnd);
        if enabled || on {
            v.push(HoverTransition {
                hwnd,
                start: if enabled { start } else { target },
                target,
                since: Instant::now(),
            });
        }
        true
    });
    if changed {
        unsafe {
            if enabled && SetTimer(parent, 2, 16, None) == 0 {
                HOVER_TRACK.with(|v| {
                    for e in v.borrow_mut().iter_mut() {
                        e.start = e.target;
                    }
                });
            }
            InvalidateRect(hwnd, null(), 0);
        }
    }
}
fn tick_hover(parent: HWND) {
    let animate = animation_allowed();
    let (children, active) = HOVER_TRACK.with(|v| {
        let mut v = v.borrow_mut();
        let mut children = Vec::new();
        let mut active = false;
        for e in v.iter_mut() {
            if !animate {
                e.start = e.target;
            }
            children.push(e.hwnd);
            active |= !e.finished();
        }
        v.retain(|e| !(e.finished() && e.target == 0.0));
        (children, active)
    });
    unsafe {
        for child in children {
            InvalidateRect(child, null(), 0);
        }
        if !active {
            KillTimer(parent, 2);
        }
    }
}
fn blend(a: u32, b: u32, t: f32) -> u32 {
    let channel = |shift: u32| {
        let from = ((a >> shift) & 0xff) as f32;
        let to = ((b >> shift) & 0xff) as f32;
        (from + (to - from) * t).round() as u32
    };
    rgb(channel(0), channel(8), channel(16))
}
unsafe extern "system" fn button_subclass(
    hwnd: HWND,
    m: u32,
    w: WPARAM,
    l: LPARAM,
    _: usize,
    parent: usize,
) -> LRESULT {
    match m {
        WM_MOUSEMOVE => {
            let mut track = TRACKMOUSEEVENT {
                cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
                dwFlags: TME_LEAVE,
                hwndTrack: hwnd,
                dwHoverTime: 0,
            };
            if unsafe { TrackMouseEvent(&mut track) } != 0 {
                move_hover(hwnd, parent as HWND, true);
            }
        }
        WM_MOUSELEAVE => move_hover(hwnd, parent as HWND, false),
        WM_ENABLE | WM_SHOWWINDOW if w == 0 => move_hover(hwnd, parent as HWND, false),
        WM_NCDESTROY => {
            HOVER_TRACK.with(|v| v.borrow_mut().retain(|e| e.hwnd != hwnd));
            unsafe {
                RemoveWindowSubclass(hwnd, Some(button_subclass), 2);
            }
        }
        _ => {}
    }
    unsafe { DefSubclassProc(hwnd, m, w, l) }
}

#[cfg(test)]
mod live_progress_tests {
    use super::*;

    #[test]
    fn glyph_ink_baseline_centers_inside_frame_at_common_dpi() {
        for dpi in [96_u32, 120, 144, 192] {
            let h = scale(dpi, 38);
            let top = scale(dpi, 11);
            let bottom = -scale(dpi, 3);
            let bounds = RECT {
                left: 0,
                right: scale(dpi, 140),
                top: 0,
                bottom: h,
            };
            let baseline = centered_baseline(bounds, top, bottom);
            let ink_y_top = baseline - top;
            let ink_y_bottom = baseline - bottom;
            assert!((ink_y_top - (h - ink_y_bottom)).abs() <= 1);
            assert!(ink_y_top >= 0 && ink_y_bottom <= h);
        }
    }
    #[test]
    fn navigation_has_four_distinct_destinations_and_reduced_motion_is_immediate() {
        let still = NavMotion {
            from: Page::Analysis,
            to: Page::Behavior,
            started: Instant::now(),
            animated: false,
        };
        assert_eq!(still.highlight(Page::Analysis), 0.0);
        assert_eq!(still.highlight(Page::Settings), 0.0);
        assert_eq!(still.highlight(Page::Report), 0.0);
        assert_eq!(still.highlight(Page::Behavior), 1.0);
        assert_eq!(nav_page(Page::Behavior) as u8, Page::Behavior as u8);
        assert_eq!(page_id(Page::Behavior), N_BEHAVIOR);
        let settled = NavMotion {
            from: Page::Settings,
            to: Page::Report,
            started: Instant::now() - std::time::Duration::from_millis(230),
            animated: true,
        };
        assert_eq!(settled.highlight(Page::Settings), 0.0);
        assert_eq!(settled.highlight(Page::Report), 1.0);
    }
    #[test]
    fn auto_control_and_lab_are_in_settings_and_sidebar_respectively() {
        for (w, h) in [(720, 480), (1366, 768), (584, 396), (480, 340)] {
            let g = Layout::new(w, h, Page::Settings);
            let (x, y, width, height) = g.control(AUTO_AV).unwrap();
            let (nx, ny, nw, nh) = g.control(N_BEHAVIOR).unwrap();
            assert!(nx + nw <= g.sidebar && ny + nh <= g.bottom);
            assert!(x >= g.left && y >= g.body_top && y + height < g.report_top);
            assert!(width > 0);
            assert!(g.control(LAB_CHECK).is_none());
            assert!(g.control(LAB_PROTOCOL_TEST).is_none());
        }
        assert!(
            AvRequest::SkippedKnown
                .label(Lang::En, true)
                .contains("No additional copy")
        );
        assert!(auto_caption(Lang::En, false).ends_with("off"));
    }
    #[test]
    fn lab_controls_are_distinct_bounded_and_never_enable_guest_actions() {
        let overlap = |a: (i32, i32, i32, i32), b: (i32, i32, i32, i32)| {
            a.0 < b.0 + b.2 && b.0 < a.0 + a.2 && a.1 < b.1 + b.3 && b.1 < a.1 + a.3
        };
        let nav_ids = [N_ANALYSIS, N_REPORT, N_BEHAVIOR, N_SETTINGS];
        let lab_ids = [
            DESKTOP_CHECK,
            DESKTOP_OPEN,
            LAB_CHECK,
            LAB_START,
            LAB_PROTOCOL_TEST,
            UPDATE_DESKTOP,
        ];
        for (w, h) in [
            (420, 320),
            (480, 340),
            (584, 396),
            (640, 460),
            (720, 480),
            (900, 600),
            (1152, 720),
            (1366, 768),
            (1920, 1080),
        ] {
            for page in [Page::Analysis, Page::Report, Page::Settings, Page::Behavior] {
                let g = Layout::new(w, h, page);
                for (i, id) in nav_ids.iter().enumerate() {
                    let r = g.control(*id).unwrap();
                    assert!(
                        r.0 >= 0 && r.1 >= 48 && r.0 + r.2 <= g.sidebar && r.1 + r.3 <= g.bottom
                    );
                    for other in &nav_ids[i + 1..] {
                        assert!(!overlap(r, g.control(*other).unwrap()));
                    }
                }
                if page != Page::Behavior {
                    assert!(lab_ids.iter().all(|id| g.control(*id).is_none()));
                    continue;
                }
                assert!(g.control(LAB_TRANSFER).is_none() && g.control(LAB_REPORT).is_none());
                for (i, id) in lab_ids.iter().enumerate() {
                    let r = g.control(*id).unwrap();
                    assert!(r.0 >= g.left && r.0 + r.2 <= g.right && r.2 > 0);
                    if *id == LAB_PROTOCOL_TEST {
                        assert!(r.1 >= g.report_top && r.1 + r.3 <= g.report_top + 42);
                    } else {
                        assert!(r.1 >= g.body_top && r.1 + r.3 <= g.report_top - 12);
                    }
                    for other in &lab_ids[i + 1..] {
                        assert!(!overlap(r, g.control(*other).unwrap()));
                    }
                }
                let cards: Vec<_> = (0..LAB_CARD_COUNT).filter_map(|i| g.lab_card(i)).collect();
                assert!(cards.is_empty() || cards.len() == LAB_CARD_COUNT);
                assert!(g.report_top + g.lab_header_height() < g.bottom);
                for (i, r) in cards.iter().enumerate() {
                    assert!(r.0 >= g.left && r.0 + r.2 <= g.right && r.2 > 0);
                    assert!(
                        r.1 >= g.report_top + 42
                            && r.1 + r.3 <= g.report_top + g.lab_header_height() - 4
                    );
                    for other in &cards[i + 1..] {
                        assert!(!overlap(*r, *other));
                    }
                }
            }
        }
        assert!(
            [LAB_TRANSFER, LAB_REPORT]
                .into_iter()
                .all(guest_control)
        );
        assert!(!guest_control(LAB_START) && !guest_control(LAB_CHECK) && !guest_control(LAB_PROTOCOL_TEST));
    }
    #[test]
    fn centered_debian_and_secondary_navigation_do_not_overlap() {
        for w in [420,480,584,640,720,900,1152,1366,1920] {
            for h in [320,340,396,460,480,600,720,768,1080] {
                let g=Layout::new(w,h,Page::Behavior);
                let p=dp::Layout::new(g.left,g.right,g.h);
                let (x,y,bw,bh)=p.button;
                let (tx,ty,tw,th)=g.mini_tools_control().unwrap();
                assert!(tx>=g.left && tx+tw<=g.right && ty+th<=48);
                let (ax,ay,aw,ah)=g.advanced_control().unwrap();
                assert!(ax>=g.left && ax+aw+6<=tx && ay+ah<=48 && aw>=1);
                assert!(p.y>=54 && tx+tw<=g.right && ty+th<p.y);
                assert!(p.x>=g.left && p.x+p.width<=g.right);
                assert!(x>=p.x && x+bw<=p.x+p.width && y+bh<=g.bottom);
            }
        }
        assert!(Layout::new(900,600,Page::Analysis).mini_tools_control().is_none());
    }
    #[test]
    fn desktop_validation_is_independent_and_fail_closed() {
        assert!(!DesktopCheckState::Unchecked.can_open());
        assert!(!DesktopCheckState::Checking.can_open());
        assert!(!DesktopCheckState::Interrupted.can_open());
        for state in [DesktopReadiness::RuntimeUnavailable, DesktopReadiness::MediaUnavailable, DesktopReadiness::RamUnavailable] {
            let status = DesktopCheckState::checked(state, vec![2304]);
            assert!(!status.can_open());
        }
        assert!(!DesktopCheckState::checked(DesktopReadiness::Ready, vec![]).can_open());
        assert!(!DesktopCheckState::checked(DesktopReadiness::Ready, vec![0]).can_open());
        assert!(!DesktopCheckState::checked(DesktopReadiness::Ready, vec![2304, 0]).can_open());
        assert!(!DesktopCheckState::checked(DesktopReadiness::Ready, vec![8193]).can_open());
        assert!(!DesktopCheckState::checked(DesktopReadiness::Ready, vec![2305]).can_open());
        let all = DesktopCheckState::checked(DesktopReadiness::Ready, (MIN_RAM..=MAX_RAM).step_by(STEP as usize).collect());
        assert!(all.can_open());
        assert!(all.description(Lang::En).contains("2048–8192 MiB step 256"));
        let ready = DesktopCheckState::checked(DesktopReadiness::Ready, vec![4096, 2304, 2304]);
        assert!(ready.can_open());
        assert!(ready.description(Lang::En).contains("2304, 4096 MiB"));
        assert!(ready.description(Lang::En).contains("not proof of guest boot or isolation security"));
        assert!(guest_control(LAB_TRANSFER) && guest_control(LAB_REPORT));
        let report = lab_workspace_contents(Lang::En, &ready, LabCheckState::Unchecked, None, LabCheckState::Unchecked, None);
        assert!(report.contains("No behavioral observations exist"));
        assert!(report.contains("No file has been transferred"));
        assert!(report.contains("WINDOWS · BEHAVIORAL LAB (UNAVAILABLE)"));
    }
    #[test]
    fn every_host_evidence_state_stays_fail_closed() {
        let mut evidence = HostEvidence {
            slat_reported: true,
            firmware_virtualization_reported: true,
            hyper_v_service: lab::HyperVService::Running,
            whp: lab::Whp::CapabilityQueryFailed(0x80070005_u32 as i32),
            native_architecture: lab::NativeArchitecture::X64,
            elapsed_ms: 1,
        };
        assert!(
            lab_block_reason(Lang::En, LabCheckState::Completed, Some(evidence))
                .contains("0x80070005")
        );
        evidence.whp = lab::Whp::HypervisorReported;
        assert!(
            lab_block_reason(Lang::En, LabCheckState::Completed, Some(evidence))
                .contains("does not verify a guest")
        );
        for state in [
            LabCheckState::Unchecked,
            LabCheckState::Checking,
            LabCheckState::Interrupted,
            LabCheckState::Completed,
        ] {
            let report = lab_workspace_contents(
                Lang::En,
                &DesktopCheckState::Unchecked,
                state,
                Some(evidence),
                LabCheckState::Unchecked,
                None,
            );
            assert!(report.contains("No file has been transferred"));
            assert!(report.contains("No isolated Windows guest events have been received"));
            assert!(report.contains("No behavioral observations exist"));
            assert!(report.contains("HOST DIAGNOSTICS (NOT GUEST LOG)"));
        }
    }
    #[test]
    fn windows_guest_policy_in_ui_is_measured_and_fail_closed() {
        let evidence=HostEvidence {
            slat_reported:true, firmware_virtualization_reported:true,
            hyper_v_service:lab::HyperVService::Running,
            whp:lab::Whp::CapabilityQueryFailed(0x80070005_u32 as i32),
            native_architecture:lab::NativeArchitecture::X64,elapsed_ms:1,
        };
        for state in [LabCheckState::Unchecked, LabCheckState::Checking,
            LabCheckState::Interrupted, LabCheckState::Completed] {
            let a=windows_guest_assessment(state,Some(evidence));
            assert!(!a.may_stage_official_media && !a.may_request_clean_install);
            assert!(!a.may_enable_host_features && !a.may_restart_host && !a.malware_execution_enabled);
            assert!(!a.local_official_iso_verified);
            assert!(a.host_blockers.contains(&wgp::Blocker::SupportedBackendUnverified));
            assert!(a.media_blockers.contains(&wgp::Blocker::LicenseUnavailable));
            assert!(windows_guest_policy_text(Lang::En,state,Some(evidence)).contains(wgp::MS_ISO_LANDING));
        }
        assert_eq!(windows_guest_card_status(Lang::En,LabCheckState::Completed,Some(evidence)),"WHP: access denied");
        assert_eq!(windows_guest_card_status(Lang::En,LabCheckState::Unchecked,Some(evidence)),"Not checked");
    }
    #[test]
    fn inert_protocol_report_does_not_create_guest_evidence() {
        let model = protocol_model::run_fixed_demo(protocol_model::Fixture::TrainingMarker);
        assert_eq!(
            model.detection(),
            Some(protocol_model::Detection::TrainingMarker)
        );
        assert_eq!(model.failure(), None);
        assert!(model.model_buffer_cleared());
        assert!(!model.logs().is_empty());
        let report = lab_workspace_contents(
            Lang::En,
            &DesktopCheckState::Unchecked,
            LabCheckState::Unchecked,
            None,
            LabCheckState::Completed,
            Some(&model),
        );
        assert!(report.contains("PROTOCOL SELF-TEST (NOT A VM)"));
        assert!(report.contains("Training marker 0042 observed. NOT malware"));
        assert!(report.contains("Timestamps are logical"));
        assert!(report.contains("No isolated Windows guest events have been received"));
        assert!(report.contains("No file has been transferred"));
        assert!(report.contains(
            "Actual VM, OS, virtual disk disposal and external file execution were not tested."
        ));
    }
    #[test]
    fn readiness_distinguishes_discovery_from_scan_outcomes() {
        let labels = [Lang::Ru, Lang::En];
        for language in labels {
            for i in 0..4 {
                let initial = EngineReadiness::Unchecked.label(language, i);
                let search = EngineReadiness::Checking.label(language, i);
                let found = EngineReadiness::Checked([true; 4]).label(language, i);
                let missing = EngineReadiness::Checked([false; 4]).label(language, i);
                let interrupted = EngineReadiness::Interrupted.label(language, i);
                let unique = [initial, search, found, missing, interrupted]
                    .into_iter()
                    .collect::<std::collections::BTreeSet<_>>();
                assert_eq!(unique.len(), 5);
            }
        }
        let state = EngineReadiness::Checked([true, false, true, false]);
        assert_eq!(state.label(Lang::En, 0), "Candidate path found");
        assert_eq!(state.label(Lang::En, 1), "Not found / inaccessible");
        assert_eq!(state.label(Lang::En, 2), "Candidate path found");
        assert_eq!(state.label(Lang::En, 3), "Not found / inaccessible");
        assert_eq!(EngineReadiness::default(), EngineReadiness::Unchecked);
    }

    #[test]
    fn settings_controls_and_engine_cards_have_nonoverlapping_layouts() {
        let overlap = |a: (i32, i32, i32, i32), b: (i32, i32, i32, i32)| {
            a.0 < b.0 + b.2 && b.0 < a.0 + a.2 && a.1 < b.1 + b.3 && b.1 < a.1 + a.3
        };
        let ids = [
            LANGUAGE,
            DETAILS,
            SAVE,
            IMPORT,
            VT_LOOKUP,
            CLEAR_RECENT,
            AUTO_AV,
            ENGINE_CHECK,
            UPDATE_APP,
        ];
        for (w, h) in [
            (480, 340),
            (584, 396),
            (640, 460),
            (720, 480),
            (900, 600),
            (1152, 720),
            (1366, 768),
            (1920, 1080),
        ] {
            let g = Layout::new(w, h, Page::Settings);
            for (index, id) in ids.iter().enumerate() {
                let rect = g.control(*id).expect("settings control missing");
                assert!(rect.0 >= g.left && rect.0 + rect.2 <= g.right);
                let bottom = if *id == ENGINE_CHECK {
                    g.report_top + 42
                } else {
                    g.report_top
                };
                assert!(rect.1 + rect.3 <= bottom);
                for other in &ids[index + 1..] {
                    assert!(!overlap(rect, g.control(*other).unwrap()));
                }
            }
            let cards: Vec<_> = (0..4).filter_map(|i| g.engine_card(i)).collect();
            assert!(cards.is_empty() || cards.len() == 4);
            assert!(g.report_top + g.settings_header_height() < g.bottom);
            for (index, rect) in cards.iter().enumerate() {
                assert!(rect.0 >= g.left && rect.0 + rect.2 <= g.right);
                assert!(rect.1 >= g.report_top + 42);
                assert!(rect.1 + rect.3 + 4 < g.report_top + g.settings_header_height());
                assert!(rect.2 >= 180);
                for other in &cards[index + 1..] {
                    assert!(!overlap(*rect, *other));
                }
            }
            for page in [Page::Analysis, Page::Report, Page::Behavior] {
                let other = Layout::new(w, h, page);
                assert!(other.control(ENGINE_CHECK).is_none());
                assert!(other.control(CLEAR_RECENT).is_none());
                assert!(other.engine_card(0).is_none());
            }
        }
    }

    #[test]
    fn home_actions_fit_and_split_layouts_preserve_access_to_updates() {
        let overlap=|a:(i32,i32,i32,i32),b:(i32,i32,i32,i32)|
            a.0<b.0+b.2&&b.0<a.0+a.2&&a.1<b.1+b.3&&b.1<a.1+a.3;
        for (w,h) in [(420,320),(480,340),(584,396),(640,460),(720,480),(820,520),(900,600),(1200,780),(1920,1080)] {
            let home=Layout::new(w,h,Page::Analysis);
            let controls=[PICK,SCAN,AV,BATCH_PICK,RESET].map(|id|home.control(id).unwrap());
            for (i,a) in controls.iter().enumerate() {
                assert!(a.0>=home.left && a.0+a.2<=home.right && a.1>=home.body_top && a.1+a.3<=home.report_top-12);
                assert!(a.2>0 && a.3>0);
                for b in &controls[i+1..] {assert!(!overlap(*a,*b));}
            }
            let settings=Layout::new(w,h,Page::Settings);
            let mini=Layout::new(w,h,Page::Behavior);
            assert!(settings.control(UPDATE_APP).is_some()&&settings.control(UPDATE_DESKTOP).is_none());
            assert!(mini.control(UPDATE_DESKTOP).is_some()&&mini.control(UPDATE_APP).is_none());
            if Layout::split_settings(settings.right-settings.left,h) {
                assert!(settings.control(VT_LOOKUP).unwrap().1>settings.control(SAVE).unwrap().1);
            }
            if Layout::split_lab(mini.right-mini.left,h) {
                assert_eq!(mini.control(DESKTOP_OPEN).unwrap().1,mini.control(UPDATE_DESKTOP).unwrap().1);
                assert!(mini.control(LAB_START).unwrap().1>mini.control(DESKTOP_OPEN).unwrap().1);
                assert!(mini.control(LAB_CHECK).unwrap().1>mini.control(DESKTOP_OPEN).unwrap().1);
            }
        }
    }
    #[test]
    fn report_actions_fit_and_vt_request_labels_do_not_claim_clean() {
        let ids = [DETAILS, SAVE, IMPORT, VT_LOOKUP];
        for (w, h) in [
            (420, 320),
            (520, 380),
            (640, 440),
            (820, 520),
            (1200, 780),
            (1920, 1080),
        ] {
            let g = Layout::new(w, h, Page::Report);
            let controls: Vec<_> = ids.iter().map(|id| g.control(*id).unwrap()).collect();
            for (i, x) in controls.iter().enumerate() {
                assert!(x.0 >= g.left && x.0 + x.2 <= g.right);
                assert!(x.1 >= g.body_top && x.1 + x.3 <= g.report_top);
                for y in &controls[i + 1..] {
                    assert!(
                        !(x.0 < y.0 + y.2 && y.0 < x.0 + x.2 && x.1 < y.1 + y.3 && y.1 < x.1 + x.3)
                    );
                }
            }
            assert!(g.report_top + 42 < g.bottom);
        }
        for state in [
            VtRequest::NotRequested,
            VtRequest::Requested,
            VtRequest::Complete,
            VtRequest::Failed(LookupError::NotFound),
            VtRequest::Interrupted,
        ] {
            assert!(
                state
                    .context(Lang::En)
                    .contains("Absence of a response does not establish safety")
            );
        }
        assert!(
            VtRequest::Failed(LookupError::NotFound)
                .context(Lang::En)
                .contains("404")
        );
    }

    #[test]
    fn batch_rows_track_real_results_and_stop_without_false_success() {
        let paths: Vec<PathBuf> = (0..odium_fileguard::paths::MAX_BATCH_FILES)
            .map(|i| PathBuf::from(format!("note-{i}.txt")))
            .collect();
        assert!(BatchReport::new(&[]).is_none());
        let mut too_many = paths.clone();
        too_many.push("extra.txt".into());
        assert!(BatchReport::new(&too_many).is_none());
        let mut batch = BatchReport::new(&paths).unwrap();
        assert_eq!(batch.counts(), [0, 0, 0, 0, 0, 8, 0]);
        // A result not preceded by a start event is ignored.
        assert!(batch.completed(7, Err("unexpected".into())).is_none());
        assert_eq!(batch.counts()[5], 8);
        batch.start(0);
        batch.completed(
            0,
            Ok(BatchEvidence {
                name: "note-0.txt".into(),
                sha256: "a".repeat(64),
                bytes: 10,
                kind: "Text".into(),
                level: EvidenceLevel::Insufficient,
                known: None,
            }),
        );
        batch.start(1);
        batch.completed(1, Err("regular file required".into()));
        batch.start(2);
        batch.stop();
        assert!(batch.cancel.load(Ordering::Acquire));
        assert!(batch.stop_requested);
        batch.completed(
            2,
            Ok(BatchEvidence {
                name: "note-2.txt".into(),
                sha256: "b".repeat(64),
                bytes: 12,
                kind: "Text".into(),
                level: EvidenceLevel::Insufficient,
                known: None,
            }),
        );
        batch.finish(true);
        assert_eq!(batch.counts(), [2, 1, 5, 0, 0, 0, 0]);
        let en = batch.render(Lang::En);
        let ru = batch.render(Lang::Ru);
        assert!(en.contains("Static inspection failed; no verdict"));
        assert!(en.contains("Vendor antivirus scans, VirusTotal and file execution are disabled"));
        assert_eq!(en.matches("Skipped after cancellation").count(), 5);
        assert!(ru.contains("Пропущен после остановки"));
        let mut lost = BatchReport::new(&paths).unwrap();
        lost.start(0);
        lost.finish(false);
        assert_eq!(lost.counts(), [0, 0, 0, 8, 0, 0, 0]);
        assert!(
            lost.render(Lang::En)
                .contains("Interrupted without a result")
        );
    }
    #[test]
    fn batch_home_controls_do_not_overlap() {
        let ids = [SCAN, AV, BATCH_PICK, RESET];
        for (w, h) in [
            (420, 320),
            (480, 340),
            (584, 396),
            (640, 460),
            (820, 520),
            (1200, 780),
            (1920, 1080),
        ] {
            let g = Layout::new(w, h, Page::Analysis);
            let rects: Vec<_> = ids.iter().map(|id| g.control(*id).unwrap()).collect();
            for (i, a) in rects.iter().enumerate() {
                assert!(a.0 >= g.left && a.0 + a.2 <= g.right);
                assert!(a.1 >= g.body_top && a.1 + a.3 <= g.report_top);
                for b in &rects[i + 1..] {
                    assert!(
                        !(a.0 < b.0 + b.2 && b.0 < a.0 + a.2 && a.1 < b.1 + b.3 && b.1 < a.1 + a.3)
                    );
                }
            }
        }
    }

    #[test]
    fn recent_session_list_is_bounded_and_deduplicates_completed_inspections() {
        let mut history = RecentChecks::default();
        assert!(history.entries.is_empty());
        for n in 0..7 {
            history.record_metadata(&format!("file-{n}.txt"), &format!("{n:064x}"), n);
        }
        assert_eq!(history.entries.len(), 5);
        assert_eq!(history.entries[0].name, "file-6.txt");
        assert_eq!(history.entries[4].name, "file-2.txt");
        history.record_metadata("file-3.txt", &format!("{:064x}", 3), 3);
        assert_eq!(history.entries.len(), 5);
        assert_eq!(history.entries[0].name, "file-3.txt");
        assert_eq!(
            history
                .entries
                .iter()
                .filter(|e| e.name == "file-3.txt")
                .count(),
            1
        );
        history.entries.clear();
        assert!(history.entries.is_empty());
    }

    #[test]
    fn automatic_start_fails_closed_for_cross_instance_revocation() {
        for captured in [false, true] {
            for session in [false, true] {
                for persisted in [None, Some(false), Some(true)] {
                    assert_eq!(
                        automatic_permitted(captured, session, persisted),
                        captured && session && persisted == Some(true),
                    );
                }
            }
        }
        // A captured ON in A cannot start after B saves OFF, and a local
        // OFF cannot start just because another instance later saves ON.
        assert!(!automatic_permitted(true, true, Some(false)));
        assert!(!automatic_permitted(true, true, None));
        assert!(!automatic_permitted(false, true, Some(true)));
        assert!(!automatic_permitted(true, false, Some(true)));
        assert!(
            AvRequest::SkippedConsent
                .label(Lang::En, false)
                .contains("No scan copy")
        );
        assert!(
            AvRequest::SkippedConsent
                .label(Lang::Ru, false)
                .contains("отключено")
        );
    }
    #[test]
    fn request_states_do_not_imply_a_scan_or_safety() {
        assert!(
            AvRequest::NotRequested
                .label(Lang::En, false)
                .contains("not requested")
        );
        assert!(
            AvRequest::NotRequested
                .label(Lang::En, true)
                .contains("optional")
        );
        assert!(
            AvRequest::Requested
                .label(Lang::En, false)
                .contains("in progress")
        );
        assert!(
            AvRequest::Interrupted
                .label(Lang::En, false)
                .contains("incomplete")
        );
        assert!(
            AvRequest::Finished
                .label(Lang::En, false)
                .contains("does not establish file safety")
        );
    }
    #[test]
    fn progress_uses_four_distinct_real_outcomes_and_never_claims_pending_results() {
        let mut live = AvLive::new();
        assert_eq!(live.count(), 0);
        live.accept(Progress::Discovering);
        live.accept(Progress::CheckingDefender);
        assert_eq!(live.pending_label(0, Lang::En, "resolved"), "checking");
        assert_eq!(
            live.pending_label(1, Lang::En, "resolved"),
            "awaiting result"
        );
        live.accept(Progress::DefenderDone(Defender::Unavailable));
        assert_eq!(live.count(), 1);
        assert_eq!(
            live.pending_label(0, Lang::En, "unavailable"),
            "unavailable"
        );
        live.accept(Progress::DefenderDone(Defender::Unavailable));
        assert_eq!(live.count(), 1);
        live.accept(Progress::CheckingClam);
        assert_eq!(
            live.pending_label(1, Lang::Ru, "не запускался"),
            "проверка выполняется"
        );
        live.accept(Progress::ClamDone(Clam::TimedOut));
        assert_eq!(live.count(), 2);
        assert_eq!(live.pending_label(1, Lang::En, "timed out"), "timed out");
        live.accept(Progress::CheckingEset);
        assert_eq!(live.count(), 2);
        live.accept(Progress::EsetDone(Eset::Incomplete));
        assert_eq!(live.count(), 3);
        assert_eq!(live.pending_label(2, Lang::En, "incomplete"), "incomplete");
        assert_eq!(
            live.pending_label(3, Lang::En, "resolved"),
            "awaiting result"
        );
        live.accept(Progress::CheckingDrWeb);
        assert_eq!(live.pending_label(3, Lang::En, "resolved"), "checking");
        live.accept(Progress::DrWebDone(DrWeb::Unavailable));
        assert_eq!(live.count(), 4);
        assert_eq!(
            live.pending_label(3, Lang::En, "unavailable"),
            "unavailable"
        );
    }
}

#[cfg(feature="desktop-qa")]
pub fn run_fixed_desktop_qa()->Result<(),String>{desktop_win::qa_run()}

#[cfg(feature="desktop-qa")]
pub fn run_fixed_desktop_selftest()->Result<(),String>{desktop_win::qa_selftest()}

#[cfg(feature="qemu-windows-clean-qa")]
pub fn run_fixed_whpx_bios_qa()->std::io::Result<()>{qemu_clean_rt::fixed_bios_smoke()}

#[cfg(feature="qemu-windows-clean-qa")]
pub fn run_fixed_whpx_ingress_qa()->std::io::Result<()>{qemu_clean_rt::fixed_ingress_smoke()}


#[cfg(feature="qemu-windows-clean-qa")]
pub fn run_official_whpx_iso_probe(path:&std::path::Path,media:odium_fileguard::windows_guest_plan::MediaKey,firmware:odium_fileguard::windows_optical_diag::Firmware,mode:odium_fileguard::windows_optical_prompt::Mode)->std::io::Result<std::path::PathBuf>{qemu_clean_rt::official_iso_boot_probe(path,media,firmware,mode)}

#[cfg(feature="debian-whpx-ingress-qa")]
pub fn run_fixed_debian_whpx_ingress_qa()->std::io::Result<std::path::PathBuf>{
 desktop_win::rt::fixed_debian_whpx_ingress_qa()
}

#[cfg(feature="debian-whpx-live-menu-qa")]
pub fn run_fixed_debian_whpx_live_menu_qa()->std::io::Result<std::path::PathBuf>{
 desktop_win::rt::fixed_debian_whpx_live_menu_qa()
}
