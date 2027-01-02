//! Original native Win32 installer front-end; no installer engine or web view.
use crate::{
    core::{
        INSTALL_FOLDER, Lang, MIN_READABLE_DPI, PREVIOUS_KEYS, PRIOR_PAGE_SIZE, UI_HEIGHT, UI_WIDTH, VERSION,
        completed_steps, destination_field_geometry, fit_layout_dpi, prior_card_geometry, prior_page_count,
        prior_version_label, prior_view_index, scale_ui,
    },
    native::{self, InstallOptions, Old, Outcome, wide},
};
use std::{
    cell::RefCell,
    path::PathBuf,
    ptr::{null, null_mut},
    sync::mpsc,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Globalization::GetUserDefaultUILanguage,
    Graphics::{Dwm::DwmSetWindowAttribute, Gdi::*},
    System::LibraryLoader::GetModuleHandleW,
    UI::{
        Controls::{DRAWITEMSTRUCT, EM_LIMITTEXT, EM_SETMARGINS, ODS_DISABLED, ODS_FOCUS, ODS_SELECTED},
        HiDpi::{
            AdjustWindowRectExForDpi, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForWindow,
            SetProcessDpiAwarenessContext,
        },
        Input::KeyboardAndMouse::{EnableWindow,GetFocus,SetFocus},
        WindowsAndMessaging::*,
    },
};
const W: i32 = UI_WIDTH;
const H: i32 = UI_HEIGHT;
const WINDOW_STYLE: u32 =
    WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
const BLACK: u32 = rgb(0, 0, 0);
const PANEL: u32 = rgb(15, 15, 15);
const LINE: u32 = rgb(46, 46, 46);
const WHITE: u32 = rgb(242, 242, 242);
const DIM: u32 = rgb(169, 169, 169);
const RED: u32 = rgb(221, 107, 111);
const HOVER: u32 = rgb(30, 30, 30);
const FOCUS: u32 = rgb(192, 192, 192);
const RU: usize = 11;
const EN: usize = 12;
const BROWSE: usize = 13;
const DESKTOP: usize = 14;
const START: usize = 15;
const OLD1: usize = 16;
const OLD2: usize = 17;
const OLD3: usize = 21;
const OLD4: usize = 22;
const CLAMAV_HELP: usize = 28;
const OLD_PREV: usize = 32;
const OLD_NEXT: usize = 33;
const DESTINATION_FIELD: usize = 34;
fn old_slot(id: usize) -> Option<usize> {
    match id {
        OLD1 => Some(0),
        OLD2 => Some(1),
        OLD3 => Some(2),
        OLD4 => Some(3),
        _ => None,
    }
}
const BACK: usize = 18;
const NEXT: usize = 19;
const EXIT: usize = 20;
const fn rgb(r: u32, g: u32, b: u32) -> u32 {
    r | (g << 8) | (b << 16)
}
fn blend(a: u32, b: u32, k: f32) -> u32 {
    let c = |shift: u32| {
        (((a >> shift) & 255) as f32 * (1. - k) + ((b >> shift) & 255) as f32 * k).round() as u32
    };
    rgb(c(0), c(8), c(16))
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Welcome,
    Location,
    Options,
    Review,
    Working,
    Done,
    Failed,
}
enum Event {
    Progress(&'static str),
    Done(Result<Outcome, String>),
}
struct Ui {
    hwnd: HWND,
    icon: HICON,
    buttons: Vec<(usize, HWND)>,
    path_edit: HWND,
    title: HFONT,
    large: HFONT,
    body: HFONT,
    bold: HFONT,
    small: HFONT,
    dpi: u32,
}
struct Wizard {
    ui: Ui,
    l: Lang,
    page: Page,
    target: PathBuf,
    shown_path: Option<PathBuf>,
    old: Vec<Old>,
    old_rx: Option<mpsc::Receiver<Vec<Old>>>,
    remove: [bool; PREVIOUS_KEYS.len()],
    old_page: usize,
    old_check_failed: bool,
    shown_page: Page,
    transition: Instant,
    animated_steps: f32,
    reduce_motion: bool,
    hovered: Option<usize>,
    layout_readable: bool,
    hover_started: Instant,
    desktop: bool,
    start: bool,
    phase: &'static str,
    rx: Option<mpsc::Receiver<Event>>,
    outcome: Option<Outcome>,
    error: String,
}
thread_local! {static STATE:RefCell<Option<Wizard>>=const{RefCell::new(None)};}
fn scale(dpi: u32, x: i32) -> i32 {
    scale_ui(dpi, x)
}
fn actual_dpi(hwnd: HWND) -> u32 {
    let d = unsafe { GetDpiForWindow(hwnd) };
    if d == 0 { 96 } else { d.clamp(48, 768) }
}
/// Fit the real outer window to the monitor work area. The rendered content
/// scale is independent from physical DPI of the non-client frame.
fn fit_window(hwnd: HWND, preferred: Option<RECT>, requested: u32, center: bool) -> Option<u32> {
    unsafe {
        let monitor = match &preferred {
            Some(r) => MonitorFromRect(r, MONITOR_DEFAULTTONEAREST),
            None => MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST),
        };
        let mut mi: MONITORINFO = std::mem::zeroed();
        mi.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
        if monitor.is_null() || GetMonitorInfoW(monitor, &mut mi) == 0 {
            return None;
        }
        let work = mi.rcWork;
        let ww = work.right.checked_sub(work.left)?;
        let wh = work.bottom.checked_sub(work.top)?;
        if ww <= 0 || wh <= 0 {
            return None;
        }
        let mut frame = RECT {
            left: 0,
            top: 0,
            right: 100,
            bottom: 100,
        };
        if AdjustWindowRectExForDpi(&mut frame, WINDOW_STYLE, 0, 0, requested) == 0 {
            frame = RECT {
                left: 0,
                top: 0,
                right: 100,
                bottom: 100,
            };
            if AdjustWindowRectEx(&mut frame, WINDOW_STYLE, 0, 0) == 0 {
                return None;
            }
        }
        let fw = frame.right - frame.left - 100;
        let fh = frame.bottom - frame.top - 100;
        let dpi = fit_layout_dpi(
            ww.saturating_sub(16),
            wh.saturating_sub(16),
            fw,
            fh,
            requested,
        )
        .or_else(|| fit_layout_dpi(ww, wh, fw, fh, requested))?;
        let width = scale(dpi, W) + fw;
        let height = scale(dpi, H) + fh;
        let mut existing: RECT = std::mem::zeroed();
        if GetWindowRect(hwnd, &mut existing) == 0 {
            existing = work;
        }
        let anchor = preferred.unwrap_or(existing);
        let x = if center {
            work.left + (ww - width) / 2
        } else {
            anchor.left.clamp(work.left, work.right - width)
        };
        let y = if center {
            work.top + (wh - height) / 2
        } else {
            anchor.top.clamp(work.top, work.bottom - height)
        };
        if SetWindowPos(
            hwnd,
            null_mut(),
            x,
            y,
            width,
            height,
            SWP_NOZORDER | SWP_NOACTIVATE,
        ) == 0
        {
            return None;
        }
        // Verify geometry Windows really granted. A native frame or minimum-size
        // constraint may differ, especially after a display hot-plug. Never leave
        // active controls outside the client or work area.
        let mut client: RECT = std::mem::zeroed();
        let mut outer: RECT = std::mem::zeroed();
        if GetClientRect(hwnd, &mut client) == 0 || GetWindowRect(hwnd, &mut outer) == 0 {
            return None;
        }
        if outer.right - outer.left > ww || outer.bottom - outer.top > wh {
            return None;
        }
        if outer.left < work.left
            || outer.top < work.top
            || outer.right > work.right
            || outer.bottom > work.bottom
        {
            let actual_w = outer.right - outer.left;
            let actual_h = outer.bottom - outer.top;
            if SetWindowPos(
                hwnd,
                null_mut(),
                outer.left.clamp(work.left, work.right - actual_w),
                outer.top.clamp(work.top, work.bottom - actual_h),
                0,
                0,
                SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
            ) == 0
            {
                return None;
            }
        }
        fit_layout_dpi(
            client.right - client.left,
            client.bottom - client.top,
            0,
            0,
            dpi,
        )
    }
}
fn text(hwnd: HWND, s: &str) {
    unsafe {
        SetWindowTextW(hwnd, wide(s).as_ptr());
    }
}
fn msg(hwnd: HWND, title: &str, s: &str, flags: u32) -> i32 {
    unsafe { MessageBoxW(hwnd, wide(s).as_ptr(), wide(title).as_ptr(), flags) }
}
fn shade(dc: HDC, r: RECT, c: u32) {
    unsafe {
        let b = CreateSolidBrush(c);
        FillRect(dc, &r, b);
        DeleteObject(b);
    }
}
fn font(dpi: u32, size: i32, weight: i32) -> HFONT {
    unsafe {
        CreateFontW(
            -scale(dpi, size),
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
            wide("Segoe UI").as_ptr(),
        )
    }
}
fn write(dc: HDC, f: HFONT, s: &str, mut r: RECT, c: u32, flags: u32) {
    let w = wide(s);
    unsafe {
        let old = SelectObject(dc, f);
        SetTextColor(dc, c);
        SetBkMode(dc, TRANSPARENT as i32);
        DrawTextW(
            dc,
            w.as_ptr(),
            (w.len() - 1) as i32,
            &mut r,
            flags | DT_NOPREFIX,
        );
        SelectObject(dc, old);
    }
}
/// Fit the checkbox glyph and its caption as a single centered group.
/// The accessible native button's caption stays complete even when visual
/// text needs ellipsis at small DPI.
fn toggle_group(rect: RECT, text_w: i32, mark: i32, gap: i32, pad: i32) -> (RECT, RECT) {
    let room = (rect.right - rect.left - 2 * pad).max(1);
    let mark = mark.min(room).max(1);
    let gap = gap.min((room - mark).max(0));
    let text_w = text_w.max(1).min((room - mark - gap).max(1));
    let total = (mark + gap + text_w).min(room);
    let x = rect.left + (rect.right - rect.left - total) / 2;
    let y = rect.top + (rect.bottom - rect.top - mark) / 2;
    (RECT { left:x, top:y, right:x+mark, bottom:y+mark },
     RECT { left:x+mark+gap, top:rect.top, right:(x+total).max(x+mark+gap+1), bottom:rect.bottom })
}
fn measure_text(dc: HDC, f: HFONT, caption: &str) -> i32 {
    let units = wide(caption);
    let mut size: SIZE = unsafe { std::mem::zeroed() };
    unsafe {
        let previous = SelectObject(dc, f);
        let ok = GetTextExtentPoint32W(dc, units.as_ptr(), (units.len() - 1) as i32, &mut size);
        SelectObject(dc, previous);
        if ok == 0 { i32::MAX } else { size.cx.max(1) }
    }
}
fn sanitized(s: &str) -> String {
    s.chars()
        .filter(|c| {
            !c.is_control() && !matches!(*c,'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}'|'\u{200b}'..='\u{200f}'|'\u{feff}')
        })
        .take(400)
        .collect()
}
fn explain_error(l: Lang, raw: &str) -> String {
    if l == Lang::En {
        return raw.into();
    }
    let reason = if raw.contains("already registered") {
        "Эта версия уже зарегистрирована. Удали её через Параметры Windows или используй portable."
    } else if raw.contains("journal") || raw.contains("rollback") {
        "Обнаружена незавершённая операция. Не удаляй файлы журнала до проверки."
    } else if raw.contains("hash") || raw.contains("integrity") || raw.contains("SHA") {
        "Контрольная сумма не совпала. Не запускай непроверенную сборку."
    } else if raw.contains("shortcut") {
        "Не удалось безопасно создать или убрать ярлык. Проверь параметры ярлыков."
    } else if raw.contains("space") {
        "Недостаточно свободного места на диске."
    } else if raw.contains("folder")
        || raw.contains("directory")
        || raw.contains("Destination")
        || raw.contains("path")
    {
        "Папка не прошла безопасную проверку. Выбери новый отдельный каталог, доступный только твоему аккаунту."
    } else {
        "Не удалось безопасно завершить действие."
    };
    format!("{reason}\n\nТехническая причина: {raw}")
}
fn default_language() -> Lang {
    if unsafe { GetUserDefaultUILanguage() } & 0x3ff == 0x19 {
        Lang::Ru
    } else {
        Lang::En
    }
}
pub fn run() {
    if let Err(e) = native::harden().and_then(|_| native::verify_payload()) {
        msg(
            null_mut(),
            "FRACTURE Setup",
            &format!("Bundle validation failed. Nothing installed.\n{e}"),
            MB_OK | MB_ICONERROR,
        );
        return;
    }
    match native::pending_journal() {
        Ok(Some(p)) => {
            msg(
                null_mut(),
                "FRACTURE Setup",
                &format!(
                    "An interrupted transaction needs manual review. No changes were made.\nПрежняя операция незавершена. Требуется ручная проверка.\n\n{}",
                    p.display()
                ),
                MB_OK | MB_ICONWARNING,
            );
            return;
        }
        Err(e) => {
            msg(
                null_mut(),
                "FRACTURE Setup",
                &format!("Recovery check failed: {e}"),
                MB_OK | MB_ICONERROR,
            );
            return;
        }
        Ok(None) => {}
    }
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let executable = std::env::current_exe().ok();
    let uninstall = args.len() == 1 && args[0] == "--uninstall"
        || args.is_empty()
            && executable
                .as_ref()
                .and_then(|p| p.file_name())
                .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("Uninstall.exe"));
    if uninstall {
        let Some(path) = executable.as_ref().and_then(|p| p.parent()) else {
            return;
        };
        match native::validate_uninstall(path) {
            Ok((manifest, _)) => {
                let l = if manifest.lang == "ru" {
                    Lang::Ru
                } else {
                    Lang::En
                };
                let detail=format!("{}\n\n{}\n\n{}",l.t("Удалить только проверенные файлы FRACTURE?","Remove only the verified FRACTURE program files?"),path.display(),l.t("Отчёты и настройки сохраняются. Сам запущенный Uninstall.exe останется, чтобы не выполнять сторонний помощник.","Reports and settings remain. The running Uninstall.exe will be retained; no helper is executed."));
                if msg(
                    null_mut(),
                    "FRACTURE Uninstall",
                    &detail,
                    MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2,
                ) == IDYES
                {
                    match native::uninstall_current(path) {
                        Ok(()) => {
                            msg(null_mut(),"FRACTURE",l.t("Программные файлы удалены. После закрытия можно удалить оставшийся Uninstall.exe. Данные сохранены. Для повторной установки выбери новую папку.","Program files removed. After closing, you may delete the remaining Uninstall.exe. Data kept. Choose a fresh folder to reinstall."),MB_OK|MB_ICONINFORMATION);
                        }
                        Err(e) => {
                            msg(
                                null_mut(),
                                "FRACTURE",
                                &format!(
                                    "{}\n{}",
                                    l.t(
                                        "Удаление остановлено или оставило файлы.",
                                        "Removal stopped or retained files."
                                    ),
                                    e
                                ),
                                MB_OK | MB_ICONERROR,
                            );
                        }
                    }
                }
            }
            Err(e) => {
                msg(
                    null_mut(),
                    "FRACTURE Uninstall",
                    &format!("Removal blocked.\n{e}"),
                    MB_OK | MB_ICONERROR,
                );
            }
        }
        return;
    }
    if !args.is_empty() {
        return;
    }
    create(default_language());
}
fn create(l: Lang) {
    unsafe {
        if SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) == 0 {
            SetProcessDPIAware();
        }
        let module = GetModuleHandleW(null());
        let class = wide("FractureNativeSetup063UiPreview3");
        let mut wc: WNDCLASSW = std::mem::zeroed();
        wc.hInstance = module;
        wc.lpfnWndProc = Some(wnd);
        wc.lpszClassName = class.as_ptr();
        wc.hCursor = LoadCursorW(null_mut(), IDC_ARROW);
        wc.hIcon = LoadIconW(module, 101usize as *const u16);
        wc.style = CS_HREDRAW | CS_VREDRAW;
        if RegisterClassW(&wc) == 0 {
            return;
        }
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            wide(&format!("FRACTURE Setup — {VERSION}")).as_ptr(),
            WINDOW_STYLE,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            W,
            H,
            null_mut(),
            null_mut(),
            module,
            null(),
        );
        if hwnd.is_null() {
            return;
        }
        let dpi = match fit_window(hwnd, None, actual_dpi(hwnd), true) {
            Some(dpi) if dpi >= MIN_READABLE_DPI => dpi,
            _ => {
                msg(hwnd,"FRACTURE Setup",l.t("Экран слишком мал для читаемой установки. Увеличь разрешение или открой установщик на более крупном дисплее. Ничего не установлено.","The screen is too small for a readable installation. Increase resolution or use a larger display. Nothing has been installed."),MB_OK|MB_ICONWARNING);
                DestroyWindow(hwnd);
                return;
            }
        };
        let dark = 1i32;
        let blk = BLACK;
        let fg = WHITE;
        let _ = DwmSetWindowAttribute(hwnd, 20, (&dark as *const i32).cast(), 4);
        let _ = DwmSetWindowAttribute(hwnd, 35, (&blk as *const u32).cast(), 4);
        let _ = DwmSetWindowAttribute(hwnd, 36, (&fg as *const u32).cast(), 4);
        let ui = Ui {
            hwnd,
            icon: LoadImageW(
                module,
                102usize as *const u16,
                IMAGE_ICON,
                scale(dpi, 100),
                scale(dpi, 100),
                0,
            ) as HICON,
            buttons: vec![],
            path_edit: null_mut(),
            title: font(dpi, 31, 680),
            large: font(dpi, 22, 650),
            body: font(dpi, 16, 450),
            bold: font(dpi, 16, 650),
            small: font(dpi, 13, 450),
            dpi,
        };
        let initial = native::default_destination().unwrap_or_default();
        let (old_tx, old_rx) = mpsc::channel();
        let old_thread = std::thread::Builder::new()
            .name("fracture-previous-release-check".into())
            .spawn(move || {
                let _ = old_tx.send(native::old_installations());
            });
        let old_rx = old_thread.ok().map(|_| old_rx);
        let old_check_failed = old_rx.is_none();
        let mut client_animation: i32 = 0;
        let animation_ok =
            SystemParametersInfoW(0x1042, 0, (&mut client_animation as *mut i32).cast(), 0) != 0;
        let mut a = Wizard {
            ui,
            l,
            page: Page::Welcome,
            target: initial,
            shown_path: None,
            old: Vec::new(),
            old_rx,
            remove: [false; PREVIOUS_KEYS.len()],
            old_page: 0,
            old_check_failed,
            shown_page: Page::Welcome,
            transition: Instant::now(),
            animated_steps: 0.,
            reduce_motion: !animation_ok || client_animation == 0,
            hovered: None,
            layout_readable: true,
            hover_started: Instant::now(),
            desktop: true,
            start: true,
            phase: "",
            rx: None,
            outcome: None,
            error: String::new(),
        };
        // A standard read-only edit exposes the actual path through keyboard,
        // scrolling, native selection/copy and accessibility APIs. The wizard
        // never reads user text back from this view or lets it change target.
        a.ui.path_edit=CreateWindowExW(0,wide("EDIT").as_ptr(),wide("").as_ptr(),
            WS_CHILD|WS_TABSTOP|WS_BORDER|WS_VSCROLL|(ES_MULTILINE|ES_AUTOVSCROLL|ES_READONLY) as u32,
            0,0,0,0,hwnd,DESTINATION_FIELD as HMENU,module,null());
        if !a.ui.path_edit.is_null(){
            SendMessageW(a.ui.path_edit,WM_SETFONT,a.ui.body as usize,0);
            SendMessageW(a.ui.path_edit,EM_LIMITTEXT,32767,0);
        }
        for id in [
            RU,
            EN,
            BROWSE,
            DESKTOP,
            START,
            OLD1,
            OLD2,
            OLD3,
            OLD4,
            OLD_PREV,
            OLD_NEXT,
            CLAMAV_HELP,
            BACK,
            NEXT,
            EXIT,
        ] {
            let b = CreateWindowExW(
                0,
                wide("BUTTON").as_ptr(),
                wide(a.caption(id)).as_ptr(),
                WS_CHILD | WS_TABSTOP | BS_OWNERDRAW as u32,
                0,
                0,
                0,
                0,
                hwnd,
                id as HMENU,
                module,
                null(),
            );
            if !b.is_null() {
                SendMessageW(b, WM_SETFONT, a.ui.bold as usize, 1);
                a.ui.buttons.push((id, b));
            }
        }
        a.layout();
        STATE.with(|s| *s.borrow_mut() = Some(a));
        SetTimer(hwnd, 1, 33, None);
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
        let mut m: MSG = std::mem::zeroed();
        while GetMessageW(&mut m, null_mut(), 0, 0) > 0 {
            if IsDialogMessageW(hwnd, &m) == 0 {
                TranslateMessage(&m);
                DispatchMessageW(&m);
            }
        }
        STATE.with(|s| {
            if let Some(a) = s.borrow_mut().take() {
                for font in [a.ui.title, a.ui.large, a.ui.body, a.ui.bold, a.ui.small] {
                    DeleteObject(font);
                }
                if !a.ui.icon.is_null() {
                    DestroyIcon(a.ui.icon);
                }
            }
        });
    }
}
unsafe extern "system" fn wnd(hwnd: HWND, m: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    if let Some(mut state) = STATE.with(|s| s.borrow_mut().take()) {
        let result = state.handle(m, w, l);
        STATE.with(|s| *s.borrow_mut() = Some(state));
        if let Some(r) = result {
            return r;
        }
    }
    unsafe { DefWindowProcW(hwnd, m, w, l) }
}
impl Wizard {
    fn reflow_for_display(&mut self, preferred: Option<RECT>, physical_dpi: u32) {
        let Some(dpi) = fit_window(self.ui.hwnd, preferred, physical_dpi, false) else {
            self.layout_readable = false;
            return;
        };
        self.layout_readable = dpi >= MIN_READABLE_DPI;
        if dpi != self.ui.dpi {
            // Create all new GDI fonts before switching; child controls must no longer
            // reference the old fonts before those handles are released.
            let created = [
                font(dpi, 31, 680),
                font(dpi, 22, 650),
                font(dpi, 16, 450),
                font(dpi, 16, 650),
                font(dpi, 13, 450),
            ];
            if created.iter().any(|h| h.is_null()) {
                for h in created {
                    if !h.is_null() {
                        unsafe {
                            DeleteObject(h);
                        }
                    }
                }
                self.layout_readable = false;
                return;
            }
            let old = [
                self.ui.title,
                self.ui.large,
                self.ui.body,
                self.ui.bold,
                self.ui.small,
            ];
            self.ui.title = created[0];
            self.ui.large = created[1];
            self.ui.body = created[2];
            self.ui.bold = created[3];
            self.ui.small = created[4];
            self.ui.dpi = dpi;
            unsafe {
                for (_, button) in &self.ui.buttons {
                    SendMessageW(*button, WM_SETFONT, self.ui.bold as usize, 1);
                }
                if !self.ui.path_edit.is_null(){SendMessageW(self.ui.path_edit,WM_SETFONT,self.ui.body as usize,1);}
                for h in old {
                    if !h.is_null() {
                        DeleteObject(h);
                    }
                }
                let module = GetModuleHandleW(null());
                let icon = LoadImageW(
                    module,
                    102usize as *const u16,
                    IMAGE_ICON,
                    scale(dpi, 100),
                    scale(dpi, 100),
                    0,
                ) as HICON;
                if !icon.is_null() {
                    if !self.ui.icon.is_null() {
                        DestroyIcon(self.ui.icon);
                    }
                    self.ui.icon = icon;
                }
            }
        }
        self.layout();
    }
    fn t<'a>(&self, ru: &'a str, en: &'a str) -> &'a str {
        self.l.t(ru, en)
    }
    fn s(&self, x: i32) -> i32 {
        scale(self.ui.dpi, x)
    }
    fn r(&self, x: i32, y: i32, xx: i32, yy: i32) -> RECT {
        RECT {
            left: self.s(x),
            top: self.s(y),
            right: self.s(xx),
            bottom: self.s(yy),
        }
    }
    fn label(
        &self,
        dc: HDC,
        f: HFONT,
        s: &str,
        x: i32,
        y: i32,
        xx: i32,
        yy: i32,
        c: u32,
        flags: u32,
    ) {
        write(dc, f, s, self.r(x, y, xx, yy), c, flags)
    }
    fn box_at(&self, dc: HDC, x: i32, y: i32, xx: i32, yy: i32, c: u32) {
        unsafe {
            let b = CreateSolidBrush(c);
            let p = CreatePen(PS_SOLID, 1, LINE);
            let ob = SelectObject(dc, b);
            let op = SelectObject(dc, p);
            RoundRect(
                dc,
                self.s(x),
                self.s(y),
                self.s(xx),
                self.s(yy),
                self.s(8),
                self.s(8),
            );
            SelectObject(dc, ob);
            SelectObject(dc, op);
            DeleteObject(b);
            DeleteObject(p);
        }
    }
    fn old_index(&self, id: usize) -> Option<usize> {
        old_slot(id).and_then(|slot| prior_view_index(self.old.len(), self.old_page, slot))
    }
    fn selected_count(&self) -> usize {
        self.old
            .iter()
            .enumerate()
            .filter(|(i, o)| self.remove.get(*i) == Some(&true) && o.removable())
            .count()
    }
    fn caption(&self, id: usize) -> &'static str {
        match id {
            RU => "Русский",
            EN => "English",
            BROWSE => self.t("Обзор…", "Browse…"),
            CLAMAV_HELP => self.t("Подключение ClamAV", "Connect ClamAV"),
            DESKTOP => self.t("Рабочий стол", "Desktop shortcut"),
            START => self.t("Меню Пуск", "Start menu shortcut"),
            OLD1 | OLD2 | OLD3 | OLD4 => {
                if self
                    .old_index(id)
                    .and_then(|i| self.old.get(i))
                    .is_some_and(Old::removable)
                {
                    if self.checked(id) {
                        self.t("Выбрано: удалить", "Selected for removal")
                    } else {
                        self.t("Удалить после установки", "Remove after install")
                    }
                } else {
                    self.t("Не подтверждено", "Not verified · kept")
                }
            }
            OLD_PREV => self.t("‹ Раньше", "‹ Previous"),
            OLD_NEXT => self.t("Дальше ›", "Next ›"),
            BACK => self.t("Назад", "Back"),
            NEXT => match self.page {
                Page::Review => self.t("Установить  →", "Install  →"),
                Page::Done => self.t("Готово", "Done"),
                Page::Failed => self.t("Повторить", "Try again"),
                _ => self.t("Продолжить  →", "Continue  →"),
            },
            EXIT => self.t("Отмена", "Cancel"),
            _ => "",
        }
    }
    fn layout(&mut self) {
        if self.page != self.shown_page {
            self.shown_page = self.page;
            self.transition = Instant::now();
        }
        for (id, b) in &self.ui.buttons {
            let rect = match (*id, self.page) {
                (RU, Page::Welcome) => Some((248, 345, 160, 48)),
                (EN, Page::Welcome) => Some((420, 345, 160, 48)),
                (CLAMAV_HELP, Page::Welcome) => Some((248, 472, 251, 44)),
                (CLAMAV_HELP, Page::Review) => Some((248, 450, 251, 44)),
                (CLAMAV_HELP, Page::Done) => Some((248, 483, 251, 42)),
                (BROWSE, Page::Location) => Some((750, 255, 116, 43)),
                (DESKTOP, Page::Options) => Some((250, 188, 292, 46)),
                (START, Page::Options) => Some((554, 188, 312, 46)),
                (id @ (OLD1 | OLD2 | OLD3 | OLD4), Page::Options) => self
                    .old_index(id)
                    .and_then(|_| old_slot(id))
                    .and_then(prior_card_geometry)
                    .map(|card| card.cleanup_button()),
                (OLD_PREV, Page::Options) if self.old.len() > PRIOR_PAGE_SIZE => {
                    Some((660, 244, 101, 29))
                }
                (OLD_NEXT, Page::Options) if self.old.len() > PRIOR_PAGE_SIZE => {
                    Some((767, 244, 101, 29))
                }
                (BACK, Page::Location | Page::Options | Page::Review) => Some((244, 548, 124, 45)),
                (
                    NEXT,
                    Page::Welcome
                    | Page::Location
                    | Page::Options
                    | Page::Review
                    | Page::Done
                    | Page::Failed,
                ) => Some((682, 548, 188, 45)),
                (
                    EXIT,
                    Page::Welcome | Page::Location | Page::Options | Page::Review | Page::Failed,
                ) => Some((552, 548, 118, 45)),
                _ => None,
            };
            text(*b, self.caption(*id));
            unsafe {
                if let Some((x, y, w, h)) = rect {
                    MoveWindow(*b, self.s(x), self.s(y), self.s(w), self.s(h), 1);
                    ShowWindow(*b, SW_SHOW);
                    let enabled = if let Some(i) = self.old_index(*id) {
                        self.old.get(i).is_some_and(Old::removable)
                    } else if *id == OLD_PREV {
                        self.old_page > 0
                    } else if *id == OLD_NEXT {
                        self.old_page + 1 < prior_page_count(self.old.len())
                    } else {
                        !(*id == NEXT && self.page == Page::Options && self.old_rx.is_some())
                    };
                    EnableWindow(*b, enabled as i32);
                    InvalidateRect(*b, null(), 0);
                } else {
                    ShowWindow(*b, SW_HIDE);
                    EnableWindow(*b, 0);
                }
            }
        }
        self.layout_destination_field();
        unsafe {
            InvalidateRect(self.ui.hwnd, null(), 0);
        }
    }
    fn destination_field_visible(&self)->bool{
        !self.ui.path_edit.is_null() && self.shown_path.as_ref()==Some(&self.target) && matches!(self.page,Page::Location|Page::Review)
    }
    fn layout_destination_field(&mut self){
        let edit=self.ui.path_edit;if edit.is_null(){return}
        unsafe{
            if matches!(self.page,Page::Location|Page::Review){
                if !self.target.to_str().is_some_and(crate::core::valid_install_destination){
                    // Invalid/unrepresentable default path stays sanitized in
                    // the painter; it is not presented as a copyable valid
                    // destination and the existing Next checks still apply.
                    self.shown_path=None;ShowWindow(edit,SW_HIDE);EnableWindow(edit,0);return
                }
                // Preserve an active selection during asynchronous previous-
                // release discovery or DPI changes unless the path changed.
                if self.shown_path.as_ref()!=Some(&self.target){
                    if SetWindowTextW(edit,wide(&self.target).as_ptr())==0{self.shown_path=None;ShowWindow(edit,SW_HIDE);EnableWindow(edit,0);return}
                    self.shown_path=Some(self.target.clone());
                }
                let (x,y,w,h)=destination_field_geometry(self.page==Page::Review);
                let margin=self.s(6).clamp(1,32767) as usize;
                SendMessageW(edit,EM_SETMARGINS,(EC_LEFTMARGIN|EC_RIGHTMARGIN) as usize,(margin|(margin<<16)) as isize);
                if MoveWindow(edit,self.s(x),self.s(y),self.s(w),self.s(h),1)==0{
                    self.shown_path=None;ShowWindow(edit,SW_HIDE);EnableWindow(edit,0);return
                }
                EnableWindow(edit,1);ShowWindow(edit,SW_SHOW);
            }else{
                let focused=GetFocus()==edit;
                ShowWindow(edit,SW_HIDE);EnableWindow(edit,0);
                if focused{if let Some((_,next))=self.ui.buttons.iter().find(|(id,_)|*id==NEXT){SetFocus(*next);}}
            }
        }
    }
    fn checked(&self, id: usize) -> bool {
        match id {
            RU => self.l == Lang::Ru,
            EN => self.l == Lang::En,
            DESKTOP => self.desktop,
            START => self.start,
            OLD1 | OLD2 | OLD3 | OLD4 => self
                .old_index(id)
                .is_some_and(|i| self.remove.get(i) == Some(&true)),
            _ => false,
        }
    }
    fn draw_button(&self, p: &DRAWITEMSTRUCT) {
        let id = p.CtlID as usize;
        let r = p.rcItem;
        shade(p.hDC, r, BLACK);
        let checked = self.checked(id);
        let toggle = matches!(id, RU | EN | DESKTOP | START | OLD1 | OLD2 | OLD3 | OLD4);
        let removal = matches!(id, OLD1 | OLD2 | OLD3 | OLD4) && checked;
        let primary = id == NEXT;
        let pressed = p.itemState & ODS_SELECTED != 0;
        let focus = p.itemState & ODS_FOCUS != 0;
        let disabled = p.itemState & ODS_DISABLED != 0;
        let base = if disabled {
            rgb(11, 11, 11)
        } else if primary {
            if pressed { rgb(207, 207, 207) } else { WHITE }
        } else if pressed {
            HOVER
        } else if removal {
            rgb(30, 17, 18)
        } else if checked {
            rgb(25, 25, 25)
        } else {
            PANEL
        };
        let hovered = self.hovered == Some(id) && !disabled && !pressed;
        let k = if self.reduce_motion { 1. } else {
            (self.hover_started.elapsed().as_secs_f32() / 0.14).clamp(0., 1.)
        };
        let ease = 1. - (1. - k).powi(2);
        let fill = if hovered { blend(base, if primary { rgb(255,255,255) } else { HOVER }, ease) } else { base };
        let edge = if disabled { LINE } else if focus { WHITE } else if removal { RED }
            else if checked && toggle { FOCUS } else if primary { WHITE }
            else if hovered { blend(LINE, FOCUS, ease * 0.45) } else { LINE };
        unsafe {
            let brush = CreateSolidBrush(fill);
            let pen = CreatePen(PS_SOLID, self.s(1).max(1), edge);
            let ob = SelectObject(p.hDC, brush);
            let op = SelectObject(p.hDC, pen);
            RoundRect(p.hDC, r.left, r.top, r.right, r.bottom, self.s(10), self.s(10));
            SelectObject(p.hDC, ob); SelectObject(p.hDC, op);
            DeleteObject(brush); DeleteObject(pen);
        }
        let caption = self.caption(id);
        let ink = if disabled { DIM } else if primary { BLACK } else { WHITE };
        if toggle {
            let (mark, cap) = toggle_group(r, measure_text(p.hDC, self.ui.bold, caption),
                self.s(14).max(1), self.s(9), self.s(10));
            shade(p.hDC, mark, if checked { if removal { RED } else { WHITE } } else { LINE });
            if checked {
                // Draw a simple check with native geometry, avoiding a glyph
                // fallback, so language/shortcut/removal indicators align.
                unsafe {
                    let pen = CreatePen(PS_SOLID, self.s(2).max(1), BLACK);
                    let prev = SelectObject(p.hDC, pen);
                    let w = mark.right - mark.left;
                    let h = mark.bottom - mark.top;
                    MoveToEx(p.hDC, mark.left+w/4, mark.top+h/2, null_mut());
                    LineTo(p.hDC, mark.left+w*5/12, mark.top+h*3/4);
                    LineTo(p.hDC, mark.left+w*3/4, mark.top+h/4);
                    SelectObject(p.hDC, prev); DeleteObject(pen);
                }
            } else if mark.right-mark.left > 2 && mark.bottom-mark.top > 2 {
                shade(p.hDC, RECT{left:mark.left+1,top:mark.top+1,right:mark.right-1,bottom:mark.bottom-1},fill);
            }
            write(p.hDC, self.ui.bold, caption, cap, ink,
                DT_SINGLELINE | DT_VCENTER | DT_LEFT | DT_END_ELLIPSIS);
        } else {
            let pad = self.s(9);
            let inner = RECT{left:r.left+pad,top:r.top,right:r.right-pad,bottom:r.bottom};
            write(p.hDC, self.ui.bold, caption, inner, ink,
                DT_SINGLELINE | DT_VCENTER | DT_CENTER | DT_END_ELLIPSIS);
        }
        if focus && !disabled {
            let pad = self.s(4).max(2);
            let inner=RECT{left:r.left+pad,top:r.top+pad,right:r.right-pad,bottom:r.bottom-pad};
            unsafe { DrawFocusRect(p.hDC, &inner); }
        }
    }
    fn banner(&self, dc: HDC) {
        let mut r: RECT = unsafe { std::mem::zeroed() };
        unsafe {
            GetClientRect(self.ui.hwnd, &mut r);
        }
        shade(dc, r, BLACK);
        // Quiet brand rail, not a numbered wizard timeline. The active
        // page title alone communicates the current task.
        shade(dc, self.r(0, 0, 216, H), rgb(8, 8, 8));
        shade(dc, self.r(216, 0, 217, H), LINE);
        if !self.ui.icon.is_null() {
            unsafe {
                DrawIconEx(dc, self.s(60), self.s(69), self.ui.icon,
                    self.s(96), self.s(96), 0, null_mut(), DI_NORMAL);
            }
        }
        self.label(dc,self.ui.large,"FRACTURE",15,180,201,214,WHITE,
            DT_SINGLELINE|DT_CENTER|DT_VCENTER);
        self.label(dc,self.ui.body,self.t("Установка","Setup"),15,215,201,246,DIM,
            DT_SINGLELINE|DT_CENTER|DT_VCENTER);
        // A compact, truthful installation detail. No security-certification
        // badges or staged numbered boxes.
        shade(dc,self.r(37,278,179,279),LINE);
        self.label(dc,self.ui.small,self.t("Для текущего пользователя","For the current user"),
            26,303,190,347,DIM,DT_WORDBREAK|DT_CENTER);
        self.label(dc,self.ui.small,self.t("Без администратора","No elevation"),
            26,356,190,392,DIM,DT_WORDBREAK|DT_CENTER);
        self.label(dc,self.ui.small,VERSION,23,566,193,594,DIM,
            DT_SINGLELINE|DT_CENTER|DT_VCENTER|DT_END_ELLIPSIS);
        self.label(dc,self.ui.small,self.t("Установка FRACTURE","FRACTURE Setup"),
            246,27,872,51,DIM,DT_SINGLELINE|DT_VCENTER);
        shade(dc,self.r(245,63,872,64),LINE);
        // Subtle opacity-like title transition only. No progress animation
        // unless there is verified installation work.
        let fade = if self.reduce_motion { 1. } else {
            (self.transition.elapsed().as_secs_f32()/0.20).clamp(0.,1.)
        };
        let eased = 1. - (1. - fade).powi(3);
        let (title, subtitle) = match self.page {
            Page::Welcome => (
                self.t("Добро пожаловать", "Welcome"),
                self.t(
                    "Выберите язык и параметры установки.",
                    "Choose language and installation preferences.",
                ),
            ),
            Page::Location => (
                self.t("Папка установки", "Install location"),
                self.t(
                    "Без администратора. Выбери отдельный локальный каталог.",
                    "No administrator. Choose a dedicated local directory.",
                ),
            ),
            Page::Options => (
                self.t("Параметры", "Options"),
                self.t(
                    "Настрой запуск и реши, какие прежние версии сохранить.",
                    "Choose shortcuts and whether to keep older releases.",
                ),
            ),
            Page::Review => (
                self.t("Готово к установке", "Ready to install"),
                self.t(
                    "Подтверди получившиеся настройки.",
                    "Review your selections before proceeding.",
                ),
            ),
            Page::Working => (
                self.t("Установка", "Installing"),
                self.t(
                    "Выполняются только проверенные локальные операции.",
                    "Only verified local operations are performed.",
                ),
            ),
            Page::Done => (
                self.t("Всё готово", "All done"),
                self.t(
                    "FRACTURE установлен. Ничего не запущено автоматически.",
                    "FRACTURE is installed. Nothing was launched automatically.",
                ),
            ),
            Page::Failed => (
                self.t("Установка остановлена", "Setup stopped"),
                self.t(
                    "Проверка не пройдена или действие недоступно.",
                    "A check failed or an operation was unavailable.",
                ),
            ),
        };
        self.label(
            dc,
            self.ui.title,
            title,
            245,
            80,
            874,
            125,
            blend(DIM,WHITE,eased),
            DT_SINGLELINE | DT_VCENTER,
        );
        self.label(
            dc,
            self.ui.body,
            subtitle,
            247,
            128,
            872,
            164,
            DIM,
            DT_WORDBREAK,
        );
        match self.page {
            Page::Welcome => {
                self.box_at(dc, 244, 188, 871, 306, PANEL);
                self.label(
                    dc,
                    self.ui.large,
                    self.t("Управляемая установка", "Managed installation"),
                    262,
                    206,
                    850,
                    238,
                    WHITE,
                    DT_SINGLELINE,
                );
                self.label(dc,self.ui.body,self.t("Выпуск проверяется по SHA-256 до установки. Без повышения прав и запуска образцов.",
                    "SHA-256 is checked before installation. No elevation or sample execution."),263,246,846,293,DIM,DT_WORDBREAK);
                self.label(
                    dc,
                    self.ui.bold,
                    self.t("Язык интерфейса и отчётов", "Interface and report language"),
                    248,
                    320,
                    860,
                    341,
                    WHITE,
                    DT_SINGLELINE,
                );
                self.label(
                    dc,
                    self.ui.small,
                    self.t(
                        "Сохраняются настройки, отчёты и общая папка Systems. Debian устанавливается отдельно из приложения.",
                        "Settings, reports and shared Systems are preserved. Debian setup is separate in the app.",
                    ),
                    249,
                    419,
                    868,
                    465,
                    DIM,
                    DT_WORDBREAK,
                );
            }
            Page::Location => {
                self.box_at(dc, 244, 190, 871, 322, PANEL);
                self.label(
                    dc,
                    self.ui.bold,
                    self.t("Конечная папка", "Destination directory"),
                    262,
                    205,
                    850,
                    228,
                    WHITE,
                    DT_SINGLELINE,
                );
                if !self.destination_field_visible(){self.label(
                    dc,self.ui.body,&sanitized(&self.target.to_string_lossy()),
                    262,239,733,300,WHITE,DT_WORDBREAK|DT_END_ELLIPSIS,
                );}else{
                    self.label(dc,self.ui.small,self.t("Путь можно выделить и скопировать (Ctrl+C).","Select the path to copy it (Ctrl+C)."),
                        248,326,862,347,DIM,DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS);
                }
                self.label(dc,self.ui.small,&format!("{} {INSTALL_FOLDER}. {}",self.t("Выберите приватную папку через «Обзор». Будет создан каталог","Browse to a private folder. Setup creates directory"),self.t("Старая установка сохраняется. Обновления с подписью используют этот каталог.","Older installations are preserved. Signed updates use this folder.")),248,348,863,416,DIM,DT_WORDBREAK);
                self.label(
                    dc,
                    self.ui.bold,
                    self.t(
                        "Свободное место: не менее 128 МиБ",
                        "Free space requirement: at least 128 MiB",
                    ),
                    248,
                    431,
                    867,
                    471,
                    WHITE,
                    DT_SINGLELINE,
                );
            }
            Page::Options => {
                self.label(
                    dc,
                    self.ui.small,
                    self.t("ЯРЛЫКИ", "SHORTCUTS"),
                    248,
                    166,
                    865,
                    185,
                    DIM,
                    DT_SINGLELINE,
                );
                let title = if self.old_rx.is_some() || self.old_check_failed {
                    self.t("ПРЕДЫДУЩИЕ ВЕРСИИ", "PREVIOUS INSTALLATIONS").into()
                } else {
                    format!(
                        "{} {} · {} {} · {}/{}",
                        self.t("Найдено", "Found"),
                        self.old.len(),
                        self.t("выбрано", "selected"),
                        self.selected_count(),
                        self.old_page + 1,
                        prior_page_count(self.old.len())
                    )
                };
                self.label(
                    dc,
                    self.ui.small,
                    &title,
                    248,
                    247,
                    650,
                    273,
                    DIM,
                    DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
                );
                if self.old.is_empty() {
                    self.box_at(dc, 245, 281, 871, 345, PANEL);
                    self.label(
                        dc,
                        self.ui.body,
                        if self.old_rx.is_some() {
                            self.t("Проверка предыдущих версий…", "Checking previous versions…")
                        } else if self.old_check_failed {
                            self.t(
                                "Проверка недоступна · всё прежнее сохранено",
                                "Check unavailable · previous releases preserved",
                            )
                        } else {
                            self.t(
                                "Не найдено зарегистрированных старых версий.",
                                "No registered previous releases found.",
                            )
                        },
                        263,
                        294,
                        852,
                        335,
                        WHITE,
                        DT_WORDBREAK,
                    );
                }
                for slot in 0..PRIOR_PAGE_SIZE {
                    let Some(i) = prior_view_index(self.old.len(), self.old_page, slot) else {
                        break;
                    };
                    let old = &self.old[i];
                    let card = prior_card_geometry(slot).unwrap();
                    let y = card.top;
                    self.box_at(dc, card.left, y, card.right, card.bottom, PANEL);
                    let title = format!(
                        "FRACTURE {}",
                        sanitized(prior_version_label(old.key, &old.version))
                    );
                    let path = old
                        .path
                        .as_ref()
                        .map(|p| sanitized(&p.to_string_lossy()))
                        .unwrap_or_else(|| self.t("Путь неизвестен", "Path unknown").into());
                    self.label(
                        dc,
                        self.ui.bold,
                        &title,
                        261,
                        y + 3,
                        463,
                        y + 24,
                        WHITE,
                        DT_SINGLELINE | DT_END_ELLIPSIS,
                    );
                    self.label(
                        dc,
                        self.ui.small,
                        if old.removable() {
                            self.t("Проверено", "Verified")
                        } else {
                            self.t("Сохранить", "Keep")
                        },
                        470,
                        y + 4,
                        595,
                        y + 24,
                        DIM,
                        DT_SINGLELINE | DT_END_ELLIPSIS,
                    );
                    self.label(
                        dc,
                        self.ui.small,
                        &path,
                        261,
                        y + 24,
                        595,
                        card.bottom - 1,
                        DIM,
                        DT_SINGLELINE | DT_PATH_ELLIPSIS | DT_VCENTER,
                    );
                }
                self.label(dc,self.ui.small,self.t("Можно явно выбрать проверенные старые версии. Общая папка Systems, изменённые файлы и настройки сохраняются.","Select only verified older releases for cleanup. Shared Systems, modified files and settings are preserved."),248,492,865,529,DIM,DT_WORDBREAK);
            }
            Page::Review => {
                self.box_at(dc, 245, 187, 871, 422, PANEL);
                self.label(
                    dc,
                    self.ui.small,
                    self.t("УСТАНОВКА", "INSTALLATION"),
                    265,
                    205,
                    851,
                    227,
                    DIM,
                    DT_SINGLELINE,
                );
                if !self.destination_field_visible(){self.label(
                    dc,self.ui.bold,&sanitized(&self.target.to_string_lossy()),
                    265,230,850,281,WHITE,DT_WORDBREAK|DT_END_ELLIPSIS,
                );}
                let y = if self.desktop {
                    self.t("Да", "Yes")
                } else {
                    self.t("Нет", "No")
                };
                let s = if self.start {
                    self.t("Да", "Yes")
                } else {
                    self.t("Нет", "No")
                };
                self.label(
                    dc,
                    self.ui.body,
                    &format!(
                        "{}: {y}\n{}: {s}",
                        self.t("Рабочий стол", "Desktop"),
                        self.t("Меню Пуск", "Start menu")
                    ),
                    265,
                    290,
                    850,
                    343,
                    WHITE,
                    DT_WORDBREAK,
                );
                let count = self.remove.iter().filter(|&&x| x).count();
                self.label(
                    dc,
                    self.ui.body,
                    &format!(
                        "{}: {count}",
                        self.t(
                            "Проверенных старых версий к удалению",
                            "Verified previous releases to remove"
                        )
                    ),
                    265,
                    351,
                    851,
                    380,
                    WHITE,
                    DT_SINGLELINE,
                );
                self.label(
                    dc,
                    self.ui.small,
                    self.t(
                        "Сначала подтверждённая установка. Потом выбранное удаление.",
                        "New installation commits before any selected cleanup.",
                    ),
                    265,
                    386,
                    850,
                    412,
                    DIM,
                    DT_SINGLELINE | DT_END_ELLIPSIS,
                );
            }
            Page::Working => {
                self.box_at(dc, 245, 200, 871, 373, PANEL);
                let label = match self.phase {
                    "verified" => self.t("Встроенная сборка проверена", "Embedded build verified"),
                    "staging" => self.t(
                        "Подготовка и проверка файлов",
                        "Staging and verifying files",
                    ),
                    "committed" => self.t("Файлы опубликованы", "Files committed"),
                    "registered" => self.t("Приложение зарегистрировано", "Application registered"),
                    "complete" => self.t("Завершено", "Complete"),
                    _ => self.t("Подготовка…", "Preparing…"),
                };
                self.label(
                    dc,
                    self.ui.large,
                    label,
                    265,
                    223,
                    852,
                    258,
                    WHITE,
                    DT_SINGLELINE | DT_END_ELLIPSIS,
                );
                shade(dc, self.r(266, 280, 850, 288), LINE);
                let completed = (584. * (self.animated_steps / 4.).clamp(0., 1.)) as i32;
                if completed > 0 { shade(dc, self.r(266, 280, 266+completed, 288), WHITE); }
                self.label(dc,self.ui.small,
                    self.t("Прогресс по подтверждённым действиям установки.","Progress reflects verified installation actions."),
                    266,300,850,326,DIM,DT_SINGLELINE|DT_END_ELLIPSIS);
                self.label(
                    dc,
                    self.ui.body,
                    &format!(
                        "{}: {} / 4",
                        self.t("Подтверждено действий", "Verified actions"),
                        completed_steps(self.phase)
                    ),
                    266,
                    333,
                    850,
                    358,
                    WHITE,
                    DT_SINGLELINE | DT_RIGHT,
                );
            }
            Page::Done => {
                self.box_at(dc, 245, 190, 871, 407, PANEL);
                self.label(
                    dc,
                    self.ui.large,
                    self.t("Установка завершена", "Installation complete"),
                    263,
                    206,
                    852,
                    241,
                    WHITE,
                    DT_SINGLELINE,
                );
                if let Some(o) = &self.outcome {
                    self.label(
                        dc,
                        self.ui.body,
                        &sanitized(&o.target.to_string_lossy()),
                        263,
                        250,
                        852,
                        293,
                        WHITE,
                        DT_WORDBREAK | DT_END_ELLIPSIS,
                    );
                    self.label(
                        dc,
                        self.ui.body,
                        &format!(
                            "{}: {} · {}: {}",
                            self.t("Удалено", "Removed"),
                            o.old_removed,
                            self.t("Оставлено для проверки", "Retained for review"),
                            o.old_left
                        ),
                        263,
                        302,
                        852,
                        329,
                        WHITE,
                        DT_SINGLELINE,
                    );
                    let log = o
                        .log
                        .as_ref()
                        .map(|p| sanitized(&p.to_string_lossy()))
                        .unwrap_or_else(|| {
                            self.t("Локальный журнал недоступен", "Local log unavailable")
                                .into()
                        });
                    self.label(
                        dc,
                        self.ui.small,
                        &format!("{}: {log}", self.t("Журнал", "Log")),
                        263,
                        337,
                        850,
                        389,
                        DIM,
                        DT_WORDBREAK | DT_END_ELLIPSIS,
                    );
                }
                self.label(
                    dc,
                    self.ui.small,
                    if self.outcome.as_ref().is_some_and(|o| o.old_left > 0) {
                        self.t("FRACTURE установлена. Прежние файлы остались; сначала проверь журнал восстановления, не удаляй его.", "FRACTURE installed. Previous files were retained: review the recovery journal; do not delete it.")
                    } else {
                        self.t("Запусти FRACTURE из ярлыка или папки. Для ClamAV открой инструкцию ниже.", "Open FRACTURE from the shortcut or folder. For ClamAV, see the guide below.")
                    },
                    248,
                    439,
                    860,
                    480,
                    DIM,
                    DT_WORDBREAK,
                );
            }
            Page::Failed => {
                self.box_at(dc, 245, 190, 871, 431, PANEL);
                self.label(
                    dc,
                    self.ui.body,
                    &sanitized(&self.error),
                    263,
                    211,
                    852,
                    414,
                    WHITE,
                    DT_WORDBREAK | DT_END_ELLIPSIS,
                );
                self.label(dc,self.ui.small,self.t("Не отключай защиту Windows. Проверь папку или закрой старую версию.","Do not disable Windows protection. Check the folder or close an older version."),248,448,860,512,DIM,DT_WORDBREAK);
            }
        }
        shade(dc, self.r(245, 535, 872, 536), LINE);
    }
    fn install(&mut self) {
        if !self.layout_readable || self.ui.dpi < MIN_READABLE_DPI {
            msg(self.ui.hwnd,"FRACTURE Setup",self.t("Увеличь разрешение или перенеси окно на более крупный экран перед подтверждением установки.","Increase display resolution or move the wizard to a larger screen before confirming installation."),MB_OK|MB_ICONWARNING);
            return;
        }
        if let Err(e) = native::check_destination(&self.target) {
            msg(
                self.ui.hwnd,
                "FRACTURE Setup",
                &explain_error(self.l, &e.to_string()),
                MB_OK | MB_ICONWARNING,
            );
            self.page = Page::Location;
            self.layout();
            return;
        }
        let chosen = self
            .old
            .iter()
            .enumerate()
            .filter(|(i, o)| self.remove.get(*i) == Some(&true) && o.removable())
            .map(|(_, o)| o.clone())
            .collect::<Vec<_>>();
        if !chosen.is_empty() {
            let detail = chosen
                .iter()
                .filter_map(|o| {
                    o.path
                        .as_ref()
                        .map(|p| format!("FRACTURE {} — {}", o.version, p.display()))
                })
                .collect::<Vec<_>>()
                .join("\n");
            let confirm = format!(
                "{}\n\n{detail}\n\n{}",
                self.t(
                    "Удалить эти проверенные старые версии после успешной новой установки?",
                    "Remove these verified releases only after the new installation succeeds?"
                ),
                self.t(
                    "Отчёты и настройки сохраняются.",
                    "Reports and settings are preserved."
                )
            );
            if msg(
                self.ui.hwnd,
                "FRACTURE Setup",
                &confirm,
                MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2,
            ) != IDYES
            {
                return;
            }
        }
        let o = InstallOptions {
            target: self.target.clone(),
            lang: self.l,
            desktop: self.desktop,
            start: self.start,
            remove: chosen,
        };
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        self.page = Page::Working;
        self.animated_steps = 0.;
        self.phase = "";
        if std::thread::Builder::new()
            .name("fracture-setup-worker".into())
            .spawn(move || {
                let tx2 = tx.clone();
                let result = native::install(o, |_, phase| {
                    let _ = tx2.send(Event::Progress(phase));
                })
                .map_err(|e| e.to_string());
                let _ = tx.send(Event::Done(result));
            })
            .is_err()
        {
            self.rx = None;
            self.page = Page::Failed;
            self.error = self
                .t("Не удалось начать установку.", "Could not start setup.")
                .into();
        }
        self.layout();
    }
    fn tick(&mut self) {
        // Mouse feedback uses native hit testing, including the keyboard focus state
        // from the actual owner-drawn controls. No animation affects input semantics.
        let mut pt = POINT { x: 0, y: 0 };
        let under = unsafe {
            if GetCursorPos(&mut pt) != 0 {
                WindowFromPoint(pt)
            } else {
                null_mut()
            }
        };
        let hot = self
            .ui
            .buttons
            .iter()
            .find(|(_, hwnd)| *hwnd == under && unsafe { IsWindowVisible(*hwnd) != 0 })
            .map(|(id, _)| *id);
        if hot != self.hovered {
            let old = self.hovered;
            self.hovered = hot;
            self.hover_started = Instant::now();
            for (id, hwnd) in &self.ui.buttons {
                if Some(*id) == old || Some(*id) == hot {
                    unsafe {
                        InvalidateRect(*hwnd, null(), 0);
                    }
                }
            }
        } else if hot.is_some()
            && !self.reduce_motion
            && self.hover_started.elapsed() < Duration::from_millis(180)
        {
            for (id, hwnd) in &self.ui.buttons {
                if Some(*id) == hot {
                    unsafe {
                        InvalidateRect(*hwnd, null(), 0);
                    }
                }
            }
        }
        let desired = completed_steps(self.phase) as f32;
        let before = self.animated_steps;
        self.animated_steps = if self.reduce_motion || (desired - before).abs() < 0.04 {
            desired
        } else {
            before + (desired - before) * 0.25
        };
        if (self.page == Page::Working && (self.animated_steps - before).abs() > 0.001)
            || (!self.reduce_motion && self.transition.elapsed() < Duration::from_millis(260))
        {
            unsafe {
                InvalidateRect(self.ui.hwnd, null(), 0);
            }
        }
        if let Some(rx) = &self.old_rx {
            match rx.try_recv() {
                Ok(old) => {
                    self.old = old;
                    self.old_rx = None;
                    self.remove = [false; PREVIOUS_KEYS.len()];
                    self.old_page = 0;
                    self.layout();
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.old_rx = None;
                    self.old_check_failed = true;
                    self.layout();
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        loop {
            let Some(rx) = &self.rx else {
                return;
            };
            match rx.try_recv() {
                Ok(Event::Progress(s)) => {
                    self.phase = s;
                    unsafe {
                        InvalidateRect(self.ui.hwnd, null(), 0);
                    }
                }
                Ok(Event::Done(result)) => {
                    self.rx = None;
                    match result {
                        Ok(o) => {
                            self.outcome = Some(o);
                            self.page = Page::Done;
                        }
                        Err(e) => {
                            self.error = explain_error(self.l, &e);
                            self.page = Page::Failed;
                        }
                    }
                    self.layout();
                    return;
                }
                Err(mpsc::TryRecvError::Empty) => return,
                Err(_) => {
                    self.rx = None;
                    self.error = self
                        .t(
                            "Работа завершилась без подтверждённого результата.",
                            "Setup ended without a confirmed result.",
                        )
                        .into();
                    self.page = Page::Failed;
                    self.layout();
                    return;
                }
            }
        }
    }
    fn command(&mut self, id: usize) {
        if self.page == Page::Working {
            return;
        }
        match id {
            RU => self.l = Lang::Ru,
            EN => self.l = Lang::En,
            CLAMAV_HELP if matches!(self.page, Page::Welcome | Page::Review | Page::Done) => {
                msg(self.ui.hwnd, "FRACTURE · ClamAV", self.t(
                    "Встроенные проверки готовы без ClamAV. Внешний ClamAV устанавливается отдельно и только по твоему желанию.\n\nhttps://www.clamav.net/downloads\n\nПосле установки FRACTURE в её папке появятся CLAMAV-SETUP.md и ClamAV-Download.ps1. Инструкция содержит проверенную официальную ссылку, SHA-256 и настройку FreshClam. В обычном PowerShell запусти .\\ClamAV-Download.ps1 без параметров для справки; -Download скачивает после подтверждения, -VerifyFolder проверяет скачанные файлы офлайн. Ничего не запускается.\n\nSetup не подключается к сети, не устанавливает сторонние антивирусы и не отключает Defender.",
                    "Built-in checks work without ClamAV. Connect external ClamAV only if you choose.\n\nhttps://www.clamav.net/downloads\n\nFRACTURE installs CLAMAV-SETUP.md and ClamAV-Download.ps1 with verified official links, SHA-256 and FreshClam setup. In ordinary PowerShell run .\\ClamAV-Download.ps1 without arguments for help; -Download asks before downloading, -VerifyFolder checks already downloaded files offline. It never starts the MSI.\n\nSetup stays offline, does not install third-party engines, and does not disable Defender."
                ), MB_OK | MB_ICONINFORMATION);
            }
            BROWSE if self.page == Page::Location => {
                if let Some(p) = native::pick_folder(self.ui.hwnd) {
                    match native::check_destination(&p) {
                        Ok(()) => self.target = p,
                        Err(e) => {
                            msg(
                                self.ui.hwnd,
                                "FRACTURE Setup",
                                &explain_error(self.l, &e.to_string()),
                                MB_OK | MB_ICONWARNING,
                            );
                        }
                    }
                }
            }
            DESKTOP if self.page == Page::Options => self.desktop = !self.desktop,
            START if self.page == Page::Options => self.start = !self.start,
            OLD_PREV if self.page == Page::Options => {
                self.old_page = self.old_page.saturating_sub(1)
            }
            OLD_NEXT if self.page == Page::Options => {
                if self.old_page + 1 < prior_page_count(self.old.len()) {
                    self.old_page += 1;
                }
            }
            OLD1 | OLD2 | OLD3 | OLD4 if self.page == Page::Options => {
                if let Some(i) = self.old_index(id) {
                    if self.old.get(i).is_some_and(Old::removable) {
                        self.remove[i] = !self.remove[i];
                    }
                }
            }
            BACK => {
                self.page = match self.page {
                    Page::Location => Page::Welcome,
                    Page::Options => Page::Location,
                    Page::Review => Page::Options,
                    p => p,
                }
            }
            NEXT => match self.page {
                Page::Welcome => self.page = Page::Location,
                Page::Location => match native::check_destination(&self.target) {
                    Ok(()) => self.page = Page::Options,
                    Err(e) => {
                        msg(
                            self.ui.hwnd,
                            "FRACTURE Setup",
                            &format!(
                                "{}\n{e}",
                                self.t(
                                    "Выбери отдельную новую локальную папку.",
                                    "Choose a new dedicated local folder."
                                )
                            ),
                            MB_OK | MB_ICONWARNING,
                        );
                    }
                },
                Page::Options => {
                    if self.old_rx.is_some() {
                        msg(
                            self.ui.hwnd,
                            "FRACTURE Setup",
                            self.t(
                                "Подожди завершения проверки старых версий.",
                                "Wait for the previous release check.",
                            ),
                            MB_OK | MB_ICONINFORMATION,
                        );
                    } else {
                        self.page = Page::Review;
                    }
                }
                Page::Review => {
                    self.install();
                    return;
                }
                Page::Done => {
                    self.close();
                    return;
                }
                Page::Failed => self.page = Page::Location,
                _ => {}
            },
            EXIT => {
                self.close();
                return;
            }
            _ => {}
        }
        self.layout();
    }
    fn close(&self) {
        if self.page == Page::Working {
            msg(
                self.ui.hwnd,
                "FRACTURE Setup",
                self.t(
                    "Дождись завершения безопасной операции.",
                    "Wait for the current transaction to finish.",
                ),
                MB_OK | MB_ICONINFORMATION,
            );
            return;
        }
        unsafe {
            DestroyWindow(self.ui.hwnd);
            PostQuitMessage(0);
        }
    }
    fn handle(&mut self, m: u32, w: WPARAM, l: LPARAM) -> Option<LRESULT> {
        match m {
            WM_CTLCOLORSTATIC|WM_CTLCOLOREDIT if !self.ui.path_edit.is_null()&&l as HWND==self.ui.path_edit=>unsafe{
                let dc=w as HDC;SetTextColor(dc,WHITE);SetBkColor(dc,BLACK);Some(GetStockObject(BLACK_BRUSH) as LRESULT)
            },
            WM_ERASEBKGND => Some(1),
            WM_PAINT => {
                unsafe {
                    let mut ps: PAINTSTRUCT = std::mem::zeroed();
                    let dc = BeginPaint(self.ui.hwnd, &mut ps);
                    // Paint the content as a single frame. Native child controls are clipped by WS_CLIPCHILDREN.
                    let mut r: RECT = std::mem::zeroed();
                    GetClientRect(self.ui.hwnd, &mut r);
                    let back = CreateCompatibleDC(dc);
                    let bm = if !back.is_null() && r.right > 0 && r.bottom > 0 {
                        CreateCompatibleBitmap(dc, r.right, r.bottom)
                    } else {
                        null_mut()
                    };
                    if !bm.is_null() {
                        let previous = SelectObject(back, bm);
                        self.banner(back);
                        BitBlt(dc, 0, 0, r.right, r.bottom, back, 0, 0, SRCCOPY);
                        SelectObject(back, previous);
                        DeleteObject(bm);
                    } else {
                        self.banner(dc);
                    }
                    if !back.is_null() {
                        DeleteDC(back);
                    }
                    EndPaint(self.ui.hwnd, &ps);
                }
                Some(0)
            }
            WM_DRAWITEM => {
                if l != 0 {
                    self.draw_button(unsafe { &*(l as *const DRAWITEMSTRUCT) });
                }
                Some(1)
            }
            WM_COMMAND => {
                if l != 0 && ((w >> 16) & 0xffff) == 0 {
                    self.command(w & 0xffff);
                }
                Some(0)
            }
            WM_TIMER => {
                self.tick();
                Some(0)
            }
            WM_DPICHANGED => {
                let preferred = if l == 0 {
                    None
                } else {
                    Some(unsafe { *(l as *const RECT) })
                };
                let requested = ((w >> 16) & 0xffff) as u32;
                self.reflow_for_display(
                    preferred,
                    if requested == 0 {
                        actual_dpi(self.ui.hwnd)
                    } else {
                        requested.clamp(48, 768)
                    },
                );
                Some(0)
            }
            WM_EXITSIZEMOVE | WM_DISPLAYCHANGE | WM_SETTINGCHANGE => {
                self.reflow_for_display(None, actual_dpi(self.ui.hwnd));
                None
            }
            WM_CLOSE => {
                self.close();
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

#[cfg(test)]
mod polish_tests {
    use super::*;
    #[test]
    fn toggle_group_centers_marker_and_caption_at_common_dpi() {
        for dpi in [64,96,120,144,192] {
            for (w,h,expected_text) in [(160,48,58),(292,46,170),(258,40,245),(101,29,100)] {
                let r=RECT{left:0,top:0,right:scale(dpi,w),bottom:scale(dpi,h)};
                let (m,t)=toggle_group(r,scale(dpi,expected_text),scale(dpi,14),scale(dpi,9),scale(dpi,10));
                assert!(m.left>=r.left && t.right<=r.right && m.right<=t.left);
                assert!(m.top>=r.top && m.bottom<=r.bottom && t.bottom<=r.bottom);
                assert!((m.left-(r.right-t.right)).abs()<=1);
                assert!((m.top-(r.bottom-m.bottom)).abs()<=1);
            }
        }
    }
}
