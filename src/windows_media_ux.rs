//! Pure UI guidance for user-controlled lawful Windows media acquisition.
//! This never downloads, verifies an entitlement, launches a browser or VM.
use crate::{locale::Lang,windows_guest_plan::{MediaKey,reviewed_reference,MS_WIN10_ISO_LANDING}};
pub const OFFICIAL_ISO_URL:&str=MS_WIN10_ISO_LANDING;
pub const OFFICIAL_CREATION_TOOL_PAGE:&str="https://www.microsoft.com/en-us/software-download/windows10";
pub fn creation_tool_action(explicit_approval:bool,elevated:Option<bool>,key:MediaKey)->LinkAction{
 if !explicit_approval||!key.is_win10(){LinkAction::None}
 else if elevated==Some(false){LinkAction::OpenOfficialPage(OFFICIAL_CREATION_TOOL_PAGE)}else{LinkAction::PresentLinkOnly}
}
pub fn creation_tool_notice(l:Lang)->&'static str{l.t(
 "Открыть официальную страницу Media Creation Tool? FRACTURE не скачивает и не запускает EXE. Если вы самостоятельно выберете инструмент Microsoft, требуется разрешённый сеанс администратора: только «Создать установочный носитель для другого ПК» → x64 → ISO-файл → выбранная локальная папка. НЕ выбирайте обновление этого компьютера, USB или запись на DVD. Полученный ISO нужно полностью сверить: если SHA-256 отличается от официального закреплённого образа, импорт заблокирован. При недоступности сайта используйте уже законно полученный точный ISO. Обходов нет.",
 "Open Microsoft's official Media Creation Tool page? FRACTURE does not download or run the EXE. If independently using Microsoft's tool, its authorized administrator session must select only Create installation media for another PC → x64 → ISO file → your chosen local folder. Do NOT choose Upgrade this PC, USB or DVD burning. Verify the entire ISO afterwards; a different SHA-256 from the reviewed official image blocks import. If the site is unavailable, use an exact ISO already acquired lawfully. No bypass.")}

#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum LinkAction{None,PresentLinkOnly,OpenOfficialPage(&'static str)}
/// Only an explicit click from a known non-elevated UI may open the fixed
/// Microsoft page. A failed token query, or administration session, gets a
/// selectable link instead of spawning a browser with elevated privileges.
pub fn link_action(explicit_click:bool,elevated:Option<bool>)->LinkAction{
 link_action_for(explicit_click,elevated,MediaKey::RetailWin10RuX64)
}
pub fn link_action_for(explicit_click:bool,elevated:Option<bool>,key:MediaKey)->LinkAction{
 let Some(reference)=reviewed_reference(key)else{return LinkAction::None};
 if !explicit_click{LinkAction::None}
 else if elevated==Some(false){LinkAction::OpenOfficialPage(reference.landing_page)}
 else{LinkAction::PresentLinkOnly}
}
pub fn media_label(key:MediaKey)->String{match reviewed_reference(key){Some(r)=>format!("Windows {} {} · {} x64",if key.is_win10(){"10"}else{"11"},r.release,r.language),None=>String::new()}}
pub fn win10_warning(l:Lang)->&'static str{l.t(
 "Windows 10 22H2: обычная поддержка закончилась 14.10.2025. ESU — отдельные условия и право; обновления не подтверждены. Это чистый экспериментальный гость, не среда для неизвестных файлов.",
 "Windows 10 22H2: ordinary support ended 2025-10-14. ESU has separate terms and entitlement; updates are not confirmed. Clean experimental guest only, no unknown files.")}
pub fn workflow(l:Lang)->&'static str{l.t(
 "Основной выбор: Windows 10 22H2 x64; Windows 11 остаётся отдельной опцией. Долговременная Windows — обычный ISO Microsoft и отдельная действующая лицензия именно для выбранной гостевой Windows Pro. При бессрочном праве использования нет режима Evaluation на 90 дней; действуют условия и активация Microsoft. ISO не выдаёт лицензию. FRACTURE не поставляет Windows и не обходит активацию. Бесплатный Debian — отдельная система.",
 "Primary choice: Windows 10 22H2 x64; Windows 11 remains a separate option. Long-term Windows: regular Microsoft ISO plus separate valid Windows Pro guest entitlement for the selected version. With perpetual use rights there is no 90-day Evaluation mode; Microsoft terms and activation apply. The ISO is not a license. FRACTURE neither bundles Windows nor bypasses activation. Free Debian is a separate mode.")}
pub fn short_workflow(l:Lang)->&'static str{l.t(
 "Windows 10 22H2: поддержка завершилась 14.10.2025; ESU отдельно. Не 90-дневная Evaluation: отдельная лицензия на выбранную Windows Pro. ISO не выдаёт лицензию. Windows 11 — опция, Debian — бесплатный режим.",
 "Windows 10 22H2 support ended 2025-10-14; ESU is separate. Not a 90-day Evaluation: separate license for selected Windows Pro. The ISO is not a license. Windows 11 is an option, Debian is the free mode.")}
pub fn acquisition_steps(l:Lang)->&'static str{l.t(
 "1. Откройте официальную страницу Microsoft и вручную скачайте обычный x64 multi-edition ISO выбранной версии и языка. Для Windows 10 в «Источниках» можно также явно вставить свежую официальную HTTPS-ссылку, нажать «Проверить и скачать» (HEAD), затем отдельно подтвердить точный размер и скачивание в новую локальную папку; нативная QA прямой передачи ещё не подтверждена. 2. Сохраните законно полученный ISO на локальном фиксированном диске; «Проверить локальный Windows ISO» сверит весь файл и физический бюджет, даже без доступа к сайту. 3. В экспериментальном QA-контроллере выберите язык, ISO и подтвердите отдельное право на гостевую Windows Pro; нативная проверка ещё требуется. FRACTURE сверяет точный опубликованный SHA-256 и блокирует неизвестные файлы. Установка и активация — штатными средствами Microsoft; офлайн-гость может остановиться на этапе первоначальной настройки, обходов нет. Сборка без экспериментального WHPX-контроллера только проверяет локальный ISO и место; при включённом контроллере чистая установка в собственный динамический диск запускается отдельно по согласию пользователя. Полная нативная проверка Windows остаётся обязательной.",
 "1. Open Microsoft's official page and manually download the regular x64 multi-edition ISO for the chosen version and language. For Windows 10 Sources also accepts a fresh official HTTPS link, offers Check & download (HEAD), then requests approval for the exact size and download into a new local file; native direct-transfer QA remains unconfirmed. 2. Save lawfully obtained ISO on a fixed local disk; Verify local Windows ISO checks the entire file and physical budget even when the site is unavailable. 3. In the experimental QA controller, choose version, language and ISO, and confirm separate Windows Pro guest entitlement; native validation is still required. FRACTURE checks the exact published SHA-256 and blocks unknown files. Use Microsoft's supported installation and activation process; an offline guest may stop during initial setup, with no bypass. A build without the experimental WHPX controller only verifies local ISO and space; when enabled, clean setup on an owned dynamic disk starts separately with explicit consent. Full native Windows verification remains required.")}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn only_fixed_official_page_on_explicit_non_elevated_click(){
  assert_eq!(OFFICIAL_ISO_URL,"https://www.microsoft.com/en-us/software-download/windows10ISO");
  for privilege in [None,Some(true),Some(false)]{assert_eq!(link_action(false,privilege),LinkAction::None)}
  assert_eq!(link_action(true,Some(false)),LinkAction::OpenOfficialPage(OFFICIAL_ISO_URL));
  for privilege in [None,Some(true)]{assert_eq!(link_action(true,privilege),LinkAction::PresentLinkOnly)}
 }
 #[test]fn explicit_link_respects_chosen_version(){
  use crate::windows_guest_plan::MS_ISO_LANDING;
  for k in crate::windows_iso_preflight::LANGUAGES{assert_eq!(link_action_for(true,Some(false),k),LinkAction::OpenOfficialPage(if k.is_win10(){OFFICIAL_ISO_URL}else{MS_ISO_LANDING}));assert_eq!(link_action_for(true,Some(true),k),LinkAction::PresentLinkOnly);assert_eq!(link_action_for(false,Some(false),k),LinkAction::None);assert!(media_label(k).contains(if k.is_win10(){"Windows 10 22H2"}else{"Windows 11 26H2"}));}
  assert_eq!(link_action_for(true,Some(false),MediaKey::NotChosen),LinkAction::None);assert!(win10_warning(Lang::En).contains("ESU"));assert!(win10_warning(Lang::En).contains("2025-10-14"));
 }
 #[test]fn creation_tool_handoff_is_explicit_and_win10_only(){
   assert_eq!(creation_tool_action(true,Some(false),MediaKey::RetailWin10RuX64),LinkAction::OpenOfficialPage(OFFICIAL_CREATION_TOOL_PAGE));
   for p in [None,Some(true),Some(false)]{assert_eq!(creation_tool_action(false,p,MediaKey::RetailWin10RuX64),LinkAction::None);assert_eq!(creation_tool_action(true,p,MediaKey::Retail26H2RuX64),LinkAction::None);}
   assert_eq!(creation_tool_action(true,None,MediaKey::RetailWin10RuX64),LinkAction::PresentLinkOnly);assert_eq!(creation_tool_action(true,Some(true),MediaKey::RetailWin10RuX64),LinkAction::PresentLinkOnly);
   let n=creation_tool_notice(Lang::En);assert!(n.contains("Do NOT choose Upgrade this PC, USB or DVD"));assert!(n.contains("does not download or run the EXE")&&n.contains("SHA-256"));
 }
 #[test]fn workflow_keeps_license_and_no_trial_conversion(){
  for l in [Lang::Ru,Lang::En]{
   let full=workflow(l);let short=short_workflow(l);let steps=acquisition_steps(l);
   assert!(full.contains("90")&&full.contains("Evaluation")&&full.contains("Debian")&&full.contains("ISO"));
   assert!(short.contains("90")&&short.contains("ISO")&&short.contains("Debian"));
   assert!(steps.contains("SHA-256")&&steps.contains("ISO")&&steps.contains("Microsoft"));
  }
  assert!(workflow(Lang::En).contains("separate valid Windows Pro guest entitlement"));
  assert!(workflow(Lang::En).contains("ISO is not a license"));
  assert!(acquisition_steps(Lang::En).contains("without the experimental WHPX controller only verifies local ISO")&&acquisition_steps(Lang::En).contains("explicit consent"));
 }
}
