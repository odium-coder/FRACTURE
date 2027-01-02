//! Pure layout-facing labels, shared native/paint text for resource button.
use crate::locale::Lang;
pub fn windows_resource(l:Lang,width:i32)->&'static str{
    if width>=136{l.t("Ресурсы ВМ","VM resources")}else if width>=100{l.t("Ресурсы","Resources")}else{l.t("ВМ","VM")}
}

/// Describe capabilities from the compiled feature set, never from an inferred
/// boot result, database match, or merely finding a file at the expected path.
#[derive(Clone,Copy,Debug,Default,Eq,PartialEq)]
pub struct GuestUiFeatures {
    pub clean_windows:bool,
    pub large_data_cd:bool,
    pub reviewed_package:bool,
    pub whpx_debian:bool,
}
impl GuestUiFeatures {
    pub const fn this_build()->Self {Self{
        clean_windows:cfg!(feature="qemu-windows-clean-dev"),
        large_data_cd:cfg!(feature="desktop-large-ingress-dev"),
        reviewed_package:cfg!(feature="debian-offline-package-dev"),
        whpx_debian:cfg!(feature="debian-whpx-qa"),
    }}
}
/// This diagnostic view reports Hyper-V policy facts only. It must not
/// silently substitute those facts for the separate experimental WHPX guest.
pub fn windows_diagnostic_scope(l:Lang,clean_preview:bool,admin_dev:bool)->String{
    let mut p=vec![l.t("Этот раздел показывает только диагностику хоста и план Hyper-V; не журнал работающей ВМ.","This view reports host diagnostics and the Hyper-V plan only; it is not a running VM log.")];
    p.push(if clean_preview{
        l.t("Отдельный экспериментальный контроллер Windows 10 использует QEMU/WHPX и собственный QCOW2. Условия и результаты его подготовки проверяются отдельно; эта сводка не подтверждает загрузку или изоляцию.","The separate experimental Windows 10 controller uses QEMU/WHPX and its own QCOW2. Its prerequisites and preparation results are checked separately; this summary does not establish guest boot or isolation.")
    }else{
        l.t("Запуск Windows из этой сборки недоступен; источники и проверка официального ISO доступны отдельно. В отдельной нативной проверке официальный ISO загрузился до начального экрана Setup в UEFI/WHPX. Полная установка не подтверждена.","Windows guest launch is not enabled in this build; official ISO sources and verification are separate. A separate native UEFI/WHPX optical test reached the initial Windows Setup screen. Full installation is unconfirmed.")
    });
    p.push(if admin_dev{
        l.t("В этой приватной сборке предусмотрен отдельный административный контроллер разработки; эта диагностическая страница его не запускает.","This private build includes a separate administrative development controller; this diagnostic page does not invoke it.")
    }else{
        l.t("Административный контроллер в этой сборке не включён. Диагностика не устанавливает Hyper-V, не запрашивает UAC и не перезапускает компьютер.","The administrator backend is not enabled in this build. Diagnostics does not install Hyper-V, request elevation or restart the host.")
    });
    p.join("\n")
}
pub fn mini_system_guidance(l:Lang,f:GuestUiFeatures)->String {
    let mut lines=vec![
        l.t("Mini OS — встроенная демонстрация. Диагностика хоста отдельно.","Mini OS is the built-in demonstration; host diagnostics are separate."),
        l.t("Debian Live: официальный ISO, проверенные QEMU и CD оформления. Запуск только по явному действию; сеть выключена. Готовность проверяется заново перед запуском.","Debian Live: official ISO, verified QEMU and companion CD. Launch requires an explicit action; networking is off. Readiness is checked again before launch."),
        l.t("В чистом Debian допустим отдельный входной CD с данными только для чтения. Общие папки и обратная передача на хост не предусмотрены.","A clean Debian session may receive a dedicated read-only data CD. Shared folders and transfer back to the host are not supported."),
    ];
    if f.large_data_cd {lines.push(l.t("В этой приватной сборке есть входной CD до 1 ГиБ. В отдельной нативной проверке подтверждены подключение и удаление точного CD, не чтение файла гостем. Размер и хеш не доказывают безопасность содержимого.","This private build supports a data CD up to 1 GiB. Separate native QA confirmed exact CD attachment and removal, not a guest file read. Size and hash do not establish content safety."));}
    if f.reviewed_package {lines.push(l.t("Отдельный пакетный сеанс принимает только проверенный GNU hello с CD. Установка ещё не подтверждена и выполняется вручную внутри гостя. Это не Интернет в госте.","A separate package session accepts only reviewed GNU hello via CD. Guest installation is not confirmed and remains manual. This is not guest Internet access."));}
    if f.whpx_debian {lines.push(l.t("WHPX Debian — отдельный режим Preview; по умолчанию TCG. В отдельной нативной проверке XFCE наблюдался на контрольной отметке 120 с после Enter. Текущий сеанс проверяется независимо, без автоматического перехода.","Debian WHPX is an optional Preview mode; TCG remains default. Separate native QA observed XFCE at the 120 s checkpoint after Enter. This session is independently checked, without automatic fallback."));}
    lines.push(if f.clean_windows {
        l.t("Windows: экспериментальная подготовка чистой Windows 10 из официального ISO с отдельным правом использования. Нужны проверенные компоненты, ресурсы и WHPX; успешная установка заранее не гарантируется.","Windows: experimental clean Windows 10 preparation from an official ISO with separate entitlement. Verified components, resources and WHPX are required; successful installation is not guaranteed.")
    } else {
        l.t("Windows: доступны источники официального ISO, импорт и проверка готовности. Ранее официальный ISO загрузился до начального экрана Setup UEFI/WHPX; полная установка не подтверждена. Запуск Windows в этой сборке не разрешён.","Windows: official ISO sources, import and readiness checks are available. Separate native optical UEFI/WHPX QA reached initial Setup; full installation is unconfirmed. Windows guest launch is not enabled in this build.")
    });
    lines.push(l.t("Ни один режим здесь не предназначен для выполнения неизвестных или подозрительных программ. Это не аттестация песочницы.","None of these modes is intended for executing unknown or suspicious programs. This is not a sandbox attestation."));
    lines.join("\n\n")
}

#[cfg(test)]mod tests{
 use super::*;
 #[test]fn guest_guide_matches_features_and_scope(){
    for l in [Lang::Ru,Lang::En] {for n in 0..16 {
      let f=GuestUiFeatures{clean_windows:n&1!=0,large_data_cd:n&2!=0,reviewed_package:n&4!=0,whpx_debian:n&8!=0};
      let s=mini_system_guidance(l,f);
      assert!(s.contains(l.t("сеть выключена","networking is off")));
      assert!(s.contains(l.t("только для чтения","read-only data CD")));
      assert_eq!(s.contains("GNU hello"),f.reviewed_package);
      assert_eq!(s.contains(l.t("1 ГиБ","1 GiB")),f.large_data_cd);
      assert_eq!(s.contains("TCG"),f.whpx_debian);
      assert_eq!(s.contains(l.t("успешная установка заранее не гарантируется","successful installation is not guaranteed")),f.clean_windows);
      assert_eq!(s.contains(l.t("Запуск Windows в этой сборке не разрешён","Windows guest launch is not enabled in this build")),!f.clean_windows);
      assert!(s.contains(l.t("подозрительных программ","suspicious programs")));
    }}
 }
 #[test]fn diagnostic_scope_distinguishes_hyperv_plan_and_private_whpx(){
    for l in [Lang::Ru,Lang::En]{for clean in [false,true]{for admin in [false,true]{
      let r=windows_diagnostic_scope(l,clean,admin);
      assert!(r.contains("Hyper-V"));assert_eq!(r.contains("QCOW2"),clean);
      assert_eq!(r.contains(l.t("административный контроллер разработки","administrative development controller")),admin);
      assert_eq!(r.contains(l.t("Запуск Windows из этой сборки недоступен","Windows guest launch is not enabled in this build")),!clean);
      assert!(r.contains(l.t("не журнал работающей ВМ","not a running VM log")));
    }}}
 }
 #[test]fn compact_resources_names_and_preview_version(){
    for (w,ru,en) in [(70,"ВМ","VM"),(100,"Ресурсы","Resources"),(136,"Ресурсы ВМ","VM resources"),(174,"Ресурсы ВМ","VM resources")]{
      assert_eq!(windows_resource(Lang::Ru,w),ru);assert_eq!(windows_resource(Lang::En,w),en);
    }
    let v=crate::updates::APP_VERSION.0;
    let name=if v[3]==0{format!("v{}.{}.{} Preview",v[0],v[1],v[2])}else{format!("v{} Preview",crate::updates::APP_VERSION)};
    assert_eq!(crate::updates::APP_DISPLAY,name);
 }
}
