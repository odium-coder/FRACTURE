//! Pure display mapping; does not claim an installed/live guest or a protected sandbox.
use super::windows_guest_plan::{Blocker,Readiness};
pub fn readiness_label(state:Readiness,russian:bool)->&'static str {
 use Readiness::*;
 let pair=match state{
 ChooseOfficialSku=>("Выберите официальный выпуск и язык Windows","Choose an official Windows edition and language"),
 ReviewExactMedia=>("Требуется проверенное издание, хэш и условия","Exact reviewed media and terms required"),
 ReviewLicense=>("Требуется право на отдельную гостевую Windows","Separate Windows guest entitlement required"),
 ReviewOfficialSelection=>("Нужен подтверждённый официальный выбор ISO","Verified official ISO selection required"),
 ApproveOfficialDownload=>("Подтвердите загрузку ISO и размер","Approve ISO and download size"),
 ReadyForDataOnlyAcquisition=>("Подтверждена только подготовка ISO","Data-only ISO acquisition approved"),
 VerifyExistingIso=>("Нужно проверить имеющийся ISO; не запускать","Verify existing ISO; do not launch"),
 HostOrPlanBlocked=>("Подготовка Windows недоступна: проверьте требования","Windows guest preparation blocked: review requirements"),
 ApproveCleanInstallRequest=>("Нужно отдельное подтверждение чистой установки","Separate clean installation approval required"),
 ReadyToRequestCleanInstallOnly=>("Допустим запрос чистой установки; ВМ ещё не запущена","Clean install request eligible; VM not started"),
 };
 if russian{pair.0}else{pair.1}
}
pub fn blocker_label(blocker:Blocker,russian:bool)->&'static str {
 use Blocker::*;
 let pair=match blocker {
 OfficialSkuNotSelected=>("Не выбран выпуск/язык Microsoft","Microsoft edition/language not selected"),
 ExactMediaNotReviewed=>("Для этого ISO нет проверенного официального пина","No reviewed official pin for this ISO"),
 LicenseUnavailable=>("Не подтверждено отдельное право использовать Windows в ВМ","Separate guest use rights not confirmed"),
 OfficialSelectionUnverified=>("Официальный выбор/актуальность каталога не проверены","Official selection/current catalog unverified"),
 OfficialSelectionExpired=>("Ссылка Microsoft истекла или срок неизвестен","Microsoft selection expired or freshness unknown"),
 ExactByteCountMissingOrInvalid=>("Нет точного проверенного размера ISO","Exact verified ISO size missing"),
 CatalogHashMismatch=>("Хэш официального выбора не совпал","Official selection hash mismatch"),
 DownloadConsentMissing=>("Нет согласия на этот ISO, размер и место хранения","Exact ISO/size/location consent missing"),
 LocalIsoMissing=>("Официальный ISO ещё не подготовлен","Official ISO not yet prepared"),
 LocalIsoUnverified=>("Происхождение, путь или свежая целостность ISO не проверены","ISO origin/path/fresh integrity not verified"),
 LocalIsoHashMismatch=>("SHA-256 ISO не совпал","ISO SHA-256 mismatch"),
 LocalIsoSizeMismatch=>("Размер ISO недопустим или не совпал","ISO size invalid or mismatched"),
 UnsupportedOrUnknownHost=>("Нужна поддерживаемая Windows 11 Pro/Enterprise x64","Supported Windows 11 Pro/Enterprise x64 required"),
 UnsupportedOrUnknownCpu=>("Поддержка CPU/SLAT не подтверждена","Supported CPU/SLAT not confirmed"),
 HardwareVirtualizationUnverified=>("Аппаратная виртуализация не подтверждена","Hardware virtualization unverified"),
 HyperVFeatureMissingOrUnverified=>("Полная функция Hyper-V не подтверждена; настройка может требовать администратора и перезапуск","Full Hyper-V not confirmed; official setup may need administrator and restart"),
 HyperVServiceOrAccessUnverified=>("Нет подтверждения службы/доступа управления Hyper-V","Hyper-V service/management access unverified"),
 SupportedBackendUnverified=>("WHP DLL или TCG недостаточны: нужна реально подтверждённая Hyper-V Gen2","WHP DLL or TCG insufficient: verified Hyper-V Gen2 required"),
 IndependentDataRootUnverified=>("Независимая папка данных не проверена","Independent data root unverified"),
 InsufficientHostRam=>("Не хватает проверенной свободной RAM и резерва хоста","Insufficient verified available RAM and host reserve"),
 InsufficientHostCpu=>("Недостаточно подтверждённых CPU-потоков хоста","Insufficient confirmed host CPU threads"),
 InsufficientStorage=>("Недостаточно подтверждённого места на диске данных","Insufficient verified data volume storage"),
 GuestGenerationInvalid=>("Требуется ВМ поколения 2","Generation 2 VM required"),
 SecureBootUnverified=>("Secure Boot в плане гостя не подтверждён","Guest plan Secure Boot unverified"),
 VirtualTpmUnverified=>("Виртуальный TPM 2.0 не подтверждён","Virtual TPM 2.0 unverified"),
 GuestCpuRamDiskInvalid=>("Требуется ≥2 vCPU, RAM 4–16 GiB, виртуальный диск 64–256 GiB","At least 2 vCPU, 4–16 GiB RAM, 64–256 GiB virtual disk required"),
 DataSlotInvalid=>("Неподтверждённая отдельная область данных","Invalid independent data slot"),
 SharingOrUnknownSamplesUnverified=>("Запрет общих папок, устройств, буфера или неизвестных файлов не подтверждён","Host shares/devices/clipboard/sample restrictions unverified"),
 NetworkModeUnverified=>("Нужен отключённый или отдельно разрешённый режим сети чистой установки","Offline or separately approved clean-setup network required"),
 CleanSetupNetworkConsentMissing=>("Сеть для чистой установки не подтверждена отдельно","Separate clean-setup network consent missing"),
 CleanInstallConsentMissing=>("Нет согласия на конкретный план чистой установки","Exact clean-install plan consent missing"),
 };
 if russian{pair.0}else{pair.1}
}
