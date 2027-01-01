# Integration in FRACTURE 0.6.5-preview.2

Open Mini-system → Windows / Mini OS → Check Windows. The report uses the existing actual read-only host checks through a conservative bridge. Unsupported or unmeasured prerequisites remain unconfirmed; WHP access denied or DLL presence cannot satisfy Gen2 preflight. The proposed numeric minimum is informational. The UI does not collect a license, acquire Microsoft ISO media, create a VM, enable host features, restart, or permit external guest-file execution. All public-app readiness data in this build are local read-only diagnostics and a plan, not a working Windows guest. The optional separate developer feature for a clean licensed guest is not compiled into the ordinary EXE or Setup. Native clean guest provisioning/boot and isolation are unverified.

## Original source-only architecture research

# Windows guest: отдельный исходный план готовности в FRACTURE 0.6.5

Этот документ относится только к Windows-модулю, не к работающему отдельному Linux Desktop или Mini OS текущего приложения. Политика и read-only bridge подключены; никакой Windows VM или ISO не загружается и не запускается.

# FRACTURE 0.6.5 — план настоящей Windows VM (source-only)

**Не готовая виртуальная Windows и не запуск файлов.** В этой ветке только проверяемая модель подготовки, реальные статусы существующей диагностики и отдельные согласия. Никакие системные функции, настройки безопасности, Windows media, учётные записи, лицензии, виртуальные машины и файлы пользователя не изменены. Нет исполняемых файлов, installer, сетевого клиента, драйвера ядра, гипервизора, команды запуска образца или Windows ISO. Native Windows VM не загрузилась в этой ветке, не заявлена установленной. Linux Field Edition/старый Mini OS остаются отдельными компонентами.

## Реальная поддерживаемая конфигурация

1. Windows 11 Pro или Enterprise x64, совместимый CPU/SLAT и аппаратная виртуализация; реально установленный Microsoft Hyper-V, работающая служба VMMS, проверенный доступ к управлению. Microsoft поддерживает Windows 11 guest Gen2 с Secure Boot и виртуальным TPM 2.0, двумя и более vCPU, памятью минимум 4 GB и виртуальным диском минимум 64 GB. FRACTURE дополнительно предпочитает консервативные 4 GiB/64 GiB и резерв хоста 2 GiB RAM + 8 GiB диска. Не предполагаем свободное место по размеру физического диска; отдельно проверяем целевой том.
2. Если Hyper-V отсутствует, официальное включение Windows feature требует администратора/UAC и перезапуска. Приложение не имеет разрешения активировать, перезапускать, добавлять группы/права, отключать SmartScreen/Defender/Secure Boot/TPM, менять BIOS или восстанавливать политики. Только объяснение и ссылка на официальную документацию; при отказе пользователя действие блокируется.
3. Предыдущая read-only диагностика на ноутбуке показала Windows 11 Pro 25H2, WHP DLL и неготовность полного Hyper-V (VMMS отсутствует/доступ WHP не получен). Это ранее известное наблюдение, не сегодняшняя новая проверка. Наличие DLL, VMMS или WHP capability отдельно не доказывает Gen2 readiness или изоляцию. Native adapter использует только фактический вывод существующей диагностики и оставляет всё непроверенное неизвестным.
4. Проверенный портативный QEMU на Windows относится к известному Debian Linux benign preview. Официальный QEMU TCG не поддерживает гарантии изоляции вредоносного гостя. WHPX требует отдельной Windows Hypervisor Platform feature, а официальный QEMU manual описывает внешний TPM emulator backend как Linux-host only. Мы не считаем существующий portable QEMU/TCG готовым Windows 11/vTPM и не обходим требования Microsoft.
5. После подтверждения базы создать в будущем отдельный Microsoft-supported Gen2 clean Windows guest на независимом диске. Никаких host shares, clipboard, passthrough дисков/USB и неизвестных файлов. Windows setup/activation может потребовать законный сетевой доступ/учётную запись: это отдельное согласие только на чистую установку. Не использовать сеть общего назначения по умолчанию. Для будущей лаборатории потребуются отдельно проверенные границы, снапшоты/сброс, наблюдение и отдельный независимый security review. Даже при всех положительных flags этот модуль не включает динамический анализ.

## Легальный Microsoft ISO

- Microsoft consumer x64 ISO разрешает создать виртуальную машину и бесплатно скачать установочный файл, но сам Windows usage нуждается в соответствующем праве. Не считать физическую OEM/host лицензию автоматически отдельной лицензией на второй одновременно используемый экземпляр. Пользователь выбирает выпуск/язык и подтверждает действительность отдельного права использования Pro VM; не запрашивать/хранить его product key.
- Microsoft предлагает Windows 11 Enterprise Evaluation на 90 дней для оценки организациями/IT-специалистами; это не обещание бесплатной личной бессрочной Windows и не автоматический путь для каждого пользователя. Нужно сверить условия, допустимую цель, срок и точный release/SKU/language/hash, выбранный самим пользователем. Пока нет проверенного пина Evaluation, код возвращает ReviewExactMedia.
- На официальной странице Microsoft 1 января 2027 указана Windows 11 26H2, multi-edition x64. Проверенные значения из публичной SHA-256 таблицы:
  - ru-RU: 3DD71E8F84BFDC0054E1C4383DB2EAC921D21952AC03B2231CB6E9610A2F7423
  - en-US: BD4307DF32BC8AF33B39CCECB1174AEB345386630F89A2B86C7A4E36B55EA650
  - English International: 7E3F373BD3C2321B5D5125DFCF718DFBF1A0ABC50A267118669951890DF98A5D
  Прямые ссылки Microsoft действительны 24 часа от создания. В приложении показывать только официальную landing page, не сохранять временную ссылку или токен, не подставлять произвольные URL. Новая версия/язык/изменённый Microsoft hash требуют повторного review; SHA не угадывать. Точный размер в этой ветке не получен: никакого фиктивного процента загрузки.
- Production consent должен показывать exact release, locale, expected hash, подтверждённый точный byte count, независимое место хранения и одноразовую область согласия. Только после выбора официальной страницы, актуальной сверки выпуска и пина, фактического размера, действительного права использования и отдельного согласия возможна подготовка именно этого ISO (не установка VMware/Hyper-V/драйверов). При изменении размера, языка, пина, получателя, слота или expiry повторная проверка; consent поглощается отдельным воркером после запуска одной операции, отменяется при отмене пользователем. В этой ветке реальный downloader не реализован.
- Если пользователь принёс официальный ISO, независимый read-only worker должен проверить его нерекурсивный обычный файл/путь без reparse, происхождение, полную SHA и свежесть каталога. Не открывать/монтировать исполняемое содержимое, не использовать повреждённый media и не заменять существующий ISO без отдельного разрешения.

## API / интеграция

Объявить sibling modules в библиотеке: windows_guest_plan.rs, readiness_text.rs, lab_host_bridge.rs, опционально download_intent.rs.

- assess_guest принимает HostEvidence, MediaEvidence, LicenseEvidence, GuestPlan, Consent, IsolationEvidence и время. Все технические default Unknown, а предыдущие/недоступные данные не становятся подтверждёнными. Возвращает readiness, независимые списки host/media/download/clean-install blockers, may_stage_official_media и may_request_clean_install. TRUE здесь лишь разрешение сформировать план/запрос; это не завершённая загрузка/созданная ВМ. may_enable_host_features, may_restart_host и malware_execution_enabled всегда FALSE.
- from_readonly_lab преобразует существующий настоящий lab::HostEvidence. Даже VMMS_RUNNING + WHP HypervisorReported дают только WhpDllOnly, не HyperVGeneration2Verified. HRESULT E_ACCESSDENIED отражается WhpAccessDenied. SLAT/firmware false остаются Unknown. Не заполнять edition, CPU supported model, Hyper-V full feature, native management authorization, free memory/disk и независимую data root без дополнительной фактической read-only проверки. Никаких новых native APIs/Windows features или UAC для моста.
- readiness_label и blocker_label предоставляют короткий русский/английский текст без заявления о действующей гостевой Windows.
- plan_official_download возвращает только immutable DataOnlyDownloadIntent с пином, byte count, opaque data slot и сроком; никакого временного URL и выполнения. Не выводить "скачано"/"запущено" пока реальные worker/API результаты не подтверждены.
- Состояние пользователя сейчас: не подтверждены полноценные права и готовность Hyper-V, отдельное право Windows guest и точный официальный ISO. В карточке Windows показывать эти блокировки отдельно от уже действующего Linux preview, с действиями "официальные требования", "выбрать Microsoft ISO", "проверить готовность". Не обещать бесплатную Windows без лицензии и не переключаться на TCG, если backend не готов.

## QA (реально выполнено на cloud Linux)

Rust 1.101.0, edition 2021, std-only. 41/41 новых tests; 10/10 bridge suite (3 новых bridge tests + 7 существующих lab tests из неизменённой копии lab.rs; Lang::t test stub, не Win32). Позитивные фикстуры синтетические и не означают некоторые свойства ноутбука или живого Windows-гостя. Tests включают неизвестный/ложный/AccessDenied для каждого host probe, WHP/TCG блок, отдельную download consent и clean installation consent, expiry, overflow, точные media pins, неполную лицензию, storage/RAM, network/share guards и постоянный запрет вредоносных образцов. Правила тестов поймали опечатку в EN SHA; она исправлена, все 3 строки вновь проверены по официальной таблице.

## Первичные ссылки (проверены 2027-01-01)
- https://www.microsoft.com/en-us/software-download/windows11 — x64 multi-edition ISO, hash table, expiry.
- https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise — evaluation purpose/90 days.
- https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/get-started/Install-Hyper-V — поддерживаемые версии, права администратора/restart.
- https://learn.microsoft.com/en-us/windows/whats-new/windows-11-requirements — Gen2, Secure Boot, TPM, память/CPU/диск.
- https://learn.microsoft.com/en-us/powershell/module/hyper-v/enable-vmtpm — поддерживаемый механизм виртуального TPM (не запускается здесь).
- https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/manage/remotely-manage-hyper-v-hosts — доступ к управлению Hyper-V.
- https://www.microsoft.com/licensing/guidance/Windows-11-Licensing-for-Virtual-Desktops — коммерческое руководство, для OEM прав недостаточно предположения; применять условия конкретной лицензии.
- https://www.qemu.org/docs/master/system/whpx.html — WHPX требует соответствующей Windows feature.
- https://www.qemu.org/docs/master/system/invocation.html — TPM emulator backend OS constraints.
- https://www.qemu.org/docs/master/system/security.html — TCG без гарантий изоляции.

## Повтор тестов

rustc --edition 2021 --test src/tests.rs -o guest_plan_tests
./guest_plan_tests
rustc --edition 2021 --test src/bridge_tests.rs -o guest_bridge_tests
./guest_bridge_tests

В архиве только эти исходники/тесты/копия read-only lab fixture, проверяемые хэши и протоколы. Никаких утилит Windows или образов.
