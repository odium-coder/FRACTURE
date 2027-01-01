# FRACTURE 0.6.5-preview.2 · Windows x64 · authenticated managed update

**Preview, PE numeric version 0.6.5.2.** This release implements the actual
managed application update transaction separately from static analysis,
known benign Debian/Mini OS and read-only Windows readiness. It is not a
production-certified malware sandbox.

- Новый Setup создаёт стабильную отдельную установку `FRACTURE-managed-v1`
  с неизменяемым начальным подтверждением принадлежности. Для старых
  Preview/Portable нужен однократный ручной переход; чужие папки и старые
  регистрации не усыновляются и не очищаются автоматически.
- Подписанные обновления: закреплённый независимый Ed25519 public key,
  канонический манифест, точные версия/размер/SHA-256 EXE. После явного
  согласия обновление готовится, перезапускает управляемое приложение,
  проверяет реальную готовность нового GUI и текущую подписанную запись.
  Предыдущая собственная копия удаляется только при подтверждённом успехе;
  при сбое сохраняется/восстанавливается предыдущая версия либо остаётся
  недеструктивное состояние восстановления. Проверка только публичных
  метаданных каталога включена по умолчанию при запуске и раз в час, пока
  открыто приложение. Прежний явный отказ сохранён; отключение доступно
  в настройках без стартового модального окна. Это не разрешение
  устанавливать обновление или перезапускать приложение.
- Ed25519 подтверждает подписанные байты обновления, не является Windows
  Authenticode. Setup/Portable не имеют подтверждённой Authenticode-подписи.
  Не обходите системные предупреждения только из-за названия приложения.
- Настройки `%LOCALAPPDATA%\OdiumFileGuard-desktop-preview-1` и независимые
  данные `%LOCALAPPDATA%\FRACTURE\Systems` не заменяются при обновлении.
  Запуск незащищённых/неизвестных программ и Windows guest отключён.
- [Подробности управляемого обновления](docs/MANAGED-UPDATE-V1.md) ·
  [Проверка подписанного релиза](docs/RELEASE-SIGNING-VERIFY.md) ·
  [Setup](docs/QA-SETUP-MANAGED-SOURCE.md) · [QA](docs/QA-DESKTOP-PREVIEW.md).

Native positive/update failure test scope is recorded in the release QA,
not inferred from cross-build. Private clean guest development code and
the private local-update QA switch are not included in the ordinary app.

## Historical staging-only candidate and earlier releases (not the current updater)

# FRACTURE 0.6.5-preview.2 · Windows x64 · Preview update workflow

**Unsigned development preview, numeric Windows version 0.6.5.2.** Static file inspection and a known benign Debian Live Desktop controller. Not a production malware sandbox or a certified antivirus.

- «Обновления»: можно включить автоматическую **проверку каталога** при запуске; это отдельное согласие, не настройка антивирусов. Новая официальная версия с ожидаемым Portable-архивом предлагает отдельное скачивание. Проверяется размер и SHA-256 из HTTPS-метаданных GitHub; это проверка загруженных байтов, не подпись издателя. Архив сохраняется как отдельный stage-файл без замены существующего; его целостность подтверждается на момент сохранения, не запускается, не распаковывается и не заменяет работающую программу. Для ручного перехода используйте отдельную папку/подтверждённый релиз. Автоустановка и неподтверждённая замена файлов не выполняются.
- «Мини-система»: прежний локальный read-only probe и явная загрузка закреплённого Debian 13.8 XFCE Live (3.847 ГБ), фактический прогресс/отмена до сохранения, SHA-512/no-replace commit. Для запуска проверяются официальный ISO, точный 361-file runtime QEMU, CD оформления и RAM. QEMU и CD не скачиваются сами. Гостевая среда только для известного доброкачественного Linux, не для неизвестных файлов.
- Windows Lab: фактическая проверка хоста и лицензированного clean-guest плана. Публичный EXE и Setup не включают экспериментальный административный backend; загрузка Windows, приглашение UAC, активация Hyper-V, запуск Windows и подозрительных файлов отключены. Отдельный opt-in исходный developer feature требует независимой проверки, уже авторизованной администраторской среды и легального точного образа; не является подтверждённой изоляцией.
- Setup содержит ровно текущий проверенный EXE, отдельная установка `FRACTURE-v065-preview2`; прежний Preview1 и общие системные данные защищены. Настройки: `%LOCALAPPDATA%\OdiumFileGuard-desktop-preview-1`. Независимая системная папка: `%LOCALAPPDATA%\FRACTURE\Systems`. Нет удаления или перезаписи старого выпуска по умолчанию.
- [Desktop](docs/DESKTOP-PREVIEW.md) · [Debian](docs/DEBIAN-PROVISIONING.md) · [Windows readiness](docs/WINDOWS-GUEST-READINESS.md) · [Update center](docs/UPDATE-CENTER.md) · [Setup source QA](docs/QA-SETUP-0652-SOURCE.md) · [Current QA](docs/QA-DESKTOP-PREVIEW.md).

Native Windows installation, ordinary Debian boot/download, verified new-release download, visual flicker and independent guest isolation remain unverified for this build. No malware sample execution.

## Historical releases (not current installation instructions)

# FRACTURE 0.6.5-preview.1 · Windows x64 · Desktop provisioning preview

**Unsigned development preview, numeric Windows version 0.6.5.1.** Native Rust static file inspection and a known benign Linux Desktop controller. This is not a tested production sandbox, full antivirus, or unrestricted Windows guest.

- Portable: распакуйте архив в новую приватную локальную папку и откройте FRACTURE.exe. Setup устанавливает этот же точный EXE в отдельную папку выпуска; старые версии не удаляются без отдельного выбора.
- «Мини-система» сразу проверяет локальный образ Debian; если он отсутствует, предлагает **Установить Linux Debian?**. После отдельного подтверждения загружается только известный официальный Debian 13.8 XFCE Live ISO (3.847 ГБ). Показаны фактические байты, процент и примерно оставшееся время; отмена доступна до сохранения. SHA-512 проверяется перед неперезаписывающим сохранением. Это подготовка образа, не запуск и не установка гостевой ОС.
- Запуск Linux возможен только после повторной проверки закреплённого комплекта QEMU, образа, CD оформления и доступной RAM. QEMU и CD пока не поставляются и не скачиваются автоматически. Windows Lab и встроенная Mini OS (демо) доступны в отдельном разделе «Windows / Mini OS»; Windows-готовность использует реальные сведения хоста, но требования и отдельная лицензия не подтверждены, установка и запуск Windows отключены.
- Настройки этого Preview: `%LOCALAPPDATA%\OdiumFileGuard-desktop-preview-1`; системные образы и runtime хранятся независимо: `%LOCALAPPDATA%\FRACTURE\Systems`. Setup/Portable и проверка обновлений не удаляют системные данные.
- [Debian provisioning](docs/DEBIAN-PROVISIONING.md) · [Desktop controller](docs/DESKTOP-PREVIEW.md) · [Windows readiness](docs/WINDOWS-GUEST-READINESS.md) · [Setup 0.6.5](docs/QA-SETUP-065-SOURCE.md) · [QA](docs/QA-DESKTOP-PREVIEW.md).

This build preserves the previous strict 361-file QEMU manifest, private runtime working/cache paths and reusable GDI backbuffer. Native Windows end-to-end downloads, ordinary Debian Desktop boot, visual flicker and independent isolation verification remain untested for this build. No arbitrary guest files, elevation, host feature activation, automatic application deployment or private QA executable.

## Historical releases (not setup instructions for this Preview)

# FRACTURE 0.6.4-desktop.preview.3 · Windows x64 Desktop Preview · viewport fix

**Unsigned, portable development preview.** This release is not a new Setup and is not a verified production sandbox. Earlier Setup and app instructions remain historical below. Do not install an older Setup expecting this build.

- Распакуйте Portable в новую приватную локальную папку; FRACTURE.exe выполняет локальный статический анализ. Настройки этого приложения: `%LOCALAPPDATA%\OdiumFileGuard-desktop-preview-1`, отдельно от предыдущих выпусков.
- Вкладка «Мини-система»: фиксированная Mini OS, отдельный просмотр подготовленного Linux Desktop, отдельно заблокированная Windows-лаборатория. Для Linux Desktop необходимы проверенные локальные компоненты и фактическая доступная память. Provisioning/runtime: [DESKTOP-PREVIEW.md](docs/DESKTOP-PREVIEW.md).
- Каталог `%LOCALAPPDATA%\FRACTURE\Systems` не заменяется при обновлении приложения. Отдельные системные компоненты не скачиваются и не устанавливаются автоматически. Запуск произвольных файлов и образов отключён. Подписанного MSIX обновления нет.
- Portable не содержит приватный `desktop-qa` бинарник, QEMU или Linux ISO. Приватный QA-режим является инструментом разработчика для известного фиксированного образа, не пользовательским режимом анализа. См. фактический отчёт QA.

Исправление 0.6.4.2: предыдущий нативный тест обнаружил дополнительные кэш-файлы, созданные QEMU внутри закреплённого runtime. Новый запуск использует отдельную рабочую папку и отдельное окружение процесса, не ослабляя строгую проверку комплекта. Старые лишние файлы не удаляются приложением; требуется подтвердить точный комплект. Настройки Preview сохраняются.

Исправление 0.6.4.3: экран гостя и Shift+Tab-оверлей теперь собираются в одной буферной поверхности, затем показываются одним обновлением. Повторный одинаковый кадр не вызывает принудительную перерисовку; смена разрешения и оверлея обновляет картину и карту ввода. Нативный повторный тест мерцания ещё нужен. Исправление кэша 0.6.4.2 и строгая проверка runtime сохранены.

## Исторические инструкции 0.6.3 и ранее (не для установки этого Preview)

# FRACTURE 0.6.3-ui.preview.3 · Native UI Preview

**Отдельная тестовая сборка Windows x64.** Новый минималистичный чёрный интерфейс и собственный нативный установщик без нумерованной боковой шкалы. Внешние файлы не запускаются. FRACTURE не является полной системой защиты или гарантией безопасности.

### Установка этой версии

- Portable: распакуйте архив в новую приватную папку и запустите FRACTURE.exe. Setup: запустите именно FRACTURE-v0.6.3.3-Setup-x64.exe, выберите язык, папку и ярлыки. Установщик содержит **точный бинарник этой Preview**, проверяет SHA-256 и ничего не загружает.
- Новая папка установки: `%LOCALAPPDATA%\Programs\FRACTURE-v063-ui-preview3` либо новый отдельный каталог в выбранной приватной локальной папке. Настройки этой Preview хранятся отдельно: `%LOCALAPPDATA%\OdiumFileGuard-ui-preview-3`. Предыдущие папки и настройки не заменяются, даже если установлен BugFix. Старые зарегистрированные точные выпуски удаляются только при явном отдельном выборе и повторном подтверждении после успешной установки. BugFix 0.6.2.5 и другие Preview не являются целями удаления.
- Установка для текущего пользователя, без UAC и автоматического запуска программы. Установщик и приложение не подписаны цифровой подписью; совпадение SHA-256 с опубликованным манифестом подтверждает идентичность файла, а не безопасность. Windows может показывать обычное предупреждение об издателе. Никаких обходов системной защиты не предусмотрено.
- Обновления: в «Настройки» — проверка приложения, в «Мини-система» — проверка отдельного Desktop. Только метаданные GitHub по запросу, автоматическая установка, загрузка и запуск обновлений отключены. См. [UPDATE-CENTER.md](docs/UPDATE-CENTER.md).

### Mini OS и будущий Desktop

Встроенная Mini OS — собственный фиксированный загрузочный x86-образ, исполняемый внутри ограниченного интерпретатора Rust. Доступны меню, встроенный инертный образец, журнал собственных действий и остановка сеанса. Это **не Windows, не полноценная VM и не песочница для EXE**; внешние файлы и передача остаются заблокированы.

Независимый Linux Qt reference для будущего Desktop не встроен в этот Windows Preview. Предлагаемая архитектура хранения настоящей гостевой системы — `%LOCALAPPDATA%\FRACTURE\Systems`, отдельно от приложения и его настройки обновления. Настоящий Desktop/гостевой образ ещё не установлен; данный Setup не создаёт, не изменяет и не удаляет Systems, пользовательские файлы или существующие настройки. Прототип reference и его тесты поставляются отдельно.

См. [SETUP-UI-PREVIEW.md](docs/SETUP-UI-PREVIEW.md), [QA](docs/QA-UI-PREVIEW.md), [Mini OS](docs/MINI-OS-PREVIEW.md). Все последующие разделы этого файла — **исторические** описания предыдущих версий; команды установки и имена пакетов ниже не относятся к новой Preview.

---

# FRACTURE · Update Center Preview 2

**Настройки → Обновления** проверяет реальные релизы FRACTURE на GitHub. **Мини-система → Пакет ОС** отдельно проверяет наличие полноценного FRACTURE Desktop. Preview не скачивает неподписанные программы и не переустанавливает старый Setup; установка пакетов отключена до проверки подписанного канала на Windows. Подробнее: [установка, обновление и ограничения](docs/UPDATE-CENTER.md).
    
Исторические разделы ниже относятся к предыдущим версиям.
    
---

# FRACTURE 0.6.3 Mini OS Preview

Отдельный portable-предпросмотр: кнопка «Запустить Mini OS (демо)» теперь
исполняет собственный загрузочный гостевой образ внутри ограниченного
Rust-интерпретатора. См. [MINI-OS-PREVIEW.md](docs/MINI-OS-PREVIEW.md).
**Не Windows и не готовая изоляция произвольных EXE.** Setup в исходниках
сохранён как исторический базовый BugFix; новый Setup здесь не собирается.

---

# FRACTURE Lab Preview 1 — отдельная сборка разработки

Это portable-предпросмотр вкладки «Мини-система», а не готовая гостевая Windows.
См. [LAB-UI-PREVIEW.md](docs/LAB-UI-PREVIEW.md). Установщик в этой ветке —
сохранённый исходник BugFix; новый Setup и образ гостя не собирались.
Ниже исторические сведения базового релиза.

---

# FRACTURE 0.6.2.5 BugFix · Preview
**Собственный локальный анализатор файлов для Windows 11 x64. Native Rust desktop application.**

[Официальные сборки / Releases](https://github.com/odium-coder/FRACTURE/releases) · [исходники / source](https://github.com/odium-coder/FRACTURE)

## Установка
1. Открой собственный нативный установщик `FRACTURE-v0.6.2.5BugFix-Setup-x64.exe` либо portable ZIP. Установщик не использует внешний установочный движок, не скачивает файлы, не требует прав администратора и не запускает FRACTURE автоматически.
2. Выбери RU/EN, папку установки и ярлыки на рабочем столе/в Пуске. Конечный каталог должен быть новым отдельным локальным каталогом FRACTURE-v0625 внутри существующей папки с приватными правами доступа (даже пустые существующие папки не заменяются). На странице предыдущих версий есть явная кнопка удаления проверенных выпусков 0.1–0.6.2; по умолчанию всё сохраняется. Только выбранные и повторно подтверждённые точные выпуски удаляются после успешной новой установки и повторной проверки точных файлов; при неизвестных либо изменённых файлах предлагается оставить их или удалить вручную. Личные данные и отчёты не удаляются. BugFix использует тот же каталог пользовательских данных, что 0.6.2, без переноса или стирания настроек. При аварийном завершении Setup останавливает дальнейшие изменения до проверки журнала.
3. В приложении выбери файл до 256 МиБ на локальном диске и нажми «Проверить». Для пакетной проверки интерфейс позволяет выбрать до восьми локальных файлов одним диалогом; проверка последовательная, без внешних антивирусов и запросов VT. Отмена прекращает обработку следующих файлов, но не прерывает чтение уже начатого. Отчёт различает успешно проверенные, ошибочные и пропущенные файлы. SHA-256 считается по всему файлу. Отчёт включает тип по содержимому, PE-метаданные, включая ограниченное чтение имён/ординалов импортов и наблюдения по ним, ограниченные текстовые/скриптовые признаки и метаданные заголовка Windows-ярлыка (без разрешения его цели), энтропию, соответствие расширения, ограниченный каталог ZIP с проверкой локальных заголовков, коллизий имён и объявленного размера без распаковки, точные совпадения с небольшим списком известных хешей и совпадения выбранных ASCII/UTF-16 шаблонов. Для x86/x64 PE выполняется ограниченная настоящая статическая декодировка машинных инструкций с iced-x86; это не восстановление исходного кода, не запуск программы и не динамический анализ. Отчёт объясняет различия между точным известным хешем, антивирусным детектом и совпадением строк; один шаблон не доказывает наличие вируса. В приложение встроена версия локального каталога из 255 точных SHA-256 (251 публичная запись и четыре прежние), включая публично обозначенные образцы из 36 официальных материалов CISA и FBI IC3. Совпадение сопровождается источником, семейством/классом и отдельно отмеченными опубликованными последствиями (162 публичные записи с подтверждённым описанием источника, 33 различных наименования семейств; алиасы возможны). Поиск по названию не является детектом; наблюдение реального поведения не выполнялось. 
 отсутствие совпадения не доказывает безопасность. Это не полноценный самостоятельный антивирус.
4. «Антивирусы» передают проверенную временную копию отдельно установленным Microsoft Defender, ClamAV, совместимым ESET (ecls.exe) и Dr.Web Console Scanner v12 (dwscancl.exe). В настройках можно один раз явно разрешить автоматическую проверку каждого файла после нажатия «Проверить». По умолчанию эта возможность выключена. Согласие перепроверяется перед новым автоматическим сканированием, в том числе при нескольких открытых окнах; уже начатая проверка может завершиться. CLI `--inspect` остаётся статическим. Точное совпадение с известным вредоносным SHA-256 не создаёт дополнительную копию автоматически. FRACTURE ничего не загружает; облачная политика сторонних антивирусов не изменяется. Реальные результаты каждого движка, недоступность, ошибки, незавершённая проверка и ошибка удаления временной копии показаны в интерфейсе и отчёте. Проприетарные движки устанавливаются отдельно; FRACTURE не предоставляет их лицензии и не отключает защиту. Для ClamAV предусмотрена отдельная инструкция официального подключения — без скрытой установки и без перераспространения коммерческих продуктов. Документация: [ESET CLI](https://help.eset.com/esu/20/en-US/advanced_cmd.html), [Dr.Web Console Scanner](https://cdn-download.drweb.com/pub/drweb/windows/workstation/12.0/documentation/html/ss/en/scanner_console.html), [Dr.Web scanner switches](https://cdn-download.drweb.com/pub/drweb/windows/workstation/12.0/documentation/html/ss/en/appendixa_commandparams_switches.html).
5. На странице отчёта опциональный импорт готового VirusTotal file report API v3 JSON принимает только совпадающий SHA-256, явно обозначая историческое внешнее происхождение. Дополнительная кнопка ручного запроса существующего отчёта по SHA-256 требует явного подтверждения и личного ключа на один запрос; передаются хеш и ключ, но не файл. По умолчанию анализ остаётся локальным. См. [условия и приватность](docs/VIRUSTOTAL.md). Загрузки файла в VirusTotal нет. Историческая репутация не равна новой проверке антивирусом. При явно запрошенной внешней проверке отчёт сохраняет реальные наблюдённые коды завершения каждого CLI; отсутствие кода не означает отсутствие угрозы. Для личного некоммерческого исследования используйте собственный API-ключ только в разрешённом владельцем API режиме; ключ не включается в дистрибутив или исходники. Экспорт TXT не перезаписывает существующие файлы.

## Интерфейс
Домашний экран и отчёт ориентированы на профессиональное техническое заключение, происхождение доказательств и рекомендации. Дополнительные параметры, язык, подробный технический отчёт, импорт внешнего результата и диагностика лаборатории перенесены в настройки. Визуальные переходы учитывают системную настройку анимации. В настройках можно отдельно найти возможные локальные CLI-движки без выбранного файла и без запуска сканирования. «Не найден» означает, что программа не обнаружила доступный совместимый CLI в известных фиксированных каталогах, а не что антивирус не установлен. При обнаружении проверяется ограниченный заголовок PE и, для Dr.Web, версия ресурса. Перед фактическим запуском CLI дополнительно требуется локальная Authenticode-проверка и совпадение имени организации издателя с консервативным списком. Неподтверждённый CLI не запускается: легитимные, но неподписанные или неподдерживаемые сборки могут быть заблокированы. Актуальный отзыв сертификатов и доверие к зависимостям не подтверждаются.

## Изоляция
FRACTURE Lab проектируется как собственный интерфейс управления отдельной аппаратно изолированной виртуальной машиной. Самостоятельная разработка гипервизора не является безопасной заменой системной виртуализации. Смотри текущие возможности и ограничения в docs/LAB.md. В этой предварительной версии проверка готовности среды не даёт права исполнять неизвестный файл; запуск блокируется, пока реально проверенной среды нет. FRACTURE **никогда не запускает образец на основной системе**, не отключает защиту и не предлагает обходить SmartScreen. Для заведомо вредоносных программ используй отдельную профессиональную лабораторию. Сто процентов безопасности никто гарантировать не может.

## English
Native offline installer: choose language, destination and independent shortcuts; optional cleanup of supported older versions verifies exact legacy owned files and starts only after the new installation succeeds. No foreign uninstaller execution, no elevation, no Internet download. Portable app is also supplied.
Static analysis, exact SHA-256, bounded PE metadata and string patterns; ZIP central-directory metadata without extraction, optional local Defender/ClamAV/ESET/Dr.Web (separately installed), persistent opt-in automatic scans for user-requested GUI files, optional historical reputation JSON import, bilingual TXT reports. No fresh scan is claimed without evidence. Engine progress is event-based, not an estimated percentage. Read-only discovery and separate local Authenticode trust diagnostics are available without scanning or starting engines. Actual external CLI launch now requires offline trust and an exact signer organization match; unverifiable executables are blocked.
FRACTURE Lab is our own management layer over the hardware virtualization boundary, not a home-grown hypervisor. Read docs/LAB.md for actual readiness and limitations. No sample execution on the host. The preview remains fail-closed until an isolated guest boundary is independently validated.

## Диагностика из командной строки / CLI

- `FRACTURE.exe --inspect <путь-к-файлу> <новый-отчёт.txt> ru` — статический анализ.
- `FRACTURE.exe --inspect-json <file> <новый-отчёт.json>` — локальный структурированный статический отчёт (версия схемы 1, без внешних сервисов).
- `FRACTURE.exe --verify-hash <file> <ожидаемый-SHA-256> <новый-отчёт.txt> ru` — проверка целостности по явно предоставленному хешу, без парсинга форматов. 0 — совпадение, 3 — несовпадение с сохранённым отчётом, 2 — ошибка. Совпадение не подтверждает безопасный источник или издателя.
- `FRACTURE.exe --inspect-av <file> <новый-отчёт.txt> ru --consent-vendor-policy` — отдельно подтверждённая проверка установленными доверенными CLI (их собственные облачные настройки остаются под контролем поставщика). Для точных известных хешей внешняя проверка пропускается без копирования образца.
- `FRACTURE.exe --engines <новый-отчёт.txt> ru` — проверка наличия четырёх возможных CLI в Windows без запуска движков.
- `FRACTURE.exe --signatures <новый-отчёт.txt> ru` — диагностика встроенной локальной базы сигнатур.
- `FRACTURE.exe --catalog-search <семейство-или-SHA-256> <новый-отчёт.txt> ru` — справочник угроз: до 24 локальных записей с источником и описанными последствиями, без открытия образца или сетевой передачи.
- `FRACTURE.exe --engine-trust <новый-отчёт.txt> ru` — локальная проверка подлинности найденных CLI без их запуска.
- `FRACTURE.exe --lab-status <новый-отчёт.txt> ru` — диагностика возможностей Windows без запуска гостя или образца.
- `FRACTURE.exe --self-test <новый-отчёт.txt> ru` — автономная самопроверка хеширования и встроенной базы, без открытия неизвестных файлов.
- `FRACTURE.exe --inspect-many <новый-отчёт.txt> ru <file1> [file2 ... file8]` — статический пакет из 1–8 явно выбранных локальных файлов без запуска, извлечения архивов или внешних антивирусов. Код возврата 0 — все проверены, 3 — отчёт создан, но часть файлов не проверена, 2 — ошибка запроса/записи.
- Все режимы поддерживают `en`; существующие отчёты не перезаписываются. На Linux поиск Windows CLI явно помечен как не выполненный.

## Build
App: stable Rust, x86-64 MinGW-w64 GCC and windres. `cargo test --locked`, `cargo build --locked --release --target x86_64-pc-windows-gnu`.
Native setup: independent crate `installer/`. Set FRACTURE_APP_PATH to the built app's absolute path, FRACTURE_APP_SHA256 to its recorded SHA-256; `cargo test --locked` and `cargo build --locked --release --target x86_64-pc-windows-gnu` from installer/. Build instructions and versioned hash manifest are in docs/SETUP.md.
Unsigned preview; if Windows blocks it, do not bypass the warning. Source and checksums are provided. No claim of external release signing.
