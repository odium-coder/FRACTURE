# Current 0.6.5.2 managed signed update

See [MANAGED-UPDATE-V1](MANAGED-UPDATE-V1.md) for the actual transaction and
[RELEASE-SIGNING-VERIFY](RELEASE-SIGNING-VERIFY.md) for the detached Ed25519
publisher signature. The stable managed installer-owned target may install
a newer authenticated raw executable with explicit user consent, restart,
verify new GUI health and commit ownership, then remove the exact owned old
backup. A failed/ambiguous state preserves or restores known files; never
adopt unrelated Portable/older Preview installations. Public metadata checks default on at normal opening and hourly while the app is
open, honor existing explicit opt-outs and show no startup dialog. Metadata
checking is not install/restart consent. Ordinary unsigned Portable releases
are still manual. This is application-level signature verification, not
Windows Authenticode. See release QA for the actual native test evidence.

## Historical ZIP-stage-only candidate and previous designs (not current transaction)

# Current FRACTURE 0.6.5 Preview 2 update workflow

See [native update sidebar and explicit staged ZIP flow](UPDATE-SIDEBAR-0652.md) for the actual new behavior. The running version is 0.6.5-preview.2 / numeric 0.6.5.2. The startup consent is independent of AV, and only checks public GitHub metadata. A newer official canonical Portable asset with verified metadata may be downloaded on a separate explicit request into guarded inert staging; the bytes are not independently publisher-signed. No actual installation, self-replacement, UAC or deployment is implemented. Previous designs below are historical source context.

# Update Center in UI Preview 3 (current)

The current running build is 0.6.5-preview.1 with numeric comparison version 0.6.5.1. Exact semantic tag aliases v0.6.3-update.preview.2, v0.6.3-ui.preview.3, v0.6.4-desktop.preview.1, v0.6.4-desktop.preview.2, v0.6.4-desktop.preview.3 and v0.6.5-preview.1 must be explicitly marked prerelease. They are advisory only, rejected if represented as stable, and cannot become deployment descriptors. Windows deployment is still disabled; signed stable MSIX packages and native transaction tests are prerequisites. Separate matching Setup and Portable are provided; the update catalog does not run Setup. Explicit Debian media acquisition is a separate flow, not an application update.

The following notes describe the underlying previous Update Center preview and unchanged metadata-only boundary.

---

# Центр обновлений FRACTURE

**Эта сборка — предпросмотр.** Она проверяет настоящий каталог релизов в GitHub; отсутствие подписанного стабильного пакета не маскируется кнопкой «готово». Запуск установщика из интернета, автоматическое обновление по таймеру и установка сертификатов отсутствуют.

## Что нажать

- **Настройки → Обновления.** Приложение сравнивает установленную версию с выпусками `odium-coder/FRACTURE`. Для версий Preview показывает тег, но ничего не устанавливает. Если локальная версия новее публичной, понижения не будет.
- **Мини-система → Пакет ОС.** Это независимый поиск **FRACTURE Desktop**, не обновление основного приложения. Если нет подходящего пакета, так и будет написано. При неопределённом издателе статус регистрации ОС — «не подтверждена», а не «установлена». Встроенная Mini OS (демо) существует отдельно: это ограниченная демонстрация, а не основание считать полноценный Desktop установленным.
- Каждая проверка выполняется только по команде пользователя. Запрашиваются открытые метаданные через HTTPS, без отправки файлов, хешей образцов или ключей. Ошибки сети, лимит GitHub, неполный либо некорректный ответ и отсутствие доверенного издателя блокируют установку. Для этой версии используется прямое соединение без прокси.
- На Windows доступна та же проверка без GUI: `FRACTURE-Update-Center-Preview.exe --check-updates app C:\Temp\new-app.txt ru` или `--check-updates desktop C:\Temp\new-desktop.txt en`. Укажи новую локальную папку/имя отчёта, в которой разрешена запись; существующий файл не перезаписывается. Команда проверки не устанавливает обновления.

## Обновления без повторного Setup

Для настоящей установки канал спроектирован вокруг отдельного MSIX-пакета на компонент. Windows сопоставляет идентичность, версию и цифровую подпись, обслуживает регистрацию для текущего пользователя и замену версии. Это **не** самоперезапись переносимого EXE. У владельцев старой переносимой/обычной установки будет один переход на доверенный MSIX. Две разные установки могут остаться рядом; эта программа не удаляет старую и не переносит её настройки автоматически. Дальше один и тот же подписанный пакет обновляется штатным Установщиком приложений без запуска Setup повторно.

В этой версии **даже при публикации подходящего MSIX и заданном издателе** кнопки только читают метаданные и сообщают статус. Код не вызывает ShellExecute, PowerShell или иной путь установки: проверять ассоциацию файла и затем открывать его по пути недостаточно, поскольку между этими действиями обработчик или сам дескриптор могут измениться. Будущую установку надо проводить отдельной транзакцией Windows, привязанной к идентичности пакета и неизменному входу до её завершения, с явным согласием, проверкой регистрации и нативным испытанием на подписанных сборках. Написание XML ≠ выполнение деплоя. Откат и перенос настроек пока не реализованы и не тестировались. Эта версия использует отдельный каталог настроек Preview и не удаляет прежнюю сборку или её настройки.

В этой сборке нет доверенного издателя, подписанного пакета и Windows-теста настоящего обновления. Проверка доступной версии работает независимо от этого. Полная гостевая ОС, браузер и запуск исследуемых EXE не входят в эту portable-сборку.

## Контракт канала для сопровождающего

1. Выпускайте **основной и гостевой компоненты как разные пакеты**. Идентификаторы: `FRACTURE.LocalAnalyzer` (теги `vA.B.C[.D]` / исторический суффикс `BugFix`; asset `FRACTURE-App-x64.msix`) и `FRACTURE.GuestDesktop` (теги `desktop-vA.B.C[.D]`; asset `FRACTURE-Desktop-x64.msix`). Числа 0–65535 без ведущих нулей. Тег соответствует четырёхчастной версии пакета (пустое последнее поле = 0); целевая архитектура x64.
2. У издателя должен быть действующий сертификат для подписи кода, цепочка которого уже признаётся Windows на целевой машине. Субъект доверенного издателя задаётся при **сборке приложения** через `FRACTURE_MSIX_PUBLISHER` и совпадает с Publisher в манифесте MSIX; поддерживаются обычные простые имена X.500, не произвольные OID или XML. Значение не скачивается из каталога и не запрашивается у пользователя. Здесь не выдаётся/не создаётся закрытый ключ, не изменяются сертификаты системы и не генерируется самоподписанная «продакшен»-подпись.
3. Собирайте MSIX средствами Windows SDK; подпишите его у себя, проверьте подпись и версии до загрузки. При ротации ключа оставляйте тот же верифицированный Publisher и соблюдайте политики Windows. При смене Publisher требуется независимо доставленное доверенное изменение конфигурации/миграция, а не замена издателя по сети. Сохраните прикладные данные и протестируйте перенос между реальными версиями. Проверьте на штатной Windows переход со старого Setup, второе обновление поверх установленного пакета и ошибку подписи/недоступную службу.
4. Размещайте в официальном репозитории опубликованный стабильный релиз (не draft и не prerelease). Принимается только ожидаемый точный asset, размер в пределах лимита, статус uploaded и SHA-256 указанного формата. Дубликаты, переадресация API, чужой хост или неопределённая локальная регистрация блокируют установку. При 50 и более объектах первой страницы текущая версия прекращает проверку вместо ложного заявления о полноте.
5. SHA-256, прочитанный из GitHub API, **не** является независимой подписью и в этой версии служит проверкой формы метаданных, а не самостоятельной проверкой загруженного содержимого. FRACTURE не скачивает пакет. Реализовано и протестировано формирование ограниченного дескриптора `.appinstaller` с ожидаемыми Name/Publisher/Version/Architecture и адресом пакета. Дескриптор не передаётся системе в Preview; проверка подписи, транзакция и подтверждение регистрации относятся к будущему нативному испытанию. Лимит размера в метаданных не заменяет политику места на диске и проверку пакета при деплое.
6. Проверьте [официальную схему GitHub Releases](https://docs.github.com/en/rest/releases/releases#list-releases), [описание App Installer](https://learn.microsoft.com/en-us/windows/msix/app-installer/app-installer-file-overview), [формат дескриптора](https://learn.microsoft.com/en-us/windows/msix/app-installer/how-to-create-appinstaller-file), [подпись MSIX](https://learn.microsoft.com/en-us/windows/msix/package/signing-package-overview) и [идентичность пакета](https://learn.microsoft.com/en-us/windows/apps/desktop/modernize/package-identity-overview).

## Воспроизводимая проверка

`bash scripts/verify-mini-preview.sh` проверяет приложение и демо, собирает PE x64; `python scripts/verify-update-ui.py` проверяет раскладку кнопок на коде реального окна. Чтобы проверить тот же анализатор метаданных автономно на Linux, передайте JSON из официального API на stdin в `cargo run --offline --locked --example update_catalog`. Образцы для антивирусного анализа в эти проверки не передаются.

Исходники включают шаблон манифеста и `packaging/make-app-msix.ps1` для сопровождающего Windows. Скрипт предназначен только для основного приложения, требует уже существующий сертификат подписи в CurrentUser и установленный Microsoft Windows SDK. Выпуск Windows x64 сначала собирается с закреплённым именем издателя и версией. Скрипт создаёт *новую* папку, не устанавливает пакет и не меняет доверие. После MakeAppx и SignTool имя для публикации выдаётся лишь при успешной проверке подписи действующей политикой Windows. Это заготовка для релизной среды, а не доказательство нативной упаковки или установки в этом Preview. Перед публичным выпуском настройте timestamp по политике издателя, верифицируйте сохранение настроек и реально обновитесь в штатной Windows.

### Что требуется перед включением кнопки «Установить»

- Владелец проекта назначает доверенного издателя и выпускает две безвредные тестовые версии с одной идентичностью. Подписанные сборки и тестовые учётные данные не должны попадать в этот репозиторий вместе с ключами.
- Проверить идентификатор компонента, издателя, версию, целостность, ограничения размера и источник **до** активации. Если поверх MSIX появится свой индекс с хешами, подписывайте его отдельным доверенным ключом; сохраняйте монотонный номер версии/поколения, отклоняйте переиспользование старого индекса и не выдавайте откат за очередное обновление.
- Реализовать прямую Windows-транзакцию без повторного разрешения ассоциации файла; удерживать неизменный пакет/дескриптор до завершения. Не запускать EXE из загрузок и не использовать непроверенный внешний скрипт. В таблице состояний различать «проверено», «скачано», «зафиксировано», «установлено».
- На чистой Windows обычным пользователем проверить: первая установка, обновление без Setup и без потери настроек, независимый пакет Desktop, неправильная подпись/издатель/версия, обрыв загрузки, занятый EXE и перезапуск после сбоя. Старый рабочий пакет должен сохраняться при отказе; политика возврата только к проверенной версии требует отдельного испытания. На несоответствии оставить установку выключенной.
