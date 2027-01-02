> Historical **fixed VHDX** preview. For this separate dynamic branch read [WINDOWS-DYNAMIC-GUEST-RESOURCES-RU.md](WINDOWS-DYNAMIC-GUEST-RESOURCES-RU.md) instead.

# FRACTURE — чистая Windows VM: экспериментальный контроллер Hyper-V

## Что реально добавлено
В исходниках есть контроллер настоящей гостевой Windows, а не имитация рабочего стола. Он использует штатные API командлетов Microsoft Hyper-V. Функция компиляции `windows-guest-admin` выключена по умолчанию; обычный выпуск продолжает показывать диагностику готовности. До отдельной нативной проверки не включать этот экспериментальный контроллер в публичное приложение автоматически.

Управление: проверить хост; создать новую **выключенную** Gen2 VM с официальным ISO; запустить; запросить системную VMConnect-консоль; отсоединить установочный ISO при выключенной VM; явно подтвердить аварийное выключение. Никаких операций с посторонними VM, образцами, произвольными дисками или сетью гостя.

## Условия
- Windows 11 Pro/Enterprise x64 с полной ролью Hyper-V и модулем PowerShell, работающей службой VMMS и реальным доступом администратора. Один файл WHP не подходит. После включения компонентов Windows может требовать перезагрузку; контроллер не инициирует UAC, не включает Windows features, не перезагружает хост.
- Минимум 2 vCPU, 4 GiB постоянной RAM для гостя + 2 GiB доступной RAM хоста. 64 GiB **фиксированного** VHDX создаются на выбранном локальном фиксированном NTFS-томе. Перед созданием требуется 64 GiB + фактический размер ISO + 8 GiB резерв хоста, т.е. не меньше 73 GiB. Реальный официальный ISO может быть больше 1 GiB. 8 GiB остатка требуются и перед запуском; место проверяется повторно после копирования и создания диска. Виртуальный диск такого размера — это не «пустые 64 ГБ»; физическая запись может быть долгой. Не сокращать объём Windows 11 ниже официальных требований, не объединять диски и не удалять пользовательские файлы автоматически.
- Настройка Hyper-V **Enhanced Session Mode** должна быть выключена на хосте. Это глобальная настройка, влияющая на другие VM: контроллер её не меняет, пользователь отдельно решает вопрос и выполняет штатную процедуру в Hyper-V Manager.
- Только официальные локальные x64 ISO Windows 11 multi-edition 26H2 с опубликованным Microsoft SHA-256 из каталога, проверенного 2027-01-01: ru-RU, en-US, en-International. При изменении образа/хеша требуется обновление и рецензирование точного каталога, а не обход проверки. ISO скачивает пользователь самостоятельно на [официальной странице Microsoft](https://www.microsoft.com/en-us/software-download/windows11); временные URL не сохраняются. Не распространяем ISO вместе с FRACTURE.
- Отдельная действительная лицензия на гостевую Windows Pro, которую пользователь подтверждает явно. Это декларация, а не автоматическая проверка ключа, лицензии или активации. Лицензия OEM на хост не является автоматически второй лицензией. Ключ, аккаунт и телефон не собираются.
- Официальная Windows 11 Enterprise Evaluation существует, но рассчитана на IT-оценку в организации, имеет ограниченные срок и требования. В этой версии нет проверенного pin точного Evaluation ISO и подтверждённого права использования, поэтому она **не поддерживается**. Не обещаем бесплатную бессрочную Windows.
- Windows 11 Home/Pro для личного использования требуют интернет и Microsoft account на первоначальном этапе настройки, Microsoft прямо публикует это требование. Контроллер принципиально не подключает гостю сеть, не подделывает OOBE и не обходит ограничения. Чистая VM может законно загрузиться до установщика и остановиться на сетевом этапе. Завершение настройки допустимо только по официальному подходящему лицензированному сценарию; подключение clean-setup сети — отдельное ещё не реализованное решение, не использовать сеть при проверке неизвестных файлов. Поддержка конкретной модели CPU и ОС внутри ещё проверяется самим неизменённым установщиком Windows.

## Команды разработчика / QA

Собрать только в отдельной QA-копии **после ревью**:

```text
cargo build --locked --features windows-guest-admin --target x86_64-pc-windows-gnu --release
```

Операции выполняются в уже разрешённом пользователем повышенном сеансе Windows. Файл отчёта — новый локальный .json; перезапись существующего запрещена. Буква тома как одиночный символ. Пример D — только иллюстрация, **не означает достаточное место на диске D**.

```text
FRACTURE.exe --windows-guest help
FRACTURE.exe --windows-guest check D D:\guest-check-new.json
FRACTURE.exe --windows-guest create D D:\guest-create-new.json ru-RU "D:\Downloads\Win11_26H2_Russian_x64.iso" --separately-licensed-clean-guest
FRACTURE.exe --windows-guest start D D:\guest-start-new.json --clean-guest-only
FRACTURE.exe --windows-guest console D D:\guest-console-new.json --clean-guest-only
FRACTURE.exe --windows-guest eject D D:\guest-eject-new.json --eject-clean-installer
FRACTURE.exe --windows-guest poweroff D D:\guest-poweroff-new.json --confirm-poweroff-data-loss
```

Порядок: check → явный выбор официального ISO и лицензии → create (конфигурация готовится, VM не стартует) → start → console. Windows устанавливает пользователь обычным способом, без неподдерживаемых обходных действий. Shutdown внутри гостя предпочтителен; poweroff лишь явно подтверждённая операция, возможна потеря данных внутри гостя. Eject только после выключения; оставляет официальный ISO и постоянный VHDX на диске.

## Архитектура и границы
- Запускается только системный Microsoft PowerShell (совпадение защищённого локального пути, PE и локальной Authenticode-политики издателя), не произвольный путь/PATH; без профилей, интерактивных запросов, загрузки модулей из пользовательской папки, ослабления ExecutionPolicy. Фиксированная встроенная программа передаётся отдельным аргументом; параметры пользователя только данные. VMConnect также проверяется перед запуском; командный результат «console requested» — не доказательство фактического окна.
- Новый корень `<том>:\FRACTURE-Windows-Guest-Preview-v1` имеет защищённую ACL администраторов и SYSTEM; существующий неизвестный каталог/VM не подхватываются. Фиксированный VHDX, отдельная копия полного официального проверенного ISO, точный GUID VM, свежий marker и exclusive lock. Исходная ISO не изменяется. Перепроверяются идентификатор VM, расположение, число NIC и включённых integration services, VHDX, DVD, снимки, passthrough и Secure Boot/vTPM. Никакого сетевого адаптера, копирования файлов гостю, USB/дисков/GPU passthrough. Обычная VMConnect basic session передаёт экран/клавиатуру/мышь; ручной ввод clipboard text самим оператором не равен общей папке, и не заявляется, что все каналы связи исключены.
- Перед запуском конфигурация повторно сверяется. Это **не аттестация границы**: не проверена актуальность Hyper-V, нет независимых испытаний на аппаратном стенде, нет защиты от администратора хоста/другого управляющего процесса, возможны изменения конфигурации после проверки. Нет автоматически безопасного перехода от чистой Windows к запуску подозрительного файла.
- Созданный системный диск постоянный. Его нельзя называть одноразовой sandbox-сессией, при выключении он намеренно сохраняется и независим от обновления приложения. Одноразовая проверенная база/снимок, безопасная передача, телеметрия и сброс для динамического анализа здесь не реализованы. Нет каналов передачи произвольных файлов и запуска образцов. В любом JSON `installed_os_verified`, `isolation_attested`, `malware_execution_enabled`, `session_discard` всегда false.
- Ошибка/тайм-аут не означает, что операция отменена. Частичный каталог/VM сохраняются для ручного осмотра, без скрытого удаления/ремонта. После ошибки запуска VM может реально работать; проверить в Hyper-V Manager. Код 0 означает только подтверждённый выполненный запрос по доступным данным, 3 блокировку/неизвестный итог, 2 некорректную команду или невозможность записи отчёта. Состояние установки Windows, лицензия, GUI и поведение образцов не выводятся из статуса VM=Running.

## QA этого исходника
- Пять Rust-тестов политики точных команд/лицензионного согласия/размера/JSON: PASS.
- Реальная сборка Linux CLI с feature и пять entry-point проверок (блокировка платформы/недопустимой команды), четыре повторных отказа перезаписать существующий отчёт: PASS.
- Windows x64 cross type-check с включённой feature и tests: PASS (не выполнение Windows-кода).
- Синтаксис встроенного PS проверен настоящим Microsoft PowerShell 7.6.11 на Linux, подписанный пакет Debian 13 из Microsoft repository: AST 0 ошибок, 161 командный вызов. 8 реальных прогона фиксированного скрипта на Linux с проверкой блокировок платформы, недопустимых действий, неправильного тома и отсутствия согласия: PASS. Windows PowerShell 5.1 и модуль Hyper-V так не тестируются.
- Размер Windows-командной строки по правилам CRT quoting: 22 158 UTF-16 ед. включая NUL для стандартного System32 path (<32 767).
- Ни один ISO Windows не скачивался, не устанавливался и не запускался в облаке. Реальная Gen2 VM, пользовательский установщик, OOBE, VMConnect, физическая граница и действия на ноутбуке не подтверждены этим исходником. Нужен нативный QA на подходящем носителе пространства/лицензии/аппаратуре до включения feature в обычный выпуск.

## Первичные источники (проверены 2027-01-01)
- [Windows 11 VM requirements](https://learn.microsoft.com/windows/whats-new/windows-11-requirements)
- [Windows 11 specs, initial setup](https://www.microsoft.com/en-us/windows/windows-11-specifications)
- [Windows 11 ISO](https://www.microsoft.com/en-us/software-download/windows11)
- [Microsoft licensing guidance](https://www.microsoft.com/licensing/guidance/Windows-11-Licensing-for-Virtual-Desktops)
- [Enterprise Evaluation Center](https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise)
- [Install Hyper-V](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/get-started/Install-Hyper-V)
- [New VM](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/get-started/Create-a-virtual-machine-in-Hyper-V)
- [New-VHD](https://learn.microsoft.com/en-us/powershell/module/hyper-v/new-vhd)
- [Set-VM firmware](https://learn.microsoft.com/powershell/module/hyper-v/set-vmfirmware)
- [vTPM](https://learn.microsoft.com/en-us/powershell/module/hyper-v/enable-vmtpm)
- [Hyper-V Integration Services](https://learn.microsoft.com/windows-server/virtualization/hyper-v/manage/manage-hyper-v-integration-services)
- [VMConnect](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/virtual-machine-connection)
- [VMConnect device sharing](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/enhanced-session-mode)
- [Microsoft Linux Package signatures](https://learn.microsoft.com/en-us/linux/packages)
