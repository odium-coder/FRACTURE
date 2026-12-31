# FRACTURE Lab • 0.6.0 (read-only preview)

## Что действительно работает

На вкладке **FRACTURE Lab** нажми «Проверить компьютер». Выбирать файл не нужно. Проверка запуска файлов не включает и образец не читает. Для отдельной диагностики есть CLI `FRACTURE.exe --lab-status <новый-отчёт.txt> ru` (без выбранного файла).

Вкладка отдельно показывает:
- архитектуру самого компьютера по данным Windows (а не архитектуру нашего процесса);
- доступность Windows Hypervisor Platform (WHP) и результат запроса о наличии гипервизора;
- состояние службы управления Hyper-V (VMMS): в том числе остановка, запуск, пауза, отсутствие, отказ в доступе;
- данные Windows об аппаратной виртуализации и SLAT;
- длительность сбора сведений.

WHP и служба управления Hyper-V выполняют разные задачи: один положительный результат не гарантирует другой. Сведения не являются снимком атомарного состояния компьютера и могут устареть. Для отказов в доступе, ошибок интерфейсов или неожиданных ответов программа сохраняет разные диагностические состояния и исходные числовые коды. Она не объявляет гипервизор «безопасным».

**Поведенческий анализ и запуск файлов отключены.** FRACTURE Mini System пока не имеет реального гостевого образа и проверенного runtime. Программа не создаёт виртуальную машину, не загружает драйвер, не включает системные компоненты, не меняет настройки Windows. Для обычной проверки файла доступна вкладка «Анализ» без запуска файла; отдельно можно запросить проверку установленными антивирусами.

## FRACTURE Mini System — что мы разрабатываем

Цель: собственная минимальная рабочая среда внутри отдельной аппаратно изолированной виртуальной машины. Предполагаемый интерфейс гостя — рабочий экран с одним безопасно подготовленным входным файлом, состоянием сеанса, журналом и кнопкой остановки. Без доступа к домашней папке пользователя, паролям, сети, общему буферу, USB и устройствам хоста. Эта идея не является доступной функцией в версии 0.6.0.

Есть два разных варианта гостевой ОС:
1. Полностью собственная мини-ОС или минимальная учебная среда может обрабатывать специальные тесты. Сама по себе она не воспроизводит поведение обычных Windows-программ.
2. Для анализа обычных Windows EXE потребуется легально полученная чистая Windows в отдельном госте либо доказанная совместимая среда; мы не распространяем образ Windows. Собственными здесь будут интерфейс FRACTURE, контроллер сеанса, политика устройств, сбор ограниченных данных и обработка результатов. Аппаратную границу обеспечивает поддерживаемый гипервизор.

Предпочтительнее сначала разработать и проверить второй путь на отдельном тестовом стенде, потому что задача пользователя — анализ Windows-файлов. Никакие непроверенные образы, виртуальные диски и загрузочные драйверы в 0.6.0 не входят.

## Native probe implementation and boundaries

The release queries Windows using read-only APIs:
- [IsWow64Process2](https://learn.microsoft.com/en-us/windows/win32/api/wow64apiset/nf-wow64apiset-iswow64process2), with the current-process pseudo-handle, reports native host architecture, independently of process emulation. The application targets Windows 11 x64; ARM64 guest support is not inferred.
- [IsProcessorFeaturePresent](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-isprocessorfeaturepresent) reports the CPU/firmware features visible to the current Windows environment. A zero result is displayed as not confirmed, not proof the physical CPU lacks the feature.
- [QueryServiceStatusEx](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryservicestatusex) requests status of the one local VMMS service using SCM connect and service-query-status rights only. The adapter does not use the returned process ID. Unexpected state codes, missing service records, removal, access denial and general failures are distinct.
- [WHvGetCapability](https://learn.microsoft.com/en-us/virtualization/api/hypervisor-platform/funcs/whvgetcapability) is resolved dynamically only from the Windows system DLL. The documented hypervisor-present capability is called with an initialized bounded SDK union with explicit alignment. Only S_OK with sufficient valid reported length is decoded; native HRESULT/missing DLL dependency/missing export/malformed responses are distinct. Merely finding WinHvPlatform.dll is not proof of a running hypervisor.

These are host diagnostics, not an isolation attestation. Service queries are synchronous OS calls on the application's existing worker thread, and collection time is not a guaranteed timeout. No result is an execution permission: the preview has no integrated guest lifecycle or sample execution entry point.

## Candidate guest architecture (future work, not implemented)

The [Windows Hypervisor Platform](https://learn.microsoft.com/en-us/virtualization/api/) supplies hardware partition interfaces, not a full Windows VM runtime. An original Rust VMM still needs reviewed boot and firmware support, guest OS compatibility, minimal virtual devices, resource limits, stop/timeout handling and verified cleanup.

A real FRACTURE Mini System session must fail closed:

1. **Identity.** Obtain a legitimately licensed clean base image, pin its exact verified identity, use a fresh disposable private writable layer and bind the intended benign input to this session. Never resume previously used layers or assume a guest-provided hash proves image identity.
2. **Channels.** No guest network adapter (NAT/host-only included), host directories, clipboard, enhanced sessions, GPU/USB or other device passthrough, host credential forwarding, guest file/command-transfer services, or automatic opening/mounting of guest-written artifacts. Keep the image base immutable and the writable layer separate.
3. **Guest interaction.** Start with an offline harmless fixture; controlled ingress only after an independent boundary review and no automatic execution. The guest display and monitor must be separate from host file selection. Prefer no general-purpose egress at first; only later consider a bounded, audited log format. Never auto-mount guest output disks on the host or consume guest-supplied commands.
4. **Independent evidence.** Check the boundary before launch and continuously during the session. Missing/stale/mismatched results, monitor failure, timeout, cancellation or a changed configuration must halt progress. Guest telemetry can be falsified; an isolated guest's self-report is not evidence of absence of external access.
5. **Disposal.** Require verified worker stop, released partition, discarded writable layer and no mounted guest artifacts. If any cleanup signal is missing, refuse another run. Recover locked/incomplete sessions after application interruption without inadvertently reusing a writable image.

The source-only [research model](../research/README.md) simulates these state transitions and numeric guest address checks; its input observations are invented fixtures. No actual guest firmware, Windows OS, hypervisor, hardware partition or real guest memory exists in it. See the research README for test/demo commands and restrictions.

## Практические блокирующие условия для Windows-гостя

- Наличие системной DLL, положительный CPU-флаг или даже `WHvCapabilityCodeHypervisorPresent` не означают, что доступен полностью конфигурируемый, проверенный безопасный гость. Отсутствие VMMS не равнозначно отсутствию WHP: низкоуровневый API и управляющая служба — разные компоненты.
- WHP предоставляет низкоуровневые разделы, память и vCPU. Для обычных Windows EXE нужен реальный совместимый гостевой runtime/ОС: легальный чистый образ Windows, корректная загрузка и прошивка, виртуальные диски и проверенная модель устройств/прерываний, а не только маленький boot-сектор. Собственная мини-ОС без Windows API/ABI не воспроизводит поведение обычных EXE.
- Перед первым реальным тестом требуется отдельный подготовленный стенд без личных данных, с подтверждённой конфигурацией виртуализации и независимым аудитом границы, ресурсоограничений, внешнего watchdog и очистки. Запрос мягкой отмены синхронного вызова vCPU не гарантирует возврата или остановки. Нужен отдельно проверенный внешний supervisor и подтверждённое освобождение ресурсов.
- Реальный гостевой сборщик событий и доверенная передача ограниченных наблюдений (процессы, файлы, реестр, сеть) — отдельные незавершённые части. Синтетическая модель отчёта и даже правильно обработанный набор событий не являются доказательством полноты наблюдений или безопасности образца.
- Пока перечисленные условия не выполнены и не проверены на независимом стенде, кнопка запуска остаётся отключённой независимо от показаний диагностики. Не следует включать компоненты Windows, отключать защиту или запускать эксперименты на личном компьютере ради положительных индикаторов.

Официальные дополнительные материалы: [системные требования Hyper-V](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/host-hardware-requirements?pivots=windows), [архитектура Hyper-V](https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/reference/hyper-v-architecture), [WHP Run](https://learn.microsoft.com/en-us/virtualization/api/hypervisor-platform/funcs/whvrunvirtualprocessor) и [Cancel](https://learn.microsoft.com/en-us/virtualization/api/hypervisor-platform/funcs/whvcancelrunvirtualprocessor).

## Verification checklist for this preview

The portable unit tests check synthetic native-return classifications and cannot start any file. The Windows x64 target is cross-checked; native execution on Windows has separate QA prerequisites:
- Click FRACTURE Lab without selecting any file, exercise RU/EN and repeat the host check.
- Confirm that every host result keeps execution disabled and changing selected input is unnecessary for the check.
- Compare the displayed raw failure states with independent read-only OS status on dedicated test Windows instances; do not change Windows features or security to obtain a more favorable result.
- Exercise only benign static fixtures. A working preflight does not establish guest isolation. Do not run known malware on a personal machine.

Actual guest isolation and driver validation have not been performed.
