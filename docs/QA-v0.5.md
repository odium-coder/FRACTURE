# FRACTURE 0.5 Preview — проверка релиза / Release QA

## Что изменилось / Changes

- Новый нативный интерфейс Win32/GDI: адаптивная компоновка, DPI, клавиатурные команды, анимации наведения с учётом настройки Windows. Чёрный минимализм. Оригинальный Rust Setup с переходами, независимыми ярлыками и реальными этапами работы. v0.4 не удаляется автоматически.
- Расширенный статический анализ: SHA-256 по всему файлу, энтропия, проверка соответствия расширения типу, PE-секции и заявленные защитные флаги, ограниченный перечень импортируемых библиотек, структурные предупреждения. Дополнительно: ограниченная инвентаризация ZIP-каталога (объявленные размеры, имена, признаки шифрования и небезопасные пути), без распаковки. Разбор PE ограничен начальным 1 МиБ; таблица сертификатов не является доказательством подлинности подписи.
- Три отдельные локальные интеграции: Defender, ClamAV, совместимый ESET ecls (антивирусы устанавливаются отдельно). Реальные события показываются во время проверки, статусы не смешиваются; отсутствие обнаружения не означает безопасность. Временная копия с проверками SHA-256 и размера, запрошено отсутствие лечения, отказ при ошибке удаления. Приложение ничего не загружает само; сторонние движки могут использовать сеть по собственной политике.
- FRACTURE Lab: более детальные read-only проверки Windows. Отдельная исследовательская модель Mini System. Реальный гостевой OS/гипервизор и драйвер не поставляются. Исполнение входных файлов заблокировано.

## Проверяемые результаты / Verified results

**64 automated source tests** (34 app, 14 setup, 16 research lifecycle), **162 CLI cases**, zero failed/ignored/filtered tests in the full runs. Both x64 release binaries built. Two independent builds with a fixed build epoch, path remapping and disabled PE timestamps produced byte-identical Windows app and Setup binaries; final release hashes match them. Installer build failed as expected with a deliberately incorrect app digest, then succeeded with the correct digest. The release CLI read the exact 256 MiB boundary and rejected a file one byte larger; an existing report remained untouched.

See the adjacent `qa-results.json` and build manifest for the final source fingerprint, exact built application/setup SHA-256, toolchain, test counts and synthetic CLI test results. Package assembly refuses changed sources or binaries after QA. Both archives are CRC checked; Setup contains the exact built application and its recorded hash. v0.4 release files were verified against their original SHA-256 list.

All generated test fixtures are benign and inspected as data, not executed. The Linux native CLI tests check RU/EN reports, independently recomputed SHA-256, malformed input, refusal to overwrite a report, and 256 MiB file-size boundaries. A separate review checked a development snapshot with 128 metadata-only synthetic PE inputs. Layout was numerically checked in development against 112 size/DPI/page cases, not a screenshot.

## Ограничения / Limitations

- This is an unsigned development preview, not a production security certification. Rust prevents many memory-safety problems in safe Rust, but not logic errors, incorrect FFI, OS behavior, malicious dependencies or isolation failures.
- Actual WDK driver/hypervisor, independent guest isolation attestation, live third-party engine scans and Windows crash recovery are not included in the test claims. No suspicious sample execution; no Windows security changes; no VM or driver launch.
- Imported VirusTotal results are historical external data, not newly performed local scans. Scanner exit code 0 is an absence of a reported detection under the vendor's options, not proof of clean content. ESET reference: https://help.eset.com/esu/20/en-US/advanced_cmd.html.
- Cargo.lock inventory is part of the source archive. It is not an external dependency advisory/vulnerability audit.
- Setup's file and registry transactions are fail-closed with manual recovery, not a proven crash-atomic filesystem+registry transaction. The old release remains available for rollback.

Native Windows UI and runtime validation, if later performed, will be documented separately and must match the exact binary hashes.
