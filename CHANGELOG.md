# FRACTURE 0.6.5.2 — Preview

## RU
- Управляемое обновление с независимой подписью Ed25519: проверка точного EXE и версии, установка после отдельного подтверждения, перезапуск с проверкой готовности, откат при сбое.
- Предыдущая принадлежащая приложению копия EXE удаляется только после подтверждения нового запуска и подписанной записи. Настройки, Systems и посторонние/старые Preview-папки сохраняются.
- Однократный ручной переход на управляемый Setup для старых и Portable версий. Проверка каталога по умолчанию при запуске и раз в час, только пока открыто приложение. Старый отказ сохранён; без стартового модального окна. Установка требует отдельного согласия.
- Сохранены подготовка Debian с реальным прогрессом и отдельная диагностика Windows. Запуск Windows/неизвестных файлов не включён.

## EN
- Managed Ed25519-authenticated update: exact executable/version verification, explicit installation consent, restart with a readiness check, rollback on failure.
- The prior owned executable is removed only after verified new initialization and signed ownership commit. Settings, Systems, unrelated and older Preview folders are preserved.
- One-time manual migration to managed Setup for older/portable versions. Metadata checks default on at launch and hourly while open, preserve prior opt-outs, and show no startup dialog. Installation still requires separate consent.
- Retains real Debian media progress and separate Windows readiness. Windows guest and unknown-file execution remain disabled.

Нативно проверен реальный переход свежей управляемой .1 на точный подписанный .2 (локальный тестовый пакет), перезапуск, регистрация версии, сохранение данных и очистка предыдущей копии.

Native verification: fresh managed .1 → exact signed .2 using the local release fixture, actual GUI restart, version commit, preserved data and prior-copy cleanup. GitHub network download remains separately unverified.

Preview: application-level update signing is not Authenticode. See release QA for precise test scope.
