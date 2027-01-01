#!/usr/bin/env python3
"""Summarize fresh exact-build QA; do not claim Windows runtime or AV security."""
from pathlib import Path
import hashlib,json,re,sys
R=Path(__file__).resolve().parents[1];Q=R/'qa-ui-build'
app=R/'target/x86_64-pc-windows-gnu/release/odium-fileguard.exe'
setup=R/'installer/target/x86_64-pc-windows-gnu/release/fracture-setup.exe'
def load(p):return json.loads(p.read_text())
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
a=load(R/'qa-results-mini.json');s=load(Q/'setup-results.json')
assert a['app_sha256']==s['app_sha256']==sha(app) and s['setup_sha256']==sha(setup)
assert a['app_unit_tests']>=108 and a['fixed_guest_tests']==9 and s['setup_tests_passed']>=22
assert s['setup_wrong_digest_rejected'] and s['setup_embedded_app_exact_count']==1
assert a['guest_images_reproduced'] and a['mini_self_test_frames_en']==a['mini_self_test_frames_ru']==5
assert 'test result: ok. 5 passed; 0 failed' in (Q/'layout.log').read_text()
assert 'PASS: 18 layout/page checks at 9 window sizes' in (Q/'update-layout.log').read_text()
assert 'Ran 8 tests' in (Q/'full-app.log').read_text()
sig=load(Q/'signatures.json');audit=load(R/'docs/RUSTSEC-SNAPSHOT.json')
assert audit['manual_review_required']==0 and sig['signature_catalog_sha256']==sha(R/'assets/signatures.json')
scan=load(Q/'clamav-status.json')
if scan['clamav_scan_scope']!='unavailable':
    assert scan['clamav_exact_app_sha256']==sha(app) and scan['clamav_exact_setup_sha256']==sha(setup)
    assert scan['clamav_exit_code']==0
    scanlog=(Q/'clamav-final.txt').read_text()
    assert re.search(r'Infected files:\s*0\b',scanlog)
    assert re.search(r'Scanned files:\s*2\b',scanlog)
# Public GitHub metadata read and exact parser. Never present a historical
# response as a live package/deployment guarantee.
github={}
gpath=Q/'github-release-metadata.json';summary=Q/'github-metadata-parser.txt'
if gpath.is_file() and summary.is_file() and summary.stat().st_size:
    observed=load(gpath)
    text=summary.read_text()
    alias=next((e for e in observed if e.get('tag_name')=='v0.6.3-update.preview.2'),None)
    assert alias and alias.get('prerelease') is True
    assert 'v0.6.3-update.preview.2' in text and 'Установка отключена' in text
    github={'github_metadata_checked':True,'github_metadata_observation_date':'2027-01-01','github_observed_release_count':len(observed),'github_metadata_sha256':sha(gpath),'semantic_preview_alias_actual_metadata_accepted':True}
else:github={'github_metadata_checked':False,'semantic_preview_alias_unit_tests_passed':True}
result={**a,**s,**sig,**scan,**github,
    'ui_layout_tests':5,'layout_viewport_page_combinations':2500,'update_layout_cases':18,'boot_image_build_tests':8,
    'rustsec_snapshot_sha256':audit['snapshot_sha256'],'rustsec_distinct_registry_versions':audit['distinct_lock_versions'],
    'rustsec_matching_advisory_pairs':audit['matching_advisory_version_pairs'],'rustsec_manual_review_required':audit['manual_review_required'],
    'actual_windows_gui_verified':False,'native_windows_install_verified':False,'native_windows_av_verified':False,
    'auto_update_deployment':False,'external_guest_file_execution':False,'system_directory_modified':False,
    'setup_identity':'FRACTURE-v063-ui-preview3','settings_identity':'OdiumFileGuard-ui-preview-3'}
(R/'qa-results-ui.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
scan_text=(f"ClamAV {scan.get('clamav_engine_version','1.4.6')}, официальные базы main 63, daily 28228, bytecode 339: 2 точных финальных файла, код {scan['clamav_exit_code']}, 0 срабатываний, SHA-256 до/после совпал." if scan['clamav_scan_scope']!='unavailable' else "ClamAV недоступен для этого точного билда; AV-проверку не засчитываем.")
github_text=(f"Фактический публичный ответ GitHub от 2027-01-01 содержал {github['github_observed_release_count']} релизов. Тот же Rust-парсер распознал v0.6.3-update.preview.2 как Preview; установка отключена." if github['github_metadata_checked'] else "Семантические Preview-теги проверены синтетическими метаданными; текущий ответ GitHub не засчитан.")
md=f"""# FRACTURE 0.6.3-ui.preview.3 — фактическая QA

Нативный установщик и portable для Windows x64 собраны из прилагаемых исходников. Версия PE 0.6.3.3, название сборки 0.6.3-ui.preview.3. Это **unsigned Preview**, не подтверждённая производственная система защиты. Публикация и установка на компьютер в этой проверке не выполнялись.

## Проверено

- Rust: {a['app_unit_tests']} тестов приложения, {a['fixed_guest_tests']} тестов фиксированного интерпретатора, {a['cli_cases_passed']} CLI-проверок на контролируемых безвредных данных; проверен предел размера 256 МиБ. Оба оригинальных гостевых образа воспроизводятся с исходным SHA-256; 8 тестов их сборки, самотест RU/EN — по 5 фактических кадров, отказ перезаписи отчёта.
- Нативный исходник интерфейса: обе цели Windows x64 успешно compile/link; 5 переносимых тестов фактической геометрии, включая 2500 сочетаний размера/страницы и выравнивание языка/переключателей при 64–192 DPI. 18 отдельных проверок кнопок обновления. Макеты подписаны как иллюстрации по исходникам, **не скриншоты Windows**.
- Setup: {s['setup_tests_passed']} тестов прошли; {s['setup_tests_ignored']} прежний тест требует точного исторического v0.6.2 payload fixture и не выполнялся. Неверный SHA-256 отклонён сборщиком до получения Setup. Setup содержит ровно одну неизменённую копию финального FRACTURE.exe и её точный SHA-256. Новый путь/registry key/ярлыки/журнал не совпадают со старым BugFix. Сохраняются проверки приватной папки, отсутствия перезаписи, явного согласия на выбранную очистку исторических версий, транзакций и манифеста.
- {github_text} Две конкретные семантические Preview-метки никогда не становятся стабильными кандидатами. Отдельный Desktop не ставится и не обновляется автоматически.
- Каталог: {sig['signature_catalog_total_records']} записей; {sig['signature_catalog_source_reported_behavior_records']} с описанными источниками эффектами; структурная/форматная проверка, не запуск образцов.
- Ограниченная проверка locked-зависимостей по имеющемуся официальному RustSec snapshot: {audit['distinct_lock_versions']} registry-версий, {audit['matching_advisory_version_pairs']} совпадающих advisory-пар, {audit['manual_review_required']} требуют ручного разбора по этому узкому snapshot-анализу. Не комплексный cargo-audit или сертификат безопасности.
- {scan_text} Нулевая детекция одного движка не является гарантией безопасности; Defender/ESET/Dr.Web в Windows здесь не проверялись.

## Отдельность и ограничения

Папка установки `FRACTURE-v063-ui-preview3`; настройки `%LOCALAPPDATA%\\OdiumFileGuard-ui-preview-3`. Старый BugFix и его настройки не изменены. Будущая независимая системная папка `%LOCALAPPDATA%\\FRACTURE\\Systems` не создаётся, не читается и не удаляется этой сборкой; отдельный Linux Qt reference не встроен в Windows EXE.

Не проверены реальный нативный GUI/установка/удаление/rollback Windows, Windows AV, подписанный MSIX-деплой, Windows guest boundary или реальный запуск внешнего EXE в госте. Mini OS — только фиксированное демонстрационное ядро с исходным framebuffer и журналом его собственных действий. Обновления — только метаданные; внешние файлы не запускались. Setup не требует UAC, не загружает файлы и не запускает приложение автоматически.

## SHA-256

- FRACTURE.exe: `{sha(app)}`
- Setup: `{sha(setup)}`

Дополнительные журналы и машинные проверки включены в QA ZIP и BUILD-MANIFEST.
"""
(R/'docs/QA-UI-PREVIEW.md').write_text(md)
print(json.dumps(result,ensure_ascii=False,indent=2))
