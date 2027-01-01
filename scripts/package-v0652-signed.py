#!/usr/bin/env python3
"""Package exact cross-built, independently matched Windows x64 preview.
No guest execution, host installation, publication or network operation."""
from pathlib import Path
import hashlib,json,re,shutil,struct,tempfile,tomllib,zipfile,subprocess,sys,os
if not __debug__:raise RuntimeError("Integrity assertions required")
R=Path(__file__).resolve().parents[1]
Q=R/'qa-desktop-build';OUT=R/'dist'
V='0.6.5-preview.2';TAG='v0.6.5.2'
APP=R/'regular-ready/FRACTURE-v0.6.5.2-App-x64.exe'
UP_MANIFEST=R/'regular-ready/FRACTURE-v0.6.5.2-Update.manifest'
UP_SIG=R/'regular-ready/FRACTURE-v0.6.5.2-Update.sig'
SETUP=R/'regular-ready/FRACTURE-0.6.5-preview.2-Setup-x64.exe'
if OUT.exists():raise RuntimeError("Refuse overwrite of an existing dist")
def sha(b):return hashlib.sha256(b).hexdigest()
def digest(p):return sha(p.read_bytes())
def load(p):return json.loads(p.read_text())
def info(p):return dict(name=p.name,size=p.stat().st_size,sha256=digest(p))
def pe(b,desc):
    assert b[:2]==b'MZ' and len(b)<32*1024*1024
    offset=struct.unpack_from('<I',b,0x3c)[0]
    assert 64<=offset<=len(b)-96 and b[offset:offset+4]==b'PE\0\0'
    machine,n=struct.unpack_from('<HH',b,offset+4)
    assert machine==0x8664 and 1<=n<=96
    optsz=struct.unpack_from('<H',b,offset+20)[0];opt=offset+24
    assert struct.unpack_from('<H',b,opt)[0]==0x20b
    flags=struct.unpack_from('<H',b,opt+70)[0]; assert flags&0x40 and flags&0x100
    rsrc=None
    for i in range(n):
        p=opt+optsz+i*40;assert p+40<=len(b)
        name=b[p:p+8].rstrip(b'\0');size,raw=struct.unpack_from('<II',b,p+16)
        assert raw+size<=len(b)
        if name==b'.rsrc':assert rsrc is None;rsrc=b[raw:raw+size]
    assert rsrc and b'asInvoker' in rsrc and V.encode('utf-16le') in rsrc and desc.encode('utf-16le') in rsrc
    assert struct.pack('<IIIIII',0xfeef04bd,0x10000,6,0x50002,6,0x50002) in rsrc
    return dict(x64=True,declared_aslr=True,declared_dep=True,manifest_as_invoker=True,
                display_version=V,numeric_file_product_version='0.6.5.2')
def test_count(log,allow_ignored=False):
    pairs=re.findall(r'test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored',(Q/log).read_text())
    assert pairs and all(int(b)==0 and (allow_ignored or int(c)==0) for _,b,c in pairs),log
    return sum(int(a) for a,_,_ in pairs)
assert tomllib.loads((R/'Cargo.toml').read_text())['package']['version']==V
assert tomllib.loads((R/'installer/Cargo.toml').read_text())['package']['version']==V
b=APP.read_bytes();ap=pe(b,"FRACTURE Offline File Analysis");ah=sha(b)
sb=SETUP.read_bytes();sp=pe(sb,"FRACTURE Native Setup");sh=sha(sb)
assert sb.count(b)==1, "setup must include the exact regular app once"
signed=json.loads(subprocess.check_output([sys.executable,str(R/'scripts/verify-signed-release.py'),'0.6.5.2',str(APP),str(UP_MANIFEST),str(UP_SIG)],text=True))
assert signed['canonical_manifest_exact'] and signed['independent_openssl_signature_verified'] and signed['tampered_signature_and_manifest_rejected']
assert signed['sha256']==ah and signed['size']==len(b) and signed['signature_bytes']==64
assert not signed['authenticode_claim'] and not signed['application_executed']
(Q/'signed-release-verification.json').write_text(json.dumps(signed,indent=2)+'\n')
txn=load(Q/'signed-updater-final.json')
# A public release must contain the actual managed update transaction, not
# label the old ZIP-stage-only candidate an automatic updater.
assert txn['native_transaction_code_enabled'] and txn['publisher_signature_pinned']
assert txn['wrong_key_hash_version_and_size_rejected'] and txn['health_failure_recovery_policy_tested']
assert txn['automatic_restart_requires_explicit_consent'] and txn['unrelated_portable_blocked_by_policy']
assert txn['native_transaction_verified'] is True, 'Public managed update release withheld until successful actual native transaction'
assert 'PASS: actual production Ed25519 signature' in (Q/'live-signed-rust-verifier.log').read_text()
if txn['native_transaction_verified']:
    assert txn['native_local_exact_final_target'] and txn['native_current_record_verified'] and txn['native_previous_backup_cleanup_verified'] and txn['native_initial_receipt_unchanged'] and txn['native_ordinary_gui_verified']

build_target=Path(os.environ.get('CARGO_TARGET_DIR', str(R/'target')))
assert digest(build_target/'x86_64-pc-windows-gnu/release/odium-fileguard.exe')==ah
assert not any(x in b or x in sb for x in (b'--fixed-desktop-qa',b'native-fixed-desktop-qa.json',b'--fixed-desktop-qa-selftest'))
assert not any(x in b for x in (b'--windows-guest',b'FRACTURE-Windows-Clean-Preview',b'--separately-licensed-clean-guest'))
qa=load(R/'qa-results-mini.json')
assert qa['app_sha256']==ah and qa['app_unit_tests']>=172 and qa['fixed_guest_tests']==9
assert qa['cli_cases_passed']>=496 and qa['guest_images_reproduced'] and qa['exact_256MiB_limit_verified']
assert qa['mini_self_test_frames_ru']==qa['mini_self_test_frames_en']==5 and qa['mini_self_test_overwrite_refused']
assert qa['actual_windows_gui_verified'] is False and qa['external_guest_file_execution'] is False
assert test_count('ui-layout.log')==6 and test_count('mini-ui-state.log')==2
assert test_count('windows-readiness-ui.log')==2 and test_count('paint-policy.log')==6
assert 'PASS: 18 layout/page checks at 9 window sizes' in (Q/'update-layout.log').read_text()
assert 'PASS: 36 layout/page combinations' in (Q/'update-sidebar-layout.log').read_text()
assert 'PASS: actual public release catalog replay' in (Q/'live-catalog-replay.log').read_text()
assert 'OLD v0.6.4.1 -> 0.6.5.1 | bytes=1266108 | SHA256 verified=b52d3894' in (Q/'upstream-fracture-0652-update-live-stage.log').read_text()
guest_dev_tests=test_count('clean-guest-policy-tests.log');assert guest_dev_tests==5
guest_dev=load(Q/'clean-guest-final-feature-qa.json')
assert guest_dev['feature_crosscheck_passed'] and not guest_dev['native_guest_verified'] and guest_dev['private_not_distributed']
parser=load(Q/'upstream-clean-guest-ps-parser.json')
assert parser['Version']=='7.6.11' and parser['ParserErrors']==0 and parser['CommandCount']>=100
ps_entries=load(Q/'upstream-clean-guest-ps-entry-tests.json')
assert len(ps_entries)==8 and all(row['exit']==3 for row in ps_entries)
cli_entries=load(Q/'upstream-clean-guest-linux-cli-entry-tests.json')
assert len(cli_entries)==5 and sum(row['exit']==3 for row in cli_entries)==4
assert any(row['action']=='execute' and row['exit']==2 and not row['report_created'] for row in cli_entries)
size=int((Q/'upstream-clean-guest-command-line-size.txt').read_text().split()[0]);assert size<32767
for n,h in load(Q/'upstream-clean-guest-sha256.json').items():
    if not n.startswith('qa/'):assert digest(R/n)==h


assert 'Ran 8 tests' in (Q/'full-app.log').read_text()
assert all(re.search(r'test desktop::tests::session_environment_does_not_write_runtime\s+\.\.\. ok',(Q/n).read_text()) for n in ('full-app.log','private-policy-tests.log'))
private_policy=test_count('private-policy-tests.log');assert private_policy>=13
for module,n in [('debian_provision::tests',3),('windows_guest_plan_tests',41),('windows_guest_bridge_tests',3)]:
    actual=len(re.findall(r'test '+module+r'::[^\n]+ \.\.\. ok',(Q/'full-app.log').read_text()))
    assert actual>=n,(module,actual)
scan=load(Q/'regular-clamav.json')
assert scan['regular_clamav_exit_code']==0 and scan['regular_clamav_hash_unchanged'] and scan['regular_clamav_sha256']==ah and scan['regular_clamav_detections']==0
setup=load(Q/'setup-final.json')
# Independently check exact scanner evidence and payload identity in addition to
# the installer owner's final tests; schema is finalized by the build owner.
assert setup['setup_sha256']==sh and setup['app_sha256']==ah
assert setup['setup_bytes']==len(sb) and setup['exact_app_occurrences']==1
assert setup['setup_clamav_exit_code']==0 and setup['setup_clamav_detections']==0 and setup['setup_clamav_hash_unchanged']
assert setup['core_tests_passed']>=24 and setup['payload_tests_passed']>=3
assert setup['native_install_verified'] in (True,False)
assert setup.get('managed_identity_verified',False)
pins=load(Q/'controller-final-sha256.json')
for name,h in pins.items():assert digest(R/'src'/name)==h
runtime=load(R/'src/desktop-runtime-manifest.json');runtime_sha=digest(R/'src/desktop-runtime-manifest.json')
assert runtime['product']=='qemu-msys2-ucrt64-11.2.0-1' and runtime['schema']==1
assert runtime_sha=='c216e03f2bd20edd51afc631101f09e7f053a3dba855d69f9a7e692ac474e170'
assert len(runtime['files'])==361 and sum(x['size'] for x in runtime['files'])==540450871
sig=load(Q/'signatures.json');assert sig['signature_catalog_sha256']==digest(R/'assets/signatures.json')
audit=load(R/'docs/RUSTSEC-SNAPSHOT.json');assert audit['manual_review_required']==0
for n,h in audit['lock_sha256'].items():assert digest(R/n)==h
qa.update(sig);qa.update(scan);qa.update(setup);qa['signed_update']=signed;qa['signed_updater']=txn
qa['cloud_actual_windows_gui_verified']=False
qa['actual_windows_gui_verified']=txn.get('native_ordinary_gui_verified',False)
qa.update(dict(app_version=V,pe_numeric_version='0.6.5.2',windows_x64_compile_link_verified=True,
    ui_layout_tests=6,layout_viewport_page_combinations=2500,center_secondary_layout_checks=81,
    desktop_ui_state_tests=2,windows_readiness_ui_tests=2,update_layout_cases=18,boot_image_build_tests=8,
    private_policy_tests=private_policy,private_qa_built_in_this_release=False,private_qa_distributed=False,
    runtime_session_cache_fix=True,dos_directory_component_fix=True,runtime_pinset_unchanged=True,
    desktop_paint_policy_tests=6,desktop_gdi_backbuffer_source_update=True,native_viewport_flicker_retest_verified=False,
    debian_install_default_screen=True,debian_explicit_confirmation=True,debian_native_download_verified=False,
    debian_pure_policy_tests=3,debian_official_iso_sha512_pinned=True,debian_image_commit_no_replace=True,
    windows_guest_policy_tests=41,windows_guest_bridge_tests=3,windows_readiness_source_integrated=True,
    windows_guest_dev_source_included=True,windows_guest_dev_feature_crosscheck=True,windows_guest_dev_policy_tests=guest_dev_tests,windows_guest_dev_powershell_ast_errors=0,windows_guest_dev_powershell_linux_entry_tests=8,windows_guest_dev_rust_linux_cli_cases=5,windows_guest_dev_command_line_utf16_units=size,windows_guest_public_install_enabled=False,windows_guest_public_download_enabled=False,windows_guest_public_launch_enabled=False,
    runtime_auto_provisioning=False,companion_auto_provisioning=False,
    runtime_manifest_sha256=runtime_sha,runtime_manifest_files=361,runtime_manifest_bytes=540450871,
    runtime_components_bundled=False,normal_desktop_media_bundled=False,rustsec_snapshot_sha256=audit['snapshot_sha256'],
    rustsec_review_required=0,normal_native_windows_desktop_boot_verified=False,native_fixed_desktop_qa_verified_in_cloud=False,
    native_windows_av_verified=False,unknown_file_execution_enabled=False,silent_auto_update_deployment=False,managed_authorized_update_execution=True,
    installer_included=True,portable_update_staging=True,update_sidebar_layout_checks=36,update_real_catalog_replay=True,update_prior_official_bytes_verified=True,update_native_download_verified=txn.get('native_download_verified',False),update_auto_check_opt_in=False,update_metadata_check_default_on=True,update_metadata_check_interval_seconds=3600,update_metadata_check_only_while_open=True,update_startup_modal_removed=True,update_auto_install_managed=True,update_auto_install_requires_explicit_consent=True,update_signature_ed25519=True,update_authenticode_signed=False,update_native_transaction_verified=txn['native_transaction_verified'],native_file_rollback_and_lock_fixtures_verified=txn.get('native_file_rollback_and_lock_fixtures_verified',False),native_full_health_failure_injection_verified=False,windows_guest_admin_public_binary=False,windows_guest_admin_native_test_verified=False,native_readonly_host_prerequisites_observed=True,native_hyperv_services_and_management_read_observed=True,native_host_storage_gate_failed=True,native_host_enhanced_session_precondition_failed=True,native_guest_created_or_started=False,native_host_setting_changes_for_qa=False,appdata_identity='OdiumFileGuard-desktop-preview-1',systems_location=r'%LOCALAPPDATA%\FRACTURE\Systems'))
(R/'qa-results-desktop.json').write_text(json.dumps(qa,ensure_ascii=False,indent=2)+'\n')
md=f'''# FRACTURE {V} — фактическая QA

Windows x64, PE 0.6.5.2, предварительная **неподписанная** сборка. Portable и независимый Setup содержат один и тот же точный проверенный EXE. Ни вредоносные программы, ни произвольные файлы не запускались.

## Что проверено

- Новый центр обновлений: проверка публичных метаданных каталога GitHub при запуске и раз в час, пока окно открыто (по умолчанию включена; прежний явный отказ сохранён; отключается в настройках без стартового модального окна), аутентифицированная raw EXE-транзакция только для управляемой установки. Подпись Ed25519 проверяется по независимому закреплённому ключу перед установкой; точные размер, SHA-256 и числовая версия обязательны. Подписанный update manifest для этого выпуска независимо проверен OpenSSL, повреждённая подпись/каноническое содержимое отклонены. Это **не Authenticode** и не подпись Setup. После отдельного согласия пользователя управляемый механизм завершает старый экземпляр, проверяет состояние нового, сохраняет подписанную запись и удаляет лишь принадлежащую предыдущую копию EXE после подтверждённой готовности. Несоответствие блокирует действие, сбой здоровья сохраняет/восстанавливает старую копию; произвольный Portable и независимые данные не перезаписываются. Нативная транзакция: {'проверена в разрешённой свежей управляемой .1 QA-установке с локальным точным production-signed .2 payload; реальный .2 GUI/запись/очистка подтверждены' if txn['native_transaction_verified'] else 'не подтверждена; исходники и cross-check, Preview'}. Нативная Windows HTTPS-загрузка production updater не подтверждена; предыдущий официальный каталог/Portable проверены отдельно. После воспроизведённой штатной ошибки Windows 1175 устранена первопричина: узко ограниченная защита каталогов управляемой замены допускает необходимые FILE_SHARE_WRITE, но не FILE_SHARE_DELETE; обычные защитные проверки путей не ослаблены. Нативные временные rollback/lock fixtures: {'оба прошли' if txn.get('native_file_rollback_and_lock_fixtures_verified') else 'только компиляция/нет подтверждения запуска'}. Полный намеренный сбой health нового приложения в реальной managed установке не инъецировался. Проверены 36 дополнительных UI-раскладок, replay фактического public GitHub каталога и ранее выпущенного официального ZIP без запуска, downgrade и повреждённые байты отклонены.
- Windows clean guest developer path (отдельный opt-in feature): source/test contract только для лицензированной чистой Windows, без автоматического UAC, настройки Hyper-V или выполнения неизвестных файлов. 5 тестов чистой политики, отдельная Windows x64 cross-сборка, PowerShell AST 0 синтаксических ошибок (официальный Microsoft Linux pwsh, не нативный WinPS5.1), 8 fail-closed Linux PS entry cases, 5 фактических Rust Linux CLI cases (запрос execute отклонён). Ранее сохранённый staging-only developer binary проверен отдельно ClamAV; текущий feature проходит source/cross-check, приватный бинарник исключён из публичного EXE, Setup и ZIP. Реальный гостевой запуск не доказан. Отдельная разрешённая read-only проверка одного Windows-хоста после перезагрузки подтвердила гипервизор, службы и доступ к сведениям Hyper-V; расширенный сеанс был включён, а свободное место не удовлетворяло фиксированному storage gate. Гостевая ВМ не создавалась и не запускалась; настройки хоста для этого теста не менялись. Это не запуск приватного контроллера и не доказательство изоляции.

- {qa['app_unit_tests']} тестов приложения/библиотеки, {qa['fixed_guest_tests']} тестов собственного фиксированного x86-гостя, {qa['cli_cases_passed']} синтетических безопасных CLI сценариев на Linux; лимит 256 МиБ, 5/5 кадров EN и RU, отказ перезаписи отчёта. Оба образа Mini OS воспроизведены из исходников; их кадры совпали с независимыми QEMU данными.
- 6 тестов извлечённой нативной геометрии (2500 комбинаций страницы/окна и 81 новая комбинация центр/вторичная кнопка), 2 теста состояния Desktop, 18 проверок обновлений, 6 тестов политики кадра и 8 тестов сборки фиксированного гостя.
- Вкладка «Мини-система» по умолчанию выполняет только локальное чтение. При отсутствии Debian показывает «Установить Linux Debian?». Сеть только после отдельного согласия на официальный образ 3,847,454,720 bytes; TLS и точный размер, фактические байты/ETA, кооперативная отмена, SHA-512 при передаче и перед атомарным no-replace сохранением. После сохранения отдельная проверка компонентов уже не отменяет загрузку. 3 группы тестов: краткие безопасные fixtures, ошибки размера/хэша/заголовков и ETA/layout; WinHTTP и Windows staging path скомпилированы. Полной загрузки 3.847 ГБ и нативного E2E-теста Windows здесь **не было**.
- Windows Lab: 41 тест чистой политики, 3 теста моста существующих измеренных host-фактов и 2 теста извлечённой UI-логики. WHP DLL или отказ в доступе не разрешают ВМ. Windows скачивание/установка/запуск, UAC, изменение функций хоста и запуск неизвестных файлов не реализованы/отключены. Реальная Windows-готовность отделена от Linux и встроенного Mini OS.
- Сохранена проверка ровно 361 файла QEMU (540,450,871 B, SHA-256 манифеста {runtime_sha}); runtime и CD оформления должны быть отдельно подтверждены, произвольные образы не принимаются. Встроенная загрузка Debian не устанавливает QEMU и companion автоматически. Прежний реальный fixed CacheFix2 QA доказал 361 файл до/после сеанса и 3 приватных кэш-файла, это не доказательство обычной Debian загрузки. {private_policy} developer-feature тестов политики, не приватный EXE. Проверена обычная сборка без QA-команд.
- Исправление 0.6.4.3: кадр и HUD формируются в переиспользуемом GDI backbuffer и отображаются одним BitBlt; одинаковое состояние не требует перерисовки, stale input map сбрасывается. Нативный повторный тест мерцания **не выполнен**.
- Setup {setup['core_tests_passed']} core / {setup['payload_tests_passed']} тестов проверки payload; exact SHA-256 и x64 PE version проверены перед embedding. Независимая проверка точного app внутри Setup один раз и его собственного PE0.6.5.2, ASLR/DEP/asInvoker. Без нативной установки и UAC.
- ClamAV 1.4.6: оба точных EXE проверены read-only, каждый scan exit 0, 0 обнаружений, SHA-256 не изменён. Не гарантия безопасности; Windows Defender/ESET/Dr.Web в этой cloud-сборке не проверялись.
- Каталог {sig['signature_catalog_total_records']} записей / {sig['signature_catalog_source_reported_behavior_records']} с документированными эффектами; структурная проверка, не исполнение образцов.
- Ограниченная offline-проверка RustSec snapshot: {audit['distinct_lock_versions']} distinct registry-версий app/Setup, {audit['matching_advisory_version_pairs']} совпадающих advisory-пар, {audit['manual_review_required']} требуют ручной проверки по этой узкой оценке; не полный cargo-audit или аудит QEMU.

## Ограничения и сохранение данных

Обычная Debian-сессия на Windows, нативная установка итогового публичного Setup, нативная загрузка обновления из сети, качество исправления мерцания и реальная граница изоляции не проверены. {'GUI точного итогового .2 приложения наблюдался после локальной подписанной managed QA-транзакции.' if txn.get('native_ordinary_gui_verified') else 'GUI итогового приложения в текущей QA не подтверждён.'} Модель Windows показывает только подготовку и препятствия. Нет произвольного выбора гостевого образа, переноса host-файлов, автоматической установки без подписи и согласия, удаления неизвестных файлов или проверки вредоносного поведения. Отдельный Setup устанавливает точный текущий EXE, не использует чужой старый payload.

Управляемая установка использует версионно-независимый FRACTURE-managed-v1 и неизменяемое начальное свидетельство + проверяемую текущую подписанную запись. Настройки приложения `%LOCALAPPDATA%\\OdiumFileGuard-desktop-preview-1` и независимые системные данные `%LOCALAPPDATA%\\FRACTURE\\Systems` сохраняются; папка управляемой установки и ключ регистрации стабильны и отдельны от прежних Preview. Setup не удаляет эти общие данные. Ссылка на старые релизы не является разрешением удалить их автоматически.

APP SHA-256: `{ah}`  
Setup SHA-256: `{sh}`
'''
(R/'docs/QA-DESKTOP-PREVIEW.md').write_text(md)
roots=('src','assets','docs','examples','fixtures','research','guest_runtime','guest_sources','scripts','installer')
keep_fixed=('.gitignore','Cargo.toml','Cargo.lock','build.rs','README.md','LICENSE','CHANGELOG.md')
files={R/n for n in keep_fixed if (R/n).is_file()}
old_scripts={'package-v0652-preview.py','package-v065-preview.py','package-desktop-preview.py','package-release.py','package-ui-preview.py','finalize-ui-preview-qa.py','verify-ui-preview-setup.sh','verify-build.sh'}
for n in roots:
    for p in (R/n).rglob('*'):
        rel=p.relative_to(R)
        if any(x in ('target','build','dist','__pycache__','.git') for x in rel.parts):continue
        if p.is_symlink():raise ValueError("Source symlink: "+str(rel))
        if p.is_file() and p.name not in old_scripts and p.suffix.lower() not in ('.exe','.dll','.msi','.msix','.sys','.wsb','.img','.iso','.o','.bin','.pyc'):
            files.add(p)
files=sorted(files,key=lambda p:p.relative_to(R).as_posix())
assert R/'installer/build.rs'in files and R/'installer/payload_validation.rs' in files
def fingerprint():
    h=hashlib.sha256()
    for p in files:
        n=p.relative_to(R).as_posix().encode();bb=p.read_bytes()
        h.update(len(n).to_bytes(8,'big'));h.update(n);h.update(len(bb).to_bytes(8,'big'));h.update(bb)
    return h.hexdigest()
finger=fingerprint()
for p in files:
    if p.suffix in ('.rs','.toml','.md','.py','.ps1','.json','.txt'):
        assert not re.search(rb'(?:sk-fish-|sk-or-v1-)[A-Za-z0-9]{24,}',p.read_bytes()),"Credential-like text"
with tempfile.TemporaryDirectory(prefix='.fracture-v0652-signed-pkg-',dir=R) as temp:
    d=Path(temp);portable=d/f'FRACTURE-{TAG}-Portable-x64.zip';source=d/f'FRACTURE-{TAG}-Source.zip'
    qzip=d/f'FRACTURE-{TAG}-QA.zip';qmd=d/f'FRACTURE-{TAG}-QA.md';setup_copy=d/f'FRACTURE-{TAG}-Setup-x64.exe'
    shutil.copyfile(SETUP,setup_copy);shutil.copyfile(R/'docs/QA-DESKTOP-PREVIEW.md',qmd)
    raw=d/APP.name;upman=d/UP_MANIFEST.name;upsig=d/UP_SIG.name
    shutil.copyfile(APP,raw);shutil.copyfile(UP_MANIFEST,upman);shutil.copyfile(UP_SIG,upsig)
    def add(z,p,name=None):z.write(p,name or p.relative_to(R).as_posix())
    with zipfile.ZipFile(portable,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        add(z,APP,'FRACTURE.exe')
        add(z,UP_MANIFEST,UP_MANIFEST.name);add(z,UP_SIG,UP_SIG.name)
        for n in ('README.md','LICENSE','CHANGELOG.md','docs/MANAGED-UPDATE-V1.md','docs/RELEASE-SIGNING-VERIFY.md','docs/DESKTOP-PREVIEW.md','docs/QA-DESKTOP-PREVIEW.md','docs/DEBIAN-PROVISIONING.md',
                  'docs/WINDOWS-GUEST-READINESS.md','docs/UPDATE-SIDEBAR-0652.md','docs/UPDATE-CENTER.md','docs/MINI-OS-PREVIEW.md','docs/SECURITY.md',
                  'docs/CLAMAV-SETUP.md','docs/SIGNATURES.md','docs/AV-VERIFICATION.md','assets/signatures.json',
                  'src/desktop-runtime-manifest.json','fixtures/hello.txt','qa-results-desktop.json','mini-demo-self-test-en.txt','mini-demo-self-test-ru.txt'):
            add(z,R/n)
    with zipfile.ZipFile(source,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for p in files:add(z,p)
        for n in ('qa-results-desktop.json','qa-results-mini.json','mini-demo-self-test-en.txt','mini-demo-self-test-ru.txt'):add(z,R/n)
    with zipfile.ZipFile(qzip,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        add(z,R/'docs/QA-DESKTOP-PREVIEW.md','QA.md');add(z,R/'qa-results-desktop.json','qa-results.json')
        for p in sorted(Q.iterdir()):
            if p.is_file() and p.suffix.lower() in ('.log','.txt','.json','.sha256') and p.name not in ('private-qa-build.log','private-before.sha256'):
                text=p.read_text(errors='replace').replace(str(R),'<source-root>').replace(str(R.parent),'<cloud-workspace>')
                text=re.sub(r'/tmp/fracture-[A-Za-z0-9._-]+','<temporary-tool-root>',text)
                z.writestr(p.name,text)
    for archive in (portable,source,qzip):
        with zipfile.ZipFile(archive) as z:
            ns=z.namelist();assert z.testzip() is None and len(ns)==len(set(ns))
            assert all(not n.startswith('/') and '..' not in Path(n).parts for n in ns)
            assert not any('PRIVATE-FIXED-QA' in n or 'private-qa/' in n for n in ns)
            if archive==portable:
                assert [n for n in ns if n.lower().endswith('.exe')]==['FRACTURE.exe'] and sha(z.read('FRACTURE.exe'))==ah
            else:assert not any(n.lower().endswith(('.exe','.dll','.msi','.msix','.img','.iso','.sys','.o','.bin')) for n in ns)
    assert fingerprint()==finger and digest(APP)==ah and digest(SETUP)==sh and digest(setup_copy)==sh
    assert digest(raw)==ah and digest(upman)==signed['manifest_sha256'] and digest(upsig)==signed['signature_sha256']
    manifest=d/f'FRACTURE-{TAG}-BUILD-MANIFEST.json';artifacts=(setup_copy,portable,source,qmd,qzip,raw,upman,upsig)
    manifest.write_text(json.dumps(dict(version=V,numeric_version='0.6.5.2',recommended_tag=TAG,prerelease=True,authenticode_signed=False,publisher_update_manifest_ed25519_signed=True,
        portable_only=False,app=dict(name='FRACTURE.exe',size=len(b),sha256=ah,**ap),
        setup=dict(name=setup_copy.name,size=len(sb),sha256=sh,embedded_app_sha256=ah,exact_app_occurrences=1,**sp),
        source_fingerprint_sha256=finger,source_members=len(files),runtime_manifest_sha256=runtime_sha,private_qa_excluded=True,signed_update=signed,
        artifacts=[info(p) for p in artifacts],verified=qa),ensure_ascii=False,indent=2)+'\n')
    (d/f'SHA256SUMS-{TAG}.txt').write_text(''.join(f'{digest(p)}  {p.name}\n' for p in (*artifacts,manifest)))
    assert not OUT.exists();d.rename(OUT)
print((OUT/f'SHA256SUMS-{TAG}.txt').read_text())
