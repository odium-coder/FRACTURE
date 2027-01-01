#!/usr/bin/env python3
"""Package only the exact checked regular Desktop preview; no private QA EXE.
No Windows execution or publication. Native verification is a separate report.
"""
from pathlib import Path
import hashlib,json,re,shutil,struct,tempfile,tomllib,zipfile
if not __debug__:raise RuntimeError('Integrity checks require assertions')
R=Path(__file__).resolve().parents[1];Q=R/'qa-desktop-build';OUT=R/'dist'
V='0.6.4-desktop.preview.3';TAG='v0.6.4.3';APP=R/'target/x86_64-pc-windows-gnu/release/odium-fileguard.exe'
if OUT.exists():raise RuntimeError('Refuse to overwrite existing dist')
def sha(b):return hashlib.sha256(b).hexdigest()
def digest(p):return sha(p.read_bytes())
def load(p):return json.loads(p.read_text())
def info(p):return {'name':p.name,'size':p.stat().st_size,'sha256':digest(p)}
def pe(data):
    assert data[:2]==b'MZ' and len(data)<32*1024*1024
    off=struct.unpack_from('<I',data,0x3c)[0];assert 64<=off<=len(data)-96 and data[off:off+4]==b'PE\0\0'
    machine,n=struct.unpack_from('<HH',data,off+4);assert machine==0x8664 and 1<=n<=96
    optsz=struct.unpack_from('<H',data,off+20)[0];opt=off+24;assert struct.unpack_from('<H',data,opt)[0]==0x20b
    flags=struct.unpack_from('<H',data,opt+70)[0];assert flags&0x40 and flags&0x100
    rsrc=None
    for i in range(n):
        p=opt+optsz+i*40;assert p+40<=len(data);name=data[p:p+8].rstrip(b'\0');size,raw=struct.unpack_from('<II',data,p+16);assert raw+size<=len(data)
        if name==b'.rsrc':assert rsrc is None;rsrc=data[raw:raw+size]
    assert rsrc and b'asInvoker' in rsrc and V.encode('utf-16le') in rsrc
    assert struct.pack('<IIIIII',0xfeef04bd,0x10000,6,0x40003,6,0x40003) in rsrc
    return {'x64':True,'declared_aslr':True,'declared_dep':True,'manifest_as_invoker':True,'display_version':V,'numeric_file_product_version':'0.6.4.3'}
def test_count(log):
    pairs=re.findall(r'test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored',(Q/log).read_text())
    assert pairs and all(int(b)==0 and int(c)==0 for _,b,c in pairs)
    return sum(int(a) for a,_,_ in pairs)
assert tomllib.loads((R/'Cargo.toml').read_text())['package']['version']==V
b=APP.read_bytes();ap=pe(b);ah=sha(b)
assert not any(x in b for x in (b'--fixed-desktop-qa',b'native-fixed-desktop-qa.json',b'--fixed-desktop-qa-selftest'))
qa=load(R/'qa-results-mini.json');assert qa['app_sha256']==ah and qa['app_unit_tests']>=120 and qa['fixed_guest_tests']==9
assert qa['cli_cases_passed']>=496 and qa['guest_images_reproduced'] and qa['exact_256MiB_limit_verified']
assert qa['mini_self_test_frames_ru']==qa['mini_self_test_frames_en']==5 and qa['mini_self_test_overwrite_refused']
assert qa['actual_windows_gui_verified'] is False and qa['external_guest_file_execution'] is False
assert test_count('ui-layout.log')==5 and test_count('mini-ui-state.log')==2
assert test_count('paint-policy.log')==6
assert 'PASS: 18 layout/page checks at 9 window sizes' in (Q/'update-layout.log').read_text()
assert 'Ran 8 tests' in (Q/'full-app.log').read_text()
assert all(re.search(r'test desktop::tests::session_environment_does_not_write_runtime\s+\.\.\. ok',(Q/n).read_text()) for n in ('full-app.log','private-policy-tests.log'))
assert 'session_subpath' in (R/'src/desktop.rs').read_text() and 'session_subpath' in (R/'src/desktop_runtime_win.rs').read_text()
private_policy=test_count('private-policy-tests.log');assert private_policy>=13
scan=load(Q/'regular-clamav.json');assert scan['regular_clamav_exit_code']==0 and scan['regular_clamav_hash_unchanged'] and scan['regular_clamav_sha256']==ah and scan['regular_clamav_detections']==0
# Controller final source pins, not the separate runtime package itself.
controller=load(Q/'controller-final-sha256.json')
for name,h in controller.items():assert digest(R/'src'/name)==h
runtime=load(R/'src/desktop-runtime-manifest.json')
assert runtime['product']=='qemu-msys2-ucrt64-11.2.0-1' and runtime['schema']==1
runtime_sha=digest(R/'src/desktop-runtime-manifest.json');assert runtime_sha=='c216e03f2bd20edd51afc631101f09e7f053a3dba855d69f9a7e692ac474e170'
assert len(runtime['files'])==361 and sum(x['size'] for x in runtime['files'])==540450871
sig=load(Q/'signatures.json');assert sig['signature_catalog_sha256']==digest(R/'assets/signatures.json')
audit=load(R/'docs/RUSTSEC-SNAPSHOT.json');assert audit['manual_review_required']==0
for n,h in audit['lock_sha256'].items():assert digest(R/n)==h
qa.update(sig);qa.update(scan);qa.update({'app_version':V,'pe_numeric_version':'0.6.4.3','windows_x64_compile_link_verified':True,'ui_layout_tests':5,'layout_viewport_page_combinations':2500,'desktop_ui_state_tests':2,'update_layout_cases':18,'boot_image_build_tests':8,'private_policy_tests':private_policy,'private_qa_built_in_this_release':False,'private_qa_distributed':False,'runtime_session_cache_fix':True,'dos_directory_component_fix':True,'runtime_pinset_unchanged':True,'desktop_paint_policy_tests':6,'desktop_gdi_backbuffer_source_update':True,'native_viewport_flicker_retest_verified':False,'runtime_manifest_sha256':runtime_sha,'runtime_manifest_files':361,'runtime_manifest_bytes':540450871,'runtime_components_bundled':False,'normal_desktop_media_bundled':False,'rustsec_snapshot_sha256':audit['snapshot_sha256'],'rustsec_review_required':0,'normal_native_windows_desktop_boot_verified':False,'native_fixed_desktop_qa_verified_in_cloud':False,'native_windows_av_verified':False,'unknown_file_execution_enabled':False,'auto_update_deployment':False,'installer_included':False,'appdata_identity':'OdiumFileGuard-desktop-preview-1','systems_location':r'%LOCALAPPDATA%\FRACTURE\Systems'})
(R/'qa-results-desktop.json').write_text(json.dumps(qa,ensure_ascii=False,indent=2)+'\n')
md=f'''# FRACTURE {V} — фактическая QA

Windows x64 Portable собран из точных прилагаемых исходников. PE 0.6.4.3; неподписанный Preview. Setup, QEMU runtime, Debian ISO и Field Edition ISO не включены. Никакой установки, запуска неизвестных файлов или публикации не выполнялось.

## Проверки

- {qa['app_unit_tests']} тестов приложения, {qa['fixed_guest_tests']} тестов встроенного гостя, {qa['cli_cases_passed']} CLI-проверок на контролируемых безвредных данных, точный лимит 256 МиБ, RU/EN по 5 реальных проверенных кадров встроенного гостя, отказ перезаписи отчёта. Два оригинальных образа воспроизведены байт-в-байт (8 проверок сборки).
- 5 переносимых тестов исходной Win32-геометрии: 2500 сочетаний размер/страница; 2 теста фактической логики состояния Desktop и RAM; 18 отдельных проверок навигации обновлений; 6 новых тестов политики перерисовки (статический кадр, видимые состояния, resize, восстановление, предел поверхности и задержка после ошибки выделения). Windows x64 cross-compile и link выполнены. Не скриншоты и не запуск Windows.
- Контроллер: штатный локальный runtime закреплён манифестом из 361 файла, 540 450 871 байт, SHA-256 `{runtime_sha}`. Проверены точные исходники контроллера, формат закреплённого манифеста и пользовательские ограничения. Независимая проверка происхождения пакетов/ISO находится в отдельном отчёте; здесь настоящий runtime на Windows не выполнялся. Официальный Debian + точный companion требуют предварительной локальной проверки; произвольные образы не принимаются.
- {private_policy} связанных тестов политики с developer feature прошли как тесты исходника. Отдельный новый приватный EXE для этого выпуска не собирался и не поставляется. Проверено отсутствие приватных QA-команд и имени приватного отчёта в обычном EXE.
- ClamAV 1.4.6, базы main63/daily28228/bytecode339: проверен один точный обычный EXE этого выпуска, код 0 и 0 обнаружений, SHA-256 до/после совпадает. Это не гарантия безопасности. Windows Defender, ESET и Dr.Web здесь не проверялись.
- Каталог: {sig['signature_catalog_total_records']} записей, {sig['signature_catalog_source_reported_behavior_records']} с документированными эффектами. Структурная проверка, образцы не запускались.
- Limited locked RustSec snapshot: {audit['distinct_lock_versions']} registry-версий (включая исторический installer lock только для сведения), {audit['matching_advisory_version_pairs']} advisory-пар, {audit['manual_review_required']} требуют ручного разбора в этом узком анализе. Это не комплексный cargo-audit и не аудит QEMU.

## Исправление показа Desktop 0.6.4.3

Вместо очистки и рисования отдельных элементов прямо на видимом HDC контроллер формирует кадр и HUD в повторно используемой совместимой GDI-поверхности и показывает готовый кадр одной операцией. Неизменённые видимые состояния не требуют очередной принудительной перерисовки; переключение режима и resize сбрасывают карту ввода, не допускают старые координаты. Буфер имеет ограничение размера, при ошибке выделения сохраняется последний полный доступный кадр и есть задержка повторной попытки. Проверены исходники и политика, нативный повторный тест мерцания не выполнен; реальное измерение качества на Windows не утверждается.

## Сохранённое исправление runtime 0.6.4.2

На предыдущем Windows-тесте 0.6.4.1 фиксированный гостевой QA запустился, а обычная проверка среды затем корректно отказала: QEMU записал кэш в каталог с буквальным `%SystemDrive%` внутри закреплённого дерева. Новый контроллер изолирует изменяемые рабочие/кэш-пути в собственном сеансовом каталоге и передаёт только дочернее окружение. Вложенные приватные каталоги строятся по отдельным DOS-компонентам, а не с недопустимым разделителем; добавлен отдельный тест. После завершения процесса контроллер повторно проверяет runtime. Строгий манифест из 361 файла не изменён; лишние и изменённые объекты по-прежнему блокируют запуск. Никакие прежние неожиданные файлы не удаляются. Отдельный нативный фиксированный CacheFix2 QA предыдущей 0.6.4.2 подтвердил ровно 361 файл runtime до и после сеанса и 3 кэш-файла в приватном каталоге. Это доказательство фиксированной QA-загрузки, а не обычного Debian Desktop и не текущего исправления мерцания.

## Ограничения

Не подтверждены фактическая загрузка обычного Debian на Windows, реальный нативный GUI/оверлей или изоляционная граница Windows. Фиксированный гостевой QA-тест, когда отдельно пройден на Windows, не является запуском Debian или проверкой вредоносных образцов. Приватная QA-сборка не является обычной программой. Windows guest и выполнение неизвестных файлов отключены. Без доказанного набора компонентов запуск блокируется; автоматическая установка/загрузка/обновление выключены. Проверенная Windows подпись отсутствует.

Сохранены прежние настройки Desktop Preview `%LOCALAPPDATA%\\OdiumFileGuard-desktop-preview-1`; общий отдельный каталог `%LOCALAPPDATA%\\FRACTURE\\Systems` не заменяется при обновлении приложения. Прежние выпуски и данные не удаляются.

Обычный FRACTURE.exe SHA-256: `{ah}`.
'''
(R/'docs/QA-DESKTOP-PREVIEW.md').write_text(md)
# App sources and build/test inputs. No previous Setup build manifest, private
# binary, Windows runtime files or third-party install media. Historical
# installer UI and lock only retain reproducible geometry/dependency evidence.
roots=('src','assets','docs','examples','fixtures','research','guest_runtime','guest_sources','scripts')
keep_fixed=('.gitignore','Cargo.toml','Cargo.lock','build.rs','README.md','LICENSE','installer/src/ui.rs','installer/Cargo.lock')
files={R/n for n in keep_fixed if (R/n).is_file()}
old_scripts={'package-release.py','package-ui-preview.py','finalize-ui-preview-qa.py','verify-ui-preview-setup.sh','verify-build.sh'}
for n in roots:
    for p in (R/n).rglob('*'):
        rel=p.relative_to(R)
        if any(x in ('target','build','dist','__pycache__','.git') for x in rel.parts):continue
        if p.is_symlink():raise ValueError('Source symlink: '+str(rel))
        if p.is_file() and p.name not in old_scripts and p.suffix.lower() not in ('.exe','.dll','.msi','.msix','.sys','.wsb','.img','.iso','.o','.bin','.pyc'):
            files.add(p)
files=sorted(files,key=lambda p:p.relative_to(R).as_posix())
def fingerprint():
    h=hashlib.sha256()
    for p in files:
        n=p.relative_to(R).as_posix().encode();bb=p.read_bytes();h.update(len(n).to_bytes(8,'big'));h.update(n);h.update(len(bb).to_bytes(8,'big'));h.update(bb)
    return h.hexdigest()
finger=fingerprint()
for p in files:
    if p.suffix in ('.rs','.toml','.md','.py','.ps1','.json','.txt'):
        assert not re.search(rb'(?:sk-fish-|sk-or-v1-)[A-Za-z0-9]{24,}',p.read_bytes()),'Credential-like text detected'
with tempfile.TemporaryDirectory(prefix='.fracture-desktop-pkg-',dir=R) as temp:
    d=Path(temp);portable=d/f'FRACTURE-{TAG}-Portable-x64.zip';source=d/f'FRACTURE-{TAG}-Source.zip';qzip=d/f'FRACTURE-{TAG}-QA.zip';qmd=d/f'FRACTURE-{TAG}-QA.md'
    shutil.copyfile(R/'docs/QA-DESKTOP-PREVIEW.md',qmd)
    def add(z,p,name=None):z.write(p,name or p.relative_to(R).as_posix())
    with zipfile.ZipFile(portable,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        add(z,APP,'FRACTURE.exe')
        for n in ('README.md','LICENSE','docs/DESKTOP-PREVIEW.md','docs/QA-DESKTOP-PREVIEW.md','docs/UPDATE-CENTER.md','docs/MINI-OS-PREVIEW.md','docs/SECURITY.md','docs/CLAMAV-SETUP.md','docs/SIGNATURES.md','docs/AV-VERIFICATION.md','assets/signatures.json','src/desktop-runtime-manifest.json','fixtures/hello.txt','qa-results-desktop.json','mini-demo-self-test-en.txt','mini-demo-self-test-ru.txt'):
            add(z,R/n)
    with zipfile.ZipFile(source,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for p in files:add(z,p)
        for n in ('qa-results-desktop.json','qa-results-mini.json','mini-demo-self-test-en.txt','mini-demo-self-test-ru.txt'):add(z,R/n)
    with zipfile.ZipFile(qzip,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        add(z,R/'docs/QA-DESKTOP-PREVIEW.md','QA.md');add(z,R/'qa-results-desktop.json','qa-results.json')
        for p in sorted(Q.iterdir()):
            if p.is_file() and p.suffix.lower() in ('.log','.txt','.json','.sha256') and p.name!='private-qa-build.log':
                text=p.read_text(errors='replace').replace(str(R),'<source-root>').replace(str(R.parent),'<cloud-workspace>')
                z.writestr(p.name,text)
    for archive in (portable,source,qzip):
        with zipfile.ZipFile(archive) as z:
            names=z.namelist();assert z.testzip() is None and len(names)==len(set(names))
            assert all(not n.startswith('/') and '..' not in Path(n).parts for n in names)
            assert not any('PRIVATE-FIXED-QA' in n or 'private-qa/' in n for n in names)
            if archive==portable:
                assert [n for n in names if n.lower().endswith('.exe')]==['FRACTURE.exe'] and sha(z.read('FRACTURE.exe'))==ah
            else:assert not any(n.lower().endswith(('.exe','.dll','.msi','.msix','.img','.iso','.sys','.o','.bin')) for n in names)
    assert fingerprint()==finger and digest(APP)==ah
    manifest=d/f'FRACTURE-{TAG}-BUILD-MANIFEST.json';artifacts=(portable,source,qmd,qzip)
    manifest.write_text(json.dumps({'version':V,'numeric_version':'0.6.4.3','recommended_tag':TAG,'prerelease':True,'unsigned':True,'portable_only':True,'app':{'name':'FRACTURE.exe','size':len(b),'sha256':ah,**ap},'source_fingerprint_sha256':finger,'source_members':len(files),'runtime_manifest_sha256':runtime_sha,'private_qa_excluded':True,'artifacts':[info(p) for p in artifacts],'verified':qa},ensure_ascii=False,indent=2)+'\n')
    (d/f'SHA256SUMS-{TAG}.txt').write_text(''.join(f'{digest(p)}  {p.name}\n' for p in (*artifacts,manifest)))
    assert not OUT.exists();d.rename(OUT)
print((OUT/f'SHA256SUMS-{TAG}.txt').read_text())
