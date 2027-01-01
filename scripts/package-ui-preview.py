#!/usr/bin/env python3
"""Offline packaging of the exact, checked 0.6.3-ui.preview.3 app and native setup.

No release upload, installer execution, older artifact reuse or signatures.
"""
from pathlib import Path
import hashlib,json,re,shutil,struct,tempfile,tomllib,zipfile
if not __debug__:raise RuntimeError("Packaging integrity checks require assertions")
R=Path(__file__).resolve().parents[1]
DIST=R/'dist'
V='0.6.3-ui.preview.3'; TAG='v0.6.3.3'
APP=R/'target/x86_64-pc-windows-gnu/release/odium-fileguard.exe'
SETUP=R/'installer/target/x86_64-pc-windows-gnu/release/fracture-setup.exe'
Q=R/'qa-ui-build'
if DIST.exists():raise RuntimeError("dist already exists; refuse overwrite")
def sha(data):return hashlib.sha256(data).hexdigest()
def digest(p):return sha(p.read_bytes())
def meta(p):return {'name':p.name,'size':p.stat().st_size,'sha256':digest(p)}
def pe(data):
    assert data[:2]==b'MZ' and len(data)>128
    off=struct.unpack_from('<I',data,0x3c)[0]
    assert 64<=off<=len(data)-96 and data[off:off+4]==b'PE\0\0'
    machine,nsections=struct.unpack_from('<HH',data,off+4)
    assert machine==0x8664 and 1<=nsections<=96
    opt_size=struct.unpack_from('<H',data,off+20)[0];opt=off+24
    assert struct.unpack_from('<H',data,opt)[0]==0x20b
    flags=struct.unpack_from('<H',data,opt+70)[0];assert flags&0x40 and flags&0x100
    sections=opt+opt_size;rsrc=None
    for j in range(nsections):
        p=sections+j*40;assert p+40<=len(data)
        name=data[p:p+8].rstrip(b'\0')
        size,raw=struct.unpack_from('<II',data,p+16)
        assert raw+size<=len(data)
        if name==b'.rsrc':
            assert rsrc is None;rsrc=data[raw:raw+size]
    assert rsrc is not None and b'asInvoker' in rsrc
    # Check the *outer binary's own resource section*, not a nested app.
    assert V.encode('utf-16le') in rsrc
    fixed=struct.pack('<IIIIII',0xFEEF04BD,0x00010000,6,0x00030003,6,0x00030003)
    assert fixed in rsrc,'PE numeric version differs from 0.6.3.3'
    return {'x64':True,'declared_aslr':True,'declared_dep':True,'manifest_as_invoker':True,'file_product_numeric_version':'0.6.3.3','display_version':V}
for n in ('Cargo.toml','installer/Cargo.toml'):
    assert tomllib.loads((R/n).read_text())['package']['version']==V
app=APP.read_bytes();setup=SETUP.read_bytes()
assert len(app)<32*1024**2 and len(setup)<32*1024**2
ap=pe(app);sp=pe(setup);ah=sha(app);sh=sha(setup)
assert setup.count(app)==1,'setup payload must contain exact app once'
assert ah.encode() in setup,'setup final app SHA not embedded'
qa=json.loads((R/'qa-results-ui.json').read_text())
assert qa['app_sha256']==ah and qa['setup_sha256']==sh
assert qa['setup_embedded_app_exact_count']==1 and qa['setup_wrong_digest_rejected']
assert qa['app_unit_tests']>=108 and qa['fixed_guest_tests']==9 and qa['setup_tests_passed']>=22
assert qa['cli_cases_passed']>0 and qa['guest_images_reproduced']
assert qa['ui_layout_tests']==5 and qa['layout_viewport_page_combinations']==2500
assert qa['mini_self_test_frames_en']==qa['mini_self_test_frames_ru']==5
assert qa['actual_windows_gui_verified'] is False and qa['native_windows_install_verified'] is False
assert qa['external_guest_file_execution'] is False and qa['auto_update_deployment'] is False
assert qa['clamav_scan_scope']=='exact generated app and setup' or qa['clamav_scan_scope']=='unavailable'
if qa['clamav_scan_scope']!='unavailable':
    assert qa['clamav_exact_app_sha256']==ah and qa['clamav_exact_setup_sha256']==sh
    assert qa['clamav_exit_code'] in (0,1,2)
    # A detection or scanner error requires investigation, never publish silently.
    assert qa['clamav_exit_code']==0,'ClamAV did not return no infections'
audit=json.loads((R/'docs/RUSTSEC-SNAPSHOT.json').read_text())
assert audit['manual_review_required']==0
for path,hash_ in audit['lock_sha256'].items():assert digest(R/path)==hash_
# Inventory source only, preserving fixed *authored* guest sectors and raw
# framebuffer test data needed by the interpreter. No generated disk/PE.
roots=('src','assets','design','docs','examples','fixtures','research','scripts','packaging','installer/src','installer/assets','guest_runtime','guest_sources')
fixed=('.gitignore','Cargo.toml','Cargo.lock','build.rs','README.md','LICENSE','installer/Cargo.toml','installer/Cargo.lock','installer/build.rs')
def source_paths():
    files={R/n for n in fixed if (R/n).is_file()}
    for n in roots:
        for p in (R/n).rglob('*'):
            rel=p.relative_to(R)
            if any(x in ('target','build','dist','__pycache__','.git') for x in rel.parts):continue
            if p.is_symlink():raise ValueError(f'symlink in source: {rel}')
            if p.is_file() and p.suffix.lower() not in ('.exe','.dll','.msi','.msix','.sys','.wsb','.img','.o','.bin','.pyc'):
                files.add(p)
    return sorted(files,key=lambda p:p.relative_to(R).as_posix())
sources=source_paths()
def fingerprint(paths):
    h=hashlib.sha256()
    for p in paths:
        name=p.relative_to(R).as_posix().encode();b=p.read_bytes()
        h.update(len(name).to_bytes(8,'big'));h.update(name);h.update(len(b).to_bytes(8,'big'));h.update(b)
    return h.hexdigest()
finger=fingerprint(sources)
# Application secrets are never embedded in this version.
for p in sources:
    if p.suffix in ('.rs','.toml','.md','.py','.ps1','.json','.txt'):
        assert not re.search(rb"(?:sk-fish-|sk-or-v1-)[A-Za-z0-9]{24,}",p.read_bytes()), 'credential-like token found' 
with tempfile.TemporaryDirectory(prefix='.fracture-ui-pack-',dir=R) as td:
    d=Path(td)
    native=d/f'FRACTURE-{TAG}-Setup-x64.exe';shutil.copyfile(SETUP,native)
    qmd=d/f'FRACTURE-{TAG}-QA.md';shutil.copyfile(R/'docs/QA-UI-PREVIEW.md',qmd)
    portable=d/f'FRACTURE-{TAG}-Portable-x64.zip'
    srczip=d/f'FRACTURE-{TAG}-Source.zip'
    qzip=d/f'FRACTURE-{TAG}-QA.zip'
    def add(z,p,name=None):z.write(p,name or p.relative_to(R).as_posix())
    with zipfile.ZipFile(portable,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        add(z,APP,'FRACTURE.exe')
        for n in ('README.md','LICENSE','docs/SETUP-UI-PREVIEW.md','docs/QA-UI-PREVIEW.md','docs/UPDATE-CENTER.md','docs/MINI-OS-PREVIEW.md','docs/SECURITY.md','docs/CLAMAV-SETUP.md','docs/SIGNATURES.md','docs/AV-VERIFICATION.md','scripts/support/ClamAV-Download.ps1','assets/signatures.json','assets/fracture-mark-black.png','fixtures/hello.txt','qa-results-ui.json','mini-demo-self-test-en.txt','mini-demo-self-test-ru.txt'):
            add(z,R/n)
    with zipfile.ZipFile(srczip,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for p in sources:add(z,p)
        for n in ('qa-results-ui.json','qa-results-mini.json','mini-demo-self-test-en.txt','mini-demo-self-test-ru.txt'):add(z,R/n)
    with zipfile.ZipFile(qzip,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        add(z,R/'docs/QA-UI-PREVIEW.md','QA.md');add(z,R/'qa-results-ui.json','qa-results.json')
        for p in sorted(Q.iterdir()):
            if not p.is_file() or p.name in ('github-release-metadata.json',):continue
            if p.suffix.lower() in ('.log','.txt','.json'):
                # QA should not expose the private cloud workspace paths.
                b=p.read_text(errors='replace').replace(str(R),'<source-root>').replace(str(R.parent),'<cloud-workspace>')
                z.writestr(p.name,b)
        for p in sorted((R.parent/'fracture-ui-refinement-proof').glob('FRACTURE-*-refined.png')):
            add(z,p,'source-mockups-not-windows/'+p.name)
    for z in (portable,srczip,qzip):
        with zipfile.ZipFile(z) as zf:
            assert zf.testzip() is None and len(zf.namelist())==len(set(zf.namelist()))
            assert all(not n.startswith('/') and '..' not in Path(n).parts for n in zf.namelist())
            if z==portable:assert sha(zf.read('FRACTURE.exe'))==ah
            if z==srczip:assert not any(n.lower().endswith(('.exe','.dll','.msi','.msix','.sys','.img','.o','.bin')) for n in zf.namelist())
    assert digest(native)==sh and fingerprint(sources)==finger
    manifest=d/f'FRACTURE-{TAG}-BUILD-MANIFEST.json'
    artifact_list=(native,portable,srczip,qmd,qzip)
    manifest.write_text(json.dumps({'version':V,'numeric_version':'0.6.3.3','recommended_release_tag':TAG,'prerelease':True,
        'unsigned':True,'target':'x86_64-pc-windows-gnu','app':{'name':'FRACTURE.exe','size':len(app),'sha256':ah,**ap},
        'setup':{'size':len(setup),'sha256':sh,**sp,'exact_embedded_app_count':1,'embedded_app_sha256':ah},
        'source_fingerprint_sha256':finger,'source_members':len(sources),'artifacts':[meta(p) for p in artifact_list],
        'verified':qa,'limitations':'No Windows install/UI runtime or signed MSIX deployment verification. Fixed guest only. Metadata-only updates. No unknown file execution.'},ensure_ascii=False,indent=2)+'\n')
    sums=d/f'SHA256SUMS-{TAG}.txt'
    sums.write_text(''.join(f'{digest(p)}  {p.name}\n' for p in (*artifact_list,manifest)))
    if DIST.exists():raise ValueError('dist appeared during staging')
    # TemporaryDirectory cleanup tolerates renamed empty stage location.
    d.rename(DIST)
print((DIST/f'SHA256SUMS-{TAG}.txt').read_text())
