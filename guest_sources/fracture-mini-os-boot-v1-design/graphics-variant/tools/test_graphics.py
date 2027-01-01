#!/usr/bin/env python3
"""Real QEMU/TCG QA of this exact fixed guest with Mode13. No sample input.
Requires the same trusted QEMU + SeaBIOS development extraction as text QA.
Validates actual frame pixels from the guest against the fixed display-list
contract; no host-rendered image is presented as a guest capture.
"""
import argparse, hashlib, importlib.util, json, runpy, subprocess, time
from pathlib import Path
from PIL import Image
ROOT=Path(__file__).resolve().parent.parent
IMAGE=ROOT/'build/fracture-mini.img'; PROOF=ROOT/'proof'
PIN='6288962653f742d6011ed39da5614ae731ada25d46c8665b4c2b17226d07ab1e'
BASE_QA=ROOT.parent.parent/'fracture-mini-os-boot-v1'/'tools'/'test_qemu.py'
spec=importlib.util.spec_from_file_location('textqa',BASE_QA)
textqa=importlib.util.module_from_spec(spec);spec.loader.exec_module(textqa)
textqa.PROOF=PROOF
a=runpy.run_path(str(ROOT/'tools'/'graphics_assets.py'))
PAGES=a['pages'];FONT=a['FONT'];PAL=a['PALETTE']
def pixel_model(page,events=(),truncated=False):
    im=bytearray(64000)
    def rect(o,w,h,c):
        for i in range(h):im[o+i*320:o+i*320+w]=bytes([c])*w
    def text(o,c,s):
        for n,ch in enumerate(s):
            for y,bits in enumerate(FONT.get(ch,FONT['?'])):
                for x in range(5):
                    if bits&(16>>x):im[o+y*320+x+n*6]=c
    def table(name):
        for item in PAGES[name]:
            if item[0]==1:rect(*item[1:])
            else:text(*item[1:])
    if page=='halt':
        table(page);return bytes(im)
    table('common_bg')
    table('active'+str({'overview':1,'fixture':2,'log':3,'about':4}[page]))
    table('common_text');table(page)
    if page=='fixture':
        text(81*320+94,5,'LAB-FIXTURE-0001')
        table('fixture_ok')
    if page=='log':
        labels=['BOOT    GUEST ENTRY REACHED','PAGE    OVERVIEW OPENED','FIXTURE CHECKSUM MATCHED','FIXTURE CHECKSUM FAILED','PAGE    EVENT JOURNAL OPENED','PAGE    SYSTEM LIMITS OPENED']
        for i,v in enumerate(events):text((55+i*11)*320+91,5,labels[v])
        if truncated:table('log_truncated')
    return bytes(im)
def assert_image(q,page,name,events=(),truncated=False):
    expected=pixel_model(page,events,truncated)
    limit=time.monotonic()+12
    bad=None
    while time.monotonic()<limit:
        frame=q.memory(0xa0000,64000,PROOF/'frame-tmp.vga')
        if frame==expected:
            (PROOF/(name+'.vga')).write_bytes(frame)
            ppm=PROOF/(name+'.ppm');q.call('screendump',{'filename':str(ppm)})
            with Image.open(ppm) as im:im.save(PROOF/(name+'.png'))
            ppm.unlink()
            return
        # QEMU VGA memory read may differ from displayed scanout; validate
        # exact pixel pattern using actual screendump as independent fallback.
        ppm=PROOF/'frame-tmp.ppm';q.call('screendump',{'filename':str(ppm)})
        with Image.open(ppm) as im:
            actual=im.convert('RGB')
            if actual.width%320==0 and actual.height%200==0:
                sx,sy=actual.width//320,actual.height//200
                if (sx,sy) in ((1,1),(2,2)):
                    # Compare colors, allowing the DAC's 6-bit expansion method.
                    palette=[tuple((round(c*63/255)<<2)|(round(c*63/255)>>4) for c in p) for p in PAL]
                    observed=list(actual.getdata())
                    wrong=0
                    for y in range(200):
                        for x in range(320):
                            color=palette[expected[y*320+x]]
                            for dy in range(sy):
                                for dx in range(sx):
                                    p=observed[(y*sy+dy)*actual.width+x*sx+dx]
                                    if any(abs(v-w)>4 for v,w in zip(p,color)):wrong+=1
                    if wrong==0:
                        actual.save(PROOF/(name+'.png'))
                        (PROOF/(name+'.vga')).write_bytes(frame)
                        ppm.unlink()
                        return
                    bad=(wrong,actual.size)
        time.sleep(.1)
    raise AssertionError(f'{page}: scanout mismatch {bad}; memory diff {sum(a!=b for a,b in zip(frame,expected))}')
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qemu-root',type=Path,required=True)
    args=parser.parse_args()
    assert len(IMAGE.read_bytes())==1474560 and hashlib.sha256(IMAGE.read_bytes()).hexdigest()==PIN, 'Refusing image other than the reviewed fixed fixture-only guest'
    results=[]
    def passed(s):results.append(s);print('PASS:',s,flush=True)
    q=textqa.QMP(textqa.qemu_args(args.qemu_root.resolve(),IMAGE),PROOF/'qemu-graphics.stderr')
    try:
        overview=q.wait_screen('SESSION / OVERVIEW','ACTIVE / BOOTED','[G] Graphics')
        q.capture('01-text-boot',overview);passed('Original text boot and visible G/T keyboard actions')
        q.key('g');assert_image(q,'overview','02-graphic-overview');passed('Actual 320x200 overview from guest framebuffer')
        q.key('x');assert_image(q,'overview','03-unsupported-key');passed('Unsupported input leaves framebuffer unchanged')
        events=[0]
        q.key('2');events.append(2);assert_image(q,'fixture','04-graphic-fixture');passed('Actual immutable fixture and real checksum match')
        q.key('3');events.append(4);assert_image(q,'log','05-graphic-journal',events);passed('Actual bounded guest log in graphics')
        q.key('4');events.append(5);assert_image(q,'about','06-graphic-about');passed('Original graphic about and explicit restrictions')
        q.key('t');about=q.wait_screen('SYSTEM / ABOUT','This is not Windows');q.capture('07-restored-text',about)
        q.key('g');assert_image(q,'about','08-restored-graphics');passed('Mode switch preserves page and returns to graphics')
        q.key('3');events.append(4);assert_image(q,'log','09-preserved-journal',events);passed('Mode switch preserves actual log without fabricated events')
        for _ in range(5):
            q.key('2');events.append(2);assert_image(q,'fixture','tmp-fixture')
            q.key('4');events.append(5);assert_image(q,'about','tmp-about')
        q.key('3');events.append(4);assert_image(q,'log','10-bounded-journal',events[-9:],True);passed('Nine-record bounded log, truncation explicitly displayed')
        q.key('q');assert_image(q,'halt','11-graphic-halted')
        q.key('1');assert_image(q,'halt','12-no-input-after-halt')
        syms=subprocess.check_output(['nm','-n',str(ROOT/'build/guest.o')],text=True)
        addr=next(int(s.split()[0],16)+0x8000 for s in syms.splitlines() if s.endswith(' fixture_status'))
        assert q.memory(addr,12,PROOF/'halt-state.bin')==b'\0'*12
        passed('Halt clears twelve actual mutable session bytes and ignores input')
    finally:q.close()
    assert q.proc.poll() is not None
    assert hashlib.sha256(IMAGE.read_bytes()).hexdigest()==PIN
    for name in ['frame-tmp.vga','frame-tmp.ppm','screen-tmp.vga','tmp-fixture.png','tmp-fixture.vga','tmp-about.png','tmp-about.vga']:
        (PROOF/name).unlink(missing_ok=True)
    passed('QEMU process exited and read-only image digest unchanged')
    (PROOF/'test-results.json').write_text(json.dumps({'image_sha256':PIN,'checks':results,'mode':'real QEMU guest, not proof of host isolation'},indent=2)+'\n')
if __name__=='__main__':main()
