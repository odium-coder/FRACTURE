#!/usr/bin/env python3
"""Development-only integration test of the exact original FRACTURE image.

Only a known fixed image and one controlled unused-padding corruption are booted.
Use a trusted Debian QEMU/SeaBIOS installation or an official package extraction.
This is NOT the production isolated analysis backend and accepts no user sample.
"""
import argparse, hashlib, json, os, select, subprocess, time
from pathlib import Path
from PIL import Image

ROOT=Path(__file__).resolve().parent.parent
IMAGE=ROOT/"build/fracture-mini.img"
PROOF=ROOT/"proof"
PIN="48d266f70142fc9a5e12f6a8d65d323f9f5bac90c07352cb4fa07a4736657412"
SCREEN_BUDGET=12.0

class QMP:
    def __init__(self, argv, stderr_path):
        self.err=stderr_path.open("wb")
        self.proc=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                   stderr=self.err,bufsize=0)
        self.buffer=b""
        self.msgid=0
        try:
            greeting=self.read(5)
            if "QMP" not in greeting: raise RuntimeError(f"No QMP greeting: {greeting}")
            self.call("qmp_capabilities")
        except BaseException:
            self.close(); raise
    def read(self, seconds):
        deadline=time.monotonic()+seconds
        while b"\n" not in self.buffer:
            left=deadline-time.monotonic()
            if left<=0:raise TimeoutError("QMP read deadline")
            fd=self.proc.stdout.fileno()
            if not select.select([fd],[],[],left)[0]:
                raise TimeoutError("QMP read deadline")
            chunk=os.read(fd,65536)
            if not chunk:raise EOFError("QMP closed")
            self.buffer+=chunk
            if len(self.buffer)>1_000_000:raise ValueError("QMP response exceeds bound")
        line,self.buffer=self.buffer.split(b"\n",1)
        return json.loads(line)
    def call(self, name, args=None):
        self.msgid+=1
        request={"execute":name,"id":self.msgid}
        if args is not None:request["arguments"]=args
        self.proc.stdin.write(json.dumps(request).encode()+b"\n")
        end=time.monotonic()+5
        while time.monotonic()<end:
            reply=self.read(max(.01,end-time.monotonic()))
            if reply.get("id")!=self.msgid:continue
            if "error" in reply:raise RuntimeError(f"{name}: {reply['error']}")
            return reply.get("return")
        raise TimeoutError(name)
    def close(self):
        try:
            if self.proc.poll() is None:
                try: self.call("quit")
                except (EOFError,TimeoutError,RuntimeError,BrokenPipeError): pass
                try:self.proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.proc.kill();self.proc.wait(timeout=3)
        finally:
            self.err.close()
    def key(self,key):
        self.call("send-key",{"keys":[{"type":"qcode","data":key}],"hold-time":70})
        time.sleep(.12)
    def memory(self,addr,size,path):
        # The host output path is fixed by this test, not supplied by guest.
        self.call("pmemsave",{"val":addr,"size":size,"filename":str(path)})
        data=path.read_bytes()
        if len(data)!=size:raise AssertionError("Unexpected QEMU memory dump size")
        return data
    def screen(self):
        buf=self.memory(0xb8000,4000,PROOF/"screen-tmp.vga")
        rows=["".join(chr(buf[i]) if 32<=buf[i]<=126 else " "
                      for i in range(r*160,r*160+160,2)).rstrip()
              for r in range(25)]
        return "\n".join(rows)+"\n"
    def wait_screen(self,*markers):
        end=time.monotonic()+SCREEN_BUDGET
        while time.monotonic()<end:
            screen=self.screen()
            if all(marker in screen for marker in markers):return screen
            time.sleep(.2)
        raise AssertionError(f"Missing {markers}\nActual guest screen:\n{screen}")
    def capture(self,name,screen):
        self.memory(0xb8000,4000,PROOF/(name+".vga"))
        ppm=PROOF/(name+".ppm")
        self.call("screendump",{"filename":str(ppm)})
        with Image.open(ppm) as im:
            im.save(PROOF/(name+".png"))
        ppm.unlink()
        (PROOF/(name+".txt")).write_text(screen,encoding="ascii")

def qemu_args(prefix,image):
    # Explicitly disables default devices, sockets/network, host sharing,
    # serial & parallel channels; only fixed read-only floppy + VGA + BIOS.
    q=prefix/"usr/bin/qemu-system-i386"
    libs=prefix/"usr/lib/x86_64-linux-gnu"
    loader=libs/"ld-linux-x86-64.so.2"
    bios=prefix/"usr/share/seabios"
    for file in [q,loader,bios/"vgabios-stdvga.bin",bios/"bios-256k.bin"]:
        if not file.is_file():
            raise FileNotFoundError(f"Official development runtime missing: {file}")
    return [str(loader),"--library-path",str(libs),str(q),
            "-no-user-config","-machine","pc,accel=tcg","-m","32M",
            "-smp","1","-nodefaults","-nic","none",
            "-device",f"VGA,romfile={bios/'vgabios-stdvga.bin'}","-display","none",
            "-bios",str(bios/"bios-256k.bin"),"-L",str(prefix/"usr/share/qemu"),
            "-serial","none","-parallel","none","-monitor","none","-qmp","stdio",
            "-no-reboot","-no-shutdown",
            "-sandbox","on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
            "-boot","a","-drive",f"file={image},if=floppy,format=raw,readonly=on"]

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--qemu-root",type=Path,required=True,help="Official Debian package extraction")
    opts=ap.parse_args()
    if len(IMAGE.read_bytes())!=1474560 or hashlib.sha256(IMAGE.read_bytes()).hexdigest()!=PIN:
        raise SystemExit("Image differs from the fixed reviewed build. Refusing boot.")
    PROOF.mkdir(exist_ok=True)
    results=[]
    def passed(name):results.append(name);print("PASS:",name,flush=True)
    # Actual TCG guest execution. Gesture sequence is fixed keys only.
    q=QMP(qemu_args(opts.qemu_root.resolve(),IMAGE),PROOF/"qemu-happy.stderr")
    try:
        overview=q.wait_screen("SESSION / OVERVIEW","ACTIVE / BOOTED")
        q.capture("01-overview",overview);passed("Boot to actual guest VGA menu")
        q.key("x")
        assert q.screen()==overview
        passed("Unsupported key does not affect screen")
        q.key("2")
        fixture=q.wait_screen("WORKSPACE / FIXTURE","EMBEDDED DATA CHECK PASSED",
                              "LAB-FIXTURE-0001")
        q.capture("02-fixture",fixture);passed("Embedded fixture check and display")
        q.key("3")
        journal=q.wait_screen("SESSION / EVENT JOURNAL","Guest entry reached",
                              "Embedded 16-byte checksum matched","Event journal opened")
        q.capture("03-journal",journal);passed("Actual boot/fixture/menu event journal")
        q.key("4")
        about=q.wait_screen("SYSTEM / ABOUT","This is not Windows")
        q.capture("04-about",about);passed("About and scope restrictions")
        q.key("1")
        q.wait_screen("SESSION / OVERVIEW")
        for _ in range(5):
            q.key("2");q.wait_screen("EMBEDDED DATA CHECK PASSED")
            q.key("4");q.wait_screen("SYSTEM / ABOUT")
        q.key("3")
        bounded=q.wait_screen("Earlier events omitted","Event journal opened")
        rows=bounded.splitlines()
        assert len([r for r in rows[7:16] if r.strip()])==9
        assert "Guest entry reached" not in bounded
        q.capture("05-journal-bounded",bounded);passed("Journal bounded to nine; truncation explicit")
        q.key("q")
        halted=q.wait_screen("SESSION HALTED","Guest event journal and status cleared")
        q.capture("06-halted",halted);passed("Halt clears local session and displays limitations")
        q.key("1")
        assert q.screen()==halted
        # Actual 12-byte guest-state region (fixture_status, log_count,
        # log_dropped, 9-byte event_log) from symbols in built original source.
        symbols=subprocess.check_output(["nm","-n",str(ROOT/"build/guest.o")],text=True)
        addr=next(int(line.split()[0],16)+0x8000 for line in symbols.splitlines()
                  if line.endswith(" fixture_status"))
        assert 0x8000<=addr<=0x9ff4
        state=q.memory(addr,12,PROOF/"halt-state.bin")
        assert state==b"\0"*12, state.hex()
        passed("No input after halt; all 12 local mutable state bytes cleared")
    finally:q.close()
    assert q.proc.poll() is not None
    passed("VM process exited")
    assert hashlib.sha256(IMAGE.read_bytes()).hexdigest()==PIN
    passed("Immutable source image digest unchanged")
    # Independently boot one controlled padding-bit corruption, never a
    # user-supplied binary. This offset is outside the linked guest body.
    body=(ROOT/"build/guest.bin").read_bytes()
    corrupt=bytearray(IMAGE.read_bytes())
    offset=7000
    assert 512+len(body)<offset<512+8190 and corrupt[offset]==0
    corrupt[offset]^=1
    badpath=PROOF/"controlled-padding-corruption.img"
    badpath.write_bytes(corrupt)
    q=None
    try:
        q=QMP(qemu_args(opts.qemu_root.resolve(),badpath),PROOF/"qemu-corrupt.stderr")
        failure=q.wait_screen("FRACTURE BOOT ERROR: guest image corrupt. Stop.")
        assert "SESSION / OVERVIEW" not in failure
        q.capture("07-integrity-failure",failure);passed("Controlled corrupted padding rejected at real boot")
    finally:
        if q:q.close()
        badpath.unlink()
    (PROOF/"screen-tmp.vga").unlink(missing_ok=True)
    (PROOF/"test-results.json").write_text(json.dumps({"image_sha256":PIN,"checks":results},indent=2)+"\n")
    print(f"PASS: {len(results)} real-VM integration checks")

if __name__=="__main__": main()
