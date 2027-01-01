#!/usr/bin/env python3
"""Reproducible build: original code only, no downloads or running guest."""
from pathlib import Path
import hashlib, json, struct, subprocess, shutil

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
VALID_ATTRS = {0x07, 0x08, 0x0b, 0x0f, 0x0e, 0x0c, 0x0a}
PAGES = {
    "common", "overview", "fixture", "fixture_ok", "fixture_bad",
    "log", "log_truncated", "log_invalid", "about", "halt",
}

def encode_screens(document):
    if set(document) != PAGES:
        raise ValueError(f"exact required screen pages: {sorted(PAGES)}")
    lines = ['/* Automatically generated from src/screens.json. */']
    spans = {}
    for page in sorted(document):
        occupied = set()
        if not isinstance(document[page], list) or len(document[page]) > 80:
            raise ValueError("screen must be a bounded list")
        lines.append(f"screen_{page}:")
        for entry in document[page]:
            if set(entry) != {"row", "col", "attr", "text"}:
                raise ValueError("invalid screen span fields")
            row, col, attr, text = (entry[x] for x in ("row", "col", "attr", "text"))
            if type(row) is not int or type(col) is not int or type(attr) is not int:
                raise ValueError("screen coordinates/styles must be integer")
            if attr not in VALID_ATTRS or not isinstance(text, str):
                raise ValueError("unsupported display style")
            if not text or len(text)>80 or any(not 32 <= ord(c) <= 126 for c in text):
                raise ValueError("only printable fixed ASCII spans")
            if row<0 or row>=25 or col<0 or col+len(text)>80:
                raise ValueError("span leaves VGA 80x25 buffer")
            cells = {(row, c) for c in range(col, col+len(text))}
            if occupied & cells:
                raise ValueError(f"overlapping spans in {page}")
            occupied |= cells
            lines += [f".word {row*160+col*2}", f".byte {attr},{len(text)}",
                      ".byte " + ",".join(str(ord(c)) for c in text)]
        lines.append(".word 0xffff")
        spans[page] = occupied
    # Common banner/footer must not collide with page-specific text. Dynamic
    # log/fixture overlays must also fit their separately reserved rows.
    for page in PAGES-{"common","halt"}:
        if spans[page] & spans["common"]:
            raise ValueError(f"{page} overlaps common display")
    for status in {"fixture_ok","fixture_bad"}:
        if spans[status] & spans["fixture"]:
            raise ValueError("fixture status overlaps static fixture page")
    dynamic_log = {(r,c) for r in range(7,16) for c in range(3,75)}
    if any(spans[p]&dynamic_log for p in {"common","log","log_invalid","log_truncated"}):
        raise ValueError("static content overlaps event journal slots")
    return "\n".join(lines)+"\n"

def make_image(boot, guest):
    if len(boot)!=512 or boot[-2:]!=b"\x55\xaa":
        raise ValueError("invalid BIOS boot sector")
    if not guest.startswith(b"FMS1\x01\x00") or len(guest)>8190 or len(guest)<7:
        raise ValueError("invalid fixed guest body or size")
    # BIOS loads 16 sectors. Last word compensates additive checksum, which
    # catches accidental image damage. It is not cryptographic authentication.
    guest = guest.ljust(8190,b"\0")
    checksum = (-sum(struct.unpack("<4095H",guest))) & 0xFFFF
    checked = guest+struct.pack("<H",checksum)
    if sum(struct.unpack("<4096H",checked)) & 0xFFFF:
        raise AssertionError("stage2 checksum error")
    return (boot+checked).ljust(1474560,b"\0")

def main():
    BUILD.mkdir(exist_ok=True)
    screens=json.loads((ROOT/"src/screens.json").read_text(encoding="utf-8"))
    (BUILD/"screens.inc").write_text(encode_screens(screens),encoding="ascii")
    subprocess.run(["python3",str(ROOT/"tools"/"graphics_assets.py")],cwd=ROOT,check=True)
    for name,addr in [("boot","0x7c00"),("guest","0x8000")]:
        for tool in ("as","ld"):
            if not shutil.which(tool):
                raise SystemExit(f"Missing GNU tool: {tool}")
        subprocess.run(["as","--32",f"src/{name}.S","-o",f"build/{name}.o"],cwd=ROOT,check=True)
        # Static freestanding binary containing only the code/data in .text.
        subprocess.run(["ld","-m","elf_i386","-nostdlib","-Ttext",addr,
                        "--oformat","binary",f"build/{name}.o","-o",f"build/{name}.bin"],cwd=ROOT,check=True)
    boot=(BUILD/"boot.bin").read_bytes()
    guest=(BUILD/"guest.bin").read_bytes()
    image=make_image(boot,guest)
    (BUILD/"fracture-mini.img").write_bytes(image)
    meta={"variant":"optional Mode13 guest framebuffer; G graphics, T text", "stage1_bytes":len(boot),"stage2_used_bytes":len(guest),
          "stage2_loaded_bytes":8192,"image_bytes":len(image),
          "image_sha256":hashlib.sha256(image).hexdigest(),
          "stage1_sha256":hashlib.sha256(boot).hexdigest(),
          "stage2_sha256":hashlib.sha256(guest).hexdigest(),
          "stage2_checksum":"0000", "format":"raw 1.44MiB BIOS floppy"}
    (BUILD/"manifest.json").write_text(json.dumps(meta,indent=2)+"\n")
    print(json.dumps(meta,indent=2))

if __name__=="__main__":
    main()
