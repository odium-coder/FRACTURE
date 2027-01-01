#!/usr/bin/env python3
"""Static deterministic tests. Does not run guest or any unknown program."""
import hashlib
import json
from pathlib import Path
import struct
import unittest
from copy import deepcopy
import build

ROOT = Path(__file__).resolve().parent.parent
SCREENS = json.loads((ROOT/"src/screens.json").read_text())
BOOT = (ROOT/"build/boot.bin").read_bytes()
GUEST = (ROOT/"build/guest.bin").read_bytes()
IMAGE = (ROOT/"build/fracture-mini.img").read_bytes()

class BuildTests(unittest.TestCase):
    def test_layout(self):
        self.assertEqual(len(IMAGE),1474560)
        self.assertEqual(IMAGE[:512],BOOT)
        self.assertEqual(IMAGE[510:512],b"\x55\xaa")
        self.assertEqual(IMAGE[512:518],b"FMS1\x01\x00")
        self.assertEqual(IMAGE[512:512+len(GUEST)],GUEST)
        self.assertEqual(set(IMAGE[512+8192:]),{0})
        self.assertLessEqual(len(GUEST),8190)
        self.assertEqual(sum(struct.unpack("<4096H",IMAGE[512:8704]))&65535,0)
        self.assertEqual(sum(b"LAB-FIXTURE-0001"),0x0411)
    def test_reproducible_image(self):
        self.assertEqual(build.make_image(BOOT,GUEST),IMAGE)
        metadata=json.loads((ROOT/"build/manifest.json").read_text())
        self.assertEqual(metadata["image_sha256"],hashlib.sha256(IMAGE).hexdigest())
    def test_invalid_boot_or_guest(self):
        for boot,guest in [(BOOT[:-1],GUEST),(BOOT[:-2]+b"XX",GUEST),
                           (BOOT,b""),(BOOT,b"FMS1\x02\x00abc"),(BOOT,b"FMS1\x01\x00"+b"X"*8185)]:
            with self.assertRaises(ValueError):
                build.make_image(boot,guest)
    def test_every_single_bit_changes_stage2_checksum(self):
        body=IMAGE[512:8704]
        # Exact independent changed-word delta gives the checksum of each
        # candidate without reparsing all 8192 bytes each time (65,536 cases).
        for i,word in enumerate(struct.unpack("<4096H",body)):
            for bit in range(16):
                self.assertNotEqual(((word^(1<<bit))-word)&65535,0,(i,bit))
        # Cross-check independent complete recalculation on first, middle,
        # final, checksum, and unused-padding offsets.
        for offset in [0,1,4,5,6,2000,4000,4095,4096,6500,8189,8190,8191]:
            for bit in range(8):
                modified=bytearray(body);modified[offset]^=1<<bit
                self.assertNotEqual(sum(struct.unpack("<4096H",modified))&65535,0)
    def test_screens(self):
        generated=build.encode_screens(SCREENS)
        self.assertEqual(generated,(ROOT/"build/screens.inc").read_text())
    def test_invalid_span_fields(self):
        for field,value in [("row",-1),("row",25),("row",True),("col",-1),("col",80),
                            ("text",""),("text","a"*81),("text","\x01"),("text","é"),
                            ("attr",0xff),("attr",-1),("row","4")]:
            with self.subTest(field=field,value=value):
                d=deepcopy(SCREENS); d["overview"][0][field]=value
                with self.assertRaises(ValueError): build.encode_screens(d)
    def test_screen_overlap(self):
        d=deepcopy(SCREENS);d["overview"].append(deepcopy(d["overview"][0]))
        with self.assertRaises(ValueError): build.encode_screens(d)
        d=deepcopy(SCREENS);d["overview"][0]["row"]=0
        with self.assertRaises(ValueError): build.encode_screens(d)
        d=deepcopy(SCREENS);d["fixture_ok"][0]["row"]=4
        with self.assertRaises(ValueError): build.encode_screens(d)
        d=deepcopy(SCREENS);d["log"][0]["row"]=7;d["log"][0]["col"]=3
        with self.assertRaises(ValueError): build.encode_screens(d)
    def test_schema_required_pages(self):
        for mode in ["missing","unknown","overlong"]:
            d=deepcopy(SCREENS)
            if mode=="missing": d.pop("halt")
            elif mode=="unknown": d["other"]=[]
            else: d["halt"]*=100
            with self.assertRaises(ValueError): build.encode_screens(d)

if __name__=="__main__":
    unittest.main(verbosity=2)
