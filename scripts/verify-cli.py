#!/usr/bin/env python3
"""Exercise the real FRACTURE CLI against synthetic harmless data only.
Usage: python scripts/verify-cli.py <native-built-fracture-executable> <harmless-PE>
The PE is inspected as bytes; it is never executed.
"""
from pathlib import Path
import hashlib
import json
import subprocess
import tempfile
import sys
if not __debug__:
    raise RuntimeError("Release checks require Python assertions to be enabled.")
import time
import random
import struct

cli = Path(sys.argv[1]).resolve()
pe = Path(sys.argv[2]).resolve()
assert cli.is_file() and pe.is_file()
cases = 0

def invoke(input_path, output, lang, expected=0):
    global cases
    r = subprocess.run(
        [str(cli), "--inspect", str(input_path), str(output), lang],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=30, check=False,
    )
    assert r.returncode == expected, (input_path.name, r.returncode, r.stderr[:500])
    cases += 1
    if expected == 0:
        report = output.read_text(encoding="utf-8")
        with input_path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        assert digest in report, (input_path.name, "hash mismatch")
        assert "\ufffd" not in report, (input_path.name, "invalid encoding")
        return report
    return None

with tempfile.TemporaryDirectory(prefix="fracture-cli-qa-") as tmp:
    d = Path(tmp)
    txt = d / "тестовый файл.txt"
    txt.write_text("FRACTURE – harmless UTF-8 fixture.\nПроверка отчёта.\n", encoding="utf-8")
    for lang in ("ru", "en"):
        report = invoke(txt, d / f"report-{lang}.txt", lang)
        if lang == "ru":
            assert any("\u0400" <= c <= "\u04ff" for c in report)
        assert invoke(txt, d / f"report-{lang}.txt", lang, 2) is None
        assert (d / f"report-{lang}.txt").read_text(encoding="utf-8") == report
    # Linux cannot run the Windows scanner path, and no vendor scan may be
    # invoked without the explicit consent switch.
    for suffix in ([], ["--consent-vendor-policy"], ["--wrong-switch"]):
        output = d / "vendor-rejected.txt"
        p = subprocess.run([str(cli),"--inspect-av",str(txt),str(output),"en",*suffix],
                           capture_output=True,timeout=30)
        assert p.returncode == 2 and not output.exists()
        cases += 1
    # Real headless discovery entry point; on Linux explicitly reports that
    # Windows engines were not checked instead of fabricating their absence.
    for lang in ("ru", "en"):
        path = d / f"engine-diagnostic-{lang}.txt"
        args = [str(cli), "--engines", str(path), lang]
        for expected in (0, 2):
            p = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=30, check=False)
            assert p.returncode == expected, (args, expected, p.returncode)
            cases += 1
            report = path.read_text(encoding="utf-8")
            token = "не проверялся" if lang == "ru" else "not checked"
            assert report.count(token) == 4
            assert all(name+":" in report for name in ("Microsoft Defender", "ClamAV", "ESET", "Dr.Web v12"))
            if expected == 0:
                baseline = report
            else:
                assert baseline == report
    for out, lang in (("engine-invalid-language.txt", "fr"), ("engine-invalid-extension.exe", "en")):
        path = d / out
        p = subprocess.run([str(cli), "--engines", str(path), lang], stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=False)
        assert p.returncode == 2 and not path.exists()
        cases += 1
    # Distinguish publisher trust diagnostics from discovery, no scanner launched.
    for lang in ("ru", "en"):
        path = d / f"engine-trust-{lang}.txt"
        for expected in (0,2):
            p = subprocess.run([str(cli),"--engine-trust",str(path),lang],
                               stdin=subprocess.DEVNULL,capture_output=True,timeout=30)
            assert p.returncode == expected
            cases += 1
            report = path.read_text(encoding="utf-8")
            token = "не проверялся" if lang=="ru" else "not checked"
            assert report.count(token) == 4
            assert all(name+":" in report for name in ("Microsoft Defender","ClamAV","ESET","Dr.Web v12"))
            if expected == 0:
                baseline = report
            else:
                assert baseline == report
    # Lab diagnostic is a read-only capability query, not a guest launch.
    # Linux explicitly declares Windows host readiness not checked.
    for lang in ("ru", "en"):
        path = d / f"lab-diagnostic-{lang}.txt"
        args = [str(cli), "--lab-status", str(path), lang]
        for expected in (0, 2):
            p = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=30, check=False)
            assert p.returncode == expected, (args, expected, p.returncode)
            cases += 1
            report = path.read_text(encoding="utf-8")
            if lang == "ru":
                assert "готовность хоста Windows не проверена" in report
                assert "не создаёт виртуальную машину" in report
            else:
                assert "Windows host readiness was not checked" in report
                assert "does not create a VM" in report
            if expected == 0:
                baseline = report
            else:
                assert baseline == report
    # Own immutable local hash database must validate and describe actual
    # record counts, not fabricate detections. No network or sample execution.
    import re
    for lang in ("ru", "en"):
        path = d / f"database-diagnostic-{lang}.txt"
        args = [str(cli), "--signatures", str(path), lang]
        for expected in (0, 2):
            p = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=30, check=False)
            assert p.returncode == expected, (args, expected, p.returncode)
            cases += 1
            report = path.read_text(encoding="utf-8")
            tag = "Точных SHA-256 записей" if lang == "ru" else "Exact SHA-256 records"
            m = re.search(re.escape(tag)+r": (\d+)", report)
            assert m and int(m.group(1)) >= 48, report
            if expected == 0:
                baseline = report
            else:
                assert baseline == report
    # Self-check executes a known digest vector and looks up only built-in
    # metadata; batch reads only explicitly specified harmless fixture files.
    second = d / "second.txt"
    second.write_bytes(b"abc")
    for lang in ("ru", "en"):
        output = d / f"self-check-{lang}.txt"
        for expected in (0, 2):
            p = subprocess.run([str(cli), "--self-test", str(output), lang],
                               stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
            assert p.returncode == expected, (p.returncode, p.stderr)
            cases += 1
            report = output.read_text(encoding="utf-8")
            assert ("Контрольный вектор SHA-256: совпал" if lang == "ru" else "SHA-256 test vector: passed") in report
            if expected == 0:
                baseline = report
            else:
                assert report == baseline
        success = d / f"batch-{lang}.txt"
        partial = d / f"batch-partial-{lang}.txt"
        for dest, inputs, expected in ((success,[txt,second],0),
                                      (success,[txt,second],2),
                                      (partial,[txt,d/"nonexistent.txt"],3)):
            p = subprocess.run([str(cli),"--inspect-many",str(dest),lang,*map(str,inputs)],
                               stdin=subprocess.DEVNULL,capture_output=True,timeout=30)
            assert p.returncode == expected, (expected,p.returncode,p.stderr)
            cases += 1
            report = dest.read_text(encoding="utf-8")
            assert hashlib.sha256(txt.read_bytes()).hexdigest() in report
            counter = "Файлов проверено" if lang=="ru" else "Files inspected"
            if expected in (0,2):
                assert f"{counter}: 2 / 2" in report
                assert hashlib.sha256(second.read_bytes()).hexdigest() in report
                if expected == 0:
                    baseline = report
                else:
                    assert report == baseline
            else:
                assert f"{counter}: 1 / 2" in report
                assert ("Нет заключения по этому файлу" if lang=="ru" else "No assessment for this file") in report
    for mode, args in (
        ("--inspect-many", ["en"]),
        ("--inspect-many", ["en"]+[str(txt)]*9),
        ("--inspect-many", ["fr",str(txt)]),
        ("--self-test", ["fr"]),
    ):
        dest = d / "invalid-batch-or-self-test.txt"
        p = subprocess.run([str(cli),mode,str(dest),*args],capture_output=True,timeout=30)
        assert p.returncode == 2 and not dest.exists()
        cases += 1
    # Benign prose containing all five static word categories. These are
    # terms, not executed commands or actual malware.
    glossary = d / "harmless-glossary.txt"
    glossary.write_text("Documentation words only: winhttp, createprocess, cookies.sqlite, schtasks.exe, pyinstaller. No code.\n", encoding="utf-8")
    for lang in ("ru", "en"):
        report = invoke(glossary, d / f"glossary-{lang}.txt", lang)
        assert "Microsoft Defender:" in report and "ClamAV:" in report and "ESET:" in report and "Dr.Web:" in report
        assert "SalatStealer" not in report and "NacreVPN-Setup.exe" not in report
    invoke(pe, d / "pe.txt", "en")
    for i, data in enumerate((b"", b"MZ", b"PK\x03\x04", b"\x7fELF", b"%PDF-1.7\n", b"\xff" * 8192)):
        sample = d / f"bytes-{i}.bin"
        sample.write_bytes(data)
        invoke(sample, d / f"bytes-{i}.txt", "en")
    # Reproducible malformed-header data without executable behavior.
    rng = random.Random(20261231)
    for i in range(15):
        sample = d / f"malformed-{i}.bin"
        data = b"MZ" + rng.randbytes(rng.randrange(0, 4096))
        sample.write_bytes(data)
        invoke(sample, d / f"malformed-{i}.txt", "en")
    # Structured synthetic PE header mutations: no instruction bytes, no execution.
    # Each fixture starts as zero-filled metadata; vary declared pointer, sections,
    # header/optional directory count and raw range independently.
    for i in range(128):
        sample = d / f"pe-metadata-{i}.bin"
        buf = bytearray(512 + i % 3 * 256)
        buf[:2] = b"MZ"
        off = [0x40, 0x80, 0x100, 0x7fffffff][i % 4]
        struct.pack_into("<I", buf, 0x3c, off)
        if off + 24 < len(buf):
            buf[off:off+4] = b"PE\0\0"
            struct.pack_into("<HH", buf, off+4, 0x8664, [0,1,96,65535][(i//4)%4])
            struct.pack_into("<H", buf, off+20, [0,96,112,240][(i//16)%4])
            opt = off+24
            if opt+112 <= len(buf):
                struct.pack_into("<H",buf,opt,[0x10b,0x20b][i%2])
                struct.pack_into("<II",buf,opt+56,0x1000,512)
                struct.pack_into("<I",buf,opt+108,[0,16,0xffffffff][i%3])
        sample.write_bytes(buf)
        invoke(sample, d / f"pe-metadata-{i}.txt", "ru" if i%2 else "en")
    # Additional PE layout/overlay stress, generated data only. No executable
    # instructions, imports with executable behavior, DLLs, or sample execution.
    # Exercise section/entry/overlay/certificate arithmetic with repeatable
    # combinations; the static report must always preserve the full file digest.
    def synthetic_pe_layout(i, wide=False):
        size = (2 * 1024 * 1024 + 512) if wide else (2048 + (i % 7) * 512)
        data = bytearray(size)
        data[:2] = b"MZ"
        pe = 0x80
        struct.pack_into("<I", data, 0x3c, pe)
        data[pe:pe + 4] = b"PE\0\0"
        is64 = bool(i & 1)
        opt_size = 240 if is64 else 224
        sections = 2 if i & 2 else 1
        struct.pack_into("<HHIIIHH", data, pe + 4, 0x8664 if is64 else 0x14c,
                         sections, 0, 0, 0, opt_size, 2)
        opt = pe + 24
        struct.pack_into("<H", data, opt, 0x20b if is64 else 0x10b)
        entry = [0, 0x1000, 0x1100, 0x1300, 0x2000, 0x80, 0xffffffff][i % 7]
        struct.pack_into("<I", data, opt + 16, entry)
        struct.pack_into("<II", data, opt + 32, 4096, 512)
        struct.pack_into("<II", data, opt + 56, 0x4000, 512)
        struct.pack_into("<H", data, opt + 68, 3)
        dd_count, dd_offset = (108, 112) if is64 else (92, 96)
        struct.pack_into("<I", data, opt + dd_count, 16)
        # Raw ranges are varied but contain only zero bytes.
        raw_base = (1024 * 1024) if wide else 512
        raw_size = [0, 256, 512, 1024, 0xffffff00][(i // 3) % 5]
        flags = [0x60000020, 0x40000040, 0xc0000040, 0xe0000020][(i // 4) % 4]
        table = opt + opt_size
        data[table:table+8] = b".meta\0\0\0"
        struct.pack_into("<IIII", data, table + 8,
                         [0, 256, 1024, 0xffffffff][(i // 5) % 4], 0x1000, raw_size, raw_base)
        struct.pack_into("<I", data, table + 36, flags)
        if sections == 2:
            off = table + 40
            data[off:off+8] = b".more\0\0\0"
            struct.pack_into("<IIII", data, off + 8, 512,
                             0x1000 if i & 8 else 0x2000, 512,
                             raw_base if i & 16 else raw_base + 512)
            struct.pack_into("<I", data, off + 36, 0x40000040)
        # Certificate pointer is a file offset. Use only dummy record headers;
        # these are deliberately not valid cryptographic signatures.
        cert_ptr = [0, size - 16, size - 3, 0xfffffff0][(i // 7) % 4]
        cert_len = 16 if cert_ptr else 0
        struct.pack_into("<II", data, opt + dd_offset + 4 * 8, cert_ptr, cert_len)
        if 0 < cert_ptr < size - 8:
            struct.pack_into("<IHH", data, cert_ptr, 16, 0x200, 2)
        # Marker bytes only, not executable code; varying overlay tails.
        if i & 32:
            data[-8:] = bytes([0x50, 0x4b, 3, 4, 0, 0, 0, 0])
        return data
    for i in range(256):
        f = d / f"pe-layout-{i}.bin"
        f.write_bytes(synthetic_pe_layout(i))
        report = invoke(f, d / f"pe-layout-{i}.txt", "ru" if i & 1 else "en")
        assert "Dr.Web:" in report and "SalatStealer" not in report
    for i in range(6):
        f = d / f"pe-layout-wide-{i}.bin"
        f.write_bytes(synthetic_pe_layout(i + 64, wide=True))
        invoke(f, d / f"pe-layout-wide-{i}.txt", "en")
    invoke(d / "missing", d / "missing.txt", "en", 2)
    invoke(d, d / "directory.txt", "en", 2)
    invoke(txt, d / "invalid-language.txt", "fr", 2)
    invoke(txt, d / "invalid-output.exe", "en", 2)
    assert not (d / "missing.txt").exists() and not (d / "invalid-language.txt").exists()
    assert not (d / "invalid-output.exe").exists()
    symlink = d / "link.txt"
    symlink.symlink_to(txt)
    invoke(symlink, d / "link-report.txt", "en", 2)
    # 32 MiB deterministic benign data. A throughput measure, not a benchmark claim.
    sample = d / "32MiB.bin"
    block = bytes(range(256)) * 4096
    with sample.open("wb") as out:
        for _ in range(32):
            out.write(block)
    start = time.monotonic()
    invoke(sample, d / "32MiB-report.txt", "en")
    elapsed = time.monotonic() - start
    limit = d / "limit.bin"
    with limit.open("wb") as out:
        out.truncate(256 * 1024 * 1024)
    invoke(limit, d / "limit-report.txt", "en")
    with limit.open("r+b") as out:
        out.truncate(256 * 1024 * 1024 + 1)
    invoke(limit, d / "oversize-report.txt", "en", 2)
    assert not (d / "oversize-report.txt").exists()
    print(json.dumps({"cli_cases_passed": cases, "synthetic_32MiB_seconds": round(elapsed, 3),
                      "sample_execution": False, "exact_256MiB_limit_verified": True, "note": "Native Linux CLI only; Windows verification separate."}))
