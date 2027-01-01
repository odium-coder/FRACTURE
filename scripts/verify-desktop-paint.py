#!/usr/bin/env python3
"""Execute the actual portable Desktop viewer paint policy (not Win32 runtime)."""
from pathlib import Path
import os,subprocess,tempfile
root=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as d:
    exe=Path(d)/'desktop-paint-test'
    subprocess.run([os.getenv('RUSTC','rustc'),'--edition','2024','--test',str(root/'src/desktop_paint_policy.rs'),'-o',str(exe)],check=True)
    subprocess.run([str(exe),'--test-threads=1'],check=True)
