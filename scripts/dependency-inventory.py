#!/usr/bin/env python3
"""Generate an offline lockfile inventory (not a vulnerability audit)."""
import json
import tomllib
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
def lock(path):
    d = tomllib.loads(path.read_text(encoding="utf-8"))
    return [
        {k: p[k] for k in ("name", "version", "source", "checksum") if k in p}
        for p in sorted(d["package"], key=lambda p: (p["name"], p["version"]))
    ]
inventory = {
    "scope": "Pinned Cargo lockfile entries across all target platforms; not a runtime dependency or vulnerability attestation.",
    "app": lock(ROOT/"Cargo.lock"),
    "native_setup": lock(ROOT/"installer/Cargo.lock"),
    "external_tools": [
        {"name":"Microsoft Defender", "bundled":False},
        {"name":"ClamAV", "bundled":False},
        {"name":"ESET ecls", "bundled":False,
         "reference":"https://help.eset.com/esu/20/en-US/advanced_cmd.html"},
        {"name":"Dr.Web Console Scanner (v12)", "bundled":False,
         "reference":"https://cdn-download.drweb.com/pub/drweb/windows/workstation/12.0/documentation/html/ss/en/scanner_console.html"},
    ],
    "guest_os_bundled": False,
}
(ROOT/"docs/DEPENDENCIES.json").write_text(json.dumps(inventory, indent=2)+"\n", encoding="utf-8")
print(f"App lockfile {len(inventory['app'])}; Setup lockfile {len(inventory['native_setup'])} entries")
