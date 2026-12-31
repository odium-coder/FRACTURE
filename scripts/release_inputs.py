"""Canonical inventory for source packaging and build fingerprint.
Generated QA output and binary artifacts are deliberately not build inputs.
"""
from pathlib import Path
import hashlib
ROOT = Path(__file__).resolve().parents[1]
FIXED = (
    ".gitignore", "Cargo.toml", "Cargo.lock", "build.rs", "README.md", "LICENSE",
    "installer/Cargo.toml", "installer/Cargo.lock", "installer/build.rs",
    "design/FRACTURE-DESIGN.md", "design/FRACTURE-Bing-mockup.jpg",
    "design/FRACTURE-avatar.png", "design/fracture-mark.svg",
)
DIRS = ("src", "assets", "docs", "fixtures", "tests", "installer/src", "installer/assets", "scripts", "research")
EXCLUDED_SUFFIXES = {".exe", ".dll", ".msi", ".sys", ".pyc", ".wsb"}
EXCLUDED = {"docs/QA-v0.6.2.5BugFix.md"}

def paths():
    entries = set(FIXED)
    for sub in DIRS:
        for p in (ROOT / sub).rglob("*"):
            if p.is_symlink():
                raise RuntimeError(f"Symlink prohibited in release inputs: {p.relative_to(ROOT)}")
            if p.is_file() and p.suffix.lower() not in EXCLUDED_SUFFIXES and "__pycache__" not in p.parts:
                entries.add(p.relative_to(ROOT).as_posix())
    for name in sorted(entries - EXCLUDED):
        p = ROOT / name
        if p.is_symlink() or not p.is_file():
            raise RuntimeError(f"Missing or nonregular release input: {name}")
        yield p

def fingerprint():
    h = hashlib.sha256()
    for p in paths():
        name = p.relative_to(ROOT).as_posix().encode("utf-8")
        data = p.read_bytes()
        h.update(len(name).to_bytes(8, "big"))
        h.update(name)
        h.update(len(data).to_bytes(8, "big"))
        h.update(data)
    return h.hexdigest()

if __name__ == "__main__":
    print(fingerprint())
