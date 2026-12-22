#!/usr/bin/env python3
"""
Pakketbouwer voor Windows/Linux zonder Git of Go op de werkstation-pc.
Verpakt de volledige ClassicPanel-map in dist/classicpanel-bundle.tar.gz met
gegarandeerde Unix LF-regeleindes voor alle shell-scripts en uitvoerbare rechten.

Gebruik:
    python scripts/make-bundle.py
"""
import io
import os
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST_DIR = ROOT / "dist"
OUTPUT_TAR = DIST_DIR / "classicpanel-bundle.tar.gz"

EXCLUDE_DIRS = {".git", "dist", "dev-state", "__pycache__", ".idea", ".vscode"}
LF_EXTENSIONS = {".sh", ".conf", ".service", ".yml", ".yaml", ".go", ".html", ".css", ".js", ".svg", ".md", ".mod", ".py"}


def should_skip(rel: Path) -> bool:
    return any(part in EXCLUDE_DIRS for part in rel.parts)


def main() -> None:
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    added = 0
    with tarfile.open(OUTPUT_TAR, "w:gz") as tf:
        for path in sorted(ROOT.rglob("*")):
            if path.is_dir():
                continue
            rel = path.relative_to(ROOT)
            if should_skip(rel):
                continue

            data = path.read_bytes()
            if path.suffix.lower() in LF_EXTENSIONS:
                data = data.replace(b"\r\n", b"\n")

            info = tarfile.TarInfo(name="classicpanel/" + rel.as_posix())
            info.size = len(data)
            info.mode = 0o755 if path.suffix.lower() == ".sh" else 0o644
            tf.addfile(info, io.BytesIO(data))
            added += 1

    size_kb = OUTPUT_TAR.stat().st_size / 1024
    print(f"OK: {added} bestanden verpakt in {OUTPUT_TAR} ({size_kb:.1f} KB)")
    print("Kopieer naar je AlmaLinux 9 server en voer uit:")
    print("  tar xzf classicpanel-bundle.tar.gz")
    print("  sudo bash classicpanel/installer/install-alma9.sh --local")


if __name__ == "__main__":
    main()
