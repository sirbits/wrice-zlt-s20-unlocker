"""Build a standalone zlts20 executable with PyInstaller.

Default is a one-folder build (dist/zlts20/zlts20.exe) which starts fastest.
Pass --onefile for a single portable exe (slower first start, unpacks to temp).

  python build.py              # one-folder, fast startup
  python build.py --onefile    # single portable exe
  python build.py --clean      # wipe build/ and dist/ first
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ENTRY = ROOT / "run.py"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--onefile", action="store_true", help="single portable exe")
    ap.add_argument("--clean", action="store_true", help="remove build/ and dist/ first")
    args = ap.parse_args()

    try:
        import PyInstaller  # noqa: F401
    except ImportError:
        print("PyInstaller missing. Run: pip install -r requirements-build.txt",
              file=sys.stderr)
        return 1

    if args.clean:
        for d in ("build", "dist"):
            shutil.rmtree(ROOT / d, ignore_errors=True)
        spec = ROOT / "zlts20.spec"
        if spec.exists():
            spec.unlink()

    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--name", "zlts20",
        "--console",
        "--noconfirm",
        "--paths", str(ROOT / "src"),
        "--onefile" if args.onefile else "--onedir",
    ]
    # Bundle the USB driver packages as real files next to the exe, so pnputil
    # can install them at runtime (they must be on disk, not inside the PYZ).
    # PyInstaller add-data uses the OS path separator between src and dest.
    drivers = ROOT / "drivers"
    if drivers.is_dir():
        cmd += ["--add-data", "%s%s%s" % (drivers, os.pathsep, "drivers")]
    cmd.append(str(ENTRY))
    print("running:", " ".join(cmd))
    proc = subprocess.run(cmd, cwd=ROOT)
    if proc.returncode == 0:
        target = "dist/zlts20.exe" if args.onefile else "dist/zlts20/zlts20.exe"
        print(f"\nBuilt: {target}")
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
