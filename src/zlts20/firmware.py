"""Firmware / flash dump over an open device shell.

Once a shell is up (see :mod:`zlts20.shell`), the flash is readable through the
MTD character devices the kernel exposes. We list ``/proc/mtd`` and stream a
partition out as base64 (busybox ``base64``), decoding it on the PC side. This
is the portable method: it needs nothing on the device but busybox, which these
boxes always have.

Large partitions over telnet are slow; for the big rootfs/system images a USB
or tftp path is faster, but base64-over-shell is the one that always works and
needs no listener. The shell object only has to provide ``.exec(cmd) -> str``.
"""

from __future__ import annotations

import base64
import re
from pathlib import Path
from typing import Dict, List

_MTD_RE = re.compile(r'^(mtd\d+):\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+"([^"]*)"')


def read_mtd(shell) -> List[Dict]:
    """Parse /proc/mtd into [{dev, size, erasesize, name}]."""
    out: List[Dict] = []
    txt = shell.exec("cat /proc/mtd")
    for line in txt.splitlines():
        m = _MTD_RE.match(line.strip())
        if m:
            out.append({
                "dev": "/dev/" + m.group(1),
                "name": m.group(4),
                "size": int(m.group(2), 16),
                "erasesize": int(m.group(3), 16),
            })
    return out


def dump_partition(shell, dev: str, out_path: str) -> Dict:
    """Stream one MTD device out as base64 and write the bytes to out_path.

    Returns {"bytes": int, "path": str}. Raises on an empty/garbled read.
    """
    # mtdblock gives a clean block read; fall back to the char device.
    block = dev.replace("/dev/mtd", "/dev/mtdblock")
    cmd = (f"if [ -e {block} ]; then base64 < {block}; "
           f"else base64 < {dev}; fi")
    b64 = shell.exec(cmd, settle=1.0)
    # Keep only valid base64 characters (strip the echoed prompt/command).
    cleaned = "".join(re.findall(r"[A-Za-z0-9+/=]", b64))
    if len(cleaned) < 8:
        raise RuntimeError(f"no data read from {dev} (is the shell interactive?)")
    pad = len(cleaned) % 4
    if pad:
        cleaned = cleaned[:-pad]  # drop a trailing partial quantum
    raw = base64.b64decode(cleaned, validate=False)
    p = Path(out_path)
    p.write_bytes(raw)
    return {"bytes": len(raw), "path": str(p)}


def dump_all(shell, out_dir: str) -> List[Dict]:
    """Dump every MTD partition into out_dir. Returns per-partition results."""
    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True)
    results = []
    for part in read_mtd(shell):
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", part["name"]) or part["dev"].split("/")[-1]
        fn = d / f"{part['dev'].split('/')[-1]}_{safe}.bin"
        try:
            r = dump_partition(shell, part["dev"], str(fn))
            r.update({"name": part["name"], "dev": part["dev"]})
            results.append(r)
        except Exception as e:  # noqa: BLE001
            results.append({"dev": part["dev"], "name": part["name"], "error": str(e)})
    return results
