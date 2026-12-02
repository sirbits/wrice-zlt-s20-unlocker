"""Bundled Windows USB drivers for the ZLT S20 family, and their install.

The unit exposes several USB interfaces (RNDIS network, diag/LOG, AT, ADB,
download) and Windows needs a driver bound to each before the app can talk over
them. The correct packages for box1 and box2 were established by reading box1's
own ``/sys/class/android_usb/android0`` and cross-checking this PC's USB
enumeration history: both boxes enumerate as ``VID_19D2&PID_0582`` in normal
mode with the same interface layout (see ``drivers/README.md``), so one serial
package plus the ADB WinUSB package covers both.

This module only locates the bundled packages and drives ``pnputil`` to install
them; it never guesses a VID/PID. The verified map is data here, mirrored from
the live recon, so the GUI can show the user which interface each driver serves.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import json
import tempfile
from pathlib import Path
from typing import Dict, List, Optional

# Verified interface map for the normal-mode composite (PID_0582), both boxes.
# MI -> (interface, which bundled package serves it). The AT/diag/modem
# interfaces use Microsoft's inbox usbser.sys, which Memory Integrity allows and
# which gives real COM ports under the device's own default names; the old ZXIC
# kernel COM drivers are blocked by Memory Integrity on Windows 11, and the
# WinUSB variant gives no COM ports - both are alternatives only.
INTERFACE_MAP = [
    {"mi": "MI_00", "iface": "RNDIS (network)", "driver": "Windows inbox", "pkg": ""},
    {"mi": "MI_02", "iface": "diag/LOG", "driver": "usbser (COM)", "pkg": "zte-usbser"},
    {"mi": "MI_03", "iface": "ADB", "driver": "WinUSB (Android)", "pkg": "adb-winusb"},
    {"mi": "MI_04", "iface": "AT", "driver": "usbser (COM)", "pkg": "zte-usbser"},
    {"mi": "MI_05", "iface": "modem (acm data)", "driver": "usbser (COM)", "pkg": "zte-usbser"},
]

# Bundled packages. The shipping set is zte-usbser (inbox usbser.sys -> real COM
# ports, Memory Integrity safe, verified live on box2's PID_0582 composite) plus
# adb-winusb for MI_03. zte-winusb is the COM-less WinUSB alternative and
# zte-serial is the ZXIC kernel driver; both bind the same MIs as zte-usbser, so
# neither is installed by default.
PACKAGES = [
    {"name": "zte-usbser", "inf": "zte_usbser.inf",
     "desc": "AT, diag/LOG and modem as standard COM ports on inbox usbser.sys (HVCI-safe) - primary",
     "modes": ["normal"], "default": True},
    {"name": "adb-winusb", "inf": "Adb_driver_dev.inf",
     "desc": "Android ADB interface (WinUSB) - for adb over USB",
     "modes": ["normal", "debug"], "default": True},
    {"name": "zte-winusb", "inf": "zte_winusb.inf",
     "desc": "alternative: same interfaces on WinUSB (no COM ports) - conflicts with zte-usbser",
     "modes": ["normal"], "default": False},
    {"name": "zte-serial", "inf": "zxicser.inf",
     "desc": "ZXIC kernel serial for download/AMT/factory modes; blocked by Memory Integrity in normal mode - advanced",
     "modes": ["amt", "factory", "trap", "download"], "default": False},
]


def base_dir() -> Path:
    """Where the bundle lives: the PyInstaller unpack dir when frozen, else the
    repository root."""
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
    return Path(__file__).resolve().parents[2]


def drivers_dir() -> Path:
    return base_dir() / "drivers"


def package_inf(name: str) -> Optional[Path]:
    """Absolute path to a package's .inf, or None if not bundled/invalid name."""
    pkg = next((p for p in PACKAGES if p["name"] == name), None)
    if not pkg:
        return None
    inf = drivers_dir() / name / pkg["inf"]
    return inf if inf.is_file() else None


def available() -> List[Dict]:
    """Bundled packages present on disk, with their inf path."""
    out = []
    for p in PACKAGES:
        inf = package_inf(p["name"])
        out.append({**p, "present": bool(inf), "inf_path": str(inf) if inf else ""})
    return out


def recommended(functions: str = "", idproduct: str = "") -> List[str]:
    """Packages to install for a unit, from its USB functions / idProduct.

    Both boxes present PID_0582 (rndis,diag,adb,acm): zte-usbser gives the
    AT/diag/LOG/modem COM ports and adb-winusb covers the adb interface. RNDIS is
    inbox, so it is never recommended as a package. A unit in download mode
    (PID_0256, just DL1/DL2) needs only the ZXIC serial package for its ports.
    """
    f = (functions or "").lower()
    pid = (idproduct or "").lower()
    if pid.startswith("0x"):
        pid = pid[2:]
    if pid.zfill(4) == "0256":
        return ["zte-serial"]  # download mode: only the boot/DL ports
    recs = ["zte-usbser"]
    if "adb" in f or not f:
        recs.append("adb-winusb")
    return recs


# -- install (Windows, elevated) ------------------------------------------

def is_admin() -> bool:
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        return False


def _pnputil_add(inf: Path) -> Dict:
    try:
        p = subprocess.run(["pnputil", "/add-driver", str(inf), "/install"],
                           capture_output=True, text=True, timeout=120)
        out = (p.stdout or "") + (p.stderr or "")
        ok = p.returncode == 0 or "successfully" in out.lower() or "published name" in out.lower()
        return {"ok": ok, "rc": p.returncode, "out": out.strip()[-600:]}
    except FileNotFoundError:
        return {"ok": False, "rc": -1, "out": "pnputil not found (Windows only)"}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "rc": -1, "out": str(e)}


def install(names: Optional[List[str]] = None) -> Dict:
    """Install the named bundled packages (default: all present) via pnputil.

    pnputil /add-driver /install needs an elevated process, so this reports
    ``need_admin`` with the exact commands when not elevated, rather than failing
    opaquely. Returns per-package results.
    """
    if os.name != "nt":
        return {"ok": False, "error": "driver install is Windows-only"}
    picks = names or [p["name"] for p in PACKAGES if p.get("default")]
    plan = [(n, package_inf(n)) for n in picks]
    missing = [n for n, inf in plan if not inf]
    if missing:
        return {"ok": False, "error": "packages not bundled: %s" % ", ".join(missing)}
    cmds = ["pnputil /add-driver \"%s\" /install" % inf for _, inf in plan]
    if not is_admin():
        return {"ok": False, "need_admin": True,
                "error": "run the app (or these commands) as Administrator",
                "commands": cmds}
    results = []
    for n, inf in plan:
        r = _pnputil_add(inf)
        results.append({"name": n, **r})
    return {"ok": all(r["ok"] for r in results), "results": results}


def parse_installed(pnputil_enum_out: str) -> List[str]:
    """Original inf names present in ``pnputil /enum-drivers`` output.

    Pure, so the 'already installed?' check is testable without Windows.
    """
    names = []
    for m in re.finditer(r"(?im)Original Name:\s*(\S+\.inf)", pnputil_enum_out or ""):
        names.append(m.group(1).lower())
    return names


def usb_present(vid: str = "19D2") -> List[Dict]:
    """The interfaces of a present ZTE composite, as Windows sees them now.

    Read-only PnP query so the console's driver view follows the unit that is
    actually plugged in - including its mode (PID) - instead of assuming one.
    Empty off Windows or when nothing with that vendor id is present.
    """
    if os.name != "nt":
        return []
    ps = ("Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | "
          "Where-Object { $_.InstanceId -like 'USB\\VID_%s*' } | "
          "Select-Object Class,FriendlyName,Status,InstanceId | "
          "ConvertTo-Json -Compress" % vid)
    try:
        p = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                           capture_output=True, text=True, timeout=25)
        raw = (p.stdout or "").strip()
        if not raw:
            return []
        data = json.loads(raw)
    except Exception:  # noqa: BLE001
        return []
    if isinstance(data, dict):
        data = [data]
    out = []
    for d in data or []:
        iid = d.get("InstanceId") or ""
        pid = re.search(r"PID_([0-9A-Fa-f]{4})", iid)
        mi = re.search(r"MI_([0-9A-Fa-f]{2})", iid)
        out.append({"instance": iid,
                    "pid": pid.group(1).upper() if pid else "",
                    "mi": ("MI_" + mi.group(1).upper()) if mi else "",
                    "class": d.get("Class") or "",
                    "name": d.get("FriendlyName") or "",
                    "status": d.get("Status") or ""})
    return out


def install_elevated(names: Optional[List[str]] = None) -> Dict:
    """Install through one Windows consent prompt (the app is rarely admin).

    The exact pnputil lines go to a temp .cmd that Start-Process runs with
    -Verb RunAs -Wait, so the user sees the standard UAC prompt and the console
    gets the real exit status. Returns the same shape as install().
    """
    if os.name != "nt":
        return {"ok": False, "error": "driver install is Windows-only"}
    picks = names or [p["name"] for p in PACKAGES if p.get("default")]
    plan = [(n, package_inf(n)) for n in picks]
    missing = [n for n, inf in plan if not inf]
    if missing:
        return {"ok": False, "error": "packages not bundled: %s" % ", ".join(missing)}
    lines = ["pnputil /add-driver \"%s\" /install" % inf for _, inf in plan]
    lines.append("pnputil /scan-devices")
    fd, path = tempfile.mkstemp(prefix="wrice-drivers-", suffix=".cmd")
    try:
        with os.fdopen(fd, "w", newline="\r\n") as f:
            f.write("@echo off\r\n" + "\r\n".join(lines) + "\r\n")
        cmd = ("Start-Process -FilePath $env:ComSpec -ArgumentList '/c', \"%s\" "
               "-Verb RunAs -Wait -WindowStyle Hidden" % path)
        p = subprocess.run(["powershell", "-NoProfile", "-Command", cmd],
                           capture_output=True, text=True, timeout=600)
        out = ((p.stdout or "") + (p.stderr or "")).strip()
        return {"ok": p.returncode == 0, "elevated": True, "rc": p.returncode,
                "commands": lines, "out": out[-600:]}
    except Exception as e:  # noqa: BLE001 - an unattended UAC prompt fails here
        return {"ok": False, "elevated": True, "error": str(e), "commands": lines}
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def status() -> Dict:
    """Bundled packages, plus which look installed (best-effort, Windows)."""
    installed = []
    if os.name == "nt":
        try:
            p = subprocess.run(["pnputil", "/enum-drivers"], capture_output=True,
                               text=True, timeout=30)
            installed = parse_installed((p.stdout or "") + (p.stderr or ""))
        except Exception:  # noqa: BLE001
            installed = []
    out = []
    for p in available():
        inf_name = p["inf"].lower()
        out.append({**p, "installed": inf_name in installed})
    return {"dir": str(drivers_dir()), "admin": is_admin(), "packages": out,
            "interface_map": INTERFACE_MAP}
