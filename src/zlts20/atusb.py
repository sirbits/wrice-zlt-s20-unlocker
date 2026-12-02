"""AT over the unit's own USB interfaces - the no-injection shell trigger.

The family exposes AT on its vendor USB interfaces. On most builds Windows binds
those interfaces to ``usbser.sys`` (the ``zte-usbser`` package the Drivers view
installs by default), so they appear as COM ports on this PC; the app can then
talk to them exactly like a serial line, with no WinUSB/libusb dependency.

What this buys us: a stripped unit whose web backend has no daemon switch at all
still answers AT, and the firmware's own AT handler starts the vendor's own shell
daemon. Box2's handler (``/lib/libatext.so``) does ``killall -9 telnetd`` then
``/usr/sbin/telnetd -p 4719`` and sets nv ``telnetd_enable``; nothing is uploaded
and no track is left behind beyond that flag, which is the firmware's.

Nothing here is assumed: a channel is used only if it answers ``AT`` with ``OK``,
and a start command counts only if a port actually opens afterwards. A unit whose
build lacks the daemon (box2 ships no ``/usr/sbin/telnetd``) reports exactly that
instead of pretending.

WinUSB-bound AT interfaces are not handled yet: they need libusb, and the
Drivers view installs the usbser binding by default, which is the form used here.
"""

from __future__ import annotations

import glob
import json
import os
import re
import subprocess
import time
from typing import Dict, List, Optional

ZTE_VID = "19D2"

# Candidate live-start commands, best first. These are the vendor's own handlers,
# not ours: ZTELNET is the only one this family's builds answer (everything else
# returns +CME ERROR: 6003), so a build that lacks it simply fails the probe.
START_COMMANDS = ("AT+ZTELNET=1",)

# Ports a started daemon may land on; the stock vendored telnetd uses 4719.
START_PORTS = (4719, 23)


# -- channel discovery -----------------------------------------------------

_COM_RE = re.compile(r"(?:\(|\b)(COM\d+)(?:\)|\b)", re.I)


def _win_channels() -> List[Dict]:
    """COM ports Windows has bound to a ZTE USB interface (read-only PnP query)."""
    if os.name != "nt":
        return []
    ps = ("Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue | "
          "Where-Object { $_.PNPDeviceID -like 'USB\\VID_%s*' } | "
          "Select-Object Name,PNPDeviceID,Class | ConvertTo-Json -Compress" % ZTE_VID)
    try:
        p = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                           capture_output=True, text=True, timeout=30)
        raw = (p.stdout or "").strip()
        data = json.loads(raw) if raw else []
    except Exception:  # noqa: BLE001 - no PnP query means no channels, not a crash
        return []
    if isinstance(data, dict):
        data = [data]
    out: List[Dict] = []
    for d in data or []:
        name = d.get("Name") or ""
        iid = d.get("PNPDeviceID") or ""
        m = _COM_RE.search(name)
        if not m:
            continue
        mi = re.search(r"MI_([0-9A-Fa-f]{2})", iid)
        pid = re.search(r"PID_([0-9A-Fa-f]{4})", iid)
        out.append({"path": m.group(1).upper(), "kind": "com",
                    "name": name, "instance": iid,
                    "mi": ("MI_" + mi.group(1).upper()) if mi else "",
                    "pid": pid.group(1).upper() if pid else "",
                    "class": d.get("Class") or ""})
    return out


def _posix_channels() -> List[Dict]:
    out: List[Dict] = []
    for pat in ("/dev/serial/by-id/*TE*", "/dev/ttyUSB*", "/dev/ttyACM*"):
        for path in sorted(glob.glob(pat)):
            real = os.path.realpath(path)
            out.append({"path": real, "kind": "tty", "name": os.path.basename(real),
                        "instance": "", "mi": "", "pid": "", "class": "Ports"})
    return out


def channels(port: Optional[str] = None) -> List[Dict]:
    """AT candidates on this PC: the caller's port first, then ZTE USB ones."""
    if port:
        kind = "com" if re.fullmatch(r"COM\d+", port, re.I) else "tty"
        return [{"path": port.upper() if kind == "com" else port, "kind": kind,
                 "name": port, "instance": "", "mi": "", "pid": "",
                 "class": "", "explicit": True}]
    return _win_channels() if os.name == "nt" else _posix_channels()


# -- a serial port without third-party packages ----------------------------

if os.name == "nt":
    import ctypes
    import ctypes.wintypes as wt

    _GENERIC_READ, _GENERIC_WRITE = 0x80000000, 0x40000000
    _OPEN_EXISTING, _PURGE_BOTH = 3, 0x0004 | 0x0008
    _MAXDWORD = 0xFFFFFFFF

    class _DCB(ctypes.Structure):
        # Only ever filled by BuildCommDCB, so the packed flag word is opaque.
        _fields_ = [("DCBlength", wt.DWORD), ("BaudRate", wt.DWORD),
                    ("flags", wt.DWORD), ("wReserved", wt.WORD),
                    ("XonLim", wt.WORD), ("XoffLim", wt.WORD),
                    ("ByteSize", ctypes.c_ubyte), ("Parity", ctypes.c_ubyte),
                    ("StopBits", ctypes.c_ubyte), ("XonChar", ctypes.c_char),
                    ("XoffChar", ctypes.c_char), ("ErrorChar", ctypes.c_char),
                    ("EofChar", ctypes.c_char), ("EvtChar", ctypes.c_char),
                    ("wReserved1", wt.WORD)]

    class _COMMTIMEOUTS(ctypes.Structure):
        _fields_ = [("ReadIntervalTimeout", wt.DWORD),
                    ("ReadTotalTimeoutMultiplier", wt.DWORD),
                    ("ReadTotalTimeoutConstant", wt.DWORD),
                    ("WriteTotalTimeoutMultiplier", wt.DWORD),
                    ("WriteTotalTimeoutConstant", wt.DWORD)]

    def _open_com(path: str, baud: int):
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        h = k32.CreateFileW("\\\\.\\" + path, _GENERIC_READ | _GENERIC_WRITE,
                            0, None, _OPEN_EXISTING, 0, None)
        if h in (None, ctypes.c_void_p(-1).value, 0xFFFFFFFFFFFFFFFF):
            raise OSError(ctypes.get_last_error(), "cannot open %s" % path)
        dcb = _DCB()
        if not k32.BuildCommDCBW(("baud=%d parity=N data=8 stop=1" % baud).encode(),
                                 ctypes.byref(dcb)):
            raise OSError("cannot build DCB for %s" % path)
        if not k32.SetCommState(h, ctypes.byref(dcb)):
            raise OSError(ctypes.get_last_error(), "SetCommState %s" % path)
        tmo = _COMMTIMEOUTS(_MAXDWORD, _MAXDWORD, 0, 0, 2000)
        k32.SetCommTimeouts(h, ctypes.byref(tmo))
        return h, k32

    def _write(k32, h, data: bytes) -> None:
        n = wt.DWORD(0)
        if not k32.WriteFile(h, data, len(data), ctypes.byref(n), None):
            raise OSError(ctypes.get_last_error(), "WriteFile failed")

    def _read(k32, h, size: int = 4096) -> bytes:
        buf = ctypes.create_string_buffer(size)
        n = wt.DWORD(0)
        if not k32.ReadFile(h, buf, size, ctypes.byref(n), None):
            return b""
        return buf.raw[:n.value]

    def _purge(k32, h) -> None:
        k32.PurgeComm(h, _PURGE_BOTH)

    def _close(k32, h) -> None:
        k32.CloseHandle(h)

else:  # pragma: no cover - exercised only on a POSIX host
    import termios

    def _open_com(path: str, baud: int):
        fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        attrs = termios.tcgetattr(fd)
        speed = getattr(termios, "B%d" % baud, termios.B115200)
        attrs[0] = attrs[1] = 0                            # no flags
        attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
        attrs[3] = 0
        attrs[4] = attrs[5] = speed
        termios.tcsetattr(fd, termios.TCSANOW, attrs)
        return fd, None

    def _write(k32, fd, data: bytes) -> None:
        os.write(fd, data)

    def _read(k32, fd, size: int = 4096) -> bytes:
        try:
            return os.read(fd, size)
        except BlockingIOError:
            return b""

    def _purge(k32, fd) -> None:
        termios.tcflush(fd, termios.TCIOFLUSH)

    def _close(k32, fd) -> None:
        os.close(fd)


def send(channel: Dict, command: str, *, baud: int = 115200, idle: float = 0.45,
         hard: float = 3.0) -> str:
    """Write one AT command and return everything the modem says back.

    Reads until the line has been quiet for `idle` seconds (AT responses are
    bursty and a fixed sleep either truncates or wastes seconds), with a hard
    ceiling so a silent port cannot hang the caller.
    """
    h, k32 = _open_com(channel["path"], baud)
    try:
        _purge(k32, h)
        _write(k32, h, (command + "\r").encode())
        out = b""
        last = time.time()
        end = time.time() + hard
        while time.time() < end and (time.time() - last) < idle:
            chunk = _read(k32, h)
            if chunk:
                out += chunk
                last = time.time()
            else:
                time.sleep(0.05)
        return out.decode("ascii", "replace").replace("\r\n", "\n").strip()
    finally:
        _close(k32, h)


def identify(channel: Dict) -> Dict:
    """Prove the channel speaks AT and read the model, without changing anything."""
    reply = send(channel, "AT")
    speaks = "OK" in reply
    out = {"path": channel["path"], "mi": channel.get("mi", ""),
           "pid": channel.get("pid", ""), "name": channel.get("name", ""),
           "at": speaks, "reply": reply}
    if speaks:
        for cmd in ("AT+CGMM", "AT+CGMR"):
            out[cmd] = send(channel, cmd)
    return out


def start_shell(host: Optional[str] = None, *, port: Optional[str] = None,
                wait: float = 12.0, source_ip: Optional[str] = None,
                commands=START_COMMANDS, ports=START_PORTS) -> Dict:
    """Ask the firmware's own AT handler to start its shell daemon.

    Tries each AT candidate until one answers, sends the start command, then
    waits for a real TCP port on `host` to open. Returns what actually happened:
    the channel, command, modem reply and the port that came up (0 if none).

    Needs no web login, no injection, no upload and no reboot. A build that has
    no daemon to start leaves nothing changed except the nv flag its own handler
    writes, and this reports that honestly.
    """
    from .shell import first_open

    res: Dict = {"ok": False, "port": 0, "channel": {}, "command": "",
                 "reply": "", "tried": [], "error": ""}
    cands = channels(port)
    if not cands:
        res["error"] = ("no ZTE USB interface on this PC has a COM port; "
                        "install the zte-usbser driver (Drivers view) or pass --port")
        return res
    for ch in cands:
        try:
            hello = send(ch, "AT")
        except Exception as e:  # noqa: BLE001 - a busy/absent port is not fatal
            res["tried"].append({"path": ch["path"], "error": str(e)})
            continue
        if "OK" not in hello:
            res["tried"].append({"path": ch["path"], "reply": hello,
                                 "error": "no AT answer"})
            continue
        for cmd in commands:
            reply = send(ch, cmd)
            got = first_open(host, ports, timeout=2.0, source_ip=source_ip) \
                if host else None
            if not got and host:
                # A live start can take a moment; poll rather than assume.
                deadline = time.time() + wait
                while time.time() < deadline and not got:
                    got = first_open(host, ports, timeout=1.5,
                                     source_ip=source_ip)
                    if not got:
                        time.sleep(1.0)
            res.update({"channel": ch, "command": cmd, "reply": reply})
            res["tried"].append({"path": ch["path"], "command": cmd, "reply": reply,
                                 "port": got or 0})
            if got:
                res.update({"ok": True, "port": got, "error": ""})
                return res
        res["error"] = res.get("error") or (
            "AT answered but no shell port opened: this build's handler has no "
            "daemon to start (the reply above shows what it did)")
    if not res["error"]:
        res["error"] = "no AT channel answered"
    return res
