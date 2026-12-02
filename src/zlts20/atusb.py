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

The two bindings are both supported, and which one works is a property of the
interface, not a preference. These vendor interfaces are NOT CDC-ACM: under
usbser a COM port opens but rejects SET_LINE_CODING, so ``SetCommState`` fails
with ERROR_GEN_FAILURE (31) and nothing can be read or written. Under WinUSB
the same interface works, and the app drives it through winusb.dll with ctypes
(no libusb, no bundled DLL): bulk OUT/IN on the node's own endpoints. A COM
channel is still used when a build really is CDC, and reported otherwise.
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


def _pnp_rows() -> List[Dict]:
    """Every ZTE USB node Windows shows, with its name and instance id.

    Read-only query (name + hardware id), used to label each interface the way
    the unit does - "AT Interface", "LOG Interface", "Modem Interface" - so the
    AT channel is picked by what the device calls it, not by guessing.
    """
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
    rows: List[Dict] = []
    for d in data or []:
        iid = d.get("PNPDeviceID") or ""
        mi = re.search(r"MI_([0-9A-Fa-f]{2})", iid)
        pid = re.search(r"PID_([0-9A-Fa-f]{4})", iid)
        rows.append({"name": d.get("Name") or "", "instance": iid,
                     "mi": ("MI_" + mi.group(1).upper()) if mi else "",
                     "pid": pid.group(1).upper() if pid else "",
                     "class": d.get("Class") or ""})
    return rows


def _posix_channels() -> List[Dict]:
    out: List[Dict] = []
    for pat in ("/dev/serial/by-id/*TE*", "/dev/ttyUSB*", "/dev/ttyACM*"):
        for path in sorted(glob.glob(pat)):
            real = os.path.realpath(path)
            out.append({"path": real, "kind": "tty", "name": os.path.basename(real),
                        "instance": "", "mi": "", "pid": "", "class": "Ports"})
    return out


def channels(port: Optional[str] = None) -> List[Dict]:
    """AT candidates on this PC: the caller's port first, then the unit's own.

    Windows: COM ports (a real CDC build) and WinUSB nodes (what these vendor
    interfaces normally are). The AT-named interface is tried first, so a LOG or
    modem interface is never written to before the one the unit labels AT.
    """
    if port:
        kind = "com" if re.fullmatch(r"COM\d+", port, re.I) else "tty"
        return [{"path": port.upper() if kind == "com" else port, "kind": kind,
                 "name": port, "instance": "", "mi": "", "pid": "",
                 "class": "", "explicit": True}]
    if os.name != "nt":
        return _posix_channels()
    rows = _pnp_rows()
    out: List[Dict] = []
    for r in rows:
        m = _COM_RE.search(r["name"])
        if m:
            out.append({"path": m.group(1).upper(), "kind": "com",
                        "name": r["name"], "instance": r["instance"],
                        "mi": r["mi"], "pid": r["pid"], "class": r["class"]})
        names = {r["mi"]: r["name"] for r in rows if r["mi"]}
    for row in _winusb_paths():
        mi = row["mi"]
        out.append({"path": row["path"], "kind": "winusb",
                    "name": names.get(mi, ""), "instance": "", "mi": mi,
                    "pid": _pid_from_path(row["path"]), "class": "USBDevice"})
    out.sort(key=lambda c: 0 if "at" in (c.get("name") or "").lower() else 1)
    return out


def _pid_from_path(path: str) -> str:
    m = re.search(r"pid_([0-9a-f]{4})", path.lower())
    return m.group(1).upper() if m else ""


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

    # DCB flag word: fBinary is bit 0, fDtrControl bits 4-5, fRtsControl 12-13.
    _FLAGS_PLAIN = 0x01                    # binary, no handshake lines driven
    _FLAGS_LINES = 0x01 | 0x10 | 0x1000    # binary + DTR/RTS enabled

    def _dcb(baud: int, flags: int):
        """A DCB built field by field. BuildCommDCB leaves fBinary clear, which
        usbser rejects with ERROR_GEN_FAILURE (31), so the fields are set here."""
        d = _DCB()
        d.DCBlength = ctypes.sizeof(_DCB)
        d.BaudRate = baud
        d.flags = flags
        d.ByteSize = 8
        d.Parity = 0          # NOPARITY
        d.StopBits = 0        # ONESTOPBIT
        d.XonChar, d.XoffChar = b"\x11", b"\x13"
        d.ErrorChar, d.EofChar, d.EvtChar = b"\x00", b"\x00", b"\x00"
        d.XonLim = d.XoffLim = 2048
        return d

    def _open_com(path: str, baud: int):
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        h = k32.CreateFileW("\\\\.\\" + path, _GENERIC_READ | _GENERIC_WRITE,
                            0, None, _OPEN_EXISTING, 0, None)
        if h in (None, ctypes.c_void_p(-1).value, 0xFFFFFFFFFFFFFFFF):
            raise OSError(ctypes.get_last_error(), "cannot open %s" % path)
        err = 0
        for flags in (_FLAGS_LINES, _FLAGS_PLAIN):
            dcb = _dcb(baud, flags)
            if k32.SetCommState(h, ctypes.byref(dcb)):
                err = 0
                break
            err = ctypes.get_last_error()
        if err:
            _close(k32, h)
            raise OSError(err, "SetCommState %s" % path)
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
    if channel.get("kind") == "winusb":
        return _send_winusb(channel, command, idle=idle, hard=hard)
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


def own_link_source() -> str:
    """This PC's address on the unit's own USB link (its RNDIS adapter).

    A unit reached over USB can share 192.168.1.1 with a box on Wi-Fi, so a
    plain probe follows the default route and can confirm the WRONG box's port.
    The composite's RNDIS adapter is the link that reaches the unit the AT
    channel belongs to, so its IPv4 address is used to pin the probe.
    """
    if os.name != "nt":
        return ""
    # The adapter's Description is what says RNDIS; Get-NetIPAddress only knows
    # the alias, so join the two by interface index.
    ps = ("Get-NetAdapter -ErrorAction SilentlyContinue | "
          "Where-Object { $_.InterfaceDescription -like '*NDIS*' } | "
          "ForEach-Object { (Get-NetIPAddress -InterfaceIndex $_.ifIndex "
          "-AddressFamily IPv4 -ErrorAction SilentlyContinue).IPAddress }")
    try:
        p = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                           capture_output=True, text=True, timeout=25)
        for line in (p.stdout or "").splitlines():
            ip = line.strip()
            if ip and not ip.startswith("127."):
                return ip
    except Exception:  # noqa: BLE001
        return ""
    return ""


def identify(channel: Dict) -> Dict:
    """Prove the channel speaks AT and read the model, without changing anything.

    One dead channel never stops the sweep: a port a driver opened but nobody
    answers on is recorded as such, which is the honest state of a LOG or data
    interface on this composite.
    """
    out = {"path": channel["path"], "mi": channel.get("mi", ""),
           "pid": channel.get("pid", ""), "name": channel.get("name", ""),
           "at": False, "reply": ""}
    try:
        out["reply"] = send(channel, "AT")
    except Exception as e:  # noqa: BLE001 - report the port, keep sweeping
        out["error"] = str(e)
        return out
    out["at"] = "OK" in out["reply"]
    if out["at"]:
        for cmd in ("AT+CGMM", "AT+CGMR"):
            try:
                out[cmd] = send(channel, cmd)
            except Exception as e:  # noqa: BLE001
                out[cmd] = "error: %s" % e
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
                 "reply": "", "tried": [], "source": source_ip or "",
                 "error": ""}
    if not source_ip:
        # Only pin when the channel is the unit's own USB node; a COM channel
        # may belong to a box reached another way.
        probe_src = own_link_source()
    cands = channels(port)
    # An interface the unit names AT is the one to talk to. Only when no name
    # says so do we probe the rest, so an ADB or LOG pipe is not written to
    # while a real AT interface is right there.
    named_at = [c for c in cands if "at" in (c.get("name") or "").lower()]
    if named_at:
        cands = named_at
    if not cands:
        res["error"] = ("no AT-capable ZTE USB interface found on this PC; "
                        "install the zte-winusb driver (Drivers view) or pass --port")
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
        use_src = source_ip or (probe_src if ch.get("kind") == "winusb" else "")
        res["source"] = use_src
        if ch.get("kind") == "winusb" and not use_src:
            # Without the unit's own link the probe follows the default route,
            # which on a bench with a second box on 192.168.1.1 confirms the
            # wrong unit. Say so rather than pretend the port is this one's.
            res["note"] = ("no RNDIS adapter address, so the port was probed on "
                           "the default route - pass --source to pin the unit's "
                           "own link")
        for cmd in commands:
            reply = send(ch, cmd)
            got = first_open(host, ports, timeout=2.0, source_ip=use_src or None) \
                if host else None
            if not got and host:
                # A live start can take a moment; poll rather than assume.
                deadline = time.time() + wait
                while time.time() < deadline and not got:
                    got = first_open(host, ports, timeout=1.5,
                                     source_ip=use_src or None)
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


# -- WinUSB transport (winusb.dll via ctypes; no libusb, no bundled DLL) ----

if os.name == "nt":
    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _setupapi = ctypes.WinDLL("setupapi", use_last_error=True)
    _winusb_dll = ctypes.WinDLL("winusb", use_last_error=True)

    class _GUID(ctypes.Structure):
        _fields_ = [("Data1", ctypes.c_ulong), ("Data2", ctypes.c_ushort),
                    ("Data3", ctypes.c_ushort), ("Data4", ctypes.c_ubyte * 8)]

    class _SP_IFACE_DATA(ctypes.Structure):
        _fields_ = [("cbSize", ctypes.c_ulong), ("InterfaceClassGuid", _GUID),
                    ("Flags", ctypes.c_ulong), ("Reserved", ctypes.c_void_p)]

    class _USB_IFACE_DESC(ctypes.Structure):
        _fields_ = [("bLength", ctypes.c_ubyte), ("bDescriptorType", ctypes.c_ubyte),
                    ("bInterfaceNumber", ctypes.c_ubyte),
                    ("bAlternateSetting", ctypes.c_ubyte),
                    ("bNumEndpoints", ctypes.c_ubyte),
                    ("bInterfaceClass", ctypes.c_ubyte),
                    ("bInterfaceSubClass", ctypes.c_ubyte),
                    ("bInterfaceProtocol", ctypes.c_ubyte),
                    ("iInterface", ctypes.c_ubyte)]

    class _WINUSB_PIPE_INFO(ctypes.Structure):
        _fields_ = [("PipeType", ctypes.c_int), ("PipeId", ctypes.c_ubyte),
                    ("MaximumPacketSize", ctypes.c_ushort),
                    ("Interval", ctypes.c_ubyte)]

    _k32.CreateFileW.restype = ctypes.c_void_p
    _k32.CreateFileW.argtypes = [ctypes.c_wchar_p, wt.DWORD, wt.DWORD,
                                 ctypes.c_void_p, wt.DWORD, wt.DWORD,
                                 ctypes.c_void_p]
    _k32.CloseHandle.argtypes = [ctypes.c_void_p]
    _setupapi.SetupDiGetClassDevsW.restype = ctypes.c_void_p
    _setupapi.SetupDiGetClassDevsW.argtypes = [
        ctypes.POINTER(_GUID), ctypes.c_wchar_p, ctypes.POINTER(_GUID), wt.DWORD]
    _setupapi.SetupDiEnumDeviceInterfaces.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(_GUID), wt.DWORD,
        ctypes.POINTER(_SP_IFACE_DATA)]
    _setupapi.SetupDiGetDeviceInterfaceDetailW.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, wt.DWORD,
        ctypes.POINTER(wt.DWORD), ctypes.c_void_p]
    _setupapi.SetupDiDestroyDeviceInfoList.argtypes = [ctypes.c_void_p]
    _winusb_dll.WinUsb_Initialize.argtypes = [ctypes.c_void_p,
                                              ctypes.POINTER(ctypes.c_void_p)]
    _winusb_dll.WinUsb_QueryInterfaceSettings.argtypes = [
        ctypes.c_void_p, ctypes.c_ubyte, ctypes.c_void_p]
    _winusb_dll.WinUsb_QueryPipe.argtypes = [ctypes.c_void_p, ctypes.c_ubyte,
                                             ctypes.c_ubyte, ctypes.c_void_p]
    _winusb_dll.WinUsb_WritePipe.argtypes = [
        ctypes.c_void_p, ctypes.c_ubyte, ctypes.c_void_p, wt.ULONG,
        ctypes.POINTER(wt.ULONG), ctypes.c_void_p]
    _winusb_dll.WinUsb_ReadPipe.argtypes = _winusb_dll.WinUsb_WritePipe.argtypes
    _winusb_dll.WinUsb_SetPipePolicy.argtypes = [ctypes.c_void_p, ctypes.c_ubyte,
                                                 wt.ULONG, wt.ULONG,
                                                 ctypes.c_void_p]
    _winusb_dll.WinUsb_Free.argtypes = [ctypes.c_void_p]

    def _iface_guid(parent, inst: str) -> str:
        """The device interface GUID a WinUSB node registered, or ""."""
        import winreg

        try:
            with winreg.OpenKey(parent, inst + r"\Device Parameters") as dp:
                for key in ("DeviceInterfaceGUIDs", "DeviceInterfaceGUID"):
                    try:
                        val = winreg.QueryValueEx(dp, key)[0]
                    except OSError:
                        continue
                    text = val[0] if isinstance(val, (list, tuple)) else val
                    m = re.search(r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
                                  r"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})", str(text))
                    if m:
                        return m.group(1).lower()
        except OSError:
            pass
        return ""

    _FILE_FLAG_OVERLAPPED = 0x40000000
    _USBD_PIPE_BULK = 2
    _PIPE_TRANSFER_TIMEOUT = 0x03
    _DIGCF_PRESENT, _DIGCF_DEVICEINTERFACE = 0x02, 0x10
    _GUID_USB_DEVICE = _GUID(
        0xA5DCBF10, 0x6530, 0x11D2,
        (ctypes.c_ubyte * 8)(0x90, 0x1F, 0x00, 0xC0, 0x4F, 0xB9, 0x51, 0xED))

    def _winusb_paths() -> List[Dict]:
        """WinUSB device-interface paths for this PC's ZTE interfaces.

        Each WinUSB node registers its own device interface GUID, so the USB
        hub's class GUID does not reach them. The GUIDs are read per device from
        the enum key (as the INF registered them, whichever INF bound the node),
        and the path is built the way Windows does: hardware id # instance #
        {guid}. A path for a node that is no longer present simply fails to open
        and is skipped.
        """
        import winreg

        out: List[Dict] = []
        try:
            root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                  r"SYSTEM\CurrentControlSet\Enum\USB")
        except OSError:
            return out
        with root:
            i = 0
            while True:
                try:
                    name = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                low = name.lower()
                if not low.startswith("vid_" + ZTE_VID.lower() + "&pid_"):
                    continue
                m = re.search(r"&mi_([0-9a-f]{2})", low)
                if not m:
                    continue
                mi = "MI_" + m.group(1).upper()
                if mi == "MI_00":  # the RNDIS data path is never an AT channel
                    continue
                try:
                    sub = winreg.OpenKey(root, name)
                except OSError:
                    continue
                with sub:
                    j = 0
                    while True:
                        try:
                            inst = winreg.EnumKey(sub, j)
                        except OSError:
                            break
                        j += 1
                        guid = _iface_guid(sub, inst)
                        if guid:
                            out.append({"mi": mi,
                                        "path": "\\\\?\\usb#%s#%s#{%s}"
                                                % (low, inst.lower(), guid)})
        return out

    def _send_winusb(channel: Dict, command: str, *, idle: float = 0.45,
                     hard: float = 3.0) -> str:
        """One AT command over a WinUSB node: bulk OUT the line, read bulk IN.

        The AT interface is a raw vendor pipe, so the line ends with CR exactly
        as the cable capture had it, and replies arrive in bursts - hence the
        idle window rather than a single read.
        """
        # WinUSB refuses a synchronous handle (WinUsb_Initialize returns
        # ERROR_INVALID_HANDLE); FILE_FLAG_OVERLAPPED is required, and the
        # transfers below still block because they pass a NULL OVERLAPPED.
        h = _k32.CreateFileW(channel["path"], 0x80000000 | 0x40000000, 3,
                             None, 3, _FILE_FLAG_OVERLAPPED, None)
        if not h or h == ctypes.c_void_p(-1).value:
            raise OSError(ctypes.get_last_error(),
                          "cannot open %s" % (channel.get("mi") or channel["path"]))
        wu = ctypes.c_void_p()
        try:
            if not _winusb_dll.WinUsb_Initialize(ctypes.c_void_p(h),
                                                 ctypes.byref(wu)):
                raise OSError(ctypes.get_last_error(),
                              "WinUsb_Initialize: %s is not a WinUSB node"
                              % (channel.get("mi") or "device"))
            desc = _USB_IFACE_DESC()
            if not _winusb_dll.WinUsb_QueryInterfaceSettings(
                    wu, 0, ctypes.byref(desc)):
                raise OSError(ctypes.get_last_error(), "QueryInterfaceSettings")
            in_id = out_id = 0
            for k in range(desc.bNumEndpoints):
                pi = _WINUSB_PIPE_INFO()
                if not _winusb_dll.WinUsb_QueryPipe(wu, 0, k, ctypes.byref(pi)):
                    continue
                if pi.PipeType != _USBD_PIPE_BULK:
                    continue
                if pi.PipeId & 0x80:
                    in_id = pi.PipeId
                else:
                    out_id = pi.PipeId
            if not (in_id and out_id):
                raise OSError(0, "no bulk in/out pair on %s"
                              % (channel.get("mi") or "interface"))
            tmo = wt.ULONG(300)
            _winusb_dll.WinUsb_SetPipePolicy(wu, in_id, _PIPE_TRANSFER_TIMEOUT,
                                             ctypes.sizeof(tmo), ctypes.byref(tmo))
            data = (command + "\r").encode()
            wrote = wt.ULONG(0)
            if not _winusb_dll.WinUsb_WritePipe(wu, out_id, data, len(data),
                                                ctypes.byref(wrote), None):
                raise OSError(ctypes.get_last_error(), "WinUsb_WritePipe")
            buf = ctypes.create_string_buffer(4096)
            out = b""
            last = time.time()
            end = time.time() + hard
            while time.time() < end and (time.time() - last) < idle:
                n = wt.ULONG(0)
                if _winusb_dll.WinUsb_ReadPipe(wu, in_id, buf, 4096,
                                               ctypes.byref(n), None) and n.value:
                    out += buf.raw[:n.value]
                    last = time.time()
                else:
                    time.sleep(0.05)
            return out.decode("ascii", "replace").replace("\r\n", "\n").strip()
        finally:
            if wu:
                _winusb_dll.WinUsb_Free(wu)
            _k32.CloseHandle(ctypes.c_void_p(h))

else:  # pragma: no cover - WinUSB is Windows-only
    def _winusb_paths() -> Dict[str, str]:
        return {}

    def _send_winusb(channel: Dict, command: str, **kw) -> str:
        raise OSError("WinUSB AT channels are Windows-only")
