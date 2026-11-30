"""USB detection path - the second way to find/identify the device.

WiFi/HTTP (the ZltClient) is one path; the modem's USB side is the other. Over
USB the device exposes serial/diagnostic COM ports (this is also where AMT /
engineering mode lives). This module is read-only and best-effort:

  * enumerate serial ports (needs pyserial: pip install pyserial),
  * flag ports that belong to a ZTE modem (USB VID 19D2),
  * optionally send a few harmless identification AT commands (ATI, AT+CGMM,
    AT+CGSN) to a chosen port and return what it says.

It never switches modes or writes config. AMT switching is a separate, guarded
concern (see amt.py / docs/AMT.md); the vendor's own AmtTool is packed and is
neither used nor shipped here.
"""

from __future__ import annotations

from typing import Dict, List, Optional

ZTE_VID = "19D2"   # ZTE Incorporated USB vendor id


def _have_serial():
    try:
        import serial  # noqa: F401
        from serial.tools import list_ports  # noqa: F401
        return True
    except Exception:
        return False


def list_ports() -> List[Dict[str, str]]:
    """List serial ports; mark the ones that look like a ZTE modem."""
    if not _have_serial():
        return [{"error": "pyserial not installed (pip install pyserial)"}]
    from serial.tools import list_ports as lp

    out: List[Dict[str, str]] = []
    for p in lp.comports():
        vid = f"{p.vid:04X}" if p.vid is not None else ""
        pid = f"{p.pid:04X}" if p.pid is not None else ""
        out.append({
            "port": p.device,
            "desc": p.description or "",
            "vid": vid,
            "pid": pid,
            "zte": "yes" if vid == ZTE_VID else "no",
        })
    return out


def zte_ports() -> List[str]:
    """Just the device names of ports that match the ZTE vendor id."""
    return [p["port"] for p in list_ports() if p.get("zte") == "yes"]


def at_identify(port: str, baud: int = 115200, timeout: float = 1.5) -> Dict[str, str]:
    """Send harmless identification AT commands to a port (read-only).

    Returns a dict of command -> reply. Does not change any device state.
    """
    if not _have_serial():
        return {"error": "pyserial not installed"}
    import serial

    cmds = ["ATI", "AT+CGMI", "AT+CGMM", "AT+CGMR", "AT+CGSN"]
    out: Dict[str, str] = {}
    try:
        with serial.Serial(port, baud, timeout=timeout) as s:
            for cmd in cmds:
                s.reset_input_buffer()
                s.write((cmd + "\r\n").encode())
                resp = s.read(256).decode("ascii", "ignore").strip()
                out[cmd] = resp
    except Exception as e:  # noqa: BLE001
        out["error"] = str(e)
    return out


def identify_usb(port: Optional[str] = None) -> Dict:
    """Best-effort USB-side identification for the GUI/CLI.

    Picks the first ZTE port if none is given. Returns ports plus any AT
    identity read. All read-only.
    """
    ports = list_ports()
    result: Dict = {"ports": ports, "zte_ports": [
        p["port"] for p in ports if p.get("zte") == "yes"]}
    target = port or (result["zte_ports"][0] if result["zte_ports"] else None)
    if target:
        result["at"] = at_identify(target)
        result["probed_port"] = target
    return result
