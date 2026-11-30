"""Desktop GUI for the ZLT S20 toolkit.

A single frameless pywebview window in the MyExe VPN design language: fixed
386x311, clay theme, custom drag, no native chrome. Column layout: a main
display column plus a control rail (close, minimize, theme, export data, shell,
disclaimer). Wired read-only to the zlts20 library.

Run:  python gui/app.py           (needs: pip install pywebview)
"""

from __future__ import annotations

import json
import os
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import webview  # noqa: E402

from zlts20.client import ZltClient  # noqa: E402
from zlts20 import devices  # noqa: E402

WEB = Path(__file__).resolve().parent / "web"
HOST = os.environ.get("ZLT_HOST", "192.168.1.1")

# MyExe VPN geometry (stack column 386, total stack height 311).
WIN_W, WIN_H = 386, 311
CLAY = "#fdfaf7"


def _signal_bars(rsrp: str) -> int:
    try:
        v = int(float(rsrp))
    except (TypeError, ValueError):
        return 0
    # -80 and up = full, -120 and below = empty.
    return max(0, min(5, round((v + 120) / 8)))


class Api:
    """Bridge exposed to the web UI as window.pywebview.api."""

    def __init__(self) -> None:
        self._win = None

    def bind(self, window) -> None:
        self._win = window

    # -- window controls ---------------------------------------------------

    # Dragging is handled natively by pywebview's drag region (the .main
    # section carries class "pywebview-drag-region"). The old Win32 caption
    # trick (SendMessage WM_NCLBUTTONDOWN from the API worker thread) entered
    # a modal move loop off the UI thread and froze the window; it is gone.

    def close(self) -> None:
        try:
            self._win.destroy()
        except Exception:
            os._exit(0)

    def minimize(self) -> None:
        try:
            self._win.minimize()
        except Exception:
            pass

    def set_theme(self, name: str) -> None:
        # The page owns the theme; nothing to persist yet.
        _ = name

    def disclaimer(self) -> None:
        self._alert(
            "wrice ZLT S20 - device-ownership tooling for hardware you own. "
            "It manages your router's config; it does NOT raise your speed "
            "(that cap is set by the carrier core network, not the router)."
        )

    def export_data(self) -> None:
        """Write the current device snapshot to a JSON file on the Desktop."""
        try:
            data = self.snapshot(full=True)
            out = Path.home() / "Desktop" / "zlts20-snapshot.json"
            out.write_text(json.dumps(data, indent=2), encoding="utf-8")
            self._alert(f"Exported to {out}")
        except Exception as e:  # noqa: BLE001
            self._alert(f"Export failed: {e}")

    def open_shell(self) -> None:
        self._alert(
            "Shell access (busybox/telnet injection) is opt-in and not enabled "
            "in this build. It will be added behind an explicit guard."
        )

    def tr069(self) -> None:
        self._alert(
            "TR-069 / ACS management is not enabled in this build. It will read "
            "the device's CWMP/ACS config and let you point it at your own ACS."
        )

    # -- data --------------------------------------------------------------

    def snapshot(self, full: bool = False) -> dict:
        """Read-only device snapshot for the UI (anonymous, fast)."""
        try:
            c = ZltClient(HOST, timeout=6.0)
            info = devices.identify(c)
            ti = devices.true_identity(info)
            raw = info.raw
            rsrp = ""
            try:
                sig = c.get("lte_rsrp")
                rsrp = str(sig) if sig else ""
            except Exception:
                pass
            snap = {
                "model": ti.get("model", "ZLT S20"),
                "device": f"{ti.get('model','?')} / {ti.get('board','?')}",
                "fw": info.software.firmware or "login for firmware",
                "apn": raw.get("wan_apn", "") or "unknown",
                "rsrp": rsrp or "--",
                "bars": _signal_bars(rsrp),
                "reachable": bool(info.hardware.cr_version),
                "status": ("Connected - " + info.signature)
                if info.hardware.cr_version else "Router unreachable",
            }
            if full:
                snap["camouflage"] = devices.camouflage_report(info)
                snap["capabilities"] = devices.resolve_capabilities(info)
            return snap
        except Exception as e:  # noqa: BLE001
            return {"status": f"Error: {e}", "reachable": False}

    # -- helpers -----------------------------------------------------------

    def _alert(self, msg: str) -> None:
        try:
            self._win.evaluate_js(
                "window.__toast && window.__toast(%s)" % json.dumps(msg)
            )
        except Exception:
            print(msg)


def _round_corners(window) -> None:
    """Round the frameless window's own corners to match the inner panel.

    Uses DWM's window corner preference (Win11), the same attribute MyExe VPN
    uses to square its corners - here set to ROUND. Reading the Form HWND is
    thread-safe; this never touches WebView2 COM, so it is safe off-thread.
    """
    if sys.platform != "win32":
        return
    import ctypes
    import time

    DWMWA_WINDOW_CORNER_PREFERENCE = 33
    DWMWCP_ROUND = 2
    try:
        dwm = ctypes.WinDLL("dwmapi")
    except Exception:
        return
    pref = ctypes.c_int(DWMWCP_ROUND)
    for _ in range(60):
        try:
            hwnd = int(window.native.Handle)
        except Exception:
            hwnd = 0
        if hwnd:
            try:
                dwm.DwmSetWindowAttribute(
                    hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, ctypes.byref(pref), 4)
            except Exception:
                pass
            return
        time.sleep(0.1)


def main() -> int:
    api = Api()
    window = webview.create_window(
        "wrice ZLT S20",
        url=str(WEB / "index.html"),
        width=WIN_W, height=WIN_H,
        frameless=True, easy_drag=False, on_top=False,
        background_color=CLAY, text_select=False,
        min_size=(WIN_W, WIN_H),
        js_api=api,
    )
    api.bind(window)
    webview.start(_round_corners, window)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
