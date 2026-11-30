"""Desktop GUI for the ZLT S20 toolkit - two detached, linked windows.

In the MyExe VPN style: separate frameless windows that move together. The main
display window leads; the control rail docks to its right and follows it live.
Dragging the main window (anywhere on its panel) moves both. Fixed geometry,
clay theme. Wired read-only to the zlts20 library.

Run:  python gui/app.py           (needs: pip install pywebview)
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import webview  # noqa: E402

from zlts20.client import ZltClient, LockoutError  # noqa: E402
from zlts20 import devices  # noqa: E402

WEB = Path(__file__).resolve().parent / "web"
HOST = os.environ.get("ZLT_HOST", "192.168.1.1")

# Whole-app footprint = MyExe VPN's: 386 wide x 311 tall (gap included).
#   width  386 = main(346) + GAP(2) + rail(38)
#   height 311 = MyExe VPN's total stack height (W0_H 235 + 6 + 34 + 2 + 34)
# Rail buttons are a fixed 38px (VPN BTN size), spaced down the 311 column -
# not stretched to fill it.
MAIN_W, RAIL_W, GAP, H = 346, 38, 2, 311
CLAY = "#fdfaf7"


def _signal_bars(rsrp: str) -> int:
    try:
        v = int(float(rsrp))
    except (TypeError, ValueError):
        return 0
    return max(0, min(5, round((v + 120) / 8)))


# -- Win32 helpers for the live dock loop ---------------------------------

def _hwnd(window) -> int:
    try:
        return int(window.native.Handle)
    except Exception:
        return 0


def _get_rect(hwnd: int):
    import ctypes
    from ctypes import wintypes

    r = wintypes.RECT()
    if ctypes.windll.user32.GetWindowRect(hwnd, ctypes.byref(r)):
        return r.left, r.top, r.right, r.bottom
    return None


def _is_iconic(hwnd: int) -> bool:
    import ctypes
    return bool(ctypes.windll.user32.IsIconic(hwnd))


class Api:
    """Bridge exposed to both windows as window.pywebview.api."""

    def __init__(self) -> None:
        self.main = None
        self.rail = None
        self.pw = None            # the password known to work this session
        self._tried_default = False
        self.locked = False

    def bind(self, main, rail) -> None:
        self.main, self.rail = main, rail

    def set_password(self, pw: str) -> dict:
        """User-entered password (when the default is not it). One attempt."""
        self.pw = (pw or "").strip() or None
        self._tried_default = True   # stop retrying defaults
        return self.snapshot()

    # -- window controls ---------------------------------------------------

    def close(self) -> None:
        for w in (self.rail, self.main):
            try:
                w.destroy()
            except Exception:
                pass
        os._exit(0)

    def minimize(self) -> None:
        for w in (self.main, self.rail):
            try:
                w.minimize()
            except Exception:
                pass

    def set_theme(self, name: str) -> None:
        js = "window.setTheme && window.setTheme(%s)" % json.dumps(name)
        for w in (self.main, self.rail):
            try:
                w.evaluate_js(
                    "document.documentElement.dataset.theme=%s;%s"
                    % (json.dumps(name), js)
                )
            except Exception:
                pass

    def disclaimer(self) -> None:
        self._alert(
            "wrice ZLT S20 - device-ownership tooling for hardware you own. It "
            "manages your router's config; it does NOT raise your speed (that "
            "cap is set by the carrier core network, not the router)."
        )

    def export_data(self) -> None:
        try:
            data = self.snapshot(full=True)
            out = Path.home() / "Desktop" / "zlts20-snapshot.json"
            out.write_text(json.dumps(data, indent=2), encoding="utf-8")
            self._alert(f"Exported to {out}")
        except Exception as e:  # noqa: BLE001
            self._alert(f"Export failed: {e}")

    def open_shell(self) -> None:
        self._alert(
            "Shell access (busybox/telnet) is opt-in and not enabled in this "
            "build. It will be added behind an explicit guard."
        )

    # -- data --------------------------------------------------------------

    def snapshot(self, full: bool = False) -> dict:
        try:
            c = ZltClient(HOST, timeout=6.0)
            web = devices.read_web_config(c)
            info = devices.identify(c, web=web)
            ti = devices.true_identity(info)

            # Login scheme comes from the device (config.js). Candidates, in
            # order, lockout-safe (one attempt each, stop on success/lockout):
            #   a known-good password this session, else the default ONCE.
            # If none work, the UI shows a login box and the user supplies it;
            # the API cannot always reveal the real password.
            encode = True if web.password_encode is None else web.password_encode
            if self.pw:
                candidates = [self.pw]
            elif not self._tried_default:
                candidates = [os.environ.get("ZLT_PASSWORD"), "admin"]
                self._tried_default = True
            else:
                candidates = []

            authed = False
            self.locked = False
            for pw in [p for p in candidates if p]:
                try:
                    c.login(pw, encode=encode)
                    authed = True
                    self.pw = pw      # remember what worked
                    break
                except LockoutError:
                    self.locked = True
                    break
                except Exception:
                    continue

            rsrp, apn, fw = "", "", info.software.firmware
            if authed:
                try:
                    rsrp = str(c.get("lte_rsrp") or "")
                    apn = str(c.get("wan_apn") or "")
                    fw = str(c.get("wa_inner_version") or "") or fw
                except Exception:
                    pass

            reach = bool(info.hardware.cr_version)
            if not reach:
                state = "Router unreachable"
            elif authed:
                state = "Connected - " + info.signature
            elif self.locked:
                state = "Locked out - wait or power-cycle the router"
            else:
                state = "Login required - enter the admin password"
            snap = {
                "model": ti.get("model", "ZLT S20"),
                "device": f"{ti.get('model','?')} / {ti.get('board','?')}",
                "fw": fw or ("enter password" if reach else "--"),
                "apn": apn or info.raw.get("wan_apn", "") or ("enter password" if reach else "--"),
                "rsrp": rsrp or "--",
                "bars": _signal_bars(rsrp),
                "reachable": reach,
                "authed": authed,
                "needs_login": bool(reach and not authed and not self.locked),
                "locked": self.locked,
                "status": state,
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
            self.main.evaluate_js(
                "window.__toast?window.__toast(%s):alert(%s)"
                % (json.dumps(msg), json.dumps(msg))
            )
        except Exception:
            print(msg)


def _dock_loop(api: Api) -> None:
    """Keep the rail glued to the main window's right edge, live.

    Uses Win32 SetWindowPos (thread-safe from any thread) rather than
    pywebview's move(), which must run on the UI thread and freezes the
    window when called from here.
    """
    import ctypes

    SWP = 0x1 | 0x4 | 0x10  # NOSIZE | NOZORDER | NOACTIVATE
    time.sleep(0.6)  # let both windows get their native handles
    hm, hr = _hwnd(api.main), _hwnd(api.rail)
    if not hm or not hr:
        return
    last = None
    while True:
        try:
            if not _is_iconic(hm):
                rect = _get_rect(hm)
                if rect:
                    left, top, right, _ = rect
                    want = (right + GAP, top)
                    if want != last:
                        ctypes.windll.user32.SetWindowPos(
                            hr, 0, want[0], want[1], 0, 0, SWP)
                        last = want
        except Exception:
            pass
        time.sleep(0.05)


def _start(api: Api) -> None:
    threading.Thread(target=_dock_loop, args=(api,), daemon=True).start()


def main() -> int:
    import ctypes
    try:
        sw = ctypes.windll.user32.GetSystemMetrics(0)
        sh = ctypes.windll.user32.GetSystemMetrics(1)
    except Exception:
        sw, sh = 1366, 768
    total_w = MAIN_W + GAP + RAIL_W
    x = max(0, (sw - total_w) // 2)
    y = max(0, (sh - H) // 3)

    api = Api()
    main_w = webview.create_window(
        "wrice ZLT S20", url=str(WEB / "main.html"),
        width=MAIN_W, height=H, x=x, y=y,
        frameless=True, easy_drag=False, on_top=True,
        background_color=CLAY, text_select=False,
        min_size=(MAIN_W, H), js_api=api,
    )
    rail_w = webview.create_window(
        "", url=str(WEB / "rail.html"),
        width=RAIL_W, height=H, x=x + MAIN_W + GAP, y=y,
        frameless=True, easy_drag=False, on_top=True,
        background_color=CLAY, text_select=False,
        min_size=(RAIL_W, H), js_api=api,
    )
    api.bind(main_w, rail_w)
    webview.start(_start, api)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
