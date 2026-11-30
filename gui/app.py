"""Desktop GUI for the ZLT S20 toolkit - one frameless window.

MyExe VPN style: a single fixed-size, frameless, clay-themed window. Left column
is the device display; a slim right rail holds the 38px icon buttons. Dragging
the panel moves the window (native pywebview drag region). No scrollbars; content
fits the fixed size. Wired read-only to the zlts20 library.

Run:  python gui/app.py           (needs: pip install pywebview)
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import webview  # noqa: E402

from zlts20.client import ZltClient, LockoutError  # noqa: E402
from zlts20 import devices  # noqa: E402

WEB = Path(__file__).resolve().parent / "web"
HOST = os.environ.get("ZLT_HOST", "192.168.1.1")

# One window at MyExe VPN's footprint: 386 wide x 311 tall (STACK_W 386, stack
# height 235+6+34+2+34). Columns: main(346) + GAP(2) + rail(38). The rail is a
# slim icon bar of 38px buttons. A single window needs no cross-window dock loop
# and no SetWindowPos min-width override.
MAIN_W, RAIL_W, GAP, H = 346, 38, 2, 311
WIN_W = MAIN_W + GAP + RAIL_W
CLAY = "#fdfaf7"


def _signal_bars(rsrp: str) -> int:
    try:
        v = int(float(rsrp))
    except (TypeError, ValueError):
        return 0
    return max(0, min(5, round((v + 120) / 8)))


class Api:
    """Bridge exposed to the window as window.pywebview.api."""

    def __init__(self) -> None:
        self.win = None
        self.pw = None            # the password known to work this session
        self._tried_default = False
        self.locked = False

    def bind(self, win) -> None:
        self.win = win

    def set_password(self, pw: str) -> dict:
        """User-entered password (when the default is not it). One attempt."""
        self.pw = (pw or "").strip() or None
        self._tried_default = True   # stop retrying defaults
        return self.snapshot()

    # -- window controls ---------------------------------------------------

    def close(self) -> None:
        try:
            self.win.destroy()
        except Exception:
            pass
        os._exit(0)

    def minimize(self) -> None:
        try:
            self.win.minimize()
        except Exception:
            pass

    def set_theme(self, name: str) -> None:
        try:
            self.win.evaluate_js(
                "document.documentElement.dataset.theme=%s;"
                "window.setTheme&&window.setTheme(%s)"
                % (json.dumps(name), json.dumps(name))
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
            self.win.evaluate_js(
                "window.__toast?window.__toast(%s):alert(%s)"
                % (json.dumps(msg), json.dumps(msg))
            )
        except Exception:
            print(msg)


def main() -> int:
    import ctypes
    try:
        sw = ctypes.windll.user32.GetSystemMetrics(0)
        sh = ctypes.windll.user32.GetSystemMetrics(1)
    except Exception:
        sw, sh = 1366, 768
    x = max(0, (sw - WIN_W) // 2)
    y = max(0, (sh - H) // 3)

    api = Api()
    win = webview.create_window(
        "wrice ZLT S20", url=str(WEB / "main.html"),
        width=WIN_W, height=H, x=x, y=y,
        frameless=True, easy_drag=False, on_top=True,
        background_color=CLAY, text_select=False,
        min_size=(WIN_W, H), js_api=api,
    )
    api.bind(win)
    webview.start()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
