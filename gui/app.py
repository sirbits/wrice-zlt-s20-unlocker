"""Desktop GUI for the ZLT S20 toolkit.

A single frameless pywebview window in the MyExe VPN design language: fixed
386x311, clay theme, custom drag, no native chrome. Column layout: a main
display column plus a control rail (close, minimize, theme, refresh, unlock,
files, console). Shell, TR-069 and the band lock live inside the console.
Wired to the zlts20 library.

Run:  python gui/app.py           (needs: pip install pywebview)
"""

from __future__ import annotations

import json
import os
import re
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _log(msg: str) -> None:
    """Append one line to gui/.cache/app.log, so a silent failure can be seen."""
    try:
        d = Path(__file__).resolve().parent / ".cache"
        d.mkdir(parents=True, exist_ok=True)
        with open(d / "app.log", "a", encoding="utf-8") as f:
            f.write("%s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg))
    except Exception:  # noqa: BLE001
        pass
sys.path.insert(0, str(ROOT / "src"))

import webview  # noqa: E402

from zlts20.client import ZltClient, LoginError, LockoutError  # noqa: E402
from zlts20 import devices  # noqa: E402

WEB = Path(__file__).resolve().parent / "web"
HOST = os.environ.get("ZLT_HOST", "192.168.1.1")

# MyExe VPN geometry (stack column 386, total stack height 311).
WIN_W, WIN_H = 400, 311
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
        # Persistent device session so a login survives between snapshots.
        self._client: "ZltClient | None" = None
        self._pw: "str | None" = None          # working password, once found
        self._encode = True                    # PASSWORD_ENCODE (from config.js)
        self._tried_default = False            # default 'admin' attempted once
        self._locked = False                   # router reports login lockout
        self._lock = threading.Lock()
        self._server = None                    # lazy local management server

    def bind(self, window) -> None:
        self._win = window

    # -- session / auth ----------------------------------------------------

    def _ensure_client(self) -> "ZltClient":
        """Reuse one client (cookie jar) so a successful login persists."""
        if self._client is None:
            self._client = ZltClient(HOST, timeout=6.0)
        return self._client

    def _try_login(self, client: "ZltClient", pw: str) -> str:
        """Attempt one login. Returns 'ok' | 'bad' | 'locked'.

        Lockout-safe: the caller gates how often this runs. A LockoutError
        latches self._locked so nothing tries again this session.
        """
        try:
            client.login(pw, encode=self._encode)
            self._pw = pw
            return "ok"
        except LockoutError:
            self._locked = True
            return "locked"
        except LoginError:
            return "bad"
        except Exception:  # noqa: BLE001 - network error, treat as not-yet
            return "bad"

    # -- window controls ---------------------------------------------------

    # Dragging is handled natively by pywebview's drag region (the .main
    # section carries class "pywebview-drag-region"). The old Win32 caption
    # trick (SendMessage WM_NCLBUTTONDOWN from the API worker thread) entered
    # a modal move loop off the UI thread and froze the window; it is gone.

    def close(self) -> None:
        try:
            if self._server:
                self._server.stop()
        except Exception:
            pass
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
        self._open_mgmt("/shell")

    def tr069(self) -> None:
        self._open_mgmt("/tr069")

    def console(self) -> None:
        """Open the management console: device, band lock, unlock, files, ACS."""
        self._open_mgmt("/")

    def unlock(self) -> None:
        """Open the carrier unlock page - the one-click reason for this tool."""
        self._open_mgmt("/unlock")

    def files(self) -> None:
        """Open the files page: browse, pull to Desktop, push to the router."""
        self._open_mgmt("/fs")

    def _open_mgmt(self, path: str) -> None:
        """Start the local management server (once) and open it in the browser.

        The shell terminal and the ACS console do not fit a 386px window, so
        they live in the user's own browser, served from 127.0.0.1.
        """
        import webbrowser
        try:
            url = self._ensure_server()
            webbrowser.open(url + path)
            self._alert("Opened " + url + path + " in your browser.")
        except Exception as e:  # noqa: BLE001
            self._alert(f"Could not start management server: {e}")

    def _ensure_server(self) -> str:
        if self._server is None:
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            from server import MgmtServer  # noqa: E402
            self._server = MgmtServer(HOST, self._pw)
            self._server.start()
        return self._server.url

    # -- data --------------------------------------------------------------

    def set_password(self, pw: str) -> dict:
        """User-supplied admin password from the login box. One attempt.

        Each call is a deliberate user action, so it spends one of the five
        lockout attempts. Returns {ok, locked, error} for the UI.
        """
        with self._lock:
            if self._locked:
                return {"ok": False, "locked": True, "error": "locked out"}
            if not pw:
                return {"ok": False, "locked": False, "error": "empty"}
            client = self._ensure_client()
            # Make sure the encode flag is known before hashing the password.
            try:
                enc = devices.read_web_config(client).password_encode
                self._encode = True if enc is None else bool(enc)
            except Exception:  # noqa: BLE001
                self._encode = True
            r = self._try_login(client, pw)
            return {
                "ok": r == "ok",
                "locked": r == "locked",
                "error": "" if r == "ok" else (
                    "locked out" if r == "locked" else "wrong password"
                ),
            }

    def reset_lockout(self) -> dict:
        """Clear the router's web-login lockout from the login box.

        Uses the root shell (the counter is nv `psw_fail_num_str`; there is no
        goform), then clears the local latch so a login can be tried again.
        """
        from zlts20 import onbox, shell as shmod
        try:
            sh = shmod.open_shell(HOST, "telnet", username="admin", password="admin")
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)}
        try:
            res = onbox.clear_login_lockout(sh, device_host=HOST)
            if res.get("ok"):
                self._locked = False
                self._tried_default = False
            return res
        finally:
            sh.close()

    def snapshot(self, full: bool = False) -> dict:
        """Device snapshot for the UI. Logs in opportunistically, lockout-safe.

        Login policy: use a known-good password if we have one; otherwise try
        the factory default 'admin' exactly ONCE per app run. We never retry
        defaults, so the five-attempt lockout is reserved for the user's own
        tries through the login box (:meth:`set_password`).
        """
        with self._lock:
            try:
                c = self._ensure_client()
                web = devices.read_web_config(c)
                if web.password_encode is not None:
                    self._encode = bool(web.password_encode)

                if not c.logged_in and not self._locked:
                    if self._pw:
                        self._try_login(c, self._pw)
                    elif not self._tried_default:
                        self._tried_default = True
                        self._try_login(c, "admin")

                info = devices.identify(c, web)
                ti = devices.true_identity(info)
                raw = info.raw
                rsrp = ""
                try:
                    sig = c.get("lte_rsrp")
                    rsrp = str(sig) if sig else ""
                except Exception:
                    pass
                needs_login = not c.logged_in and not self._locked
                snap = {
                    "model": ti.get("model", "ZLT S20"),
                    "device": f"{ti.get('model','?')} / {ti.get('board','?')}",
                    "fw": info.software.firmware or (
                        "login for firmware" if needs_login else "unknown"),
                    "apn": raw.get("wan_apn", "") or "unknown",
                    "rsrp": rsrp or "--",
                    "bars": _signal_bars(rsrp),
                    "reachable": bool(info.hardware.cr_version),
                    "authed": c.logged_in,
                    "needs_login": needs_login,
                    "locked": self._locked,
                    "status": self._status(info, c.logged_in),
                }
                if full:
                    snap["camouflage"] = devices.camouflage_report(info)
                    snap["capabilities"] = devices.resolve_capabilities(info)
                return snap
            except Exception as e:  # noqa: BLE001
                return {"status": f"Error: {e}", "reachable": False}

    def _status(self, info, authed: bool) -> str:
        if not info.hardware.cr_version:
            return "Router unreachable"
        base = "Connected - " + info.signature
        if self._locked:
            return base + " (login locked out)"
        if not authed:
            return base + " (login for full access)"
        return base

    # -- helpers -----------------------------------------------------------

    def _alert(self, msg: str) -> None:
        try:
            self._win.evaluate_js(
                "window.__toast && window.__toast(%s)" % json.dumps(msg)
            )
        except Exception:
            print(msg)


def _css_radius(default: int = 8) -> int:
    """The frame radius the page actually uses (--rad in index.html)."""
    try:
        html = (Path(__file__).resolve().parent / "web" / "index.html").read_text(
            encoding="utf-8")
        m = re.search(r"--rad\s*:\s*(\d+)\s*px", html)
        if m:
            return int(m.group(1))
    except OSError:
        pass
    return default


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
    # We clip the shape ourselves, so DWM must not add its own ~8px rounding
    # on top: on top-level windows DWM paints its material across the whole
    # rectangle, which is why a rounded region looked square while acrylic
    # was on.
    DWMWCP_DONOTROUND = 1
    try:
        dwm = ctypes.WinDLL("dwmapi")
    except Exception:
        dwm = None

    class RECT(ctypes.Structure):
        _fields_ = [("left", ctypes.c_long), ("top", ctypes.c_long),
                    ("right", ctypes.c_long), ("bottom", ctypes.c_long)]

    user32 = ctypes.windll.user32
    gdi32 = ctypes.windll.gdi32
    pref = ctypes.c_int(DWMWCP_DONOTROUND)

    # Acrylic composition. pywebview makes the WebView2 background transparent,
    # but that alone shows nothing: the window still paints its own surface. The
    # DWM accent policy is what puts the blurred desktop BEHIND the window, and
    # with a transparent webview the pane then sits over real glass. Undocumented
    # (WCA_ACCENT_POLICY = 19) but present on Windows 10/11; a failure here just
    # leaves the opaque fallback.
    class ACCENT_POLICY(ctypes.Structure):
        _fields_ = [("AccentState", ctypes.c_int), ("AccentFlags", ctypes.c_int),
                    ("GradientColor", ctypes.c_uint), ("AnimationId", ctypes.c_int)]

    class COMPOSITION_ATTR(ctypes.Structure):
        _fields_ = [("Attribute", ctypes.c_int), ("Data", ctypes.c_void_p),
                    ("SizeOfData", ctypes.c_size_t)]

    class MARGINS(ctypes.Structure):
        _fields_ = [("cLeftWidth", ctypes.c_int), ("cRightWidth", ctypes.c_int),
                    ("cTopHeight", ctypes.c_int), ("cBottomHeight", ctypes.c_int)]

    ACCENT_DISABLED = 0
    accent = ACCENT_POLICY(ACCENT_DISABLED, 0, 0, 0)
    comp = COMPOSITION_ATTR(19, ctypes.cast(ctypes.pointer(accent), ctypes.c_void_p),
                            ctypes.sizeof(accent))

    margins = MARGINS(-1, -1, -1, -1)

    def acrylic(hwnd):
        """Mark the client area as glass, with NO accent material on it.

        Extending the frame into the client area is what lets the transparent
        WebView2 composite against the desktop; without it the window paints
        black. The accent material itself is deliberately not enabled: Windows
        paints it across the whole window rectangle, so it ignores the rounded
        region and the corners come out square. ACCENT_DISABLED keeps the glass
        surface (see-through) while letting the region define the shape.
        """
        if dwm is not None:
            try:
                dwm.DwmExtendFrameIntoClientArea(hwnd, ctypes.byref(margins))
            except Exception:  # noqa: BLE001
                pass
        try:
            fn = user32.SetWindowCompositionAttribute
        except AttributeError:
            return False
        try:
            return bool(fn(hwnd, ctypes.byref(comp)))
        except Exception:  # noqa: BLE001
            return False

    def apply(hwnd):
        # 0) acrylic behind the window (this is the see-through part)
        acrylic(hwnd)
        # 1) DWM corner preference (works on normal windows).
        if dwm is not None:
            try:
                dwm.DwmSetWindowAttribute(
                    hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, ctypes.byref(pref), 4)
            except Exception:
                pass
        # 2) Hard region clip - a normal window needs this; a layered
        # (transparent) window ignores it and gets its shape from the pane's CSS
        # radius instead. Harmless in that case, so it stays for the opaque
        # fallback. Sized from the real window rect so it is DPI-correct.
        try:
            r = RECT()
            user32.GetWindowRect(hwnd, ctypes.byref(r))
            w, h = r.right - r.left, r.bottom - r.top
            if w > 0 and h > 0:
                # The radius comes from index.html's --rad, so the frame and
                # the panes always match. The region is in physical pixels, so
                # scale by the window DPI, not by width.
                dpi = 96
                try:
                    dpi = int(user32.GetDpiForWindow(hwnd)) or 96
                except Exception:  # noqa: BLE001
                    pass
                rad = max(4, round(_css_radius() * dpi / 96.0))
                # The region is binary, so its own edge is always aliased. Keep
                # it OUTSIDE the painted (antialiased) CSS frame edge by 2px so
                # the visible corner comes from the renderer, not from the clip,
                # which is what made the four corners look rough.
                pad = 2
                rgn = gdi32.CreateRoundRectRgn(-pad, -pad, w + pad + 1, h + pad + 1,
                                               (rad + pad) * 2, (rad + pad) * 2)
                user32.SetWindowRgn(hwnd, rgn, True)
                # A region only takes effect on the next frame change; without
                # this the window keeps painting its old square shape.
                user32.SetWindowPos(hwnd, 0, 0, 0, 0, 0,
                                    SWP_FRAMECHANGED | SWP_NOMOVE
                                    | SWP_NOSIZE | SWP_NOZORDER)
        except Exception:
            pass

    SWP_FRAMECHANGED, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER = 0x20, 0x2, 0x1, 0x4
    WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    pid = os.getpid()

    def find_hwnd() -> int:
        """This process's visible top-level window, sized like the app.

        window.native.Handle is the direct route, but it is backend-specific
        and raises on some pywebview builds - and a silent exception there is
        exactly how the window stayed square. Enumerating is dependency-free.
        """
        found = []

        def cb(hwnd, _lparam):
            owner = ctypes.c_ulong()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
            if owner.value == pid and user32.IsWindowVisible(hwnd):
                r = RECT()
                user32.GetWindowRect(hwnd, ctypes.byref(r))
                if ((r.right - r.left) >= WIN_W - 4
                        and (r.bottom - r.top) >= WIN_H - 4):
                    found.append(int(hwnd))
                    return False
            return True

        user32.EnumWindows(WNDENUMPROC(cb), 0)
        return found[0] if found else 0

    def has_region(hwnd) -> bool:
        chk = gdi32.CreateRectRgn(0, 0, 0, 0)
        try:
            return user32.GetWindowRgn(hwnd, chk) != 0
        finally:
            gdi32.DeleteObject(chk)

    deadline = time.time() + 15.0
    hwnd = 0
    while time.time() < deadline:
        if not hwnd:
            try:
                hwnd = int(window.native.Handle)
            except Exception:  # noqa: BLE001
                hwnd = find_hwnd()
        if hwnd:
            apply(hwnd)
            if has_region(hwnd):
                # WebView2 lays out after the first paint and can reset the
                # region, so keep re-applying for a moment.
                for _ in range(6):
                    time.sleep(0.2)
                    apply(hwnd)
                _log("window region set (hwnd %s)" % hwnd)
                return
        time.sleep(0.15)
    _log("window region NOT set (hwnd %s)" % hwnd)


def main() -> int:
    api = Api()
    window = webview.create_window(
        "wrice ZLT S20",
        url=str(WEB / "index.html"),
        width=WIN_W, height=WIN_H,
        # Transparent for real see-through glass: the page keeps its body
        # transparent, so the desktop shows through the pane (and through the
        # 8px margin around it). The window shape is rounded in CSS by the pane
        # itself - a layered window ignores SetWindowRgn, so the CSS radius is
        # what a transparent window has to use. background_color is the opaque
        # fallback for a WebView2 build that cannot do transparency.
        frameless=True, easy_drag=False, on_top=False,
        transparent=True, background_color=CLAY, text_select=False,
        resizable=False,
        min_size=(WIN_W, WIN_H),
        js_api=api,
    )
    api.bind(window)
    webview.start(_round_corners, window)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
