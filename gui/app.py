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
# The tint of the window glass behind the page's gutters, per theme, as
# (red, green, blue, opacity without blur, opacity with blur). Opacity 0 is
# fully clear, 1 is solid. Light mode is a solid white gutter, dark mode a
# black gutter at 0.2 opacity (mostly see-through). The page adds a very faint sheen on top (index.html,
# body).
GLASS_TINT = {"light": (255, 255, 255, 0.95, 0.95),
              "dark": (0, 0, 0, 0.3, 0.3)}
# The 1px outline Windows draws around the window, per theme, as (red, green,
# blue). Same 1px in both modes (DWM border); only the colour differs. Light
# mode is a deep bronze (#7d5a26): the same warm-brass family but dark enough
# to stand out clearly as a frame against the now-solid white gutter. Dark
# mode is a quiet dark slate (#2a303a) to match the dark theme.
WINDOW_BORDER = {"light": (25, 120, 120), "dark": (42, 48, 58)}
# Shared between the page's theme switch (Api.set_theme, an API thread) and
# the window setup (_round_corners): the current theme, and a callable that
# re-applies the glass once the window exists.
_glass = {"theme": "light", "apply": None}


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
        self._user: str = "admin"                # working username
        self._encode = True                    # PASSWORD_ENCODE (from config.js)
        self._tried_default = False            # default 'admin' attempted once
        self._locked = False                   # router reports login lockout
        self._lock = threading.Lock()
        self._server = None                    # lazy local management server
        self._snap_cache = (0.0, None)          # (monotonic, dict): 2s UI read cache
        self._console_win = None               # in-app console window, reused
        # Which box, and over which local link. The box is chosen here and its
        # data always pulls through its own interface (RNDIS over RNDIS, LAN
        # over LAN, Wi-Fi over Wi-Fi), even when two boxes share 192.168.1.1.
        self._host = HOST
        self._source = ""
        # Per-box credentials, remembered and persisted so the user does not
        # retype them. Keyed by (host, source). Stored locally only.
        self._creds: dict = {}
        self._creds_path = Path(__file__).resolve().parent / ".cache" / "creds.json"
        self._load_creds()

    # -- credential memory (per box, persisted locally) --------------------

    def _ckey(self, host: str = "", source: str = "") -> str:
        return "%s|%s" % (host or self._host, source if source != "" else self._source)

    def _load_creds(self) -> None:
        try:
            self._creds = json.loads(self._creds_path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001 - no file yet / unreadable
            self._creds = {}
        rec = self._creds.get(self._ckey()) or {}
        self._user = rec.get("u") or "admin"
        self._pw = rec.get("p") or None

    def _save_creds(self) -> None:
        try:
            self._creds[self._ckey()] = {"u": self._user, "p": self._pw or ""}
            self._creds_path.parent.mkdir(parents=True, exist_ok=True)
            self._creds_path.write_text(json.dumps(self._creds), encoding="utf-8")
        except Exception:  # noqa: BLE001 - best effort, never block login
            pass

    def bind(self, window) -> None:
        self._win = window

    # -- session / auth ----------------------------------------------------

    def _ensure_client(self) -> "ZltClient":
        """Reuse one client (cookie jar) so a successful login persists.

        Bound to the selected box's own interface, so its data pulls over that
        link (RNDIS / LAN / Wi-Fi), never whichever the OS routes by default.
        """
        if self._client is None:
            self._client = ZltClient(self._host, timeout=6.0,
                                     source_ip=self._source or None)
        return self._client

    def list_devices(self) -> list:
        """Boxes detected on the local links, for the login box selector.

        One per link {host, source, label, up}; two boxes sharing 192.168.1.1
        over Wi-Fi and USB-RNDIS appear as two entries told apart by source.
        """
        try:
            from zlts20 import discover
            return discover.device_candidates()
        except Exception:  # noqa: BLE001
            return []

    def set_device(self, host: str, source: str = "") -> dict:
        """Target a box over a specific link; load that box's saved credentials.

        Drops the current session so the next read/login binds to the new link.
        """
        with self._lock:
            host = (host or "").strip() or HOST
            self._host, self._source = host, (source or "").strip()
            self._client = None
            self._locked = False
            self._tried_default = False
            rec = self._creds.get(self._ckey()) or {}
            self._user = rec.get("u") or "admin"
            self._pw = rec.get("p") or None
            # If the console is already open, point it at the same box + link.
            if self._server is not None:
                st = self._server.state
                st.device_host, st.device_source = self._host, self._source
                st.username, st.password = self._user, self._pw
                st._authed, st._auth_err = None, ""
        return {"ok": True, "host": self._host, "source": self._source,
                "username": self._user, "has_password": bool(self._pw)}

    def _try_login(self, client: "ZltClient", pw: str, username: str = "admin") -> str:
        """Attempt one login. Returns 'ok' | 'bad' | 'locked'.

        Lockout-safe: the caller gates how often this runs. A LockoutError
        latches self._locked so nothing tries again this session.
        """
        try:
            client.login(pw, username=username, encode=self._encode)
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
        # The page owns the theme; the window glass follows it.
        _glass["theme"] = "dark" if name == "dark" else "light"
        if _glass["apply"]:
            _glass["apply"]()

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
        try:
            url = self._ensure_server()
            full = url + path
        except Exception as e:  # noqa: BLE001
            return self._alert("Could not start the web console: %s" % e)

        # Open INSIDE the app as a native webview window - never the system
        # browser. The console (shell, ACS, hidden pages) needs more room than
        # the 386px launcher, so it gets its own larger, resizable window; the
        # hidden-pages view then embeds the device pages in-frame within it.
        win = getattr(self, "_console_win", None)
        if win is not None:
            try:
                win.load_url(full)
                try:
                    win.show()
                except Exception:  # noqa: BLE001
                    pass
                return
            except Exception:  # noqa: BLE001 - window was closed; make a new one
                self._console_win = None
        try:
            win = webview.create_window(
                "wrice console", url=full,
                width=1180, height=800, min_size=(900, 600),
                background_color="#ffffff", text_select=True)
            self._console_win = win
            try:
                win.events.closed += lambda: setattr(self, "_console_win", None)
            except Exception:  # noqa: BLE001
                pass
            print("management console (in-app):", full)
            return
        except Exception as e:  # noqa: BLE001
            # Last resort only if a native window cannot be created.
            import webbrowser, os as _os, sys as _sys
            opened = False
            if _sys.platform.startswith("win"):
                try:
                    _os.startfile(full)          # noqa: S606
                    opened = True
                except Exception:  # noqa: BLE001
                    opened = False
            if not opened:
                try:
                    opened = bool(webbrowser.open(full))
                except Exception:  # noqa: BLE001
                    opened = False
            self._alert(("Could not open an in-app window (%s).\n" % e) + (
                "Opened it in your browser instead:\n" + full if opened
                else "Open this address manually:\n" + full))

    def _ensure_server(self) -> str:
        if self._server is not None and getattr(self._server, "_httpd", None) is not None:
            return self._server.url
        # Drop any half-started instance so a previous failure does not poison
        # the cache; the next click retries cleanly.
        self._server = None
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from server import MgmtServer  # noqa: E402
        srv = MgmtServer(self._host, self._pw,
                         username=getattr(self, "_user", "admin"),
                         source=self._source)
        srv.start()                      # raises on failure -> not cached
        self._server = srv
        return srv.url

    # -- data --------------------------------------------------------------

    def set_password(self, pw: str, username: str = "admin") -> dict:
        """User-supplied admin password from the login box. One attempt.

        Each call is a deliberate user action, so it spends one of the five
        lockout attempts. Returns {ok, locked, error} for the UI.
        """
        with self._lock:
            if self._locked:
                return {"ok": False, "locked": True, "error": "locked out"}
            if not pw:
                return {"ok": False, "locked": False, "error": "empty"}
            username = (username or "admin").strip() or "admin"
            self._user = username
            client = self._ensure_client()
            # Make sure the encode flag is known before hashing the password.
            try:
                enc = devices.read_web_config(client).password_encode
                self._encode = True if enc is None else bool(enc)
            except Exception:  # noqa: BLE001
                self._encode = True
            r = self._try_login(client, pw, username)
            if r == "ok":
                self._save_creds()            # remember this box's working login
            return {
                "ok": r == "ok",
                "locked": r == "locked",
                "error": "" if r == "ok" else (
                    "locked out" if r == "locked" else "wrong password"
                ),
            }

    def get_creds(self) -> dict:
        """Prefill the login box with the last username AND password for this
        box, so the user does not retype them. The eye toggle in the UI lets
        them reveal the password. Stored and served locally only."""
        return {"username": self._user or "admin",
                "password": self._pw or "",
                "has_password": bool(self._pw),
                "host": self._host, "source": self._source,
                "authed": bool(self._client and self._client.logged_in),
                "locked": self._locked}

    def reset_lockout(self) -> dict:
        """Clear the router's web-login lockout from the login box.

        Uses the root shell (the counter is nv `psw_fail_num_str`; there is no
        goform), then clears the local latch so a login can be tried again.
        """
        from zlts20 import onbox, shell as shmod
        try:
            sh = shmod.open_shell(self._host, "telnet", username="admin",
                                  password="admin", source_ip=self._source or None)
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)}
        try:
            res = onbox.clear_login_lockout(sh, device_host=self._host,
                                            source_ip=self._source or "")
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
            now = time.monotonic()
            if (not full and self._snap_cache[1] is not None
                    and now - self._snap_cache[0] < 2.0):
                return self._snap_cache[1]   # serve stacked refreshes from cache
            try:
                c = self._ensure_client()
                web = devices.read_web_config(c)
                if web.password_encode is not None:
                    self._encode = bool(web.password_encode)

                # No silent default login: the user signs in themselves through
                # the login box, so operations are gated on a login they chose.
                # A remembered password (self._pw, from the last sign-in) is
                # reused so they do not retype it on every snapshot.
                if not c.logged_in and not self._locked and self._pw:
                    self._try_login(c, self._pw, self._user)

                info = devices.identify(c, web)
                ti = devices.true_identity(info)
                raw = info.raw
                # Signal: lte_rsrp on LTE builds, else rssi (the Demo-Webs
                # variant reports rssi, not lte_rsrp). Read from the bound
                # client only, so it is THIS box's reading, never the other's.
                rsrp = ""
                for key in ("lte_rsrp", "rssi"):
                    try:
                        v = c.get(key)
                        if v and str(v).strip():
                            rsrp = str(v).strip()
                            break
                    except Exception:  # noqa: BLE001
                        pass
                needs_login = not c.logged_in and not self._locked
                # Firmware: the wa_inner_version string on full builds, else the
                # cr_version this box reports (the Demo-Webs variant has no
                # wa_inner_version). n/a when the box genuinely exposes neither.
                fw = info.software.firmware or info.hardware.cr_version
                if not fw:
                    fw = "login for firmware" if needs_login else "n/a"
                apn = raw.get("wan_apn", "") or ("login for APN" if needs_login else "n/a")
                snap = {
                    "model": ti.get("model", "ZLT S20"),
                    "device": f"{ti.get('model','?')} / {ti.get('board','?')}",
                    "fw": fw,
                    "apn": apn,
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
                self._snap_cache = (now, snap)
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


def _round_corners(window) -> None:
    """Make the frameless window tinted glass with Windows' own round corners.

    The page leaves its gutters unpainted and the WebView2 background is
    transparent, so what shows there is the window's own surface. That surface
    is a DWM accent: a tint from GLASS_TINT over the desktop, so the
    gutters are see-through but not fully clear. The window stays an ordinary
    (not layered, not colour-keyed) window, which is what keeps the mouse
    working: a colour key made every pixel click-through and killed dragging.
    Only the Form HWND is touched, never WebView2 COM, so this is safe
    off-thread.
    """
    if sys.platform != "win32":
        return
    import ctypes
    import time

    # Let DWM round and outline the window (Win11). Its radius is the 8px the
    # page uses for --rad. No SetWindowRgn: a window with a region loses the
    # DWM corners and border, and the accent ignores the region anyway.
    DWMWA_WINDOW_CORNER_PREFERENCE = 33
    DWMWCP_ROUND = 2
    try:
        dwm = ctypes.WinDLL("dwmapi")
    except Exception:
        dwm = None

    class RECT(ctypes.Structure):
        _fields_ = [("left", ctypes.c_long), ("top", ctypes.c_long),
                    ("right", ctypes.c_long), ("bottom", ctypes.c_long)]

    user32 = ctypes.windll.user32
    pref = ctypes.c_int(DWMWCP_ROUND)
    DWMWA_BORDER_COLOR = 34  # Windows 11; ignored on older builds

    # Undocumented (WCA_ACCENT_POLICY = 19) but present on Windows 10/11; a
    # failure here just leaves an opaque window.
    class ACCENT_POLICY(ctypes.Structure):
        _fields_ = [("AccentState", ctypes.c_int), ("AccentFlags", ctypes.c_int),
                    ("GradientColor", ctypes.c_uint), ("AnimationId", ctypes.c_int)]

    class COMPOSITION_ATTR(ctypes.Structure):
        _fields_ = [("Attribute", ctypes.c_int), ("Data", ctypes.c_void_p),
                    ("SizeOfData", ctypes.c_size_t)]

    class MARGINS(ctypes.Structure):
        _fields_ = [("cLeftWidth", ctypes.c_int), ("cRightWidth", ctypes.c_int),
                    ("cTopHeight", ctypes.c_int), ("cBottomHeight", ctypes.c_int)]

    ACCENT_ENABLE_TRANSPARENTGRADIENT = 2
    ACCENT_ENABLE_BLURBEHIND = 3
    ACCENT_ENABLE_ACRYLICBLURBEHIND = 4

    def blur_allowed() -> bool:
        """True when Windows' "Transparency effects" setting is on.

        With it off DWM refuses to blur and paints the tint as a solid
        colour instead, so the window would go opaque white. Asking for the
        plain tint in that case keeps the gutters see-through.
        """
        try:
            import winreg
            with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize") as k:
                return int(winreg.QueryValueEx(k, "EnableTransparency")[0]) == 1
        except Exception:  # noqa: BLE001
            return False

    # Acrylic blur-behind gives a real frosted-glass gutter (blur + a faint
    # white veil from the tint). DWM only blurs with "Transparency effects" on;
    # with it off every blur mode comes out solid, so fall back to the plain
    # tint. Acrylic can make dragging lag a touch on Windows 11; switch this to
    # ACCENT_ENABLE_BLURBEHIND if that bothers you.
    blur = blur_allowed()
    state = ACCENT_ENABLE_ACRYLICBLURBEHIND if blur else ACCENT_ENABLE_TRANSPARENTGRADIENT
    accent = ACCENT_POLICY(state, 2, 0, 0)
    comp = COMPOSITION_ATTR(19, ctypes.cast(ctypes.pointer(accent), ctypes.c_void_p),
                            ctypes.sizeof(accent))
    margins = MARGINS(-1, -1, -1, -1)

    # The form must paint black: on a glass frame black is "no colour", so
    # the tint shows through. Any other back colour paints over the glass and
    # the gutters come out opaque. Set on the UI thread, and retried from
    # apply() because window.native is not there yet when this starts.
    black = []

    def paint_black() -> None:
        if black:
            return
        try:
            from System import Action
            from System.Drawing import Color
            form = window.native
            if form is None:
                return
            form.Invoke(Action(lambda: setattr(form, "BackColor", Color.Black)))
            black.append(True)
        except Exception as exc:  # noqa: BLE001
            _log("glass back colour not set: %s" % exc)

    def apply(hwnd) -> bool:
        paint_black()
        # GradientColor is AABBGGRR.
        r, g, b, plain, blurred = GLASS_TINT[_glass["theme"]]
        a = blurred if blur else plain
        accent.GradientColor = (int(round(a * 255)) << 24) | (b << 16) | (g << 8) | r
        if dwm is not None:
            try:
                # Without the frame extended into the client area the
                # transparent WebView2 composites against black.
                dwm.DwmExtendFrameIntoClientArea(hwnd, ctypes.byref(margins))
                dwm.DwmSetWindowAttribute(
                    hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, ctypes.byref(pref), 4)
                # COLORREF is 0x00BBGGRR.
                br, bg, bb = WINDOW_BORDER[_glass["theme"]]
                edge = ctypes.c_uint((bb << 16) | (bg << 8) | br)
                dwm.DwmSetWindowAttribute(
                    hwnd, DWMWA_BORDER_COLOR, ctypes.byref(edge), 4)
            except Exception:  # noqa: BLE001
                pass
        try:
            return bool(user32.SetWindowCompositionAttribute(hwnd, ctypes.byref(comp)))
        except Exception:  # noqa: BLE001
            return False

    WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    pid = os.getpid()

    def find_hwnd() -> int:
        """This process's visible top-level window, sized like the app.

        window.native.Handle is the direct route, but it is backend-specific
        and raises on some pywebview builds. Enumerating is dependency-free.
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

    deadline = time.time() + 15.0
    hwnd = 0
    while time.time() < deadline:
        if not hwnd:
            try:
                hwnd = int(window.native.Handle)
            except Exception:  # noqa: BLE001
                hwnd = find_hwnd()
        if hwnd and apply(hwnd) and black:
            # WebView2 lays out after the first paint and can reset the
            # composition, so keep re-applying for a moment.
            for _ in range(6):
                time.sleep(0.2)
                apply(hwnd)
            _glass["apply"] = lambda: apply(hwnd)
            _log("window glass set (hwnd %s, %s)" % (hwnd, "blur" if blur else "tint"))
            return
        time.sleep(0.15)
    _log("window glass NOT set (hwnd %s)" % hwnd)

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
