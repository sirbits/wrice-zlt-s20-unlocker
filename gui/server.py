"""Local management server the app hosts (console views too big for the window).

Runs a tiny HTTP server on 127.0.0.1 (bound 0.0.0.0 so the CPE can reach /cwmp)
and opens the shell / TR-069 consoles in the user's browser. Stdlib only, offline.

Routes:
  GET  /                 landing
  GET  /shell            interactive device-shell console
  GET  /tr069            full CWMP ACS console
  GET  /ws/tr069         WebSocket: real-time ACS state push (polling fallback)
  POST /api/login        store the device admin password for web-API ops
  POST /api/shell/*      open/exec/raw/close/reboot/inject/patch
  POST /api/fw/*         list/dump firmware partitions over the shell
  GET  /api/tr069/state  ACS state (JSON)
  POST /api/tr069/*      queue (every RPC) / download / connreq / clear / setacs
  POST /cwmp             the CWMP endpoint the CPE posts to
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import socket
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from zlts20.client import ZltClient
from zlts20 import shell as shmod
from zlts20 import acs as acsmod

MAX_UPLOAD = 64 * 1024 * 1024   # a staged upload is buffered in memory
HOST_BIND = "127.0.0.1"
PUSH_DIR = Path(__file__).resolve().parent / "push-files"
RECV_DIR = PUSH_DIR / "received"  # files the device uploads to us land here
# Vendor files the app can put back on a stripped build (see onbox.patch_unit).
# Served to the unit unchanged under /files/, hash-checked on the unit.
PAYLOAD_DIR = Path(__file__).resolve().parent.parent / "payload"
VENDOR_DIR = Path(__file__).resolve().parent / "web" / "vendor"
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
# Connection-request creds our ACS sets when it points a device, so the CR
# fields can auto-fill with creds that actually authenticate on our units.
_CR_USER = "zlts20"
_CR_PASS = "zlts20"
# Last successful readings per device, on disk so a unit that is offline (or a
# powered-down box) still shows what was discovered from it. Git-ignored.
READINGS = Path(__file__).resolve().parent / ".cache" / "readings.json"


def _readings() -> Dict[str, Dict]:
    try:
        return json.loads(READINGS.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 - absent or corrupt cache is not an error
        return {}


def _dev_key(host: str, source: str) -> str:
    # Two units can share an IP (both 192.168.1.1) on different links; the egress
    # source_ip is what tells them apart, so readings are keyed by both.
    return f"{host or ''}|{source or ''}"


def _save_reading(host: str, source: str, kind: str, data: Dict) -> None:
    try:
        READINGS.parent.mkdir(parents=True, exist_ok=True)
        allr = _readings()
        allr.setdefault(_dev_key(host, source), {})[kind] = {
            "ts": time.time(), "data": data}
        READINGS.write_text(json.dumps(allr, indent=1), encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass


def _saved_reading(host: str, source: str, kind: str) -> Optional[Dict]:
    return (_readings().get(_dev_key(host, source)) or {}).get(kind)


class _SharedShell:
    """Borrowed view of the one device shell held in _State.

    Views call close() when they are done; on a shared session that is a no-op,
    so the next view (and the next operation) reuses the same login instead of
    opening its own telnet connection. exec() is serialised because TelnetShell
    is not thread-safe and several views can ask at the same moment.
    """

    def __init__(self, sh, lock):
        self._sh, self._lk = sh, lock

    def exec(self, cmd: str, settle: float = 0.6) -> str:
        with self._lk:
            return self._sh.exec(cmd, settle=settle)

    def close(self) -> None:
        """Deliberately does nothing: the session outlives the view."""

    @property
    def sock(self):
        return getattr(self._sh, "sock", None)

    def _read(self, *a, **k):
        with self._lk:
            return self._sh._read(*a, **k)

    def _write(self, *a, **k):
        with self._lk:
            return self._sh._write(*a, **k)


class _State:
    def __init__(self, device_host: str, password: Optional[str]):
        self.device_host = device_host
        self.device_hosts = [device_host]
        # Local source IP to bind outgoing traffic to, so a second unit that
        # shares 192.168.1.1 over another link (USB-RNDIS) is reached on its own
        # interface. "" means let the OS route (single-unit case).
        self.device_source = ""
        self.username = "admin"
        self.password = password
        # Credentials are per device, not global: each box (keyed by the same
        # (host, source) identity the switcher uses, since two boxes can share
        # 192.168.1.1 over different links) keeps its own username/password, so
        # switching between boxes needs no re-typing. Kept in memory only, never
        # written to disk. A box swapped onto the same link keeps the old key,
        # so its stored password may be wrong - login then reports a wrong
        # password (not a lockout) and the next sign-in overwrites it.
        self._creds: Dict[Tuple[str, str], Tuple[str, Optional[str]]] = {}
        # Boxes (keyed like creds) whose root-shell enable was proven to fail,
        # so the shell UI stops offering a transport we cannot get.
        self.no_shell: set = set()
        # Boxes whose one injection bootstrap was already spent. The injection
        # reboots the unit and is the most invasive lever, so it never runs on
        # its own: an explicit request asks for it, and it gets exactly one try
        # per device for the life of this process.
        self.inject_tried: set = set()
        # The last bootstrap result, so the endpoint can show which injection
        # channel answered and what each attempt left behind.
        self.last_bootstrap: Dict = {}
        self.lock = threading.Lock()
        self.shell = None                  # the one device shell, shared
        self.shell_transport = ""
        self.shell_lock = threading.RLock()   # serialise exec across views
        self._authed = None                # logged-in client, reused
        self._auth_at = 0.0                # when the last attempt failed
        self._auth_err = ""
        self.login_lock = threading.RLock()
        self.acs = acsmod.Acs()
        self.backup = {"running": False}

    def cred_key(self) -> Tuple[str, str]:
        """Identity a credential is stored under: the device and its link."""
        return (self.device_host or "", self.device_source or "")

    def remember_creds(self) -> None:
        """Save the active username/password under the current device's key."""
        self._creds[self.cred_key()] = (self.username, self.password)

    def load_creds(self) -> None:
        """Make the active username/password the ones saved for this device.

        An unknown device falls back to username 'admin' and no password (so the
        user enters it), never another box's password.
        """
        un, pw = self._creds.get(self.cred_key(), ("admin", None))
        self.username, self.password = un, pw

    def _persisted_creds(self, key):
        """(user, pw) the desktop app saved for this box, or (None, None).

        The app persists per-box credentials in gui/.cache/creds.json keyed
        "host|source"; reading them here lets the console reuse the session the
        user already established instead of prompting for a second login.
        """
        import os
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            ".cache", "creds.json")
        try:
            with open(path, encoding="utf-8") as fh:
                d = json.load(fh)
        except Exception:  # noqa: BLE001
            return (None, None)
        rec = d.get("%s|%s" % key)
        if isinstance(rec, dict):
            return (rec.get("u") or "admin", rec.get("p") or None)
        if isinstance(rec, (list, tuple)) and len(rec) > 1:
            return (rec[0] or "admin", rec[1] or None)
        return (None, None)

    def ensure_box_password(self):
        """Make the active password THIS box's saved one and sign in once.

        Fixes the console inheriting another box's password at startup (which
        left the proxied web UI anonymous, so login-gated pages rendered blank).
        Forces exactly ONE login attempt per box per process when still
        anonymous - so a latch left by a PRIOR box's failed login cannot keep
        the frame logged out, yet a genuinely wrong password can never loop the
        5-try lockout.
        """
        key = self.cred_key()
        # What the user typed THIS session (in-memory creds set by /api/login)
        # is authoritative and is never overridden by a saved value. The app's
        # saved credential is used only as a fallback when nothing has been
        # typed and no password is active yet.
        un, pw = self._creds.get(key, (None, None))
        if pw is None and self.password is None:
            un, pw = self._persisted_creds(key)
        if pw and pw != self.password:
            self.username = un or self.username
            self.password = pw
            with self.login_lock:
                self._authed, self._auth_at, self._auth_err = None, 0.0, ""
        if not self.password:
            return
        # One sign-in attempt per (box, password) when anonymous: a stale latch
        # can't keep us logged out, yet a wrong password can never loop the
        # lockout, and a newly typed password always gets a fresh try.
        tried = getattr(self, "_proxy_login_tried", None)
        if tried is None:
            tried = self._proxy_login_tried = set()
        sig = (key, self.password)
        if self._authed is None and sig not in tried:
            tried.add(sig)
            with self.login_lock:
                if self._authed is None:
                    self._auth_at, self._auth_err = 0.0, ""

    def client(self) -> ZltClient:
        c = ZltClient(self.device_host, timeout=6.0,
                      source_ip=self.device_source or None)
        if self.password is not None:
            try:
                c.login(self.password, username=self.username)
            except Exception:  # noqa: BLE001
                pass
        return c

    def logged_client(self) -> ZltClient:
        """A client guaranteed logged in, cached and never retried blindly.

        Every view called this, and each call was a fresh LOGIN: one stale
        password burned all five attempts within seconds and locked the account
        out. The working session is now kept and reused, and a recent failure is
        not retried for 20 s (until the password changes), so a wrong password
        costs one attempt instead of one per click.
        """
        from zlts20 import devices
        with self.login_lock:
            if self._authed is not None:
                return self._authed
            if self._auth_err:
                # Latched, not timed: a deterministic failure must never be
                # retried by a background view. POST /api/login (a real user
                # action), a device switch or a lockout reset clears it.
                raise RuntimeError(
                    "login failed (%s); enter the password or reset the lockout"
                    % self._auth_err)
            c = ZltClient(self.device_host, timeout=6.0,
                          source_ip=self.device_source or None)
            wc = devices.read_web_config(c)
            enc = True if wc.password_encode in (None, True) else wc.password_encode
            pw = self.password if self.password is not None else "admin"
            un = self.username
            try:
                c.login(pw, username=un, encode=enc)
            except Exception as e:  # noqa: BLE001
                self._authed, self._auth_at, self._auth_err = None, time.time(), str(e)
                raise
            self._authed, self._auth_at, self._auth_err = c, 0.0, ""
            return c

    def proxy_client(self) -> ZltClient:
        """One stable session for the embedded hidden-pages frame.

        Authenticated when the box is signed in (the precondition for config
        pages to render and be editable), reusing the cached logged-in client
        so the device session stays continuous across a page's many reads.
        Falls back to a single cached anonymous session - never a new client
        per request, which would reset the session and blank the page body.
        """
        self.ensure_box_password()
        try:
            return self.logged_client()
        except Exception:  # noqa: BLE001
            if getattr(self, "_anon_client", None) is None:
                self._anon_client = ZltClient(
                    self.device_host, timeout=6.0,
                    source_ip=self.device_source or None)
            return self._anon_client

    def read_client(self) -> ZltClient:
        """A client for READS: logged in when possible, else anonymous.

        Demo-Webs / stripped variants serve reads without a login, and a box
        whose password has not been entered yet must still show its data - a
        failed or absent login must never blank the page or read the WRONG box.
        Writes still go through logged_client(), which requires a real login.
        """
        try:
            return self.logged_client()
        except Exception:  # noqa: BLE001 - fall back to an anonymous, bound read
            return ZltClient(self.device_host, timeout=6.0,
                             source_ip=self.device_source or None)


def _page(title: str, body: str, dev: str = "") -> bytes:
    tl = title.lower()
    def on(k):
        return ' class="on"' if k else ''
    # The box is chosen in the desktop app, not here: the console targets the
    # one it was launched for and binds to that box's own link. Show it, don't
    # offer a switcher.
    side = ('<aside class="side"><div class="side-brand">wrice<span>ZLT S20</span></div>'
            '<div class="side-dev"><label style="font-size:9px;color:var(--muted);letter-spacing:1px">DEVICE</label>'
            '<div id="devcur" class="devcur" title="Chosen in the desktop app"></div></div>'
            '<nav><a href="/device"%s>Device</a><a href="/unlock"%s>Unlock</a>'
            '<a href="/shell"%s>Shell</a><a href="/solver"%s>Solver</a>'
            '<a href="/fs"%s>Files</a>'
            '<a href="/firmware"%s>Firmware</a><a href="/tr069"%s>TR-069</a>''<a href="/drivers"%s>Drivers</a><a href="/hidden"%s>Hidden</a></nav>'
            '<div class="side-foot">local console</div></aside>'
            % (on("device controls" in tl), on("unlock" in tl), on("shell" in tl),
               on("solver" in tl), on("files" in tl), on("firmware" in tl),
               on("069" in title or "ACS" in title), on("drivers" in tl),
               on("hidden" in tl)))
    html = ('<!doctype html><html><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>%s</title>%s<script>window.__DEV__=%s;</script></head>'
            '<body>%s<main class="main">%s</main>%s%s</body></html>'
            % (title, _CSS, json.dumps(dev or ""), side, body, _PERSIST,
               _DEVSWITCH))
    return html.encode("utf-8")


def _ws_send(sock, data, op=None) -> None:
    """Send one WebSocket frame. str -> text (0x1), bytes -> binary (0x2)."""
    if isinstance(data, str):
        b = data.encode("utf-8"); op = op or 0x1
    else:
        b = bytes(data); op = op or 0x2
    hdr = bytearray([0x80 | op])
    n = len(b)
    if n < 126:
        hdr.append(n)
    elif n < 65536:
        hdr.append(126); hdr += struct.pack(">H", n)
    else:
        hdr.append(127); hdr += struct.pack(">Q", n)
    sock.sendall(bytes(hdr) + b)


def _ws_recv_frame(sock, buf):
    """Read one client WebSocket frame from `sock`, buffering partial reads in
    the bytearray `buf` across calls. Returns (opcode, unmasked_payload), or
    (0x8, b"") when the peer closed, or None on an idle timeout."""
    closed = [False]

    def need(k):
        while len(buf) < k:
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                return False
            except OSError:
                closed[0] = True
                return False
            if not chunk:
                closed[0] = True
                return False
            buf.extend(chunk)
        return True

    def fail():
        return (0x8, b"") if closed[0] else None

    if not need(2):
        return fail()
    op = buf[0] & 0x0f
    masked = buf[1] & 0x80
    ln = buf[1] & 0x7f
    idx = 2
    if ln == 126:
        if not need(4):
            return fail()
        ln = struct.unpack(">H", bytes(buf[2:4]))[0]; idx = 4
    elif ln == 127:
        if not need(10):
            return fail()
        ln = struct.unpack(">Q", bytes(buf[2:10]))[0]; idx = 10
    total = idx + (4 if masked else 0) + ln
    if not need(total):
        return fail()
    mask = bytes(buf[idx:idx + 4]) if masked else b"\x00\x00\x00\x00"
    off = idx + (4 if masked else 0)
    payload = bytearray(buf[off:off + ln])
    if masked:
        for i in range(ln):
            payload[i] ^= mask[i & 3]
    del buf[:total]
    return op, bytes(payload)


def _telnet_filter(data: bytearray, devsock) -> bytes:
    """Strip telnet IAC sequences from device->client bytes, refusing every
    option (so the daemon gives a plain cooked PTY). Writes WONT/DONT replies
    back to `devsock`."""
    out = bytearray()
    i, n = 0, len(data)
    while i < n:
        c = data[i]
        if c == 255 and i + 1 < n:  # IAC
            cmd = data[i + 1]
            if cmd in (253, 251) and i + 2 < n:  # DO / WILL -> refuse
                opt = data[i + 2]
                resp = 252 if cmd == 253 else 254  # WONT / DONT
                try:
                    devsock.sendall(bytes([255, resp, opt]))
                except OSError:
                    pass
                i += 3; continue
            if cmd in (254, 252) and i + 2 < n:  # DONT / WONT -> consume
                i += 3; continue
            if cmd == 250:  # SB ... IAC SE
                j = data.find(b"\xff\xf0", i)
                i = (j + 2) if j != -1 else n; continue
            if cmd == 255:  # escaped 0xff
                out.append(255); i += 2; continue
            i += 2; continue
        out.append(c); i += 1
    return bytes(out)


_CSS = r"""<style>
:root{--bg:#f1ece5;--panel:#ffffff;--panel2:#f8f4ef;--line:#e6ddd2;--line2:#d9ccbd;
--ink:#2b2520;--ink2:#15110d;--muted:#8d8072;--accent:#c15f3c;--accent2:#a44d2d;--accentdim:#f7e9e1;
--ok:#3f7d4f;--bad:#bf462e;--warn:#9a7216;
--mono:"Cascadia Mono","JetBrains Mono","Consolas",ui-monospace,monospace;
--sans:"Inter","Segoe UI",system-ui,sans-serif}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);font:14px/1.5 var(--sans);color:var(--ink);height:100vh;display:flex}
.side{width:196px;flex:none;background:var(--panel);border-right:1px solid var(--line);
display:flex;flex-direction:column;padding:20px 14px;height:100vh;position:sticky;top:0}
.side-brand{font:800 18px var(--sans);color:var(--ink2);letter-spacing:-.4px;padding:0 10px;margin-bottom:26px}
.side-brand span{display:block;font:600 10px var(--mono);color:var(--muted);letter-spacing:1.5px;margin-top:3px}
.side nav{display:flex;flex-direction:column;gap:2px}
.side nav a{font:600 13.5px var(--sans);color:var(--muted);text-decoration:none;padding:10px 12px;
border-left:2px solid transparent}
.side nav a:hover{color:var(--ink);background:var(--panel2)}
.side nav a.on{color:var(--accent2);background:var(--accentdim);border-left-color:var(--accent)}
.side-foot{margin-top:auto;font:11px var(--mono);color:var(--muted);padding:0 12px}
.side-dev{padding:4px 12px 12px;display:flex;flex-direction:column;gap:3px}
.side-dev select{width:100%;height:30px;font:12px var(--mono)}
.devcur{width:100%;min-height:30px;display:flex;align-items:center;padding:5px 9px;border:1px solid var(--line);border-radius:7px;background:var(--panel);font:600 12px var(--mono);color:var(--ink);word-break:break-all}
.main{flex:1;min-width:0;height:100vh;overflow:auto}
.wrap{max-width:1080px;margin:0;padding:6px 36px 72px}
h1{font:700 21px/1.2 var(--sans);margin:18px 0 14px;color:var(--ink2);letter-spacing:-.4px}
h3{font:600 11px var(--sans);margin:0 0 12px;color:var(--muted);text-transform:uppercase;letter-spacing:1.2px}
.sub{color:var(--muted);margin:0 0 12px;font-size:13px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin:11px 0;box-shadow:0 1px 2px rgba(80,55,35,.04)}
.card.pad0{padding:0}
.row{display:flex;gap:9px;align-items:center;flex-wrap:wrap}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:11px}
@media(max-width:720px){.grid{grid-template-columns:1fr}}
a.btn,button,input,select,textarea{font:inherit}
button,a.btn{background:var(--panel);color:var(--ink);border:1px solid var(--line2);border-radius:8px;
padding:7px 14px;cursor:pointer;text-decoration:none;display:inline-block;font-weight:600;font-size:13px;transition:.12s}
button:hover,a.btn:hover{background:var(--panel2);border-color:var(--muted)}
button.pri{background:var(--accent);border-color:var(--accent);color:#fff}
button.pri:hover{background:var(--accent2);border-color:var(--accent2)}
button.danger{color:var(--bad);border-color:#e7c3ba}button.danger:hover{background:#fbeee9}
button:disabled{opacity:.4;cursor:default}
input,select,textarea{border:1px solid var(--line2);border-radius:8px;padding:7px 11px;background:var(--panel);color:var(--ink);font-size:13px}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--accent);box-shadow:0 0 0 3px var(--accentdim)}
input:not([type=checkbox]):not([type=radio]){min-width:150px}input::placeholder,textarea::placeholder{color:#b1a596}
label{font-size:11px;color:var(--muted);font-weight:700;text-transform:uppercase;letter-spacing:.6px}
pre{background:var(--panel2);color:var(--ink);border:1px solid var(--line);border-radius:10px;padding:13px;
font:12.5px/1.5 var(--mono);white-space:pre-wrap;word-break:break-word;overflow:auto}
#term{background:#0b0d10;border:1px solid var(--line2);border-radius:10px;padding:10px;height:56vh;cursor:text;overflow:hidden}
.tag{font:600 11px var(--mono);padding:3px 9px;border-radius:6px;background:var(--accentdim);color:var(--accent2)}
.ok{color:var(--ok)}.bad{color:var(--bad)}.warn{color:var(--warn)}.mut{color:var(--muted)}
table{width:100%;border-collapse:collapse;font-size:13px}
td,th{border-bottom:1px solid var(--line);padding:8px 11px;text-align:left;vertical-align:top}
th{color:var(--muted);font-weight:700;text-transform:uppercase;font-size:10px;letter-spacing:.6px;position:sticky;top:0;background:var(--panel2)}
tr:hover td{background:var(--panel2)}
td code,code{font-family:var(--mono);background:var(--panel2);color:var(--accent2);padding:2px 6px;border-radius:5px;border:1px solid var(--line)}
.scroll{max-height:46vh;overflow:auto}
details summary{color:var(--muted);cursor:pointer;font-size:12px}
.kbd{font:11px var(--mono);background:var(--panel2);border:1px solid var(--line2);border-radius:4px;padding:1px 6px;color:var(--muted)}
.pill{display:inline-block;font:600 11px var(--sans);padding:3px 10px;border-radius:999px;border:1px solid var(--line2);color:var(--muted);background:var(--panel2)}
::-webkit-scrollbar{width:10px;height:10px}::-webkit-scrollbar-thumb{background:#d9ccbd}::-webkit-scrollbar-track{background:transparent}
/* uniform control height for EVERY button/input/select across all views */
button,a.btn,input:not([type=checkbox]):not([type=radio]),select{height:34px;line-height:1}
button,a.btn{display:inline-flex;align-items:center;justify-content:center;white-space:nowrap}
input[type=file]{padding:6px 10px}
.stoolbar{align-items:center}
/* professional form + section system (device-agnostic; no hardcoded content) */
.cardhead{display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap;
padding-bottom:11px;margin-bottom:15px;border-bottom:1px solid var(--line)}
.cardhead h3,.card>h3:first-child{margin:0}
.card>h3:first-child{padding-bottom:11px;margin-bottom:15px;border-bottom:1px solid var(--line)}
.field{display:flex;flex-direction:column;gap:5px;min-width:0}
.field>label{font-size:10px}
.field>input,.field>select,.field>textarea{width:100%;min-width:0}
.fgrid{display:grid;gap:11px 14px;align-items:end}
.fgrid.c2{grid-template-columns:1fr 1fr}
.fgrid.c3{grid-template-columns:1fr 1fr 1fr}
.fgrid .full{grid-column:1/-1}
@media(max-width:760px){.fgrid.c2,.fgrid.c3{grid-template-columns:1fr}}
.subpanel{background:var(--panel2);border:1px solid var(--line);padding:16px}
.subpanel>.ph{font:700 10px var(--sans);text-transform:uppercase;letter-spacing:.9px;color:var(--ink2);margin:0 0 12px}
.hint{color:var(--muted);font-size:12px;line-height:1.5}
/* web console = square corners (app window stays rounded; that is separate) */
.card,button,a.btn,input,select,textarea,.tag,.pill,pre,#term,code,.kbd,.topbar nav a,#term canvas,.subpanel{border-radius:0 !important}
.bandgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(86px,1fr));gap:8px}
.bandtile{display:flex;align-items:center;gap:8px;padding:10px 11px;border:1px solid var(--line);border-radius:9px;background:var(--panel);font:600 12px var(--mono);text-transform:none;letter-spacing:.3px;cursor:pointer;user-select:none;height:auto;color:var(--ink)}
.bandtile:hover{border-color:var(--accent)}
.bandtile input{margin:0;width:15px;height:15px;accent-color:var(--accent)}
.bandtile.on{border-color:var(--accent);background:var(--accentdim)}
/* ---- shell (websocket terminal) view: fills the window, no outer scroll ---- */
.shellview{height:100vh;max-width:none;width:100%;margin:0;
padding:14px 20px 12px;display:flex;flex-direction:column;gap:11px}
.shellview .sh-head{display:flex;align-items:center;justify-content:space-between;
gap:14px;flex-wrap:wrap}
.shellview .sh-head h1{margin:0}
.shellview .sh-status{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.shellview .sh-bar{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.shellview .sh-bar .grow{flex:1}
.shellview .sh-field{display:flex;align-items:center;gap:7px}
.shellview .sh-field>label{font-size:10px;white-space:nowrap}
.shellview .sh-term{position:relative;flex:1;min-height:0;display:flex}
.shellview #term{flex:1;min-height:0;height:auto;width:100%;padding:12px 12px 10px}
.shellview .sh-foot{display:flex;align-items:center;gap:8px;flex-wrap:wrap;
font-size:12px;color:var(--muted)}
/* ---- solver view: the planner's own page, full height transcript ---- */
.solverview{height:100vh;max-width:none;width:100%;margin:0;
padding:14px 20px 12px;display:flex;flex-direction:column;gap:10px}
.solverview .sh-head{display:flex;align-items:center;justify-content:space-between;
gap:14px;flex-wrap:wrap}
.solverview .sh-head h1{margin:0}
.solverview .sh-status{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.solverview .ai{flex:1;min-height:0;display:flex;flex-direction:column;gap:8px}
.solverview .ai-log{flex:1;min-height:0;overflow:auto;background:var(--panel2);
border:1px solid var(--line2);border-radius:6px;padding:10px 12px;white-space:pre-wrap;
font:12.5px/1.55 "Cascadia Mono","JetBrains Mono",Consolas,monospace;color:var(--fg,#b7c0b9)}
.solverview .ai-row{display:flex;gap:6px}
.solverview .ai-row input{flex:1;background:var(--panel2);border:1px solid var(--line2);
border-radius:6px;color:var(--fg,#b7c0b9);padding:9px 10px;
font:12.5px "Cascadia Mono","JetBrains Mono",Consolas,monospace}
.solverview .ai-row input:focus{outline:none;border-color:var(--accent)}
.solverview .ai-keys{display:flex;gap:6px;flex-wrap:wrap;font-size:11px;color:var(--muted)}
.solverview .ai-keys code{background:var(--panel2);border:1px solid var(--line2);
padding:2px 6px}
/* status pill: a coloured dot + label; square to match the console corners */
.connpill{display:inline-flex;align-items:center;gap:7px;font:600 11px var(--sans);
padding:5px 11px;border:1px solid var(--line2);
background:var(--panel2);color:var(--muted);letter-spacing:.2px}
.connpill::before{content:"";width:7px;height:7px;border-radius:50%;
background:currentColor;box-shadow:0 0 0 3px var(--panel)}
.connpill.is-on{color:var(--ok);border-color:#bcd8c3}
.connpill.is-warn{color:var(--warn);border-color:#e3d3a6}
.connpill.is-busy{color:var(--accent2);border-color:#e7c3ba}
.connpill.is-off{color:var(--muted)}
.connpill.is-busy::before{animation:connpulse 1s ease-in-out infinite}
@keyframes connpulse{0%,100%{opacity:1}50%{opacity:.3}}
.sh-clear{position:absolute;right:12px;bottom:12px;z-index:3;
padding:4px 12px;font-size:12px;height:auto;opacity:.78;
background:rgba(16,20,24,.72);color:#cdd6cf;border-color:rgba(255,255,255,.14)}
.sh-clear:hover{opacity:1;background:rgba(16,20,24,.92);color:#fff;border-color:rgba(255,255,255,.28)}
/* ---- tr069 (ACS) view: wider canvas, live header, paired monitor grids ---- */
.tr069view{max-width:1240px}
.tr069view .acs-head{display:flex;align-items:center;justify-content:space-between;
gap:14px;flex-wrap:wrap;margin:18px 0 4px}
.tr069view .acs-head h1{margin:0}
.tr069view .acs-head-r{display:flex;align-items:center;gap:10px;min-width:0}
.tr069view .acs-head-r .connpill,.tr069view .acs-head-r .acs-chip{height:30px;display:inline-flex;align-items:center}
.acs-chip{display:inline-flex;align-items:center;max-width:460px;overflow:hidden;
text-overflow:ellipsis;white-space:nowrap;font:600 11px var(--mono);
padding:6px 10px;border:1px solid var(--line2);background:var(--panel2);color:var(--accent2)}
.acs-top,.acs-mid{display:grid;grid-template-columns:1fr 1fr;gap:11px;align-items:stretch}
.acs-top>.card,.acs-mid>.card{margin:11px 0}
@media(max-width:900px){.acs-top,.acs-mid{grid-template-columns:1fr}}
.tr069view .fgrid .field .row>button{min-width:74px}
/* ---- shared page header across every console view ---- */
.view-head{display:flex;align-items:center;justify-content:space-between;
gap:14px;flex-wrap:wrap;margin:18px 0 10px}
.view-head h1{margin:0}
.view-head>.row{gap:9px}
</style>"""

# Per-view persistence: each page is its own full navigation, so without this a
# view's inputs/selections (and a few fetched result panels tagged data-keep)
# clear on return. This is session-only navigation history: it lives in
# sessionStorage, so it is gone when the app/console is reopened, and it is
# keyed by device and dropped on a device switch so one box never shows
# another's readings. Passwords are excluded.
_PERSIST = r"""<script>
(function(){
 var DEV=(window.__DEV__||'');
 var K='wrice:'+DEV+':'+location.pathname+':',S;
 try{S=window.sessionStorage;}catch(e){return;}
 if(!S)return;
 // Drop any other device's saved state the moment we render under this one.
 try{var cur=S.getItem('wrice:dev');
   if(cur!==DEV){for(var i=S.length-1;i>=0;i--){var k=S.key(i);
     if(k&&k.indexOf('wrice:')===0&&k!=='wrice:dev')S.removeItem(k);}
   S.setItem('wrice:dev',DEV);}
 }catch(e){}
 function each(fn){try{document.querySelectorAll('[id]').forEach(fn);}catch(e){}}
 function save(){each(function(el){
   if(el.id==='devsel')return;      // the switcher always reflects the server
   var t=el.tagName;
   if((t==='INPUT'||t==='SELECT'||t==='TEXTAREA')&&el.type!=='file'&&el.type!=='password'){
     if(el.type==='checkbox'||el.type==='radio')S.setItem(K+'v:'+el.id,el.checked?'1':'0');
     else S.setItem(K+'v:'+el.id,el.value);
   }
   if(el.hasAttribute('data-keep'))S.setItem(K+'h:'+el.id,el.innerHTML);
 });}
 function restore(){each(function(el){
   if(el.id==='devsel')return;
   if(el.hasAttribute('data-keep')){var h=S.getItem(K+'h:'+el.id);if(h!=null)el.innerHTML=h;}
   var v=S.getItem(K+'v:'+el.id);if(v==null)return;var t=el.tagName;
   try{
     if(t==='INPUT'&&(el.type==='checkbox'||el.type==='radio'))el.checked=(v==='1');
     else if((t==='INPUT'&&el.type!=='file'&&el.type!=='password')||t==='SELECT'||t==='TEXTAREA')el.value=v;
   }catch(e){}
 });}
 restore();
 document.addEventListener('input',save,true);
 document.addEventListener('change',save,true);
 window.addEventListener('beforeunload',save);
 setInterval(save,2000);
})();
</script>"""

_DEVSWITCH = r"""<script>
// Display-only: the box is chosen in the desktop app. Show which one this
// console targets and over which link, so there is no switcher here.
(function(){
async function show(){
  try{var d=await (await fetch('/api/device/host')).json();
    var el=document.getElementById('devcur');if(!el)return;
    var label='';(d.candidates||[]).forEach(function(c){
      if(c.ip===d.host && (c.source||'')===(d.source||'') && c.label) label=c.label;});
    el.textContent=(d.host||'?')+(label?' ('+label+')':'');
  }catch(e){}
}
show();
})();
</script>"""

_LANDING = r"""<div class="wrap">
<div class="view-head"><h1>Console</h1></div>
<div class="grid"><a class="card" href="/device" style="text-decoration:none;color:inherit;display:block"><h3 style="margin:0 0 6px">Device controls</h3><div style="font-weight:600;color:var(--ink)">APN, network mode, operator, band, antenna</div></a><a class="card" href="/unlock" style="text-decoration:none;color:inherit;display:block"><h3 style="margin:0 0 6px">Carrier unlock</h3><div style="font-weight:600;color:var(--ink)">Read and clear the SIM / network lock</div></a><a class="card" href="/shell" style="text-decoration:none;color:inherit;display:block"><h3 style="margin:0 0 6px">Device shell</h3><div style="font-weight:600;color:var(--ink)">Root terminal (telnet / ADB / SSH)</div></a><a class="card" href="/fs" style="text-decoration:none;color:inherit;display:block"><h3 style="margin:0 0 6px">Files</h3><div style="font-weight:600;color:var(--ink)">Pull from or push files to the router</div></a><a class="card" href="/firmware" style="text-decoration:none;color:inherit;display:block"><h3 style="margin:0 0 6px">Firmware</h3><div style="font-weight:600;color:var(--ink)">Partitions, dump to Desktop</div></a><a class="card" href="/tr069" style="text-decoration:none;color:inherit;display:block"><h3 style="margin:0 0 6px">TR-069 / ACS</h3><div style="font-weight:600;color:var(--ink)">CWMP ACS, point the device</div></a><a class="card" href="/drivers" style="text-decoration:none;color:inherit;display:block"><h3 style="margin:0 0 6px">Drivers</h3><div style="font-weight:600;color:var(--ink)">USB ports for this unit</div></a></div></div>"""

_DEVICE = r"""<div class="wrap">
<div class="view-head">
<h1>Device</h1>
<div class="row"><span id="dst" class="hint"></span>
<button class="pri" onclick="loadStatus()">Refresh</button></div></div>

<div class="card"><h3>Find this device</h3>
<div class="row"><select id="link" style="width:auto"><option value="any">Any link (Wi-Fi / LAN / USB)</option><option value="wifi">Wi-Fi</option><option value="lan">LAN</option><option value="usb">USB RNDIS</option></select>
<button class="pri" onclick="devDiscover()">Discover on this network</button>
<button onclick="devEnter()">Enter shell (no upload)</button><span id="discst" class="hint"></span></div>
<div id="discsum" class="hint" style="margin-top:8px">Finds the unit at any IP on your LAN / Wi-Fi / USB, then reports its transport, nv tool, firmware and lock state. "Enter shell" starts a daemon the firmware already ships (native dropbear / telnetd / adbd) and reboots once to start it; nothing is uploaded.</div></div>

<div class="card"><h3>Router login</h3>
<div class="fgrid c2">
<div class="field"><label>Username</label><input id="login_user" placeholder="admin" value="admin"></div>
<div class="field"><label>Password</label><input id="login_pass" type="password" placeholder="router admin password" autocomplete="off"></div></div>
<div class="row" style="margin-top:12px"><button class="pri" onclick="doDevLogin()">Sign in</button>
<button onclick="doDevReset()">Reset lockout</button><span id="login_st" class="hint"></span></div>
<div class="hint" style="margin-top:8px">Sets the password used for firmware / APN / TR-069 / shell. Leave the desktop app empty and sign in here instead.</div></div>

<div class="card"><h3>Recovery</h3>
<div class="row"><button class="danger" onclick="doExitAmt()">Exit AMT (restore normal mode)</button><span id="amt_st" class="hint"></span></div>
<div class="hint" style="margin-top:8px">AMT is the modem manufacturing-test mode. In AMT the USB switches to acm,diag only (PID 0201), so RNDIS and the web UI disappear and the unit looks bricked. This sets the device back to normal mode (debug_enable=user), restoring rndis/adb/acm. It only works while the unit is still reachable; once fully in AMT after a reboot, recovery needs diag/QPST or EDL.</div></div>

<div class="card pad0" style="padding:0">
<table id="stat" data-keep><tr><td class="hint" style="padding:16px">Press Refresh to read the device.</td></tr></table></div>

<div class="grid">
<div class="card"><h3>APN</h3>
<div class="fgrid c2">
<div class="field"><label>Profile name</label><input id="apn_name" placeholder="profile name"></div>
<div class="field"><label>APN</label><input id="apn_apn" placeholder="e.g. internet"></div>
<div class="field"><label>Authentication</label><select id="apn_auth"><option value="0">no auth</option><option value="1">PAP</option><option value="2">CHAP</option></select></div>
<div class="field"><label>User (optional)</label><input id="apn_user" placeholder="user"></div>
<div class="field full"><label>Password (optional)</label><input id="apn_pass" placeholder="pass"></div></div>
<div class="row" style="margin-top:12px"><button class="pri" onclick="setApn()">Apply APN</button><span id="apn_st" class="hint"></span></div></div>

<div class="card"><h3>Network mode</h3>
<div class="field"><label>Radio access</label><select id="bearer"><option value="NETWORK_auto">Auto (2G/3G/4G)</option>
<option value="WCDMA_LTE">3G/4G (no 2G)</option>
<option value="GSM_WCDMA">2G/3G (no 4G)</option>
<option value="Only_LTE">4G / LTE only</option>
<option value="Only_WCDMA">3G only</option>
<option value="Only_GSM">2G only</option></select></div>
<div class="row" style="margin-top:12px"><button class="pri" onclick="setBearer()">Apply</button><span id="bearer_st" class="hint"></span></div></div>
</div>

<div class="card"><h3>Operator</h3>
<div class="fgrid c3">
<div class="field"><label>Operator (scan first)</label><select id="plmn" data-keep><option value="">(scan first)</option></select></div>
<div class="field"><label>RAT</label><input id="rat" placeholder="7 = LTE" value="7"></div>
<div class="field"><label>&nbsp;</label><div class="row"><button class="pri" onclick="selNet()">Select</button>
<button onclick="scanNet()">Scan</button>
<button onclick="diagNet()" title="read the firmware's real network-select goform from its web JS">Diagnose</button></div></div></div>
<div class="row" style="margin-top:12px"><span id="net_st" class="hint"></span></div>
<div id="scanres" class="hint" style="margin-top:6px" data-keep></div></div>

<div class="grid">
<div class="card"><h3>Band lock</h3>
<div class="row" style="justify-content:space-between;margin:0 0 10px"><span id="bandcount" class="hint">loading supported bands...</span><span id="banddev" class="hint"></span></div>
<div id="bandboxes" class="bandgrid"><span class="hint">loading supported bands...</span></div>
<div class="row" style="margin-top:14px"><button class="pri" onclick="setBand()">Lock selected</button>
<button onclick="clearBand()">Clear lock (all bands)</button><span id="band_st" class="hint"></span></div>
<div id="band_res" class="hint" style="margin-top:8px"></div></div>

<div class="card"><h3>Antenna / Tx power</h3>
<div class="fgrid c2">
<div class="field"><label>Antenna</label><select id="ant"><option value="0">Auto</option><option value="1">Internal</option><option value="2">External</option></select></div>
<div class="field"><label>Tx power (optional)</label><input id="txp" placeholder="lte_txpower"></div></div>
<div class="row" style="margin-top:12px"><button class="pri" onclick="setAnt()">Apply</button><span id="ant_st" class="hint"></span></div></div>
</div>

<div class="card"><h3>SIM / login lock code</h3>
<div class="fgrid c2">
<div class="field"><label>Lock code</label><input id="lock" placeholder="lock code"></div></div>
<div class="row" style="margin-top:12px"><button class="pri" onclick="setLock()">Set lock code</button><span id="lock_st" class="hint"></span></div></div>
</div>
<script>
async function post(u,b){var r=await fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})});return r.json();}
function mark(id,d,okmsg){var s=document.getElementById(id);if(d.ok){s.innerHTML=' <span class=ok>'+(okmsg||'ok')+'</span>';}else{s.innerHTML=' <span class=bad>'+((d.error||'failed')+'').replace(/</g,'&lt;')+'</span>';}}
async function loadStatus(){var s=document.getElementById('dst');s.textContent=' reading...';
  var d=await post('/api/dev/status',{});if(!d.ok){s.innerHTML=' <span class=bad>'+(d.error||'failed')+'</span>';return;}s.textContent='';
  var rows=d.rows||[];var t='';rows.forEach(function(r){t+='<tr><td style="width:150px;color:var(--muted);text-transform:uppercase;font-size:11px;letter-spacing:.5px">'+r[0]+'</td><td><b>'+(r[1]||'-')+'</b></td></tr>';});
  document.getElementById('stat').innerHTML=t||'<tr><td class=sub style=padding:14px>no data</td></tr>';}
async function setApn(){mark('apn_st',{ok:0,error:'...'});var $=function(i){return document.getElementById(i).value;};var d=await post('/api/dev/apn',{name:$('apn_name'),apn:$('apn_apn'),auth:$('apn_auth'),user:$('apn_user'),password:$('apn_pass')});mark('apn_st',d,'APN set');}
async function setBearer(){var d=await post('/api/dev/bearer',{preference:document.getElementById('bearer').value});mark('bearer_st',d,'applied');}
async function scanNet(){var s=document.getElementById('scanres');s.textContent=' scanning (can take 30-60s)...';
  var d=await post('/api/dev/network',{op:'scan'});if(!d.ok){s.innerHTML=' <span class=bad>'+(d.error||'failed')+'</span>';return;}
  var list=d.operators||[];var sel=document.getElementById('plmn');sel.innerHTML='';
  if(!list.length){s.textContent=' no operators returned (raw: '+(d.raw||'')+')';return;}
  list.forEach(function(o){var op=document.createElement('option');op.value=o.plmn;op.textContent=o.name+' ('+o.plmn+(o.stat?(' '+o.stat):'')+')';sel.appendChild(op);});
  s.textContent=' '+list.length+' operators';}
async function selNet(){var d=await post('/api/dev/network',{op:'select',plmn:document.getElementById('plmn').value,rat:document.getElementById('rat').value});mark('net_st',d,'selected');}
function esc2(s){return (s==null?'':(''+s)).replace(/[&<>]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;'}[c];});}
function bandList(a){return (a&&a.length)?a.map(function(x){return 'B'+x;}).join(', '):'none';}
async function loadBands(){var d=await post('/api/dev/bands',{});
  var sup=(d.ok&&d.bands&&d.bands.length)?d.bands:((d.ok&&d.supported&&d.supported.length)?d.supported:[1,2,3,5,7,8,20,28,38,40,41]);
  var locked=(d.ok&&d.locked)?d.locked:[];
  document.getElementById('bandboxes').innerHTML=sup.map(function(b){
    return '<label class="bandtile'+(locked.indexOf(b)>=0?' on':'')+'">'
      +'<input type="checkbox" value="'+b+'" onchange="bandCount()"'+(locked.indexOf(b)>=0?' checked':'')+'>'
      +'<span>B'+b+' <span class="mut" style="font-size:9px;font-weight:400">'
      +({1:'2100',2:'1900',3:'1800',5:'850',7:'2600',8:'900',12:'700',13:'700',17:'700',20:'800',25:'1900',26:'850',28:'700',30:'2300',38:'2600',39:'1900',40:'2300',41:'2500',66:'AWS-3',71:'600'}[b]||'')
      +'</span></span></label>';}).join('');
  var dv=document.getElementById('banddev');
  if(dv){if(!d.ok)dv.innerHTML='<span class=bad>read failed: '+esc2(d.error||'')+'</span>';
    else dv.innerHTML=(locked.length?('locked on device: <b>'+bandList(locked)+'</b>'):'device: <b>no band restriction</b>')
      +(d.state?' <span class=mut>state '+esc2(d.state)+'</span>':'');}
  bandCount();}
function bandCount(){var n=document.querySelectorAll('#bandboxes input:checked').length;
  var c=document.getElementById('bandcount');if(c)c.textContent=n?(n+' band'+(n>1?'s':'')+' selected'):'no bands selected (router keeps all)';
  [].slice.call(document.querySelectorAll('#bandboxes .bandtile')).forEach(function(t){
    t.classList.toggle('on',!!t.querySelector('input:checked'));});}
function selectedBands(){return [].slice.call(document.querySelectorAll('#bandboxes input:checked')).map(function(i){return i.value;}).join(',');}
async function setBand(){var sel=selectedBands();if(!sel){mark('band_st',{ok:0,error:'tick at least one band'});return;}
  var s=document.getElementById('band_st');s.innerHTML=' <span class=mut>applying...</span>';
  var d=await post('/api/dev/band',{op:'set',band_list:sel});
  if(!d.ok){mark('band_st',{ok:0,error:d.error||('device replied: '+(d.reply||'no reply'))});loadBands();return;}
  if(d.verified)mark('band_st',{ok:1},'locked to '+bandList((d.after||{}).locked));
  else mark('band_st',{ok:0,error:'device did not confirm - it reports '+bandList((d.after||{}).locked)});
  loadBands();}
async function clearBand(){var s=document.getElementById('band_st');s.innerHTML=' <span class=mut>clearing...</span>';
  var d=await post('/api/dev/band',{op:'clear'});
  if(!d.ok){mark('band_st',{ok:0,error:d.error||('device replied: '+(d.reply||'no reply'))});loadBands();return;}
  if(d.verified)mark('band_st',{ok:1},'lock cleared - all bands allowed');
  else mark('band_st',{ok:0,error:'device still reports '+bandList((d.after||{}).locked)});
  loadBands();}
async function setAnt(){var d=await post('/api/dev/antenna',{only_antenna:document.getElementById('ant').value,lte_txpower:document.getElementById('txp').value});mark('ant_st',d,'applied');}
async function setLock(){var d=await post('/api/dev/loginlock',{lock_code:document.getElementById('lock').value});mark('lock_st',d,'set');}
async function devDiscover(){var s=document.getElementById('discst');s.textContent=' scanning local subnets...';
  var d=await post('/api/device/discover',{link:(document.getElementById('link')||{}).value||'any'});if(!d.ok){s.innerHTML=' <span class=bad>'+((d.error||'not found')+'').replace(/</g,'&lt;')+'</span>';return;}
  var p=d.profile||{},m=d.summary||{};
  s.innerHTML=' <span class=ok>found '+d.host+'</span>';
  document.getElementById('discsum').innerHTML='web: <b>'+((p.web_endpoint)||'-')+'</b> &middot; shell: <b>'+((p.shell_transport)||'none')+'</b>'+
    ' ('+((p.shell_login)||'-')+') &middot; nv: <b>'+((p.nv_cmd)||'none')+'</b> &middot; firmware: <b>'+((p.firmware)||'-')+'</b>'+
    ' &middot; locked: <b>'+(p.locked?'yes':'no')+'</b>'+((m.notes&&m.notes.length)?('<br>'+m.notes.join('; ')):'');
  loadStatus();}
async function devEnter(){var s=document.getElementById('discst');
  s.innerHTML=' <span class=mut>entering (may reboot the device, up to ~2.5 min)...</span>';
  var d=await post('/api/shell/enter',{});
  if(d.ok)s.innerHTML=' <span class=ok>'+d.transport+' shell ready'+(d.bootstrapped?' (native daemon started, rebooted)':'')+'</span>';
  else s.innerHTML=' <span class=bad>'+((d.error||'failed')+'').replace(/</g,'&lt;')+'</span>';}
async function doDevLogin(){var st=document.getElementById('login_st');st.textContent=' signing in...';
  try{var r=await (await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({username:(document.getElementById('login_user').value||'admin'),password:document.getElementById('login_pass').value})})).json();
    if(r&&r.ok){st.innerHTML=' <span class=ok>signed in</span>';document.getElementById('login_pass').value='';loadStatus();}
    else st.innerHTML=' <span class=bad>'+( (r&&r.error) || 'login failed' )+'</span>';}catch(e){st.innerHTML=' <span class=bad>error</span>';}}
async function doDevReset(){var st=document.getElementById('login_st');st.textContent=' resetting...';
  try{var r=await (await fetch('/api/login/reset',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})).json();
    st.innerHTML=r&&r.ok?' <span class=ok>lockout cleared</span>':' <span class=bad>'+( (r&&r.error)||'failed')+'</span>';}catch(e){st.innerHTML=' <span class=bad>error</span>';}}
async function doExitAmt(){if(!confirm('Set the device back to normal mode (debug_enable=user)? This restores RNDIS/web. Run it while the unit is still reachable.'))return;
  var s=document.getElementById('amt_st');s.textContent=' restoring...';
  var d=await post('/api/dev/devmode',{mode:'user'});
  s.innerHTML=d&&d.ok?' <span class=ok>normal mode set; reconnect USB if needed</span>':' <span class=bad>'+( (d&&d.error)||'failed')+'</span>';}
loadStatus();loadBands();
</script>"""

_UNLOCK = r"""<div class="wrap">
<div class="view-head"><h1>Carrier unlock</h1></div>
<div class="sub" style="margin:-4px 0 16px">Reads the SIM/network lock state over a root shell and, in one click, clears it so the router accepts any operator's SIM. Works across the ZLT S20 family: lock flags and the unlock password are read from the device, not hardcoded.</div>
<div id="dcache" class="sub" style="margin:-6px 0 12px"></div>

<div class="card">
<div class="cardhead"><h3 style="margin:0">Status</h3><button id="refresh" onclick="loadStatus()">Refresh</button></div>
<div id="verdict" data-keep style="font:600 18px var(--mono);padding:6px 0 10px">checking...</div>
<div class="fgrid c3" style="margin-top:4px">
<div class="field"><label>Operator</label><div style="font:600 13px var(--mono);color:var(--ink)"id="v_op">-</div></div>
<div class="field"><label>PLMN</label><div style="font:600 13px var(--mono);color:var(--ink)"id="v_plmn">-</div></div>
<div class="field"><label>SIM state (CPIN)</label><div style="font:600 13px var(--mono);color:var(--ink)"id="v_cpin">-</div></div>
</div>
<div class="subpanel" style="margin-top:12px"><div class="mono" id="flags" data-keep style="font-size:12px;color:var(--muted);white-space:pre-wrap">-</div></div>
</div>

<div class="card">
<div class="cardhead"><h3 style="margin:0">Unlock</h3></div>
<div class="sub" style="margin-bottom:12px">Clears <code>tz_lock_sim</code>, <code>use_lock_net</code>, <code>tz_lock_plmn_state</code>, the locked-PLMN list and related flags, then <code>nv save</code>. Idempotent and safe to run when already unlocked.</div>
<button class="pri" id="btn" onclick="doUnlock()">Unlock (accept any SIM)</button>
<span id="ust" class="mut" style="margin-left:10px"></span>
<div class="subpanel" id="steps" data-keep style="margin-top:12px;display:none;font:12px var(--mono);white-space:pre-wrap"></div>
</div>
</div>
<script>
async function post(u,b){var r=await fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})});return r.json();}
function esc(s){return (s==null?'':(''+s)).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
function render(s){
  var v=document.getElementById('verdict');
  var dc=document.getElementById('dcache'),btn=document.getElementById('btn');
  var live=(s.live!==false);
  if(dc){
    if(live)dc.innerHTML='<span class=ok>live</span> <span class=mut>'+esc(s.host||'device')+'</span>';
    else{var when=s.cached_at?new Date(s.cached_at*1000).toLocaleString():'';
      dc.innerHTML='<span class=bad>'+(s.cached?'offline - last saved reading':'not connected')+'</span> '
        +'<span class=mut>'+esc(s.host||'')+(when?' from '+when:'')+(s.error?' - '+esc(s.error):'')+'</span>';}
  }
  if(btn)btn.disabled=!live;
  if(s.error&&s.flags===undefined){v.textContent='error: '+s.error;v.style.color='var(--bad)';return;}
  v.textContent=s.verdict||(s.locked?'locked':'unlocked');v.style.color=s.locked?'var(--bad)':'var(--ok)';
  document.getElementById('v_op').textContent=s.operator||'-';
  document.getElementById('v_plmn').textContent=s.plmn||'-';
  document.getElementById('v_cpin').textContent=(s.cpin||'-').replace('+CPIN:','').trim()||'-';
  var fl=s.flags||{};var t=Object.keys(fl).map(function(k){return k+' = '+(fl[k]===''?'(unset)':fl[k]);}).join('\n');
  document.getElementById('flags').textContent=t+'\nCOPS: '+(s.cops||'-');
}
async function loadStatus(){
  document.getElementById('verdict').textContent='checking...';document.getElementById('verdict').style.color='var(--muted)';
  var d=await post('/api/unlock/status',{});render(d);
}
async function doUnlock(){
  var b=document.getElementById('btn');if(b.disabled)return;b.disabled=true;
  var u=document.getElementById('ust');u.textContent='unlocking...';u.className='mut';
  var st=document.getElementById('steps');
  var d=await post('/api/unlock/do',{});
  b.disabled=false;
  if(d.error){u.textContent='failed: '+d.error;u.className='bad';st.style.display='none';render(d);return;}
  u.textContent=d.ok?'done - unit is open':'ran, but still reports locked';u.className=d.ok?'ok':'bad';
  st.style.display='';st.textContent=(d.steps||[]).join('\n')+(d.saved?'\n(saved to NV)':'\n(WARNING: nv save failed)');
  render(d.after||{});
}
loadStatus();
</script>"""

_FILES = r"""<div class="wrap">
<div class="view-head"><h1>Files</h1></div>
<div class="sub" style="margin:-4px 0 14px">One panel, two directions: pull files off the router or push one to it. Transfers go over TFTP/wget on the device, so nothing extra is needed on the unit.</div>
<div class="card">
<div class="cardhead"><h3 style="margin:0">Transfer</h3>
<span class="row" style="gap:8px;align-items:center">
<select id="fsmode" onchange="fsMode()">
<option value="down" selected>Download from router</option>
<option value="up">Upload to router</option>
</select>
<span id="fsmodehint" class="hint">click a folder to open it, a file to pull it to your Desktop</span></span></div>

<div id="pane_down">
<div class="row" style="gap:8px;align-items:center;margin-bottom:10px">
<button id="up" onclick="up()" title="Parent folder">Up</button>
<input id="path" value="/" onkeydown="if(event.key==='Enter')go()" style="flex:1;font-family:var(--mono)">
<button class="pri" onclick="go()">Go</button>
</div>
<div id="fst" class="sub" style="margin:0 0 8px">loading...</div>
<div class="scroll" style="max-height:52vh"><table id="tbl" data-keep style="width:100%;border-collapse:collapse"><tbody></tbody></table></div>
</div>

<div id="pane_up" style="display:none">
<div class="fgrid c3">
<div class="field"><label>File</label><input id="upfile" type="file"></div>
<div class="field"><label>Target folder</label><input id="updir" value="/tmp" placeholder="/tmp" style="font-family:var(--mono)"></div>
<div class="field"><label>Save as (optional)</label><input id="upas" placeholder="keep the file name"></div>
</div>
<div class="row" style="margin-top:12px"><button class="pri" onclick="uploadFile()">Upload to router</button><span id="upst" class="hint"></span></div>
<div class="hint" style="margin-top:8px">The device fetches the file from this app with its own <code>wget</code>, so nothing extra is needed on the router, and the size is read back to confirm it arrived whole. The folder must already exist (e.g. <code>/tmp</code>, <code>/mnt/userdata</code>).</div>
</div>
</div>
</div>
<script>
async function post(u,b){var r=await fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})});return r.json();}
var CUR='/';
function fsMode(){
  var up=document.getElementById('fsmode').value==='up';
  document.getElementById('pane_down').style.display=up?'none':'';
  document.getElementById('pane_up').style.display=up?'':'none';
  document.getElementById('fsmodehint').textContent=up
    ?'pick a file here, then say where it goes on the router'
    :'click a folder to open it, a file to pull it to your Desktop';
  if(up){var d=document.getElementById('updir');if(!d.value||d.value==='/tmp')d.value=CUR||'/tmp';}
}
async function uploadFile(){
  var inp=document.getElementById('upfile'),st=document.getElementById('upst');
  var f=inp.files&&inp.files[0];
  if(!f){st.innerHTML='<span class=bad>choose a file first</span>';return;}
  var dir=(document.getElementById('updir').value||CUR||'/').trim();
  var as=(document.getElementById('upas').value||'').trim();
  if(dir.charAt(0)!=='/'){st.innerHTML='<span class=bad>target folder must start with /</span>';return;}
  st.innerHTML='<span class=mut>sending '+esc(f.name)+' ('+fmtSize(String(f.size))+') ...</span>';
  var r;
  try{r=await fetch('/local/'+encodeURIComponent(f.name),{method:'PUT',
    headers:{'Content-Type':'application/octet-stream'},body:f});}
  catch(e){st.innerHTML='<span class=bad>local send failed: '+esc(e)+'</span>';return;}
  if(!r.ok){st.innerHTML='<span class=bad>local stage refused ('+r.status+')</span>';return;}
  st.innerHTML='<span class=mut>device is fetching it ...</span>';
  var d=await post('/api/fs/push',{name:f.name,dir:dir,as:as});
  if(!d.ok){st.innerHTML='<span class=bad>'+esc(d.error||'upload failed')+(d.out?(' - '+esc(d.out)):'')+'</span>';load(dir);return;}
  if(d.verified)st.innerHTML='<span class=ok>saved to '+esc(d.remote)+' ('+fmtSize(String(d.device_size))+' verified)</span>';
  else st.innerHTML='<span class=bad>saved to '+esc(d.remote)+' but size differs (device '+(d.device_size==null?'unknown':d.device_size)+' vs local '+d.local_size+')</span>';
  load(dir);
}
function esc(s){return (s+'').replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
function parent(p){p=(p||'/').replace(/\/+$/,'');var i=p.lastIndexOf('/');return i<=0?'/':p.slice(0,i);}
function fmtSize(s){var n=parseInt(s,10);if(isNaN(n))return '';if(n<1024)return n+' B';if(n<1048576)return (n/1024).toFixed(1)+' K';return (n/1048576).toFixed(1)+' M';}
async function load(path){
  CUR=path||'/';document.getElementById('path').value=CUR;
  var st=document.getElementById('fst');st.textContent='loading '+CUR+' ...';
  var d=await post('/api/fs/list',{path:CUR});
  var tb=document.querySelector('#tbl tbody');tb.innerHTML='';
  if(!d.ok){st.innerHTML='<span class=bad>'+esc(d.error||'cannot list')+'</span>';return;}
  var ents=(d.entries||[]).slice().sort(function(a,b){var ad=a.dir?1:0,bd=b.dir?1:0;if(ad!==bd)return bd-ad;return a.name<b.name?-1:1;});
  st.textContent=ents.length+' items in '+CUR;
  ents.forEach(function(e){
    if(e.name==='.')return;
    var isUp=(e.name==='..');
    var exec=/x/.test((e.mode||'').slice(1,10));
    var col=e.dir?'#6fb3ff':(exec?'#86d98f':'var(--ink)');
    var icon=e.dir?'▸ ':(exec?'∙ ':'  ');
    var tr=document.createElement('tr');tr.style.borderBottom='1px solid var(--line)';
    var name='<span style="color:'+col+';cursor:pointer;font-family:var(--mono);font-weight:'+(e.dir?600:400)+'">'+icon+esc(e.name)+'</span>';
    var dl=isUp?'':'<button style="padding:2px 9px;font-size:11px" data-p="'+esc(e.full)+'" data-d="'+(e.dir?1:0)+'">Download</button>';
    tr.innerHTML='<td style="padding:4px 8px">'+name+'</td>'
      +'<td style="padding:4px 8px;color:var(--muted);font-size:12px;text-align:right;white-space:nowrap">'+(e.dir?'':fmtSize(e.size))+'</td>'
      +'<td style="padding:4px 8px;text-align:right">'+dl+'</td>';
    tr.querySelector('span').onclick=function(){
      if(e.dir)load(isUp?parent(CUR):e.full);else pull(e.full,0);};
    var b=tr.querySelector('button');
    if(b)b.onclick=function(){pull(b.getAttribute('data-p'),b.getAttribute('data-d')==='1');};
    tb.appendChild(tr);
  });
}
function up(){load(parent(CUR));}
function go(){load(document.getElementById('path').value||'/');}
async function pull(path,dir){
  var st=document.getElementById('fst');st.innerHTML='downloading '+esc(path)+' ...';
  var d=await post('/api/fs/pull',{path:path,dir:dir?1:0});
  if(d.ok)st.innerHTML='<span class=ok>saved '+fmtSize(d.bytes)+' &rarr; '+esc(d.path)+'</span>';
  else st.innerHTML='<span class=bad>'+esc(d.error||'download failed')+'</span>';
}
load('/');
</script>"""

# The solver's own page: the planner over /ws/solve, nothing else. It shares the
# recipes and the memory file with Auto solve on the shell page, so it is a
# second view of one engine, not a second engine.
_SOLVER = r"""<div class="wrap solverview">
<div class="sh-head">
<h1>Solver <span class="tag" id="host" style="vertical-align:middle">...</span></h1>
<div class="sh-status"><span class="connpill is-off" id="aipill">offline</span></div>
</div>
<div class="sub">Ask this unit what it allows before anything is tried. Same recipes, same memory and the
same rule as Auto solve: a transport only counts once a command ran on it.</div>

<div class="ai">
<div class="ai-log" id="ailog"></div>
<div class="ai-row">
<input id="aiin" autocomplete="off" placeholder="recon, plan, solve, why, learn, help"
 onkeydown="if(event.key==='Enter'){event.preventDefault();aiSend();}">
<button class="pri" onclick="aiSend()" title="Send to the planner: same recipes and memory as Auto solve">Send</button>
<button onclick="aiClear()" title="Clear this transcript">Clear</button>
</div>
<div class="ai-keys"><code>recon</code><code>plan</code><code>solve</code><code>why</code>
<code>build</code><code>learn</code><code>forget</code><code>status</code><code>help</code></div>
</div>
</div>
<script>
var AI=null;
function aiPill(t,c){var p=document.getElementById('aipill');if(!p)return;
  p.textContent=t;p.className='connpill '+(c||'is-off');}
function aiLog(t){var l=document.getElementById('ailog');if(!l)return;
  l.textContent+=(l.textContent?'\n':'')+t;l.scrollTop=l.scrollHeight;}
function aiClear(){var l=document.getElementById('ailog');if(l)l.textContent='';}
function aiConnect(){
  if(AI&&(AI.readyState===0||AI.readyState===1))return;
  aiPill('connecting','is-busy');
  var ws=new WebSocket((location.protocol==='https:'?'wss':'ws')+'://'+location.host+'/ws/solve');
  AI=ws;
  ws.onopen=function(){aiPill('ready','is-on');};
  ws.onmessage=function(e){if(typeof e.data!=='string')return;
    if(e.data===''){aiPill('ready','is-on');return;}aiLog(e.data);};
  ws.onclose=function(){if(AI===ws)AI=null;aiPill('offline','is-off');};
  ws.onerror=function(){try{ws.close();}catch(x){}};
}
function aiPush(t,tries){
  aiConnect();
  if(AI&&AI.readyState===1){aiLog('> '+t);aiPill('thinking','is-busy');AI.send(t);return;}
  if((tries||0)>=6){aiPill('offline','is-off');
    aiLog('(no socket to the solver; press Send again)');return;}
  setTimeout(function(){aiPush(t,(tries||0)+1);},400);
}
function aiSend(){
  var i=document.getElementById('aiin');if(!i)return;
  var t=i.value.trim();if(!t)return;i.value='';aiPush(t,0);
}
fetch('/api/host').then(r=>r.json()).then(d=>document.getElementById('host').textContent=d.host);
aiConnect();
document.getElementById('aiin').focus();
</script>"""

_SHELL = r"""<div class="wrap shellview">
<div class="sh-head">
<h1>Shell <span class="tag" id="host" style="vertical-align:middle">...</span></h1>
<div class="sh-status">
<span class="pill" id="linklbl" style="display:none"></span>
<span class="connpill is-off" id="connpill">offline</span>
</div>
</div>

<div class="sh-bar">
<div class="sh-field"><label for="stype">Transport</label>
<select id="stype" onchange="stypeChange()" title="Root shell transport">
<option value="telnet" selected>telnet (root)</option>
<option value="adb">ADB (root, no password)</option>
<option value="ssh">SSH</option></select></div>
<button class="pri" id="recon" onclick="userConnect()">Reconnect</button>
<button id="enbtn" onclick="enableShell()" title="Set the persisted daemon flag and reboot (survives future reboots)">Enable telnet (reboot)</button>
<button id="bootbtn" onclick="bootstrapBox()" title="Last resort on a build with no daemon at all: one whitelist-injection POST to start a root shell. Reboots the unit, writes only /tmp, runs once per device and only when you click this">Bootstrap (injection)</button>
<button id="vecbtn" onclick="listVectors()" title="Show every injection channel this toolkit knows and what each one leaves behind; the bootstrap walks them in this order until a shell answers">Vectors</button>
<button id="patchbtn" onclick="patchBox()" title="Install the vendor files this firmware's boot hooks call but this build omits, then set the flags they read">Patch box...</button>
<button id="unpatchbtn" onclick="unpatchBox()" title="Delete everything Patch box installed and put every flag back to the value it read before: the unit returns to the state the manufacturer shipped">Unpatch box...</button>
<button id="solvebtn" onclick="solveBox()" title="Recon this unit, then try every way in it allows - safest first - and stop at the first transport that answers a real command. Reports the exact gap when none does">Auto solve</button>
<span class="grow"></span>
<span id="st" class="sub" style="margin:0"></span>
</div>

<div class="sh-term">
<div id="term"></div>
<button class="sh-clear" onclick="termClear()" title="Clear screen (keeps the session)">Clear</button>
</div>

<div class="sh-foot">
<span>Select text to copy</span><span>&middot;</span>
<span><span class="kbd">Ctrl+Shift+V</span> or right-click to paste</span><span>&middot;</span>
<span><span class="kbd">Ctrl+F</span> find</span><span>&middot;</span>
<span>scrollback is kept when you leave and return</span>
</div>
</div>
<link rel="stylesheet" href="/vendor/xterm.css">
<script src="/vendor/xterm.js"></script>
<script src="/vendor/xterm-addon-fit.js"></script>
<script>
var BUFKEY='wrice:shellbuf:'+((window.__DEV__)||'');
var term=new Terminal({cursorBlink:true,scrollback:10000,
  fontFamily:'"Cascadia Mono","JetBrains Mono","Consolas",monospace',fontSize:13,
  theme:{background:'#0b0d10',foreground:'#b7c0b9',cursor:'#9aa7a0',selectionBackground:'#2b4f4a'}});
var fit=new FitAddon.FitAddon();term.loadAddon(fit);
term.open(document.getElementById('term'));
function doFit(){try{fit.fit();}catch(e){}}
doFit();window.addEventListener('resize',doFit);
try{var ro=new ResizeObserver(function(){doFit();});ro.observe(document.getElementById('term'));}catch(e){}

// scrollback survives leaving and returning to the view
var RING='';
function ringAdd(s){RING+=s;if(RING.length>80000)RING=RING.slice(RING.length-80000);}
(function(){try{var prev=sessionStorage.getItem(BUFKEY);if(prev){term.write(prev);RING=prev;
  term.write('\r\n\x1b[2m-- previous session output restored --\x1b[0m\r\n');}}catch(e){}})();
window.addEventListener('beforeunload',function(){try{sessionStorage.setItem(BUFKEY,RING);}catch(e){}});

var WS=null,retry=0,want=true,dec=(window.TextDecoder?new TextDecoder():null);
// one place maps a state to the pill's label + colour class, so the status
// dot and text never drift apart
function setConn(state){var p=document.getElementById('connpill');if(!p)return;
  var m={connected:['connected','is-on'],connecting:['connecting...','is-busy'],
    reconnecting:['reconnecting...','is-warn'],offline:['offline','is-off'],
    noshell:['no shell','is-off']}[state]||['offline','is-off'];
  p.textContent=m[0];p.className='connpill '+m[1];p.style.color='';}
function userConnect(){retry=0;want=true;connect();}
function connect(){
  want=true;
  if(WS){try{WS.onclose=null;WS.close();}catch(e){}WS=null;}
  document.getElementById('st').textContent='';
  setConn(retry?'reconnecting':'connecting');
  // the box and its link are fixed for this console (chosen in the desktop
  // app); only the transport is a choice, so that is all the socket needs
  var q='?transport='+encodeURIComponent(document.getElementById('stype').value);
  var ws=new WebSocket((location.protocol==='https:'?'wss':'ws')+'://'+location.host+'/ws/shell'+q);
  ws.binaryType='arraybuffer';WS=ws;
  ws.onopen=function(){retry=0;setConn('connected');doFit();term.focus();
    setTimeout(function(){if(WS===ws&&ws.readyState===1){
      // colourise ls (dirs/files/executables) for this session, then show a prompt
      ws.send("alias ls='ls --color=auto' ll='ls -la --color=auto' 2>/dev/null\r");
    }},300);};
  ws.onmessage=function(e){if(typeof e.data==='string'){
      if(e.data.charAt(0)==='\x01'){try{var m=JSON.parse(e.data.slice(1));
          if(m.fatal){want=false;setConn('offline');
            if(m.message)term.write('\r\n\x1b[31m[shell] '+m.message+'\x1b[0m\r\n');}
        }catch(x){}return;}
      term.write(e.data);ringAdd(e.data);}
    else{var u=new Uint8Array(e.data);term.write(u);ringAdd(dec?dec.decode(u):'');}};
  ws.onclose=function(){if(WS!==ws)return;WS=null;if(!want){setConn('offline');return;}
    retry++;
    if(retry>8){want=false;setConn('offline');
      term.write('\r\n\x1b[2m-- stopped reconnecting; press Reconnect to retry --\x1b[0m\r\n');return;}
    setConn('reconnecting');setTimeout(function(){if(want)connect();},Math.min(1000*retry,6000));};
  ws.onerror=function(){try{ws.close();}catch(e){}};
}
term.onData(function(d){if(WS&&WS.readyState===1)WS.send(d);});

// copy on select; paste via Ctrl/Cmd+Shift+V or right-click; find via Ctrl+F
term.onSelectionChange(function(){var s=term.getSelection();
  if(s&&navigator.clipboard)navigator.clipboard.writeText(s).catch(function(){});});
async function pasteClip(){try{var t=await navigator.clipboard.readText();
  if(t&&WS&&WS.readyState===1)WS.send(t);}catch(e){}}
term.attachCustomKeyEventHandler(function(ev){
  if(ev.type!=='keydown')return true;
  var mod=ev.ctrlKey||ev.metaKey;
  if(mod&&ev.shiftKey&&ev.code==='KeyV'){pasteClip();return false;}
  if(mod&&ev.shiftKey&&ev.code==='KeyC'){var s=term.getSelection();
    if(s&&navigator.clipboard)navigator.clipboard.writeText(s);return false;}
  if(mod&&!ev.shiftKey&&ev.code==='KeyF'){ev.preventDefault();openFind();return false;}
  return true;});
document.getElementById('term').addEventListener('contextmenu',function(ev){ev.preventDefault();pasteClip();});

function openFind(){var q=prompt('Find in terminal:');if(q)findInBuf(q);}
function findInBuf(q){var buf=term.buffer.active,ql=q.toLowerCase();
  for(var i=buf.length-1;i>=0;i--){var ln=buf.getLine(i);
    if(ln&&ln.translateToString(true).toLowerCase().indexOf(ql)>=0){
      term.scrollToLine(Math.max(0,i-2));return;}}
  term.write('\r\n\x1b[2m-- not found: '+q.replace(/[\x00-\x1f<>]/g,'')+' --\x1b[0m\r\n');}

function termClear(){term.clear();RING='';try{sessionStorage.removeItem(BUFKEY);}catch(e){}
  if(WS&&WS.readyState===1)WS.send('\r');term.focus();}
async function post(u,b){var r=await fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})});return r.json();}
async function loadMethods(){try{var d=await (await fetch('/api/shell/methods')).json();
  // show the link this box is reached over, plus the auto-recommended transport
  var ll=document.getElementById('linklbl');
  if(ll){var bits=[];if(d.link)bits.push(d.link);
    if(d.recommended)bits.push('best: '+d.recommended+(d.rtt!=null?' '+d.rtt+'ms':''));
    if(bits.length){ll.textContent=bits.join(' · ');ll.style.display='';}else ll.style.display='none';}
  document.getElementById('st').textContent='';
  // auto-discovery: disable shell transports this box can't give
  var ob=d.obtainable||{};
  ['telnet','adb','ssh'].forEach(function(t){
    var o=document.querySelector('#stype option[value="'+t+'"]');if(o)o.disabled=!ob[t];});
  window.__hasShell=!!d.has_shell;
  // The one-shot injection is the only lever left on a daemon-less build, so
  // show whether it is still available rather than letting the click fail.
  var bb=document.getElementById('bootbtn');
  if(bb){bb.disabled=!!d.injection_attempted;
    bb.title=d.injection_attempted?'Injection already attempted once on this device in this session; restart the app or switch device to try again':'Last resort on a build with no daemon at all: one whitelist-injection POST to start a root shell. Reboots the unit, writes only /tmp, runs once per device and only when you click this';}
  if(!d.has_shell){
    document.getElementById('recon').disabled=true;
    document.getElementById('enbtn').disabled=true;
    document.getElementById('patchbtn').disabled=true;
    document.getElementById('stype').disabled=true;
    setConn('noshell');
    term.write('\r\n\x1b[33m[shell] '+((d.no_shell_reason||'no root shell on this device')+'').replace(/[<>]/g,'')+'.\x1b[0m\r\n');
    term.write('\x1b[2mDevice reads and unlock still work over the web API.\x1b[0m\r\n');
    if(d.injection_attempted)term.write('\x1b[2mThe injection bootstrap was already tried once on this device.\x1b[0m\r\n');
    else term.write('\x1b[2mThis variant ships no daemon; click Bootstrap (injection) to try once through the web API.\x1b[0m\r\n');
    return false;
  }
  // if the selected transport got disabled, fall to the first obtainable one
  var st=document.getElementById('stype');
  if(st.selectedOptions[0]&&st.selectedOptions[0].disabled){
    var first=[].slice.call(st.options).filter(function(o){return !o.disabled;})[0];
    if(first)st.value=first.value;}
  syncEnableLabel();
  return true;
}catch(e){return true;}}
loadMethods().then(function(ok){if(ok)userConnect();});
// land on the shell: focus the terminal on open and whenever the view returns
setTimeout(function(){term.focus();},120);
document.getElementById('term').addEventListener('mousedown',function(){setTimeout(function(){term.focus();},0);});
document.addEventListener('visibilitychange',function(){if(!document.hidden){
  if(!WS&&window.__hasShell!==false)userConnect();term.focus();}});
window.addEventListener('pageshow',function(){term.focus();});
async function bootstrapBox(){
  var msg='Bootstrap this box by injection?\n\nThis is the last resort for a build with no daemon at all (no telnetd, no adbd, secure-login unimplemented). It sends ONE REMOVE_WHITE_SITE request that starts a root shell, which reboots the unit and briefly drops the link.'
    +'\n\nIt writes only to /tmp, touches no persisted setting, and is attempted once per device in this session. A transport is reported only after a real command ran over it.';
  if(!confirm(msg)){term.write('\r\n[bootstrap] cancelled.\r\n');term.focus();return;}
  term.write('\r\n[bootstrap] sending the single injection...\r\n');
  var d=await post('/api/shell/bootstrap',{});
  (d.attempts||[]).forEach(function(a){term.write('\x1b[2m  '+String(a.goform)+' . '+String(a.field)+' -> '+String(a.result)+'  ('+String(a.changes||'')+')\x1b[0m\r\n');});
  if(d.ok){term.write('\x1b[32m[bootstrap] '+String(d.transport||'shell')+' up and verified'+(d.vector?' via '+d.vector:'')+'\x1b[0m\r\n');userConnect();}
  else{term.write('\x1b[31m[bootstrap] failed: '+String(d.error||'unknown').replace(/[<>]/g,'')+'\x1b[0m\r\n');
    if(String(d.error||'').indexOf('already attempted')>=0){var bb=document.getElementById('bootbtn');
      if(bb){bb.disabled=true;bb.title='Injection already attempted once on this device in this session';}}}
  term.focus();
}
async function unpatchBox(){
  var msg='Return this unit to how it shipped?\n\nEvery file Patch box installed is deleted and every flag it set goes back to the value it read first. Patch keeps that record on the unit, so this is exact rather than a guess.'
    +'\n\nWith the files gone and the flags restored, the box boots exactly as the manufacturer built it. Its telnet/ssh daemons are stopped now, and the terminal will go quiet.';
  if(!confirm(msg)){term.write('\r\n[unpatch] cancelled.\r\n');term.focus();return;}
  term.write('\r\n[unpatch] restoring the unit to its shipped state...\r\n');
  var d=await post('/api/shell/unpatch',{});
  (d.log||[]).forEach(function(l){term.write('  '+String(l).replace(/[<>]/g,'')+'\r\n');});
  if(d.ok)term.write('\x1b[32m[unpatch] '+String(d.summary||'back to stock').replace(/[<>]/g,'')+'\x1b[0m\r\n');
  else term.write('\x1b[31m[unpatch] '+String(d.error||d.summary||'failed').replace(/[<>]/g,'')+'\x1b[0m\r\n');
  term.focus();
}
async function solveBox(){
  term.write('\r\n[solve] reading this unit, then trying every way in it allows...\r\n');
  var d=await post('/api/shell/solve',{});
  (d.log||[]).forEach(function(l){term.write('  '+String(l).replace(/[<>]/g,'')+'\r\n');});
  if(d.ok){term.write('\x1b[32m[solve] '+String(d.transport||'shell')+' up and verified\x1b[0m\r\n');userConnect();}
  else term.write('\x1b[31m[solve] '+String(d.error||'no way in found').replace(/[<>]/g,'')+'\x1b[0m\r\n');
  term.focus();
}
async function listVectors(){
  try{var d=await (await fetch('/api/shell/vectors')).json();
    if(!d.ok||!d.vectors){term.write('\r\n\x1b[31m[vectors] not available\x1b[0m\r\n');return;}
    term.write('\r\n\x1b[1m[vectors]\x1b[0m the bootstrap tries these in order until a shell answers:\r\n');
    d.vectors.forEach(function(v,i){term.write('  '+(i+1)+'. '+String(v.goform)+' . '+String(v.field)+'\r\n     \x1b[2m'+String(v.changes||'')+'\x1b[0m\r\n');});
    if(d.attempted)term.write('  \x1b[2m(injection already attempted once on this device in this session)\x1b[0m\r\n');
  }catch(e){term.write('\r\n\x1b[31m[vectors] '+String(e)+'\x1b[0m\r\n');}
  term.focus();
}
async function patchBox(){
  var msg='Patch this box?\n\nInstalls the vendor files this firmware\'s own boot scripts call but this build omits (telnetd, dropbear, rc.sshd), setting each path from the unit hooks rather than a model list, then sets the enable flags those hooks read and starts the daemons now.'
    +'\n\nThe files are the vendor binaries shipped in the app payload, unchanged and hash-checked on the unit. A build that already has them is left untouched.';
  if(!confirm(msg)){term.write('\r\n[patch] cancelled.\r\n');term.focus();return;}
  term.write('\r\n[patch] reading this unit boot hooks and installing what is missing...\r\n');
  var d=await post('/api/shell/patch',{});
  (d.log||[]).forEach(function(l){term.write('  '+String(l).replace(/[<>]/g,'')+'\r\n');});
  if(d.ok){term.write('\x1b[32m[patch] done: '+String(d.summary||'patched').replace(/[<>]/g,'')+'\x1b[0m\r\n');userConnect();}
  else term.write('\x1b[31m[patch] failed: '+String(d.error||'unknown').replace(/[<>]/g,'')+'\x1b[0m\r\n');
  term.focus();
}
function syncEnableLabel(){
  var t=document.getElementById('stype').value;
  document.getElementById('enbtn').textContent=(t==='adb'?'Enable ADB (reboot)':t==='ssh'?'Enable SSH (reboot)':'Enable telnet (reboot)');}
function stypeChange(){syncEnableLabel();userConnect();}
async function enableShell(){var t=document.getElementById('stype').value;
  term.write('\r\n[enable] setting the persisted '+t+' flag and rebooting the router (~2.5 min, it then stays on after boots)...\r\n');
  var d=await post('/api/shell/reboot',{transport:t});
  if(d.ok){term.write('[enable] '+(d.transport||t)+' is up; connecting...\r\n');userConnect();}
  else term.write('[enable] failed: '+((d.error||'unknown')+'').replace(/[<>]/g,'')+'\r\n');}
fetch('/api/host').then(r=>r.json()).then(d=>document.getElementById('host').textContent=d.host);
</script>"""

_FIRMWARE = r"""<div class="wrap">
<div class="view-head">
<h1>Firmware <span class="tag" id="host" style="vertical-align:middle">...</span></h1>
<div class="row stoolbar"><button class="pri" onclick="fwList()">List partitions</button>
<button id="btnDumpAll" onclick="fwDump('')" disabled>Dump all to Desktop</button><button class="pri" id="btnBackup" onclick="fwBackup()" disabled title="Dump every partition to a guarded, hash-verified backup folder (read-only on the device)">Back up all (guarded)</button><button id="btnVerify" onclick="fwVerify()" title="Re-hash the latest backup to confirm it is a valid restore point">Verify latest</button></div></div>
<div class="sub" style="margin:0 0 8px"><span id="fwconn" class="mut">root shell: not connected</span><span id="fwst"></span></div>
<div id="bklist" class="hint" style="margin:0 0 8px"></div>
<div id="bkprog" class="subpanel" style="display:none;margin:0 0 10px;font:12px var(--mono)"></div>
<div class="card pad0" style="padding:0;margin-top:6px"><table id="fwtbl" data-keep><tr><td class="sub" style="padding:16px">List partitions to begin. This opens a root shell on the device (connect it in Shell first if it needs a login), reads <code>/proc/mtd</code>, and streams each partition out as base64 to your Desktop.</td></tr></table></div>
</div>
<script>
async function post(u,b){var r=await fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})});return r.json();}
function setFwConn(on){var p=document.getElementById('fwconn');p.textContent=on?'root shell: ready':'root shell: not connected';p.style.color=on?'var(--ok)':'var(--muted)';
  document.getElementById('btnDumpAll').disabled=!on;document.getElementById('btnBackup').disabled=!on;}
async function ensureLineShell(){
  // Prefer ADB (root, no password); fall back to telnet (may hit TZ login).
  var d=await post('/api/shell/open',{transport:'adb'});
  if(!d.ok)d=await post('/api/shell/open',{transport:'telnet'});
  setFwConn(d.ok);return d.ok;}
async function fwList(){var s=document.getElementById('fwst');s.textContent=' opening root shell...';
  if(!await ensureLineShell()){s.innerHTML=' <span class=bad>could not open a root shell - connect it on the Shell page first (it may need a login)</span>';return;}
  s.textContent=' reading /proc/mtd...';var d=await post('/api/fw/list',{});if(!d.ok){s.innerHTML=' <span class=bad>'+(d.error||'failed')+'</span>';return;}
  if(!d.parts.length){setFwConn(false);s.innerHTML=' <span class=bad>0 partitions - the shell is likely at the "TZ login:" prompt, not root. Open the Shell tab and log in first, then retry.</span>';return;}
  s.textContent=' '+d.parts.length+' partitions';var t='<tr><th>Device</th><th>Name</th><th>Size</th><th></th></tr>';
  d.parts.forEach(function(p){t+='<tr><td><code>'+p.dev+'</code></td><td>'+p.name+'</td><td>'+(p.size/1024).toFixed(0)+' KB</td>'+
    '<td><button onclick="fwDump(\''+p.dev+'\')">Dump</button></td></tr>';});
  document.getElementById('fwtbl').innerHTML=t;}
async function fwDump(dev){var s=document.getElementById('fwst');
  if(!await ensureLineShell()){s.innerHTML=' <span class=bad>no root shell</span>';return;}
  s.textContent=' dumping '+(dev||'all')+' (base64 stream, can be slow)...';
  var d=await post('/api/fw/dump',{dev:dev});if(!d.ok){s.innerHTML=' <span class=bad>'+(d.error||'failed')+'</span>';return;}
  s.innerHTML=' <span class=ok>saved to Desktop: '+d.result.map(function(r){return r.error?(r.dev+' ERR'):(r.dev+' '+(r.bytes/1024).toFixed(0)+'KB');}).join(', ')+'</span>';}
function esc(s){return (s==null?'':(''+s)).replace(/[&<>]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;'}[c];});}
async function loadBackups(){try{var d=await post('/api/fw/backups',{});var e=document.getElementById('bklist');if(!e)return;
  if(!d.backups||!d.backups.length){e.innerHTML='<span class=mut>No backups yet. \"Back up all\" dumps every partition and hashes it; needs a LAN/Wi-Fi link (not USB).</span>';return;}
  e.innerHTML='<b style="color:var(--ink)">Backups:</b> '+d.backups.map(function(b){
    return esc(b.created)+' ('+b.parts+' parts, '+(b.complete?'<span class=ok>complete</span>':'<span class=bad>incomplete</span>')+')';}).join(' &middot; ');}catch(e){}}
var __bkTimer=null;
async function fwBackup(){var s=document.getElementById('fwst');
  if(!await ensureLineShell()){s.innerHTML=' <span class=bad>no root shell (connect it on the Shell page first)</span>';return;}
  s.innerHTML=' <span class=mut>starting backup...</span>';
  var d=await post('/api/fw/backup',{});
  if(!d.ok){s.innerHTML=' <span class=bad>'+esc(d.error||'could not start backup')+'</span>';return;}
  document.getElementById('bkprog').style.display='';pollBackup();}
function bkMark(st){return st==='ok'?'<span class=ok>[ok]</span>'
  :st==='dumping'?'<span class=warn>[....]</span>'
  :st==='pending'?'<span class=mut>[    ]</span>'
  :st==='unverified'?'<span class=warn>[unverified]</span>'
  :'<span class=bad>['+esc(st)+']</span>';}
async function pollBackup(){
  var d=await post('/api/fw/backup/status',{});var pr=(d&&d.progress)||{};
  var box=document.getElementById('bkprog');
  if(box){
    var head='<div style="margin-bottom:6px;color:var(--ink)"><b>Backup</b> '
      +(pr.total?(( pr.done||0)+' / '+pr.total+' partitions'):'')
      +(pr.running&&pr.current?(' &middot; now: '+esc(pr.current)):'')+'</div>';
    var rows=(pr.partitions||[]).map(function(x){
      return '<div>'+bkMark(x.status)+' '+esc(x.name||x.dev)+'</div>';}).join('');
    box.innerHTML=head+rows;
  }
  if(pr.running){clearTimeout(__bkTimer);__bkTimer=setTimeout(pollBackup,1500);return;}
  var s=document.getElementById('fwst');
  if(pr.error){s.innerHTML=' <span class=bad>'+esc(pr.error)+'</span>';}
  else if(pr.complete){s.innerHTML=' <span class=ok>backup complete and verified against the device &rarr; '+esc(pr.dir||'')+'</span>';}
  else{s.innerHTML=' <span class=bad>backup finished but NOT a safe restore point - see the list above</span>';}
  loadBackups();}
async function fwVerify(){var s=document.getElementById('fwst');s.innerHTML=' <span class=mut>re-hashing the latest backup...</span>';
  var d=await post('/api/fw/verify',{});
  if(!d.ok&&d.error){s.innerHTML=' <span class=bad>'+esc(d.error)+'</span>';return;}
  var bad=(d.results||[]).filter(function(r){return r.status!=='ok';});
  s.innerHTML=d.ok?(' <span class=ok>'+esc(d.verdict)+' ('+(d.results||[]).length+' partitions re-hashed clean)</span>')
    :(' <span class=bad>'+esc(d.verdict||'verify failed')+': '+bad.map(function(r){return esc(r.name)+' '+esc(r.status);}).join(', ')+'</span>');}
fetch('/api/host').then(r=>r.json()).then(d=>document.getElementById('host').textContent=d.host);
loadBackups();
post('/api/fw/backup/status',{}).then(function(d){if(d&&d.progress&&d.progress.running){document.getElementById('bkprog').style.display='';pollBackup();}});
// Opening this view should put us ready to work: auto-open the root shell if it
// is not already up, so the user does not have to go to the Shell tab first.
(async function(){var s=document.getElementById('fwst');s.innerHTML=' <span class=mut>connecting root shell...</span>';
  var ok=await ensureLineShell();
  s.innerHTML=ok?' <span class=ok>root shell ready - List partitions to begin</span>'
    :' <span class=mut>no root shell yet - log in on the Shell tab, then it will connect here</span>';})();
</script>"""

_TR069 = r"""<div class="wrap tr069view">
<div style="display:none"><code id="acs"></code></div>

<div class="acs-head">
<h1>TR-069 / ACS</h1>
<div class="acs-head-r">
<span class="connpill is-off" id="acslive" title="live push channel to this console">offline</span>
<code class="acs-chip" id="acs2" title="this ACS URL">...</code>
</div>
</div>

<div class="acs-top">
<div class="card">
<div class="cardhead"><h3 style="margin:0">Point device at this ACS</h3><span class="pill">ACS</span></div>
<div class="fgrid" style="margin-bottom:11px">
<div class="field"><label>Point device at ACS URL</label>
<input id="seturl" placeholder="ACS URL (blank = this ACS)"></div></div>
<div class="fgrid c2">
<div class="field"><label>Connection-request user</label><input id="cru" placeholder="auto-filled"></div>
<div class="field"><label>Connection-request password</label><input id="crp" type="password" placeholder="auto-filled"></div></div>
<div class="row" style="margin-top:12px">
<button class="pri" onclick="pointAcs()">Set ACS on device</button>
<button onclick="connReq()">Connection Request</button>
<span id="setst" class="hint"></span><span id="crst" class="hint"></span></div>
<div id="devcfg" class="hint" style="margin-top:10px"></div></div>

<div class="card">
<div class="cardhead"><h3 style="margin:0">Last Inform</h3><span class="pill">from device</span></div>
<div id="inform" class="hint">No device has connected yet.</div>
<div id="rpcm" class="hint" style="margin-top:8px"></div></div>
</div>

<div class="card"><div class="cardhead"><h3 style="margin:0">Quick tasks (presets)</h3>
<span class="hint">queues the right RPCs and pokes the device to run them now (needs the device pointed at this ACS)</span></div>
<div class="fgrid c3">
<div class="field"><label>WiFi SSID</label><div class="row" style="gap:6px"><input id="ps_ssid" placeholder="new SSID" style="flex:1"><button onclick="preset('wifi_ssid','ps_ssid')">Set</button></div></div>
<div class="field"><label>WiFi password</label><div class="row" style="gap:6px"><input id="ps_pass" placeholder="new password" style="flex:1"><button onclick="preset('wifi_pass','ps_pass')">Set</button></div></div>
<div class="field"><label>APN</label><div class="row" style="gap:6px"><input id="ps_apn" placeholder="apn name" style="flex:1"><button onclick="preset('apn','ps_apn')">Set</button></div></div>
<div class="field"><label>Periodic inform (seconds)</label><div class="row" style="gap:6px"><input id="ps_int" type="number" value="300" style="flex:1"><button onclick="preset('inform_interval','ps_int')">Set</button></div></div>
<div class="field"><label>Ping diagnostic (host)</label><div class="row" style="gap:6px"><input id="ps_ping" value="8.8.8.8" style="flex:1"><button onclick="preset('ping','ps_ping')">Ping</button></div></div>
<div class="field"><label>Device actions</label><div class="row" style="gap:6px"><button onclick="preset('inform_now')">Inform now</button><button class="danger" onclick="preset('reboot')">Reboot</button></div></div>
</div>
<div id="presetst" class="hint" style="margin-top:10px"></div></div>

<div class="acs-mid">
<div class="card"><div class="cardhead"><h3 style="margin:0">Data model <span class="pill" id="pcount"></span></h3>
<div class="row" style="gap:8px"><button class="pri" onclick="discover()" title="Walk the whole device data model via GetParameterNames">Discover full tree</button>
<input id="filter" placeholder="filter parameters..." oninput="renderParams()" style="min-width:160px"></div></div>
<div class="scroll"><table id="params"></table></div></div>

<div class="card"><div class="cardhead"><h3 style="margin:0">Operation result log</h3></div>
<div id="results" class="scroll" style="font:12px var(--mono)"></div></div>
</div>

<div class="card"><div class="cardhead"><h3 style="margin:0">Queue an RPC</h3></div>
<div class="fgrid c3">
<div class="field"><label>Method</label>
<select id="op" onchange="opChange()">
<option value="get">GetParameterValues</option>
<option value="set">SetParameterValues</option>
<option value="getnames">GetParameterNames</option>
<option value="getattrs">GetParameterAttributes</option>
<option value="setattrs">SetParameterAttributes</option>
<option value="add">AddObject</option>
<option value="delete">DeleteObject</option>
<option value="upload">Upload</option>
<option value="schedule">ScheduleInform</option>
<option value="methods">GetRPCMethods</option>
<option value="reboot">Reboot</option>
<option value="factory">FactoryReset</option>
</select></div>
<div class="field"><label>Parameter (from data model)</label>
<select id="pdd" onchange="if(this.value)document.getElementById('pname').value=this.value" title="available parameters (from the device data model or presets)"><option value="">pick a parameter...</option></select></div>
<div class="field"><label>Parameter / object name</label>
<input id="pname" list="paramlist" placeholder="or type a parameter / object name"></div></div>
<div class="row" id="rowopts" style="margin-top:14px">
<input id="pval" list="vallist" placeholder="Value" style="display:none">
<select id="ptype" style="display:none">
<option value="string">string</option><option value="unsignedInt">unsignedInt</option>
<option value="int">int</option><option value="boolean">boolean</option><option value="dateTime">dateTime</option></select>
<select id="pnotif" style="display:none"><option value="0">Notification 0 (off)</option>
<option value="1">1 (passive)</option><option value="2" selected>2 (active)</option></select>
<label id="nextlbl" style="display:none;align-items:center;gap:6px"><input type="checkbox" id="pnext" checked style="height:auto;width:auto"> NextLevel</label>
<input id="pnum" type="number" value="5" style="display:none;max-width:90px">
<select id="pft" style="display:none">
<option value="1 Vendor Configuration File">1 Vendor Configuration File</option>
<option value="2 Vendor Log File">2 Vendor Log File</option></select></div>
<div class="row" style="margin-top:14px"><button class="pri" onclick="queueOp()">Queue</button>
<button onclick="clearPending()">Clear queue</button></div>
<datalist id="paramlist"></datalist><datalist id="vallist"></datalist>
<div id="q" class="hint" style="margin-top:10px"></div></div>

<div class="card"><div class="cardhead"><h3 style="margin:0">Files: device to/from ACS</h3></div>
<div class="grid">
<div class="subpanel"><div class="ph">Send to device (Download)</div>
<div class="field"><label>File from your computer</label>
<input type="file" id="fileUp" onchange="uploadLocal()" title="pick a file from your computer"></div>
<div class="fgrid c2" style="margin-top:14px">
<div class="field"><label>Staged file</label><select id="pf"></select></div>
<div class="field"><label>Destination type</label><select id="ft">
<option value="1 Firmware Upgrade Image">Firmware (flashes)</option>
<option value="3 Vendor Configuration File">Vendor config (applies)</option>
<option value="2 Web Content">Web content</option></select></div></div>
<div class="row" style="margin-top:14px"><button class="pri" onclick="pushFile()">Send</button>
<span id="pfst" class="hint"></span></div>
<div class="hint" style="margin-top:10px">Pick a file from your PC (or one already in <code>gui/push-files/</code>). Destination on the device is set by the file type - TR-069 has no arbitrary paths (use Shell for that).</div></div>
<div class="subpanel"><div class="ph">Get from device (Upload)</div>
<div class="fgrid c2">
<div class="field"><label>What to fetch</label><select id="upft">
<option value="1 Vendor Configuration File">Vendor config</option>
<option value="2 Vendor Log File">Vendor log</option></select></div>
<div class="field"><label>Save as</label><input id="upname" placeholder="optional"></div></div>
<div class="row" style="margin-top:14px"><button class="pri" onclick="getFromDevice()">Request</button>
<span id="upst" class="hint"></span></div></div>
</div>
<div id="recvlist" class="hint" style="margin-top:12px;border-top:1px solid var(--line);padding-top:12px"></div></div>
</div>
<script>
var PARAMS={},CRURL='';
var PRESET=["InternetGatewayDevice.ManagementServer.URL",
"InternetGatewayDevice.ManagementServer.PeriodicInformInterval",
"InternetGatewayDevice.ManagementServer.PeriodicInformEnable",
"InternetGatewayDevice.ManagementServer.ConnectionRequestURL",
"InternetGatewayDevice.DeviceInfo.","InternetGatewayDevice.DeviceInfo.SerialNumber",
"InternetGatewayDevice.DeviceInfo.SoftwareVersion","InternetGatewayDevice.DeviceInfo.UpTime",
"InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANIPConnection.1.ExternalIPAddress",
"InternetGatewayDevice.LANDevice.1.WLANConfiguration.1.SSID",
"InternetGatewayDevice.LANDevice.1.WLANConfiguration.1.KeyPassphrase","InternetGatewayDevice."];
function esc(s){return (s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');}
async function post(u,b){var r=await fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})});return r.json();}
// The parameter dropdown adapts to the RPC chosen in the first select:
// objects (keys ending in '.') for Add/Delete/GetParameterNames, leaf
// parameters for the Get*/Set* value/attribute RPCs. Uses the device's
// discovered data model once it has Informed, else a sensible preset list.
function fillDatalist(){
  var op=document.getElementById('op').value;
  var pool=Object.keys(PARAMS).length?Object.keys(PARAMS).concat(PRESET):PRESET.slice();
  var objOps=['add','delete','getnames'];
  var isObj=function(k){return k.charAt(k.length-1)==='.';};
  var list=pool.filter(objOps.indexOf(op)>=0?isObj:function(k){return !isObj(k);});
  if(!list.length)list=pool;
  var seen={},out='',dd='<option value="">pick a parameter...</option>';
  list.forEach(function(k){if(k&&!seen[k]){seen[k]=1;out+='<option value="'+esc(k)+'">';dd+='<option value="'+esc(k)+'">'+esc(k)+'</option>';}});
  document.getElementById('paramlist').innerHTML=out;
  var pdd=document.getElementById('pdd');if(pdd)pdd.innerHTML=dd;}
function renderParams(){var f=(document.getElementById('filter').value||'').toLowerCase();
  var t='<tr><th>Parameter</th><th>Value</th></tr>',n=0;
  Object.keys(PARAMS).sort().forEach(function(k){if(f&&k.toLowerCase().indexOf(f)<0)return;n++;
    t+='<tr><td><code class="pk" style="cursor:pointer" onclick="pick(\''+esc(k).replace(/'/g,"")+'\')">'+esc(k)+'</code></td><td>'+esc(PARAMS[k])+'</td></tr>';});
  document.getElementById('params').innerHTML=t;document.getElementById('pcount').textContent=n+' params';}
function pick(k){document.getElementById('pname').value=k;
  if(document.getElementById('op').value==='set'&&PARAMS[k]!=null)document.getElementById('pval').value=PARAMS[k];
  document.getElementById('vallist').innerHTML=PARAMS[k]!=null?'<option value="'+esc(PARAMS[k])+'">':'';}
function opChange(){var op=document.getElementById('op').value;
  function show(id,on){document.getElementById(id).style.display=on?'':'none';}
  var needName=['get','set','getnames','getattrs','setattrs','add','delete'].indexOf(op)>=0;
  show('pname',needName||op==='upload');show('pval',op==='set');show('ptype',op==='set');
  show('pnotif',op==='setattrs');show('nextlbl',op==='getnames');show('pnum',op==='schedule');show('pft',op==='upload');
  var ph={get:'Parameter name(s), comma-separated',set:'Parameter name',getnames:'Path (blank = root)',
    getattrs:'Parameter name',setattrs:'Parameter name',add:'Object name (ends with .)',delete:'Object instance (ends with .)',
    upload:'Upload URL (http://...)'};
  document.getElementById('pname').placeholder=ph[op]||'';
  fillDatalist();}
async function queueOp(){var op=document.getElementById('op').value;
  var b={op:op,name:document.getElementById('pname').value,value:document.getElementById('pval').value,
    type:document.getElementById('ptype').value,notification:document.getElementById('pnotif').value,
    next:document.getElementById('pnext').checked,delay:document.getElementById('pnum').value,
    file_type:document.getElementById('pft').value,url:document.getElementById('pname').value};
  if(op==='get')b.names=b.name.split(',').map(s=>s.trim()).filter(Boolean);
  await post('/api/tr069/queue',b);refresh();}
async function clearPending(){await post('/api/tr069/clear',{});refresh();}
async function loadDevCfg(){var d=await post('/api/tr069/devcfg',{});var e=document.getElementById('devcfg');
  if(!d.ok){e.innerHTML='<span class=mut>current device config unavailable (sign in on the app)</span>';return;}
  // auto-fill CR creds + current ACS url so the user does not have to know them
  if(d.cr_user&&!document.getElementById('cru').value)document.getElementById('cru').value=d.cr_user;
  if(d.cr_pass&&!document.getElementById('crp').value)document.getElementById('crp').value=d.cr_pass;
  if(d.server_url)document.getElementById('seturl').placeholder='current: '+d.server_url;
  e.innerHTML='<span class=mut>device: tr069_ServerURL='+esc(d.server_url||'(unset)')+' &middot; interval='+esc(d.interval||'?')+'s &middot; CR user='+esc(d.cr_user||'(none)')+'</span>';}
async function pointAcs(){var s=document.getElementById('setst');s.innerHTML=' applying...';
  var d=await post('/api/tr069/setacs',{url:document.getElementById('seturl').value});
  if(!d.ok){s.innerHTML=' <span class=bad>'+esc(d.error||'failed')+'</span>';return;}
  loadDevCfg();
  if(d.applied){s.innerHTML=' <span class=ok>applied - the device will connect to this ACS shortly</span>';setTimeout(refresh,3000);return;}
  // This build would not restart the CWMP client over the web, so apply the
  // only no-shell way: reboot the device automatically (user does nothing).
  s.innerHTML=' <span class=warn>applying automatically: rebooting the router once (~2.5 min); it will connect to this ACS on its own when it is back.</span>';
  await post('/api/tr069/reboot',{});}
async function connReq(){var s=document.getElementById('crst');s.textContent='sending connection request...';
  var d=await post('/api/tr069/connreq',{username:document.getElementById('cru').value,password:document.getElementById('crp').value});
  s.innerHTML=d.ok?('<span class=ok>CPE accepted ('+d.status+') - it should Inform now</span>'):('<span class=bad>'+esc(d.error||('status '+d.status))+'</span>');
  setTimeout(refresh,1500);}
async function preset(kind,inputId){
  var v=inputId?(document.getElementById(inputId).value||''):'';
  var st=document.getElementById('presetst');st.textContent='queuing '+kind+'...';
  var d=await post('/api/tr069/preset',{kind:kind,value:v});
  st.innerHTML=d.ok?('<span class=ok>queued: '+(d.queued||[]).join(', ')+' &middot; '+((d.cr&&d.cr.ok)?'device poked - running now':'will run on next Inform')+'</span>'):('<span class=bad>'+esc(d.error||'failed')+'</span>');
  setTimeout(refresh,1800);}
async function discover(){
  var st=document.getElementById('presetst');st.textContent='discovering the data model...';
  var d=await post('/api/tr069/discover',{});
  st.innerHTML=d.ok?('<span class=ok>discovery queued &middot; '+((d.cr&&d.cr.ok)?'device answering - values will fill in':'waits for the next Inform')+'</span>'):('<span class=bad>'+esc(d.error||'failed')+'</span>');
  setTimeout(refresh,2200);}
async function refresh(){var d=await (await fetch('/api/tr069/state')).json();
  document.getElementById('acs').textContent=d.acs_url;document.getElementById('acs2').textContent=d.acs_url;
  CRURL=d.cr_url||'';
  if(d.inform)document.getElementById('inform').innerHTML='<b style="color:var(--ink2)">'+esc(d.inform.oui)+'</b> '+esc(d.inform.product||'')+' SN <code>'+esc(d.inform.serial)+'</code> &middot; '+esc(d.inform.event);
  document.getElementById('rpcm').innerHTML=d.rpc_methods&&d.rpc_methods.length?('CPE RPCs: '+d.rpc_methods.map(esc).join(', ')):'';
  PARAMS=d.params||{};fillDatalist();renderParams();
  document.getElementById('q').innerHTML=d.pending.length?('Pending: '+d.pending.map(p=>'<code>'+p.op+(p.detail?' '+esc(p.detail):'')+'</code>').join(' ')):'No pending operations.';
  var r=d.results.slice().reverse().map(function(x){return '<div class="'+(x.ok?'ok':'bad')+'">'+esc(x.rpc)+' &mdash; '+esc(x.detail)+'</div>';}).join('');
  document.getElementById('results').innerHTML=r||'<span class=mut>no operations yet</span>';
  loadRecv();}
async function loadFiles(){var d=await (await fetch('/api/tr069/files',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})).json();
  var s=d.files.map(f=>'<option value="'+esc(f.name)+'">'+esc(f.name)+' ('+(f.size/1024).toFixed(0)+' KB)</option>').join('');
  document.getElementById('pf').innerHTML=s||'<option value="">(drop files in gui/push-files/)</option>';}
async function pushFile(){var f=document.getElementById('pf').value;if(!f){document.getElementById('pfst').textContent='no file selected';return;}
  var d=await post('/api/tr069/download',{file:f,file_type:document.getElementById('ft').value});
  document.getElementById('pfst').innerHTML=d.ok?(' <span class=ok>queued - device will fetch '+esc(f)+'</span>'):' <span class=bad>failed</span>';refresh();}
async function uploadLocal(){var inp=document.getElementById('fileUp');if(!inp.files.length)return;var f=inp.files[0];
  var s=document.getElementById('pfst');s.innerHTML=' uploading '+esc(f.name)+'...';
  try{var r=await fetch('/local/'+encodeURIComponent(f.name),{method:'PUT',body:f});if(!r.ok)throw 0;
    await loadFiles();document.getElementById('pf').value=f.name;
    s.innerHTML=' <span class=ok>'+esc(f.name)+' uploaded to the ACS - choose a type and Send</span>';
  }catch(e){s.innerHTML=' <span class=bad>upload failed</span>';}}
async function getFromDevice(){var s=document.getElementById('upst');s.innerHTML=' requesting...';
  var d=await post('/api/tr069/upload',{file:document.getElementById('upname').value.trim(),file_type:document.getElementById('upft').value});
  if(d.ok){s.innerHTML=' <span class=ok>queued - device will send <code>'+esc(d.name)+'</code> to this ACS (it must be connected)</span>';refresh();setTimeout(loadRecv,2500);}
  else s.innerHTML=' <span class=bad>'+esc(d.error||'failed')+'</span>';}
async function loadRecv(){try{var d=await (await fetch('/api/tr069/received')).json();var e=document.getElementById('recvlist');
  if(!d.files||!d.files.length){e.innerHTML='<span class=mut>No files received from the device yet.</span>';return;}
  e.innerHTML='<b style="color:var(--ink)">Received from device:</b> '+d.files.map(function(f){return '<a href="/received/'+encodeURIComponent(f.name)+'">'+esc(f.name)+'</a> ('+(f.size/1024).toFixed(1)+' KB)';}).join(' &middot; ');}catch(e){}}
function setAcsLive(s){var p=document.getElementById('acslive');if(!p)return;var m={live:['live','is-on'],polling:['polling','is-warn'],offline:['offline','is-off']}[s]||['offline','is-off'];p.className='connpill '+m[1];p.textContent=m[0];}
var WSOK=false;
function connectWS(){try{
  var ws=new WebSocket((location.protocol==='https:'?'wss':'ws')+'://'+location.host+'/ws/tr069');
  ws.onopen=function(){WSOK=true;setAcsLive('live');};
  ws.onmessage=function(){refresh();};
  ws.onclose=function(){WSOK=false;setAcsLive('polling');setTimeout(connectWS,3000);};
  ws.onerror=function(){try{ws.close();}catch(e){}};
}catch(e){WSOK=false;}}
opChange();refresh();loadFiles();loadDevCfg();loadRecv();connectWS();
setInterval(function(){if(!WSOK)refresh();},4000);  // poll only if WS is down
</script>"""

_DRIVERS = r"""<div class="wrap">
<div class="view-head">
<h1>Drivers</h1>
<div class="row"><span id="drvst" class="hint"></span>
<button class="pri" onclick="drvLoad()">Refresh</button></div></div>
<div class="sub">USB drivers for the selected unit, chosen from the interfaces it actually enumerates on Windows. Installing asks for administrator once; nothing is downloaded.</div>

<div class="card"><div class="cardhead"><h3>This unit</h3><span class="pill" id="drvlink">...</span></div>
<div id="drvdev" class="hint">Reading...</div>
<div id="drvusb" class="hint" style="margin-top:8px"></div></div>

<div class="card"><div class="cardhead"><h3>Packages</h3>
<div class="row"><button class="pri" id="drvall" onclick="drvInstall(DRV&&DRV.recommended)" disabled>Install recommended</button></div></div>
<div class="scroll"><table id="drvpkg"></table></div></div>

<div class="card"><h3>Interface map</h3>
<div class="scroll"><table id="drvmap"></table></div>
<div class="hint" style="margin-top:8px">RNDIS (MI_00) is served by the Windows inbox driver. WinUSB and the ZXIC kernel package bind the same interfaces as usbser, so they are alternatives and are never installed by default.</div></div>

<div class="card"><h3>Log</h3><div id="drvlog" class="hint" data-keep>Nothing installed yet.</div></div>
</div>
<script>
var DRV=null;
function esc(s){return (s==null?'':(''+s)).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
async function post(u,b){var r=await fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})});return r.json();}
function drvServes(d,name){var out=[];(d.map||[]).forEach(function(m){if(m.pkg===name&&m.mi)out.push(m.mi+' '+m.iface);});return out.join(', ')||'-';}
async function drvLoad(){
  var st=document.getElementById('drvst');st.innerHTML='<span class=mut>reading Windows...</span>';
  try{DRV=await (await fetch('/api/drivers')).json();}catch(e){st.innerHTML='<span class=bad>'+esc(e)+'</span>';return;}
  if(!DRV.ok){st.innerHTML='<span class=bad>'+esc(DRV.error||'failed')+'</span>';return;}
  var d=DRV;
  document.getElementById('drvlink').textContent=d.device.link?('link: '+d.device.link):'link: unknown';
  document.getElementById('drvdev').innerHTML='<b>'+esc(d.device.host||'?')+'</b>'+
    (d.device.source?(' &middot; via '+esc(d.device.source)):'')+
    ' &middot; administrator: '+(d.admin?'<span class=ok>yes</span>':'<span class=warn>no, install will ask</span>');
  var u='';if(!d.usb.length){u='No ZTE USB composite is present on this PC right now'+(d.device.link==='usb'?'':'. Plug the unit in over USB to see its ports.')+' The packages below still cover it.';}
  else{var rows=d.usb.map(function(x){return '<tr><td><code>'+esc(x.mi||x.pid||'?')+'</code></td><td>'+esc(x.name||'-')+'</td><td>'+esc(x.status||'')+'</td></tr>';}).join('');
    u='<table><tr><th>Interface</th><th>Windows name</th><th>Status</th></tr>'+rows+'</table>'+
      '<div style="margin-top:6px">USB mode: <b>PID_'+(d.pids.length?esc(d.pids.join(' / ')):'?')+'</b></div>';}
  document.getElementById('drvusb').innerHTML=u;
  var t='<tr><th>Package</th><th>Interfaces</th><th>State</th><th></th></tr>';
  (d.packages||[]).forEach(function(p){
    var state=p.installed?'<span class=ok>installed</span>':(p.present?'<span class=warn>not installed</span>':'<span class=bad>not bundled</span>');
    var act=p.present?'<button onclick="drvInstall([\''+esc(p.name)+'\'])">Install</button>':'';
    var isrec=(d.recommended||[]).indexOf(p.name)>=0?' <span class=pill>for this unit</span>':'';
    t+='<tr><td><b>'+esc(p.name)+'</b>'+isrec+'<div class=hint>'+esc(p.desc||'')+'</div></td><td>'+esc(drvServes(d,p.name))+'</td><td>'+state+'</td><td>'+act+'</td></tr>';});
  document.getElementById('drvpkg').innerHTML=t;
  var m='<tr><th>MI</th><th>Interface</th><th>Bound by</th><th>Package</th></tr>';
  (d.map||[]).forEach(function(x){m+='<tr><td><code>'+esc(x.mi)+'</code></td><td>'+esc(x.iface)+'</td><td>'+esc(x.driver)+'</td><td>'+esc(x.pkg||'-')+'</td></tr>';});
  document.getElementById('drvmap').innerHTML=m;
  var b=document.getElementById('drvall');b.disabled=!(d.recommended||[]).length;
  b.textContent='Install '+((d.recommended||[]).join(' + ')||'recommended');
  st.innerHTML='';}
async function drvInstall(names){
  var label=names?names.join(', '):(DRV&&DRV.recommended?DRV.recommended.join(' + '):'recommended');
  if(!confirm('Install '+label+'? Windows will ask for administrator.'))return;
  var st=document.getElementById('drvst');st.innerHTML='<span class=mut>installing, approve the Windows prompt...</span>';
  var d=await post('/api/drivers/install',{names:names||[]});
  var h='<div><b>'+new Date().toLocaleString()+'</b> '+esc(label)+': '+(d.ok?'<span class=ok>ok</span>':'<span class=bad>failed</span>')+'</div>';
  if(d.error)h+='<div class=bad>'+esc(d.error)+'</div>';
  if(d.commands&&d.commands.length)h+='<pre>'+esc(d.commands.join('\n'))+'</pre>';
  if(d.results&&d.results.length)h+='<pre>'+esc(d.results.map(function(r){return (r.ok?'ok   ':'FAIL ')+r.name+' '+(r.out||'');}).join('\n'))+'</pre>';
  if(d.out)h+='<pre>'+esc(d.out)+'</pre>';
  var log=document.getElementById('drvlog');log.innerHTML=h+log.innerHTML;
  st.innerHTML=d.ok?'<span class=ok>done</span>':'<span class=bad>failed</span>';
  drvLoad();}
drvLoad();
</script>"""

def _lan_ip_for(host: str) -> str:
    """This PC's address on the device's subnet (what the CPE can reach).

    Opening a UDP socket to the device (without sending) makes the OS pick the
    source address for that route, which is exactly the interface the CPE can
    reach. Falls back to a local address only when no host is known.
    """
    dst = (host or "").strip()
    if not dst:
        try:
            dst = next(ip for ip in socket.gethostbyname_ex(socket.gethostname())[2]
                       if not ip.startswith("127."))
        except Exception:  # noqa: BLE001
            return ""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((dst, 9))
        ip = s.getsockname()[0]
        s.close()
        return ip if not ip.startswith("127.") else ""
    except OSError:
        return ""


# --- Hidden/advanced vendor pages: a transparent reverse-proxy of the box's
# own web UI. It renders the real pages live (including ones the vendor menu
# hides) and lets their native controls SAVE straight to the box. Everything
# goes through read_client(), so it uses THIS box's session and source link
# (box1 wifi / box2 rndis / any variant) - no per-variant code needed.
_DEV_TOP = ("reqproc", "goform", "cgi-bin", "js", "css", "img", "image",
            "images", "fonts", "font", "language", "lang", "config", "web",
            "style", "styles", "theme", "common", "app", "vue", "static",
            "assets", "i18n", "locale")
_DEV_FILE_RE = re.compile(
    r"\.(js|mjs|css|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|json|map|html?)$",
    re.I)
_HID_RE = re.compile(
    r"(factory|debug|engineer|diag|test|advanc|hidden|super|nvram?|mtd|"
    r"at[_-]?cmd|command|log|update|upgrade|backup|restore|secret|mode|"
    r"root|telnet|ssh|adb|dev\b)", re.I)
_FALLBACK_PAGES = [
    {"route": "/home", "label": "home", "hidden": False},
    {"route": "/wan", "label": "wan", "hidden": False},
    {"route": "/factory", "label": "factory", "hidden": True},
    {"route": "/debug", "label": "debug", "hidden": True},
    {"route": "/engineering", "label": "engineering", "hidden": True},
    {"route": "/at", "label": "AT command", "hidden": True},
    {"route": "/update", "label": "firmware update", "hidden": True},
]


def _is_dev_path(p):
    """True for a request path that belongs to the device web UI, not us."""
    if p.startswith("/api/") or p.startswith("/ws/") or p.startswith("/files/") \
            or p.startswith("/received/") or p.startswith("/vendor/") \
            or p.startswith("/upload/") or p == "/cwmp":
        return False
    if p in ("/index.html", "/favicon.ico"):
        return True
    seg = p.lstrip("/").split("/", 1)[0].lower()
    if seg in _DEV_TOP:
        return True
    return bool(_DEV_FILE_RE.search(p))


def _rewrite_set_cookie(sc):
    """Make a device Set-Cookie valid for 127.0.0.1 (drop Domain/Secure)."""
    out = []
    for part in sc.split(";"):
        low = part.strip().lower()
        if low.startswith("domain=") or low == "secure" or low.startswith("samesite="):
            continue
        out.append(part)
    return ";".join(out)


_HIDDEN = """
<div class="card">
  <h3 style="margin:0 0 4px">Hidden &amp; advanced pages</h3>
  <div class="hint" style="margin-bottom:10px">A live view of the router's own
   pages, including the ones the vendor menu hides, shown through the session
   you are already signed in with - no second login. Use each page's own
   buttons to change settings; they are saved on the box.</div>
  <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:10px">
    <select id="pgsel" style="min-width:240px"></select>
    <input id="pgroute" placeholder="/route or #/route" style="flex:1;min-width:150px">
    <button onclick="goPage()">Go</button>
    <button onclick="reloadFrame()">Reload</button>
    <button onclick="rediscover()">Re-scan</button>
    <span id="pgst" class="hint"></span>
  </div>
  <iframe id="frame" src="/index.html#index_status"
    sandbox="allow-same-origin allow-scripts allow-forms allow-popups allow-modals allow-downloads"
    style="width:100%;height:72vh;border:1px solid var(--line);background:#fff"></iframe>
</div>
<script>
var FR=document.getElementById('frame');
function setHash(route){
  if(!route) return;
  route=String(route).trim().replace(/^#/,'');   // verbatim: #index_status OR #/home
  if(!route) return;
  try{ FR.contentWindow.location.hash='#'+route; }
  catch(e){ FR.src='/index.html#'+route; }
}
function goPage(){
  var v=(document.getElementById('pgroute').value.trim())||document.getElementById('pgsel').value;
  setHash(v);
}
function reloadFrame(){ try{FR.contentWindow.location.reload();}catch(e){FR.src=FR.src;} }
document.getElementById('pgsel').addEventListener('change',function(){
  document.getElementById('pgroute').value=this.value; setHash(this.value);
});
async function rediscover(){
  var st=document.getElementById('pgst'); st.textContent='scanning the router...';
  try{
    var d=await (await fetch('/api/hidden/pages')).json();
    var sel=document.getElementById('pgsel'); sel.innerHTML='';
    (d.pages||[]).forEach(function(p){
      var o=document.createElement('option'); o.value=p.route;
      o.textContent=(p.hidden?'\u25cf ':'\u25cb ')+p.label+'  ('+p.route+')';
      sel.appendChild(o);
    });
    st.textContent=(d.count||0)+' pages found'+(d.ok?'':' (limited)');
    if(sel.options.length){ sel.selectedIndex=0;
      document.getElementById('pgroute').value=sel.value; setHash(sel.value); }
  }catch(e){ st.textContent='scan failed'; }
}
rediscover();
</script>
"""


class _Handler(BaseHTTPRequestHandler):
    state: _State = None
    # Set on the LAN-facing listener: it serves the CWMP endpoint and file
    # transfer for the CPE only, never the console (that stays on loopback).
    lan_only = False

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        try:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
            # The browser closed the tab or gave up waiting on a slow device
            # operation (a push waits on the unit's own download). The work is
            # already done and there is nobody left to answer, which is not a
            # server fault, so it must not surface as a traceback.
            self.close_connection = True


    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj).encode("utf-8"), "application/json")

    def _body(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(n) if n else b""
        try:
            return json.loads(raw or b"{}")
        except ValueError:
            return {}

    # -- GET --
    def _proxy(self, method="GET"):
        """Reverse-proxy this request to the bound box's own web UI."""
        try:
            c = self.state.proxy_client()
        except Exception as e:  # noqa: BLE001
            return self._send(502, ("proxy: no device session: %s" % e).encode())
        base = c.base
        url = base + "/" + self.path.lstrip("/")      # keep the query string
        body = None
        if method == "POST":
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = 0
            body = self.rfile.read(n) if n > 0 else b""
        fwd = {"Referer": base + "/index.html", "Origin": base,
               "User-Agent": self.headers.get("User-Agent", "wrice")}
        for h in ("Content-Type", "X-Requested-With", "Accept"):
            v = self.headers.get(h)
            if v:
                fwd[h] = v
        try:
            r = c.session.request(method, url, data=body, headers=fwd,
                                  timeout=c.timeout, allow_redirects=False)
        except Exception as e:  # noqa: BLE001
            return self._send(502, ("proxy: %s" % e).encode())
        data = r.content
        self.send_response(r.status_code)
        self.send_header("Content-Type",
                         r.headers.get("Content-Type", "application/octet-stream"))
        # Pass cookies through, rewritten for 127.0.0.1. X-Frame-Options / CSP
        # are deliberately NOT relayed, so the page renders inside our frame.
        try:
            raw = r.raw.headers
            cookies = raw.getlist("Set-Cookie") if hasattr(raw, "getlist") else []
        except Exception:  # noqa: BLE001
            cookies = []
        if not cookies and "Set-Cookie" in r.headers:
            cookies = [r.headers["Set-Cookie"]]
        for sc in cookies:
            self.send_header("Set-Cookie", _rewrite_set_cookie(sc))
        loc = r.headers.get("Location")
        if loc:
            self.send_header("Location", loc[len(base):] if loc.startswith(base) else loc)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if method != "HEAD":
            try:
                self.wfile.write(data)
            except OSError:
                pass

    def _hidden_pages(self):
        """Parse the box's REAL page table from its menu config.

        The UI is a knockout/require.js SPA whose routes live in
        config/<DEVICE>/menu*.js as {hash,path,level,requireLogin,parent}
        entries. The visible menu only shows level-1, non-login-gated items, so
        the hidden / privileged pages are exactly the requireLogin ones and the
        level>=2 sub-pages (system/* engineering tools). We read DEVICE at
        runtime and pull that device's menu, so it works on any variant.
        """
        try:
            c = self.state.proxy_client()
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e),
                    "count": len(_FALLBACK_PAGES), "pages": _FALLBACK_PAGES}
        base = c.base

        def get(path):
            try:
                r = c.session.get(base + "/" + path.lstrip("/"),
                                  timeout=c.timeout)
                if r.status_code == 200 and r.text:
                    return r.text
            except Exception:  # noqa: BLE001
                pass
            return ""

        idx = get("index.html")
        m = re.search(r"data-main=[\"']([^\"']+)[\"']", idx)
        root = ""
        if m and "/" in m.group(1):
            root = m.group(1).rsplit("/", 1)[0] + "/"
        roots, seen = [], set()
        for r in (root, "js/", ""):
            if r not in seen:
                seen.add(r); roots.append(r)

        texts, dev, used = [], "", ""
        for r in roots:
            cfg = get(r + "config/config.js")
            if cfg:
                texts.append(cfg)
                mm = re.search(r"DEVICE:[\"']([^\"']+)[\"']", cfg)
                if mm:
                    dev, used = mm.group(1), r
                    break
        if dev:
            for mf in ("menu", "menu_4ggateway", "menu_pppoe"):
                tx = get(used + "config/" + dev + "/" + mf + ".js")
                if tx:
                    texts.append(tx)
        for sref in re.findall(r"<script[^>]+src=[\"']([^\"']+)[\"']", idx)[:14]:
            tx = get(sref)
            if tx:
                texts.append(tx[:1500000])
        hay = idx + "\n" + "\n".join(texts)

        found = {}
        for em in re.finditer(r"\{[^{}]{0,400}?hash:[\"']#([A-Za-z0-9_\-]+)"
                              r"[\"'][^{}]{0,400}?\}", hay):
            entry, name = em.group(0), em.group(1)
            if name == "login" or name in found:
                continue
            pm = re.search(r"path:[\"']([^\"']*)[\"']", entry)
            lm = re.search(r"level:[\"']?([0-9]+)", entry)
            rm = re.search(r"requireLogin:(![01]|true|false|[A-Za-z_]\w*)", entry)
            pr = re.search(r"parent:[\"']#([A-Za-z0-9_\-]+)[\"']", entry)
            req = True
            if rm and rm.group(1) in ("!1", "false"):
                req = False
            level = lm.group(1) if lm else "1"
            found[name] = {
                "route": name, "label": name,
                "path": pm.group(1) if pm else "",
                "level": level, "requireLogin": req,
                "parent": pr.group(1) if pr else "",
                "hidden": req or level != "1" or bool(pr),
            }

        if found:
            pages = list(found.values())
            pages.sort(key=lambda x: (x["hidden"], x["level"],
                                      x["route"].lower()))
            return {"ok": True, "base": base, "device": dev,
                    "count": len(pages), "pages": pages}

        # No parseable menu table (stripped/Demo variant): loose fallback.
        for em in re.finditer(r"href\s*=\s*[\"']#!?(/?[A-Za-z0-9_\-]{2,})", hay):
            r0 = em.group(1)
            found[r0] = {"route": r0, "label": r0, "path": "", "level": "1",
                         "requireLogin": False,
                         "hidden": bool(_HID_RE.search(r0))}
        pages = list(found.values()) or _FALLBACK_PAGES
        return {"ok": bool(found), "base": base, "count": len(pages),
                "pages": pages}

    def do_GET(self):
        p = self.path.split("?", 1)[0]
        if self.lan_only and not (p.startswith("/files/")
                                  or p.startswith("/received/")):
            return self._send(403, b"console is local only")
        if p == "/":
            self._send(200, _page("wrice management", _LANDING,
                                  self.state.device_host))
        elif p == "/device":
            self._send(200, _page("Device controls", _DEVICE,
                                  self.state.device_host))
        elif p == "/unlock":
            self._send(200, _page("Carrier unlock", _UNLOCK,
                                  self.state.device_host))
        elif p == "/shell":
            self._send(200, _page("Device shell", _SHELL,
                                  self.state.device_host))
        elif p == "/solver":
            self._send(200, _page("Solver", _SOLVER,
                                  self.state.device_host))
        elif p == "/fs":
            self._send(200, _page("Files", _FILES, self.state.device_host))
        elif p == "/firmware":
            self._send(200, _page("Firmware", _FIRMWARE,
                                  self.state.device_host))
        elif p == "/tr069":
            self._send(200, _page("TR-069 ACS", _TR069,
                                  self.state.device_host))
        elif p == "/drivers":
            self._send(200, _page("Drivers", _DRIVERS,
                                  self.state.device_host))
        elif p == "/ws/tr069":
            self._ws_tr069()
        elif p == "/ws/shell":
            self._ws_shell()
        elif p == "/ws/solve":
            self._ws_solve()
        elif p.startswith("/vendor/"):
            self._serve_vendor(p[len("/vendor/"):])
        elif p == "/api/host":
            self._json({"host": self.state.device_host})
        elif p == "/api/drivers":
            self._json(self._drivers_status())
        elif p == "/api/shell/methods":
            self._json(self._shell_methods())
        elif p == "/api/shell/vectors":
            self._json(self._shell_vectors())
        elif p == "/api/device/host":
            self._json(self._device_host_get())
        elif p == "/api/tr069/state":
            self._json(self.state.acs.state(self._acs_url()))
        elif p.startswith("/files/"):
            self._serve_push_file(p[len("/files/"):])
        elif p.startswith("/received/"):
            self._serve_received(p[len("/received/"):])
        elif p == "/api/tr069/received":
            self._json({"files": self._received_files()})
        elif p == "/hidden":
            self._send(200, _page("Hidden pages", _HIDDEN,
                                  self.state.device_host))
        elif p == "/api/hidden/pages":
            self._json(self._hidden_pages())
        elif _is_dev_path(p):
            self._proxy("GET")
        else:
            self._send(404, b"not found")

    def _ws_tr069(self):
        key = self.headers.get("Sec-WebSocket-Key")
        if not key:
            return self._send(400, b"expected websocket")
        acc = base64.b64encode(hashlib.sha1((key + _WS_GUID).encode()).digest()).decode()
        # A WebSocket upgrade REQUIRES HTTP/1.1; BaseHTTPRequestHandler defaults
        # to HTTP/1.0, and browsers reject a 101 on 1.0 ("websocket error").
        # Write the switch line raw as 1.1 so the handshake is accepted.
        try:
            self.wfile.write(
                b"HTTP/1.1 101 Switching Protocols\r\n"
                b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                + ("Sec-WebSocket-Accept: %s\r\n\r\n" % acc).encode())
            self.wfile.flush()
        except OSError:
            return
        sock = self.connection
        sock.settimeout(1.0)
        last = None
        try:
            while True:
                st = self.state.acs.state(self._acs_url())
                sig = (len(st["results"]), len(st["params"]), str(st["inform"]), len(st["pending"]))
                if sig != last:
                    _ws_send(sock, "x")
                    last = sig
                try:
                    data = sock.recv(64)
                    if not data:
                        break
                    if (data[0] & 0x0f) == 0x08:  # client close frame
                        break
                except socket.timeout:
                    pass
        except OSError:
            pass

    def _serve_vendor(self, name):
        safe = os.path.basename(name)
        fp = VENDOR_DIR / safe
        if not safe or not fp.is_file():
            return self._send(404, b"no such file")
        ct = ("text/css" if safe.endswith(".css")
              else "application/javascript" if safe.endswith(".js")
              else "application/octet-stream")
        self._send(200, fp.read_bytes(), ct + "; charset=utf-8")

    def _ws_shell(self):
        """Raw-bridge an xterm front-end to the device telnet daemon. Enables
        the daemon the official way first, then pumps bytes both directions
        (device->ws in a reader thread, ws->device in this handler)."""
        key = self.headers.get("Sec-WebSocket-Key")
        if not key:
            return self._send(400, b"expected websocket")
        acc = base64.b64encode(hashlib.sha1((key + _WS_GUID).encode()).digest()).decode()
        # A WebSocket upgrade REQUIRES HTTP/1.1; BaseHTTPRequestHandler defaults
        # to HTTP/1.0, and browsers reject a 101 on 1.0 ("websocket error").
        # Write the switch line raw as 1.1 so the handshake is accepted.
        try:
            self.wfile.write(
                b"HTTP/1.1 101 Switching Protocols\r\n"
                b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                + ("Sec-WebSocket-Accept: %s\r\n\r\n" % acc).encode())
            self.wfile.flush()
        except OSError:
            return
        wsock = self.connection
        send_lock = threading.Lock()

        def wsend(data):
            with send_lock:
                try:
                    _ws_send(wsock, data)
                except OSError:
                    pass

        from urllib.parse import urlparse, parse_qs
        transport = (parse_qs(urlparse(self.path).query).get("transport") or ["telnet"])[0]
        host = self.state.device_host
        if transport == "ssh":
            return self._ws_ssh(wsock, send_lock, wsend, host)
        if transport == "adb":
            return self._ws_adb(wsock, send_lock, wsend, host)
        # If telnet is already listening, connect straight away; otherwise the
        # enable goform needs an AUTHENTICATED client, so use logged_client().
        res = {}
        src = self.state.device_source or None
        port = shmod.first_open(host, shmod.TELNET_PORTS, source_ip=src)
        if not port:
            try:
                res = shmod.enable_shell(self.state.logged_client(), host)
                port = (res.get("telnet_port")
                        or shmod.first_open(host, shmod.TELNET_PORTS, source_ip=src))
            except Exception as e:  # noqa: BLE001
                wsend("\r\n[shell] enable failed (login first in the app?): %s\r\n" % e)
                return
        if not port:
            tail = (" - reboot the device to start it" if res.get("needs_reboot")
                    else " (flag set; it may need a reboot)")
            wsend("\r\n[shell] telnet daemon not listening%s\r\n" % tail)
            return
        # Log in BEFORE the socket becomes a raw terminal. The stock telnetd on
        # 4719 prints "TZ login:"; attaching xterm straight to it made the first
        # keystrokes the username and the daemon then dropped the session, which
        # is exactly the endless connect/disconnect loop. A no-login busybox
        # telnetd (port 23) is unaffected: connect() returns at once, no prompt.
        pw = self.state.password if self.state.password is not None else ""
        ts = None
        last = None
        frame_buf = bytearray()
        wsock.settimeout(1.0)
        # Automatic ladder first; when it cannot find a root login, ASK, so a
        # password the app does not have is typed here instead of the session
        # being refused. Two prompts at most, then it is a real failure.
        for attempt in range(3):
            try:
                ts = self._telnet_root(host, port, pw)
                break
            except Exception as e:  # noqa: BLE001
                last = e
            if attempt == 2:
                break
            if attempt == 0:
                wsend("\r\n[shell] %s\r\n" % last)
            typed = self._ws_ask(
                wsock, wsend, frame_buf,
                "[shell] password for %s (blank = none): " % host)
            if typed is None:
                return
            pw = typed
            if pw:
                # Keep it for this box only, keyed by host and link.
                self.state.password = pw
                try:
                    self.state.remember_creds()
                except Exception:  # noqa: BLE001
                    pass
        if ts is None:
            wsend("\x01" + json.dumps({"fatal": True,
                                       "message": "login failed: %s" % last}))
            wsend("\r\n[shell] no root login on %s:%d (%s)\r\n"
                  % (host, port, last))
            return
        dev = ts.sock
        if dev is None:
            try:
                ts.close()
            except Exception:  # noqa: BLE001
                pass
            wsend("\x01" + json.dumps({"fatal": True,
                                       "message": "no socket after login"}))
            return
        wsend("\r\n[shell] connected %s:%d (telnet, root - session kept open)\r\n"
              % (host, port))

        stop = threading.Event()

        def pump():
            try:
                dev.settimeout(1.0)
                while not stop.is_set():
                    try:
                        data = dev.recv(4096)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    if not data:
                        break
                    clean = _telnet_filter(bytearray(data), dev)
                    if clean:
                        wsend(clean)
            except OSError:
                pass  # socket closed from the other side; just end the session
            finally:
                stop.set()
                wsend("\r\n[shell] session closed\r\n")
                with send_lock:
                    try:
                        _ws_send(wsock, b"", op=0x8)  # close frame
                    except OSError:
                        pass

        reader = threading.Thread(target=pump, daemon=True)
        reader.start()

        wsock.settimeout(1.0)
        buf = frame_buf   # keeps anything typed while the login was settling
        try:
            while not stop.is_set():
                frame = _ws_recv_frame(wsock, buf)
                if frame is None:
                    continue
                op, payload = frame
                if op == 0x8:  # client close
                    break
                if op == 0x9:  # ping -> pong
                    with send_lock:
                        try:
                            _ws_send(wsock, payload, op=0xA)
                        except OSError:
                            break
                    continue
                if op in (0x0, 0x1, 0x2) and payload:
                    try:
                        dev.sendall(payload)
                    except OSError:
                        break
        except OSError:
            pass
        finally:
            stop.set()
            try:
                dev.close()
            except OSError:
                pass

    def _ws_adb(self, wsock, send_lock, wsend, host):
        """Bridge xterm to the device's adbd (5555) - passwordless root shell.

        A single reader thread owns the ADB socket (incoming WRTE -> ws, ack with
        OKAY); the ws handler only sends WRTE frames, so the two directions never
        both read the socket.
        """
        try:
            from zlts20 import adb
        except Exception as e:  # noqa: BLE001
            wsend("\r\n[adb] module unavailable: %s\r\n" % e)
            return
        port = shmod.first_open(host, shmod.ADB_PORTS)
        if not port:
            try:
                res = shmod.enable_adb(self.state.logged_client(), host)
                port = res.get("adb_port") or shmod.first_open(host, shmod.ADB_PORTS)
            except Exception as e:  # noqa: BLE001
                wsend("\r\n[adb] enable failed (sign in on the app?): %s\r\n" % e)
                return
            if not port:
                wsend("\r\n[adb] adbd not listening - flag set; reboot the device "
                      "once (Enable ADB) and it will come up.\r\n")
                return
        try:
            conn, stream = adb.open_interactive(host, port=port)
        except Exception as e:  # noqa: BLE001
            wsend("\r\n[adb] connect %s:%d failed: %s\r\n" % (host, port, e))
            wsend("[adb] if adbd on this unit enforces auth it cannot be approved "
                  "headless; telnet (4719) is the other path.\r\n")
            return
        wsend("\r\n[adb] connected %s:%d (root shell, no password)\r\n" % (host, port))
        stop = threading.Event()

        def pump():
            try:
                conn.sock.settimeout(1.0)
                while not stop.is_set():
                    try:
                        cmd, a0, a1, data = conn._recv()
                    except socket.timeout:
                        continue
                    except Exception:  # noqa: BLE001
                        break
                    if cmd == adb._WRTE:
                        try:
                            conn._send(adb._OKAY, stream.local_id, stream.remote_id)
                        except OSError:
                            break
                        if data:
                            wsend(data)
                    elif cmd == adb._CLSE:
                        break
            finally:
                stop.set()
                wsend("\r\n[adb] session closed\r\n")
                with send_lock:
                    try:
                        _ws_send(wsock, b"", op=0x8)
                    except OSError:
                        pass

        reader = threading.Thread(target=pump, daemon=True)
        reader.start()

        wsock.settimeout(1.0)
        buf = bytearray()
        try:
            while not stop.is_set():
                frame = _ws_recv_frame(wsock, buf)
                if frame is None:
                    continue
                op, payload = frame
                if op == 0x8:
                    break
                if op == 0x9:
                    with send_lock:
                        try:
                            _ws_send(wsock, payload, op=0xA)
                        except OSError:
                            break
                    continue
                if op in (0x0, 0x1, 0x2) and payload:
                    try:
                        conn._send(adb._WRTE, stream.local_id, stream.remote_id, payload)
                    except OSError:
                        break
        except OSError:
            pass
        finally:
            stop.set()
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass

    def _ws_ask(self, wsock, wsend, buf, prompt):
        """Ask for one line in the terminal and return it (None if closed).

        Not echoed: the console keeps a session buffer that is restored on the
        next visit, so echoing a password would leave it in scrollback. The
        caller decides what to do with the answer; nothing is stored here.
        """
        wsend(prompt)
        line = bytearray()
        deadline = time.time() + 300.0
        wsock.settimeout(1.0)
        while time.time() < deadline:
            try:
                frame = _ws_recv_frame(wsock, buf)
            except OSError:
                return None
            if frame is None:
                continue
            op, payload = frame
            if op == 0x8:
                return None
            if op == 0x9:
                continue
            if op not in (0x0, 0x1, 0x2) or not payload:
                continue
            text = payload.decode("utf-8", "replace") \
                if isinstance(payload, (bytes, bytearray)) else str(payload)
            for ch in text:
                if ch in "\r\n":
                    wsend("\r\n")
                    return line.decode("utf-8", "replace")
                if ch == "\x03":  # Ctrl-C cancels the prompt
                    wsend("^C\r\n")
                    return ""
                if ch in ("\x7f", "\b"):
                    if line:
                        line.pop()
                        wsend("\b \b")
                    continue
                line += ch.encode("utf-8", "replace")
                wsend("*")
        wsend("\r\n[shell] no answer, giving up\r\n")
        return None

    def _telnet_root(self, host, port, pw):
        """Log in on a stock telnetd and insist on uid 0.

        The 4719 login is the unit's own account, which on several builds is NOT
        the web password, so the stored password is tried for admin and root
        first and the family defaults after it, on this device's own link. A
        login that works but is not root is rejected here instead of being
        handed to the terminal, where every command would fail.
        """
        src = self.state.device_source or None
        # Family default first when nothing was stored (the 4719 login is
        # admin/admin on these builds); a stored password always wins. A wrong
        # guess costs a login timeout, so the order matters for a fast open.
        pws = ([pw] if pw else []) + ["admin", "", "root"]
        cands = []
        for user in ("admin", "root"):
            for p in pws:
                if (user, p) not in cands:
                    cands.append((user, p))
        errs = []
        for user, p in cands:
            ts = None
            try:
                ts = shmod.TelnetShell(host, port=port, timeout=5.0, source_ip=src)
                ts.connect(username=user, password=p)
                if "0" in ts.exec("id -u", settle=0.6).split():
                    return ts
                errs.append("%s/%s: not root" % (user, p or "(empty)"))
            except Exception as e:  # noqa: BLE001
                errs.append("%s/%s: %s" % (user, p or "(empty)", e))
            try:
                if ts:
                    ts.close()
            except Exception:  # noqa: BLE001
                pass
        raise RuntimeError("no root login on %d (%s)"
                          % (port, "; ".join(errs[-3:])))

    def _ws_ssh(self, wsock, send_lock, wsend, host):
        """Bridge xterm to the device's dropbear through the ssh client layer.

        Not paramiko directly: a 2016 dropbear only offers SHA-1 kex, which
        paramiko 5.x no longer ships, so that path could never connect. The
        client layer tries paramiko, then the host OpenSSH client, which still
        negotiates group14-sha1. A refusal is final here (fatal), so the browser
        stops its reconnect loop instead of repeating the same failure.
        """
        src = self.state.device_source or None
        port = (shmod.first_open(host, shmod.SSH_PORTS, source_ip=src)
                or shmod.SSH_PORT)
        pw = self.state.password or ""
        pty = None
        last = None
        conn_fail = False
        frame_buf = bytearray()
        wsock.settimeout(1.0)

        def _is_conn_fail(e):
            m = str(e).lower()
            return any(x in m for x in (
                "connect to host", "invalid argument", "connection refused",
                "timed out", "timeout", "no route", "unreachable",
                "network is", "no ssh client"))

        for attempt in range(3):
            try:
                pty = shmod.connect_ssh_pty(host, port=port, password=pw,
                                            source_ip=src)
                break
            except Exception as e:  # noqa: BLE001
                last = e
            if _is_conn_fail(last):
                conn_fail = True      # a password cannot fix a connect failure
                break
            if attempt == 2:
                break
            if attempt == 0:
                wsend("\r\n[ssh] %s\r\n" % str(last).replace("\r", " ")[:240])
            typed = self._ws_ask(
                wsock, wsend, frame_buf,
                "[ssh] password for %s (blank = none): " % host)
            if typed is None:
                return
            pw = typed
            if pw:
                self.state.password = pw
                try:
                    self.state.remember_creds()
                except Exception:  # noqa: BLE001
                    pass
        if pty is None:
            tip = ((" - SSH is not reachable on %d over this link. This box shares "
                    "192.168.1.1 with the other unit, and the SSH client cannot pin "
                    "the USB/RNDIS source the way telnet does, so the route and the "
                    "bind disagree. Use the telnet transport - it is the working one "
                    "on this unit." % port) if conn_fail else "")
            wsend("\x01" + json.dumps({
                "fatal": True,
                "message": "ssh %s:%d: %s%s" % (
                    host, port, str(last).replace("\r", " ")[:240], tip)}))
            return
        wsend("\r\n[ssh] connected %s:%d (dropbear)\r\n" % (host, port))
        stop = threading.Event()

        def pump():
            try:
                while not stop.is_set():
                    data = pty.recv(0.5)
                    if data:
                        wsend(data)
                    elif not pty.alive():
                        break
            finally:
                stop.set()
                wsend("\r\n[ssh] session closed\r\n")
                with send_lock:
                    try:
                        _ws_send(wsock, b"", op=0x8)
                    except OSError:
                        pass

        reader = threading.Thread(target=pump, daemon=True)
        reader.start()
        wsock.settimeout(1.0)
        buf = frame_buf   # keeps anything typed while the login was settling
        try:
            while not stop.is_set():
                frame = _ws_recv_frame(wsock, buf)
                if frame is None:
                    continue
                op, payload = frame
                if op == 0x8:
                    break
                if op in (0x0, 0x1, 0x2) and payload:
                    try:
                        pty.send(payload)
                    except Exception:  # noqa: BLE001
                        break
        finally:
            stop.set()
            try:
                pty.close()
            except Exception:  # noqa: BLE001
                pass

    def _serve_push_file(self, name):
        from urllib.parse import unquote
        safe = os.path.basename(unquote(name))
        fp = PUSH_DIR / safe
        if not safe or not fp.is_file():
            fp = PAYLOAD_DIR / safe
        if not safe or not fp.is_file():
            return self._send(404, b"no such file")
        self._send(200, fp.read_bytes(), "application/octet-stream")

    # -- POST --
    def do_PUT(self):
        p = self.path.split("?", 1)[0]
        if p.startswith("/upload/"):
            return self._recv_upload(p[len("/upload/"):])
        if p.startswith("/local/"):  # a file the user picked from their PC
            return self._recv_local(p[len("/local/"):])
        self._send(404, b"not found")

    def _recv_local(self, name):
        """Stage a file the user picked on this PC, byte for byte (no base64).

        The browser PUTs the raw body here; /api/fs/push then hands the device
        a URL to fetch it from. Names are %-decoded so spaces survive.
        """
        from urllib.parse import unquote
        safe = os.path.basename(unquote(name)) or "file.bin"
        n = int(self.headers.get("Content-Length", 0) or 0)
        if n > MAX_UPLOAD:
            return self._send(413, b"file too large")
        data = self.rfile.read(n) if n else b""
        try:
            PUSH_DIR.mkdir(parents=True, exist_ok=True)
            (PUSH_DIR / safe).write_bytes(data)
        except OSError as e:  # noqa: BLE001
            return self._send(500, str(e).encode())
        self._send(200, b"OK")

    def do_POST(self):
        p = self.path.split("?", 1)[0]
        if self.lan_only and not (p == "/cwmp" or p.startswith("/upload/")):
            return self._send(403, b"console is local only")
        if p == "/cwmp":
            return self._handle_cwmp()
        if p.startswith("/upload/"):  # some CPEs POST the Upload body
            return self._recv_upload(p[len("/upload/"):])
        if _is_dev_path(p):            # SPA writes (reqproc/goform) -> the box
            return self._proxy("POST")
        b = self._body()
        if p == "/api/login":
            self.state.username = (b.get("username", "") or "admin").strip() or "admin"
            self.state.password = b.get("password", "") or ""
            self.state.remember_creds()        # this box keeps its own credentials
            # a new password means a new (single) attempt is allowed
            self.state._authed, self.state._auth_at = None, 0.0
            self.state._auth_err = ""
            lock = {}
            try:
                lock = self.state.client().lockout_state()
            except Exception:  # noqa: BLE001
                pass
            self._json({"ok": True, "lockout": lock})
        elif p == "/api/login/reset":
            self._json(self._login_reset())
        elif p == "/api/dev/status":
            self._json(self._dev_status())
        elif p == "/api/dev/apn":
            self._json(self._dev_write("apn", b))
        elif p == "/api/dev/bearer":
            self._json(self._dev_write("bearer", b))
        elif p == "/api/dev/network":
            self._json(self._dev_network(b))
        elif p == "/api/dev/band":
            self._json(self._dev_band(b))
        elif p == "/api/dev/bands":
            self._json(self._dev_bands())
        elif p == "/api/dev/webjs":
            self._json(self._dev_webjs(b))
        elif p == "/api/dev/antenna":
            self._json(self._dev_write("antenna", b))
        elif p == "/api/dev/loginlock":
            self._json(self._dev_write("loginlock", b))
        elif p == "/api/dev/devmode":
            self._json(self._dev_write("devmode", b))
        elif p == "/api/drivers/install":
            self._json(self._drivers_install(b))
        elif p == "/api/device/host":
            self._json(self._device_host_set(b))
        elif p == "/api/device/discover":
            self._json(self._device_discover(b))
        elif p == "/api/shell/enter":
            self._json(self._shell_enter(b))
        elif p == "/api/fs/list":
            self._json(self._fs_list(b))
        elif p == "/api/fs/push":
            self._json(self._fs_push(b))
        elif p == "/api/fs/pull":
            self._json(self._fs_pull(b))
        elif p == "/api/unlock/status":
            self._json(self._unlock_op(False))
        elif p == "/api/unlock/do":
            self._json(self._unlock_op(True))
        elif p == "/api/shell/open":
            self._json(self._shell_open(b))
        elif p == "/api/shell/exec":
            self._json(self._shell_exec(b))
        elif p == "/api/shell/raw":
            self._json(self._shell_raw(b))
        elif p == "/api/shell/close":
            self._shell_close(); self._json({"ok": True})
        elif p == "/api/shell/reboot":
            self._json(self._shell_reboot(b))
        elif p == "/api/shell/inject":
            self._json(self._shell_inject(b))
        elif p == "/api/shell/unpatch":
            self._json(self._shell_unpatch(b))
        elif p == "/api/shell/solve":
            self._json(self._shell_solve(b))
        elif p == "/api/shell/bootstrap":
            self._json(self._shell_bootstrap(b))
        elif p == "/api/shell/patch":
            self._json(self._shell_patch(b))
        elif p == "/api/fw/list":
            self._json(self._fw_list())
        elif p == "/api/fw/dump":
            self._json(self._fw_dump(b))
        elif p == "/api/fw/backup":
            self._json(self._fw_backup(b))
        elif p == "/api/fw/backup/status":
            self._json(self._fw_backup_status(b))
        elif p == "/api/fw/verify":
            self._json(self._fw_verify(b))
        elif p == "/api/fw/backups":
            self._json(self._fw_backups(b))
        elif p == "/api/tr069/queue":
            self._json(self._tr069_queue(b))
        elif p == "/api/tr069/clear":
            self.state.acs.clear_pending(); self._json({"ok": True})
        elif p == "/api/tr069/preset":
            self._json(self._tr069_preset(b))
        elif p == "/api/tr069/discover":
            self._json(self._tr069_discover(b))
        elif p == "/api/tr069/connreq":
            self._json(self._tr069_connreq(b))
        elif p == "/api/tr069/setacs":
            self._json(self._tr069_setacs(b))
        elif p == "/api/tr069/reboot":
            self._json(self._tr069_reboot())
        elif p == "/api/tr069/devcfg":
            self._json(self._tr069_devcfg())
        elif p == "/api/tr069/download":
            self._json(self._tr069_download(b))
        elif p == "/api/tr069/upload":
            self._json(self._tr069_upload(b))
        elif p == "/api/tr069/files":
            self._json({"files": self._push_files()})
        else:
            self._send(404, b"not found")

    # -- tr069 handlers --
    def _tr069_queue(self, b):
        a = self.state.acs
        op = b.get("op", "get")
        try:
            if op == "get":
                a.queue_get(b.get("names") or [b.get("name", "")])
            elif op == "set":
                a.queue_set([(b.get("name", ""), b.get("value", ""), b.get("type", "string"))])
            elif op == "getnames":
                a.queue_get_names(b.get("name", ""), bool(b.get("next", True)))
            elif op == "getattrs":
                a.queue_get_attrs([b.get("name", "")])
            elif op == "setattrs":
                a.queue_set_attrs(b.get("name", ""), int(b.get("notification", 2) or 2))
            elif op == "add":
                a.queue_add_object(b.get("name", ""))
            elif op == "delete":
                a.queue_delete_object(b.get("name", ""))
            elif op == "upload":
                a.queue_upload(b.get("url", ""), b.get("file_type", "1 Vendor Configuration File"))
            elif op == "reboot":
                a.queue_reboot()
            elif op == "factory":
                a.queue_factory_reset()
            elif op == "methods":
                a.queue_rpc_methods()
            elif op == "schedule":
                a.queue_schedule_inform(int(b.get("delay", 5) or 5))
            # Poke the CPE now; otherwise the RPC waits for the periodic Inform
            # (300 s by default), which is what made the page feel slow.
            return {"ok": True, "cr": self._tr069_cr_now()}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)}

    def _tr069_setacs(self, b):
        """Point the device at our ACS AND apply it automatically - the user
        does nothing. Set the URL, then restart the CWMP client over the web; if
        this build refuses the restart, report that a reboot is the apply path."""
        url = (b.get("url", "") or "").strip() or self._acs_url()
        try:
            from zlts20.goforms import Writes
            w = Writes(self.state.logged_client())
            w.set_tr069_config(url, username=_CR_USER, password=_CR_PASS)
            applied, restart = False, {}
            try:
                restart = w.restart_tr069()
                applied = self._ok(restart)
            except Exception as e:  # noqa: BLE001
                restart = {"error": str(e)}
            return {"ok": True, "url": url, "applied": applied, "restart": restart}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)}

    def _tr069_reboot(self):
        """Apply by rebooting the device over the web (REBOOT_DEVICE goform) -
        no shell. The reboot tears down the HTTP response, which is success."""
        try:
            from zlts20 import shell as shmod
            shmod.reboot(self.state.logged_client())
            return {"ok": True}
        except Exception:  # noqa: BLE001
            return {"ok": True, "note": "reboot command sent (connection dropped as expected)"}

    def _tr069_devcfg(self):
        """Read the device's current TR-069 nv (over the web API) so the GUI can
        auto-fill CR creds and show the current ACS URL - the user need not know them."""
        keys = ["tr069_ConnectionRequestUname", "tr069_ConnectionRequestPassword",
                "tr069_ServerURL", "tr069_PeriodicInformInterval", "tr069_PeriodicInformEnable"]
        try:
            c = self.state.logged_client()
            d = c.get(*keys, multi=True)
            if not isinstance(d, dict):
                d = {}
            cr_user = d.get("tr069_ConnectionRequestUname", "") or ""
            cr_pass = d.get("tr069_ConnectionRequestPassword", "") or ""
            # The ACS also knows the creds it received in the last Inform's
            # GetParameterValues (ManagementServer.ConnectionRequest*).
            st = self.state.acs.state(self._acs_url())
            params = st.get("params", {}) if isinstance(st, dict) else {}
            cr_user = cr_user or params.get(
                "InternetGatewayDevice.ManagementServer.ConnectionRequestUsername", "")
            cr_pass = cr_pass or params.get(
                "InternetGatewayDevice.ManagementServer.ConnectionRequestPassword", "")
            # Last resort: the creds OUR ACS set when it pointed this device, so
            # a connection request authenticates on units we configured.
            src = "device"
            if not cr_user:
                cr_user, cr_pass, src = _CR_USER, _CR_PASS, "acs-default"
            return {"ok": True, "cr_user": cr_user, "cr_pass": cr_pass, "cr_src": src,
                    "server_url": d.get("tr069_ServerURL", "") or "",
                    "interval": d.get("tr069_PeriodicInformInterval", "") or ""}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)}

    def _tr069_connreq(self, b):
        a = self.state.acs
        cr = a.state(self._acs_url()).get("cr_url", "")
        if not cr:
            return {"ok": False, "error": "no ConnectionRequestURL yet (wait for an Inform)"}
        return a.connection_request(cr, b.get("username", ""), b.get("password", ""))

    def _tr069_cr_now(self):
        """Poke the CPE to open a session now so queued RPCs run immediately."""
        a = self.state.acs
        cr = a.state(self._acs_url()).get("cr_url", "")
        if not cr:
            return {"ok": False, "error": "no ConnectionRequestURL yet (device must Inform this ACS once)"}
        return a.connection_request(cr, _CR_USER, _CR_PASS)

    # Common IGD data-model paths (this S20 family). SET presets target these;
    # Discover walks the live tree so the user can read/edit anything else.
    _WLAN = "InternetGatewayDevice.LANDevice.1.WLANConfiguration.1."
    _PPP = "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1."
    _MGMT = "InternetGatewayDevice.ManagementServer."
    _PING = "InternetGatewayDevice.IPPingDiagnostics."

    def _tr069_discover(self, b):
        a = self.state.acs
        root = (b.get("path") or "InternetGatewayDevice.").strip()
        # NextLevel=false -> the CPE returns the entire subtree under root at once.
        a.queue_get_names(root, next_level=False)
        return {"ok": True, "queued": "GetParameterNames %s (full subtree)" % root,
                "cr": self._tr069_cr_now()}

    def _tr069_preset(self, b):
        a = self.state.acs
        kind = b.get("kind", "")
        val = (b.get("value", "") or "").strip()
        done = []
        if kind == "wifi_ssid":
            if not val:
                return {"ok": False, "error": "enter an SSID"}
            a.queue_set([(self._WLAN + "SSID", val, "string")]); done.append("SSID=" + val)
        elif kind == "wifi_pass":
            if len(val) < 8:
                return {"ok": False, "error": "WiFi password must be at least 8 characters"}
            a.queue_set([(self._WLAN + "KeyPassphrase", val, "string")]); done.append("WiFi password set")
        elif kind == "apn":
            if not val:
                return {"ok": False, "error": "enter an APN"}
            a.queue_set([(self._PPP + "APN", val, "string")]); done.append("APN=" + val)
        elif kind == "inform_interval":
            n = max(10, int(val or "300"))
            a.queue_set([(self._MGMT + "PeriodicInformEnable", "1", "boolean"),
                         (self._MGMT + "PeriodicInformInterval", str(n), "unsignedInt")])
            done.append("inform every %ds" % n)
        elif kind == "inform_now":
            a.queue_schedule_inform(5); done.append("ScheduleInform 5s")
        elif kind == "reboot":
            a.queue_reboot(); done.append("Reboot")
        elif kind == "ping":
            host = val or "8.8.8.8"
            a.queue_set([(self._PING + "Host", host, "string"),
                         (self._PING + "NumberOfRepetitions", "4", "unsignedInt"),
                         (self._PING + "Timeout", "2000", "unsignedInt"),
                         (self._PING + "DataBlockSize", "32", "unsignedInt"),
                         (self._PING + "DiagnosticsState", "Requested", "string")])
            a.queue_get([self._PING + "DiagnosticsState", self._PING + "SuccessCount",
                         self._PING + "FailureCount", self._PING + "AverageResponseTime"])
            done.append("IPPing " + host)
        else:
            return {"ok": False, "error": "unknown preset"}
        return {"ok": True, "queued": done, "cr": self._tr069_cr_now()}

    def _lan_ip(self):
        """The PC's own LAN address on the device's subnet - what the CPE can
        reach (the browser's 127.0.0.1 Host is useless to the device)."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect((self.state.device_host, 9))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except OSError:
            return HOST_BIND

    def _file_base(self):
        port = getattr(self.state, "acs_port", 0) or self.server.server_address[1]
        return "%s:%d" % (self._lan_ip(), port)

    def _tr069_download(self, b):
        """Send a file TO the device (Download RPC). The device fetches it from
        this ACS; the destination on the device is set by FileType, not a path."""
        name = os.path.basename(b.get("file", ""))
        url = b.get("url", "") or (("http://%s/files/%s" % (self._file_base(), name)) if name else "")
        size = 0
        fp = PUSH_DIR / name if name else None
        if fp and fp.is_file():
            size = fp.stat().st_size
        self.state.acs.queue_download(url, file_type=b.get("file_type", "1 Firmware Upgrade Image"),
                                      target=name, size=size)
        return {"ok": bool(url), "url": url, "size": size}

    def _tr069_upload(self, b):
        """Get a file FROM the device (Upload RPC). We tell the device to PUT its
        file to a URL on this ACS; _recv_upload saves it under RECV_DIR."""
        name = os.path.basename(b.get("file", "") or "") or ("upload_%d.bin" % int(time.time()))
        url = "http://%s/upload/%s" % (self._file_base(), name)
        self.state.acs.queue_upload(url, file_type=b.get("file_type", "1 Vendor Configuration File"))
        return {"ok": True, "url": url, "name": name}

    def _recv_upload(self, name):
        safe = os.path.basename(name) or "upload.bin"
        n = int(self.headers.get("Content-Length", 0) or 0)
        data = self.rfile.read(n) if n else b""
        try:
            RECV_DIR.mkdir(parents=True, exist_ok=True)
            (RECV_DIR / safe).write_bytes(data)
        except OSError as e:  # noqa: BLE001
            return self._send(500, str(e).encode())
        self._send(200, b"OK")

    def _received_files(self):
        try:
            RECV_DIR.mkdir(parents=True, exist_ok=True)
            return [{"name": f.name, "size": f.stat().st_size}
                    for f in sorted(RECV_DIR.iterdir()) if f.is_file()]
        except OSError:
            return []

    def _serve_received(self, name):
        safe = os.path.basename(name)
        fp = RECV_DIR / safe
        if not safe or not fp.is_file():
            return self._send(404, b"no such file")
        data = fp.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Disposition", 'attachment; filename="%s"' % safe)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    # -- device controls (web-API goforms, NO injection) ------------------
    @staticmethod
    def _ok(res):
        if isinstance(res, dict):
            r = str(res.get("result", res.get("ret", ""))).lower()
            return ("fail" not in r and "error" not in r) if r else True
        return True

    def _dev_status(self):
        try:
            from zlts20 import commands
            from zlts20.commands import SIGNAL, BAND_CELL, APN, DEVICE
            c = self.state.read_client()
            # One multi-key GET instead of four sequential reads: proc_get takes
            # many cmds at once, so signal + band + apn + device come back in a
            # single round-trip (the Device page did four).
            keys = list(dict.fromkeys(tuple(SIGNAL) + tuple(BAND_CELL)
                                      + tuple(APN) + tuple(DEVICE)))
            data = c.get(*keys, multi=True)
            if not isinstance(data, dict):
                data = {}
            sig = bc = ap = dv = data
            # Variant fallbacks, read from this box's own bound client only:
            # the Demo-Webs build has no wa_inner_version (use cr_version) and
            # no lte_rsrp (use rssi). Never another box's reading.
            fw = dv.get("wa_inner_version", "") or dv.get("cr_version", "")
            rsrp = sig.get("lte_rsrp", "")
            if not str(rsrp).strip():
                try:
                    rsrp = str(c.get("rssi") or "")
                except Exception:  # noqa: BLE001
                    rsrp = ""
            rows = [
                ("device", (dv.get("cr_version", "") + "  " + dv.get("imei", "")).strip()),
                ("firmware", fw),
                ("imsi / iccid", (dv.get("sim_imsi", "") + "  " + dv.get("iccid", "")).strip()),
                ("apn", (ap.get("wan_apn", "") + "  (" + ap.get("apn_mode", "") + ")").strip()),
                ("rsrp / rsrq", (str(rsrp) + "  /  " + sig.get("lte_rsrq", "")).strip()),
                ("band", (bc.get("lte_band", "") + "  active " + bc.get("wan_active_band", "")).strip()),
                ("net mode", bc.get("net_select_mode", "")),
                ("band lock", (bc.get("band_state", "") + "  " + bc.get("band_list", "")).strip()),
            ]
            return {"ok": True, "rows": rows}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)}

    def _dev_write(self, kind, b):
        try:
            from zlts20.goforms import Writes
            w = Writes(self.state.logged_client())
            if kind == "apn":
                res = w.set_apn(b.get("name", "") or "wrice", b.get("apn", ""),
                                auth=b.get("auth", "0") or "0",
                                user=b.get("user", "") or "",
                                password=b.get("password", "") or "")
            elif kind == "bearer":
                res = w.set_bearer_preference(b.get("preference", "NETWORK_auto"))
            elif kind == "antenna":
                res = w.set_antenna(b.get("only_antenna", "0") or "0",
                                    b.get("lte_txpower") or None)
            elif kind == "loginlock":
                res = w.login_lock(b.get("lock_code", ""))
            elif kind == "devmode":
                res = w.set_device_mode(b.get("mode", "user") or "user")
            else:
                return {"ok": False, "error": "unknown op"}
            return {"ok": self._ok(res), "result": res}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)}

    @staticmethod
    def _parse_bands(v):
        """Best-effort: parse a supported/locked LTE band list. Accepts CSV
        like '1,3,7,20' or 'B1 B3 B7', else returns []."""
        import re
        out = set()
        for tok in re.split(r"[^0-9]+", str(v or "")):
            if tok.isdigit():
                n = int(tok)
                if 1 <= n <= 120:
                    out.add(n)
        return sorted(out)

    def _dev_bands(self):
        """Supported + currently locked LTE bands.

        TZ_GET_LOCK_BAND (the switch the device's own web UI calls) is
        authoritative; the proc_get `band_list` field is only a fallback, and
        `tz_lte_bands` is what the modem advertises as supported. Reading the
        wrong source is why an applied lock looked like it had no effect.
        """
        try:
            c = self.state.read_client()
            out = {"ok": True, "supported": [], "locked": [], "state": "",
                   "source": "proc_get"}
            try:
                from zlts20.goforms import Writes
                g = Writes(c).get_lock_band()
                if isinstance(g, dict):
                    out["locked"] = self._parse_bands(g.get("band_list", ""))
                    out["state"] = str(g.get("band_state", "") or "")
                    out["source"] = "TZ_GET_LOCK_BAND"
            except Exception:  # noqa: BLE001 - fall back to proc_get
                pass
            if out["source"] != "TZ_GET_LOCK_BAND" or not out["locked"]:
                d = c.get("band_list", "band_state", multi=True)
                if isinstance(d, dict):
                    if not out["locked"]:
                        out["locked"] = self._parse_bands(d.get("band_list", ""))
                    if not out["state"]:
                        out["state"] = str(d.get("band_state", "") or "")
            out["supported"] = self._parse_bands(c.get("tz_lte_bands"))
            # The modem only advertises a subset; locked (and other common)
            # bands can still be selected, so show them too instead of hiding.
            base = [1,2,3,5,7,8,12,13,17,20,25,26,28,30,38,39,40,41,66,71]
            out["bands"] = sorted(set(out["supported"]) | set(base)
                                 | set(out["locked"]))
            return out
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)}

    def _dev_webjs(self, b):
        """Read the device's own web JS (no shell) and return lines matching a
        query - so we can discover the EXACT goform/fields this firmware uses
        (e.g. for network selection) instead of guessing."""
        import urllib.request
        q = (b.get("q") or "NETWORK").upper()
        host = self.state.device_host
        paths = ["/js/service.js", "/web/js/service.js", "/jsapp/js/service.js",
                 "/js/app.js", "/js/main.js", "/js/config.js", "/js/ajax.js"]
        hits = []
        for pth in paths:
            try:
                txt = urllib.request.urlopen("http://%s%s" % (host, pth),
                                             timeout=5).read().decode("utf-8", "replace")
            except Exception:  # noqa: BLE001
                continue
            for ln in txt.splitlines():
                up = ln.upper()
                if q in up and ("GOFORM" in up or "NETWORK" in up or "CMD=" in up or "SCAN" in up):
                    hits.append({"file": pth, "line": ln.strip()[:220]})
            if hits:
                break
        return {"ok": bool(hits), "hits": hits[:50], "tried": paths}

    def _dev_band(self, b):
        """Apply a band lock, then READ IT BACK and report what the device says.

        The firmware answers an empty/odd body on some builds, which the generic
        _ok() would call a success; so a write only counts as done when
        TZ_GET_LOCK_BAND then reports exactly the requested set. The reply is
        passed through, so a refusal is visible instead of silent.
        """
        try:
            from zlts20.goforms import Writes
            w = Writes(self.state.logged_client())
            op = b.get("op", "get")
            if op == "get":
                return {"ok": True, "result": w.get_lock_band()}
            if op == "clear":
                want = []
                res = w.set_lock_band(band_state="0")
            else:
                want = sorted({int(x) for x in
                               re.split(r"[^0-9]+", b.get("band_list", "") or "")
                               if x})
                if not want:
                    return {"ok": False, "error": "tick at least one band"}
                res = w.set_lock_band(band_state="1",
                                      band_list=",".join(str(x) for x in want))
            after = {}
            try:
                g = w.get_lock_band()
                if isinstance(g, dict):
                    after = {"locked": self._parse_bands(g.get("band_list", "")),
                             "state": str(g.get("band_state", "") or "")}
            except Exception:  # noqa: BLE001
                pass
            verified = bool(after) and set(after.get("locked") or []) == set(want)
            return {"ok": self._ok(res), "result": res, "after": after,
                    "verified": verified, "reply": str(res)[:220]}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)}

    def _dev_network(self, b):
        try:
            from zlts20.goforms import Writes
            w = Writes(self.state.logged_client())
            if b.get("op") == "select":
                res = w.set_network(b.get("plmn", "") or "", b.get("rat", "7") or "7")
                return {"ok": self._ok(res), "result": res}
            w.scan_networks()
            raw = ""
            for _ in range(40):
                time.sleep(1.0)
                st = w.c.get("m_netselect_status")
                raw = str(st) if st is not None else ""
                if raw and "," in raw and raw not in ("0", "None"):
                    break
            return {"ok": True, "operators": self._parse_operators(raw), "raw": raw[:400]}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)}

    @staticmethod
    def _parse_operators(raw):
        """Best-effort parse of ZTE net-scan output (';' records of comma
        fields: longName,shortName,plmn,stat,rat). Unknown builds -> []."""
        ops = []
        for rec in str(raw).split(";"):
            f = [x.strip() for x in rec.split(",")]
            if len(f) >= 3 and f[2].isdigit():
                ops.append({"name": f[0] or f[1] or f[2], "plmn": f[2],
                            "stat": f[3] if len(f) > 3 else "",
                            "rat": f[4] if len(f) > 4 else ""})
        return ops

    # -- drivers: bundled USB packages for the selected unit --
    def _drivers_status(self):
        """Packages + the unit's real USB interfaces, so the view follows it."""
        from zlts20 import drivers as drv
        try:
            st = drv.status()
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)}
        usb = drv.usb_present()
        pids = sorted({u["pid"] for u in usb if u.get("pid")})
        pid = pids[0] if len(pids) == 1 else ""
        return {"ok": True,
                "device": {"host": self.state.device_host,
                           "source": self.state.device_source or "",
                           "link": self._link_type(self.state.device_host) or ""},
                "admin": bool(st.get("admin")),
                "packages": st.get("packages") or [],
                "map": st.get("interface_map") or [],
                "usb": usb, "pids": pids,
                "recommended": drv.recommended("", pid)}

    def _drivers_install(self, b):
        """Install packages directly when elevated, else through one UAC prompt."""
        from zlts20 import drivers as drv
        names = [n for n in (b.get("names") or []) if isinstance(n, str)] or None
        res = drv.install(names)
        if not res.get("ok") and res.get("need_admin"):
            res = drv.install_elevated(names)
        return res

    # -- shell handlers --
    def _shell_methods(self):
        """Auto-discover which shell transports are OBTAINABLE on this box, over
        this box's own link. A transport is obtainable if its port is open now,
        or (telnet/ssh) it can still be enabled over the web - unless a prior
        enable on this box already failed, which marks it shell-less so the UI
        disables the terminal instead of failing again. ADB needs its own port.
        """
        host = self.state.device_host
        src = self.state.device_source or None
        t0 = time.time()
        # Probe every port AT ONCE, not one after another: sequential probes
        # stacked ~5s of timeouts (worse over RNDIS, where a closed port is
        # filtered rather than refused), which is what made the Shell page slow
        # to appear. Parallel, it is bounded by the single slowest probe.
        import concurrent.futures as _cf
        _specs = {"t4719": 4719, "t23": 23, "ssh": 8357, "adb": 5555, "http": 80}
        with _cf.ThreadPoolExecutor(max_workers=len(_specs)) as _ex:
            _f = {k: _ex.submit(shmod.probe_port, host, port,
                                timeout=1.2 if k == "t4719" else 1.0, source_ip=src)
                  for k, port in _specs.items()}
            _r = {}
            for k, fut in _f.items():
                try:
                    _r[k] = fut.result()
                except Exception:  # noqa: BLE001
                    _r[k] = False
        telnet = _r["t4719"] or _r["t23"]
        ssh = _r["ssh"]
        adb = _r["adb"]
        http = _r["http"]
        reachable = bool(telnet or ssh or adb or http)
        rtt = int((time.time() - t0) * 1000) if reachable else None
        link = self._link_type(host)
        # A box whose daemon-enable already failed is remembered as shell-less,
        # so we stop offering a shell we proved we cannot get.
        failed = self.state.cred_key() in getattr(self.state, "no_shell", set())
        enableable = bool(http) and not failed
        obtainable = {
            "telnet": bool(telnet) or enableable,
            "ssh": bool(ssh) or enableable,
            "adb": bool(adb),
        }
        has_shell = any(obtainable.values())
        rec = ("telnet" if obtainable["telnet"] else
               "ssh" if obtainable["ssh"] else
               "adb" if obtainable["adb"] else None)
        reason = "" if has_shell else (
            "no root shell: this variant does not ship or allow enabling one"
            if failed else "device is not reachable on this link")
        # The injection bootstrap is the last resort when no daemon is obtainable,
        # and it is spent once per device, so the console has to be able to show
        # that state instead of offering a button that can only fail.
        attempted = self.state.cred_key() in getattr(self.state, "inject_tried", set())
        return {"ok": True, "reachable": reachable, "rtt": rtt, "link": link,
                "recommended": rec, "has_shell": has_shell,
                "obtainable": obtainable,
                "open": {"telnet": bool(telnet), "ssh": bool(ssh), "adb": bool(adb)},
                "injection_attempted": attempted,
                "injection_hint": ("" if not attempted else
                                   "injection already attempted once on this device"),
                "no_shell_reason": reason}

    def _link_type(self, host):
        """'usb' | 'wifi' | 'lan' | None - the link this box is reached over.

        Prefers the pinned source (device_source), so a box on USB-RNDIS reads
        as USB even though another box shares 192.168.1.1 over Wi-Fi. Falls back
        to the default-route adapter only when no source is pinned.
        """
        from zlts20 import discover as disc
        src = self.state.device_source
        # cache the adapter list briefly: local_links() shells out to
        # ipconfig/netsh, and several reads call this per page load.
        import time as _t
        c = getattr(self.state, "_links_cache", None)
        if not c or (_t.time() - c[0]) > 2.0:
            try:
                self.state._links_cache = (_t.time(), disc.local_links())
            except Exception:  # noqa: BLE001
                self.state._links_cache = (_t.time(), [])
        links = self.state._links_cache[1]
        if src:
            try:
                for l in links:
                    if l.get("ip") == src:
                        return l.get("kind") or None
            except Exception:  # noqa: BLE001
                pass
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect((host, 9))
            local_ip = s.getsockname()[0]
            s.close()
        except Exception:  # noqa: BLE001
            return None
        try:
            for l in disc.local_links():
                if l.get("ip") == local_ip or disc.same_subnet(l.get("ip", ""), host):
                    return l.get("kind") or None
        except Exception:  # noqa: BLE001
            return None
        return None

    def _shell_open(self, b):
        st = self.state
        transport = b.get("transport", "telnet")
        pw = b.get("password", "") or ""
        with st.lock:
            self._shell_close_locked()
            try:
                c = st.client()
                if transport == "adb":
                    res = shmod.enable_adb(c, st.device_host)
                    if not res["adb_open"]:
                        return self._shell_fallback({
                            "ok": False, "needs_reboot": res.get("needs_reboot"),
                            "error": res.get("error") or "adbd enabled but port 5555 not listening"})
                    sh = shmod.open_shell(st.device_host, "adb", source_ip=st.device_source or None)
                    banner = sh.exec("uname -a; id")
                    st.shell, st.shell_transport = sh, "adb"
                    return {"ok": True, "transport": "adb", "banner": banner}
                res = shmod.enable_shell(c, st.device_host, ssh=(transport == "ssh"))
                if not res["flagged"]:
                    # The device refused the daemon-enable goform: this variant
                    # cannot give a shell. Remember it so the UI stops offering.
                    st.no_shell.add(st.cred_key())
                    return self._shell_fallback({"ok": False, "error": res["error"]})
                open_t = "ssh" if (transport == "ssh" and res["ssh_open"]) else (
                    "telnet" if res["telnet_open"] else "")
                if not open_t:
                    return self._shell_fallback({
                        "ok": False, "needs_reboot": res["needs_reboot"],
                        "error": "daemon enabled but port not listening"})
                sh = shmod.open_shell(st.device_host, open_t, password=pw, source_ip=st.device_source or None)
                banner = sh.exec("") if open_t == "telnet" else sh.exec("uname -a; id")
                st.shell, st.shell_transport = sh, open_t
                return {"ok": True, "transport": open_t, "banner": banner}
            except Exception as e:  # noqa: BLE001
                return self._shell_fallback({"ok": False, "error": str(e)})

    def _shell_reboot(self, b):
        st = self.state
        transport = b.get("transport", "telnet")
        pw = b.get("password", "") or ""
        with st.lock:
            self._shell_close_locked()
            try:
                c = st.client()
                if transport == "adb":
                    shmod.set_secure(c, adb=True)
                    try:
                        shmod.reboot(c)
                    except Exception:  # noqa: BLE001 - reboot drops the HTTP conn
                        pass
                    import time as _t
                    _t.sleep(25)
                    port = None
                    end = _t.time() + 150
                    while _t.time() < end:
                        port = shmod.first_open(st.device_host, shmod.ADB_PORTS, source_ip=st.device_source or None)
                        if port:
                            break
                        _t.sleep(4)
                    if not port:
                        return {"ok": False, "error": "adbd still not listening after reboot"}
                    sh = shmod.open_shell(st.device_host, "adb", source_ip=st.device_source or None)
                    banner = sh.exec("uname -a; id")
                    st.shell, st.shell_transport = sh, "adb"
                    return {"ok": True, "transport": "adb", "banner": banner}
                res = shmod.reboot_apply(c, st.device_host, want_ssh=(transport == "ssh"))
                if not res["transport"]:
                    return {"ok": False, "error": res["error"]}
                sh = shmod.open_shell(st.device_host, res["transport"], password=pw, source_ip=st.device_source or None)
                banner = sh.exec("") if res["transport"] == "telnet" else sh.exec("uname -a; id")
                st.shell, st.shell_transport = sh, res["transport"]
                return {"ok": True, "transport": res["transport"], "banner": banner}
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "error": str(e)}

    def _shell_inject(self, b):
        st = self.state
        transport = b.get("transport", "telnet")
        at = b.get("at", "") or ""
        pw = b.get("password", "") or ""
        with st.lock:
            self._shell_close_locked()
            try:
                c = st.client()
                res = shmod.inject_start(c, st.device_host, at, want_ssh=(transport == "ssh"))
                if not res["transport"]:
                    return {"ok": False, "error": res["error"]}
                sh = shmod.open_shell(st.device_host, res["transport"], password=pw, source_ip=st.device_source or None)
                banner = sh.exec("") if res["transport"] == "telnet" else sh.exec("uname -a; id")
                st.shell, st.shell_transport = sh, res["transport"]
                return {"ok": True, "transport": res["transport"], "banner": banner}
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "error": str(e)}

    def _shell_patch(self, b):
        """Install the vendor files this unit's own boot hooks call but the build
        omits, and set the flags those hooks read (onbox.patch_unit).

        Only the unit's hooks decide what is installed and every byte comes from
        payload/ unchanged, verified by hash on the unit; a build that already
        ships its daemons is left untouched. Needs the root shell it already
        has, so this is a repair, not another bootstrap.
        """
        from urllib.parse import quote
        from zlts20 import onbox
        try:
            names: Dict[str, str] = {}
            if PAYLOAD_DIR.is_dir():
                for p in sorted(PAYLOAD_DIR.iterdir()):
                    if p.is_file() and p.suffix.lower() != ".md":
                        names[p.name] = hashlib.sha256(p.read_bytes()).hexdigest()
            if not names:
                return {"ok": False, "error": "the app has no payload files to install"}
            sh = self._open_root_telnet()
            try:
                base = self._file_base()
                return onbox.patch_unit(
                    sh, names,
                    lambda n: "http://%s/files/%s" % (base, quote(n)))
            finally:
                try:
                    sh.close()
                except Exception:  # noqa: BLE001
                    pass
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)}

    def _shell_unpatch(self, b):
        """Put the unit back exactly as it was found (onbox.unpatch_unit).

        Patch records what it installed and what every flag read before it was
        written, so this deletes those files and restores those values rather
        than guessing a default. A unit we never patched has no record and only
        has its daemon flags cleared.
        """
        from zlts20 import onbox
        try:
            sh = self._open_root_telnet()
            try:
                return onbox.unpatch_unit(sh)
            finally:
                try:
                    sh.close()
                except Exception:  # noqa: BLE001
                    pass
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e), "log": []}

    def _solve_knowledge_path(self):
        """Where the solver remembers builds (per install, not per device)."""
        return os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            ".cache", "solve", "known.json")

    @staticmethod
    def _shell_is_root(sh) -> bool:
        """Does this session really run as uid 0?

        The same rule the solver uses on a transport: one command, and only its
        own output counts. A shell at a login prompt answers with the prompt
        text, so this is false rather than "unknown".
        """
        try:
            return "0" in (sh.exec("id -u", settle=0.6) or "").split()
        except Exception:  # noqa: BLE001 - a dead shell is simply not used
            return False

    def _solver_recon(self):
        """Read-only recon of the connected unit, shared by button and chat.

        A shell the console already holds goes into the recon, so `recon` in the
        chat reports the same capabilities Auto solve plans from (exec, daemon,
        the surviving tools and /tmp) instead of only what the web surface
        answers. The reads are taken under the session's shell lock, the one the
        terminal uses, so they cannot interleave with a typed command. A stale
        shell only loses its own facts: recon fails into `errors`.

        Only a root session is used. A session sitting at the `TZ login:` prompt
        (discovery can hand one back) answers every read with the login text, so
        its readings would key the memory to a build this unit is not; that
        session is skipped and the recon stays web-only, as before.
        """
        from zlts20 import recon
        st = self.state
        sh = st.shell
        try:
            if sh is None:
                return recon.collect(st.client, st.device_host,
                                     source_ip=st.device_source or None)
            with st.shell_lock:
                if not self._shell_is_root(sh):
                    sh = None
                return recon.collect(st.client, st.device_host,
                                     source_ip=st.device_source or None,
                                     shell=sh)
        except Exception as e:  # noqa: BLE001 - recon is never fatal
            return {"errors": [str(e)], "caps": {}, "ports": {}, "web": {}}

    def _adopt_shell(self, shell, transport):
        """Take a verified shell into the console session."""
        self.state.shell = shell
        self.state.shell_transport = transport

    def _solver_recipes(self, say):
        """Every way into this unit, as recipes the planner can compose."""
        from zlts20 import agent
        from zlts20 import shell as shmod

        st = self.state
        host = st.device_host
        src = st.device_source or None
        pw = st.password if st.password is not None else ""
        busybox_url = "http://%s/files/busybox" % self._file_base()

        def verified(port, tr):
            return shmod._verify_shell(host, port, tr, password=pw,
                                       source_ip=src)

        def get_client():
            return st.client()

        def step_existing(facts):
            for tr, ports in (("telnet", shmod.TELNET_PORTS),
                              ("ssh", shmod.SSH_PORTS),
                              ("adb", shmod.ADB_PORTS)):
                port = shmod.first_open(host, ports, source_ip=src)
                if not port:
                    continue
                sh = verified(port, tr)
                if sh is not None:
                    return agent.StepResult(True, "%s answered on %d" % (tr, port),
                                            shell=sh, transport=tr,
                                            facts={"daemon": True},
                                            grants=(agent.SHELL,))
            return agent.StepResult(False, "no daemon answered a command")

        def step_web_flag(facts):
            try:
                shmod.set_secure(get_client(), telnet=True, ssh=True)
            except Exception as e:  # noqa: BLE001
                return agent.StepResult(False, "flag goform refused: %s" % e)
            end = time.time() + 20.0
            while time.time() < end:
                for tr, ports in (("telnet", shmod.TELNET_PORTS),
                                  ("ssh", shmod.SSH_PORTS)):
                    port = shmod.first_open(host, ports, source_ip=src)
                    if port:
                        sh = verified(port, tr)
                        if sh is not None:
                            return agent.StepResult(
                                True, "flag took effect, %s on %d" % (tr, port),
                                shell=sh, transport=tr, facts={"flag": True},
                                grants=(agent.SHELL,))
                time.sleep(1.5)
            return agent.StepResult(
                False, "flag written but no daemon started: the build ships none "
                       "or wants a reboot", facts={"flag": True})

        def step_at(facts):
            from zlts20 import webtools
            res = webtools.start_shell(get_client(), host, source_ip=src)
            if not res.get("ok"):
                return agent.StepResult(False, res.get("error")
                                        or "AT passthrough failed")
            sh = verified(int(res.get("port") or 0), "telnet")
            if sh is not None:
                return agent.StepResult(True, "AT %s started the daemon"
                                        % res.get("command"), shell=sh,
                                        transport="telnet", facts={"at": True},
                                        grants=(agent.SHELL,))
            return agent.StepResult(False, "AT accepted the verb but no shell answered")

        def step_reboot(facts):
            """The persisted flag plus a reboot: deterministic, but it reboots."""
            res = shmod.reboot_apply(get_client(), host, want_ssh=True)
            port = 0
            tr = ""
            end = time.time() + 30.0
            while time.time() < end and not port:
                for name, ports in (("telnet", shmod.TELNET_PORTS),
                                    ("ssh", shmod.SSH_PORTS)):
                    port = shmod.first_open(host, ports, source_ip=src)
                    if port:
                        tr = name
                        break
                if not port:
                    time.sleep(2.0)
            if not port:
                return agent.StepResult(False, res.get("error")
                                        or "rebooted but no daemon came up")
            sh = verified(port, tr)
            if sh is not None:
                return agent.StepResult(True, "flag + reboot gave %s on %d"
                                        % (tr, port), shell=sh, transport=tr,
                                        grants=(agent.SHELL,))
            return agent.StepResult(False, "port %d opened but no command ran" % port)

        def injection_runner(vec):
            """One vector as its own provider, so a dead handler is a fallback."""
            def run(facts):
                res = shmod.bootstrap_shell(get_client(), host,
                                            busybox_url=busybox_url, password=pw,
                                            source_ip=src, vectors=[vec])
                tr = res.get("transport") or ""
                if not tr:
                    return agent.StepResult(False, res.get("error")
                                            or "%s gave nothing" % vec["goform"])
                sh = shmod.open_shell(host, tr, username="root", password=pw,
                                      source_ip=src)
                if "1" in (sh.exec("echo $((0+1))", settle=0.5) or ""):
                    return agent.StepResult(True, "shell via %s" % vec["goform"],
                                            shell=sh, transport=tr,
                                            grants=(agent.SHELL,))
                try:
                    sh.close()
                except Exception:  # noqa: BLE001
                    pass
                return agent.StepResult(False, "%s reported %s but no command ran"
                                        % (vec["goform"], tr))
            return run

        recipes = [
            agent.Recipe("existing daemon", agent.SHELL, step_existing,
                         risk=1, cost=4.0),
            agent.Recipe("web flag", agent.SHELL, step_web_flag,
                         requires=(agent.WEB,), risk=2, cost=22.0,
                         note="daemon flag, no reboot"),
            agent.Recipe("at passthrough", agent.SHELL, step_at,
                         requires=(agent.AT,), risk=3, cost=18.0,
                         note="vendor AT verb starts the shipped daemon"),
            agent.Recipe("flag + reboot", agent.SHELL, step_reboot,
                         requires=(agent.WEB,), risk=5, cost=150.0,
                         note="persisted flag, needs a boot"),
        ]
        for i, vec in enumerate(shmod.INJECT_VECTORS):
            recipes.append(agent.Recipe(
                "injection:%s" % vec["goform"], agent.SHELL,
                injection_runner(vec), requires=(agent.WEB,), risk=4,
                cost=30.0 + 5.0 * i,
                note=vec.get("changes") or "one injected command"))
        return recipes

    def _shell_solve(self, b):
        """Auto solve: recon this unit, then let the planner decide.

        Recon is read-only. From what it finds the planner picks a provider for
        the goal (a transport that ran a command as root), composes a chain when
        a capability is missing, and replaces a provider that answered nothing
        with the next one that provides the same thing. What worked and what did
        not is kept per build fingerprint, so the second unit of a build starts
        from the answer instead of from a fixed ladder.
        """
        from zlts20 import agent
        from zlts20 import recon

        st = self.state
        log = []

        def say(msg):
            log.append(msg)

        facts = agent.Facts(host=st.device_host,
                            source_ip=st.device_source or "")
        found = self._solver_recon()
        for cap, on in (found.get("caps") or {}).items():
            if on:
                facts.grant(cap)
        say("recon: %s" % recon.summary(found))
        for err in (found.get("errors") or [])[:3]:
            facts.note("recon: %s" % err)

        knowledge = agent.Knowledge(self._solve_knowledge_path(), log=say)
        facts.build = knowledge.adopt(found)
        ident = recon.identity(found)
        if facts.build:
            seen = knowledge.for_build(facts.build)
            if seen.get("chain"):
                say("memory: build %s was solved before via %s"
                    % (facts.build, " -> ".join(seen["chain"])))
            for name, why in (seen.get("failed") or {}).items():
                say("memory: %s failed on this build before (%s)" % (name, why))

        planner = agent.Planner(self._solver_recipes(say), log=say,
                                knowledge=knowledge)
        res = planner.solve(facts)
        if res.get("ok"):
            self._adopt_shell(res["shell"], res["transport"])
            try:
                # The same web session as the pre-solve recon, so the identity
                # this records under is the one the next run will look for.
                deeper = recon.collect(client=st.client, host=st.device_host,
                                       source_ip=st.device_source or None,
                                       shell=res["shell"])
                deeper_build = knowledge.adopt(deeper)
                if deeper_build and deeper_build != facts.build:
                    # The richer recon names the build the earlier one could not;
                    # move what was just learned with it instead of stranding it.
                    knowledge.migrate(deeper_build, [facts.build])
                    facts.build = deeper_build
                if deeper_build:
                    ident = recon.identity(deeper)
                    say("build: %s" % deeper_build)
            except Exception:  # noqa: BLE001 - post-solve recon is a bonus
                pass
        try:
            knowledge.record(facts.build, res, ident=ident)
            knowledge.save()
        except Exception as e:  # noqa: BLE001 - memory never breaks a solve
            say("memory: not saved (%s)" % type(e).__name__)
        return {"ok": bool(res.get("ok")), "transport": res.get("transport") or "",
                "log": log + planner.explain(res), "gaps": res.get("gaps") or [],
                "plan": res.get("chain") or [], "build": facts.build,
                "error": "" if res.get("ok") else "no way in found on this unit"}

    def _ws_solve(self):
        """WebSocket: one command line in, reply lines out, about this unit.

        The panel in the shell view talks to this. It is the same planner Auto
        solve runs, with the same recipes and the same memory, so a `solve`
        typed here and the button cannot disagree, and neither can accept a
        transport that did not run a command.
        """
        key = self.headers.get("Sec-WebSocket-Key")
        if not key:
            return self._send(400, b"expected websocket")
        acc = base64.b64encode(hashlib.sha1((key + _WS_GUID).encode()).digest()).decode()
        try:
            self.wfile.write(
                b"HTTP/1.1 101 Switching Protocols\r\n"
                b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                + ("Sec-WebSocket-Accept: %s\r\n\r\n" % acc).encode())
            self.wfile.flush()
        except OSError:
            return
        from zlts20 import agent
        from zlts20 import assistant as asst

        st = self.state
        sock = self.connection
        sock.settimeout(1.0)
        buf = bytearray()

        def send(text):
            try:
                _ws_send(sock, text)
            except OSError:
                raise SystemExit

        chat = asst.Assistant(
            recon=self._solver_recon,
            recipes=self._solver_recipes,
            knowledge=agent.Knowledge(self._solve_knowledge_path()),
            apply_shell=self._adopt_shell,
            host=st.device_host, source_ip=st.device_source or "")
        send("solver ready on %s. type `help` for commands." % st.device_host)
        try:
            while True:
                frame = _ws_recv_frame(sock, buf)
                if frame is None:
                    continue
                op, payload = frame
                if op == 0x8:
                    break
                if op not in (0x1, 0x2):
                    continue
                line = payload.decode("utf-8", "replace").strip()
                if not line:
                    continue
                try:
                    chat.handle(line, send)
                except SystemExit:
                    break
                except Exception as e:  # noqa: BLE001 - one command cannot kill the panel
                    send("error: %s: %s" % (type(e).__name__, e))
                send("")  # a blank line ends one answer
        except OSError:
            pass

    def _shell_exec(self, b):
        st = self.state
        with st.lock:
            if not st.shell:
                return {"ok": False, "error": "not connected"}
            try:
                return {"ok": True, "out": st.shell.exec(b.get("cmd", ""))}
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "error": str(e)}

    def _shell_raw(self, b):
        st = self.state
        with st.lock:
            sh = st.shell
            if not sh:
                return {"ok": False, "error": "not connected"}
            try:
                data = b.get("data", "")
                if hasattr(sh, "_write") and hasattr(sh, "_read"):
                    sh._write(data)
                    time.sleep(float(b.get("wait", 0.3)))
                    return {"ok": True, "out": sh._read(0.8)}
                return {"ok": True, "out": sh.exec(data)}
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "error": str(e)}

    def _login_reset(self):
        """Clear the firmware's web-login lockout counter.

        The counter is nv `psw_fail_num_str` and there is no goform for it, so
        the root shell is the reset path; verified live (5 -> 0, no reboot).
        """
        from zlts20 import onbox
        st = self.state
        try:
            sh = self._open_root_telnet()
            res = onbox.clear_login_lockout(
                sh, device_host=st.device_host,
                source_ip=getattr(st, "device_source", "") or "")
            st._authed, st._auth_at, st._auth_err = None, 0.0, ""
            return {"ok": bool(res.get("ok")), **res}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)}

    def _device_discover(self, b=None):
        """Find the unit on any local subnet, profile it, and retarget the app.

        The unit may not be at 192.168.1.1 (an engineer can change the LAN IP,
        and a USB unit sits on a different subnet), so probe every local subnet
        gateway + the common CPE IPs instead of assuming one address.
        """
        from zlts20 import discover as disc
        b = b or {}
        source = (b.get("source") or "").strip() or None
        target = (b.get("host") or "").strip() or None
        link = (b.get("link") or "").strip() or None
        if link == "any":
            link = None
        try:
            prof = disc.profile(target, source_ip=source, timeout=6.0,
                                link=link, budget=25.0)
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)}
        with self.state.lock:
            if prof.host and prof.host != self.state.device_host:
                self._shell_close_locked()
                self.state.device_host = prof.host
            hosts = getattr(self.state, "device_hosts", None)
            if hosts is None:
                hosts = self.state.device_hosts = []
            if prof.host and prof.host not in hosts:
                hosts.append(prof.host)
        return {"ok": True, "host": prof.host, "link": link or "any",
                "profile": prof.as_dict(),
                "summary": {"transport": prof.shell_transport or "none",
                            "login": prof.shell_login, "nv": prof.nv_cmd,
                            "model": prof.model, "firmware": prof.firmware,
                            "web": prof.web_endpoint, "locked": prof.locked,
                            "notes": prof.notes}}

    def _shell_enter(self, b=None):
        """Any-means root shell: an existing daemon first, else enable a native
        one and reboot, else ask the firmware's own AT handler over USB. Nothing
        is uploaded and no box file is written (see zlts20/discover.py)."""
        from zlts20 import discover as disc
        with self.state.lock:
            self._shell_close_locked()
            try:
                sh, transport, login, meta = disc.ensure_shell(
                    self.state.device_host, password=self.state.password,
                    source_ip=self.state.device_source or None)
                banner = sh.exec("uname -a; id")
                if meta["host"] and meta["host"] != self.state.device_host:
                    self.state.device_host = meta["host"]
                    if meta["host"] not in self.state.device_hosts:
                        self.state.device_hosts.append(meta["host"])
                self.state.shell, self.state.shell_transport = sh, transport
                return {"ok": True, "transport": transport, "login": login,
                        "bootstrapped": meta["bootstrapped"],
                        "steps": meta["steps"], "banner": banner}
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "error": str(e)}

    def _shell_open_discovered(self, reason: str):
        """Last-resort connect with NO web login: discovery tries the bundled
        telnetd (23), stock telnet (4719) with known creds, ssh (legacy kex) and
        adb. Covers units whose web API refuses, and shells already listening."""
        from zlts20 import discover as disc
        st = self.state
        try:
            sh, transport, login = disc.open_shell(
                st.device_host, timeout=6.0,
                source_ip=st.device_source or None,
                password=st.password or None)
            banner = sh.exec("uname -a; id")
            st.shell, st.shell_transport = sh, transport
            return {"ok": True, "transport": transport, "login": login,
                    "banner": banner, "discovered": True}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": reason, "discovery": str(e)}

    def _shell_fallback(self, fail: Dict):
        """Return a discovery result if it worked, else the original failure."""
        got = self._shell_open_discovered(fail.get("error", ""))
        if got.get("ok"):
            return got
        fail["discovery"] = got.get("discovery", "")
        return fail

    def _device_candidates(self):
        """Auto-detect reachable units on every local link for the switcher.

        Wi-Fi, LAN and USB-RNDIS are equal citizens: enumerate each local
        interface, probe its CPE gateway bound to that interface's own
        address, and list every unit that answers. Saved/targeted IPs and
        the current device are kept too. Nothing is assumed reachable - every
        candidate is live-probed (port 80 / 4719 / 23).
        """
        cands, seen = [], set()
        cur_ip = (self.state.device_host or "").strip()
        cur_src = (getattr(self.state, "device_source", "") or "").strip()

        def add(ip, label, source="", current=False):
            # Candidates are keyed by (ip, source), NOT ip alone: two units can
            # share 192.168.1.1 over Wi-Fi and USB-RNDIS, and each must appear
            # as its own row so the user can pick the right box. The source is
            # the local interface a probe/request binds to.
            ip = (ip or "").strip()
            source = (source or "").strip()
            if not ip:
                return
            key = (ip, source)
            if key in seen:
                for c in cands:
                    if c["ip"] == ip and c.get("source", "") == source:
                        if current:
                            c["current"] = True
                        if (not c.get("label")) and label:
                            c["label"] = label
                        break
                return
            seen.add(key)
            cands.append({"ip": ip, "label": label, "source": source,
                          "current": bool(current)})

        try:
            from zlts20 import discover as disc
            links = disc.local_links()
        except Exception:  # noqa: BLE001
            links = []

        # One candidate per local link, each bound to its own interface. Two
        # links that share a gateway (two boxes on 192.168.1.1) yield two rows.
        for link in links:
            gw = (link.get("gateway") or "").strip()
            src = (link.get("ip") or "").strip()
            if not gw or gw == src:
                continue
            kind = link.get("kind") or ""
            label = {"usb": "USB (RNDIS)", "wifi": "WiFi",
                     "lan": "LAN"}.get(kind, kind or "link")
            is_cur = (gw == cur_ip and (src == cur_src or not cur_src))
            add(gw, label, src, current=is_cur)

        # The current device, if no local link produced it (manual / remote IP).
        if cur_ip and not any(
                c["ip"] == cur_ip and (c.get("source", "") == cur_src or not cur_src)
                for c in cands):
            add(cur_ip, "current", cur_src, current=True)

        # Saved manual IPs that no link covers.
        for ip in getattr(self.state, "device_hosts", []) or []:
            ip = (ip or "").strip()
            if ip and not any(c["ip"] == ip for c in cands):
                add(ip, "saved", "")

        # Live up/down for each candidate, bound to its own source so the two
        # 192.168.1.1 rows report their own box, not whichever the OS routes to.
        from concurrent.futures import ThreadPoolExecutor

        def _probe(c):
            src = c.get("source") or None
            try:
                return bool(shmod.probe_port(c["ip"], 80, timeout=0.5, source_ip=src)
                            or shmod.probe_port(c["ip"], 4719, timeout=0.5, source_ip=src))
            except Exception:  # noqa: BLE001
                return False

        with ThreadPoolExecutor(max_workers=8) as ex:
            for c, up in zip(cands, ex.map(_probe, cands)):
                c["up"] = bool(up)
        cands.sort(key=lambda c: not c.get("current"))   # current first
        return cands

    def _device_host_get(self):
        return {"ok": True, "host": self.state.device_host,
                "source": getattr(self.state, "device_source", ""),
                "candidates": self._device_candidates()}

    def _device_host_set(self, b):
        host = (b.get("host", "") or "").strip()
        if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
            return {"ok": False, "error": "enter a valid IPv4 address"}
        source = (b.get("source", "") or "").strip()
        if source and not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", source):
            source = ""
        # If the caller gave no source, derive it from the local links, so two
        # units sharing 192.168.1.1 over Wi-Fi and USB still bind correctly.
        if not source:
            try:
                from zlts20 import discover as disc
                source = disc.source_for(host) or ""
            except Exception:  # noqa: BLE001
                source = ""
        src = source or None
        with self.state.lock:
            self._shell_close_locked()        # drop any shell bound to the old host
            self.state.remember_creds()       # keep the box we're leaving
            self.state.device_host = host
            self.state.device_source = source
            self.state.load_creds()           # restore this box's own (or defaults)
            self.state._authed, self.state._auth_at = None, 0.0
            self.state._auth_err = ""
            hosts = getattr(self.state, "device_hosts", None)
            if hosts is None:
                hosts = self.state.device_hosts = []
            if host not in hosts:
                hosts.append(host)
        return {"ok": True, "host": host, "source": source, "up": bool(
            shmod.probe_port(host, 80, timeout=0.6, source_ip=src)
            or shmod.probe_port(host, 4719, timeout=0.6, source_ip=src))}

    def _shell_vectors(self):
        """The injection channels this toolkit knows, in the order it tries them."""
        from zlts20 import shell as shmod
        return {"ok": True,
                "attempted": (self.state.cred_key()
                              in getattr(self.state, "inject_tried", set())),
                "vectors": [{"goform": v["goform"], "field": v["field"],
                             "changes": v.get("changes", "")}
                            for v in shmod.INJECT_VECTORS]}

    def _ensure_device_shell(self, *, injection: bool = False,
                             vector: Optional[str] = None):
        """The one shell for this device: opened on demand, then reused.

        Every view used to open its own telnet per operation, so the unit saw a
        new session (and a new login) for each click. Now Files, Firmware,
        Unlock and the on-box ops all go through state.shell, health-checked
        before reuse. Falls back to the discovery transports (adb / ssh /
        login telnet) when telnet is not up on this unit.

        `injection` is the opt-in for the whitelist-injection bootstrap: it
        reboots the unit, so a normal shell request never triggers it, and even
        an explicit one gets a single attempt per device.
        """
        st = self.state
        with st.shell_lock:
            sh = st.shell
            if sh is not None:
                try:
                    if "1" in sh.exec("echo $((0+1))", settle=0.5):
                        return _SharedShell(sh, st.shell_lock)
                except Exception:  # noqa: BLE001 - dead session, reopen
                    pass
                try:
                    sh.close()
                except Exception:  # noqa: BLE001
                    pass
                st.shell = None

            host = st.device_host
            src = st.device_source or None
            pw = st.password if st.password is not None else "admin"
            err = []
            port = shmod.first_open(host, shmod.TELNET_PORTS, source_ip=src)
            if port:
                try:
                    # Same login ladder as the terminal: the stored web password
                    # is not always the box's shell account, and a login that is
                    # not root is worse than none here.
                    sh = self._telnet_root(host, port, pw or "")
                    st.shell, st.shell_transport = sh, "telnet"
                    return _SharedShell(sh, st.shell_lock)
                except Exception as e:  # noqa: BLE001
                    err.append("telnet %d: %s" % (port, e))
            try:
                from zlts20 import discover as disc
                sh, transport, login = disc.open_shell(host, timeout=6.0,
                                                       source_ip=src,
                                                       password=pw or None)
                st.shell, st.shell_transport = sh, transport
                return _SharedShell(sh, st.shell_lock)
            except Exception as e:  # noqa: BLE001
                err.append("discovery: %s" % e)

            # Last resort, and only on request: this build ships no daemon at
            # all (DEMO new_RR_B has no telnetd, no adbd and an unimplemented
            # TZ_CMD_SECURE_LOGIN), so a shell has to be pushed in through the
            # REMOVE_WHITE_SITE injection. It reboots the unit, so it runs only
            # when the caller asked for it, once per device.
            if not injection:
                err.append("injection bootstrap: not requested")
            elif _dev_key(host or "", src or "") in st.inject_tried:
                err.append("injection bootstrap: already attempted once on this "
                           "device")
            else:
                st.inject_tried.add(_dev_key(host or "", src or ""))
                try:
                    res = shmod.bootstrap_shell(
                        st.client(), host, source_ip=src, password=pw or "",
                        busybox_url="http://%s/files/busybox" % self._file_base(),
                        vectors=([shmod.vector_by_name(vector)] if vector else None))
                    st.last_bootstrap = res
                    if res.get("transport"):
                        tr = res["transport"]
                        sh = shmod.open_shell(host, tr, username="root",
                                              password=pw, source_ip=src)
                        sh.exec("id -u", settle=0.3)
                        st.shell, st.shell_transport = sh, tr
                        return _SharedShell(sh, st.shell_lock)
                    err.append("injection bootstrap: %s"
                               % res.get("error", "failed"))
                except Exception as e:  # noqa: BLE001
                    err.append("injection bootstrap: %s" % e)
            raise RuntimeError("no root shell on %s (%s)"
                               % (host, "; ".join(err[-2:])))

    def _open_root_telnet(self, *, injection: bool = False):
        """Borrow the shared device shell - never a new telnet per operation.

        Callers may close() it; that is a no-op, so the session stays warm for
        the next view and the unit is not re-logged-in on every click.
        """
        return self._ensure_device_shell(injection=injection)

    def _shell_bootstrap(self, b):
        """Explicit request for the injection bootstrap; one attempt per device.

        The attempt walks every injection channel until one starts a shell, and
        reports them all back so the terminal can show which handler answered.
        An optional ``vector`` pins a single channel by goform name.
        """
        vec = (b.get("vector") or "").strip() or None
        try:
            sh = self._ensure_device_shell(injection=True, vector=vec)
            try:
                sh.exec("", settle=0.2)
            finally:
                sh.close()
            res = getattr(self.state, "last_bootstrap", None) or {}
            return {"ok": True, "transport": self.state.shell_transport,
                    "vector": res.get("vector"),
                    "attempts": res.get("attempts") or []}
        except Exception as e:  # noqa: BLE001
            res = getattr(self.state, "last_bootstrap", None) or {}
            return {"ok": False, "error": str(e),
                    "attempts": res.get("attempts") or []}

    def _fs_list(self, b):
        from zlts20 import onbox
        sh = None
        try:
            sh = self._open_root_telnet()
            return {"ok": True, **onbox.list_dir(sh, b.get("path", "/") or "/")}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)}
        finally:
            try:
                if sh:
                    sh.close()
            except Exception:  # noqa: BLE001
                pass

    def _fs_push(self, b):
        """Upload a staged PC file to an absolute path on the device.

        Two steps by design: the browser PUTs the bytes to /local/<name> (raw,
        no base64), then the device fetches them with its own busybox wget from
        our /files/<name>. That needs nothing extra on the unit - the stock
        busybox has no base64/httpd - and works on every family build. The size
        is read back from the device afterwards, so a truncated transfer is
        reported instead of silently "done".
        """
        import posixpath
        from urllib.parse import unquote
        name = os.path.basename(unquote((b.get("name") or "").strip()))
        if not name or not (PUSH_DIR / name).is_file():
            return {"ok": False, "error": "the upload did not reach the app (retry)"}
        folder = (b.get("dir") or "/").strip() or "/"
        if not folder.startswith("/"):
            return {"ok": False, "error": "target folder must be an absolute path"}
        save_as = os.path.basename((b.get("as") or "").strip()) or name
        remote_path = posixpath.normpath(posixpath.join(folder, save_as))
        local_size = (PUSH_DIR / name).stat().st_size
        sh = None
        try:
            from zlts20 import onbox
            sh = self._open_root_telnet()
            from urllib.parse import quote
            url = "http://%s/files/%s" % (self._file_base(), quote(name))
            res = onbox.push_file(sh, url, remote_path)
            device_size = None
            if res.get("ok"):
                raw = sh.exec("wc -c < '%s' 2>/dev/null" % remote_path, settle=0.8)
                digits = re.findall(r"\d+", raw.replace("\r", ""))
                if digits:
                    device_size = int(digits[-1])
            verified = bool(res.get("ok")) and device_size == local_size
            return {"ok": bool(res.get("ok")), "verified": verified,
                    "remote": remote_path, "local_size": local_size,
                    "device_size": device_size,
                    "listing": res.get("listing", ""), "out": res.get("out", "")}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)}
        finally:
            try:
                if sh:
                    sh.close()
            except Exception:  # noqa: BLE001
                pass
            try:
                (PUSH_DIR / name).unlink(missing_ok=True)   # staged copy is done
            except OSError:
                pass

    def _fs_pull(self, b):
        import posixpath
        path = (b.get("path", "") or "").strip()
        is_dir = bool(b.get("dir"))
        if not path or not path.startswith("/"):
            return {"ok": False, "error": "need an absolute device path"}
        sh = None
        try:
            sh = self._open_root_telnet()
            out_dir = os.path.join(os.path.expanduser("~"), "Desktop", "zlts20-files")
            os.makedirs(out_dir, exist_ok=True)
            base = posixpath.basename(path.rstrip("/")) or "root"
            safe = re.sub(r"[^A-Za-z0-9_.-]", "_", base)
            local = os.path.join(out_dir, safe + (".tar.gz" if is_dir else ""))
            return self._pull(sh, path, local, is_dir=is_dir)
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)}
        finally:
            try:
                if sh:
                    sh.close()
            except Exception:  # noqa: BLE001
                pass

    def _offline_reading(self, host: str, source: str, why: str) -> Dict:
        """Answer from the saved reading when the unit cannot be reached.

        A unit can be powered down or on a link that is not up; showing the last
        reading it did provide (clearly marked, and per device) beats an empty
        page, as long as it is never presented as live.
        """
        saved = _saved_reading(host, source, "unlock")
        if not saved:
            return {"ok": False, "live": False, "host": host, "error": why}
        data = dict(saved.get("data") or {})
        data.update({"ok": False, "live": False, "cached": True, "host": host,
                     "cached_at": saved.get("ts"), "error": why})
        return data

    def _unlock_op(self, do: bool):
        """Open a short-lived root shell and read (or clear) the SIM lock.

        Self-contained one-click op: it opens its own telnet root shell so it
        works without the interactive Shell page being connected, and closes it
        after. Credentials and lock keys are the device's own (family-safe).
        Successful reads are saved per device, so an offline unit still shows
        its last known state (marked), never another unit's.
        """
        from zlts20 import simunlock
        st = self.state
        host = st.device_host
        source = st.device_source or ""
        sh = None
        try:
            sh = self._open_root_telnet()
            res = simunlock.unlock(sh) if do else simunlock.read_status(sh)
            if isinstance(res, dict) and not res.get("error"):
                _save_reading(host, source, "unlock", res)
            out = dict(res or {})
            out.update({"live": True, "host": host})
            return out
        except Exception as e:  # noqa: BLE001
            return self._offline_reading(host, source, str(e))
        finally:
            try:
                if sh:
                    sh.close()
            except Exception:  # noqa: BLE001
                pass

    def _wait_cmd(self, sh, cmd, timeout=60.0, marker="__WRDONE__"):
        """Run a device command and block until it finishes (marker echoed).

        The stock busybox lacks base64, so transfers go over TFTP from a temp
        file; the temp must be fully written before TFTP reads it, and exec()
        returns on idle, not on completion - hence the explicit marker wait.
        """
        if not (hasattr(sh, "_write") and hasattr(sh, "_read")):
            return sh.exec(cmd, settle=min(timeout, 6.0))
        sh._write("%s; echo %s\n" % (cmd, marker))
        end = time.time() + timeout
        buf = ""
        while time.time() < end:
            buf += sh._read(1.0)
            if marker in buf:
                break
        return buf

    def _pull(self, sh, remote, local_path, *, is_dir=False):
        """Pull a device path to local_path, link-agnostic and self-selecting.

        Tries fast TFTP when a listener route exists (works on stock busybox,
        which has no base64); falls back to universal chunked base64-over-shell,
        which works over RNDIS/USB or any build whose busybox HAS base64 (box 2
        after patching). One of the two always works, whatever the link."""
        lan = self._lan_ip()
        tftp_err = ""
        if lan and not lan.startswith("127."):
            try:
                r = self._pull_tftp(sh, remote, local_path, is_dir=is_dir, lan=lan)
                if r.get("ok"):
                    r["via"] = "tftp"
                    return r
                tftp_err = r.get("error", "tftp failed")
            except Exception as e:  # noqa: BLE001
                tftp_err = "tftp: %s" % e
        else:
            tftp_err = "no LAN listener route for tftp"
        r2 = self._pull_b64(sh, remote, local_path, is_dir=is_dir)
        if r2.get("ok"):
            r2["via"] = "base64"
            return r2
        r2["error"] = "no working transfer: tftp(%s); base64(%s)" % (
            tftp_err, r2.get("error", ""))
        return r2

    def _read_until(self, sh, cmd, start, end, timeout=120.0):
        """Run cmd bracketed by echo markers and return the text strictly
        between the last start marker and the following end marker. Uses the
        raw read loop so a large stream is not cut at an idle gap."""
        if hasattr(sh, "_write") and hasattr(sh, "_read"):
            sh._write("echo %s; %s; echo %s\n" % (start, cmd, end))
            deadline = time.time() + timeout
            buf = ""
            while time.time() < deadline:
                buf += sh._read(1.0)
                a = buf.rfind(start)
                if a >= 0 and buf.find(end, a + len(start)) >= 0:
                    break
        else:
            buf = sh.exec("echo %s; %s; echo %s" % (start, cmd, end), settle=2.5)
        a = buf.rfind(start)
        b = buf.find(end, a + len(start)) if a >= 0 else -1
        return buf[a + len(start):b] if (a >= 0 and b > a) else ""

    def _pull_b64(self, sh, remote, local_path, *, is_dir=False):
        """Universal fallback: stream the node out as base64 over the shell, in
        1 MiB chunks (dd skip/count) so a huge partition never rides one read.
        Needs base64 on the device; stops at the first short/empty chunk."""
        import base64 as _b64, re as _re, posixpath
        S, E = "ZWRB64S", "ZWRB64E"

        def dec(seg):
            c = "".join(_re.findall(r"[A-Za-z0-9+/=]", seg or ""))
            if len(c) % 4:
                c = c[:-(len(c) % 4)]
            try:
                return _b64.b64decode(c, validate=False)
            except Exception:  # noqa: BLE001
                return b""
        try:
            if is_dir:
                parent = posixpath.dirname(remote.rstrip("/")) or "/"
                base = posixpath.basename(remote.rstrip("/")) or "."
                data = dec(self._read_until(
                    sh, "tar czf - -C '%s' '%s' 2>/dev/null | base64" % (parent, base),
                    S, E, timeout=120.0))
                if not data:
                    return {"ok": False, "error": "base64 dir read empty (no base64 on device?)"}
                with open(local_path, "wb") as f:
                    f.write(data)
                return {"ok": True, "bytes": len(data), "path": local_path}
            chunk, total, i = 1048576, bytearray(), 0
            while True:
                piece = dec(self._read_until(
                    sh, "dd if='%s' bs=%d skip=%d count=1 2>/dev/null | base64"
                    % (remote, chunk, i), S, E, timeout=120.0))
                if not piece:
                    break
                total += piece
                i += 1
                if len(piece) < chunk:
                    break
            if not total:
                return {"ok": False, "error":
                        "base64 read empty (device has no base64, or node is empty)"}
            with open(local_path, "wb") as f:
                f.write(total)
            return {"ok": True, "bytes": len(total), "path": local_path}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": "base64 pull: %s" % e}

    def _pull_tftp(self, sh, remote, local_path, *, is_dir=False, lan=""):
        """Fast path: device pushes the file to a one-shot TFTP receiver on the
        PC. Needs a reachable listener route, but no base64 on the device."""
        from zlts20 import tftp as _tftp
        import posixpath
        src, cleanup = remote, ""
        if is_dir:
            parent = posixpath.dirname(remote.rstrip("/")) or "/"
            base = posixpath.basename(remote.rstrip("/")) or "."
            src = "/tmp/_wr_pull.tgz"
            self._wait_cmd(sh, "tar czf %s -C '%s' '%s' 2>/dev/null" % (src, parent, base))
            cleanup = src
        elif remote.startswith("/dev/"):
            src = "/tmp/_wr_pull.bin"
            self._wait_cmd(sh, "dd if='%s' of=%s bs=65536 2>/dev/null" % (remote, src))
            cleanup = src
        rx = _tftp.TftpReceiver(bind_ip=lan, port=0, timeout=40).start()
        try:
            name = os.path.basename(local_path)
            out = sh.exec(_tftp.put_command(src, name, lan, rx.port), settle=1.5)
            if not rx.wait(40) or rx.error:
                return {"ok": False, "error": rx.error or "transfer timed out",
                        "dev_out": (out or "").strip()[-160:]}
            with open(local_path, "wb") as f:
                f.write(rx.data)
            return {"ok": True, "bytes": len(rx.data), "path": local_path}
        finally:
            rx.close()
            if cleanup:
                try:
                    sh.exec("rm -f %s 2>/dev/null" % cleanup, settle=0.3)
                except Exception:  # noqa: BLE001
                    pass

    def _fw_list(self):
        st = self.state
        with st.lock:
            try:
                from zlts20 import firmware as fw
                return {"ok": True, "parts": fw.read_mtd(self._ensure_device_shell())}
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "error": str(e)}

    def _fw_dump(self, b):
        st = self.state
        dev = b.get("dev", "")
        with st.lock:
            try:
                sh = self._ensure_device_shell()
                from zlts20 import firmware as fw
                out_dir = os.path.join(os.path.expanduser("~"), "Desktop", "zlts20-firmware")
                os.makedirs(out_dir, exist_ok=True)
                parts = fw.read_mtd(sh)
                targets = [p for p in parts if p["dev"] == dev] if dev else parts
                if dev and not targets:
                    targets = [{"dev": dev, "name": dev.split("/")[-1]}]
                results = []
                for p in targets:
                    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", p.get("name", "")) or p["dev"].split("/")[-1]
                    out = os.path.join(out_dir, "%s_%s.bin" % (p["dev"].split("/")[-1], safe))
                    r = self._pull(sh, p["dev"], out)
                    r.update({"dev": p["dev"], "name": p.get("name", "")})
                    results.append(r)
                return {"ok": any(r.get("ok") for r in results), "dir": out_dir, "result": results}
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "error": str(e)}

    def _backup_root(self):
        return Path(__file__).resolve().parent.parent / "backups"

    def _backup_key(self):
        st = self.state
        return re.sub(r"[^A-Za-z0-9_.-]", "_",
                      "%s_%s" % (st.device_host or "dev", st.device_source or "default"))

    def _dev_hash(self, sh, node):
        """Hash a flash node ON THE DEVICE (busybox sha256sum, else md5sum), so
        the dump can be proven complete against the box's own view of the
        partition. Returns (algo, hexdigest) or ("", "") if neither tool is
        present."""
        for tool, alg in (("sha256sum", "sha256"), ("md5sum", "md5")):
            try:
                out = sh.exec("%s %s 2>/dev/null" % (tool, node), settle=3.0)
            except Exception:  # noqa: BLE001
                continue
            m = re.search(r"\b([0-9a-f]{32,64})\b", (out or "").lower())
            if m:
                return alg, m.group(1)
        return "", ""

    def _fw_backup_status(self, b):
        prog = getattr(self.state, "backup", None) or {"running": False}
        return {"ok": True, "progress": prog}

    def _fw_backup(self, b):
        """Start a full backup in the background and return at once; the UI
        polls /api/fw/backup/status for live per-partition progress. Read-only
        on the device."""
        st = self.state
        if getattr(st, "backup", {}).get("running"):
            return {"ok": True, "started": False, "running": True}
        st.backup = {"running": True, "total": 0, "done": 0,
                     "current": "reading partitions", "dir": "",
                     "complete": False, "error": "", "partitions": []}
        threading.Thread(target=self._fw_backup_run, daemon=True).start()
        return {"ok": True, "started": True}

    def _fw_backup_run(self):
        """Background worker: dump every partition via the link-agnostic _pull,
        hash each ON THE DEVICE and against the saved bytes, and update
        self.state.backup as it goes so the UI can show progress live."""
        import json as _json, hashlib, time
        from zlts20 import firmware as fw
        st = self.state
        prog = st.backup
        try:
            with st.lock:
                sh = self._ensure_device_shell()
                parts = fw.read_mtd(sh)
                if not parts:
                    prog.update({"running": False,
                                 "error": "no /proc/mtd partitions (need a root shell)"})
                    return
                stamp = time.strftime("%Y%m%d-%H%M%S")
                out_dir = self._backup_root() / self._backup_key() / stamp
                out_dir.mkdir(parents=True, exist_ok=True)
                prog["dir"] = str(out_dir)
                prog["total"] = len(parts)
                prog["current"] = ""
                prog["partitions"] = [{"name": p.get("name", ""), "dev": p["dev"],
                                       "status": "pending"} for p in parts]
                entries = []
                for idx, part in enumerate(parts):
                    prog["current"] = part.get("name", "") or part["dev"]
                    prog["partitions"][idx]["status"] = "dumping"
                    nm = re.sub(r"[^A-Za-z0-9_.-]", "_", part.get("name", "")) or "part"
                    fname = "%s_%s.bin" % (part["dev"].split("/")[-1], nm)
                    local = out_dir / fname
                    node = part["dev"].replace("/dev/mtd", "/dev/mtdblock")
                    alg, dhash = self._dev_hash(sh, node)
                    pr = self._pull(sh, part["dev"], str(local))
                    if not pr.get("ok") or not local.is_file():
                        entries.append({"dev": part["dev"], "name": part.get("name", ""),
                                        "ok": False, "error": pr.get("error", "transfer failed")})
                        prog["partitions"][idx]["status"] = "FAILED"
                        prog["done"] = idx + 1
                        continue
                    data = local.read_bytes()
                    host = (hashlib.md5(data).hexdigest() if alg == "md5"
                            else hashlib.sha256(data).hexdigest())
                    match = bool(dhash) and host == dhash
                    entries.append({
                        "dev": part["dev"], "name": part.get("name", ""),
                        "size": len(data), "file": fname, "alg": alg or "sha256",
                        "device_hash": dhash, "host_hash": host,
                        "sha256": hashlib.sha256(data).hexdigest(),
                        "ok": match, "verified": match,
                        "error": "" if match else (
                            "device hash tool missing - cannot prove completeness"
                            if not dhash else "device/host hash mismatch - truncated/corrupt")})
                    prog["partitions"][idx]["status"] = "ok" if match else (
                        "unverified" if not dhash else "MISMATCH")
                    prog["done"] = idx + 1
                complete = bool(entries) and all(e.get("ok") for e in entries)
                manifest = {"device": {"host": st.device_host, "source": st.device_source},
                            "created": stamp, "complete": complete,
                            "method": "pull(tftp|base64)", "partitions": entries}
                (out_dir / "manifest.json").write_text(
                    _json.dumps(manifest, indent=2), encoding="utf-8")
                prog.update({"running": False, "complete": complete, "current": "",
                             "error": "" if complete else
                             "incomplete - a partition failed or did not verify (see list)"})
        except Exception as e:  # noqa: BLE001
            prog.update({"running": False, "error": str(e)})

    def _fw_backups(self, b):
        """List this device's backups, newest first, with their complete flag."""
        import json as _json
        base = self._backup_root() / self._backup_key()
        out = []
        if base.is_dir():
            for d in sorted(base.iterdir(), reverse=True):
                mf = d / "manifest.json"
                if mf.is_file():
                    try:
                        m = _json.loads(mf.read_text(encoding="utf-8"))
                        out.append({"dir": str(d), "created": m.get("created", d.name),
                                    "complete": m.get("complete", False),
                                    "parts": len(m.get("partitions", []))})
                    except Exception:  # noqa: BLE001
                        pass
        return {"ok": True, "backups": out}

    def _fw_verify(self, b):
        """Re-read a saved backup and re-hash every partition against its
        manifest, so you know it is intact before trusting it as a restore
        point. Pure local read; the device is not touched."""
        import json as _json, hashlib
        try:
            d = (b.get("dir") or "").strip()
            if d:
                out_dir = Path(d)
            else:
                base = self._backup_root() / self._backup_key()
                cands = ([x for x in sorted(base.iterdir(), reverse=True)
                          if (x / "manifest.json").is_file()] if base.is_dir() else [])
                if not cands:
                    return {"ok": False, "error": "no backup found for this device yet"}
                out_dir = cands[0]
            man = _json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
            results, ok_all = [], True
            for e in man.get("partitions", []):
                if not e.get("ok"):
                    results.append({"name": e.get("name", ""), "dev": e.get("dev", ""),
                                    "status": "was-incomplete"}); ok_all = False; continue
                fp = out_dir / e["file"]
                if not fp.is_file():
                    results.append({"name": e["name"], "dev": e["dev"], "status": "MISSING"})
                    ok_all = False; continue
                good = hashlib.sha256(fp.read_bytes()).hexdigest() == e["sha256"]
                results.append({"name": e["name"], "dev": e["dev"],
                                "status": "ok" if good else "HASH MISMATCH"})
                ok_all = ok_all and good
            return {"ok": ok_all, "dir": str(out_dir), "results": results,
                    "verdict": "intact restore point" if ok_all else
                    "NOT a safe restore point - re-run the backup"}
        except Exception as ex:  # noqa: BLE001
            return {"ok": False, "error": str(ex)}

    def _shell_close(self):
        with self.state.lock:
            self._shell_close_locked()

    def _shell_close_locked(self):
        if self.state.shell:
            try:
                self.state.shell.close()
            except Exception:  # noqa: BLE001
                pass
            self.state.shell = None

    def _push_files(self):
        try:
            PUSH_DIR.mkdir(parents=True, exist_ok=True)
            return [{"name": f.name, "size": f.stat().st_size}
                    for f in sorted(PUSH_DIR.iterdir()) if f.is_file()]
        except OSError:
            return []

    # -- cwmp --
    def _acs_url(self):
        # MUST be the PC's LAN IP, not the browser's 127.0.0.1 Host - the device
        # reaches us over the LAN, and 127.0.0.1 is its own localhost (why it
        # never Informed). _file_base() returns <lan-ip>:<port>.
        return "http://%s/cwmp" % self._file_base()

    def _handle_cwmp(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(n) if n else b""
        reply, code = self.state.acs.handle(raw)
        self.send_response(code)
        if reply:
            self.send_header("Content-Type", 'text/xml; charset="utf-8"')
            self.send_header("SOAPAction", "")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        if reply:
            self.wfile.write(reply)


class _ExclusiveServer(ThreadingHTTPServer):
    """HTTPServer that refuses to share its port.

    socketserver sets SO_REUSEADDR, and on Windows that lets a second bind of
    the same port SUCCEED - the old instance and the new one then both listen
    and the OS hands connections to either, so the browser can be served by
    stale code and every page looks broken. Exclusive binding makes the second
    bind fail, which is what the free-port fallback in MgmtServer.start expects.
    """

    allow_reuse_address = False
    daemon_threads = True

    def handle_error(self, request, client_address):
        """A client that walked away is normal; anything else still reports.

        socketserver logs every exception from a request thread here, so a
        closed tab or a browser that gave up on a slow device operation would
        print a full traceback and look like the server crashed. It did not: the
        connection simply ended. Real faults still go to the default handler.
        """
        import sys
        if isinstance(sys.exc_info()[1],
                      (BrokenPipeError, ConnectionAbortedError,
                       ConnectionResetError, TimeoutError)):
            return
        super().handle_error(request, client_address)


class MgmtServer:
    def __init__(self, device_host, password, port=8720, username: str = "admin",
                 source: str = ""):
        self.state = _State(device_host, password)
        self.state.username = username or "admin"
        # The box is chosen upstream (the desktop app) and its link pinned here,
        # so every read/write binds to that interface - RNDIS data over RNDIS,
        # LAN over LAN, Wi-Fi over Wi-Fi - even when two boxes share 192.168.1.1.
        self.state.device_source = source or ""
        if source:
            self.state.remember_creds()
        self.port = port
        self._httpd = None
        self._lan_httpd = None
        self._thread = None

    def _start_lan(self) -> None:
        """Open the CPE-facing listener: /cwmp, /files, /upload only.

        The console must not be exposed on the LAN, but the CPE has to reach the
        ACS and the files for Download/Upload RPCs. Both listeners share one
        _State, so they see the same ACS session.
        """
        self.state.acs_port = 0
        lan = _lan_ip_for(self.state.device_host)
        if not lan or lan.startswith("127."):
            return
        handler = type("H", (_Handler,), {"state": self.state, "lan_only": True})
        try:
            self._lan_httpd = _ExclusiveServer((lan, 0), handler)
        except OSError:
            self._lan_httpd = None
            return
        self.state.acs_port = self._lan_httpd.server_address[1]
        threading.Thread(target=self._lan_httpd.serve_forever,
                         daemon=True).start()

    def start(self):
        """Serve the console on loopback, on any free port if 8720 is taken.

        A previous app instance that is still running keeps holding the default
        port, and a failed bind used to break every console page with nothing
        visible but a toast. Loopback only: this is a local panel, and binding
        0.0.0.0 also makes Windows raise a firewall prompt that can leave the
        bound socket unreachable if it is dismissed.
        """
        if self._httpd:
            return self.url
        handler = type("H", (_Handler,), {"state": self.state})
        try:
            self._httpd = _ExclusiveServer(("127.0.0.1", self.port), handler)
        except OSError:
            self._httpd = _ExclusiveServer(("127.0.0.1", 0), handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        self._start_lan()
        return self.url

    def stop(self):
        for srv in (self._lan_httpd, self._httpd):
            if srv:
                try:
                    srv.shutdown()
                    srv.server_close()
                except Exception:  # noqa: BLE001
                    pass
        self._lan_httpd = None
        self._httpd = None

    @property
    def url(self):
        return "http://%s:%d" % (HOST_BIND, self.port)
