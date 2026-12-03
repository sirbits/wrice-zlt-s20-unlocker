"""Core device client: session, login, and the proc_get / proc_post transport.

Reverse-engineered from the router's own /js/service.js (firmware S20_1.13.6).
Everything the stock web UI does, it does through these two endpoints.
"""

from __future__ import annotations

import base64
import hashlib
from typing import Any, Dict, Iterable, Optional, Union

import requests
from requests.adapters import HTTPAdapter


class _SourceBindAdapter(HTTPAdapter):
    """Pin outgoing connections to a local source address.

    Needed when a second unit is reached over a different interface (e.g.
    USB-RNDIS) but answers on the SAME management IP (192.168.1.1) as the first:
    only binding the egress interface routes the request to the right box.
    """

    def __init__(self, source_ip: str, **kw: Any) -> None:
        self._src = (source_ip, 0)
        super().__init__(**kw)

    def init_poolmanager(self, *a: Any, **kw: Any):  # type: ignore[override]
        kw["source_address"] = self._src
        return super().init_poolmanager(*a, **kw)

    def proxy_manager_for(self, *a: Any, **kw: Any):  # type: ignore[override]
        kw["source_address"] = self._src
        return super().proxy_manager_for(*a, **kw)


class ApiError(RuntimeError):
    """The router returned an error result for a request."""


class LoginError(ApiError):
    """Authentication failed (wrong password, or bad token/random_login)."""


def parse_lockout(data: Dict[str, Any], max_fail: int = 5) -> Dict:
    """Interpret the firmware's web-login counter.

    The device keeps failed logins in nv (``psw_fail_num_str``) and, once it
    reaches ``MAX_LOGIN_COUNT``, refuses logins for ``login_lock_time`` seconds
    (300 on this build). Pure so it is testable without a device.
    """
    def num(v: Any) -> int:
        try:
            return int(str(v).strip())
        except (TypeError, ValueError):
            return 0

    data = data if isinstance(data, dict) else {}
    fails = num(data.get("psw_fail_num_str"))
    left = num(data.get("login_lock_time"))
    return {"fails": fails, "max_fail": max_fail, "lock_seconds": left,
            "locked": fails >= max_fail and left > 0}


class LockoutError(LoginError):
    """Login is locked out (too many failed attempts; MAX_LOGIN_COUNT=5)."""


def _b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def _sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()  # lowercase hex


class ZltClient:
    """A logged-in (or anonymous) session against a ZLT S20 web API.

    Typical use::

        c = ZltClient("192.168.1.1")
        c.login("admin")
        print(c.get("imei", "cr_version"))

    The client holds one HTTP session (cookie jar) and the current CSRFToken.
    Read with :meth:`get`, write with :meth:`post`. Higher-level typed wrappers
    live in :mod:`zlts20.commands` and :mod:`zlts20.goforms`.
    """

    def __init__(
        self,
        host: str = "192.168.1.1",
        *,
        scheme: str = "http",
        timeout: float = 10.0,
        source_ip: Optional[str] = None,
    ) -> None:
        self.host = host
        self.base = f"{scheme}://{host}"
        self.timeout = timeout
        self.source_ip = source_ip or None
        self.token: Optional[str] = None
        self._logged_in = False
        # Newer firmware (LOGIN_SECURITY_SUPPORT, e.g. the "Orange" Vue UI) ships
        # no per-login random_login nonce and transmits the CSRFToken as
        # sha256(token). Discovered at login, not hardcoded; older builds keep
        # the raw token. See _csrf() and login().
        self.secure_token = False

        self.session = requests.Session()
        if self.source_ip:
            # Bind every request to this interface, so two units that share
            # 192.168.1.1 over Wi-Fi and USB-RNDIS stay apart.
            self.session.mount("http://", _SourceBindAdapter(self.source_ip))
            self.session.mount("https://", _SourceBindAdapter(self.source_ip))
        # The UI sends this Referer on every call; the firmware checks it.
        self.session.headers.update(
            {
                "Referer": f"{self.base}/index.html",
                "X-Requested-With": "XMLHttpRequest",
                "User-Agent": "zlts20-toolkit",
            }
        )

    # -- transport ---------------------------------------------------------

    def get(
        self,
        *cmds: str,
        multi: Optional[bool] = None,
        is_test: bool = False,
    ) -> Union[str, Dict[str, Any]]:
        """GET proc_get for one or more read commands.

        One cmd returns its scalar value; several return a dict keyed by cmd.
        ``multi`` defaults to True when more than one cmd is requested.
        """
        if not cmds:
            raise ValueError("at least one cmd is required")
        if multi is None:
            multi = len(cmds) > 1

        params: Dict[str, str] = {
            "isTest": "true" if is_test else "false",
            "cmd": ",".join(cmds),
        }
        if multi:
            params["multi_data"] = "1"

        r = self.session.get(
            f"{self.base}/reqproc/proc_get",
            params=params,
            timeout=self.timeout,
        )
        r.raise_for_status()
        data = _parse_json(r)

        if len(cmds) == 1 and isinstance(data, dict):
            # proc_get returns {"<key>": value}; the key usually equals the cmd
            # but not always (get_random_login -> {"random_login": ...}).
            if cmds[0] in data:
                return data[cmds[0]]
            if len(data) == 1:
                return next(iter(data.values()))
            return data
        return data

    def _csrf(self) -> str:
        """The CSRFToken value to transmit.

        Newer firmware (LOGIN_SECURITY_SUPPORT) sends sha256(token); older
        firmware sends the raw token. The flag is discovered at login, so a
        variant on either scheme works through the same write path.
        """
        tok = self.token or ""
        return _sha256_hex(tok) if (self.secure_token and tok) else tok

    def post(self, goform_id: str, **fields: Any) -> Dict[str, Any]:
        """POST proc_post for a goformId write. Injects the CSRFToken.

        Returns the parsed JSON response. Raises :class:`ApiError` if the
        router reports a non-zero result.
        """
        if self.token is None:
            self.refresh_token()

        body: Dict[str, Any] = {
            "isTest": "false",
            "goformId": goform_id,
        }
        body.update({k: v for k, v in fields.items() if v is not None})
        body["CSRFToken"] = self._csrf()

        r = self.session.post(
            f"{self.base}/reqproc/proc_post",
            data=body,
            timeout=self.timeout,
        )
        r.raise_for_status()
        data = _parse_json(r)

        result = str(data.get("result", "")).strip()
        # Most goforms answer "0"/"success"; a few answer a human success string
        # (e.g. SET_DEVICE_MODE -> "set_devicemode successfully!"), which is still
        # a success. Treat any result containing "success" as OK, everything else
        # (incl. box2's generic "failure") as an error.
        low = result.lower()
        if result and result not in ("0", "success") and "success" not in low:
            raise ApiError(f"{goform_id} failed: result={result!r} ({data})")
        # A write can rotate the token; pick up a fresh one lazily next time.
        self.token = None
        return data

    def upload_file(
        self,
        endpoint: str,
        data: bytes,
        *,
        field: str = "file",
        filename: str = "upload.bin",
        content_type: str = "application/octet-stream",
        extra: Optional[Dict[str, Any]] = None,
    ) -> "requests.Response":
        """POST a multipart/form-data file to an upload endpoint.

        Used by the busybox-push shell path: the stock telnetd binary is removed
        on patched builds, so we upload our own busybox through a file-write
        endpoint (firmware/logo/config upload) and run it. The exact endpoint
        and field are firmware-specific, hence parameters. The session cookie
        and a fresh CSRFToken are included like any write.
        """
        if self.token is None:
            self.refresh_token()
        fields: Dict[str, Any] = {"CSRFToken": (None, self._csrf())}
        for k, v in (extra or {}).items():
            fields[k] = (None, str(v))
        files = {field: (filename, data, content_type)}
        url = endpoint if endpoint.startswith("http") else f"{self.base}{endpoint}"
        r = self.session.post(url, data={k: v[1] for k, v in fields.items()},
                              files=files, timeout=max(self.timeout, 30.0))
        r.raise_for_status()
        self.token = None
        return r

    def fetch_text(self, path: str) -> str:
        """GET a static asset (e.g. /js/config/config.js) as text.

        Used by device detection to read the UI's own declared config without
        logging in. Returns "" on any failure rather than raising.
        """
        try:
            r = self.session.get(f"{self.base}{path}", timeout=self.timeout)
            r.raise_for_status()
            return r.text
        except requests.RequestException:
            return ""

    def server_header(self) -> str:
        """The web server banner (ZTE welink answers 'Demo-Webs')."""
        try:
            r = self.session.get(f"{self.base}/index.html", timeout=self.timeout)
            return r.headers.get("Server", "")
        except requests.RequestException:
            return ""

    # -- auth --------------------------------------------------------------

    def refresh_token(self) -> str:
        """Fetch a fresh CSRFToken (cmd=get_token).

        On S20_1.13.6 this is empty until the session has logged in; that is
        normal and the LOGIN POST is sent with the empty token. After login it
        returns the real CSRFToken used for writes.
        """
        tok = self.get("get_token")
        self.token = "" if tok is None else str(tok)
        return self.token

    def get_random_login(self) -> str:
        """Fetch the single-use random_login nonce for password hashing.

        Two families serve it two ways, so try both (discovered, not assumed):
          * box1 (retail Demo-Webs): the ``get_random_login`` proc_get **cmd**.
          * box2 (new_RR_B / LOGIN_SECURITY_SUPPORT Vue SPA): that cmd is empty;
            the nonce comes from the ``GET_RANDOM_LOGIN`` **goform** (a POST).
        Which source answered also tells us the CSRFToken scheme on writes
        (see ``_nonce_via_goform`` -> ``secure_token`` in :meth:`login`), so the
        two are detected together instead of guessed from one.
        """
        self._nonce_via_goform = False
        rnd = self.get("get_random_login")
        if rnd:
            return str(rnd)
        # Fallback: the SPA's GET_RANDOM_LOGIN goform (box2). No CSRFToken yet.
        r = self.session.post(
            f"{self.base}/reqproc/proc_post",
            data={"isTest": "false", "goformId": "GET_RANDOM_LOGIN"},
            timeout=self.timeout,
        )
        r.raise_for_status()
        rnd = _parse_json(r).get("random_login", "")
        if not rnd:
            raise ApiError("get_random_login returned empty (cmd and goform)")
        self._nonce_via_goform = True
        return str(rnd)

    def login(
        self, password: str, username: str = "admin", *, encode: bool = True
    ) -> None:
        """Authenticate.

        With ``encode`` true (the device's PASSWORD_ENCODE flag, read from
        config.js by device detection):
          password field = Base64( sha256(random_login + password) )
        With it false (some builds):
          password field = Base64(password)
        username field is always Base64(username).

        Raises :class:`LockoutError` if the account is locked
        (MAX_LOGIN_COUNT=5) and :class:`LoginError` on bad credentials.
        """
        self.refresh_token()
        # Discover the login scheme instead of assuming one. Both families hash
        # Base64(sha256(random_login + password)) with username=Base64(username),
        # but they differ in TWO linked ways, both keyed off the nonce source:
        #   * box1 serves the nonce via the get_random_login proc_get cmd and
        #     sends the CSRFToken raw on writes.
        #   * box2 (LOGIN_SECURITY_SUPPORT) serves it via the GET_RANDOM_LOGIN
        #     goform and sha256-wraps the CSRFToken on writes.
        # So which source answered sets secure_token for later writes. The nonce
        # is essential: box2 hashing without it yields result "3" (the firmware
        # also reports a misleading "1" for a malformed LOGIN, never counting a
        # real fail), so an empty nonce is a hard error, not a silent fallback.
        self._nonce_via_goform = False
        random_login = self.get_random_login()
        self.secure_token = self._nonce_via_goform
        if encode:
            enc_pw = _b64(_sha256_hex(random_login + password))
        else:
            enc_pw = _b64(password)

        # Pre-login the token is empty; the SPA sends NO CSRFToken field then
        # (its interceptor adds it only once a token exists). Match that - an
        # empty string is accepted too, but omitting it is what the UI does.
        body = {
            "isTest": "false",
            "goformId": "LOGIN",
            "username": _b64(username),
            "password": enc_pw,
        }
        csrf = self._csrf()
        if csrf:
            body["CSRFToken"] = csrf
        r = self.session.post(
            f"{self.base}/reqproc/proc_post", data=body, timeout=self.timeout,
        )
        r.raise_for_status()
        data = _parse_json(r)
        result = str(data.get("result", "")).strip()

        if result == "0":
            self._logged_in = True
            # box2 (goform family) binds the session to a cookie the CLIENT
            # mints from the LOGIN reply: `random=sha256(cookie)`. Without it
            # every write is refused as an anonymous request (the goform the
            # upgrade path needs answers a bare {"result":"failure"}), which
            # reads like a missing feature rather than a missing session.
            # Only after that cookie is set does get_token return a real value,
            # and writes carry CSRFToken=sha256(token).
            cookie = str(data.get("cookie", "") or "")
            self.token = None
            if self.secure_token and cookie:
                self.session.cookies.set(
                    "random", _sha256_hex(cookie), domain=self.host
                )
                tok = self.get("get_token")
                self.token = str(tok or "") or cookie
            return
        # result "3" means "locked out" on retail firmware but "wrong password"
        # on the Demo-Webs build, so don't assume: read the lock counter and let
        # it decide. Only a running login_lock_time is a real lockout.
        if result in ("3", "lock", "locked"):
            locked = result in ("lock", "locked")
            try:
                lk = parse_lockout(self.get("psw_fail_num_str", "login_lock_time"))
                locked = lk["locked"]
            except Exception:  # noqa: BLE001 - counter unreadable; fall back
                pass
            if locked:
                raise LockoutError(
                    "login locked out (too many attempts; wait or power-cycle)"
                )
            raise LoginError(f"login failed: wrong password (result={result!r})")
        raise LoginError(f"login failed: result={result!r} ({data})")

    def login_auto(
        self, passwords, username: str = "admin", *, encode: bool = True
    ) -> bool:
        """Try candidate passwords in order; stop at the first success.

        Lockout-safe: it stops on success and on a lockout, and you should pass
        few candidates (e.g. the device default 'admin') so you stay under
        MAX_LOGIN_COUNT=5. Returns True if logged in, False if all failed.
        """
        for pw in passwords:
            if not pw:
                continue
            try:
                self.login(pw, username=username, encode=encode)
                return True
            except LockoutError:
                raise
            except LoginError:
                continue
        return False

    def lockout_state(self, max_fail: int = 5) -> Dict:
        """Web-login lockout state, read anonymously.

        These two cmds are readable without logging in and reading them cannot
        count as an attempt, so the app can show (and avoid) a lockout without
        spending one of the five tries.
        """
        try:
            d = self.get("psw_fail_num_str", "login_lock_time", multi=True)
        except Exception:  # noqa: BLE001
            d = {}
        return parse_lockout(d if isinstance(d, dict) else {}, max_fail)

    def change_password(self, old: str, new: str, username: str = "admin") -> None:
        """Change the UI password (goformId=CHANGE_PASSWORD)."""
        random_login = self.get_random_login()
        self.post(
            "CHANGE_PASSWORD",
            oldPassword=_b64(_sha256_hex(random_login + old)),
            newPassword=_b64(_sha256_hex(random_login + new)),
        )

    @property
    def logged_in(self) -> bool:
        return self._logged_in


def _parse_json(resp: requests.Response) -> Dict[str, Any]:
    """proc_get/proc_post reply with JSON, sometimes mislabeled text/html."""
    try:
        data = resp.json()
    except ValueError:
        import json

        data = json.loads(resp.text)
    if not isinstance(data, dict):
        return {"_raw": data}
    return data
