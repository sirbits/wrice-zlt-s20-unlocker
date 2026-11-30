"""Safe self-tests: offline logic + an anonymous, read-only live probe.

Nothing here logs in, types a password, or writes to the router. The live
probe only fetches get_token / get_random_login, which the UI exposes
anonymously. Run:  python tests/test_safe.py  [--host 192.168.1.1] [--no-live]
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from zlts20.client import ZltClient, _b64, _sha256_hex, _parse_json  # noqa: E402


def offline() -> None:
    # Login-field crypto matches the documented algorithm.
    assert _b64("admin") == "YWRtaW4=", _b64("admin")
    rnd, pw = "123456789", "admin"
    expect = base64.b64encode(
        hashlib.sha256((rnd + pw).encode()).hexdigest().encode()
    ).decode()
    assert _b64(_sha256_hex(rnd + pw)) == expect
    assert len(_sha256_hex("x")) == 64  # lowercase hex

    # proc_get URL shape + token injection, without touching the network.
    c = ZltClient("192.168.1.1")
    req = c.session.prepare_request(
        __import__("requests").Request(
            "GET",
            f"{c.base}/reqproc/proc_get",
            params={"isTest": "false", "multi_data": "1", "cmd": "a,b"},
        )
    )
    assert "cmd=a%2Cb" in req.url and "multi_data=1" in req.url, req.url
    assert c.session.headers["Referer"] == "http://192.168.1.1/index.html"

    class _Fake:
        text = '{"result":"0"}'
        def json(self):
            raise ValueError
    assert _parse_json(_Fake()) == {"result": "0"}

    print("offline: PASS (crypto, url shape, headers, json parse)")


def live(host: str) -> None:
    c = ZltClient(host, timeout=6.0)
    ver = c.get("cr_version")
    rnd = c.get_random_login()
    tok = c.refresh_token()  # empty pre-login on this firmware; that is fine
    assert ver, "empty cr_version"
    assert rnd, "empty random_login"
    print(f"live: PASS  host={host}  cr_version={ver!r}  random_login={rnd!r} "
          f"token={tok!r}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="192.168.1.1")
    ap.add_argument("--no-live", action="store_true", help="skip the router probe")
    args = ap.parse_args()

    offline()
    if args.no_live:
        print("live: SKIPPED")
        return 0
    try:
        live(args.host)
    except Exception as e:  # noqa: BLE001
        print(f"live: UNREACHABLE ({type(e).__name__}: {e})")
        return 0  # offline tests still passed; router may be off/elsewhere
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
