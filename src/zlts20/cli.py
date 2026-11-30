"""Command-line front end for the zlts20 toolkit.

Examples:
  python -m zlts20 ping                       # reach the router (no login)
  python -m zlts20 info                        # logged-in device summary
  python -m zlts20 get imei cr_version         # raw read
  python -m zlts20 dump                         # all known read groups -> JSON

Password: pass --password, or set ZLT_PASSWORD, or you are prompted. The
toolkit never stores it.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys

from .client import ZltClient, LoginError, LockoutError, ApiError
from .commands import Reads
from . import devices


def _client(args) -> ZltClient:
    return ZltClient(args.host, timeout=args.timeout)


def _auth(c: ZltClient, args) -> None:
    # Read the device's declared auth scheme instead of assuming it.
    wc = devices.read_web_config(c)
    encode = True if wc.password_encode is None else wc.password_encode
    pw = args.password or os.environ.get("ZLT_PASSWORD")
    if not pw:
        pw = getpass.getpass(f"Password for {args.user}@{c.host}: ")
    c.login(pw, username=args.user, encode=encode)


def cmd_identify(args) -> int:
    """Deep, anonymous device detection (no login needed)."""
    c = _client(args)
    info = devices.identify(c)
    if args.deep:
        info.raw.update(devices.deep_probe(c))
    out = {
        "true_identity": devices.true_identity(info),
        "signature": info.signature,
        "is_welink": info.is_welink,
        "sources": info.sources,
        "camouflage": devices.camouflage_report(info),
        "capabilities": devices.resolve_capabilities(info),
        "web_config": {
            "product_type": info.web.product_type,
            "device": info.web.device,
            "ui_version": info.web.version,
            "password_encode": info.web.password_encode,
            "max_login_count": info.web.max_login_count,
            "server": info.web.server,
        },
    }
    print(json.dumps(out, indent=2))
    return 0


def cmd_ping(args) -> int:
    """Anonymous reachability + token fetch (no credentials needed)."""
    c = _client(args)
    ver = c.get("cr_version")
    rnd = c.get_random_login()
    tok = c.refresh_token()
    note = " (empty until login, normal)" if not tok else ""
    print(f"OK  {c.base}  cr_version={ver!r}  random_login={rnd!r}")
    print(f"    token={tok!r}{note}")
    return 0


def cmd_info(args) -> int:
    c = _client(args)
    _auth(c, args)
    r = Reads(c)
    out = {"device": r.device(), "signal": r.signal(), "apn": r.apn()}
    print(json.dumps(out, indent=2))
    return 0


def cmd_get(args) -> int:
    c = _client(args)
    if not args.anon:
        _auth(c, args)
    data = c.get(*args.cmds, multi=len(args.cmds) > 1)
    print(json.dumps(data, indent=2) if isinstance(data, dict) else data)
    return 0


def cmd_dump(args) -> int:
    c = _client(args)
    _auth(c, args)
    print(json.dumps(Reads(c).all(), indent=2))
    return 0


def cmd_amt(args) -> int:
    """Read-only AMT / engineering-mode status (see docs/AMT.md)."""
    from . import amt
    c = _client(args)
    if not args.anon:
        _auth(c, args)
    print(json.dumps(amt.amt_status(c), indent=2))
    return 0


def cmd_usb(args) -> int:
    """USB detection path: list serial ports, flag ZTE, AT-identify (read-only)."""
    from . import usb
    print(json.dumps(usb.identify_usb(args.port), indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="zlts20", description=__doc__)
    p.add_argument("--host", default="192.168.1.1")
    p.add_argument("--user", default="admin")
    p.add_argument("--password", default=None, help="UI password (prompted if omitted)")
    p.add_argument("--timeout", type=float, default=10.0)
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("ping", help="reach the router, no login").set_defaults(func=cmd_ping)
    idp = sub.add_parser("identify", help="deep device detection (no login)")
    idp.add_argument("--deep", action="store_true", help="probe alternate id fields")
    idp.set_defaults(func=cmd_identify)
    sub.add_parser("info", help="device/signal/apn summary").set_defaults(func=cmd_info)
    sub.add_parser("dump", help="all known read groups as JSON").set_defaults(func=cmd_dump)

    g = sub.add_parser("get", help="raw proc_get read")
    g.add_argument("cmds", nargs="+")
    g.add_argument("--anon", action="store_true", help="skip login (for get_* probes)")
    g.set_defaults(func=cmd_get)

    am = sub.add_parser("amt", help="read-only AMT/engineering-mode status")
    am.add_argument("--anon", action="store_true", help="skip login")
    am.set_defaults(func=cmd_amt)

    up = sub.add_parser("usb", help="USB detection path (serial ports, ZTE, AT id)")
    up.add_argument("--port", default=None, help="serial port to AT-identify")
    up.set_defaults(func=cmd_usb)

    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except LockoutError as e:
        print(f"LOCKED OUT: {e}", file=sys.stderr)
        return 3
    except LoginError as e:
        print(f"LOGIN FAILED: {e}", file=sys.stderr)
        return 2
    except ApiError as e:
        print(f"API ERROR: {e}", file=sys.stderr)
        return 1
    except Exception as e:  # noqa: BLE001
        print(f"ERROR: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
