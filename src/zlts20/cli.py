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


def cmd_onbox(args) -> int:
    """No-injection on-box ops over a root shell (nv/ACS/daemons/pull).

    Opens a telnet shell (auto-detects port 23 bundled / 4719 stock) and runs
    the requested operation directly on the device. No web login needed.
    """
    from . import shell as sh_mod
    from . import onbox
    sh = sh_mod.open_shell(args.host, transport=args.transport,
                           password=args.shell_pass, username=args.user)
    try:
        if args.onbox_cmd == "tr069":
            print(json.dumps(onbox.read_tr069(sh), indent=2))
        elif args.onbox_cmd == "daemons":
            print(json.dumps(onbox.daemons(sh), indent=2))
        elif args.onbox_cmd == "enable-telnet":
            print(json.dumps(onbox.enable_telnet(sh, port=args.port), indent=2))
        elif args.onbox_cmd == "start-dropbear":
            print(json.dumps(onbox.start_dropbear(sh, port=args.port), indent=2))
        elif args.onbox_cmd == "point-acs":
            res = onbox.point_acs(sh, args.url, cr_user=args.cr_user,
                                  cr_pass=args.cr_pass, interval=args.interval,
                                  save=args.save, restart=not args.no_restart)
            print(json.dumps(res, indent=2))
        elif args.onbox_cmd == "pull":
            print(json.dumps(onbox.pull_file(sh, "", args.remote, args.local,
                                             device_host=args.host), indent=2))
        else:
            print("unknown onbox command", file=sys.stderr); return 1
    finally:
        sh.close()
    return 0


def cmd_at(args) -> int:
    """AT over the unit's own USB interfaces: the no-injection shell trigger.

    No argument (or --list) prints the AT channels this PC has for a ZTE unit
    and what each answers, so the operator sees the real state before anything
    is sent. --send runs one command. --start-shell asks the firmware's own
    handler to start its shell daemon and waits for the port; nothing is
    uploaded, no reboot, no web login.
    """
    from . import atusb

    if getattr(args, "start_shell", False):
        res = atusb.start_shell(args.host, port=args.port, source_ip=args.source)
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1
    chans = atusb.channels(args.port)
    if not chans:
        print(json.dumps({"ok": False, "channels": [],
                          "error": "no AT-capable ZTE USB interface found "
                                   "(install the zte-winusb driver, or pass --port)"},
                         indent=2))
        return 1
    if getattr(args, "send", ""):
        target = chans[0]
        print(json.dumps({"ok": True, "port": target["path"],
                          "command": args.send,
                          "reply": atusb.send(target, args.send)}, indent=2))
        return 0
    # Probe the unit's AT-named interfaces (and any unexplained one); leave a
    # named LOG or ADB pipe alone rather than writing AT into it.
    probes = [c for c in chans
              if not c.get("name") or "at" in (c.get("name") or "").lower()]
    rows = [atusb.identify(c) for c in probes]
    for c in chans:
        if c not in probes:
            rows.append({"path": c["path"], "mi": c.get("mi", ""),
                         "name": c.get("name", ""),
                         "skipped": "not an AT interface"})
    print(json.dumps({"ok": True, "channels": chans, "identified": rows},
                     indent=2))
    return 0


def cmd_discover(args) -> int:
    """Self-discovery: find the unit at any IP and profile it.

    --target pins an IP; otherwise each local subnet's gateway plus the common
    CPE IPs are probed (LAN / Wi-Fi / USB-RNDIS), so a unit whose LAN IP was
    changed is still found. --enter gets a root shell by any means (an existing
    daemon, else a native one enabled + one reboot - nothing is uploaded) and
    --unlock clears whatever lock flags the unit turns out to have.
    """
    from . import discover as disc

    target = getattr(args, "target", None)
    source = getattr(args, "source", None)
    link = getattr(args, "link", None) or None
    if link == "any":
        link = None
    if getattr(args, "enter", False) or getattr(args, "unlock", False):
        sh, transport, login, meta = disc.ensure_shell(
            target, password=args.password or os.environ.get("ZLT_PASSWORD"),
            source_ip=source, link=link,
            allow_at=not getattr(args, "no_at", False))
        out = {"host": meta["host"], "transport": transport, "login": login,
               "bootstrapped": meta["bootstrapped"], "steps": meta["steps"]}
        try:
            nv = disc.find_nv(sh)
            out["nv"] = nv
            if getattr(args, "unlock", False) and nv:
                keys, locked = disc.scan_locks(sh, nv)
                out["locks"] = {"keys": keys, "locked": locked}
                out["unlock"] = disc.unlock(sh, nv, keys)
        finally:
            sh.close()
        print(json.dumps(out, indent=2))
        return 0
    prof = disc.profile(target, source_ip=source, timeout=8.0, link=link)
    print(json.dumps(prof.as_dict(), indent=2))
    return 0


def cmd_lockout(args) -> int:
    """Read (or reset) the web-login lockout counter.

    The counter is nv `psw_fail_num_str`; at MAX_LOGIN_COUNT the firmware
    refuses logins for `login_lock_time` seconds. There is no goform, so the
    reset runs over the root shell (`nv set ...=0`), which is the only way to
    clear it before the timer runs out. No login attempt is made by reading it.
    """
    c = _client(args)
    out = {"lockout": c.lockout_state(getattr(args, "max_fail", 5))}
    if getattr(args, "reset", False):
        from . import shell as sh_mod
        from . import onbox
        sh = None
        try:
            sh = sh_mod.open_shell(args.host, transport=args.transport,
                                   username="admin",
                                   password=args.shell_pass or "admin")
            out["reset"] = onbox.clear_login_lockout(
                sh, device_host=args.host, save=not args.no_save)
        finally:
            if sh:
                sh.close()
        try:
            out["lockout"] = c.lockout_state(getattr(args, "max_fail", 5))
        except Exception:  # noqa: BLE001
            pass
    print(json.dumps(out, indent=2))
    return 0


def cmd_config(args) -> int:
    """Offline config.bin tools (decode / encode / point-acs). No device I/O.

    Device upload is NOT wired here: the config-restore endpoint is unconfirmed
    on this firmware (see SPEC.md). These work on a config.bin you already hold.
    """
    from . import config_bin as cb
    key = args.key.encode() if getattr(args, "key", None) else None
    if args.config_cmd == "decode":
        meta = cb.decode(open(args.infile, "rb").read(), key=key,
                         cbc_key=args.cbc_key, cbc_iv=args.cbc_iv)
        open(args.outfile, "wb").write(meta.xml)
        print(json.dumps({"out": args.outfile, "bytes": len(meta.xml),
                          "payload_type": meta.payload_type,
                          "signature": meta.signature.decode("latin-1"),
                          "include_header": meta.include_header}, indent=2))
    elif args.config_cmd == "encode":
        meta = cb.DecodedConfig(
            xml=b"", payload_type=args.type,
            signature=(args.signature or "").encode(),
            include_header=args.header, version=args.version,
            aes_key=key, key_str=args.cbc_key, iv_str=args.cbc_iv)
        blob = cb.encode(open(args.infile, "rb").read(), meta)
        open(args.outfile, "wb").write(blob)
        print(json.dumps({"out": args.outfile, "bytes": len(blob)}, indent=2))
    elif args.config_cmd == "point-acs":
        meta = cb.decode(open(args.infile, "rb").read(), key=key,
                         cbc_key=args.cbc_key, cbc_iv=args.cbc_iv)
        new_xml, changed = cb.point_to_acs(
            meta.xml, args.acs_url, username=args.cr_user,
            password=args.cr_pass, interval=args.interval)
        open(args.outfile, "wb").write(cb.encode(new_xml, meta))
        print(json.dumps({"out": args.outfile, "changed": sorted(set(changed)),
                          "acs_url": args.acs_url,
                          "note": "offline only; upload path is blocked (SPEC.md)"},
                         indent=2))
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

    atp = sub.add_parser("at", help="AT over the unit's USB interfaces (no injection)")
    atp.add_argument("--port", default=None, help="COM port to use instead of discovery")
    atp.add_argument("--send", default="", help="one AT command to send and print")
    atp.add_argument("--start-shell", action="store_true",
                     help="ask the firmware's AT handler to start its shell daemon")
    atp.add_argument("--host", default=None, help="unit IP to watch for the daemon port")
    atp.add_argument("--source", default=None, help="bind probes to this local IP")
    atp.set_defaults(func=cmd_at)

    up = sub.add_parser("usb", help="USB detection path (serial ports, ZTE, AT id)")
    up.add_argument("--port", default=None, help="serial port to AT-identify")
    up.set_defaults(func=cmd_usb)

    cf = sub.add_parser("config", help="offline config.bin tools (no device I/O)")
    cf.add_argument("--key", default=None, help="type-2 AES-128 key (else from signature)")
    cf.add_argument("--cbc-key", default=None, help="type-3/4 CBC key string override")
    cf.add_argument("--cbc-iv", default=None, help="type-3/4 CBC iv string override")
    csub = cf.add_subparsers(dest="config_cmd", required=True)
    cd = csub.add_parser("decode", help="config.bin -> xml")
    cd.add_argument("infile"); cd.add_argument("outfile")
    ce = csub.add_parser("encode", help="xml -> config.bin")
    ce.add_argument("infile"); ce.add_argument("outfile")
    ce.add_argument("--type", type=int, default=0, help="payload type (0/2/3/4)")
    ce.add_argument("--signature", default=None)
    ce.add_argument("--header", action="store_true", help="include 128-byte outer header")
    ce.add_argument("--version", type=int, default=1)
    pa = csub.add_parser("point-acs", help="decode, set ManagementServer.* -> our ACS, re-encode")
    pa.add_argument("infile"); pa.add_argument("outfile")
    pa.add_argument("--acs-url", required=True, help="http://<PC-LAN-IP>:8720/cwmp")
    pa.add_argument("--cr-user", default="zlts20")
    pa.add_argument("--cr-pass", default="zlts20")
    pa.add_argument("--interval", type=int, default=60)
    cf.set_defaults(func=cmd_config)

    # onbox: no-injection on-box ops over a root shell
    ob = sub.add_parser("onbox", help="on-box ops over a root shell (nv/ACS/daemons/pull)")
    ob.add_argument("--transport", default="telnet", choices=["telnet", "ssh"])
    ob.add_argument("--shell-pass", default="", help="shell password (usually none)")
    osub = ob.add_subparsers(dest="onbox_cmd", required=True)
    osub.add_parser("tr069", help="read current TR-069 NV params")
    osub.add_parser("daemons", help="which shell/mgmt daemons are running")
    oet = osub.add_parser("enable-telnet", help="start stock telnetd (4719), no injection/reboot")
    oet.add_argument("--port", type=int, default=4719)
    odb = osub.add_parser("start-dropbear", help="run the dropbear this build ships (no upload)")
    odb.add_argument("--port", type=int, default=22)
    op = osub.add_parser("point-acs", help="point this unit's CWMP client at our ACS (nv set)")
    op.add_argument("--url", required=True, help="http://<PC-LAN-IP>:8720/cwmp")
    op.add_argument("--cr-user", default="zlts20")
    op.add_argument("--cr-pass", default="zlts20")
    op.add_argument("--interval", type=int, default=60)
    op.add_argument("--save", action="store_true", help="persist to flash (default: RAM only, reboot reverts)")
    op.add_argument("--no-restart", action="store_true", help="don't restart netcwmpd")
    opl = osub.add_parser("pull", help="pull a file off the device via bundled-busybox httpd")
    opl.add_argument("remote"); opl.add_argument("local")
    ob.set_defaults(func=cmd_onbox)

    di = sub.add_parser("discover", help="find the unit at any IP, then profile it")
    di.add_argument("--target", default=None, help="pin an IP instead of auto-finding")
    di.add_argument("--source", default=None, help="bind to this local IP (two units on one subnet)")
    di.add_argument("--link", default="any", choices=["any", "wifi", "lan", "usb"],
                    help="narrow to one link (default: every local link)")
    di.add_argument("--enter", action="store_true", help="get a root shell by any means (may reboot once)")
    di.add_argument("--no-at", action="store_true",
                    help="don't fall back to the unit's AT handler over USB")
    di.add_argument("--unlock", action="store_true", help="enter, then clear discovered lock flags")
    di.set_defaults(func=cmd_discover)

    lk = sub.add_parser("lockout", help="web-login lockout: show, or reset it")
    lk.add_argument("--reset", action="store_true",
                    help="zero the counter over the root shell")
    lk.add_argument("--no-save", action="store_true",
                    help="RAM only (reverts on reboot)")
    lk.add_argument("--transport", default="telnet", choices=["telnet", "ssh", "adb"])
    lk.add_argument("--shell-pass", default="",
                    help="telnet/ssh password for the root shell (default: admin)")
    lk.add_argument("--max-fail", type=int, default=5,
                    help="MAX_LOGIN_COUNT reported by this unit (default 5)")
    lk.set_defaults(func=cmd_lockout)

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
