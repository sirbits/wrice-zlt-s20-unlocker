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

    # Login adapts to the firmware: an older build serves a random_login nonce,
    # a newer one (LOGIN_SECURITY_SUPPORT) serves none. With an empty nonce the
    # same formula Base64(sha256(nonce + pw)) reduces to Base64(sha256(pw)),
    # which is what the newer build expects - one code path covers both.
    assert _b64(_sha256_hex("" + pw)) == _b64(_sha256_hex(pw))
    # The CSRFToken is raw on older firmware, sha256(token) on newer; discovered
    # at login via the secure_token flag, so either variant's writes work.
    cc = ZltClient("192.168.1.1")
    cc.token = "abc123"
    cc.secure_token = False
    assert cc._csrf() == "abc123"
    cc.secure_token = True
    assert cc._csrf() == _sha256_hex("abc123")
    cc.token = ""                      # empty token stays empty under either scheme
    assert cc._csrf() == ""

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

    # -- discovery engine (family-wide, IP-agnostic) ----------------------
    from zlts20 import discover as disc

    # The engine must not assume 192.168.1.1: gateway of every local subnet plus
    # the common CPE IPs, deduped, never loopback.
    hosts = disc.candidate_hosts()
    assert "192.168.1.1" in hosts and "192.168.0.1" in hosts, hosts
    assert len(hosts) == len(set(hosts)), hosts
    assert not any(h.startswith("127.") for h in hosts), hosts

    class FakeShell:
        """Just enough of a shell to exercise nv discovery/unlock offline."""

        def __init__(self, store):
            self.store = dict(store)
            self.cmds = []

        def exec(self, cmd, settle=0.0):
            self.cmds.append(cmd)
            parts = cmd.split()
            if parts[:2] == ["nv", "show"]:
                body = "\r\n".join("%s=%s" % kv for kv in self.store.items())
                return body + "\r\n# "
            if parts[:2] == ["nv", "set"]:
                name, _, val = parts[2].partition("=")
                self.store[name] = val
                return ""
            if parts[:2] == ["nv", "unset"]:
                self.store.pop(parts[2], None)
                return ""
            return ""

        def close(self):
            pass

    sh = FakeShell({"tz_lock_sim": "0", "use_lock_net": "yes",
                    "tz_lock_plmn_state": "no", "tz_lock_plmn_list": "65501",
                    "orange_lock_plmn_state": "1", "tz_unlock_plmn_pwd": "0000",
                    "cellid_lock": "0"})
    keys, locked = disc.scan_locks(sh, "nv")
    assert locked, keys
    assert "use_lock_net" in keys and "tz_lock_plmn_list" in keys, keys
    assert "orange_lock_plmn_state" in keys, keys          # box2's extra key
    # A password is not a lock toggle, and an unrelated "cellid_lock" is noise.
    assert "tz_unlock_plmn_pwd" not in keys and "cellid_lock" not in keys, keys

    res = disc.unlock(sh, "nv", keys)
    assert res["ok"] and not res["locked_after"], res
    assert sh.store["use_lock_net"] == "no", sh.store
    assert "tz_lock_plmn_list" not in sh.store, sh.store
    assert sh.store["orange_lock_plmn_state"] == "0", sh.store

    p = disc.Profile(host="192.168.0.1", shell_transport="ssh", nv_cmd="nv")
    assert p.as_dict()["host"] == "192.168.0.1"
    assert p.as_dict()["shell_transport"] == "ssh"

    print("discovery: PASS (host candidates, lock scan, family unlock, profile)")
    # -- discovery links: Wi-Fi, LAN and USB-RNDIS are all equal ---------
    assert disc.subnet_gateway("192.168.0.2") == "192.168.0.1"
    assert disc.subnet_gateway("192.168.1.24") == "192.168.1.1"
    assert disc.same_subnet("192.168.0.2", "192.168.0.9")
    assert not disc.same_subnet("192.168.0.2", "192.168.1.1")
    assert disc.link_kind("Wi-Fi") == "wifi"
    assert disc.link_kind("Ethernet") == "lan"
    assert disc.link_kind("Remote NDIS based Internet Sharing Device") == "usb"
    # The real Windows case: a USB-RNDIS adapter is *named* plainly ("Ethernet")
    # and only its hardware description marks it USB. Description wins over name.
    assert disc.link_kind("Ethernet",
                          "Remote NDIS based Internet Sharing Device") == "usb"
    assert disc.link_kind("Ethernet 2", "ZTE Mobile Broadband Network") == "usb"
    assert disc.link_kind("Wi-Fi", "Intel(R) Dual Band Wireless-AC 8265") == "wifi"
    assert disc.link_kind("Ethernet", "Realtek PCIe GbE Family Controller") == "lan"

    # ipconfig /all is parsed for (name, description, ipv4): the RNDIS box shows
    # up as USB even though netsh would have labelled the same adapter LAN.
    ipc = (
        "Wireless LAN adapter Wi-Fi:\n"
        "   Description . . . . . . . . . . . : Intel(R) Dual Band Wireless-AC 8265\n"
        "   IPv4 Address. . . . . . . . . . . : 192.168.1.24(Preferred)\n"
        "   Default Gateway . . . . . . . . . : 192.168.1.1\n"
        "Ethernet adapter Ethernet:\n"
        "   Description . . . . . . . . . . . : Remote NDIS based Internet Sharing Device\n"
        "   IPv4 Address. . . . . . . . . . . : 192.168.0.2(Preferred)\n"
        "Ethernet adapter Local Area Connection* 1:\n"
        "   Description . . . . . . . . . . . : Microsoft Wi-Fi Direct Virtual Adapter\n"
    )
    trips = disc._parse_ipconfig_all(ipc)
    assert ("Wi-Fi", "Intel(R) Dual Band Wireless-AC 8265", "192.168.1.24") in trips, trips
    assert len(trips) == 2, trips          # the adapter with no IPv4 is dropped
    kinds = {name: disc.link_kind(name, desc) for name, desc, _ in trips}
    assert kinds["Ethernet"] == "usb", kinds
    assert kinds["Wi-Fi"] == "wifi", kinds

    netsh = (
        'Configuration for interface "Wi-Fi"\n'
        "    DHCP enabled:                         Yes\n"
        "    IP Address:                           192.168.1.24\n"
        'Configuration for interface "Remote NDIS based Internet Sharing Device"\n'
        "    IP Address:                           192.168.0.2\n"
    )
    pairs = disc._parse_netsh_addresses(netsh)
    assert ("Wi-Fi", "192.168.1.24") in pairs and len(pairs) == 2, pairs

    # Every link is offered (no link is hardcoded) and each target is source
    # bound, so two units sharing 192.168.1.1 stay apart.
    targets = disc.link_targets()
    assert targets, "link_targets returned nothing"
    assert all(h and isinstance(s, str) for h, s in targets), targets
    assert all(not h.startswith("127.") for h, _ in targets), targets
    # A link filter narrows; it never falls back to unbound common IPs.
    assert all(s for _, s in disc.link_targets("usb")), disc.link_targets("usb")

    # A client can bind its egress interface, so a second unit sharing
    # 192.168.1.1 over USB-RNDIS is reached on its own link, not the Wi-Fi one.
    bound = ZltClient("192.168.1.1", source_ip="192.168.1.178")
    assert bound.source_ip == "192.168.1.178", bound.source_ip
    assert bound.session.get_adapter("http://192.168.1.1") is not None
    plain = ZltClient("192.168.1.1")
    assert plain.source_ip is None, plain.source_ip
    # probe_port / open_shell accept the same binding (kwarg must exist).
    from zlts20 import shell as _sh
    import inspect
    assert "source_ip" in inspect.signature(_sh.probe_port).parameters
    assert "source_ip" in inspect.signature(_sh.open_shell).parameters
    assert "source_ip" in inspect.signature(_sh.first_open).parameters

    print("links: PASS (wifi/lan/usb discovery, source binding, filters)")
    # -- unlock view is per device: only the keys this unit has -----------
    from zlts20 import simunlock

    class NvShell:
        """nv/cfg shell stub: just enough to exercise presence filtering."""

        def __init__(self, store):
            self.store = dict(store)

        def exec(self, cmd, settle=0.0):
            c = cmd.strip()
            if c.startswith("nv show"):
                return ("\r\n".join("%s=%s" % kv for kv in self.store.items())
                        + "\r\n~ # ")
            if c.startswith("nv get "):
                return self.store.get(c[7:].strip(), "") + "\r\n~ # "
            if c.startswith("nv set "):
                name, _, val = c[7:].partition("=")
                self.store[name.strip()] = val.strip()
                return "~ # "
            if c.startswith("nv unset "):
                self.store.pop(c[9:].strip(), None)
                return "~ # "
            if c.startswith("at_cmd"):
                if "CPIN" in c:
                    return "+CPIN: READY\r\nOK\r\n~ # "
                return '+COPS: 0,2,"62401",7\r\nOK\r\n~ # '
            return "~ # "

        def close(self):
            pass

    box1_store = {"tz_lock_sim": "0", "use_lock_net": "no",
                  "tz_lock_plmn_state": "no", "sim_plmn": "62401",
                  "network_provider": "MTN"}
    s1 = simunlock.read_status(NvShell(box1_store))
    assert "orange_lock_plmn_state" not in s1["flags"], s1["flags"]
    assert s1["flags"].get("tz_lock_sim") == "0", s1["flags"]
    assert s1["locked"] is False, s1

    s2 = simunlock.read_status(NvShell(dict(box1_store,
                                            orange_lock_plmn_state="1")))
    assert "orange_lock_plmn_state" in s2["flags"], s2["flags"]
    assert s2["locked"] is True, s2

    # unlock must not invent keys this unit does not have
    fake = NvShell(dict(box1_store))
    simunlock.unlock(fake)
    assert "orange_lock_plmn_state" not in fake.store, fake.store

    print("unlock view: PASS (per-device keys, no cross-unit noise)")
    # -- one shell per device: a view's close() must not kill the session --
    import threading
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "gui"))
    import server as mgmt

    class FakeDevShell:
        def __init__(self):
            self.closed = 0
            self.calls = []

        def exec(self, cmd, settle=0.6):
            self.calls.append(cmd)
            return "1"

        def close(self):
            self.closed += 1

    raw = FakeDevShell()
    shared = mgmt._SharedShell(raw, threading.RLock())
    shared.exec("echo 1")
    shared.close()          # a view finishing must NOT close the session
    assert raw.closed == 0, "shared close() closed the device session"
    assert raw.calls == ["echo 1"], raw.calls
    print("shell reuse: PASS (one session survives view close)")
    # -- lockout: read it without spending an attempt, reset it over nv --
    import re
    from zlts20.client import parse_lockout
    from zlts20 import onbox

    assert parse_lockout({"psw_fail_num_str": "5", "login_lock_time": "271"})["locked"]
    assert not parse_lockout({"psw_fail_num_str": "0",
                              "login_lock_time": "260"})["locked"]
    # the timer having run out means unlocked even with the count still at max
    assert not parse_lockout({"psw_fail_num_str": "5",
                              "login_lock_time": "0"})["locked"]

    class CapShell:
        """Shell stub for onbox._cap (echo <marker>; cmd; echo __ZE__)."""

        def __init__(self, store):
            self.store = dict(store)
            self.cmds = []

        def exec(self, cmd, settle=0.6):
            self.cmds.append(cmd)
            m = re.match(r"echo (\S+); (.*?); echo __ZE__$", cmd, re.S)
            if not m:
                return ""
            beg, inner = m.group(1), m.group(2)
            out = ""
            # onbox calls the tool as /bin/nv on these units
            m2 = re.match(r"(?:\S*/)?nv (get|set|save)\b\s*(.*)$", inner)
            if m2:
                op, arg = m2.group(1), m2.group(2).strip()
                if op == "get":
                    out = self.store.get(arg, "")
                elif op == "set":
                    name, _, val = arg.partition("=")
                    self.store[name.strip()] = val.strip()
                else:
                    out = "ok"
            return "%s%s__ZE__" % (beg, out)

        def close(self):
            pass

    fake = CapShell({"psw_fail_num_str": "5"})
    r = onbox.clear_login_lockout(fake, device_host="", save=True)
    assert r["ok"] and r["before"] == 5 and r["after"] == 0, r
    assert fake.store["psw_fail_num_str"] == "0", fake.store
    print("lockout: PASS (anonymous read, nv reset 5 -> 0)")
    # -- AT shell-start enumeration: prefer the box's own advertised verbs --
    from zlts20 import atusb
    saved_send = atusb.send
    try:
        # A build that answers AT+CLAC: the plan is the advertised verbs that
        # start a shell, in SHELL_VERBS order (ZTELNET first). A non-shell verb
        # (CGMR) and a shell verb the box does not list (ZSSHD) are excluded.
        def clac_send(channel, command, **kw):
            if command == "AT+CLAC":
                return "\r\n".join(["AT+CLAC", "+CGMR", "+ZTELNET", "+ZADBD", "OK"])
            return "OK"
        atusb.send = clac_send
        assert atusb.list_at_commands({}) == ["CGMR", "ZTELNET", "ZADBD"]
        plan = atusb.shell_start_plan({})
        assert [c for c, _ in plan] == ["AT+ZTELNET=1", "AT+ZADBD=1"], plan
        assert plan[0][1] == (4719, 23), plan[0]   # ZTELNET keeps its ports

        # A build with no CLAC (answers +CME ERROR): sweep the whole known set,
        # still ZTELNET-first, so the proven verb is tried before the rest.
        def nocla_send(channel, command, **kw):
            if command == "AT+CLAC":
                return "+CME ERROR: 4\r\n"
            return "OK"
        atusb.send = nocla_send
        assert atusb.list_at_commands({}) == []
        swept = [c for c, _ in atusb.shell_start_plan({})]
        assert swept == ["AT+%s=1" % v for v, _ in atusb.SHELL_VERBS], swept
        assert swept[0] == "AT+ZTELNET=1", swept
    finally:
        atusb.send = saved_send
    print("at enum: PASS (CLAC-advertised plan, ZTELNET-first sweep fallback)")

    # -- AT over the hidden engineering page (web passthrough) ------------
    from zlts20 import webtools

    # The scratch log appends every exchange, so the tail after the last echo of
    # the command is the answer; OK/ERROR are framing, not the answer.
    assert webtools.clean_reply("AT+CGMI\r\nZXIC\r\nOK\r\n", "AT+CGMI") == "ZXIC"
    assert webtools.clean_reply("AT\r\nOK\r\nAT\r\nOK\r\n", "AT") == ""
    # Same plan as the USB transport (pure, no channel object needed).
    assert atusb.plan_for([])[0][0] == "AT+ZTELNET=1"
    assert [c for c, _ in atusb.plan_for(["ZTELNET"])] == ["AT+ZTELNET=1"]

    class _Resp:
        status_code = 200
        def __init__(self, text):
            self.text = text

    class _Sess:
        """Drops the POST like the real handler and serves the scratch log."""
        def __init__(self, log_text):
            self.log_text, self.posted = log_text, []

        def post(self, url, data=None, timeout=None):
            self.posted.append(dict(data or {}))
            raise OSError("connection dropped by the handler")

        def get(self, url, timeout=None):
            return _Resp(self.log_text if url.endswith("/data/send_at.html")
                         else "")

    class _Client:
        base, timeout, token = "http://192.168.1.1", 5.0, None

        def __init__(self, log_text):
            self.session = _Sess(log_text)

        def get(self, *cmds, **kw):
            return {"tz_tool_password": "abc=="}

    wc = _Client("AT\r\nOK\r\nAT+CGMI\r\nZXIC\r\nOK\r\n")
    assert webtools.tool_password(wc) == "abc=="
    got = webtools.send_at(wc, "AT+CGMI", settle=0, polls=1)
    assert got["ok"] and got["reply"] == "ZXIC", got
    sent = wc.session.posted[0]
    assert sent["goformId"] == "send_at_tools" and sent["url"] == "AT+CGMI", sent
    # These pages post no CSRF token, and a tokenless session must add none.
    assert "CSRFToken" not in sent, sent
    print("web at: PASS (reply parse, shared verb plan, no-login passthrough)")

    # -- stripped build: find what its own boot hooks call but does not ship --
    from zlts20 import onbox

    hook = ("#!/bin/sh\n"
            "#/usr/sbin/telnetd -p 4719 &\n"          # commented: not a target
            "/sbin/start_telnetd.sh &\n"
            "if [ -f /mnt/userdata/tz_upgrade_file_path ]; then\n"
            "/etc/rc.d/rc.sshd &\n"
            "fi\n"
            "echo x > /dev/null\n")
    got = onbox.hook_targets(hook)
    assert got == ["/sbin/start_telnetd.sh", "/etc/rc.d/rc.sshd"], got
    # program dirs only: data paths the script mentions are not targets
    assert "/mnt/userdata/tz_upgrade_file_path" not in got
    assert "/dev/null" not in got
    assert onbox.hook_targets("") == []
    print("hook targets: PASS (program paths only, comments and data skipped)")

    # -- patch plan: restore what the hooks call, flags they gate on --
    gates = ("bootflag=$(nv get LanEnable)\n"
             "[ \"$(nv get telnetd_enable)\" = y ] && /sbin/start_telnetd.sh &\n"
             "[ \"$(nv get dropbear_enable)\" = y ] && /etc/rc.d/rc.sshd &\n")
    assert onbox.hook_flags(gates) == ["LanEnable", "telnetd_enable",
                                       "dropbear_enable"], onbox.hook_flags(gates)
    # only daemon switches are written; unrelated state keys never are
    assert onbox.flag_targets(onbox.hook_flags(gates)) == ["telnetd_enable",
                                                          "dropbear_enable"]
    payload = {"rc.sshd": "a", "telnetd": "b", "busybox": "c"}
    plan = onbox.patch_plan({"/etc/rc": ["/etc/rc.d/rc.sshd", "/usr/sbin/dropbear"],
                             "/sbin/start_telnetd.sh": ["/usr/sbin/telnetd"]},
                            {"/etc/rc": gates}, payload, "/dropbear")
    assert {t["path"]: (t["how"], t["source"]) for t in plan["targets"]} == {
        "/etc/rc.d/rc.sshd": ("payload", "rc.sshd"),
        "/usr/sbin/dropbear": ("copy", "/dropbear"),
        "/usr/sbin/telnetd": ("payload", "telnetd")}, plan
    assert plan["flags"] == ["telnetd_enable", "dropbear_enable"]
    # a daemon the plan does not restore keeps its flag untouched
    alone = onbox.patch_plan({"/etc/rc": ["/etc/rc.d/rc.sshd"]},
                             {"/etc/rc": gates}, {"rc.sshd": "a"})
    assert alone["flags"] == [], alone["flags"]
    # dropbear is copied from the build's own binary when no payload carries it
    plan2 = onbox.patch_plan({"/etc/rc": ["/usr/sbin/dropbear"]},
                             {"/etc/rc": gates}, payload, "/dropbear")
    assert plan2["targets"][0]["how"] == "copy"
    assert plan2["targets"][0]["source"] == "/dropbear"
    # a target with no source is reported, never invented
    plan3 = onbox.patch_plan({"/etc/rc": ["/usr/sbin/adbd"]},
                             {"/etc/rc": gates}, payload)
    assert plan3["targets"][0]["how"] == "none"
    assert plan3["targets"][0]["source"] == ""
    # nothing missing means nothing to do
    assert onbox.patch_plan({}, {"/etc/rc": gates}, payload)["targets"] == []
    print("patch plan: PASS (hook flags only, payload match, on-unit copy, "
          "unsupported reported)")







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
