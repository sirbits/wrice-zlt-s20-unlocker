"""Self-discovery: study an unknown unit and return a profile, so the app can
connect, unlock and operate ANY S20-family variant without hardcoded per-model
logic.

The family varies - box1 (retail RR21S), box2 (DEMO/Transsion, stripped: no
telnetd/adbd, minimal busybox), and surely future boxes that differ again. So
instead of branching on model strings we *probe the system*:

  * which ports answer (80 / 23 / 4719 / 8357 / 5555),
  * which shell transport works and with which credentials (no-login busybox
    telnetd on 23, stock telnet 4719 behind a login, ssh, adb),
  * what the nv/cfg tool is called,
  * which lock keys the unit actually has (scanned from `nv show`, by pattern,
    not a fixed list) and whether any are engaged,
  * which web endpoint / login scheme it uses (reqproc vs goform).

Everything downstream reads the resulting :class:`Profile`. A third box with new
key names still unlocks, because the lock keys are discovered, and its vendor
unlock password is read from its own nv - never hardcoded.
"""
from __future__ import annotations

import os
import re
import socket
import subprocess
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from . import shell as shmod

# Ports we care about, by role.
PROBE_PORTS = {
    "http": 80, "telnet_nologin": 23, "telnet_stock": 4719,
    "ssh": 8357, "adb": 5555,
}

# Credentials to try on a login telnet, best-first (no-login, then known defaults).
# Each failing credential costs a full handshake (~6 s on a login prompt), so
# keep this short: no-login first, then the two known defaults.
CREDS: List[Tuple[str, str]] = [("", ""), ("admin", "admin"), ("root", "root")]

NV_CANDIDATES = ["nv", "cfg", "/bin/nv", "/sbin/nv", "/usr/bin/nv"]

# A key is lock-related if its name matches this; used to DISCOVER lock keys
# rather than hardcode them, so new variants are covered.
_LOCK_KEY_RE = re.compile(
    r"(?:^|_)(lock|simlock|netlock)|plmn_unlock|unlock_plmn|lock_plmn|lock_sim"
    r"|lock_net|lock_imsi", re.I)
# Names that are clearly NOT a lock toggle even though they match loosely.
_LOCK_KEY_SKIP = re.compile(r"cellid|keypad|phone_keypad|band|pwd|psk|times"
                            r"|private_mark|smsnum|activation|wait|count|state_",
                            re.I)
# Keys that genuinely represent an engaged lock (used to decide `locked`).
_STRONG_LOCK_RE = re.compile(
    r"tz_lock_sim|use_lock_net|tz_lock_plmn_state|sim_lock_enable|simlock"
    r"|netlock_enable|orange_lock_plmn_state|lock_imsi_state", re.I)
_LOCKED_VALUES = {"yes", "1", "true", "on", "enable", "enabled"}
_UNLOCKED_FOR = {"yes": "no", "1": "0", "true": "false", "on": "off"}

# Where a vendor unlock password may live (read, never written to source).
PWD_KEYS = ("tz_unlock_plmn_pwd", "unlock_plmn_pwd", "orange_unlock_plmn_pwd",
            "nck", "zunlock_pwd")


@dataclass
class Profile:
    host: str
    source_ip: Optional[str] = None
    ports: Dict[str, bool] = field(default_factory=dict)
    shell_transport: str = ""          # "telnet:23" / "telnet:4719" / "ssh" / "adb"
    shell_login: str = ""              # "none" / "admin/admin" / ...
    nv_cmd: str = ""                   # the working nv/cfg command
    model: str = ""
    firmware: str = ""
    web_endpoint: str = ""             # "reqproc" / "goform" / ""
    lock_keys: Dict[str, str] = field(default_factory=dict)
    locked: bool = False
    has_unlock_pwd: bool = False
    notes: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict:
        d = dict(self.__dict__)
        return d


# Common CPE management IPs, for when the unit isn't at the usual 192.168.1.1
# (engineers may change the LAN IP on a build).
COMMON_CPE_IPS = ["192.168.1.1", "192.168.0.1", "192.168.8.1", "192.168.9.1",
                  "192.168.100.1", "192.168.32.1", "192.168.225.1", "10.0.0.1"]


# -- host (device IP) discovery -------------------------------------------

def _local_ipv4s() -> List[str]:
    try:
        return [ip for ip in socket.gethostbyname_ex(socket.gethostname())[2]
                if not ip.startswith("127.")]
    except OSError:
        return []


# -- links: Wi-Fi / LAN / USB-RNDIS, all equal -----------------------------
#
# The unit can be reached over Wi-Fi, LAN or the USB-RNDIS adapter, and an end
# user may have any one of them (or several at once - two units, two links).
# So nothing here prefers a link: we enumerate every local interface, probe the
# .1 of its /24, and BIND each probe to that interface's own address. The bind
# is what keeps two units that both answer on 192.168.1.1 apart.
#
# Note (not a restriction): a USB-RNDIS link is usually device-only, i.e. no
# internet, so pulling traffic onto it can interrupt the PC's connectivity.
# profile() merely notes that; the choice of link stays with the user.

_RNDIS_NAME_RE = re.compile(r"rndis|remote ndis|ndis based|internet sharing"
                            r"|(?:usb|zte|zlt).*(?:eth|net|rndis)", re.I)
_WIFI_NAME_RE = re.compile(r"wi-?fi|wireless|wlan|802\.11", re.I)
_LAN_NAME_RE = re.compile(r"ethernet|local area|\blan\b", re.I)


def subnet_gateway(ip: str) -> str:
    """The .1 of `ip`'s /24 - the CPE address on a point-to-point CPE link."""
    parts = (ip or "").split(".")
    return "%s.%s.%s.1" % tuple(parts[:3]) if len(parts) == 4 else ""


def same_subnet(a: str, b: str) -> bool:
    return bool(a and b) and a.split(".")[:3] == b.split(".")[:3]


def _kind_of(text: str) -> str:
    if _RNDIS_NAME_RE.search(text or ""):
        return "usb"
    if _WIFI_NAME_RE.search(text or ""):
        return "wifi"
    if _LAN_NAME_RE.search(text or ""):
        return "lan"
    return ""


def link_kind(name: str, desc: str = "") -> str:
    """'usb' | 'wifi' | 'lan' | '' for an adapter (best effort).

    The hardware description is the real identity and is matched first: Windows
    names a USB-RNDIS adapter plainly ("Ethernet", "Ethernet 2"), so its *name*
    reads as LAN, while its description ("Remote NDIS based Internet Sharing
    Device") is what marks it USB. The connection name is the fallback.
    """
    return _kind_of(desc) or _kind_of(name)


def _parse_netsh_addresses(text: str) -> List[Tuple[str, str]]:
    """(adapter name, IPv4) pairs from `netsh interface ip show addresses`.

    Pure so link enumeration can be unit-tested without a device.
    """
    out: List[Tuple[str, str]] = []
    name = ""
    for line in text.splitlines():
        if "Configuration for interface" in line:
            parts = line.split('"')
            name = parts[1] if len(parts) > 1 else line.strip()
            continue
        m = re.search(r"IP Address:\s*(\d{1,3}(?:\.\d{1,3}){3})", line)
        if m and name:
            out.append((name, m.group(1)))
    return out


def _parse_ipconfig_all(text: str) -> List[Tuple[str, str, str]]:
    """(adapter name, hardware description, IPv4) from `ipconfig /all`.

    netsh names a USB-RNDIS adapter plainly ("Ethernet"), hiding that it is USB;
    ipconfig /all also carries the Description line ("Remote NDIS based Internet
    Sharing Device"), which is what identifies the link kind. Pure for testing.
    """
    out: List[Tuple[str, str, str]] = []
    name = desc = ip = ""

    def flush() -> None:
        if name and ip:
            out.append((name, desc, ip))

    for line in text.splitlines():
        # Adapter header: starts at column 0, "<type> adapter <name>:".
        if line and not line[0].isspace() and " adapter " in line and line.rstrip().endswith(":"):
            flush()
            name = line.rstrip()[:-1].split(" adapter ", 1)[1].strip()
            desc = ip = ""
            continue
        m = re.search(r"Description[ .]*:\s*(.+?)\s*$", line)
        if m:
            desc = m.group(1)
            continue
        m = re.search(r"IPv4 Address[ .]*:\s*(\d{1,3}(?:\.\d{1,3}){3})", line)
        if m:
            ip = m.group(1)
    flush()
    return out


def local_links() -> List[Dict[str, str]]:
    """Every local interface that could reach a unit: {ip, gateway, name, kind}.

    Windows (the app's target) is read from `ipconfig /all`, which carries each
    adapter's hardware description - the only thing that distinguishes a
    USB-RNDIS link (named "Ethernet") from a real LAN; netsh is the fallback.
    Elsewhere `ip -o -4 addr` gives the name. There is no preferred link.
    """
    triples: List[Tuple[str, str, str]] = []   # (name, desc, ip)
    if os.name == "nt":
        try:
            txt = subprocess.run(["ipconfig", "/all"],
                                 capture_output=True, text=True, timeout=5).stdout
            triples = _parse_ipconfig_all(txt)
        except Exception:  # noqa: BLE001
            triples = []
        if not triples:                        # fallback: names only, no desc
            try:
                txt = subprocess.run(["netsh", "interface", "ip", "show", "addresses"],
                                     capture_output=True, text=True, timeout=5).stdout
                triples = [(n, "", i) for n, i in _parse_netsh_addresses(txt)]
            except Exception:  # noqa: BLE001
                triples = []
    else:
        try:
            txt = subprocess.run(["ip", "-o", "-4", "addr", "show"],
                                 capture_output=True, text=True, timeout=5).stdout
        except Exception:  # noqa: BLE001
            txt = ""
        for line in txt.splitlines():
            p = line.split()
            if len(p) >= 4 and p[2] == "inet":
                triples.append((p[1], "", p[3].split("/")[0]))

    out: List[Dict[str, str]] = []
    seen = set()
    for name, desc, ip in triples:
        if not ip or ip in seen or ip.startswith(("127.", "169.254.")):
            continue
        seen.add(ip)
        out.append({"ip": ip, "gateway": subnet_gateway(ip), "name": name,
                    "kind": link_kind(name, desc)})
    for ip in _local_ipv4s():                 # anything the listing missed
        if ip in seen or ip.startswith("127."):
            continue
        seen.add(ip)
        out.append({"ip": ip, "gateway": subnet_gateway(ip), "name": "",
                    "kind": ""})
    return out


def device_candidates(timeout: float = 0.5) -> List[Dict[str, str]]:
    """Detected boxes, one per local link: {host, source, label, kind, up}.

    Each local interface's CPE gateway is a candidate, bound to that interface,
    so two boxes that share 192.168.1.1 over Wi-Fi and USB-RNDIS both appear and
    are told apart by their source. Used by the desktop app's box selector.
    """
    out: List[Dict[str, str]] = []
    seen = set()
    label_of = {"usb": "USB (RNDIS)", "wifi": "Wi-Fi", "lan": "LAN"}
    for l in local_links():
        gw = (l.get("gateway") or "").strip()
        src = (l.get("ip") or "").strip()
        if not gw or gw == src or (gw, src) in seen:
            continue
        seen.add((gw, src))
        kind = l.get("kind") or ""
        ports = probe_ports(gw, src, timeout=timeout)
        up = bool(ports.get("http") or ports.get("telnet_stock")
                  or ports.get("telnet_nologin"))
        out.append({"host": gw, "source": src, "kind": kind,
                    "label": label_of.get(kind, kind or "link"), "up": up})
    return out


def link_targets(link: Optional[str] = None) -> List[Tuple[str, str]]:
    """(host, source_ip) pairs to probe: the CPE gateway of each local link,
    bound to that link's own address.

    `link` is an optional filter ("wifi" / "lan" / "usb"), never a default: with
    it unset every link is offered, which is what lets two units on two links be
    handled at the same time.
    """
    out: List[Tuple[str, str]] = []
    for l in local_links():
        if link and l["kind"] != link:
            continue
        gw = l["gateway"]
        if gw and gw != l["ip"]:
            out.append((gw, l["ip"]))
    if not link:
        for ip in COMMON_CPE_IPS:
            if all(h != ip for h, _ in out):
                out.append((ip, ""))
    return out


def source_for(host: str) -> str:
    """Local address that reaches `host` on its own link ('' if none owns it).

    Binding it pins the traffic to the right interface when two links share the
    same device IP.
    """
    for l in local_links():
        if l["gateway"] == host or same_subnet(l["ip"], host):
            return l["ip"]
    return ""


def candidate_hosts(link: Optional[str] = None) -> List[str]:
    """Hosts worth probing, in link order (the .1 of each local link, then the
    common CPE IPs). Source binding lives in :func:`link_targets`."""
    cands: List[str] = []
    # Two interfaces can share a subnet (one unit on both Wi-Fi and Ethernet),
    # which is fine for probing - each pair carries its own bind - but a host
    # list must not repeat them.
    for h in (h for h, _ in link_targets(link)):
        if h not in cands:
            cands.append(h)
    for ip in COMMON_CPE_IPS:
        if not link and ip not in cands:
            cands.append(ip)
    return cands


def find_device(timeout: float = 0.3, source_ip: Optional[str] = None,
                link: Optional[str] = None) -> Optional[str]:
    """Probe the CPE gateway of every local link and return the first S20 there.

    Each probe is bound to its own interface, so Wi-Fi, LAN and USB-RNDIS all
    work - including two units at the same time. `link` narrows the search to
    one kind when the caller wants that; it is never assumed.
    """
    for host, src in link_targets(link):
        src = source_ip or src
        ports = probe_ports(host, src, timeout=timeout)
        shelly = (ports.get("telnet_nologin") or ports.get("telnet_stock")
                  or ports.get("ssh") or ports.get("adb"))
        if ports.get("http") and (shelly or detect_web(host, src, timeout=1.2)):
            return host
    return None


# -- port probing ----------------------------------------------------------

def probe_ports(host: str, source_ip: Optional[str] = None,
                timeout: float = 1.0) -> Dict[str, bool]:
    """TCP-connect probe. Source-binds so a USB unit's ports aren't read via
    the Wi-Fi interface when both share 192.168.1.1."""
    res: Dict[str, bool] = {}
    for name, port in PROBE_PORTS.items():
        s = socket.socket(); s.settimeout(timeout)
        try:
            if source_ip:
                s.bind((source_ip, 0))
            s.connect((host, port)); res[name] = True
        except OSError:
            res[name] = False
        finally:
            s.close()
    return res


# -- shell discovery -------------------------------------------------------

def _looks_like_shell(banner: str) -> bool:
    b = banner.lower()
    return ("# " in banner or "$ " in banner or "busybox" in b
            or banner.rstrip().endswith("#")) and "login incorrect" not in b


def _is_root(sh) -> bool:
    """True if the shell is uid 0 - so we prefer a real root transport over a
    stock telnet that logs in as a limited user."""
    try:
        return "0" in sh.exec("id -u", settle=0.5).split()
    except Exception:  # noqa: BLE001
        return False


def open_shell(host: str, *, source_ip: Optional[str] = None,
               timeout: float = 6.0, password: Optional[str] = None):
    """Return (shell, transport, login), preferring a ROOT shell.

    Tries, best-first: no-login busybox telnetd on 23, stock telnet on 23/4719,
    SSH (dropbear), then ADB. The box's shell login is often the router admin
    password, so `password` is tried first (as root and admin) before the fixed
    defaults. A telnet that logs in but is NOT root is kept only as a last
    resort: SSH/ADB (which are root on this family) win. Raises if none work.
    """
    ports = probe_ports(host, source_ip, timeout=1.0)
    tried: List[str] = []
    # The admin password unlocks dropbear/telnet on many builds; try it first.
    creds = list(CREDS)
    if password:
        creds = [("root", password), ("admin", password)] + creds
    nonroot = None  # a working-but-not-root telnet, used only if nothing better

    # telnet: port 23 first (often a no-login busybox telnetd), then 4719.
    for port in (23, 4719):
        if not ports.get("telnet_nologin" if port == 23 else "telnet_stock"):
            continue
        for user, pw in creds:
            try:
                sh = shmod.TelnetShell(host, port=port, timeout=timeout,
                                       source_ip=source_ip)
                banner = sh.connect(username=user or "root", password=pw)
                probe = sh.exec("echo zzD1SCzz", settle=0.6)
                if "zzD1SCzz" in probe or (_looks_like_shell(banner)
                                           and "zzD1SCzz" in sh.exec("echo zzD1SCzz", settle=0.8)):
                    login = "none" if not (user or pw) else "%s/%s" % (user, pw)
                    if _is_root(sh):
                        return sh, "telnet:%d" % port, login
                    if nonroot is None:
                        nonroot = (sh, "telnet:%d" % port, login)
                    else:
                        sh.close()
                    break  # this port logs in but not root; try root transports
                sh.close()
            except Exception as e:  # noqa: BLE001
                tried.append("telnet:%d %s/%s: %s" % (port, user, pw, e))

    # SSH: the stock dropbear (8357) - or the native /dropbear a stripped unit
    # starts once dropbear_enable=y. Dropbear logs in as root on this family.
    if ports.get("ssh"):
        for user, pw in creds:
            try:
                sh = shmod.connect_ssh(host, username=user or "root", password=pw,
                                       source_ip=source_ip, timeout=timeout)
                if "zzD1SCzz" in sh.exec("echo zzD1SCzz"):
                    login = "none" if not (user or pw) else "%s/%s" % (user, pw)
                    return sh, "ssh", login
                sh.close()
            except Exception as e:  # noqa: BLE001
                tried.append("ssh %s/%s: %s" % (user, pw, e))

    # ADB (TCP) - root, no password.
    if ports.get("adb"):
        try:
            from . import adb
            sh = adb.AdbShell(host, port=5555, timeout=timeout)
            if "2" in sh.exec("echo $((1+1))"):
                return sh, "adb", "none"
        except Exception as e:  # noqa: BLE001
            tried.append("adb: %s" % e)

    # No root transport worked; a non-root telnet is better than nothing.
    if nonroot is not None:
        return nonroot
    raise RuntimeError("no shell transport worked; tried: " + "; ".join(tried[-6:]))


# -- nv tool + identity ----------------------------------------------------

def find_nv(shell) -> str:
    for cmd in NV_CANDIDATES:
        out = shell.exec("%s get hw_version 2>/dev/null; echo __nv_%s__" % (cmd, "ok"),
                         settle=0.5)
        # A working nv prints a value (or empty) then the marker, not "not found".
        # One exec per candidate: the old second "usage" confirm doubled the
        # probe cost and could stall for minutes on a slow login prompt.
        if "__nv_ok__" in out and "not found" not in out.lower():
            return cmd
    return ""


def _nv_get(shell, nv: str, key: str) -> str:
    """Clean value for one nv key: drop the command echo and the shell prompt
    line (which may be ``~ #`` or a full path like ``/x/y #``)."""
    cmd = "%s get %s" % (nv, key)
    raw = shell.exec(cmd, settle=0.4).replace("\r", "")
    out = []
    for ln in raw.split("\n"):
        s = ln.strip()
        if not s or s.endswith("#"):            # blank or prompt line
            continue
        if s == cmd or (nv in s and "get %s" % key in s):  # command echo
            continue
        out.append(s)
    return "\n".join(out).strip()


# -- lock discovery --------------------------------------------------------

def scan_locks(shell, nv: str) -> Tuple[Dict[str, str], bool]:
    """Parse `nv show` and return (lock_keys{name:value}, locked?) by pattern.

    Discovers lock keys instead of hardcoding, so new variants are handled.
    """
    dump = shell.exec("%s show 2>&1" % nv, settle=2.5)
    for _ in range(5):
        more = shell.exec("", settle=1.0) if hasattr(shell, "_read") else ""
        if not more.strip():
            break
        dump += more
    keys: Dict[str, str] = {}
    locked = False
    for ln in dump.replace("\r", "").split("\n"):
        if "=" not in ln:
            continue
        name, _, val = ln.partition("=")
        name = name.strip()
        val = val.strip()
        if not _LOCK_KEY_RE.search(name) or _LOCK_KEY_SKIP.search(name):
            continue
        keys[name] = val
        # Only strong lock-state/enable keys decide "locked" (avoids false
        # positives from incidental lock-ish names); the full set is still
        # collected for unlock().
        if _STRONG_LOCK_RE.search(name) and val.lower() in _LOCKED_VALUES:
            locked = True
    # a populated locked-PLMN list also means locked
    plmn_list = next((v for k, v in keys.items() if "plmn_list" in k.lower()), "")
    if plmn_list.strip():
        locked = True
    return keys, locked


def unlock(shell, nv: str, lock_keys: Optional[Dict[str, str]] = None) -> Dict:
    """Clear every discovered lock flag + any locked-PLMN list, then nv save.

    Idempotent; works on any variant because the keys come from the device.
    """
    if lock_keys is None:
        lock_keys, _ = scan_locks(shell, nv)
    steps: List[str] = []
    for name, val in lock_keys.items():
        low = name.lower()
        if "plmn_list" in low or low.endswith("_list"):
            shell.exec("%s unset %s" % (nv, name), settle=0.3)
            steps.append("cleared %s" % name)
        elif val.lower() in _LOCKED_VALUES or val.strip() not in ("", "0", "no", "off"):
            target = _UNLOCKED_FOR.get(val.lower(), "0" if val.strip().isdigit() else "no")
            shell.exec("%s set %s=%s" % (nv, name, target), settle=0.3)
            steps.append("%s=%s" % (name, target))
    # belt-and-suspenders canonical clears (present on the whole family)
    for name, target in (("tz_lock_sim", "0"), ("use_lock_net", "no"),
                         ("tz_lock_plmn_state", "no"), ("plmn_unlock", "1"),
                         ("net_select", "NETWORK_auto")):
        shell.exec("%s set %s=%s" % (nv, name, target), settle=0.25)
    saved = shell.exec("%s save" % nv, settle=1.5)
    steps.append("nv save")
    after, locked = scan_locks(shell, nv)
    return {"ok": not locked, "steps": steps, "locked_after": locked,
            "saved": "error" not in saved.lower()}


# -- web endpoint ----------------------------------------------------------

def detect_web(host: str, source_ip: Optional[str] = None, timeout: float = 4.0) -> str:
    """Return 'reqproc', 'goform' or '' by probing the API endpoints."""
    for ep, path in (("reqproc", "/reqproc/proc_get?isTest=false&cmd=modem_main_state"),
                     ("goform", "/goform/goform_get_cmd_process?isTest=false&cmd=modem_main_state")):
        try:
            s = socket.socket(); s.settimeout(timeout)
            if source_ip:
                s.bind((source_ip, 0))
            s.connect((host, 80))
            s.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n"
                       % (path, host)).encode())
            data = s.recv(400); s.close()
            line = data.split(b"\r\n", 1)[0].decode("latin1", "replace")
            if " 200" in line:
                return ep
        except OSError:
            continue
    return ""


# -- orchestration ---------------------------------------------------------

def profile(host: Optional[str] = None, *, source_ip: Optional[str] = None,
            timeout: float = 6.0, link: Optional[str] = None,
            budget: float = 60.0) -> Profile:
    """Full self-discovery pass. Opens a shell, studies the unit, closes it.

    With ``host`` omitted the unit is looked for on EVERY local link (Wi-Fi,
    LAN, USB-RNDIS) and each probe is bound to its own interface, so nothing is
    assumed about the IP or the link. `link` only narrows the search.

    `budget` caps the wall-clock cost: a slow or half-dead unit must not wedge
    the caller (the app runs this inside a request). Whatever was learned by the
    deadline is returned, with a note that the profile is partial.
    """
    t0 = time.time()

    def over() -> bool:
        return (time.time() - t0) > budget

    if not host:
        host = find_device(timeout=0.3, source_ip=source_ip, link=link)
        if not host:
            p = Profile(host="", source_ip=source_ip)
            p.notes.append("no device found (link=%s)" % (link or "any"))
            return p
    if not source_ip:
        source_ip = source_for(host)          # pin the right interface
    p = Profile(host=host, source_ip=source_ip)
    p.ports = probe_ports(host, source_ip, timeout=0.6)
    if any(l["gateway"] == host and l["kind"] == "usb" for l in local_links()):
        p.notes.append("USB link: device-only network, typically no internet")
    sh = None
    try:
        sh, transport, login = open_shell(host, source_ip=source_ip, timeout=timeout)
        p.shell_transport, p.shell_login = transport, login
        p.nv_cmd = find_nv(sh)
        if p.nv_cmd:
            if not over():
                p.model = _nv_get(sh, p.nv_cmd, "hw_version")
                p.firmware = _nv_get(sh, p.nv_cmd, "wa_inner_version")
            if not over():
                p.lock_keys, p.locked = scan_locks(sh, p.nv_cmd)
            if not over():
                for k in PWD_KEYS:
                    if _nv_get(sh, p.nv_cmd, k):
                        p.has_unlock_pwd = True
                        break
        else:
            p.notes.append("nv/cfg tool not found")
    except Exception as e:  # noqa: BLE001
        p.notes.append("shell: %s" % e)
    finally:
        try:
            if sh:
                sh.close()
        except Exception:  # noqa: BLE001
            pass
    if not over():
        p.web_endpoint = detect_web(host, source_ip, timeout=2.0)
    if over():
        p.notes.append("discovery budget (%ds) reached; profile is partial" % budget)
    return p

# -- native access bootstrap (no payload) ---------------------------------

def _daemon_up(host: str, source_ip: Optional[str], *, ssh: bool, telnet: bool,
               adb: bool) -> Tuple[str, int]:
    """(name, port) of the first wanted daemon now listening, else ("", 0)."""
    if ssh:
        p = shmod.first_open(host, shmod.SSH_PORTS, timeout=2.0)
        if p:
            return "ssh", p
    if telnet:
        p = shmod.first_open(host, shmod.TELNET_PORTS, timeout=2.0)
        if p:
            return "telnet", p
    if adb:
        p = shmod.first_open(host, shmod.ADB_PORTS, timeout=2.0)
        if p:
            return "adb", p
    return "", 0


def native_access(host: Optional[str] = None, *, password: Optional[str] = None,
                  source_ip: Optional[str] = None, ssh: bool = True,
                  telnet: bool = True, adb: bool = True, wait: float = 150.0,
                  link: Optional[str] = None) -> Dict:
    """Start a daemon the firmware ALREADY ships - no busybox upload.

    This is the family-wide access path the box2 recon found: a stripped unit
    has /dropbear on flash but ``dropbear_enable=n``, so nothing listens. The
    firmware's own switch (goform ``TZ_CMD_SECURE_LOGIN``, the one service.js
    uses) persists that flag and boot init starts the daemon, so a reboot is all
    it takes. Pushing busybox stays the last resort, not the route.

    Returns {ok, host, transport, port, steps, error}. Blocks for the reboot.
    """
    from .client import ZltClient
    from . import devices

    h = host or find_device(source_ip=source_ip, link=link)
    if h and not source_ip:
        source_ip = source_for(h)
    steps: List[str] = []
    if not h:
        return {"ok": False, "host": "", "transport": "", "port": 0, "steps": steps,
                "error": "device not found on any local link"}
    try:
        c = ZltClient(h, timeout=8.0)
        wc = devices.read_web_config(c)
        enc = True if wc.password_encode is None else wc.password_encode
        c.login(password or "admin", encode=enc)
        steps.append("web login ok")
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "host": h, "transport": "", "port": 0, "steps": steps,
                "error": "web login failed: %s" % e}
    try:
        # set_secure keeps an axis unchanged when it is None.
        shmod.set_secure(c, telnet=True if telnet else None,
                         ssh=True if ssh else None, adb=True if adb else None)
        steps.append("daemon flags set (ssh=%s telnet=%s adb=%s)"
                     % (ssh, telnet, adb))
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "host": h, "transport": "", "port": 0, "steps": steps,
                "error": "the firmware refused the daemon switch: %s" % e}

    # A daemon may come up live; give it a moment before rebooting.
    name, port = _daemon_up(h, source_ip, ssh=ssh, telnet=telnet, adb=adb)
    if name:
        steps.append("%s already up on %d" % (name, port))
        return {"ok": True, "host": h, "transport": name, "port": port,
                "steps": steps, "error": ""}

    try:
        shmod.reboot(c)
    except Exception:  # noqa: BLE001 - REBOOT_DEVICE drops the HTTP reply mid-flight
        pass
    steps.append("reboot sent (flag is persisted; boot init starts the daemon)")
    time.sleep(25)  # device is going down; don't hammer it

    deadline = time.time() + wait
    while time.time() < deadline:
        name, port = _daemon_up(h, source_ip, ssh=ssh, telnet=telnet, adb=adb)
        if name:
            steps.append("%s up on %d" % (name, port))
            return {"ok": True, "host": h, "transport": name, "port": port,
                    "steps": steps, "error": ""}
        time.sleep(4)
    return {"ok": False, "host": h, "transport": "", "port": 0, "steps": steps,
            "error": "no daemon listening after reboot (try another daemon, or the "
                     "unit may gate it behind a config import)"}


def ensure_shell(host: Optional[str] = None, *, password: Optional[str] = None,
                 source_ip: Optional[str] = None, allow_bootstrap: bool = True,
                 allow_at: bool = True, wait: float = 150.0,
                 link: Optional[str] = None):
    """A root shell by any means, without injection and without uploading.

    Order: a transport the unit already serves, then the firmware's own daemon
    switch (web goform + one reboot), then the firmware's own AT handler over
    USB (live, no reboot). Every step runs on the unit's own binaries; nothing
    is pushed and no init script is edited, so a unit left as it was found is
    the normal outcome.

    Returns (shell, transport, login, meta) where meta carries host,
    bootstrapped and the steps taken. Raises RuntimeError if neither works.
    """
    steps: List[str] = []
    h = host or find_device(source_ip=source_ip, link=link)
    if not h:
        raise RuntimeError("no device found on any local link (link=%s)"
                           % (link or "any"))
    if not source_ip:
        source_ip = source_for(h)
    try:
        sh, transport, login = open_shell(h, source_ip=source_ip, timeout=8.0)
        return sh, transport, login, {"host": h, "bootstrapped": False,
                                      "steps": steps}
    except Exception as e:  # noqa: BLE001
        steps.append("no existing transport: %s" % e)
    if not allow_bootstrap:
        raise RuntimeError("; ".join(steps))
    res = native_access(h, password=password, source_ip=source_ip, wait=wait)
    steps += res.get("steps", [])
    if res.get("ok"):
        sh, transport, login = open_shell(res["host"], source_ip=source_ip,
                                          timeout=10.0)
        return sh, transport, login, {"host": res["host"], "bootstrapped": True,
                                      "transport": res.get("transport", ""),
                                      "steps": steps}

    # The web backend may ALSO expose the vendor's AT passthrough on its hidden
    # engineering page (/export_content.html -> goformId=send_at_tools, read back
    # from /data/send_at.html). That is AT over HTTP: no cable and no login, so
    # it is tried before the USB channel and runs the same verb plan.
    web_err = ""
    try:
        from .client import ZltClient
        from . import webtools
        # No login: the passthrough does not need one, and a wrong password here
        # would spend one of the unit's five tries.
        wc = ZltClient(h, timeout=8.0, source_ip=source_ip)
        w = webtools.start_shell(wc, h, source_ip=source_ip)
        steps.append("web at %s: %s" % (w.get("command") or "probe",
                                        "port %s" % w["port"] if w.get("ok")
                                        else (w.get("error") or "no port")))
        if w.get("ok"):
            sh, transport, login = open_shell(h, source_ip=source_ip,
                                              timeout=10.0)
            return sh, transport, login, {"host": h, "bootstrapped": True,
                                          "transport": transport,
                                          "steps": steps}
    except Exception as e:  # noqa: BLE001 - a fallback, never fatal
        web_err = "web at: %s" % e
        steps.append(web_err)

    # Then the unit's own USB interfaces, which answer AT even when its web
    # backend has no handler at all, and start its own daemon there.
    at_err = ""
    if allow_at:
        try:
            from . import atusb
            # No source here on purpose: the AT channel belongs to the unit's
            # own USB node, so atusb pins the probe to that composite's RNDIS
            # address instead of whatever route the OS would pick.
            at = atusb.start_shell(h)
            steps.append("at %s: %s" % (at.get("command") or "probe",
                                        "port %s" % at["port"] if at.get("ok")
                                        else (at.get("error") or "no port")))
            if at.get("ok"):
                sh, transport, login = open_shell(h, source_ip=source_ip,
                                                  timeout=10.0)
                return sh, transport, login, {"host": h, "bootstrapped": True,
                                              "transport": transport,
                                              "steps": steps}
        except Exception as e:  # noqa: BLE001 - AT is a fallback, never fatal
            at_err = "at: %s" % e
            steps.append(at_err)
    raise RuntimeError("; ".join(x for x in [res.get("error") or
                                            "native access bootstrap failed",
                                            web_err.strip("web at: "),
                                            at_err] if x))
