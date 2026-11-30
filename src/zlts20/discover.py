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

import re
import socket
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from . import shell as shmod

# Ports we care about, by role.
PROBE_PORTS = {
    "http": 80, "telnet_nologin": 23, "telnet_stock": 4719,
    "ssh": 8357, "adb": 5555,
}

# Credentials to try on a login telnet, best-first (no-login, then known defaults).
CREDS: List[Tuple[str, str]] = [("", ""), ("admin", "admin"), ("root", "root"),
                                ("admin", ""), ("root", "")]

NV_CANDIDATES = ["nv", "cfg", "/bin/nv", "/sbin/nv", "/usr/bin/nv"]

# A key is lock-related if its name matches this; used to DISCOVER lock keys
# rather than hardcode them, so new variants are covered.
_LOCK_KEY_RE = re.compile(
    r"(?:^|_)(lock|simlock|netlock)|plmn_unlock|unlock_plmn|lock_plmn|lock_sim"
    r"|lock_net|lock_imsi", re.I)
# Names that are clearly NOT a lock toggle even though they match loosely.
_LOCK_KEY_SKIP = re.compile(r"cellid|keypad|phone_keypad|band|pwd|psk|times|list"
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


def candidate_hosts() -> List[str]:
    """Likely device IPs regardless of what the engineer set: the gateway of
    each interface we have an address on (CPE is typically .1 of our subnet),
    then common CPE IPs. Works for LAN, Wi-Fi and USB-RNDIS alike."""
    cands: List[str] = []

    def add(ip):
        if ip and ip not in cands:
            cands.append(ip)

    for ip in _local_ipv4s():
        parts = ip.split(".")
        if len(parts) == 4 and parts[3] not in ("0", "1"):
            add("%s.%s.%s.1" % (parts[0], parts[1], parts[2]))
    for ip in COMMON_CPE_IPS:
        add(ip)
    return cands


def find_device(timeout: float = 1.0, source_ip: Optional[str] = None) -> Optional[str]:
    """Probe candidate IPs and return the first that looks like an S20 CPE
    (web + a telnet/adb shell port, or the reqproc API answering)."""
    for host in candidate_hosts():
        ports = probe_ports(host, source_ip, timeout=timeout)
        shelly = ports.get("telnet_nologin") or ports.get("telnet_stock") or ports.get("adb")
        if ports.get("http") and (shelly or detect_web(host, source_ip, timeout=1.5)):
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


def open_shell(host: str, *, source_ip: Optional[str] = None,
               timeout: float = 6.0):
    """Return (shell, transport, login) by trying transports/creds in order.

    Tries, best-first: no-login busybox telnetd on 23, stock telnet on 23/4719
    with known creds, then ADB (TCP 5555). Raises RuntimeError if none work.
    """
    ports = probe_ports(host, source_ip, timeout=1.0)
    tried: List[str] = []

    # telnet: port 23 first (often a no-login busybox telnetd), then 4719.
    for port in (23, 4719):
        if not ports.get("telnet_nologin" if port == 23 else "telnet_stock"):
            continue
        for user, pw in CREDS:
            try:
                sh = shmod.TelnetShell(host, port=port, timeout=timeout,
                                       source_ip=source_ip)
                banner = sh.connect(username=user or "root", password=pw)
                probe = sh.exec("echo zzD1SCzz", settle=0.6)
                if "zzD1SCzz" in probe or (_looks_like_shell(banner)
                                           and "zzD1SCzz" in sh.exec("echo zzD1SCzz", settle=0.8)):
                    login = "none" if not (user or pw) else "%s/%s" % (user, pw)
                    return sh, "telnet:%d" % port, login
                sh.close()
            except Exception as e:  # noqa: BLE001
                tried.append("telnet:%d %s/%s: %s" % (port, user, pw, e))

    # ADB (TCP) as a fallback.
    if ports.get("adb"):
        try:
            from . import adb
            sh = adb.AdbShell(host, port=5555, timeout=timeout)
            if "2" in sh.exec("echo $((1+1))"):
                return sh, "adb", "none"
        except Exception as e:  # noqa: BLE001
            tried.append("adb: %s" % e)

    raise RuntimeError("no shell transport worked; tried: " + "; ".join(tried[-6:]))


# -- nv tool + identity ----------------------------------------------------

def find_nv(shell) -> str:
    for cmd in NV_CANDIDATES:
        out = shell.exec("%s get hw_version 2>/dev/null; echo __nv_%s__" % (cmd, "ok"),
                         settle=0.5)
        # a working nv prints a value (or empty) then the marker, not "not found"
        if "__nv_ok__" in out and "not found" not in out.lower():
            # confirm it really is the tool: usage or a value
            chk = shell.exec("%s 2>&1 | head -1" % cmd, settle=0.4).lower()
            if "cfg" in chk or "usage" in chk or cmd in ("nv", "cfg"):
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
            timeout: float = 6.0) -> Profile:
    """Full self-discovery pass. Opens a shell, studies the unit, closes it.

    With ``host`` omitted, the device IP is auto-discovered (any LAN/Wi-Fi/USB
    IP the engineer may have set), so nothing here assumes 192.168.1.1.
    """
    if not host:
        host = find_device(timeout=1.0, source_ip=source_ip) or "192.168.1.1"
    p = Profile(host=host, source_ip=source_ip)
    p.ports = probe_ports(host, source_ip, timeout=1.0)
    sh = None
    try:
        sh, transport, login = open_shell(host, source_ip=source_ip, timeout=timeout)
        p.shell_transport, p.shell_login = transport, login
        p.nv_cmd = find_nv(sh)
        if p.nv_cmd:
            p.model = _nv_get(sh, p.nv_cmd, "hw_version")
            p.firmware = _nv_get(sh, p.nv_cmd, "wa_inner_version")
            p.lock_keys, p.locked = scan_locks(sh, p.nv_cmd)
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
    p.web_endpoint = detect_web(host, source_ip, timeout=3.0)
    return p
