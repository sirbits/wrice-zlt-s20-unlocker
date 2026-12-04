"""Read-only recon: what this build still has, before anything is tried.

A variant is not a broken copy of a known unit, it is a different set of
capabilities. So the solver starts here instead of assuming: which transports
listen, whether the hidden web surface is served *and* answers, whether the
build still ships a daemon binary, whether /tmp can execute, and which tools
survive. Every probe is a read, is bounded, and fails into `errors` rather than
ending the run.

Nothing in this module writes to the unit. `collect()` returns plain data; the
fingerprint it computes is what lets the solver remember a build.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Optional

from . import webtools
from .shell import ADB_PORTS, SSH_PORTS, TELNET_PORTS, first_open

# Binaries worth knowing about. A build that kept any one of these can be made
# to run a shell without fetching anything; a build that kept none needs the
# upload path instead. Missing entries are data, not errors.
TOOLS = (
    ("telnetd", ("/usr/sbin/telnetd", "/sbin/telnetd", "/usr/bin/telnetd")),
    ("busybox", ("/bin/busybox", "/usr/bin/busybox", "/sbin/busybox")),
    ("dropbear", ("/usr/sbin/dropbear", "/usr/bin/dropbear", "/sbin/dropbear")),
    ("adbd", ("/sbin/adbd", "/usr/sbin/adbd", "/usr/bin/adbd")),
    ("nc", ("/bin/nc", "/usr/bin/nc", "/bin/netcat")),
    ("wget", ("/usr/bin/wget", "/bin/wget", "/usr/bin/curl")),
    ("tftp", ("/usr/bin/tftp", "/bin/tftp", "/usr/sbin/tftpd")),
)

NV_TOOLS = ("nvram", "flash", "nv", "zc", "cfg")

_VERSION_FILES = ("/etc_ro/version", "/etc/version", "/etc_ro/web/version",
                  "/etc/os-release", "/proc/version")


def _quiet(fn, default, errors: List[str]) -> Any:
    try:
        return fn()
    except Exception as e:  # noqa: BLE001 - recon never ends a run
        errors.append("%s" % type(e).__name__)
        return default


def _sh(sh, cmd: str, settle: float = 1.2) -> str:
    out = sh.exec(cmd, settle=settle)
    return (out or "").strip()


def ports(host: str, *, source_ip: Optional[str] = None,
          timeout: float = 1.0) -> Dict[str, int]:
    """Which shell transports are listening right now (port 0 = none)."""
    out: Dict[str, int] = {}
    for tr, candidates in (("telnet", TELNET_PORTS), ("ssh", SSH_PORTS),
                           ("adb", ADB_PORTS)):
        out[tr] = _quiet(lambda c=candidates: first_open(host, c, timeout=timeout,
                                                         source_ip=source_ip),
                         0, [])
    return out


def on_shell(sh, errors: List[str]) -> Dict[str, Any]:
    """What a live shell can see about its own build."""
    out: Dict[str, Any] = {"uid": "", "version": "", "httpd": "", "httpd_md5": "",
                           "tmp_exec": None, "tools": {}, "nv": [], "busybox": ""}
    out["uid"] = _quiet(lambda: _sh(sh, "id -u", 0.8), "", errors)
    for path in _VERSION_FILES:
        text = _quiet(lambda p=path: _sh(sh, "cat %s" % p, 0.8), "", errors)
        if text and "No such" not in text and "can't open" not in text:
            out["version"] = " ".join(text.split())[:160]
            break
    for path in ("/bin/goahead", "/usr/sbin/goahead", "/sbin/goahead"):
        probe = _quiet(lambda p=path: _sh(sh, "ls -l %s" % p, 0.8), "", errors)
        if probe and "No such" not in probe:
            out["httpd"] = path
            out["httpd_md5"] = _quiet(
                lambda p=path: _sh(sh, "md5sum %s" % p, 1.4).split()[0], "", errors)
            break
    mount = _quiet(lambda: _sh(sh, "mount | grep ' /tmp '", 0.8), "", errors)
    if mount:
        # An exec tmpfs is the difference between fetching a helper and not.
        out["tmp_exec"] = "noexec" not in mount
    for name, paths in TOOLS:
        hit = ""
        for path in paths:
            probe = _quiet(lambda p=path: _sh(sh, "ls %s" % p, 0.6), "", errors)
            if probe and "No such" not in probe and "not found" not in probe:
                hit = probe.splitlines()[0]
                break
        out["tools"][name] = hit
    out["busybox"] = out["tools"].get("busybox") or ""
    nv = _quiet(lambda: _sh(sh, "ls /bin/nvram /usr/sbin/nvram /bin/flash "
                                "/usr/sbin/flash /bin/nv /sbin/nv 2>/dev/null", 1.0),
                "", errors)
    out["nv"] = [ln.split()[-1] for ln in nv.splitlines() if ln.strip()] if nv else []
    return out


def collect(client=None, host: str = "", *, source_ip: Optional[str] = None,
            shell=None, timeout: float = 1.0) -> Dict[str, Any]:
    """Probe this unit and return facts, capabilities and a fingerprint.

    `client` is an authenticated web session (or a callable returning one) and
    `shell` is a shell that already works. Both are optional: the recon is
    correct with neither, just less complete, and it says so in `errors`.
    """
    errors: List[str] = []
    out: Dict[str, Any] = {"host": host, "source_ip": source_ip or "",
                           "ports": {}, "web": {}, "shell": {}, "version": "",
                           "fingerprint": "", "caps": {}, "errors": errors}
    out["ports"] = ports(host, source_ip=source_ip, timeout=timeout)

    if callable(client):
        client = _quiet(client, None, errors)
    if client is not None:
        surface = _quiet(lambda: webtools.present(client), {}, errors)
        out["web"] = surface or {}
        out["caps"]["web"] = True          # the session answered, that is enough
        out["caps"]["at"] = bool((surface or {}).get("at"))
        if (surface or {}).get("pages"):
            out["caps"]["web_pages"] = True
    if shell is not None:
        out["shell"] = on_shell(shell, errors)
        if out["shell"].get("uid") == "0":
            out["caps"]["exec"] = True
        if any(out["shell"].get("tools", {}).get(k)
               for k in ("telnetd", "busybox", "dropbear", "adbd")):
            out["caps"]["daemon"] = True
        out["version"] = out["shell"].get("version") or out["version"]

    out["fingerprint"] = fingerprint(out)
    return out


def fingerprint(found: Dict[str, Any]) -> str:
    """A short, stable id for a build, from what it runs, not what it is called.

    Version strings are reused across variants and stripped units often lose
    them, so the image hash and the surviving tool set carry the identity. Two
    units of the same build land on the same key; a variant does not.
    """
    sh = found.get("shell") or {}
    parts = [
        str(found.get("version") or "")[:80],
        str(sh.get("httpd_md5") or ""),
        str(sh.get("httpd") or ""),
        ",".join(sorted(k for k, v in (sh.get("tools") or {}).items() if v)),
        ",".join(sorted(str(p) for p, on in (found.get("ports") or {}).items() if on)),
        "pages" if (found.get("web") or {}).get("pages") else "nopages",
    ]
    blob = "|".join(parts)
    if not blob.strip("|"):
        return ""
    return hashlib.sha1(blob.encode("utf-8", "replace")).hexdigest()[:12]


def summary(found: Dict[str, Any]) -> str:
    """One console line: transports, web surface, tools, fingerprint."""
    listening = ["%s:%s" % (k, v) for k, v in (found.get("ports") or {}).items() if v]
    web = found.get("web") or {}
    sh = found.get("shell") or {}
    bits = ["%s" % (", ".join(listening) or "no transport listening")]
    bits.append("web %s" % ("pages+at" if web.get("at") else
                            ("pages, at silent" if web.get("pages") else "quiet")))
    if sh:
        tools = [k for k, v in (sh.get("tools") or {}).items() if v]
        bits.append("tools %s" % (", ".join(tools) or "none"))
        if sh.get("tmp_exec") is not None:
            bits.append("/tmp exec %s" % ("yes" if sh["tmp_exec"] else "no"))
    if found.get("version"):
        bits.append("version %s" % str(found["version"])[:40])
    if found.get("fingerprint"):
        bits.append("build %s" % found["fingerprint"])
    return "; ".join(bits)
