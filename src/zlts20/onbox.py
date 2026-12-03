"""On-box (no-injection) operations over a root shell on the ZLT S20.

Once a root telnet/ssh shell is open (see :func:`zlts20.shell.open_shell`),
everything the config.bin round-trip was built for can be done directly and
reversibly on the device. The TR-069 ACS URL lives in a plain NV parameter
(``tr069_ServerURL``), so pointing this unit at our hosted ACS is one ``nv set``
plus a ``netcwmpd`` restart - no config.bin crypto, no CGI upload, no AT
injection.

Verified live 2026-11-30 on firmware 7520MV2.5.0B15P09: the patched unit sent a
real BOOTSTRAP Inform to our ACS right after ``nv set tr069_ServerURL`` + a
netcwmpd restart; the original URL was restored afterward.

Ports/daemons on this build (why earlier "patched" notes were wrong):
  - stock busybox telnetd runs on 4719 (``/sbin/start_telnetd.sh``), not 23
  - dropbear ssh runs on 8357, not 22
  - the app's bundled busybox telnetd is what listens on 23
  - netcwmpd (the CPE's own CWMP/TR-069 client) is a child of init (PPid 1) and
    is NOT respawned, so a plain kill + relaunch is a clean restart.

The device busybox is minimal (no base64 / nc / od applets), which is why the
app bundles its own full busybox; :func:`pull_file` uses that bundled busybox's
httpd to serve a file off the device so the PC fetches it over HTTP - reliable
for large files that raw telnet streaming truncates.
"""

from __future__ import annotations

import time
import urllib.request
from typing import Dict, List, Optional

NV = "/bin/nv"
CWMP_BIN = "/bin/netcwmpd"
BUNDLED_BUSYBOX = "/tmp/busybox"

# TR-069 NV params we read/write (names as they appear in the NV cfg file).
TR069_URL = "tr069_ServerURL"
TR069_CR_USER = "tr069_ConnectionRequestUname"
TR069_CR_PASS = "tr069_ConnectionRequestPassword"
TR069_PERIODIC = "tr069_PeriodicInformEnable"
TR069_INTERVAL = "tr069_PeriodicInformInterval"
TR069_APP_ENABLE = "tr069_app_enable"
TR069_READ_KEYS = (TR069_URL, TR069_CR_USER, TR069_CR_PASS, TR069_PERIODIC,
                   TR069_INTERVAL, TR069_APP_ENABLE)


# -- shell helpers ---------------------------------------------------------

def _cap(sh, cmd: str, settle: float = 0.6) -> str:
    """Run `cmd` and return only its output, free of command echo and prompt.

    Telnet echoes the typed line and appends a shell prompt; wrapping the real
    command between unique markers lets us slice out exactly its stdout/stderr.
    """
    beg, end = "__ZB_%d__" % int(time.time() * 1000), "__ZE__"
    raw = sh.exec("echo %s; %s; echo %s" % (beg, cmd, end), settle=settle)
    # Typed line is echoed (beg once), then the real `echo beg` prints beg
    # again. Slice after the LAST beg (real output), then cut at the first
    # end after it. The first beg would keep the echoed command tail (bug).
    i = raw.rfind(beg)
    if i != -1:
        raw = raw[i + len(beg):]
    j = raw.find(end)
    if j != -1:
        raw = raw[:j]
    return raw.strip()


def nv_get(sh, name: str) -> str:
    """Read one NV parameter (empty string if unset)."""
    return _cap(sh, "%s get %s" % (NV, name)).strip()


def nv_set(sh, name: str, value: str) -> None:
    """Set one NV parameter in the live config (RAM; not persisted until save)."""
    _cap(sh, "%s set %s=%s" % (NV, name, value))


def nv_save(sh) -> str:
    """Persist the live NV config to flash (survives reboot). Use with care."""
    return _cap(sh, "%s save" % NV)


# -- TR-069 / ACS ----------------------------------------------------------

def read_tr069(sh) -> Dict[str, str]:
    """Current TR-069 NV params of interest."""
    return {k: nv_get(sh, k) for k in TR069_READ_KEYS}


def restart_cwmp(sh) -> Dict[str, str]:
    """Restart netcwmpd so it re-reads the ACS URL and sends an Inform now.

    netcwmpd is launched by rc as ``netcwmpd &`` under init with no supervisor,
    so killing it will NOT auto-respawn; we relaunch it ourselves.
    """
    _cap(sh, "kill $(pidof %s) 2>/dev/null; sleep 1; %s >/dev/null 2>&1 &"
         % (CWMP_BIN.rsplit("/", 1)[-1], CWMP_BIN), settle=2.5)
    pid = _cap(sh, "pidof %s" % CWMP_BIN.rsplit("/", 1)[-1]).strip()
    return {"pid": pid, "running": bool(pid)}


def point_acs(sh, acs_url: str, *, cr_user: str = "zlts20",
              cr_pass: str = "zlts20", interval: int = 60,
              enable_periodic: bool = True, save: bool = False,
              restart: bool = True) -> Dict:
    """Point this unit's CWMP client at `acs_url`. The whole no-injection path.

    Sets tr069_ServerURL (+ connection-request creds + periodic-inform), then
    restarts netcwmpd to fire an Inform immediately. ``save=False`` (default)
    leaves it in RAM only, so a reboot reverts to the factory ACS - the safe,
    reversible default; pass ``save=True`` to persist.

    Returns {"before","after","restart","saved","acs_url"}.
    """
    if not acs_url or not acs_url.strip():
        raise ValueError("acs_url required, e.g. http://192.168.1.152:8720/cwmp")
    before = read_tr069(sh)
    nv_set(sh, TR069_URL, acs_url.strip())
    if cr_user is not None:
        nv_set(sh, TR069_CR_USER, cr_user)
    if cr_pass is not None:
        nv_set(sh, TR069_CR_PASS, cr_pass)
    if enable_periodic:
        nv_set(sh, TR069_PERIODIC, "1")
        nv_set(sh, TR069_INTERVAL, str(int(interval)))
    saved = nv_save(sh) if save else ""
    rst = restart_cwmp(sh) if restart else {}
    return {"before": before, "after": read_tr069(sh), "restart": rst,
            "saved": bool(save), "acs_url": acs_url.strip()}


def restore_acs(sh, original_url: str, *, save: bool = False,
                restart: bool = True) -> Dict:
    """Put the ACS URL back (e.g. the factory value captured in point_acs.before)."""
    nv_set(sh, TR069_URL, original_url)
    saved = nv_save(sh) if save else ""
    rst = restart_cwmp(sh) if restart else {}
    return {"acs_url": original_url, "saved": bool(save), "restart": rst}


# -- daemons ---------------------------------------------------------------

_DAEMONS = ("netcwmpd", "goahead", "telnetd", "dropbear", "adbd")


def daemons(sh) -> Dict[str, Dict]:
    """Which shell/management daemons are running, with pids."""
    ps = _cap(sh, "ps")
    out: Dict[str, Dict] = {}
    for name in _DAEMONS:
        pids = [ln.split()[0] for ln in ps.splitlines()
                if name in ln and "grep" not in ln and ln.split()[:1]
                and ln.split()[0].isdigit()]
        out[name] = {"running": bool(pids), "pids": pids}
    return out


def enable_telnet(sh, port: int = 4719) -> Dict:
    """Start the stock telnetd on its real port (4719) from an existing shell.

    No injection, no reboot: with a root shell we just run the vendor's own
    enable script. Reversible (kill the telnetd pid, or reboot).
    """
    _cap(sh, "/sbin/start_telnetd.sh 2>/dev/null || telnetd -p %d" % port,
         settle=1.5)
    pids = daemons(sh)["telnetd"]["pids"]
    return {"port": port, "telnetd_pids": pids, "running": bool(pids)}


# -- start the daemon the unit already ships ------------------------------

# Every name this family has been seen to use. Nothing is assumed: the first
# one that is executable wins, otherwise PATH is asked.
DROPBEAR_BINS = ("/dropbear", "/usr/sbin/dropbear", "/sbin/dropbear",
                 "/usr/bin/dropbear", "/bin/dropbear")


def find_dropbear(sh) -> str:
    """Absolute path of the dropbear this build ships, or "" if it has none."""
    for p in DROPBEAR_BINS:
        if "YES" in _cap(sh, "test -x %s && echo YES" % p, settle=0.5):
            return p
    found = _cap(sh, "command -v dropbear 2>/dev/null", settle=0.6).strip()
    line = found.splitlines()[-1].strip() if found else ""
    return line if line.startswith("/") else ""


def start_dropbear(sh, port: int = 22) -> Dict:
    """Run the dropbear the unit already has, from an existing root shell.

    No upload, no flash write, no init edit: the binary is the one in the
    firmware and the process lives until reboot. That is what the shell the app
    reports is worth keeping - a real root login on a transport that survives
    the session, without a busybox push.

    Host keys come from dropbear's own default (/etc/dropbear); a build that
    ships none generates them on first run, which is harmless and local.
    """
    out: Dict = {"ok": False, "path": "", "port": port, "pids": [], "error": ""}
    running = daemons(sh)["dropbear"]["pids"]
    if running:
        out.update({"ok": True, "already": True, "pids": running})
        return out
    path = find_dropbear(sh)
    if not path:
        out["error"] = ("this build ships no dropbear (probed %s)"
                        % ", ".join(DROPBEAR_BINS))
        return out
    _cap(sh, "%s -p %d >/dev/null 2>&1 &" % (path, port), settle=1.5)
    pids = daemons(sh)["dropbear"]["pids"]
    out.update({"ok": bool(pids), "path": path, "pids": pids})
    if not pids:
        out["error"] = "dropbear exited at once (missing host key or port in use)"
    return out


# -- persist dropbear across reboot (clean, native boot hook) --------------

RC_SSHD = "/etc/rc.d/rc.sshd"
DROPBEAR_ENABLE_NV = "dropbear_enable"


def persist_dropbear(sh, port: int = 22, *, host_key: str =
                     "/etc/dropbear/dropbear_rsa_host_key") -> Dict:
    """Make the unit start its OWN dropbear on every boot, no re-injection.

    Stock box2 (DEMO new_RR_B) ships the firmware boot hook
    (``/etc/rc`` ~l.308: ``[ "$(nv get dropbear_enable)" = y ] &&
    /etc/rc.d/rc.sshd &``) but NOT the ``rc.sshd`` it calls, so flipping the
    nv flag alone does nothing (docs/box2-demo-recon.md s.2). This writes that
    one missing vendor file to flash and sets the flag, so from the next boot
    the firmware's own hook launches the native ``/dropbear`` - a clean,
    persistent SSH with no injection and no upload after the one bootstrap
    shell used to call this. Reverse with ``unpersist_dropbear``.

    Needs a root shell (however obtained: the bootstrap). Rootfs is ``ro`` at
    boot but remounts ``rw`` (recon s.4); we remount, write, chmod, go ``ro``.
    Returns {"ok","rc_sshd","dropbear","nv","persisted","error"}.
    """
    out: Dict = {"ok": False, "rc_sshd": RC_SSHD, "dropbear": "",
                 "nv": "", "persisted": False, "error": ""}
    db = find_dropbear(sh)
    if not db:
        out["error"] = ("this build ships no dropbear (probed %s)"
                        % ", ".join(DROPBEAR_BINS))
        return out
    out["dropbear"] = db
    script = (
        "#!/bin/sh\n"
        "# zlts20: start the firmware's own dropbear at boot (no injection)\n"
        "%s -p %d -r %s -P /tmp/dropbear.pid &\n" % (db, int(port), host_key)
    )
    _cap(sh, "mount -o remount,rw / 2>/dev/null; mkdir -p /etc/rc.d", settle=0.8)
    _cap(sh, "cat > %s <<'ZLTS20_EOF'\n%sZLTS20_EOF" % (RC_SSHD, script),
         settle=0.8)
    _cap(sh, "chmod 0755 %s; mount -o remount,ro / 2>/dev/null" % RC_SSHD,
         settle=0.8)
    present = "YES" in _cap(sh, "test -x %s && echo YES" % RC_SSHD, settle=0.5)
    nv_set(sh, DROPBEAR_ENABLE_NV, "y")
    nv_save(sh)
    flag = nv_get(sh, DROPBEAR_ENABLE_NV)
    out["nv"] = flag
    out["persisted"] = present and flag == "y"
    out["ok"] = out["persisted"]
    if not present:
        out["error"] = "rc.sshd not written (rootfs stayed ro?)"
    elif flag != "y":
        out["error"] = "dropbear_enable not set (nv save failed?)"
    return out


def unpersist_dropbear(sh) -> Dict:
    """Undo persist_dropbear: remove rc.sshd and clear the nv flag.

    Returns the unit to stock w.r.t. the boot hook (the native /dropbear
    binary is the firmware's own and is left in place). A running dropbear is
    not killed here; reboot or kill its pid to close the port.
    """
    _cap(sh, "mount -o remount,rw / 2>/dev/null; rm -f %s; "
         "mount -o remount,ro / 2>/dev/null" % RC_SSHD, settle=0.8)
    nv_set(sh, DROPBEAR_ENABLE_NV, "n")
    nv_save(sh)
    gone = "NO" in _cap(sh, "test -e %s && echo YES || echo NO" % RC_SSHD,
                        settle=0.5)
    return {"ok": gone, "rc_sshd": RC_SSHD,
            "nv": nv_get(sh, DROPBEAR_ENABLE_NV), "removed": gone}


# -- what the unit's OWN boot hooks need but the build does not ship ------
#
# A stripped build keeps its boot scripts and removes what they call: box2's
# /etc/rc calls /etc/rc.d/rc.sshd and /sbin/start_telnetd.sh calls
# /usr/sbin/telnetd, and neither target exists. Nothing is hardcoded here about
# which paths those are: the scripts are read and the absolute executables they
# reference are tested on the unit, so a variant that boots its daemons from
# other paths reports those paths instead.

BOOT_HOOKS = ("/etc/rc", "/sbin/start_telnetd.sh")

# Directories in which a referenced path is a program (or a boot script).
_EXEC_DIRS = ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/",
              "/etc/rc.d/", "/etc/init.d/", "/lib/")


def hook_targets(text: str) -> List[str]:
    """Absolute executables a boot script calls, in order, comments ignored.

    Pure, so the discovery half is testable without a device. Quoted and
    expansion fragments (``${...}``) are skipped; only paths that live in a
    program directory are kept, so `/dev/null`, `/proc/...` and data files the
    script merely mentions are not mistaken for a missing daemon.
    """
    import re

    out: List[str] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        line = line.split(" #", 1)[0]
        for m in re.finditer(r"(/[A-Za-z0-9_./-]+)", line):
            path = m.group(1).rstrip(".")
            if path.endswith("/") or "${" in path:
                continue
            if not any(path.startswith(d) for d in _EXEC_DIRS):
                continue
            if path not in out:
                out.append(path)
    return out


def missing_targets(sh, hooks=BOOT_HOOKS) -> Dict[str, List[str]]:
    """{hook script: [paths it runs that this build does not have]}

    Empty when every target of every hook is present (a retail build), which is
    what tells the caller a stripped unit is otherwise bound to its own boot
    chain and only needs the missing vendor files put back.
    """
    out: Dict[str, List[str]] = {}
    for hook in hooks:
        text = _cap(sh, "cat %s 2>/dev/null" % hook, settle=0.8)
        if not text:
            continue
        missing = [p for p in hook_targets(text)
                   if "NO" in _cap(sh, "test -x %s && echo YES || echo NO" % p,
                                    settle=0.4)]
        if missing:
            out[hook] = missing
    return out


def install_file(sh, url: str, remote_path: str, *, sha256: str = "",
                 timeout: float = 30.0) -> Dict:
    """Fetch a file to an absolute path, verify it, and leave the fs as found.

    The rootfs is `ro` at boot and remounts `rw`, so this remounts, writes,
    `chmod 0755`, checks the hash when one is supplied, then puts it back to
    `ro`. Used to restore files a stripped build omitted, from the vendor's own
    image; nothing here invents content.
    """
    out: Dict = {"ok": False, "path": remote_path, "sha256": "", "error": ""}
    _cap(sh, "mount -o remount,rw / 2>/dev/null; true", settle=0.8)
    try:
        got = _cap(sh, "/bin/busybox wget -O %s '%s' 2>&1 || wget -O %s '%s' 2>&1"
                   % (remote_path, url, remote_path, url),
                   settle=min(timeout, 6.0))
        _cap(sh, "chmod 0755 %s" % remote_path, settle=0.4)
        digest = _cap(sh, "/bin/busybox sha256sum %s 2>/dev/null || sha256sum %s"
                      % (remote_path, remote_path), settle=0.8)
        out["sha256"] = (digest.split()[0] if digest.split() else "")
        if not out["sha256"]:
            out["error"] = (got or "file not written").strip()[-200:]
            return out
        if sha256 and out["sha256"].lower() != sha256.lower():
            out["error"] = ("hash mismatch: got %s want %s"
                            % (out["sha256"][:16], sha256[:16]))
            return out
        out["ok"] = True
        return out
    finally:
        _cap(sh, "mount -o remount,ro / 2>/dev/null; true", settle=0.8)


# -- file pull (bundled-busybox httpd) -------------------------------------

def clear_login_lockout(sh, *, device_host: str = "", source_ip: str = "",
                        save: bool = True) -> Dict:
    """Zero the web-login lockout counter so logins work before the timer ends.

    There is no goform for this (the firmware only counts ``login_lock_time``
    down), but the counter is a plain nv key, so a root shell is the reset path.
    Verified live on box1: ``psw_fail_num_str`` 5 -> 0 and the web API reported
    0 immediately afterwards, with no reboot and no restart of the web server.
    """
    import re as _re

    def num(v) -> int:
        m = _re.findall(r"\d+", (v or "").replace("\r", ""))
        return int(m[-1]) if m else -1

    before = num(nv_get(sh, "psw_fail_num_str"))
    nv_set(sh, "psw_fail_num_str", "0")
    # box2 (new_RR_B) also exposes login_lock_time as its own key; box1 derives
    # it from the fail count. Zeroing both clears the wait on either family.
    nv_set(sh, "login_lock_time", "0")
    steps = ["psw_fail_num_str=0", "login_lock_time=0"]
    saved = ""
    if save:
        saved = nv_save(sh)
        steps.append("nv save")
    after = num(nv_get(sh, "psw_fail_num_str"))
    res: Dict = {"ok": after == 0, "before": before, "after": after,
                 "saved": (("error" not in saved.lower()) if save else False),
                 "steps": steps}
    if device_host:
        try:
            from .client import ZltClient
            st = ZltClient(device_host, timeout=6.0,
                           source_ip=source_ip or None).lockout_state()
            res["http"] = st
            res["ok"] = bool(res["ok"] and not st.get("locked"))
        except Exception as e:  # noqa: BLE001
            res["http"] = {"error": str(e)}
    return res


def pull_file(sh, our_ip_unused: str, remote_path: str, local_path: str, *,
              busybox: str = BUNDLED_BUSYBOX, port: int = 8081,
              device_host: str = "192.168.1.1", timeout: float = 20.0) -> Dict:
    """Pull a file off the device by serving it over the bundled busybox httpd.

    The device busybox lacks base64/nc, and raw telnet streaming truncates big
    binaries, so instead we start the FULL bundled busybox's httpd in the file's
    directory on the device and fetch it from the PC over HTTP. httpd is killed
    afterwards. `our_ip_unused` is kept for signature stability (the PC reaches
    the device, not the other way, so our IP isn't needed here).
    """
    import posixpath
    d = posixpath.dirname(remote_path) or "/"
    base = posixpath.basename(remote_path)
    # Start httpd rooted at the file's directory, capturing ONLY its pid - a
    # plain `pidof busybox` would also match the bundled busybox telnetd that is
    # serving this very shell, so never kill by name here.
    pid = _cap(sh, "%s httpd -p %d -h %s & echo HTTPD_PID=$!"
               % (busybox, port, d), settle=1.0)
    httpd_pid = ""
    for ln in pid.splitlines():
        if ln.startswith("HTTPD_PID="):
            httpd_pid = ln.split("=", 1)[1].strip()
    try:
        url = "http://%s:%d/%s" % (device_host, port, base)
        with urllib.request.urlopen(url, timeout=timeout) as r:
            data = r.read()
        with open(local_path, "wb") as f:
            f.write(data)
        ok = True
        err = ""
    except Exception as e:  # noqa: BLE001
        ok, err, data = False, str(e), b""
    finally:
        if httpd_pid:
            _cap(sh, "kill %s 2>/dev/null; true" % httpd_pid, settle=0.8)
    return {"ok": ok, "bytes": len(data), "local": local_path,
            "remote": remote_path, "error": err}


def push_file(sh, serve_url: str, remote_path: str, *, timeout: float = 25.0) -> Dict:
    """Push a file onto the device at an ARBITRARY path (what TR-069 cannot do).

    The app already serves the file at ``serve_url`` (e.g.
    ``http://<pc-lan-ip>:8720/files/<name>``); the device's busybox ``wget``
    fetches it straight to ``remote_path``. No base64/nc needed.
    """
    out = _cap(sh, "wget -O '%s' '%s' 2>&1; echo RC=$?" % (remote_path, serve_url),
               settle=min(timeout, 4.0))
    ok = "RC=0" in out
    size = ""
    if ok:
        size = _cap(sh, "ls -l '%s' 2>/dev/null" % remote_path, settle=0.6).strip()
    return {"ok": ok, "remote": remote_path, "listing": size, "out": out.strip()[-300:]}


def list_dir(sh, path: str = "/") -> Dict:
    """List a device directory (ls -la). Returns raw lines for the file browser."""
    import posixpath
    path = path or "/"
    raw = _cap(sh, "ls -la '%s' 2>&1" % path, settle=0.8)
    entries = []
    for ln in raw.splitlines():
        ln = ln.rstrip()
        if not ln or ln.startswith("total ") or ln.endswith(": No such file or directory"):
            continue
        parts = ln.split(None, 8)
        if len(parts) >= 9:
            name = parts[8]
            is_dir = ln[:1] == "d"
            entries.append({"name": name, "dir": is_dir, "mode": parts[0],
                            "size": parts[4], "full": posixpath.normpath(
                                posixpath.join(path, name)) if name not in (".", "..") else ""})
    return {"ok": bool(entries) or "No such" not in raw, "path": path,
            "entries": entries, "raw": raw[:400] if not entries else ""}
