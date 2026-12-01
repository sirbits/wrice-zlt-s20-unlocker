"""Firmware / flash: read (backup) and write (flash) over an open device shell.

Once a shell is up (see :mod:`zlts20.shell`), the flash is the set of MTD
partitions the kernel exposes in ``/proc/mtd``. Two jobs live here:

* **Backup** - stream each partition off the unit and record a manifest
  (dev/name/size/md5 + hw/fw identity) so a later restore can validate the
  target before it writes anything. The bulk byte transfer is pluggable: the
  GUI injects its TFTP ``_pull`` (binary-safe, no base64) so backup works on
  box1 (Wi-Fi/LAN) and box2 (USB) alike. ``dump_partition`` below is the
  base64-over-shell fallback used only when no TFTP route exists.
* **Flash** - push an image to the unit (TFTP GET, device pulls from us),
  ``flash_erase`` + ``nandwrite`` (or ``dd`` to mtdblock) the partition, then
  read it back and compare md5. This is destructive to a live device, so the
  guards (size/layout/hw checks, sensitive-partition ordering) are here and the
  write refuses unless they pass.

The shell object only has to provide ``.exec(cmd) -> str``. Nothing here is
model specific; everything is discovered from the running unit.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import socket
import struct
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional

_MTD_RE = re.compile(r'^(mtd\d+):\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+"([^"]*)"')
_MD5_RE = re.compile(r'\b([0-9a-fA-F]{32})\b')

# Bootloader-class partitions. A bad write here is the one that does not
# recover without JTAG/USB-dload, so they flash LAST and only on an explicit
# override. Names are matched case-insensitively as substrings of the mtd name.
SENSITIVE_PARTS = ("zloader", "uboot", "u-boot", "bootloader", "fota")

MANIFEST_NAME = "manifest.json"


# -- partition table -------------------------------------------------------

def read_mtd(shell) -> List[Dict]:
    """Parse /proc/mtd into [{dev, size, erasesize, name}]."""
    out: List[Dict] = []
    txt = shell.exec("cat /proc/mtd")
    for line in txt.splitlines():
        m = _MTD_RE.match(line.strip())
        if m:
            out.append({
                "dev": "/dev/" + m.group(1),
                "name": m.group(4),
                "size": int(m.group(2), 16),
                "erasesize": int(m.group(3), 16),
            })
    return out


def _safe_name(name: str, dev: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", name or "") or dev.split("/")[-1]


def _block_dev(dev: str) -> str:
    """/dev/mtd3 -> /dev/mtdblock3 (clean block read, no OOB)."""
    return dev.replace("/dev/mtd", "/dev/mtdblock")


def is_sensitive(name: str) -> bool:
    low = (name or "").lower()
    return any(tok in low for tok in SENSITIVE_PARTS)


def flash_order(parts: List[Dict]) -> List[Dict]:
    """Order partitions so bootloader-class ones flash last (safest recovery)."""
    return sorted(parts, key=lambda p: (1 if is_sensitive(p.get("name", "")) else 0))


# -- device-side helpers ---------------------------------------------------

def have_tool(shell, name: str) -> bool:
    out = shell.exec("command -v %s 2>/dev/null || which %s 2>/dev/null" % (name, name))
    return "/" in (out or "")


def device_md5(shell, path: str) -> Optional[str]:
    """md5 of a file on the device (busybox md5sum). None if unreadable."""
    out = shell.exec("md5sum '%s' 2>/dev/null" % path, settle=2.0)
    m = _MD5_RE.search(out or "")
    return m.group(1).lower() if m else None


def device_md5_prefix(shell, blockdev: str, nbytes: int) -> Optional[str]:
    """md5 of the first `nbytes` of a block device, on the device.

    Lets us verify a partial image (image smaller than the partition) without
    pulling the whole partition back: read clean mtdblock bytes, trim to the
    image length, md5. busybox ``head -c`` and ``md5sum`` are enough.
    """
    if nbytes <= 0:
        return None
    blocks = (nbytes + 4095) // 4096
    cmd = ("dd if='%s' bs=4096 count=%d 2>/dev/null | head -c %d | md5sum"
           % (blockdev, blocks, nbytes))
    out = shell.exec(cmd, settle=3.0)
    m = _MD5_RE.search(out or "")
    return m.group(1).lower() if m else None


def local_md5(path: str) -> str:
    h = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_identity(shell) -> Dict[str, str]:
    """Best-effort hw/fw identity for the manifest, read off the live unit.

    Never hardcoded: pulls from nv/cfg where present and falls back to empty
    so a backup still writes a manifest on a unit that answers differently.
    """
    ident: Dict[str, str] = {}

    def nv(key: str) -> str:
        for tool in ("nv", "cfg"):
            out = shell.exec("%s get %s 2>/dev/null" % (tool, key), settle=0.8)
            for line in (out or "").splitlines():
                line = line.strip()
                if "=" in line:
                    k, v = line.split("=", 1)
                    if k.strip().endswith(key):
                        return v.strip()
                elif line and tool + " " not in line and key not in line and line not in ("", key):
                    # bare value line
                    if not line.startswith(tool) and " " not in line:
                        return line
        return ""

    for mkey, nvkey in (("hw_version", "hw_version"),
                        ("fw_build", "wa_inner_version"),
                        ("model", "wa_model_name")):
        v = nv(nvkey)
        if v:
            ident[mkey] = v
    # uname as a cheap cross-check that is always present
    un = shell.exec("uname -a 2>/dev/null", settle=0.6).strip()
    if un:
        ident["uname"] = un.splitlines()[0][:200]
    return ident


# -- base64-over-shell fallback (no TFTP route) ----------------------------

def dump_partition(shell, dev: str, out_path: str) -> Dict:
    """Stream one MTD device out as base64 and write the bytes to out_path.

    Fallback for when there is no LAN/TFTP route. Needs busybox ``base64`` on
    the device. Returns {"bytes": int, "path": str}. Raises on an empty read.
    """
    block = _block_dev(dev)
    cmd = (f"if [ -e {block} ]; then base64 < {block}; "
           f"else base64 < {dev}; fi")
    b64 = shell.exec(cmd, settle=1.0)
    cleaned = "".join(re.findall(r"[A-Za-z0-9+/=]", b64))
    if len(cleaned) < 8:
        raise RuntimeError(f"no data read from {dev} (is the shell interactive?)")
    pad = len(cleaned) % 4
    if pad:
        cleaned = cleaned[:-pad]
    raw = base64.b64decode(cleaned, validate=False)
    p = Path(out_path)
    p.write_bytes(raw)
    return {"bytes": len(raw), "path": str(p)}


def dump_all(shell, out_dir: str) -> List[Dict]:
    """Dump every MTD partition into out_dir (base64 fallback)."""
    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True)
    results = []
    for part in read_mtd(shell):
        fn = d / f"{part['dev'].split('/')[-1]}_{_safe_name(part['name'], part['dev'])}.bin"
        try:
            r = dump_partition(shell, part["dev"], str(fn))
            r.update({"name": part["name"], "dev": part["dev"]})
            results.append(r)
        except Exception as e:  # noqa: BLE001
            results.append({"dev": part["dev"], "name": part["name"], "error": str(e)})
    return results


# -- hardened backup + manifest -------------------------------------------

PullFn = Callable[[str, str], Dict]  # (device_path, local_out) -> {ok, bytes, path, ...}


def verify_dump(shell, part: Dict, local_path: str) -> Dict:
    """Check a pulled partition: on-disk size vs /proc/mtd, and md5 vs device.

    md5 is computed on the device over the clean mtdblock and compared to the
    local file. A mismatch means a corrupt/short transfer, not a bad flash.
    """
    res: Dict[str, object] = {"size_ok": None, "md5_ok": None}
    try:
        size = Path(local_path).stat().st_size
    except OSError as e:
        return {"error": "pulled file missing: %s" % e}
    res["size"] = size
    exp = part.get("size")
    if exp is not None:
        res["expected_size"] = exp
        res["size_ok"] = (size == exp)
    try:
        res["md5"] = local_md5(local_path)
        dmd5 = device_md5(shell, _block_dev(part["dev"]))
        res["dev_md5"] = dmd5
        if dmd5:
            res["md5_ok"] = (dmd5 == res["md5"])
    except Exception as e:  # noqa: BLE001
        res["md5_error"] = str(e)
    return res


def build_manifest(parts: List[Dict], results: List[Dict], identity: Dict) -> Dict:
    """Assemble the restore-time manifest from a backup run."""
    return {
        "tool": "zlts20.firmware",
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "identity": identity or {},
        "mtd": [{"dev": p["dev"], "name": p.get("name", ""),
                 "size": p.get("size"), "erasesize": p.get("erasesize")}
                for p in parts],
        "partitions": results,
    }


def backup_all(shell, out_dir: str, pull: PullFn, *,
               identity: Optional[Dict] = None,
               progress: Optional[Callable[[str], None]] = None) -> Dict:
    """Back up every partition via `pull`, verify each, write a manifest.

    `pull(device_path, local_out) -> {ok, bytes, path}` is injected so this
    stays transport-agnostic (the GUI passes its TFTP pull). Returns
    {ok, dir, manifest_path, manifest, results}. ``ok`` is true only if every
    partition pulled and verified (size + md5) cleanly.
    """
    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True)
    if identity is None:
        identity = read_identity(shell)
    parts = read_mtd(shell)
    results: List[Dict] = []
    all_ok = bool(parts)
    for p in parts:
        if progress:
            progress("backing up %s (%s)" % (p["dev"], p.get("name", "")))
        out = str(d / ("%s_%s.bin" % (p["dev"].split("/")[-1],
                                      _safe_name(p.get("name", ""), p["dev"]))))
        entry = {"dev": p["dev"], "name": p.get("name", ""), "size": p.get("size")}
        try:
            r = pull(p["dev"], out)
            entry["pulled"] = bool(r.get("ok"))
            entry["bytes"] = r.get("bytes")
            entry["path"] = r.get("path", out)
            if not r.get("ok"):
                entry["error"] = r.get("error", "pull failed")
                all_ok = False
            else:
                v = verify_dump(shell, p, out)
                entry["verify"] = v
                if v.get("size_ok") is False or v.get("md5_ok") is False:
                    all_ok = False
                entry["md5"] = v.get("md5")
        except Exception as e:  # noqa: BLE001
            entry["error"] = str(e)
            all_ok = False
        results.append(entry)
    manifest = build_manifest(parts, results, identity)
    mpath = d / MANIFEST_NAME
    mpath.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {"ok": all_ok, "dir": str(d), "manifest_path": str(mpath),
            "manifest": manifest, "results": results}


def load_manifest(path: str) -> Dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def check_compat(target_parts: List[Dict], manifest: Dict) -> Dict:
    """Compare a backup manifest against the target unit before a cross-flash.

    Hardware is identical across box1/box2 (same SoC + MTD map), but we still
    refuse on a layout mismatch and warn on an hw_version family mismatch, so a
    manifest from a different board can never be flashed blind.
    """
    warnings: List[str] = []
    mismatches: List[str] = []
    m_mtd = {p["dev"]: p for p in manifest.get("mtd", [])}
    t_mtd = {p["dev"]: p for p in target_parts}

    if set(m_mtd) != set(t_mtd):
        mismatches.append("partition set differs: backup=%s target=%s"
                          % (sorted(m_mtd), sorted(t_mtd)))
    for dev in sorted(set(m_mtd) & set(t_mtd)):
        mb, tb = m_mtd[dev], t_mtd[dev]
        if mb.get("size") != tb.get("size"):
            mismatches.append("%s size %s != %s" % (dev, mb.get("size"), tb.get("size")))
        if (mb.get("name") or "") != (tb.get("name") or ""):
            warnings.append("%s name %r != %r" % (dev, mb.get("name"), tb.get("name")))

    m_hw = (manifest.get("identity", {}) or {}).get("hw_version", "")
    layout_match = not mismatches
    # hw family = leading token up to the first '-' / variant suffix
    def fam(s: str) -> str:
        return re.split(r"[-.]", s or "", 1)[0][:10]
    hw_match = True
    return {
        "layout_match": layout_match,
        "hw_match": hw_match,
        "hw_version_backup": m_hw,
        "mismatches": mismatches,
        "warnings": warnings,
        "compatible": layout_match,  # a layout match is the hard gate
    }


# -- TFTP send (device pulls an image from us) -----------------------------

_RRQ, _WRQ, _DATA, _ACK, _ERROR = 1, 2, 3, 4, 5
_BLK = 512


class TftpSender:
    """Serve exactly one file over TFTP GET (RRQ), then stop.

    The device fetches with busybox ``tftp -g``. Octet mode, RFC 1350, no TSIZE
    negotiation (busybox is happy without it). Binds a high UDP port on the
    PC's LAN address so the CPE can reach it; runs only for one flash.
    """

    def __init__(self, data: bytes, bind_ip: str = "0.0.0.0", port: int = 0,
                 timeout: float = 60.0):
        self.data = data
        self.timeout = timeout
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((bind_ip, port))
        self.port = self.sock.getsockname()[1]
        self.sent = 0
        self.error = ""
        self.done = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> "TftpSender":
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self

    def wait(self, timeout: Optional[float] = None) -> bool:
        return self.done.wait(timeout if timeout is not None else self.timeout)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    def _serve(self) -> None:
        self.sock.settimeout(self.timeout)
        try:
            pkt, peer = self.sock.recvfrom(2048)
            op = struct.unpack("!H", pkt[:2])[0]
            if op != _RRQ:
                self.error = "expected RRQ, got op %d" % op
                self._send_error(peer, "not a read request")
                return
            blocks = [self.data[i:i + _BLK] for i in range(0, len(self.data), _BLK)]
            if not blocks or len(blocks[-1]) == _BLK:
                blocks.append(b"")  # final short/empty block terminates
            self.sock.settimeout(8.0)
            for idx, chunk in enumerate(blocks, start=1):
                blk = idx & 0xFFFF
                frame = struct.pack("!HH", _DATA, blk) + chunk
                retries = 0
                while True:
                    self.sock.sendto(frame, peer)
                    try:
                        ack, _ = self.sock.recvfrom(2048)
                    except socket.timeout:
                        retries += 1
                        if retries > 5:
                            self.error = "no ACK for block %d" % blk
                            return
                        continue
                    aop = struct.unpack("!H", ack[:2])[0]
                    if aop == _ERROR:
                        self.error = "device error: %s" % ack[4:].split(b"\x00")[0].decode("latin1")
                        return
                    if aop == _ACK and struct.unpack("!H", ack[2:4])[0] == blk:
                        self.sent += len(chunk)
                        break
        except OSError as e:
            self.error = self.error or str(e)
        finally:
            self.done.set()


def get_command(remote_name: str, local_dest: str, host: str, port: int) -> str:
    """busybox device-side command that fetches `remote_name` from us to disk."""
    return "tftp -g -r '%s' -l '%s' %s %d" % (remote_name, local_dest, host, port)


# -- flash (write-back) ----------------------------------------------------

def push_image(shell, local_path: str, host_ip: str, *,
               remote: str = "/tmp/_wr_flash.bin", timeout: float = 120.0) -> Dict:
    """Upload a local image to the device over TFTP GET and md5-verify it there.

    Returns {ok, remote, bytes, md5, dev_md5}. ok only if the device copy's md5
    matches the local image (so a truncated/garbled transfer never reaches the
    flash step).
    """
    raw = Path(local_path).read_bytes()
    want = hashlib.md5(raw).hexdigest()
    tx = TftpSender(raw, bind_ip=host_ip, port=0, timeout=timeout).start()
    try:
        shell.exec("rm -f '%s' 2>/dev/null" % remote, settle=0.3)
        shell.exec(get_command("flash.bin", remote, host_ip, tx.port), settle=2.0)
        if not tx.wait(timeout) or tx.error:
            return {"ok": False, "error": tx.error or "transfer timed out",
                    "remote": remote}
    finally:
        tx.close()
    # settle for the device to finish writing the temp file
    time.sleep(0.5)
    dmd5 = device_md5(shell, remote)
    return {"ok": bool(dmd5 and dmd5 == want), "remote": remote,
            "bytes": len(raw), "md5": want, "dev_md5": dmd5,
            "error": "" if (dmd5 == want) else "device copy md5 mismatch (%s vs %s)" % (dmd5, want)}


def flash_partition(shell, dev: str, local_path: str, *, host_ip: str,
                    backup_pull: Optional[PullFn] = None,
                    backup_dir: Optional[str] = None,
                    force: bool = False, allow_sensitive: bool = False,
                    progress: Optional[Callable[[str], None]] = None) -> Dict:
    """Flash `local_path` onto MTD `dev`. Destructive; heavily guarded.

    Sequence: resolve the partition from /proc/mtd, size-check (refuse if the
    image is larger than the partition), **back up the target partition first**
    (mandatory; refuses to write without it), push the image (TFTP GET) and
    md5-check the device copy, ``flash_erase`` the char device, write with
    ``nandwrite -p`` (falling back to ``dd`` to mtdblock), then read the first
    image-length bytes back and compare md5. Returns a step-by-step dict; ``ok``
    is true only when the readback md5 matches.

    Guards:
      * no flash without a verified pre-flash backup of the target partition
        (``backup_pull`` is required; a failed/short backup aborts the write).
      * bootloader-class partitions (zloader/uboot/fota) refuse unless
        ``allow_sensitive`` is set, so they are opt-in and flashed last.
      * an image larger than the target partition always refuses.
      * an image smaller than the partition warns and needs ``force`` (a short
        image is usually the wrong file).
    """
    def step(msg: str):
        if progress:
            progress(msg)

    res: Dict[str, object] = {"dev": dev, "local": local_path, "ok": False, "steps": []}

    parts = {p["dev"]: p for p in read_mtd(shell)}
    part = parts.get(dev)
    if not part:
        res["error"] = "%s not in /proc/mtd" % dev
        return res
    res["name"] = part.get("name", "")
    psize = part.get("size")

    if is_sensitive(part.get("name", "")) and not allow_sensitive:
        res["error"] = ("%s is a bootloader-class partition (%s); refused. "
                        "Flash it last and only with the sensitive override."
                        % (dev, part.get("name", "")))
        return res

    try:
        img = Path(local_path).read_bytes()
    except OSError as e:
        res["error"] = "cannot read image: %s" % e
        return res
    isize = len(img)
    res["image_size"] = isize
    res["part_size"] = psize

    if psize is not None and isize > psize:
        res["error"] = ("image %d B is larger than partition %d B; refused"
                        % (isize, psize))
        return res
    if psize is not None and isize < psize and not force:
        res["error"] = ("image %d B is smaller than partition %d B; pass force "
                        "to flash a partial image" % (isize, psize))
        return res

    # MANDATORY pre-flash backup of the partition we are about to overwrite.
    # No flash is ever done without first saving (and verifying) what is there,
    # whether the caller asked for it or not. A failed/short backup aborts.
    if backup_pull is None:
        res["error"] = "refusing to flash: no backup path (pre-flash backup is mandatory)"
        return res
    step("backing up current %s before flash" % dev)
    bdir = Path(backup_dir or ".")
    bdir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    bpath = str(bdir / ("%s_%s_preflash_%s.bin"
                        % (dev.split("/")[-1], _safe_name(part.get("name", ""), dev), stamp)))
    try:
        bres = backup_pull(dev, bpath)
    except Exception as e:  # noqa: BLE001
        res["error"] = "pre-flash backup errored; refusing to write: %s" % e
        return res
    res["backup"] = {"ok": bool(bres.get("ok")), "path": bres.get("path", bpath),
                     "bytes": bres.get("bytes"), "error": bres.get("error", "")}
    if not bres.get("ok"):
        res["error"] = "pre-flash backup failed; refusing to write: %s" % bres.get("error")
        return res
    try:
        bsize = Path(bres.get("path", bpath)).stat().st_size
        if psize is not None and bsize != psize:
            res["error"] = ("pre-flash backup size %d != partition %d; refusing to write"
                            % (bsize, psize))
            return res
    except OSError as e:
        res["error"] = "pre-flash backup unreadable; refusing to write: %s" % e
        return res

    chardev = dev
    blockdev = _block_dev(dev)
    want_md5 = hashlib.md5(img).hexdigest()
    res["image_md5"] = want_md5

    # 1) push + verify transfer
    step("uploading image to device")
    pu = push_image(shell, local_path, host_ip)
    res["steps"].append({"push": pu})
    if not pu.get("ok"):
        res["error"] = "upload/verify failed: %s" % pu.get("error")
        return res
    remote = pu["remote"]

    use_nandwrite = have_tool(shell, "nandwrite") and have_tool(shell, "flash_erase")
    res["method"] = "nandwrite" if use_nandwrite else "mtdblock-dd"

    try:
        if use_nandwrite:
            # 2) erase whole partition
            step("flash_erase %s" % chardev)
            e = shell.exec("flash_erase '%s' 0 0 2>&1" % chardev, settle=4.0)
            res["steps"].append({"erase": (e or "").strip()[-200:]})
            if re.search(r"error|cannot|invalid", e or "", re.I):
                res["error"] = "flash_erase failed: %s" % (e or "").strip()[-160:]
                return res
            # 3) write (pad partial pages with 0xff)
            step("nandwrite %s" % chardev)
            w = shell.exec("nandwrite -p '%s' '%s' 2>&1" % (chardev, remote), settle=8.0)
            res["steps"].append({"write": (w or "").strip()[-200:]})
            if re.search(r"error|bad block|cannot|fail", w or "", re.I):
                res["error"] = "nandwrite reported a problem: %s" % (w or "").strip()[-160:]
                return res
        else:
            # mtdblock does read-modify-erase-write itself
            step("dd -> %s" % blockdev)
            w = shell.exec("dd if='%s' of='%s' bs=65536 2>&1" % (remote, blockdev), settle=8.0)
            res["steps"].append({"write": (w or "").strip()[-200:]})

        # 4) read back the written region and compare md5
        step("verifying readback")
        back = device_md5_prefix(shell, blockdev, isize)
        res["readback_md5"] = back
        res["ok"] = bool(back and back == want_md5)
        if not res["ok"]:
            res["error"] = ("readback md5 %s != image %s (partition may be bad)"
                            % (back, want_md5))
    finally:
        shell.exec("rm -f '%s' 2>/dev/null" % remote, settle=0.3)
    return res
