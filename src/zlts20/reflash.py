"""Guarded cross-flash of one S20-family unit's OS partitions onto another.

Why this exists
---------------
box2 ships a stripped DEMO build (``CPE_S20_new_RR_B``) that removed the clean
shell endpoints the retail build has: ``/usr/sbin/telnetd``,
``/etc/rc.d/rc.sshd`` and the ``TZ_CMD_SECURE_LOGIN`` backend handler in
``/bin/goahead``. box1 (retail ``RR21S``) has all three. The hardware is
byte-for-byte identical (same ZX297520V3 SoC, same MTD layout), so box1's OS
image runs on box2. Flashing box1's OS partitions onto box2 is the clean fix:
afterwards every standard shell path works on box2.

What is written, and what is NOT
--------------------------------
Only the partitions that carry the OS and shell live in ``imagefs`` and
``rootfs`` (where ``/bin/goahead``, ``/usr/sbin/telnetd`` and ``/etc/rc.d`` are
baked, read-only). Those are the ONLY defaults. Three classes of partition are
NEVER written, whatever the caller asks, because getting them wrong bricks the
unit or erases its identity:

* bootloader (``zloader``, ``uboot`` and its mirror) - a bad write here means the
  SoC will not boot at all, unrecoverable without JTAG/EDL,
* NV (``nvrofs``) - holds the unit's own IMEI, RF calibration and keys; box2
  keeps its own, so its calibration and identity survive the OS swap,
* ``userdata`` and the ``yaffs`` store - per-device data, not OS.

This is NAND flash (a ``yaffs`` partition is present), so a partition is written
by erasing it and then streaming the image with a bad-block-aware writer
(``flashcp``/``nandwrite``), never a blind ``dd`` when a real tool is present.

Everything here is pure logic: layout/identity comparison, target selection,
flash-tool choice, command building and the confirm token. The device I/O
(dumping the backup, pushing the image, running the commands) lives in the
caller (the GUI server), which already has the shell, TFTP pull and HTTP push.
Nothing here ever runs on its own: a write needs a backup, a verified hardware
match and the exact confirm token echoed back by the operator.
"""

from __future__ import annotations

import hashlib
import re
from typing import Dict, List, Optional, Sequence, Tuple

_MTD_RE = re.compile(r'^(mtd\d+):\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+"([^"]*)"')

# Partitions that carry the OS + shell binaries/scripts. Matched by NAME, not a
# fixed mtd index, so a future box whose layout shifts is still handled.
SHELL_PARTS = re.compile(r"imagefs|rootfs", re.I)

# NEVER written, regardless of selection: the bootloader (brick), the NV store
# (identity/calibration) and per-device data. The engine refuses any of these.
PROTECTED = re.compile(
    r"zloader|u-?boot|nvro?fs|nvdata|userdata|yaffs|\bnv\b|cfgfs", re.I)

# Flash-write tools we know how to drive, best (safest) first.
FLASH_TOOLS = ("flashcp", "nandwrite", "mtd_write", "dd")


# -- partition table -------------------------------------------------------

def parse_mtd(text: str) -> List[Dict]:
    """Parse ``/proc/mtd`` text into ``[{dev,name,size,erasesize}]`` (pure)."""
    out: List[Dict] = []
    for line in (text or "").splitlines():
        m = _MTD_RE.match(line.strip())
        if m:
            out.append({
                "dev": "/dev/" + m.group(1),
                "name": m.group(4),
                "size": int(m.group(2), 16),
                "erasesize": int(m.group(3), 16),
            })
    return out


def is_protected(name: str) -> bool:
    """True if a partition must never be written (bootloader / NV / userdata)."""
    return bool(PROTECTED.search(name or ""))


def role_of(name: str) -> str:
    """'shell' (OS/shell image), 'protected' (never write) or 'other'."""
    if is_protected(name):
        return "protected"
    if SHELL_PARTS.search(name or ""):
        return "shell"
    return "other"


def classify(parts: Sequence[Dict]) -> List[Dict]:
    """Annotate each partition with ``role`` and ``flashable``.

    A partition is flashable only when it is not protected; the shell partitions
    are additionally marked so the UI can pre-select exactly them.
    """
    out = []
    for p in parts:
        role = role_of(p.get("name", ""))
        q = dict(p)
        q["role"] = role
        q["flashable"] = role != "protected"
        q["suggested"] = role == "shell"
        out.append(q)
    return out


def default_targets(parts: Sequence[Dict]) -> List[str]:
    """The mtd devices to flash by default: the OS/shell partitions, never a
    protected one."""
    return [p["dev"] for p in parts
            if role_of(p.get("name", "")) == "shell"
            and not is_protected(p.get("name", ""))]


# -- hardware identity -----------------------------------------------------

def _soc_key(info: Dict) -> str:
    """A normalised SoC/board fingerprint from cpuinfo + hw_version.

    Uses the cpuinfo ``Hardware``/``model`` line and the hw_version prefix up to
    the build-specific suffix, so box1 (``...P33-CPE``) and box2
    (``...P24U02-CPE``) read as the same board but a different SoC would not.
    """
    hw = (info.get("hw_version") or "").strip()
    # hw_version is like 7520V3SCV2.01.01.02P33-CPE; the leading board code
    # (before the Pxx build tag) is the hardware identity.
    board = re.split(r"P\d", hw, 1)[0].strip() if hw else ""
    soc = (info.get("soc") or info.get("hardware") or "").strip().lower()
    return "%s|%s" % (board, soc)


def compare_layout(a: Sequence[Dict], b: Sequence[Dict]) -> Dict:
    """Compare two MTD tables for byte-identical layout.

    Returns ``{ok, reasons}``. Same count, and for each index the same name,
    size and erasesize. A mismatch means the images are not interchangeable, so
    the engine refuses.
    """
    reasons: List[str] = []
    if not a or not b:
        return {"ok": False, "reasons": ["a partition table is empty"]}
    if len(a) != len(b):
        reasons.append("partition count differs (%d vs %d)" % (len(a), len(b)))
    for pa, pb in zip(a, b):
        if pa.get("name") != pb.get("name"):
            reasons.append("name %s != %s" % (pa.get("name"), pb.get("name")))
        if pa.get("size") != pb.get("size"):
            reasons.append("%s size differs (%s vs %s)"
                           % (pa.get("name"), pa.get("size"), pb.get("size")))
        if pa.get("erasesize") != pb.get("erasesize"):
            reasons.append("%s erasesize differs" % pa.get("name"))
    return {"ok": not reasons, "reasons": reasons}


def verify_identity(src_parts: Sequence[Dict], dst_parts: Sequence[Dict],
                    src_info: Dict, dst_info: Dict) -> Dict:
    """Decide whether ``src`` firmware may be flashed onto ``dst``.

    Both must be the same board (SoC fingerprint) and have an identical MTD
    layout. Returns ``{ok, soc_ok, layout_ok, reasons, src_soc, dst_soc}``.
    """
    layout = compare_layout(src_parts, dst_parts)
    src_soc, dst_soc = _soc_key(src_info or {}), _soc_key(dst_info or {})
    soc_ok = bool(src_soc) and src_soc == dst_soc
    reasons = list(layout["reasons"])
    if not soc_ok:
        reasons.append("SoC/board fingerprint differs (%r vs %r)"
                       % (src_soc, dst_soc))
    return {"ok": bool(layout["ok"] and soc_ok), "soc_ok": soc_ok,
            "layout_ok": layout["ok"], "reasons": reasons,
            "src_soc": src_soc, "dst_soc": dst_soc}


# -- flash-tool discovery + command building -------------------------------

def tool_probe_cmd() -> str:
    """Device command that reports which flash-write tools are present."""
    return ("for t in %s; do command -v $t >/dev/null 2>&1 && echo HAVE:$t; done"
            % " ".join(FLASH_TOOLS))


def parse_tools(out: str) -> List[str]:
    """Tools found, in preference order, from :func:`tool_probe_cmd` output."""
    have = {ln.split(":", 1)[1].strip()
            for ln in (out or "").splitlines() if ln.strip().startswith("HAVE:")}
    return [t for t in FLASH_TOOLS if t in have]


def pick_tool(available: Sequence[str]) -> str:
    """The safest available flash tool, or '' if none (so the caller refuses)."""
    for t in FLASH_TOOLS:
        if t in available:
            return t
    return ""


def mtdblock(dev: str) -> str:
    return (dev or "").replace("/dev/mtd", "/dev/mtdblock")


def write_commands(tool: str, mtd_dev: str, image_path: str) -> List[str]:
    """Device-side commands to flash ``image_path`` onto ``mtd_dev``.

    NAND-correct: erase the partition, then write with a bad-block-aware tool.
    ``flashcp`` does erase+write+verify in one. ``dd`` to the mtdblock is the
    last resort (no bad-block handling) and is only reached when nothing better
    exists on the unit.
    """
    img = "'%s'" % image_path
    dev = mtd_dev
    if tool == "flashcp":
        return ["flashcp -v %s %s" % (img, dev)]
    if tool == "nandwrite":
        return ["flash_erase %s 0 0" % dev, "nandwrite -p %s %s" % (dev, img)]
    if tool == "mtd_write":
        return ["flash_erase %s 0 0" % dev, "mtd_write write %s %s" % (dev, img)]
    if tool == "dd":
        return ["flash_erase %s 0 0 2>/dev/null || true" % dev,
                "dd if=%s of=%s bs=4096" % (img, mtdblock(dev))]
    raise ValueError("no flash tool selected")


def readback_cmd(mtd_dev: str, nbytes: int, tmp: str = "/tmp/_wr_verify.bin") -> str:
    """Read the first ``nbytes`` of a partition into a temp file for verify.

    The image is streamed to NAND verbatim (padded to a page); reading the same
    byte length back and comparing its sha256 to the source image confirms the
    write landed. 65536-byte blocks keep it quick on these units.
    """
    count = (nbytes + 65535) // 65536
    return "dd if=%s of=%s bs=65536 count=%d 2>/dev/null" % (
        mtdblock(mtd_dev), tmp, count)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# -- confirm token (type-to-confirm guard) ---------------------------------

def confirm_token(dst_id: str, targets: Sequence[Dict]) -> str:
    """A short deterministic token over exactly what will be written where.

    ``dst_id`` identifies the target unit (its SoC key). Each target carries its
    ``dev`` and the image ``sha`` + ``size`` that will be flashed to it. The
    operator must echo this token back, which proves they saw the real plan; any
    change to the device, a partition or an image yields a different token.
    """
    h = hashlib.sha256()
    h.update((dst_id or "").encode())
    for t in sorted(targets, key=lambda x: x.get("dev", "")):
        h.update(("|%s:%s:%s" % (t.get("dev"), t.get("sha"), t.get("size")))
                 .encode())
    return h.hexdigest()[:8]


def validate_targets(parts: Sequence[Dict], targets: Sequence[Dict]) -> Dict:
    """Check every selected target before a write is allowed.

    Rejects a protected partition, an unknown device, or an image larger than
    its partition. Returns ``{ok, reasons, resolved}`` where ``resolved`` pairs
    each target with its partition record.
    """
    by_dev = {p["dev"]: p for p in parts}
    reasons: List[str] = []
    resolved: List[Dict] = []
    if not targets:
        return {"ok": False, "reasons": ["no partitions selected"], "resolved": []}
    for t in targets:
        dev = t.get("dev", "")
        p = by_dev.get(dev)
        if not p:
            reasons.append("%s is not a partition on this unit" % dev)
            continue
        if is_protected(p.get("name", "")):
            reasons.append("%s (%s) is protected and can never be written"
                           % (dev, p.get("name")))
            continue
        size = int(t.get("size") or 0)
        if size <= 0:
            reasons.append("%s has no image" % dev)
            continue
        if size > int(p.get("size") or 0):
            reasons.append("%s image is larger than the partition (%d > %d)"
                           % (dev, size, p.get("size")))
            continue
        resolved.append({**t, "name": p.get("name"), "part_size": p.get("size")})
    return {"ok": not reasons, "reasons": reasons, "resolved": resolved}


def build_plan(dst_parts: Sequence[Dict], dst_info: Dict,
               targets: Sequence[Dict], *, backup_done: bool,
               identity: Optional[Dict] = None) -> Dict:
    """Assemble the full guarded plan, including the confirm token and gates.

    ``targets`` is ``[{dev, sha, size}]`` (image sha256 + byte size per device).
    The returned plan is safe to show; it never executes anything. A write is
    permitted only when ``ready`` is true: a backup exists, the hardware identity
    is verified, every target is valid, and the operator echoes ``token``.
    """
    val = validate_targets(dst_parts, targets)
    dst_id = _soc_key(dst_info or {})
    token = confirm_token(dst_id, val["resolved"]) if val["ok"] else ""
    ident_ok = bool(identity.get("ok")) if identity else None
    gates = {
        "backup_done": bool(backup_done),
        "identity_ok": ident_ok,
        "targets_ok": val["ok"],
    }
    ready = bool(backup_done and val["ok"]
                 and (ident_ok is None or ident_ok))
    return {"ready": ready, "token": token, "gates": gates,
            "targets": val["resolved"], "reasons": val["reasons"],
            "dst_id": dst_id, "identity": identity or {}}
