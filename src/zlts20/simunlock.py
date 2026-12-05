"""Carrier / SIM-network unlock for the ZLT S20 family, over a root shell.

What the lock actually is
-------------------------
On these ZTE/Tozed *welink* units the SIM/network lock is **not** a Qualcomm
baseband personalisation (``AT+CLCK="PN"`` answers ``+CME ERROR: 4`` - the
facility is not implemented). It is enforced one layer up, in the vendor's
``nv``/``cfg`` config store, by a handful of flags:

====================  ===================================  ==================
key                   meaning                              unlocked value
====================  ===================================  ==================
``tz_lock_sim``       SIM lock on/off                      ``0``
``use_lock_net``      network (operator) lock on/off       ``no``
``tz_lock_plmn_state``PLMN whitelist lock on/off           ``no``
``tz_lock_plmn_list`` allowed-PLMN list (locked operators) *(empty)*
``plmn_unlock``       unlock-performed marker              ``1``
``net_select``        operator-selection mode              ``NETWORK_auto``
====================  ===================================  ==================

Unlocking is therefore: clear those flags and ``nv save``. The vendor's own
unlock secret lives in NV too (``tz_unlock_plmn_pwd``) and is read off the
device - never hardcoded - so a unit from elsewhere in the family unlocks with
*its* password, and we also fire the baseband ``AT+CLCK="PN",0,<pwd>`` in case a
given firmware does implement it. The operation is idempotent: running it on an
already-open unit simply re-confirms the open state.

Device-family note (per SPEC): key *values* are read before writing, variant
key names are set only when present, and nothing here assumes one specific unit.
"""
from __future__ import annotations

from typing import Dict, List, Optional

# Canonical welink lock flags -> the value that means "unlocked".
# ``None`` means "clear it" (nv unset). These are set on every unlock.
_UNLOCK_SET = [
    ("tz_lock_sim", "0"),
    ("use_lock_net", "no"),
    ("tz_lock_plmn_state", "no"),
    ("tz_lock_plmn_list", None),      # clear the locked-operator list
    ("plmn_unlock", "1"),
    ("net_select", "NETWORK_auto"),
]

# Variant names seen on other firmware in the family - set only if they exist.
# The orange_* keys are the operator-specific lock on newer builds (e.g. the
# 7520V3SC DEMO firmware), alongside the tz_* ones.
_VARIANT_SET = [
    ("sim_lock_enable", "0"),
    ("simlock", "0"),
    ("netlock_enable", "no"),
    ("tz_lock_imsi_state", "0"),
    ("LOCK_CELL_STATE", "0"),
    ("orange_lock_plmn_state", "no"),
    ("tz_lock_band_state", "no"),
]

# Keys whose value decides whether the unit is currently locked.
_LOCK_FLAGS = (
    "tz_lock_sim", "use_lock_net", "tz_lock_plmn_state", "tz_lock_plmn_list",
    "sim_lock_enable", "simlock", "netlock_enable", "orange_lock_plmn_state",
)

# Where the vendor unlock password may live (read, never hardcoded).
_PWD_KEYS = ("tz_unlock_plmn_pwd", "unlock_plmn_pwd", "orange_unlock_plmn_pwd",
             "nck", "zunlock_pwd")


def _clean(raw: str, cmd: str) -> str:
    """Strip the echoed command and the trailing shell prompt from exec output."""
    txt = raw.replace("\r", "")
    out = []
    for ln in txt.split("\n"):
        s = ln.strip()
        if not s or s == cmd.strip():
            continue
        if s in ("~ #", "#") or s.endswith("# ") or s.endswith("~ #"):
            s = s.replace("~ #", "").replace("#", "").strip()
            if not s:
                continue
        out.append(s)
    return "\n".join(out).strip()


def nv_get(shell, key: str) -> str:
    return _clean(shell.exec("nv get %s" % key, settle=0.6), "nv get %s" % key)


def nv_set(shell, key: str, value: str) -> None:
    shell.exec("nv set %s=%s" % (key, value), settle=0.5)


def nv_unset(shell, key: str) -> None:
    shell.exec("nv unset %s" % key, settle=0.5)


def nv_show_keys(shell) -> Optional[set]:
    """Names actually present in ``nv show`` on this unit, or None if unreadable.

    Key presence is per device, not per family: box1 (retail RR21S) has no
    ``orange_*`` keys at all, while box2 (DEMO/Transsion) does. Reading a fixed
    list and printing empty values made every unit look like it had every key,
    so the box-only keys showed up on the wrong unit as "(unset)".
    """
    raw = shell.exec("nv show 2>/dev/null", settle=2.0)
    keys = set()
    for ln in raw.replace("\r", "").split("\n"):
        s = ln.strip()
        if "=" not in s:
            continue
        name = s.split("=", 1)[0].strip()
        if name and " " not in name:
            keys.add(name)
    return keys or None


def nv_exists(shell, key: str) -> bool:
    """True if the key is present (has a line in ``nv show``)."""
    out = _clean(shell.exec("nv show 2>/dev/null | grep -c '^%s='" % key, settle=1.2),
                 "nv show 2>/dev/null | grep -c '^%s='" % key)
    try:
        return int(out.split()[0]) > 0
    except Exception:  # noqa: BLE001
        return False


def _at(shell, cmd: str) -> str:
    raw = shell.exec("at_cmd '%s'" % cmd, settle=1.0)
    r = _clean(raw, "at_cmd '%s'" % cmd).replace("<CR>", "").replace("<LF>", "").strip()
    if r.endswith("OK"):
        r = r[:-2].strip()
    return r


def _is_locked(flags: Dict[str, str], cpin: str) -> bool:
    if "pin" in cpin.lower() and ("net" in cpin.lower() or "sim" in cpin.lower()
                                  and "sim pin" not in cpin.lower()):
        # PH-NET PIN / PH-SIM PIN => network personalisation is active
        return True
    for k in _LOCK_FLAGS:
        v = (flags.get(k) or "").strip().lower()
        if not v:
            continue
        if k in ("use_lock_net", "tz_lock_plmn_state", "netlock_enable"):
            if v in ("yes", "1", "true", "on"):
                return True
        elif k == "tz_lock_plmn_list":
            if v:
                return True
        else:  # numeric on/off flags
            if v not in ("0", "", "no", "off", "false"):
                return True
    return False


def nv_show_map(shell) -> Dict[str, str]:
    """Full {name: value} from a single ``nv show`` dump. Reading every value
    from one dump avoids an ``nv get`` per key (a dozen shell round-trips)."""
    out: Dict[str, str] = {}
    try:
        raw = shell.exec("nv show 2>/dev/null", settle=2.0)
    except Exception:  # noqa: BLE001
        return out
    for ln in raw.replace("\r", "").split("\n"):
        ss = ln.strip()
        if "=" not in ss or ss.lower().startswith(("nv show", "~")):
            continue
        name, _, val = ss.partition("=")
        name = name.strip()
        if name and " " not in name:
            out[name] = val.strip()
    return out


def read_status(shell, present: Optional[set] = None) -> Dict:
    """Return the current lock picture without changing anything.

    Only keys this unit actually has are reported, so a variant's keys (e.g.
    box2's ``orange_lock_plmn_state``) never appear on a unit that lacks them.
    """
    nvmap = nv_show_map(shell)
    if present is None:
        present = set(nvmap.keys()) if nvmap else None

    def has(key: str) -> bool:
        return True if present is None else key in present

    def g(key: str) -> str:
        # value from the one nv-show dump; fall back to a direct nv get only
        # when the dump did not carry it (e.g. nv show failed).
        return nvmap[key] if key in nvmap else nv_get(shell, key)

    flags: Dict[str, str] = {}
    for k in _LOCK_FLAGS:
        if has(k):
            flags[k] = g(k)
    cops = _at(shell, "AT+COPS?")
    cpin = _at(shell, "AT+CPIN?")
    plmn = g("sim_plmn") or g("network_num_oper")
    operator = g("network_provider")
    pwd = ""
    for k in _PWD_KEYS:
        if not has(k):
            continue
        pwd = g(k)
        if pwd:
            break
    locked = _is_locked(flags, cpin)
    return {
        "locked": locked,
        "verdict": "Locked to %s" % (plmn or "carrier") if locked
                   else "Unlocked - accepts any SIM",
        "plmn": plmn, "operator": operator,
        "cops": cops, "cpin": cpin,
        "flags": flags,
        "has_unlock_pwd": bool(pwd),
    }


def unlock(shell) -> Dict:
    """Clear every lock flag, persist, and (best-effort) hit the baseband.

    Idempotent. Returns before/after status and the steps taken.
    """
    present = nv_show_keys(shell)
    before = read_status(shell, present)
    steps: List[str] = []

    def has(key: str) -> bool:
        # Unreadable nv show -> fall back to writing the canonical set.
        return True if present is None else key in present

    for key, val in _UNLOCK_SET:
        if not has(key):
            continue          # absent on this unit: creating it is just noise
        if val is None:
            nv_unset(shell, key)
            steps.append("cleared %s" % key)
        else:
            nv_set(shell, key, val)
            steps.append("%s=%s" % (key, val))

    for key, val in _VARIANT_SET:
        if (key in present) if present is not None else nv_exists(shell, key):
            nv_set(shell, key, val)
            steps.append("%s=%s" % (key, val))

    nv_save = shell.exec("nv save", settle=1.5)
    steps.append("nv save")

    # Best-effort baseband unlock with the unit's own password (ignored where
    # the facility is not implemented - +CME ERROR: 4).
    pwd = ""
    for k in _PWD_KEYS:
        if present is not None and k not in present:
            continue
        pwd = nv_get(shell, k)
        if pwd:
            break
    if pwd:
        r = _at(shell, 'AT+CLCK="PN",0,"%s"' % pwd)
        steps.append('AT+CLCK PN,0 -> %s' % (r[:40] or "ok"))

    after = read_status(shell, present)
    return {
        "ok": not after["locked"],
        "before": before,
        "after": after,
        "steps": steps,
        "saved": "error" not in nv_save.lower(),
    }
