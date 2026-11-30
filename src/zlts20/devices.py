"""Device identification and capability resolution.

Why two axes. ZTE/ZLT CPEs do not have a single "model" that tells you how to
talk to them. Field experience with these units shows:

  * the SAME hardware can run DIFFERENT software (firmware/web-UI builds that
    change login, goformId names, which menus exist, and whether the shell
    injection works), and
  * DIFFERENT hardware can run the SAME software.

So a correct toolkit identifies hardware and software as independent axes and
resolves capabilities from BOTH. We never assume "it's an S20, do X"; we read
what the unit actually is and reports, and match capability rules against the
hardware signature, the software signature, or a combination.

Hardware signature comes from fields available even before login:
  * ``cr_version``  e.g. ``CPE_S20_RR21S_G_RF01-P33U04``
      product=CPE_S20  board/chipset=RR21S  region=G  rf=RF01  bootloader=P33U04
  * IMEI TAC (first 8 digits) - identifies the device type/class.

Software signature usually needs a login:
  * ``wa_inner_version`` / ``inner_version`` e.g. ``S20_1.13.6`` - firmware build
  * ``web_version`` - UI build, when present.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, asdict
from typing import Any, Callable, Dict, List, Optional

from .client import ZltClient

# Fields that identify the unit. Hardware-ish ones are readable pre-login;
# software-ish ones usually need a session. We read whatever answers.
_ID_CMDS = (
    "cr_version", "imei", "sim_imsi", "iccid",
    "wa_inner_version", "inner_version", "web_version", "swversion",
    "hardware_version", "modem_main_state", "network_type",
)

_CR_RE = re.compile(
    r"^(?P<product>[A-Za-z0-9]+(?:_[A-Za-z0-9]+)?)"  # CPE_S20
    r"_(?P<board>[A-Za-z0-9]+)"                       # RR21S
    r"_(?P<region>[A-Za-z0-9]+)"                      # G
    r"_(?P<rf>[A-Za-z0-9]+)"                          # RF01
    r"-(?P<bootloader>[A-Za-z0-9]+)$"                 # P33U04
)


@dataclass
class HardwareId:
    cr_version: str = ""
    product: str = ""      # CPE_S20
    board: str = ""        # RR21S  (chipset/board revision)
    region: str = ""       # G
    rf: str = ""           # RF01
    bootloader: str = ""   # P33U04
    tac: str = ""          # IMEI first 8 digits (device type allocation code)

    @property
    def signature(self) -> str:
        """Stable hardware key: board+rf+bootloader (independent of firmware)."""
        parts = [p for p in (self.board, self.rf, self.bootloader) if p]
        return "/".join(parts) or self.cr_version or "unknown-hw"


@dataclass
class SoftwareId:
    firmware: str = ""     # S20_1.13.6
    web_version: str = ""
    family: str = ""       # S20
    version: str = ""      # 1.13.6

    @property
    def signature(self) -> str:
        return self.firmware or self.web_version or "unknown-sw"


@dataclass
class WebConfig:
    """Config the UI declares in /js/config/config.js, readable WITHOUT login.

    This is the most reliable cross-firmware source: every welink build ships
    it, and it states the auth scheme the device actually uses, so we drive
    login from it instead of assuming.
    """
    product_type: str = ""   # UFI / CPE / ...
    device: str = ""         # ufi
    version: str = ""        # p21k (UI build tag)
    has_login: Optional[bool] = None
    password_encode: Optional[bool] = None
    max_login_count: Optional[int] = None
    server: str = ""         # HTTP Server header (Demo-Webs => welink)
    present: bool = False     # config.js was found and parsed


@dataclass
class DeviceInfo:
    hardware: HardwareId = field(default_factory=HardwareId)
    software: SoftwareId = field(default_factory=SoftwareId)
    web: WebConfig = field(default_factory=WebConfig)
    imei: str = ""
    imsi: str = ""
    iccid: str = ""
    authenticated: bool = False
    is_welink: bool = False   # confirmed ZTE welink device
    sources: List[str] = field(default_factory=list)  # where identity came from
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def signature(self) -> str:
        return f"{self.hardware.signature} @ {self.software.signature}"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _js_bool(v: str) -> Optional[bool]:
    v = v.strip()
    if v in ("!0", "true", "1"):
        return True
    if v in ("!1", "false", "0"):
        return False
    return None


_JS_KEYS = {
    "product_type": r"PRODUCT_TYPE",
    "device": r"DEVICE",
    "version": r"VERSION",
    "has_login": r"HAS_LOGIN",
    "password_encode": r"PASSWORD_ENCODE",
    "max_login_count": r"MAX_LOGIN_COUNT",
}


def read_web_config(client: ZltClient) -> WebConfig:
    """Fingerprint the device from static assets, no login needed."""
    wc = WebConfig()
    wc.server = client.server_header()
    js = client.fetch_text("/js/config/config.js")
    if not js:
        return wc
    wc.present = True
    for attr, key in _JS_KEYS.items():
        m = re.search(key + r"\s*[:=]\s*[\"']?([^,;\n}\"']{0,40})", js)
        if not m:
            continue
        val = m.group(1).strip()
        if attr in ("has_login", "password_encode"):
            setattr(wc, attr, _js_bool(val))
        elif attr == "max_login_count":
            try:
                wc.max_login_count = int(re.sub(r"\D", "", val) or 0) or None
            except ValueError:
                pass
        else:
            setattr(wc, attr, val)
    return wc


def _parse_cr_version(cr: str, tac: str) -> HardwareId:
    hw = HardwareId(cr_version=cr, tac=tac)
    m = _CR_RE.match(cr or "")
    if m:
        hw.product = m.group("product")
        hw.board = m.group("board")
        hw.region = m.group("region")
        hw.rf = m.group("rf")
        hw.bootloader = m.group("bootloader")
    return hw


def _parse_firmware(fw: str, web: str) -> SoftwareId:
    sw = SoftwareId(firmware=fw, web_version=web)
    m = re.match(r"^([A-Za-z0-9]+)[_-](\d[\w.]*)$", fw or "")
    if m:
        sw.family, sw.version = m.group(1), m.group(2)
    return sw


# Product-class hints, so we can tell a CPE pretending to be a UFI (or the
# reverse) from the authoritative hardware string vs the cosmetic UI config.
_CLASS_FROM_PRODUCT = {
    "CPE": "CPE", "MF": "UFI", "UFI": "UFI", "MIFI": "UFI", "ZLT": "CPE",
}


def _class_of(token: str) -> str:
    t = (token or "").upper()
    for key, cls in _CLASS_FROM_PRODUCT.items():
        if key in t:
            return cls
    return ""


def identify(client: ZltClient, web: Optional[WebConfig] = None) -> DeviceInfo:
    """Read the unit's identity from proc_get + static config.

    Call after login for the full picture; pre-login still yields the hardware
    axis, IMEI/IMSI, and the UI config. Cross-checks sources and flags
    camouflage (e.g. the UI reporting a different device class than the
    hardware string). Deeper axes (AT/modem, MAC/OUI) are added by
    :func:`deep_probe` when a shell/AT channel exists.
    """
    data = client.get(*_ID_CMDS, multi=True)
    if not isinstance(data, dict):
        data = {}
    if web is None:
        web = read_web_config(client)

    imei = str(data.get("imei", "") or "")
    tac = imei[:8] if len(imei) >= 8 else ""
    fw = str(data.get("wa_inner_version") or data.get("inner_version")
             or data.get("swversion") or "")
    web_ver = str(data.get("web_version", "") or "")

    hw = _parse_cr_version(str(data.get("cr_version", "") or ""), tac)
    sw = _parse_firmware(fw, web_ver)

    sources: List[str] = []
    if hw.cr_version:
        sources.append("cr_version")
    if imei:
        sources.append("imei/tac")
    if web.present:
        sources.append("config.js")
    if web.server:
        sources.append("server-header")
    if sw.firmware:
        sources.append("firmware")

    info = DeviceInfo(
        hardware=hw,
        software=sw,
        web=web,
        imei=imei,
        imsi=str(data.get("sim_imsi", "") or ""),
        iccid=str(data.get("iccid", "") or ""),
        authenticated=client.logged_in,
        is_welink=("demo-webs" in web.server.lower()) or web.present,
        sources=sources,
        raw={k: data.get(k, "") for k in _ID_CMDS},
    )
    return info


def camouflage_report(info: DeviceInfo) -> List[str]:
    """List identity contradictions that suggest the device masks itself.

    Authoritative hardware sources (cr_version, IMEI/TAC, modem) are trusted
    over cosmetic UI config (config.js), which rebadged firmware often leaves
    generic or wrong.
    """
    flags: List[str] = []
    hw_class = _class_of(info.hardware.product) or _class_of(info.hardware.cr_version)
    ui_class = _class_of(info.web.product_type) or _class_of(info.web.device)
    if hw_class and ui_class and hw_class != ui_class:
        flags.append(
            f"UI config declares {info.web.product_type or info.web.device!r} "
            f"({ui_class}) but hardware string is "
            f"{info.hardware.cr_version!r} ({hw_class}): UI identity is "
            f"cosmetic/rebadged; trust the hardware string."
        )
    # Generic/placeholder UI build tag that tells you nothing about firmware.
    if info.web.version and info.software.firmware and \
            info.web.version.lower() not in info.software.firmware.lower():
        flags.append(
            f"UI build tag {info.web.version!r} does not match firmware "
            f"{info.software.firmware!r}; UI version is not the firmware version."
        )
    if info.web.product_type and not info.hardware.cr_version:
        flags.append(
            "Only the cosmetic UI config answered; authoritative hardware "
            "string (cr_version) is hidden - probe deeper (login, AT, MAC)."
        )
    return flags


def true_identity(info: DeviceInfo) -> Dict[str, str]:
    """Best resolved identity, preferring authoritative hardware over UI."""
    hw_class = (_class_of(info.hardware.product)
                or _class_of(info.hardware.cr_version)
                or _class_of(info.web.product_type) or "unknown")
    return {
        "class": hw_class,
        "model": info.hardware.product or info.web.product_type or "unknown",
        "board": info.hardware.board or "unknown",
        "firmware": info.software.firmware or "unknown (needs login)",
        "ui_build": info.web.version or "unknown",
        "tac": info.hardware.tac or "unknown",
        "confidence": "high" if info.hardware.cr_version else "low",
    }


def deep_probe(client: ZltClient) -> Dict[str, str]:
    """Deeper identity dig for units that hide the usual fields.

    Tries a wide net of alternate cmd names and MAC/OUI. AT-command and shell
    based model reads (ATI / AT+CGMM, /proc/* strings) are added once those
    channels land; this stays read-only and best-effort.
    """
    extra_cmds = (
        "lan_mac", "mac_address", "wan_mac", "sta_mac", "modem_hw_version",
        "hardware_version", "board_id", "chip_name", "spn_name", "oem_name",
        "manufacturer", "model_name", "device_model",
    )
    out: Dict[str, str] = {}
    data = client.get(*extra_cmds, multi=True)
    if isinstance(data, dict):
        for k, v in data.items():
            if v:
                out[k] = str(v)
    mac = out.get("lan_mac") or out.get("mac_address") or out.get("wan_mac")
    if mac:
        oui = re.sub(r"[^0-9A-Fa-f]", "", mac)[:6].upper()
        if oui:
            out["oui"] = oui  # map to vendor offline/online if a DB is added
    return out


# -- capability / quirk resolution ----------------------------------------
#
# Each rule matches on the hardware axis, the software axis, or both. More
# specific rules (matching more axes) win. Capabilities from matching rules
# merge, most-specific last. This is what lets "same hardware, new firmware"
# or "new hardware, same firmware" resolve correctly without a code change:
# you add a rule keyed on whichever axis actually differs.

Predicate = Callable[[DeviceInfo], bool]


@dataclass
class ProfileRule:
    name: str
    caps: Dict[str, Any]
    match: Predicate
    specificity: int = 1  # how many axes it pins; higher wins on conflict


def _board_is(*boards: str) -> Predicate:
    s = {b.upper() for b in boards}
    return lambda d: d.hardware.board.upper() in s


def _fw_family_is(*families: str) -> Predicate:
    s = {f.upper() for f in families}
    return lambda d: d.software.family.upper() in s


def _fw_matches(pattern: str) -> Predicate:
    rx = re.compile(pattern)
    return lambda d: bool(rx.search(d.software.firmware))


def _all(*ps: Predicate) -> Predicate:
    return lambda d: all(p(d) for p in ps)


# Baseline capabilities assumed for any ZTE welink CPE until a rule overrides.
_BASELINE: Dict[str, Any] = {
    "login_algo": "b64_sha256_randomlogin",  # Base64(sha256(random_login+pw))
    "token_empty_pre_login": True,           # get_token empty until authed
    "max_login_count": 5,
    "proc_endpoints": ("/reqproc/proc_get", "/reqproc/proc_post"),
    "shell_injection": "unknown",            # REMOVE_WHITE_SITE support unknown
    "tr069_configurable": True,
}

RULES: List[ProfileRule] = [
    ProfileRule(
        name="zlt-s20-rr21s",
        caps={"product_family": "ZLT S20", "hidden_ui_bitmask": True},
        match=_board_is("RR21S"),
        specificity=1,
    ),
    ProfileRule(
        # Firmware the user's repo (wrice-zlt-s20-unlocker) actually targeted:
        # the "237" line, where REMOVE_WHITE_SITE shell injection was known to
        # work before the vendor patched it.
        name="shell-injection-known-237",
        caps={"shell_injection": "known-working"},
        match=_fw_matches(r"237"),
        specificity=2,
    ),
    ProfileRule(
        # This exact unit: RR21S board running S20_1.13.6. The repo's injection
        # is UNVERIFIED here; the API was patched on later firmware, so treat
        # shell as needing a live probe, not an assumption.
        name="s20-1.13.x-on-rr21s",
        caps={"shell_injection": "unverified-probe-required"},
        match=_all(_board_is("RR21S"), _fw_matches(r"^S20_1\.13")),
        specificity=3,
    ),
]


def resolve_capabilities(info: DeviceInfo) -> Dict[str, Any]:
    """Merge baseline + every matching rule (most specific last)."""
    caps = dict(_BASELINE)
    matched = sorted(
        (r for r in RULES if r.match(info)),
        key=lambda r: r.specificity,
    )
    caps["_matched_rules"] = [r.name for r in matched]
    for r in matched:
        caps.update(r.caps)

    # The device's own declared config (config.js) overrides assumptions:
    # read the auth scheme, do not guess it.
    if info.web.password_encode is not None:
        caps["login_algo"] = (
            "b64_sha256_randomlogin" if info.web.password_encode else "b64_plain"
        )
        caps["password_encode"] = info.web.password_encode
    if info.web.max_login_count:
        caps["max_login_count"] = info.web.max_login_count
    return caps
