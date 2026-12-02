"""AMT (ZTE engineering mode) - read-only status + a hard switch guard.

AMT is a modem operating MODE (engineering/factory), switched by a vendor tool
over a diagnostic port, not by standard AT commands. Entering it can drop data
service, so this module reports state read-only and refuses to switch modes
until a command is verified against the live device. See docs/AMT.md.
"""

from __future__ import annotations

from typing import Dict

from .client import ZltClient

# Fields that hint at modem/engineering state. Most need a login; we report
# whatever answers, and never assume a value we did not read.
_STATE_CMDS = (
    "modem_main_state", "ppp_status", "work_mode", "modem_mode",
    "usb_mode", "amt_mode", "diag_mode", "network_type",
)


def amt_status(client: ZltClient) -> Dict[str, str]:
    """Read-only engineering/modem state. Safe; no mode change."""
    data = client.get(*_STATE_CMDS, multi=True)
    out = {k: str(v) for k, v in (data.items() if isinstance(data, dict) else [])
           if v not in ("", None)}
    out["amt_switch"] = "guarded (disabled - no verified S20 command)"
    return out


class AmtGuardError(RuntimeError):
    """Raised when an AMT mode switch is attempted while guarded."""


def switch_mode(client: ZltClient, mode: str, *, i_understand_risk: bool = False):
    """Switch the engineering device mode on builds that expose it.

    Verified live on the box2 DEMO build (new_RR_B): goform SET_DEVICE_MODE
    (goahead zte_mgmt_set_devicemode, field debug_enable) accepts
    user|debug|factory and answers "set_devicemode successfully!". 'user' is the
    normal runtime mode and is the clean way BACK from amt WHILE THE UNIT IS STILL
    REACHABLE - it restores the standard usb gadget (rndis,diag,adb,acm).

    'amt' is refused: it drops the usb composition to acm,diag only
    (PID_AMT=0201), killing rndis/web, after which this web path can no longer
    reach the unit (recovery then needs the diag port / AmtTool / EDL). Older
    retail builds (S20_1.13.6) do not implement the goform and will raise.
    """
    mode = (mode or "").strip().lower()
    if mode == "amt":
        raise AmtGuardError(
            "refusing to enter amt: it drops rndis/web (PID_AMT=0201) and bricks "
            "web access. Exit-only; see docs/AMT.md.")
    if mode not in ("user", "debug", "factory"):
        raise AmtGuardError("unknown device mode %r (use user|debug|factory)" % mode)
    if mode != "user" and not i_understand_risk:
        raise AmtGuardError(
            "pass i_understand_risk=True to enter %s mode; 'user' (normal) is "
            "unguarded as it is the recovery direction." % mode)
    try:
        return client.post("SET_DEVICE_MODE", debug_enable=mode)
    except Exception as e:  # noqa: BLE001
        raise AmtGuardError(
            "SET_DEVICE_MODE not accepted by this build (%s); it is a box2-class "
            "DEMO goform. Retail units switch amt only over diag/AmtTool." % e)
