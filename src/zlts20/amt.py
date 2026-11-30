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
    """Placeholder for an AMT mode switch. Intentionally refuses.

    No web-API command to switch AMT on the ZLT S20 (S20_1.13.6) has been
    verified. Shipping an unverified write risks the link, so this always
    raises until a real, tested command is wired in behind the override.
    """
    raise AmtGuardError(
        "AMT mode switching is disabled: no verified command for this device. "
        "AMT is a hardware/diagnostic mode (AmtTool-class, not AT); switching "
        "it is owner-only and must be verified first. See docs/AMT.md."
    )
