"""Typed read wrappers over proc_get.

Grouped, named reads for the commands that service.js uses. These are thin:
each returns the router's raw values in a dict, so nothing is hidden or
reinterpreted. Add any cmd you discover to the relevant tuple.
"""

from __future__ import annotations

from typing import Dict

from .client import ZltClient

# -- command groups (cmd names exactly as the firmware expects) ------------

SIGNAL = (
    "lte_rsrp", "lte_rsrq", "lte_snr", "lte_sinr", "lte_rssi",
    "rscp", "cqi", "rssi", "signalbar",
)

BAND_CELL = (
    "lte_band", "wan_active_band", "lte_ca_pcell_band",
    "lte_multi_ca_scell_info", "wan_lte_ca", "cell_id", "lte_pci",
    "net_select_mode", "ngbr_cell_info", "tz_lte_bands", "tz_wcdma_bands",
    "band_list", "band_state",
)

APN = (
    "apn_mode", "wan_apn", "m_profile_name", "pdp_type", "APN_config0",
)

DEVICE = (
    "cr_version", "imei", "sim_imsi", "iccid", "wa_inner_version",
)

# These are empty on this unit, which is how we know the router does no
# shaping; we read them anyway so the toolkit can prove that to the user.
LIMITS = (
    "qos_enable", "speedlimit_enable", "ttl",
    "data_volume_limit_switch", "mtu",
)

# Bitmasks + feature flags that gate which menus the stock UI shows.
HIDDEN_UI = (
    "hideItemsBitList", "hideUserItemsBitList",
    "tz_voice_type", "control_apn_edit", "login_enter_apn",
    "hide_modify_firmware_version",
)


class Reads:
    """Convenience read groups bound to a client.

    ``Reads(client).signal()`` -> dict of the SIGNAL group, etc.
    """

    def __init__(self, client: ZltClient) -> None:
        self.c = client

    def _group(self, cmds) -> Dict[str, str]:
        data = self.c.get(*cmds, multi=True)
        return data if isinstance(data, dict) else {cmds[0]: data}

    def signal(self) -> Dict[str, str]:
        return self._group(SIGNAL)

    def band_cell(self) -> Dict[str, str]:
        return self._group(BAND_CELL)

    def apn(self) -> Dict[str, str]:
        return self._group(APN)

    def device(self) -> Dict[str, str]:
        return self._group(DEVICE)

    def limits(self) -> Dict[str, str]:
        return self._group(LIMITS)

    def hidden_ui(self) -> Dict[str, str]:
        return self._group(HIDDEN_UI)

    def all(self) -> Dict[str, Dict[str, str]]:
        return {
            "device": self.device(),
            "signal": self.signal(),
            "band_cell": self.band_cell(),
            "apn": self.apn(),
            "limits": self.limits(),
            "hidden_ui": self.hidden_ui(),
        }
