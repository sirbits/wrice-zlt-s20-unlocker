"""Typed write wrappers over proc_post (goformId actions).

Each method maps one-to-one onto a goformId the firmware's service.js exposes.
Writes change device state; some can drop the radio link. Every method here
is a plain pass-through, so you can see exactly what field goes to the router.
"""

from __future__ import annotations

from typing import Dict, Optional

from .client import ZltClient

# Network-mode values for SET_BEARER_PREFERENCE (BearerPreference field).
# Exact numeric codes vary by firmware; these are the welink conventions.
BEARER_AUTO = "NETWORK_auto"
BEARER_LTE_ONLY = "Only_LTE"
BEARER_WCDMA_ONLY = "Only_WCDMA"
BEARER_GSM_ONLY = "Only_GSM"


class Writes:
    """goformId writers bound to a client."""

    def __init__(self, client: ZltClient) -> None:
        self.c = client

    # -- APN ---------------------------------------------------------------

    def set_apn(
        self,
        name: str,
        apn: str,
        *,
        mode: str = "0",
        dial: str = "*99#",
        pdp_type: str = "IP",
        user: str = "",
        password: str = "",
        auth: str = "0",
    ) -> Dict:
        """Set/activate an APN profile (goformId=APN_PROC_EX, add+select).

        Changing the APN (e.g. a restricted WAP APN to the broadband APN) is
        reversible from the UI. It does not affect the core-network speed cap.
        """
        return self.c.post(
            "APN_PROC_EX",
            apn_action="new",
            apn_mode="manual",
            profile_name=name,
            wan_apn=apn,
            pdp_type=pdp_type,
            dial_no=dial,
            apn_select=mode,
            ppp_auth_mode=auth,
            ppp_username=user,
            ppp_passwd=password,
        )

    # -- network mode / operator ------------------------------------------

    def set_bearer_preference(self, preference: str) -> Dict:
        """goformId=SET_BEARER_PREFERENCE (LTE-only / auto / ...)."""
        return self.c.post("SET_BEARER_PREFERENCE", BearerPreference=preference)

    def set_network(
        self, network_number: str, rat: str, nsubrat: str = ""
    ) -> Dict:
        """goformId=SET_NETWORK - manual operator (PLMN) select."""
        return self.c.post(
            "SET_NETWORK",
            NetworkNumber=network_number,
            Rat=rat,
            nSubrat=nsubrat,
        )

    def scan_networks(self) -> Dict:
        """Trigger an operator scan; poll cmd=m_netselect_status for results."""
        return self.c.post("SET_NETWORK", NetworkNumber="", Rat="")

    # -- band lock ---------------------------------------------------------

    def get_lock_band(self) -> Dict:
        """goformId=TZ_GET_LOCK_BAND - read current band-lock state."""
        return self.c.post("TZ_GET_LOCK_BAND")

    def set_lock_band(
        self,
        *,
        band_state: str,
        band_list: str = "",
        wcdma_list: str = "",
        tds_list: str = "",
        zeact: str = "1",
    ) -> Dict:
        """goformId=TZ_SET_LOCK_BAND - lock LTE/WCDMA/TDS band sets.

        band_state '0' typically clears the lock (all bands). band_list is a
        bitmask/CSV of LTE bands per the firmware. Can drop the link briefly.
        """
        return self.c.post(
            "TZ_SET_LOCK_BAND",
            band_state=band_state,
            band_list=band_list,
            wcdma_list=wcdma_list,
            tds_list=tds_list,
            zeact=zeact,
        )

    def set_antenna(
        self, only_antenna: str, lte_txpower: Optional[str] = None
    ) -> Dict:
        """Antenna / Tx-power control path seen alongside setLockBandInfo."""
        return self.c.post(
            "TZ_SET_LOCK_BAND",
            only_antenna=only_antenna,
            lte_txpower=lte_txpower,
        )

    # -- misc --------------------------------------------------------------

    def login_lock(self, lock_code: str) -> Dict:
        """goformId=loginLock(lockCode)."""
        return self.c.post("loginLock", lockCode=lock_code)
