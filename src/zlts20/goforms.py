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

    def set_device_mode(self, mode: str = "user") -> Dict:
        """goformId=SET_DEVICE_MODE (goahead zte_mgmt_set_devicemode).

        Switches the engineering device mode (debug_enable in user|debug|factory).
        'user' is the normal runtime mode: it restores the standard USB gadget
        (rndis,diag,adb,acm). This is the way OUT of amt, whose USB composition is
        acm,diag only (PID_AMT=0201) - that drops RNDIS/web, which is why amt looks
        like a brick. 'amt' is intentionally refused here: entering it is what the
        recovery is for, and from a live session it only ever makes things worse.
        """
        mode = (mode or "user").strip().lower()
        if mode == "amt":
            raise ValueError("refusing to set amt mode (drops RNDIS/web; bricks)")
        if mode not in ("user", "debug", "factory"):
            raise ValueError("unknown device mode %r" % mode)
        return self.c.post("SET_DEVICE_MODE", debug_enable=mode)

    # -- TR-069 (HIDDEN goforms: handled by goahead, absent from service.js) --

    def set_tr069_config(self, acs_url: str, *, username: str = "",
                         password: str = "", auth: str = "0",
                         enable: bool = True) -> Dict:
        """goformId=setTR069Config - the HIDDEN ACS setter (verified live).

        The stock UI exposes no tr069 write goform, but goahead handles this one
        and it passes the goform whitelist, so the ACS URL CAN be set over the
        plain web API with no shell/injection/config.bin. Sets tr069_ServerURL
        (+ server creds + ACS auth) and enables TR-069. Apply with a reboot or a
        netcwmpd restart (onbox.restart_cwmp). Fields: acsUrl / acsUsername /
        acsPassword / acsAuth / tr069Enable.
        """
        return self.c.post("setTR069Config", acsUrl=acs_url, acsUsername=username,
                           acsPassword=password, acsAuth=auth,
                           tr069Enable="1" if enable else "0")

    def restart_tr069(self) -> Dict:
        """goformId=restartTr069 - restart the CWMP client over the web API.

        Observed to return result=failure on this build (may be blacklisted or
        need the CPE in a particular state); prefer onbox.restart_cwmp over the
        shell, or a reboot, to apply a changed ACS URL.
        """
        return self.c.post("restartTr069")
