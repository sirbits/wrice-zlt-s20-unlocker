"""A minimal but real TR-069 / CWMP ACS (Auto Configuration Server).

The app hosts this so a CPE (the router, or any TR-069 device) can be pointed
at it via ManagementServer.URL. It speaks enough CWMP to be useful:

* answers the CPE's **Inform** with an InformResponse and records the device id,
  event, and the parameters the Inform carried;
* on the empty POST that follows, sends one queued RPC
  (**GetParameterValues** or **SetParameterValues**);
* records the matching response, then ends the session with an empty 204.

SOAP is parsed namespace-agnostically (CWMP builds differ on prefixes/versions).
This is deliberately single-session-simple: one CPE at a time, which is exactly
the home-router case. No external deps.
"""

from __future__ import annotations

import threading
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional, Tuple

_SOAP = "http://schemas.xmlsoap.org/soap/envelope/"


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _find(elem, name):
    for e in elem.iter():
        if _local(e.tag) == name:
            return e
    return None


def _findall(elem, name):
    return [e for e in elem.iter() if _local(e.tag) == name]


class Acs:
    def __init__(self):
        self.lock = threading.Lock()
        self.inform: Optional[Dict] = None      # last device id + event
        self.params: Dict[str, str] = {}         # last known parameter values
        self.pending: List[Dict] = []            # queued RPCs
        self._id = 0
        self.log: List[str] = []

    # -- UI-facing ---------------------------------------------------------

    def queue(self, op: str, name: str, value: str = "") -> None:
        name = (name or "").strip()
        if not name:
            return
        with self.lock:
            self.pending.append({"op": "set" if op == "set" else "get",
                                 "name": name, "value": value})

    def queue_download(self, url: str, file_type: str = "1 Firmware Upgrade Image",
                       target: str = "", username: str = "", password: str = "",
                       size: int = 0) -> None:
        """Queue a TR-069 Download: the CPE fetches `url` and installs it.

        This is the file-push primitive - the ACS tells the router (running as
        root) to download and apply a file. FileType examples: "1 Firmware
        Upgrade Image", "3 Vendor Configuration File", or a vendor
        "X <OUI> <name>" type. No injection or CGI needed.
        """
        url = (url or "").strip()
        if not url:
            return
        with self.lock:
            self.pending.append({"op": "download", "url": url,
                                 "file_type": file_type, "target": target,
                                 "username": username, "password": password,
                                 "size": int(size or 0)})

    def state(self, acs_url: str) -> Dict:
        with self.lock:
            note = ("" if self.inform else
                    "This firmware exposes no TR-069 write goform, so the ACS "
                    "URL cannot be set from the web API on this unit. Point the "
                    "CPE here via its own TR-069 config (or a build that "
                    "exposes it); any TR-069 device works.")
            return {
                "acs_url": acs_url,
                "inform": self.inform,
                "params": dict(self.params),
                "pending": list(self.pending),
                "note": note,
                "log": self.log[-30:],
            }

    # -- CWMP protocol -----------------------------------------------------

    def handle(self, raw: bytes) -> Tuple[bytes, int]:
        """Process one CPE POST; return (reply_body, http_status)."""
        if not raw.strip():
            # Empty POST: CPE asking for our next request.
            return self._next_request()
        try:
            root = ET.fromstring(raw)
        except ET.ParseError:
            return (b"", 204)
        body = _find(root, "Body")
        if body is None:
            return (b"", 204)
        rpc = None
        for child in body:
            rpc = _local(child.tag)
            if rpc:
                break
        with self.lock:
            self.log.append(f"<- {rpc}")
        if rpc == "Inform":
            return self._on_inform(body)
        if rpc in ("GetParameterValuesResponse", "SetParameterValuesResponse",
                   "DownloadResponse"):
            self._on_response(rpc, body)
            return self._next_request()
        if rpc == "TransferComplete":
            with self.lock:
                self.log.append("-> TransferComplete (download applied)")
            return (self._envelope("TransferCompleteResponse", ""), 200)
        # Anything else: acknowledge and move on.
        return self._next_request()

    def _on_inform(self, body) -> Tuple[bytes, int]:
        dev = _find(body, "DeviceId")
        getk = lambda n: (_find(dev, n).text if dev is not None and _find(dev, n) is not None else "")  # noqa: E731
        ev = _find(body, "EventCode")
        with self.lock:
            self.inform = {
                "oui": getk("OUI") or getk("Manufacturer"),
                "product": getk("ProductClass"),
                "serial": getk("SerialNumber"),
                "event": ev.text if ev is not None else "",
            }
            for pv in _findall(body, "ParameterValueStruct"):
                nm = _find(pv, "Name")
                va = _find(pv, "Value")
                if nm is not None and nm.text:
                    self.params[nm.text] = va.text if va is not None and va.text else ""
        inner = ("<cwmp:InformResponse><MaxEnvelopes>1</MaxEnvelopes>"
                 "</cwmp:InformResponse>")
        return (self._envelope(None, inner), 200)

    def _on_response(self, rpc: str, body) -> None:
        with self.lock:
            if rpc == "GetParameterValuesResponse":
                for pv in _findall(body, "ParameterValueStruct"):
                    nm = _find(pv, "Name")
                    va = _find(pv, "Value")
                    if nm is not None and nm.text:
                        self.params[nm.text] = va.text if va is not None and va.text else ""
            if rpc == "DownloadResponse":
                st = _find(body, "Status")
                self.log.append("-> DownloadResponse status="
                                + (st.text if st is not None else "?"))
            else:
                self.log.append(f"-> {rpc} ok")
            if self.pending:
                self.pending.pop(0)

    def _next_request(self) -> Tuple[bytes, int]:
        with self.lock:
            if not self.pending:
                return (b"", 204)  # nothing to do: end session
            job = self.pending[0]
            self._id += 1
            cid = f"zlts20-{self._id}"
        if job["op"] == "download":
            inner = (
                '<cwmp:Download>'
                f'<CommandKey>{cid}</CommandKey>'
                f'<FileType>{_esc(job["file_type"])}</FileType>'
                f'<URL>{_esc(job["url"])}</URL>'
                f'<Username>{_esc(job.get("username",""))}</Username>'
                f'<Password>{_esc(job.get("password",""))}</Password>'
                f'<FileSize>{int(job.get("size",0))}</FileSize>'
                f'<TargetFileName>{_esc(job.get("target",""))}</TargetFileName>'
                '<DelaySeconds>0</DelaySeconds>'
                '<SuccessURL></SuccessURL><FailureURL></FailureURL>'
                '</cwmp:Download>')
            return (self._envelope(None, inner, cid), 200)
        if job["op"] == "get":
            inner = (
                '<cwmp:GetParameterValues><ParameterNames '
                'soap:arrayType="xsd:string[1]"><string>'
                f'{_esc(job["name"])}</string></ParameterNames>'
                '</cwmp:GetParameterValues>')
        else:
            inner = (
                '<cwmp:SetParameterValues><ParameterList '
                'soap:arrayType="cwmp:ParameterValueStruct[1]">'
                '<ParameterValueStruct><Name>'
                f'{_esc(job["name"])}</Name><Value xsi:type="xsd:string">'
                f'{_esc(job["value"])}</Value></ParameterValueStruct>'
                '</ParameterList><ParameterKey>zlts20</ParameterKey>'
                '</cwmp:SetParameterValues>')
        return (self._envelope(None, inner, cid), 200)

    def _envelope(self, rpc_name: Optional[str], inner: str, cid: str = "1") -> bytes:
        if rpc_name is not None:
            inner = f"<cwmp:{rpc_name}>{inner}</cwmp:{rpc_name}>" if inner else f"<cwmp:{rpc_name}/>"
        env = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<soap:Envelope '
            'xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" '
            'xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
            'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
            'xmlns:cwmp="urn:dslforum-org:cwmp-1-0">'
            f'<soap:Header><cwmp:ID soap:mustUnderstand="1">{cid}</cwmp:ID></soap:Header>'
            f'<soap:Body>{inner}</soap:Body></soap:Envelope>')
        return env.encode("utf-8")


def _esc(s: str) -> str:
    return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
