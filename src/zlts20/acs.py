"""A full TR-069 / CWMP ACS (Auto Configuration Server), stdlib only.

The app hosts this so a CPE (the router, or any TR-069 device) can be pointed at
it via ManagementServer.URL (on this unit, by ``nv set tr069_ServerURL`` over the
root shell - see :mod:`zlts20.onbox`). It implements the full set of ACS->CPE
RPCs so you can do essentially anything the CWMP data model allows:

  * Inform / InformResponse (records DeviceId, events, and parameter values)
  * GetParameterValues / SetParameterValues
  * GetParameterNames            (discover the data-model tree)
  * GetParameterAttributes / SetParameterAttributes   (notifications / ACL)
  * AddObject / DeleteObject     (table rows, e.g. port mappings)
  * Download / Upload            (push/pull firmware or config as root)
  * Reboot / FactoryReset
  * GetRPCMethods                (what the CPE supports)
  * ScheduleInform

Plus a ConnectionRequest (an outbound, digest-authenticated GET to the CPE's
ConnectionRequestURL) so queued RPCs run immediately instead of waiting for the
next periodic Inform.

SOAP is parsed namespace-agnostically (CWMP builds differ on prefixes/versions).
Single-session-simple: one CPE at a time, exactly the home-router case.
"""

from __future__ import annotations

import threading
import time
import urllib.request
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional, Tuple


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
        self.params: Dict[str, str] = {}         # known parameter values
        self.names: List[Dict] = []              # last GetParameterNames result
        self.attrs: Dict[str, Dict] = {}         # last GetParameterAttributes
        self.rpc_methods: List[str] = []         # CPE's GetRPCMethods result
        self.pending: List[Dict] = []            # queued RPCs (FIFO)
        self.job_ttl = 90.0                          # pending RPC expires after this
        self.last_inform = 0.0                   # unix time of the last Inform
        self.results: List[Dict] = []            # per-RPC outcomes (newest last)
        self._id = 0
        self.log: List[str] = []
        # Raw CWMP bodies, newest last, so a slow or refusing CPE can be
        # diagnosed instead of guessed at.
        self.trace: List[Dict] = []

    # -- queue API (one method per RPC) ------------------------------------

    def _q(self, job: Dict) -> None:
        job.setdefault("ts", time.time())
        with self.lock:
            self.pending.append(job)

    def queue(self, op: str, name: str, value: str = "", vtype: str = "string") -> None:
        """Back-compat single get/set."""
        name = (name or "").strip()
        if not name:
            return
        if op == "set":
            self._q({"op": "set", "sets": [(name, value, vtype or "string")]})
        else:
            self._q({"op": "get", "names": [name]})

    def queue_get(self, names: List[str]) -> None:
        names = [n.strip() for n in names if n and n.strip()]
        if names:
            self._q({"op": "get", "names": names})

    def queue_set(self, sets: List[Tuple[str, str, str]]) -> None:
        """sets = [(name, value, type)] where type is string/int/boolean/unsignedInt/dateTime."""
        sets = [(n, v, t or "string") for n, v, t in sets if n and n.strip()]
        if sets:
            self._q({"op": "set", "sets": sets})

    def queue_get_names(self, path: str = "", next_level: bool = True) -> None:
        self._q({"op": "getnames", "path": path or "", "next": bool(next_level)})

    def queue_get_attrs(self, names: List[str]) -> None:
        names = [n.strip() for n in names if n and n.strip()]
        if names:
            self._q({"op": "getattrs", "names": names})

    def queue_set_attrs(self, name: str, notification: int = 2,
                        notification_change: bool = True) -> None:
        if name and name.strip():
            self._q({"op": "setattrs", "name": name.strip(),
                     "notification": int(notification),
                     "notification_change": bool(notification_change)})

    def queue_add_object(self, obj: str, key: str = "zlts20") -> None:
        if obj and obj.strip():
            self._q({"op": "add", "obj": obj.strip(), "key": key})

    def queue_delete_object(self, obj: str, key: str = "zlts20") -> None:
        if obj and obj.strip():
            self._q({"op": "delete", "obj": obj.strip(), "key": key})

    def queue_download(self, url: str, file_type: str = "1 Firmware Upgrade Image",
                       target: str = "", username: str = "", password: str = "",
                       size: int = 0) -> None:
        url = (url or "").strip()
        if url:
            self._q({"op": "download", "url": url, "file_type": file_type,
                     "target": target, "username": username, "password": password,
                     "size": int(size or 0)})

    def queue_upload(self, url: str, file_type: str = "1 Vendor Configuration File",
                     username: str = "", password: str = "") -> None:
        url = (url or "").strip()
        if url:
            self._q({"op": "upload", "url": url, "file_type": file_type,
                     "username": username, "password": password})

    def queue_reboot(self, key: str = "zlts20") -> None:
        self._q({"op": "reboot", "key": key})

    def queue_factory_reset(self) -> None:
        self._q({"op": "factory"})

    def queue_rpc_methods(self) -> None:
        self._q({"op": "methods"})

    def queue_schedule_inform(self, delay: int = 5, key: str = "zlts20") -> None:
        self._q({"op": "schedule", "delay": int(delay), "key": key})

    def clear_pending(self) -> None:
        with self.lock:
            self.pending.clear()

    def _expire_pending(self) -> None:
        """Drop RPCs the device never answered, so pending never sticks forever.

        A CPE that never sends the matching Response (aborted session, slow
        ConnectionRequest, reboot) used to leave the job queued forever, which
        is exactly the stuck 'Pending' the UI showed. Each job is stamped at
        queue time and expires after job_ttl seconds, recording a failure.
        """
        now = time.time()
        keep = []
        for j in self.pending:
            if now - float(j.get("ts", now)) > self.job_ttl:
                self.results.append({
                    "rpc": "Expired", "ok": False,
                    "detail": "device never answered within %ds" % int(self.job_ttl),
                    "op": j.get("op", ""),
                })
                self.log.append("-> expired %s" % self._describe(j)["detail"])
            else:
                keep.append(j)
        self.pending[:] = keep

    # -- ConnectionRequest (outbound, makes the CPE call us now) -----------

    def connection_request(self, url: str, username: str = "", password: str = "",
                           timeout: float = 8.0) -> Dict:
        """GET the CPE's ConnectionRequestURL (HTTP digest) to trigger a session.

        TR-069 CPEs answer a valid ConnectionRequest with 200 and then open a
        CWMP session to us (sending a 6 CONNECTION REQUEST Inform), at which
        point our queued RPCs run. Returns {"ok","status","error"}.
        """
        url = (url or "").strip()
        if not url:
            return {"ok": False, "error": "no ConnectionRequestURL"}
        try:
            mgr = urllib.request.HTTPPasswordMgrWithDefaultRealm()
            mgr.add_password(None, url, username or "", password or "")
            opener = urllib.request.build_opener(
                urllib.request.HTTPDigestAuthHandler(mgr),
                urllib.request.HTTPBasicAuthHandler(mgr))
            with opener.open(url, timeout=timeout) as r:
                code = r.getcode()
            with self.lock:
                self.log.append(f"-> ConnectionRequest {code}")
            return {"ok": code in (200, 204), "status": code}
        except Exception as e:  # noqa: BLE001
            with self.lock:
                self.log.append(f"-> ConnectionRequest FAILED {e}")
            return {"ok": False, "error": str(e)}

    # -- UI-facing state ---------------------------------------------------

    def state(self, acs_url: str) -> Dict:
        with self.lock:
            self._expire_pending()
            return {
                "acs_url": acs_url,
                "inform": self.inform,
                "params": dict(self.params),
                "names": list(self.names),
                "attrs": dict(self.attrs),
                "rpc_methods": list(self.rpc_methods),
                "pending": [self._describe(j) for j in self.pending],
                "results": self.results[-40:],
                "cr_url": self.params.get(
                    "InternetGatewayDevice.ManagementServer.ConnectionRequestURL",
                    self.params.get("Device.ManagementServer.ConnectionRequestURL", "")),
                "periodic_interval": self.params.get(
                    "InternetGatewayDevice.ManagementServer.PeriodicInformInterval",
                    self.params.get("Device.ManagementServer.PeriodicInformInterval", "")),
                "last_inform": self.last_inform,
                "trace": list(self.trace[-10:]),
                "log": self.log[-40:],
            }

    def _describe(self, j: Dict) -> Dict:
        op = j["op"]
        if op == "get":
            t = ", ".join(j["names"])
        elif op == "set":
            t = ", ".join("%s=%s" % (n, v) for n, v, _ in j["sets"])
        elif op == "getnames":
            t = (j["path"] or "(root)") + (" +1" if j["next"] else " *")
        elif op in ("add", "delete"):
            t = j["obj"]
        elif op in ("download", "upload"):
            t = j["url"]
        elif op == "schedule":
            t = "%ss" % j["delay"]
        else:
            t = ""
        return {"op": op, "detail": t}

    # -- CWMP protocol -----------------------------------------------------

    def _trace(self, direction: str, body: bytes) -> None:
        text = (body or b"").decode("utf-8", "replace")
        with self.lock:
            self.trace.append({"dir": direction, "at": time.time(),
                               "body": text[-4000:]})
            del self.trace[:-24]

    def handle(self, raw: bytes) -> Tuple[bytes, int]:
        self._trace("cpe", raw)
        reply, code = self._dispatch(raw)
        if reply:
            self._trace("acs", reply)
        return reply, code

    def _dispatch(self, raw: bytes) -> Tuple[bytes, int]:
        with self.lock:
            self._expire_pending()
        if not raw.strip():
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
            self.log.append("<- %s" % rpc)
        if rpc == "Inform":
            return self._on_inform(body)
        if rpc == "TransferComplete":
            with self.lock:
                self.log.append("-> TransferComplete (transfer applied)")
            return (self._envelope("TransferCompleteResponse", ""), 200)
        if rpc and rpc.endswith("Response"):
            self._on_response(rpc, body)
            return self._next_request()
        if rpc == "Fault" or _find(body, "Fault") is not None:
            self._on_fault(body)
            return self._next_request()
        return self._next_request()

    def _on_inform(self, body) -> Tuple[bytes, int]:
        dev = _find(body, "DeviceId")
        getk = lambda n: (_find(dev, n).text if dev is not None and _find(dev, n) is not None else "")  # noqa: E731
        ev = _findall(body, "EventStruct")
        events = []
        for e in ev:
            code = _find(e, "EventCode")
            if code is not None and code.text:
                events.append(code.text)
        if not events:
            ec = _find(body, "EventCode")
            if ec is not None and ec.text:
                events = [ec.text]
        with self.lock:
            self.last_inform = time.time()
            self.inform = {
                "oui": getk("OUI") or getk("Manufacturer"),
                "manufacturer": getk("Manufacturer"),
                "product": getk("ProductClass"),
                "serial": getk("SerialNumber"),
                "event": ", ".join(events),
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
            job = self.pending[0] if self.pending else None
            res = {"rpc": rpc, "ok": True, "detail": ""}
            if rpc == "GetParameterValuesResponse":
                got = {}
                for pv in _findall(body, "ParameterValueStruct"):
                    nm = _find(pv, "Name"); va = _find(pv, "Value")
                    if nm is not None and nm.text:
                        val = va.text if va is not None and va.text else ""
                        self.params[nm.text] = val
                        got[nm.text] = val
                res["detail"] = "%d value(s)" % len(got)
            elif rpc == "GetParameterNamesResponse":
                self.names = []
                for pi in _findall(body, "ParameterInfoStruct"):
                    nm = _find(pi, "Name"); wr = _find(pi, "Writable")
                    if nm is not None and nm.text:
                        self.names.append({"name": nm.text,
                                           "writable": (wr.text in ("1", "true")) if wr is not None else False})
                res["detail"] = "%d name(s)" % len(self.names)
            elif rpc == "GetParameterAttributesResponse":
                for pa in _findall(body, "ParameterAttributeStruct"):
                    nm = _find(pa, "Name"); no = _find(pa, "Notification")
                    if nm is not None and nm.text:
                        self.attrs[nm.text] = {"notification": no.text if no is not None else ""}
                res["detail"] = "%d attr(s)" % len(self.attrs)
            elif rpc == "AddObjectResponse":
                inst = _find(body, "InstanceNumber")
                res["detail"] = "instance %s" % (inst.text if inst is not None else "?")
            elif rpc == "SetParameterValuesResponse":
                st = _find(body, "Status")
                res["detail"] = "status %s" % (st.text if st is not None else "0")
            elif rpc in ("DownloadResponse", "UploadResponse"):
                st = _find(body, "Status")
                res["detail"] = "status %s" % (st.text if st is not None else "?")
            elif rpc == "GetRPCMethodsResponse":
                self.rpc_methods = [m.text for m in _findall(body, "string") if m.text]
                res["detail"] = ", ".join(self.rpc_methods)
            else:
                res["detail"] = "ok"
            if job:
                res["op"] = job["op"]
            self.log.append("-> %s %s" % (rpc, res["detail"]))
            self.results.append(res)
            if self.pending:
                self.pending.pop(0)

    def _on_fault(self, body) -> None:
        code = _find(body, "FaultCode")
        strg = _find(body, "FaultString")
        detail = "%s %s" % (code.text if code is not None else "?",
                            strg.text if strg is not None else "")
        with self.lock:
            self.log.append("-> Fault %s" % detail)
            self.results.append({"rpc": "Fault", "ok": False, "detail": detail,
                                 "op": self.pending[0]["op"] if self.pending else ""})
            if self.pending:
                self.pending.pop(0)

    def _next_request(self) -> Tuple[bytes, int]:
        with self.lock:
            if not self.pending:
                return (b"", 204)
            job = self.pending[0]
            self._id += 1
            cid = "zlts20-%d" % self._id
        inner = self._build(job, cid)
        if inner is None:
            with self.lock:
                if self.pending:
                    self.pending.pop(0)
            return self._next_request()
        return (self._envelope(None, inner, cid), 200)

    def _build(self, job: Dict, cid: str) -> Optional[str]:
        op = job["op"]
        if op == "get":
            items = "".join("<string>%s</string>" % _esc(n) for n in job["names"])
            return ('<cwmp:GetParameterValues><ParameterNames '
                    'soap:arrayType="xsd:string[%d]">%s</ParameterNames>'
                    '</cwmp:GetParameterValues>' % (len(job["names"]), items))
        if op == "set":
            rows = "".join(
                '<ParameterValueStruct><Name>%s</Name>'
                '<Value xsi:type="xsd:%s">%s</Value></ParameterValueStruct>'
                % (_esc(n), _xsd(t), _esc(v)) for n, v, t in job["sets"])
            return ('<cwmp:SetParameterValues><ParameterList '
                    'soap:arrayType="cwmp:ParameterValueStruct[%d]">%s</ParameterList>'
                    '<ParameterKey>zlts20</ParameterKey></cwmp:SetParameterValues>'
                    % (len(job["sets"]), rows))
        if op == "getnames":
            return ('<cwmp:GetParameterNames><ParameterPath>%s</ParameterPath>'
                    '<NextLevel>%s</NextLevel></cwmp:GetParameterNames>'
                    % (_esc(job["path"]), "true" if job["next"] else "false"))
        if op == "getattrs":
            items = "".join("<string>%s</string>" % _esc(n) for n in job["names"])
            return ('<cwmp:GetParameterAttributes><ParameterNames '
                    'soap:arrayType="xsd:string[%d]">%s</ParameterNames>'
                    '</cwmp:GetParameterAttributes>' % (len(job["names"]), items))
        if op == "setattrs":
            return ('<cwmp:SetParameterAttributes><ParameterList '
                    'soap:arrayType="cwmp:SetParameterAttributesStruct[1]">'
                    '<SetParameterAttributesStruct><Name>%s</Name>'
                    '<NotificationChange>%s</NotificationChange>'
                    '<Notification>%d</Notification>'
                    '<AccessListChange>false</AccessListChange>'
                    '<AccessList soap:arrayType="xsd:string[0]"></AccessList>'
                    '</SetParameterAttributesStruct></ParameterList>'
                    '</cwmp:SetParameterAttributes>'
                    % (_esc(job["name"]), "true" if job["notification_change"] else "false",
                       job["notification"]))
        if op == "add":
            return ('<cwmp:AddObject><ObjectName>%s</ObjectName>'
                    '<ParameterKey>%s</ParameterKey></cwmp:AddObject>'
                    % (_esc(job["obj"]), _esc(job["key"])))
        if op == "delete":
            return ('<cwmp:DeleteObject><ObjectName>%s</ObjectName>'
                    '<ParameterKey>%s</ParameterKey></cwmp:DeleteObject>'
                    % (_esc(job["obj"]), _esc(job["key"])))
        if op == "download":
            return ('<cwmp:Download><CommandKey>%s</CommandKey>'
                    '<FileType>%s</FileType><URL>%s</URL>'
                    '<Username>%s</Username><Password>%s</Password>'
                    '<FileSize>%d</FileSize><TargetFileName>%s</TargetFileName>'
                    '<DelaySeconds>0</DelaySeconds><SuccessURL></SuccessURL>'
                    '<FailureURL></FailureURL></cwmp:Download>'
                    % (cid, _esc(job["file_type"]), _esc(job["url"]),
                       _esc(job.get("username", "")), _esc(job.get("password", "")),
                       int(job.get("size", 0)), _esc(job.get("target", ""))))
        if op == "upload":
            return ('<cwmp:Upload><CommandKey>%s</CommandKey>'
                    '<FileType>%s</FileType><URL>%s</URL>'
                    '<Username>%s</Username><Password>%s</Password>'
                    '<DelaySeconds>0</DelaySeconds></cwmp:Upload>'
                    % (cid, _esc(job["file_type"]), _esc(job["url"]),
                       _esc(job.get("username", "")), _esc(job.get("password", ""))))
        if op == "reboot":
            return '<cwmp:Reboot><CommandKey>%s</CommandKey></cwmp:Reboot>' % _esc(job["key"])
        if op == "factory":
            return '<cwmp:FactoryReset></cwmp:FactoryReset>'
        if op == "methods":
            return '<cwmp:GetRPCMethods></cwmp:GetRPCMethods>'
        if op == "schedule":
            return ('<cwmp:ScheduleInform><DelaySeconds>%d</DelaySeconds>'
                    '<CommandKey>%s</CommandKey></cwmp:ScheduleInform>'
                    % (int(job["delay"]), _esc(job["key"])))
        return None

    def _envelope(self, rpc_name: Optional[str], inner: str, cid: str = "1") -> bytes:
        if rpc_name is not None:
            inner = ("<cwmp:%s>%s</cwmp:%s>" % (rpc_name, inner, rpc_name)) if inner else "<cwmp:%s/>" % rpc_name
        env = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<soap:Envelope '
            'xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" '
            'xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
            'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
            'xmlns:cwmp="urn:dslforum-org:cwmp-1-0">'
            '<soap:Header><cwmp:ID soap:mustUnderstand="1">%s</cwmp:ID></soap:Header>'
            '<soap:Body>%s</soap:Body></soap:Envelope>' % (cid, inner))
        return env.encode("utf-8")


_XSD = {"string": "string", "int": "int", "integer": "int", "boolean": "boolean",
        "bool": "boolean", "unsignedint": "unsignedInt", "uint": "unsignedInt",
        "datetime": "dateTime", "long": "long", "base64": "base64"}


def _xsd(t: str) -> str:
    return _XSD.get((t or "string").lower(), "string")


def _esc(s: str) -> str:
    return (str(s) if s is not None else "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
