"""Local management server the app hosts for views too big for the 386px window.

The rail buttons (Shell, TR-069) can't show a terminal or an ACS console inside
a 386x311 frame, so the app runs this tiny HTTP server on 127.0.0.1 and opens
the relevant page in the user's own browser. Everything is served locally and
inline (no CDN), so it works offline.

Routes:
  GET  /                 landing page (links)
  GET  /shell            web terminal (console) page
  POST /api/shell/open   enable + connect telnet/ssh -> session
  POST /api/shell/exec   run a command on the open session
  POST /api/shell/close  drop the session
  GET  /tr069            ACS management console page
  GET  /api/tr069/state  last Inform + queued RPCs (JSON)
  POST /api/tr069/queue  queue a GetParameterValues / SetParameterValues
  POST /cwmp             the CWMP/TR-069 endpoint the router (CPE) posts to

Stdlib only (http.server, threading). Bound to loopback.
"""

from __future__ import annotations

import json
import threading
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional

from zlts20.client import ZltClient
from zlts20 import shell as shmod
from zlts20 import acs as acsmod

HOST_BIND = "127.0.0.1"
# Files placed here are served at /files/<name> for a CPE Download RPC to fetch.
PUSH_DIR = Path(__file__).resolve().parent / "push-files"


class _State:
    """Shared server state: the device client, shell session, ACS."""

    def __init__(self, device_host: str, password: Optional[str]):
        self.device_host = device_host
        self.password = password
        self.lock = threading.Lock()
        self.shell = None            # connected TelnetShell/_ParamikoShell
        self.shell_transport = ""
        self.acs = acsmod.Acs()

    def client(self) -> ZltClient:
        c = ZltClient(self.device_host, timeout=6.0)
        if self.password is not None:
            try:
                c.login(self.password)
            except Exception:  # noqa: BLE001
                pass
        return c


def _page(title: str, body: str) -> bytes:
    html = f"""<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>{_CSS}</head><body>{body}</body></html>"""
    return html.encode("utf-8")


_CSS = """<style>
:root{--bg:#fdfaf7;--paper:#fff;--line:#cec3ba;--ink:#25221f;--muted:#5c5751;
--accent:#c15f3c;--accent2:#a84e2f;--mono:"Cascadia Mono","Consolas",monospace;
--sans:"Segoe UI",system-ui,sans-serif;--ok:#2f9e6b;--bad:#b84a3a;--warn:#b07d2b}
*{box-sizing:border-box}body{margin:0;background:linear-gradient(160deg,#fdfaf7,#f3e4da);
font:14px/1.5 var(--sans);color:var(--ink);min-height:100vh}
.wrap{max-width:900px;margin:0 auto;padding:22px 18px}
h1{font-size:20px;margin:0 0 4px}.sub{color:var(--muted);margin:0 0 18px;font-size:13px}
.card{background:var(--paper);border:1px solid var(--line);border-radius:12px;padding:16px;margin:12px 0}
.row{display:flex;gap:9px;align-items:center;flex-wrap:wrap}
a.btn,button,input,select{font:inherit}
button,a.btn{background:var(--accent);color:#fff;border:none;border-radius:9px;
padding:8px 15px;cursor:pointer;text-decoration:none;display:inline-block}
button:hover,a.btn:hover{background:var(--accent2)}button.sec{background:#efe7e0;color:var(--ink)}
button:disabled{opacity:.5;cursor:default}
input,select{border:1px solid var(--line);border-radius:8px;padding:8px 10px;background:#faf6f2;color:var(--ink)}
input{min-width:160px}label{font-size:12px;color:var(--muted);font-weight:600}
pre,#term{background:#1c1917;color:#e7dfd7;border-radius:10px;padding:12px;
font:12.5px/1.45 var(--mono);white-space:pre-wrap;word-break:break-word;overflow:auto}
#term{height:52vh}.cmd{display:flex;gap:8px;margin-top:10px}
.cmd input{flex:1;font-family:var(--mono)}
.tag{font:600 11px var(--mono);padding:3px 8px;border-radius:999px;background:#f6e7df;color:var(--accent2)}
.ok{color:var(--ok)}.bad{color:var(--bad)}.warn{color:var(--warn)}
table{width:100%;border-collapse:collapse;font-size:13px}
td,th{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}
code{font-family:var(--mono);background:#f4eee8;padding:1px 5px;border-radius:5px}
</style>"""


# -- page bodies -----------------------------------------------------------

_LANDING = """<div class="wrap"><h1>wrice ZLT S20 - management</h1>
<p class="sub">Local console for the parts that don't fit the app window.</p>
<div class="card"><div class="row">
<a class="btn" href="/shell">Device shell</a>
<a class="btn" href="/tr069">TR-069 / ACS</a></div></div></div>"""

_SHELL = """<div class="wrap"><h1>Device shell</h1>
<p class="sub">Enables the on-box daemon (TZ_CMD_SECURE_LOGIN) then opens a
telnet/SSH session to <span class="tag" id="host">...</span></p>
<div class="card"><div class="row">
<label>Transport</label>
<select id="tr"><option value="telnet">telnet (23)</option><option value="ssh">SSH / dropbear (22)</option></select>
<label>Password</label><input id="pw" type="password" placeholder="(telnet: often none)">
<button id="open" onclick="openShell()">Enable &amp; connect</button>
<button class="sec" id="rb" style="display:none" onclick="rebootShell()">Reboot to apply</button>
<button class="sec" onclick="closeShell()">Disconnect</button>
<span id="st"></span></div>
<p class="sub" style="margin:.6em 0 0">Reliable path: the enable flag is written the
official way; if the daemon does not come up live, "Reboot to apply" reboots
once so the boot init starts it deterministically (no injection).</p>
<details style="margin-top:8px"><summary class="sub" style="cursor:pointer">Advanced: live inject (fallback, no reboot)</summary>
<div class="row" style="margin-top:8px"><input id="at" placeholder="AT engineering command (from USB capture)" style="min-width:340px;font-family:var(--mono)">
<button class="sec" onclick="injectShell()">Inject via send_at_tools</button></div>
<p class="sub">Pushes an AT command through <code>send_at_tools</code> to start the
daemon without a reboot. Faster but unreliable; the exact AT string is
firmware-specific (needs a USB capture, see SPEC), so it is not shipped.</p></details></div>
<div class="card"><div id="term">Not connected.</div>
<div class="cmd"><input id="in" placeholder="command" autocomplete="off"
onkeydown="if(event.key==='Enter')run()"><button onclick="run()">Run</button></div></div>
<div class="card"><div class="row"><b>Firmware</b>
<button class="sec" onclick="fwList()">List partitions (/proc/mtd)</button>
<button class="sec" onclick="fwDump('')">Dump all to Desktop</button>
<span id="fwst" class="sub"></span></div>
<table id="fwtbl"></table></div>
</div>
<script>
var T=document.getElementById('term');
function put(s){T.textContent+= s; T.scrollTop=T.scrollHeight;}
async function post(u,b){var r=await fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})});return r.json();}
async function openShell(){
  var st=document.getElementById('st');st.textContent=' working...';
  var d=await post('/api/shell/open',{transport:document.getElementById('tr').value,password:document.getElementById('pw').value});
  if(d.ok){st.innerHTML=' <span class=ok>connected ('+d.transport+')</span>';T.textContent=d.banner||'Connected.\\n';document.getElementById('rb').style.display='none';}
  else{st.innerHTML=' <span class=bad>'+(d.error||'failed')+'</span>';
    if(d.needs_reboot){document.getElementById('rb').style.display='';st.innerHTML+=' <span class=warn>- daemon not live; use "Reboot to apply"</span>';}}
}
async function injectShell(){
  var st=document.getElementById('st');var at=document.getElementById('at').value;
  if(!at){st.innerHTML=' <span class=bad>enter an AT command first</span>';return;}
  st.innerHTML=' <span class=warn>injecting...</span>';
  var d=await post('/api/shell/inject',{transport:document.getElementById('tr').value,password:document.getElementById('pw').value,at:at});
  if(d.ok){st.innerHTML=' <span class=ok>connected ('+d.transport+')</span>';T.textContent=d.banner||'Connected.\\n';}
  else{st.innerHTML=' <span class=bad>'+(d.error||'failed')+'</span>';}
}
async function rebootShell(){
  var st=document.getElementById('st');st.innerHTML=' <span class=warn>rebooting router, waiting for daemon (up to ~2.5 min)...</span>';
  var d=await post('/api/shell/reboot',{transport:document.getElementById('tr').value,password:document.getElementById('pw').value});
  if(d.ok){st.innerHTML=' <span class=ok>connected ('+d.transport+')</span>';T.textContent=d.banner||'Connected.\\n';document.getElementById('rb').style.display='none';}
  else{st.innerHTML=' <span class=bad>'+(d.error||'failed')+'</span>';}
}
async function run(){var i=document.getElementById('in');var c=i.value;if(!c)return;put('\\n$ '+c+'\\n');i.value='';
  var d=await post('/api/shell/exec',{cmd:c});put(d.ok?(d.out||''):('[error] '+(d.error||'')));}
async function closeShell(){await post('/api/shell/close',{});document.getElementById('st').textContent=' disconnected';T.textContent='Not connected.';}
async function fwList(){var s=document.getElementById('fwst');s.textContent=' reading...';
  var d=await post('/api/fw/list',{});if(!d.ok){s.textContent=' '+(d.error||'failed');return;}
  s.textContent=' '+d.parts.length+' partitions';var t='<tr><th>Device</th><th>Name</th><th>Size</th><th></th></tr>';
  d.parts.forEach(function(p){t+='<tr><td><code>'+p.dev+'</code></td><td>'+p.name+'</td><td>'+(p.size/1024).toFixed(0)+' KB</td>'+
    '<td><button class=sec onclick="fwDump(\\''+p.dev+'\\')">Dump</button></td></tr>';});
  document.getElementById('fwtbl').innerHTML=t;}
async function fwDump(dev){var s=document.getElementById('fwst');s.textContent=' dumping '+(dev||'all')+'...';
  var d=await post('/api/fw/dump',{dev:dev});if(!d.ok){s.textContent=' '+(d.error||'failed');return;}
  s.textContent=' saved: '+d.result.map(function(r){return r.error?(r.dev+' ERR'):(r.dev+' '+(r.bytes/1024).toFixed(0)+'KB');}).join(', ');}
fetch('/api/host').then(r=>r.json()).then(d=>document.getElementById('host').textContent=d.host);
</script>"""

_TR069 = """<div class="wrap"><h1>TR-069 / CWMP ACS</h1>
<p class="sub">This app hosts a real ACS. Point the router's
<code>ManagementServer.URL</code> at <code id="acs">...</code> and it will
appear below on the next Inform.</p>
<div class="card"><b>ACS endpoint:</b> <code id="acs2">...</code>
<div id="note"></div></div>
<div class="card"><h3 style="margin:.2em 0">Last Inform</h3>
<div id="inform" class="sub">No device has connected yet.</div>
<table id="params"></table></div>
<div class="card"><h3 style="margin:.2em 0">Queue an operation</h3>
<div class="row"><select id="op"><option value="get">GetParameterValues</option>
<option value="set">SetParameterValues</option></select>
<input id="name" placeholder="Parameter name" style="min-width:320px">
<input id="val" placeholder="Value (for Set)"><button onclick="queue()">Queue</button></div>
<div id="q" class="sub" style="margin-top:8px"></div></div>
<div class="card"><h3 style="margin:.2em 0">Push a file (Download RPC)</h3>
<p class="sub">Drop a file in <code>gui/push-files/</code>, then queue a Download:
the CPE fetches it from this ACS and applies it (runs as root). Use this to push
busybox/config - no injection or CGI needed.</p>
<div class="row"><select id="pf"></select>
<select id="ft"><option value="1 Firmware Upgrade Image">1 Firmware Upgrade Image</option>
<option value="3 Vendor Configuration File">3 Vendor Configuration File</option>
<option value="2 Web Content">2 Web Content</option></select>
<button onclick="pushFile()">Queue Download</button></div>
<div id="pfst" class="sub" style="margin-top:6px"></div></div></div>
<script>
async function refresh(){var d=await (await fetch('/api/tr069/state')).json();
  document.getElementById('acs').textContent=d.acs_url;document.getElementById('acs2').textContent=d.acs_url;
  document.getElementById('note').innerHTML=d.note?('<p class=sub>'+d.note+'</p>'):'';
  if(d.inform){document.getElementById('inform').innerHTML='<b>'+d.inform.oui+'</b> SN '+d.inform.serial+' - '+d.inform.event;
    var t='';for(var k in d.params){t+='<tr><td><code>'+k+'</code></td><td>'+d.params[k]+'</td></tr>';}
    document.getElementById('params').innerHTML=t;}
  document.getElementById('q').textContent=d.pending.length?('Pending: '+d.pending.map(p=>p.op+' '+(p.name||p.url||'')).join(', ')):'No pending operations.';
}
async function queue(){await fetch('/api/tr069/queue',{method:'POST',headers:{'Content-Type':'application/json'},
  body:JSON.stringify({op:document.getElementById('op').value,name:document.getElementById('name').value,value:document.getElementById('val').value})});refresh();}
async function loadFiles(){var d=await (await fetch('/api/tr069/files',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})).json();
  var s=d.files.map(f=>'<option value=\"'+f.name+'\">'+f.name+' ('+(f.size/1024).toFixed(0)+' KB)</option>').join('');
  document.getElementById('pf').innerHTML=s||'<option value=\"\">(drop files in gui/push-files/)</option>';}
async function pushFile(){var f=document.getElementById('pf').value;if(!f){document.getElementById('pfst').textContent='no file selected';return;}
  var d=await (await fetch('/api/tr069/download',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({file:f,file_type:document.getElementById('ft').value})})).json();
  document.getElementById('pfst').textContent=d.ok?('queued Download of '+d.url):'failed';refresh();}
refresh();loadFiles();setInterval(refresh,4000);
</script>"""


class _Handler(BaseHTTPRequestHandler):
    state: _State = None  # set on the server instance

    def log_message(self, *a):  # quiet
        pass

    def _send(self, code: int, body: bytes, ctype="text/html; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj: Any, code=200):
        self._send(code, json.dumps(obj).encode("utf-8"), "application/json")

    def _body(self) -> Dict:
        n = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(n) if n else b""
        try:
            return json.loads(raw or b"{}")
        except ValueError:
            return {}

    # -- GET --
    def do_GET(self):
        p = self.path.split("?", 1)[0]
        if p == "/":
            self._send(200, _page("wrice management", _LANDING))
        elif p == "/shell":
            self._send(200, _page("Device shell", _SHELL))
        elif p == "/tr069":
            self._send(200, _page("TR-069 ACS", _TR069))
        elif p == "/api/host":
            self._json({"host": self.state.device_host})
        elif p == "/api/tr069/state":
            self._json(self.state.acs.state(self._acs_url()))
        elif p.startswith("/files/"):
            self._serve_push_file(p[len("/files/"):])
        else:
            self._send(404, b"not found")

    def _serve_push_file(self, name: str):
        # Serve only a plain filename from PUSH_DIR (no traversal).
        safe = os.path.basename(name)
        fp = PUSH_DIR / safe
        if not safe or not fp.is_file():
            return self._send(404, b"no such file")
        data = fp.read_bytes()
        self._send(200, data, "application/octet-stream")

    # -- POST --
    def do_POST(self):
        p = self.path.split("?", 1)[0]
        if p == "/cwmp":
            return self._handle_cwmp()
        b = self._body()
        if p == "/api/shell/open":
            self._json(self._shell_open(b))
        elif p == "/api/shell/exec":
            self._json(self._shell_exec(b))
        elif p == "/api/shell/close":
            self._shell_close()
            self._json({"ok": True})
        elif p == "/api/shell/reboot":
            self._json(self._shell_reboot(b))
        elif p == "/api/shell/inject":
            self._json(self._shell_inject(b))
        elif p == "/api/fw/list":
            self._json(self._fw_list())
        elif p == "/api/fw/dump":
            self._json(self._fw_dump(b))
        elif p == "/api/tr069/queue":
            self.state.acs.queue(b.get("op", "get"), b.get("name", ""), b.get("value", ""))
            self._json({"ok": True})
        elif p == "/api/tr069/download":
            name = os.path.basename(b.get("file", ""))
            host = self.headers.get("Host") or f"{HOST_BIND}:{self.server.server_address[1]}"
            url = b.get("url", "") or (f"http://{host}/files/{name}" if name else "")
            size = 0
            fp = PUSH_DIR / name if name else None
            if fp and fp.is_file():
                size = fp.stat().st_size
            self.state.acs.queue_download(
                url, file_type=b.get("file_type", "1 Firmware Upgrade Image"),
                target=name, size=size)
            self._json({"ok": bool(url), "url": url, "size": size})
        elif p == "/api/tr069/files":
            self._json({"files": self._push_files()})
        else:
            self._send(404, b"not found")

    # -- shell handlers --
    def _shell_open(self, b) -> Dict:
        st = self.state
        transport = b.get("transport", "telnet")
        pw = b.get("password", "") or ""
        with st.lock:
            self._shell_close_locked()
            try:
                c = st.client()
                res = shmod.enable_shell(c, st.device_host, ssh=(transport == "ssh"))
                if not res["flagged"]:
                    return {"ok": False, "error": res["error"]}
                open_t = "ssh" if (transport == "ssh" and res["ssh_open"]) else (
                    "telnet" if res["telnet_open"] else "")
                if not open_t:
                    return {"ok": False, "needs_reboot": res["needs_reboot"],
                            "error": "daemon enabled but port not listening"}
                sh = shmod.open_shell(st.device_host, open_t, password=pw)
                banner = sh.exec("") if open_t == "telnet" else sh.exec("uname -a; id")
                st.shell, st.shell_transport = sh, open_t
                return {"ok": True, "transport": open_t, "banner": banner}
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "error": str(e)}

    def _shell_reboot(self, b) -> Dict:
        """Reliable enable: flag + reboot, wait for the port, then connect."""
        st = self.state
        transport = b.get("transport", "telnet")
        pw = b.get("password", "") or ""
        with st.lock:
            self._shell_close_locked()
            try:
                c = st.client()
                res = shmod.reboot_apply(c, st.device_host,
                                         want_ssh=(transport == "ssh"))
                if not res["transport"]:
                    return {"ok": False, "error": res["error"]}
                sh = shmod.open_shell(st.device_host, res["transport"], password=pw)
                banner = sh.exec("") if res["transport"] == "telnet" else sh.exec("uname -a; id")
                st.shell, st.shell_transport = sh, res["transport"]
                return {"ok": True, "transport": res["transport"], "banner": banner}
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "error": str(e)}

    def _shell_inject(self, b) -> Dict:
        """Fallback: live-enable via AT injection (send_at_tools)."""
        st = self.state
        transport = b.get("transport", "telnet")
        at = b.get("at", "") or ""
        pw = b.get("password", "") or ""
        with st.lock:
            self._shell_close_locked()
            try:
                c = st.client()
                res = shmod.inject_start(c, st.device_host, at,
                                         want_ssh=(transport == "ssh"))
                if not res["transport"]:
                    return {"ok": False, "error": res["error"]}
                sh = shmod.open_shell(st.device_host, res["transport"], password=pw)
                banner = sh.exec("") if res["transport"] == "telnet" else sh.exec("uname -a; id")
                st.shell, st.shell_transport = sh, res["transport"]
                return {"ok": True, "transport": res["transport"], "banner": banner}
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "error": str(e)}

    def _shell_exec(self, b) -> Dict:
        st = self.state
        with st.lock:
            if not st.shell:
                return {"ok": False, "error": "not connected"}
            try:
                return {"ok": True, "out": st.shell.exec(b.get("cmd", ""))}
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "error": str(e)}

    def _fw_list(self) -> Dict:
        st = self.state
        with st.lock:
            if not st.shell:
                return {"ok": False, "error": "connect the shell first"}
            try:
                from zlts20 import firmware as fw
                return {"ok": True, "parts": fw.read_mtd(st.shell)}
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "error": str(e)}

    def _fw_dump(self, b) -> Dict:
        import os
        st = self.state
        dev = b.get("dev", "")
        with st.lock:
            if not st.shell:
                return {"ok": False, "error": "connect the shell first"}
            try:
                from zlts20 import firmware as fw
                out_dir = os.path.join(os.path.expanduser("~"), "Desktop",
                                       "zlts20-firmware")
                os.makedirs(out_dir, exist_ok=True)
                if dev:
                    name = dev.split("/")[-1]
                    r = fw.dump_partition(st.shell, dev,
                                          os.path.join(out_dir, name + ".bin"))
                    return {"ok": True, "result": [dict(r, dev=dev)]}
                return {"ok": True, "result": fw.dump_all(st.shell, out_dir)}
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "error": str(e)}

    def _shell_close(self):
        with self.state.lock:
            self._shell_close_locked()

    def _shell_close_locked(self):
        if self.state.shell:
            try:
                self.state.shell.close()
            except Exception:  # noqa: BLE001
                pass
            self.state.shell = None

    def _push_files(self):
        try:
            PUSH_DIR.mkdir(parents=True, exist_ok=True)
            return [{"name": f.name, "size": f.stat().st_size}
                    for f in sorted(PUSH_DIR.iterdir()) if f.is_file()]
        except OSError:
            return []

    # -- cwmp --
    def _acs_url(self) -> str:
        host = self.headers.get("Host") or f"{HOST_BIND}:{self.server.server_address[1]}"
        return f"http://{host}/cwmp"

    def _handle_cwmp(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(n) if n else b""
        reply, code = self.state.acs.handle(raw)
        self.send_response(code)
        if reply:
            self.send_header("Content-Type", 'text/xml; charset="utf-8"')
            self.send_header("SOAPAction", "")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        if reply:
            self.wfile.write(reply)


class MgmtServer:
    """Threaded local server; start()/stop(); url for the browser."""

    def __init__(self, device_host: str, password: Optional[str], port: int = 8720):
        self.state = _State(device_host, password)
        self.port = port
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> str:
        if self._httpd:
            return self.url
        handler = type("H", (_Handler,), {"state": self.state})
        # bind 0.0.0.0 so the ROUTER can reach /cwmp; pages still opened via loopback
        self._httpd = ThreadingHTTPServer(("0.0.0.0", self.port), handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self.url

    def stop(self):
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None

    @property
    def url(self) -> str:
        return f"http://{HOST_BIND}:{self.port}"
