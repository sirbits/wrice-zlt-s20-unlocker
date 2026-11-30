"""Local management server the app hosts (console views too big for the window).

Runs a tiny HTTP server on 127.0.0.1 (bound 0.0.0.0 so the CPE can reach /cwmp)
and opens the shell / TR-069 consoles in the user's browser. Stdlib only, offline.

Routes:
  GET  /                 landing
  GET  /shell            interactive device-shell console
  GET  /tr069            full CWMP ACS console
  GET  /ws/tr069         WebSocket: real-time ACS state push (polling fallback)
  POST /api/login        store the device admin password for web-API ops
  POST /api/shell/*      open/exec/raw/close/reboot/inject
  POST /api/fw/*         list/dump firmware partitions over the shell
  GET  /api/tr069/state  ACS state (JSON)
  POST /api/tr069/*      queue (every RPC) / download / connreq / clear / setacs
  POST /cwmp             the CWMP endpoint the CPE posts to
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional

from zlts20.client import ZltClient
from zlts20 import shell as shmod
from zlts20 import acs as acsmod

HOST_BIND = "127.0.0.1"
PUSH_DIR = Path(__file__).resolve().parent / "push-files"
VENDOR_DIR = Path(__file__).resolve().parent / "web" / "vendor"
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class _State:
    def __init__(self, device_host: str, password: Optional[str]):
        self.device_host = device_host
        self.password = password
        self.lock = threading.Lock()
        self.shell = None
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

    def logged_client(self) -> ZltClient:
        """A client guaranteed logged in (raises on bad password)."""
        from zlts20 import devices
        c = ZltClient(self.device_host, timeout=6.0)
        wc = devices.read_web_config(c)
        enc = True if wc.password_encode in (None, True) else wc.password_encode
        pw = self.password if self.password is not None else "admin"
        c.login(pw, encode=enc)
        return c


def _page(title: str, body: str) -> bytes:
    nav = ('<div class="topbar"><span class="brand">wrice <b>//</b> ZLT S20</span>'
           '<nav><a href="/shell"%s>shell</a><a href="/tr069"%s>tr-069</a></nav></div>'
           % (' class="on"' if "shell" in title.lower() else "",
              ' class="on"' if "069" in title or "ACS" in title else ""))
    html = ('<!doctype html><html><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>%s</title>%s</head><body>%s%s</body></html>'
            % (title, _CSS, nav, body))
    return html.encode("utf-8")


def _ws_send(sock, data, op=None) -> None:
    """Send one WebSocket frame. str -> text (0x1), bytes -> binary (0x2)."""
    if isinstance(data, str):
        b = data.encode("utf-8"); op = op or 0x1
    else:
        b = bytes(data); op = op or 0x2
    hdr = bytearray([0x80 | op])
    n = len(b)
    if n < 126:
        hdr.append(n)
    elif n < 65536:
        hdr.append(126); hdr += struct.pack(">H", n)
    else:
        hdr.append(127); hdr += struct.pack(">Q", n)
    sock.sendall(bytes(hdr) + b)


def _ws_recv_frame(sock, buf):
    """Read one client WebSocket frame from `sock`, buffering partial reads in
    the bytearray `buf` across calls. Returns (opcode, unmasked_payload), or
    (0x8, b"") when the peer closed, or None on an idle timeout."""
    closed = [False]

    def need(k):
        while len(buf) < k:
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                return False
            except OSError:
                closed[0] = True
                return False
            if not chunk:
                closed[0] = True
                return False
            buf.extend(chunk)
        return True

    def fail():
        return (0x8, b"") if closed[0] else None

    if not need(2):
        return fail()
    op = buf[0] & 0x0f
    masked = buf[1] & 0x80
    ln = buf[1] & 0x7f
    idx = 2
    if ln == 126:
        if not need(4):
            return fail()
        ln = struct.unpack(">H", bytes(buf[2:4]))[0]; idx = 4
    elif ln == 127:
        if not need(10):
            return fail()
        ln = struct.unpack(">Q", bytes(buf[2:10]))[0]; idx = 10
    total = idx + (4 if masked else 0) + ln
    if not need(total):
        return fail()
    mask = bytes(buf[idx:idx + 4]) if masked else b"\x00\x00\x00\x00"
    off = idx + (4 if masked else 0)
    payload = bytearray(buf[off:off + ln])
    if masked:
        for i in range(ln):
            payload[i] ^= mask[i & 3]
    del buf[:total]
    return op, bytes(payload)


def _telnet_filter(data: bytearray, devsock) -> bytes:
    """Strip telnet IAC sequences from device->client bytes, refusing every
    option (so the daemon gives a plain cooked PTY). Writes WONT/DONT replies
    back to `devsock`."""
    out = bytearray()
    i, n = 0, len(data)
    while i < n:
        c = data[i]
        if c == 255 and i + 1 < n:  # IAC
            cmd = data[i + 1]
            if cmd in (253, 251) and i + 2 < n:  # DO / WILL -> refuse
                opt = data[i + 2]
                resp = 252 if cmd == 253 else 254  # WONT / DONT
                try:
                    devsock.sendall(bytes([255, resp, opt]))
                except OSError:
                    pass
                i += 3; continue
            if cmd in (254, 252) and i + 2 < n:  # DONT / WONT -> consume
                i += 3; continue
            if cmd == 250:  # SB ... IAC SE
                j = data.find(b"\xff\xf0", i)
                i = (j + 2) if j != -1 else n; continue
            if cmd == 255:  # escaped 0xff
                out.append(255); i += 2; continue
            i += 2; continue
        out.append(c); i += 1
    return bytes(out)


_CSS = r"""<style>
:root{--bg:#161a20;--panel:#1f252d;--panel2:#1a1f26;--line:#3a434f;--line2:#4e5a68;
--ink:#e4e8ed;--ink2:#ffffff;--muted:#a6b1bd;--accent:#64d8c6;--accentdim:#17211f;
--ok:#78dd98;--bad:#f0a0a0;--warn:#edcf8a;
--mono:"Cascadia Mono","JetBrains Mono","Consolas",ui-monospace,monospace;
--sans:"Inter","Segoe UI",system-ui,sans-serif}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);font:14px/1.6 var(--mono);color:var(--ink);min-height:100vh}
.wrap{max-width:1000px;margin:0 auto;padding:0 20px 56px}
.topbar{position:sticky;top:0;z-index:5;display:flex;align-items:center;gap:14px;
padding:9px 16px;margin:0 -16px 16px;background:var(--bg);border-bottom:1px solid var(--line)}
.brand{font:600 13px var(--mono);color:var(--ink2);letter-spacing:.5px}.brand b{color:var(--muted)}
.topbar nav{display:flex;gap:2px;margin-left:auto}
.topbar nav a{font:600 13px var(--mono);color:var(--ink);text-decoration:none;padding:5px 11px;border:1px solid transparent}
.topbar nav a:hover{color:var(--ink2);border-color:var(--line)}
.topbar nav a.on{color:var(--ink2);border-color:var(--line2);background:var(--panel)}
h1{font:600 16px/1.2 var(--mono);margin:14px 0 4px;color:var(--ink2);letter-spacing:.3px}
h3{font:600 12px var(--mono);margin:0 0 10px;color:var(--ink2);text-transform:uppercase;letter-spacing:1px}
.sub{color:var(--muted);margin:0 0 14px;font-size:13px}
.card{background:var(--panel);border:1px solid var(--line);padding:16px;margin:12px 0}
.card.pad0{padding:0}
.row{display:flex;gap:7px;align-items:center;flex-wrap:wrap}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:10px}
@media(max-width:720px){.grid{grid-template-columns:1fr}}
a.btn,button,input,select,textarea{font:inherit}
button,a.btn{background:#2b333d;color:var(--ink2);border:1px solid var(--line2);
padding:7px 13px;cursor:pointer;text-decoration:none;display:inline-block;font-weight:600;font-size:13px}
button:hover,a.btn:hover{background:#353f4b;border-color:#5a6676}
button.pri{background:#1d3b36;border-color:var(--accent);color:#bff3ea}
button.pri:hover{background:#244a43}
button.danger{color:#cf9c9c;border-color:#4a3030}button.danger:hover{background:#231a1a}
button:disabled{opacity:.4;cursor:default}
input,select,textarea{border:1px solid var(--line2);padding:7px 10px;background:#0c1014;color:var(--ink2);font-size:13px}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--accent)}
input{min-width:150px}input::placeholder,textarea::placeholder{color:#6c7784}
label{font-size:12px;color:var(--muted);font-weight:600;text-transform:uppercase;letter-spacing:.5px}
pre,#term{background:#060708;color:#b7c0b9;border:1px solid var(--line);padding:11px;
font:12.5px/1.5 var(--mono);white-space:pre-wrap;word-break:break-word;overflow:auto}
#term{height:52vh;cursor:text}
#term .pfx{color:var(--accent)}#term .er{color:var(--bad)}#term .mut{color:var(--muted)}
.termline{display:flex;gap:8px;align-items:center;background:#060708;border:1px solid var(--line);padding:5px 10px;margin-top:8px}
.termline .ps{color:var(--accent);font:13px var(--mono)}
.termline input{flex:1;font-family:var(--mono);border:none;background:transparent;padding:4px 0;min-width:0}
.termline input:focus{border:none}
.tag{font:600 11px var(--mono);padding:2px 7px;background:#0e1316;color:var(--accent);border:1px solid var(--line2)}
.ok{color:var(--ok)}.bad{color:var(--bad)}.warn{color:var(--warn)}.mut{color:var(--muted)}
table{width:100%;border-collapse:collapse;font-size:13px}
td,th{border-bottom:1px solid var(--line);padding:6px 10px;text-align:left;vertical-align:top}
th{color:var(--muted);font-weight:600;text-transform:uppercase;font-size:11px;letter-spacing:.5px;position:sticky;top:0;background:var(--panel)}
tr:hover td{background:#283039}
code{font-family:var(--mono);background:#11161b;color:#cdd6de;padding:1px 6px;border:1px solid var(--line2)}
.scroll{max-height:46vh;overflow:auto}
details summary{color:var(--muted);cursor:pointer}
.kbd{font:11px var(--mono);background:#0e1215;border:1px solid var(--line2);padding:1px 5px;color:var(--muted)}
.pill{display:inline-block;font:600 10px var(--mono);padding:2px 7px;border:1px solid var(--line2);color:var(--muted)}
::-webkit-scrollbar{width:10px;height:10px}::-webkit-scrollbar-thumb{background:#1c2127}::-webkit-scrollbar-track{background:transparent}
</style>"""

_LANDING = r"""<div class="wrap"><div class="topbar"><span class="brand">wrice <b>//</b> ZLT S20</span><nav><a href="/shell">shell</a><a href="/tr069">tr-069</a></nav></div><h1>Device console</h1><p class="sub">Local operator console for the parts that do not fit the app window. Everything is served locally.</p><div class="grid"><a class="card" href="/shell" style="text-decoration:none;color:inherit"><h3>Device shell</h3><p class="sub" style="margin:0">Root telnet/SSH, firmware dump, on-box nv/TR-069.</p></a><a class="card" href="/tr069" style="text-decoration:none;color:inherit"><h3>TR-069 / ACS</h3><p class="sub" style="margin:0">Full CWMP ACS: every RPC, data-model browser, point-at-ACS.</p></a></div></div>"""

_SHELL = r"""<div class="wrap"><h1>Device shell</h1>
<p class="sub">Real interactive root terminal to <span class="tag" id="host">...</span>,
raw-bridged to the on-box telnet daemon over a WebSocket. The daemon is enabled
the official way (telnetdEnable flag) before connecting - no injection. Type
inline: keys, control chars and full-screen TUIs (vi/top) all pass through.</p>
<div class="card pad0" style="padding:12px">
<div class="row" style="justify-content:space-between;margin-bottom:10px">
<div class="row"><span class="pill" id="connpill">offline</span><span id="st" class="sub"></span></div>
<div><button class="pri" id="recon" onclick="connect()">Reconnect</button>
<button onclick="term.reset()">Clear</button></div></div>
<div id="term" style="height:60vh;padding:6px;border:1px solid var(--line);background:#060708"></div></div>
<div class="card"><div class="row" style="justify-content:space-between"><h3 style="margin:0">Firmware</h3>
<div><button onclick="fwList()">List partitions</button>
<button onclick="fwDump('')">Dump all to Desktop</button></div></div>
<span id="fwst" class="sub"></span><table id="fwtbl"></table></div>
</div>
<link rel="stylesheet" href="/vendor/xterm.css">
<script src="/vendor/xterm.js"></script>
<script src="/vendor/xterm-addon-fit.js"></script>
<script>
var term=new Terminal({cursorBlink:true,scrollback:5000,
  fontFamily:'"Cascadia Mono","JetBrains Mono","Consolas",monospace',fontSize:13,
  theme:{background:'#060708',foreground:'#b7c0b9',cursor:'#9aa7a0',selectionBackground:'#263040'}});
var fit=new FitAddon.FitAddon();term.loadAddon(fit);
term.open(document.getElementById('term'));
function doFit(){try{fit.fit();}catch(e){}}
doFit();window.addEventListener('resize',doFit);
var WS=null;
function setConn(on,txt){var p=document.getElementById('connpill');p.textContent=txt||(on?'connected':'offline');p.style.color=on?'var(--ok)':'var(--muted)';}
function connect(){
  if(WS){try{WS.close();}catch(e){}WS=null;}
  var st=document.getElementById('st');st.textContent=' enabling daemon + connecting...';setConn(false,'connecting');
  var ws=new WebSocket((location.protocol==='https:'?'wss':'ws')+'://'+location.host+'/ws/shell');
  ws.binaryType='arraybuffer';WS=ws;
  ws.onopen=function(){setConn(true,'connected');st.textContent='';doFit();term.focus();};
  ws.onmessage=function(e){if(typeof e.data==='string')term.write(e.data);else term.write(new Uint8Array(e.data));};
  ws.onclose=function(){setConn(false,'offline');if(WS===ws)WS=null;};
  ws.onerror=function(){st.innerHTML=' <span class=bad>websocket error</span>';};
}
term.onData(function(d){if(WS&&WS.readyState===1)WS.send(d);});
connect();
async function post(u,b){var r=await fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})});return r.json();}
async function ensureLineShell(){var d=await post('/api/shell/open',{transport:'telnet'});return d.ok;}
async function fwList(){var s=document.getElementById('fwst');s.textContent=' opening line shell...';
  if(!await ensureLineShell()){s.textContent=' could not open line shell';return;}
  s.textContent=' reading...';var d=await post('/api/fw/list',{});if(!d.ok){s.textContent=' '+(d.error||'failed');return;}
  s.textContent=' '+d.parts.length+' partitions';var t='<tr><th>Device</th><th>Name</th><th>Size</th><th></th></tr>';
  d.parts.forEach(function(p){t+='<tr><td><code>'+p.dev+'</code></td><td>'+p.name+'</td><td>'+(p.size/1024).toFixed(0)+' KB</td>'+
    '<td><button onclick="fwDump(\''+p.dev+'\')">Dump</button></td></tr>';});
  document.getElementById('fwtbl').innerHTML=t;}
async function fwDump(dev){var s=document.getElementById('fwst');s.textContent=' opening line shell...';
  if(!await ensureLineShell()){s.textContent=' could not open line shell';return;}
  s.textContent=' dumping '+(dev||'all')+'...';
  var d=await post('/api/fw/dump',{dev:dev});if(!d.ok){s.textContent=' '+(d.error||'failed');return;}
  s.textContent=' saved: '+d.result.map(function(r){return r.error?(r.dev+' ERR'):(r.dev+' '+(r.bytes/1024).toFixed(0)+'KB');}).join(', ');}
fetch('/api/host').then(r=>r.json()).then(d=>document.getElementById('host').textContent=d.host);
</script>"""

_TR069 = r"""<div class="wrap"><h1>TR-069 / CWMP ACS</h1>
<p class="sub">Full ACS. Point the CPE's <code>ManagementServer.URL</code> at
<code id="acs">...</code> (on this unit via the shell: <code>nv set tr069_ServerURL</code>),
or press <b>Connection Request</b> below to make it connect now.</p>

<div class="card"><div class="row" style="justify-content:space-between">
<div><span class="pill">ACS</span> <code id="acs2">...</code></div>
<div class="row"><input id="cru" placeholder="CR user" style="min-width:90px">
<input id="crp" type="password" placeholder="CR pass" style="min-width:90px">
<button class="pri" onclick="connReq()">Connection Request</button></div></div>
<div id="crst" class="sub" style="margin-top:6px"></div></div>

<div class="card"><h3>Point this device at the ACS &mdash; web API, no shell</h3>
<p class="sub">Uses the firmware's hidden <code>setTR069Config</code> goform (handled by
goahead, not shown in the stock UI). Sets <code>tr069_ServerURL</code> to this ACS and
enables TR-069; a reboot (or a shell <code>netcwmpd</code> restart) applies it. Signed in
through the desktop app.</p>
<div class="row">
<input id="seturl" placeholder="ACS URL (blank = this ACS)" style="min-width:300px">
<button class="pri" onclick="pointAcs()">Set ACS on device</button>
<span id="setst" class="sub"></span></div>
<div id="devcfg" class="sub" style="margin-top:6px"></div></div>

<div class="grid">
<div class="card"><h3>Last Inform</h3>
<div id="inform" class="sub">No device has connected yet.</div>
<div id="rpcm" class="sub" style="margin-top:6px"></div></div>
<div class="card"><h3>Operation result log</h3>
<div id="results" class="scroll" style="font:12px var(--mono)"></div></div>
</div>

<div class="card"><div class="row" style="justify-content:space-between">
<h3 style="margin:0">Data model <span class="pill" id="pcount"></span></h3>
<input id="filter" placeholder="filter parameters..." oninput="renderParams()" style="min-width:200px"></div>
<div class="scroll"><table id="params"></table></div></div>

<div class="card"><h3>Queue an RPC</h3>
<div class="row"><select id="op" onchange="opChange()">
<option value="get">GetParameterValues</option>
<option value="set">SetParameterValues</option>
<option value="getnames">GetParameterNames</option>
<option value="getattrs">GetParameterAttributes</option>
<option value="setattrs">SetParameterAttributes</option>
<option value="add">AddObject</option>
<option value="delete">DeleteObject</option>
<option value="upload">Upload</option>
<option value="schedule">ScheduleInform</option>
<option value="methods">GetRPCMethods</option>
<option value="reboot">Reboot</option>
<option value="factory">FactoryReset</option>
</select>
<input id="pname" list="paramlist" placeholder="Parameter / object name" style="min-width:330px">
<input id="pval" list="vallist" placeholder="Value" style="display:none">
<select id="ptype" style="display:none">
<option value="string">string</option><option value="unsignedInt">unsignedInt</option>
<option value="int">int</option><option value="boolean">boolean</option><option value="dateTime">dateTime</option></select>
<select id="pnotif" style="display:none"><option value="0">Notification 0 (off)</option>
<option value="1">1 (passive)</option><option value="2" selected>2 (active)</option></select>
<label id="nextlbl" style="display:none"><input type="checkbox" id="pnext" checked> NextLevel</label>
<input id="pnum" type="number" value="5" style="display:none;max-width:90px">
<select id="pft" style="display:none">
<option value="1 Vendor Configuration File">1 Vendor Configuration File</option>
<option value="2 Vendor Log File">2 Vendor Log File</option></select>
<button class="pri" onclick="queueOp()">Queue</button>
<button onclick="clearPending()">Clear queue</button></div>
<datalist id="paramlist"></datalist><datalist id="vallist"></datalist>
<div id="q" class="sub" style="margin-top:8px"></div></div>

<div class="card"><h3>Push a file (Download RPC)</h3>
<p class="sub">Drop a file in <code>gui/push-files/</code>, then queue a Download: the CPE
fetches it from this ACS and applies it as root. Push busybox/config/firmware - no CGI.</p>
<div class="row"><select id="pf"></select>
<select id="ft"><option value="1 Firmware Upgrade Image">1 Firmware Upgrade Image</option>
<option value="3 Vendor Configuration File">3 Vendor Configuration File</option>
<option value="2 Web Content">2 Web Content</option></select>
<button onclick="pushFile()">Queue Download</button></div>
<div id="pfst" class="sub" style="margin-top:6px"></div></div>
</div>
<script>
var PARAMS={},CRURL='';
var PRESET=["InternetGatewayDevice.ManagementServer.URL",
"InternetGatewayDevice.ManagementServer.PeriodicInformInterval",
"InternetGatewayDevice.ManagementServer.PeriodicInformEnable",
"InternetGatewayDevice.ManagementServer.ConnectionRequestURL",
"InternetGatewayDevice.DeviceInfo.","InternetGatewayDevice.DeviceInfo.SerialNumber",
"InternetGatewayDevice.DeviceInfo.SoftwareVersion","InternetGatewayDevice.DeviceInfo.UpTime",
"InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANIPConnection.1.ExternalIPAddress",
"InternetGatewayDevice.LANDevice.1.WLANConfiguration.1.SSID",
"InternetGatewayDevice.LANDevice.1.WLANConfiguration.1.KeyPassphrase","InternetGatewayDevice."];
function esc(s){return (s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;');}
async function post(u,b){var r=await fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})});return r.json();}
function fillDatalist(){var keys=Object.keys(PARAMS).concat(PRESET);
  var seen={},out='';keys.forEach(function(k){if(k&&!seen[k]){seen[k]=1;out+='<option value="'+esc(k)+'">';}});
  document.getElementById('paramlist').innerHTML=out;}
function renderParams(){var f=(document.getElementById('filter').value||'').toLowerCase();
  var t='<tr><th>Parameter</th><th>Value</th></tr>',n=0;
  Object.keys(PARAMS).sort().forEach(function(k){if(f&&k.toLowerCase().indexOf(f)<0)return;n++;
    t+='<tr><td><code class="pk" style="cursor:pointer" onclick="pick(\''+esc(k).replace(/'/g,"")+'\')">'+esc(k)+'</code></td><td>'+esc(PARAMS[k])+'</td></tr>';});
  document.getElementById('params').innerHTML=t;document.getElementById('pcount').textContent=n+' params';}
function pick(k){document.getElementById('pname').value=k;
  if(document.getElementById('op').value==='set'&&PARAMS[k]!=null)document.getElementById('pval').value=PARAMS[k];
  document.getElementById('vallist').innerHTML=PARAMS[k]!=null?'<option value="'+esc(PARAMS[k])+'">':'';}
function opChange(){var op=document.getElementById('op').value;
  function show(id,on){document.getElementById(id).style.display=on?'':'none';}
  var needName=['get','set','getnames','getattrs','setattrs','add','delete'].indexOf(op)>=0;
  show('pname',needName||op==='upload');show('pval',op==='set');show('ptype',op==='set');
  show('pnotif',op==='setattrs');show('nextlbl',op==='getnames');show('pnum',op==='schedule');show('pft',op==='upload');
  var ph={get:'Parameter name(s), comma-separated',set:'Parameter name',getnames:'Path (blank = root)',
    getattrs:'Parameter name',setattrs:'Parameter name',add:'Object name (ends with .)',delete:'Object instance (ends with .)',
    upload:'Upload URL (http://...)'};
  document.getElementById('pname').placeholder=ph[op]||'';}
async function queueOp(){var op=document.getElementById('op').value;
  var b={op:op,name:document.getElementById('pname').value,value:document.getElementById('pval').value,
    type:document.getElementById('ptype').value,notification:document.getElementById('pnotif').value,
    next:document.getElementById('pnext').checked,delay:document.getElementById('pnum').value,
    file_type:document.getElementById('pft').value,url:document.getElementById('pname').value};
  if(op==='get')b.names=b.name.split(',').map(s=>s.trim()).filter(Boolean);
  await post('/api/tr069/queue',b);refresh();}
async function clearPending(){await post('/api/tr069/clear',{});refresh();}
async function loadDevCfg(){var d=await post('/api/tr069/devcfg',{});var e=document.getElementById('devcfg');
  if(!d.ok){e.innerHTML='<span class=mut>current device config unavailable (sign in on the app)</span>';return;}
  // auto-fill CR creds + current ACS url so the user does not have to know them
  if(d.cr_user&&!document.getElementById('cru').value)document.getElementById('cru').value=d.cr_user;
  if(d.cr_pass&&!document.getElementById('crp').value)document.getElementById('crp').value=d.cr_pass;
  if(d.server_url)document.getElementById('seturl').placeholder='current: '+d.server_url;
  e.innerHTML='<span class=mut>device: tr069_ServerURL='+esc(d.server_url||'(unset)')+' &middot; interval='+esc(d.interval||'?')+'s &middot; CR user='+esc(d.cr_user||'(none)')+'</span>';}
async function pointAcs(){var s=document.getElementById('setst');s.textContent=' setting...';
  var d=await post('/api/tr069/setacs',{url:document.getElementById('seturl').value});
  if(d.ok){s.innerHTML=' <span class=ok>set tr069_ServerURL = '+esc(d.url)+' (reboot or restart netcwmpd to apply)</span>';loadDevCfg();}
  else s.innerHTML=' <span class=bad>'+esc(d.error||'failed')+'</span>';}
async function connReq(){var s=document.getElementById('crst');s.textContent='sending connection request...';
  var d=await post('/api/tr069/connreq',{username:document.getElementById('cru').value,password:document.getElementById('crp').value});
  s.innerHTML=d.ok?('<span class=ok>CPE accepted ('+d.status+') - it should Inform now</span>'):('<span class=bad>'+esc(d.error||('status '+d.status))+'</span>');
  setTimeout(refresh,1500);}
async function refresh(){var d=await (await fetch('/api/tr069/state')).json();
  document.getElementById('acs').textContent=d.acs_url;document.getElementById('acs2').textContent=d.acs_url;
  CRURL=d.cr_url||'';
  if(d.inform)document.getElementById('inform').innerHTML='<b style="color:var(--ink2)">'+esc(d.inform.oui)+'</b> '+esc(d.inform.product||'')+' SN <code>'+esc(d.inform.serial)+'</code> &middot; '+esc(d.inform.event);
  document.getElementById('rpcm').innerHTML=d.rpc_methods&&d.rpc_methods.length?('CPE RPCs: '+d.rpc_methods.map(esc).join(', ')):'';
  PARAMS=d.params||{};fillDatalist();renderParams();
  document.getElementById('q').innerHTML=d.pending.length?('Pending: '+d.pending.map(p=>'<code>'+p.op+(p.detail?' '+esc(p.detail):'')+'</code>').join(' ')):'No pending operations.';
  var r=d.results.slice().reverse().map(function(x){return '<div class="'+(x.ok?'ok':'bad')+'">'+esc(x.rpc)+' &mdash; '+esc(x.detail)+'</div>';}).join('');
  document.getElementById('results').innerHTML=r||'<span class=mut>no operations yet</span>';}
async function loadFiles(){var d=await (await fetch('/api/tr069/files',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})).json();
  var s=d.files.map(f=>'<option value="'+esc(f.name)+'">'+esc(f.name)+' ('+(f.size/1024).toFixed(0)+' KB)</option>').join('');
  document.getElementById('pf').innerHTML=s||'<option value="">(drop files in gui/push-files/)</option>';}
async function pushFile(){var f=document.getElementById('pf').value;if(!f){document.getElementById('pfst').textContent='no file selected';return;}
  var d=await post('/api/tr069/download',{file:f,file_type:document.getElementById('ft').value});
  document.getElementById('pfst').textContent=d.ok?('queued Download of '+d.url):'failed';refresh();}
var WSOK=false;
function connectWS(){try{
  var ws=new WebSocket((location.protocol==='https:'?'wss':'ws')+'://'+location.host+'/ws/tr069');
  ws.onopen=function(){WSOK=true;};
  ws.onmessage=function(){refresh();};
  ws.onclose=function(){WSOK=false;setTimeout(connectWS,3000);};
  ws.onerror=function(){try{ws.close();}catch(e){}};
}catch(e){WSOK=false;}}
opChange();refresh();loadFiles();loadDevCfg();connectWS();
setInterval(function(){if(!WSOK)refresh();},4000);  // poll only if WS is down
</script>"""

class _Handler(BaseHTTPRequestHandler):
    state: _State = None

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj).encode("utf-8"), "application/json")

    def _body(self):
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
        elif p == "/ws/tr069":
            self._ws_tr069()
        elif p == "/ws/shell":
            self._ws_shell()
        elif p.startswith("/vendor/"):
            self._serve_vendor(p[len("/vendor/"):])
        elif p == "/api/host":
            self._json({"host": self.state.device_host})
        elif p == "/api/tr069/state":
            self._json(self.state.acs.state(self._acs_url()))
        elif p.startswith("/files/"):
            self._serve_push_file(p[len("/files/"):])
        else:
            self._send(404, b"not found")

    def _ws_tr069(self):
        key = self.headers.get("Sec-WebSocket-Key")
        if not key:
            return self._send(400, b"expected websocket")
        acc = base64.b64encode(hashlib.sha1((key + _WS_GUID).encode()).digest()).decode()
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", acc)
        self.end_headers()
        try:
            self.wfile.flush()
        except OSError:
            return
        sock = self.connection
        sock.settimeout(1.0)
        last = None
        try:
            while True:
                st = self.state.acs.state(self._acs_url())
                sig = (len(st["results"]), len(st["params"]), str(st["inform"]), len(st["pending"]))
                if sig != last:
                    _ws_send(sock, "x")
                    last = sig
                try:
                    data = sock.recv(64)
                    if not data:
                        break
                    if (data[0] & 0x0f) == 0x08:  # client close frame
                        break
                except socket.timeout:
                    pass
        except OSError:
            pass

    def _serve_vendor(self, name):
        safe = os.path.basename(name)
        fp = VENDOR_DIR / safe
        if not safe or not fp.is_file():
            return self._send(404, b"no such file")
        ct = ("text/css" if safe.endswith(".css")
              else "application/javascript" if safe.endswith(".js")
              else "application/octet-stream")
        self._send(200, fp.read_bytes(), ct + "; charset=utf-8")

    def _ws_shell(self):
        """Raw-bridge an xterm front-end to the device telnet daemon. Enables
        the daemon the official way first, then pumps bytes both directions
        (device->ws in a reader thread, ws->device in this handler)."""
        key = self.headers.get("Sec-WebSocket-Key")
        if not key:
            return self._send(400, b"expected websocket")
        acc = base64.b64encode(hashlib.sha1((key + _WS_GUID).encode()).digest()).decode()
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", acc)
        self.end_headers()
        try:
            self.wfile.flush()
        except OSError:
            return
        wsock = self.connection
        send_lock = threading.Lock()

        def wsend(data):
            with send_lock:
                try:
                    _ws_send(wsock, data)
                except OSError:
                    pass

        host = self.state.device_host
        try:
            res = shmod.enable_shell(self.state.client(), host)
            port = res.get("telnet_port") or shmod.first_open(host, shmod.TELNET_PORTS)
        except Exception as e:  # noqa: BLE001
            wsend("\r\n[shell] enable failed: %s\r\n" % e)
            return
        if not port:
            tail = " (reboot to apply)" if res.get("needs_reboot") else ""
            wsend("\r\n[shell] telnet daemon not listening%s\r\n" % tail)
            return
        try:
            dev = socket.create_connection((host, port), timeout=6.0)
        except OSError as e:
            wsend("\r\n[shell] connect %s:%d failed: %s\r\n" % (host, port, e))
            return
        wsend("\r\n[shell] connected %s:%d (telnet, raw PTY)\r\n" % (host, port))

        stop = threading.Event()

        def pump():
            dev.settimeout(1.0)
            try:
                while not stop.is_set():
                    try:
                        data = dev.recv(4096)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    if not data:
                        break
                    clean = _telnet_filter(bytearray(data), dev)
                    if clean:
                        wsend(clean)
            finally:
                stop.set()
                wsend("\r\n[shell] session closed\r\n")
                with send_lock:
                    try:
                        _ws_send(wsock, b"", op=0x8)  # close frame
                    except OSError:
                        pass

        reader = threading.Thread(target=pump, daemon=True)
        reader.start()

        wsock.settimeout(1.0)
        buf = bytearray()
        try:
            while not stop.is_set():
                frame = _ws_recv_frame(wsock, buf)
                if frame is None:
                    continue
                op, payload = frame
                if op == 0x8:  # client close
                    break
                if op == 0x9:  # ping -> pong
                    with send_lock:
                        try:
                            _ws_send(wsock, payload, op=0xA)
                        except OSError:
                            break
                    continue
                if op in (0x0, 0x1, 0x2) and payload:
                    try:
                        dev.sendall(payload)
                    except OSError:
                        break
        except OSError:
            pass
        finally:
            stop.set()
            try:
                dev.close()
            except OSError:
                pass

    def _serve_push_file(self, name):
        safe = os.path.basename(name)
        fp = PUSH_DIR / safe
        if not safe or not fp.is_file():
            return self._send(404, b"no such file")
        self._send(200, fp.read_bytes(), "application/octet-stream")

    # -- POST --
    def do_POST(self):
        p = self.path.split("?", 1)[0]
        if p == "/cwmp":
            return self._handle_cwmp()
        b = self._body()
        if p == "/api/login":
            self.state.password = b.get("password", "") or ""
            self._json({"ok": True})
        elif p == "/api/shell/open":
            self._json(self._shell_open(b))
        elif p == "/api/shell/exec":
            self._json(self._shell_exec(b))
        elif p == "/api/shell/raw":
            self._json(self._shell_raw(b))
        elif p == "/api/shell/close":
            self._shell_close(); self._json({"ok": True})
        elif p == "/api/shell/reboot":
            self._json(self._shell_reboot(b))
        elif p == "/api/shell/inject":
            self._json(self._shell_inject(b))
        elif p == "/api/fw/list":
            self._json(self._fw_list())
        elif p == "/api/fw/dump":
            self._json(self._fw_dump(b))
        elif p == "/api/tr069/queue":
            self._json(self._tr069_queue(b))
        elif p == "/api/tr069/clear":
            self.state.acs.clear_pending(); self._json({"ok": True})
        elif p == "/api/tr069/connreq":
            self._json(self._tr069_connreq(b))
        elif p == "/api/tr069/setacs":
            self._json(self._tr069_setacs(b))
        elif p == "/api/tr069/devcfg":
            self._json(self._tr069_devcfg())
        elif p == "/api/tr069/download":
            self._json(self._tr069_download(b))
        elif p == "/api/tr069/files":
            self._json({"files": self._push_files()})
        else:
            self._send(404, b"not found")

    # -- tr069 handlers --
    def _tr069_queue(self, b):
        a = self.state.acs
        op = b.get("op", "get")
        try:
            if op == "get":
                a.queue_get(b.get("names") or [b.get("name", "")])
            elif op == "set":
                a.queue_set([(b.get("name", ""), b.get("value", ""), b.get("type", "string"))])
            elif op == "getnames":
                a.queue_get_names(b.get("name", ""), bool(b.get("next", True)))
            elif op == "getattrs":
                a.queue_get_attrs([b.get("name", "")])
            elif op == "setattrs":
                a.queue_set_attrs(b.get("name", ""), int(b.get("notification", 2) or 2))
            elif op == "add":
                a.queue_add_object(b.get("name", ""))
            elif op == "delete":
                a.queue_delete_object(b.get("name", ""))
            elif op == "upload":
                a.queue_upload(b.get("url", ""), b.get("file_type", "1 Vendor Configuration File"))
            elif op == "reboot":
                a.queue_reboot()
            elif op == "factory":
                a.queue_factory_reset()
            elif op == "methods":
                a.queue_rpc_methods()
            elif op == "schedule":
                a.queue_schedule_inform(int(b.get("delay", 5) or 5))
            return {"ok": True}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)}

    def _tr069_setacs(self, b):
        url = (b.get("url", "") or "").strip() or self._acs_url()
        try:
            from zlts20.goforms import Writes
            c = self.state.logged_client()
            Writes(c).set_tr069_config(url, username="zlts20", password="zlts20")
            return {"ok": True, "url": url}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)}

    def _tr069_devcfg(self):
        """Read the device's current TR-069 nv (over the web API) so the GUI can
        auto-fill CR creds and show the current ACS URL - the user need not know them."""
        keys = ["tr069_ConnectionRequestUname", "tr069_ConnectionRequestPassword",
                "tr069_ServerURL", "tr069_PeriodicInformInterval", "tr069_PeriodicInformEnable"]
        try:
            c = self.state.logged_client()
            d = c.get(*keys, multi=True)
            if not isinstance(d, dict):
                d = {}
            return {"ok": True,
                    "cr_user": d.get("tr069_ConnectionRequestUname", "") or "",
                    "cr_pass": d.get("tr069_ConnectionRequestPassword", "") or "",
                    "server_url": d.get("tr069_ServerURL", "") or "",
                    "interval": d.get("tr069_PeriodicInformInterval", "") or ""}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)}

    def _tr069_connreq(self, b):
        a = self.state.acs
        cr = a.state(self._acs_url()).get("cr_url", "")
        if not cr:
            return {"ok": False, "error": "no ConnectionRequestURL yet (wait for an Inform)"}
        return a.connection_request(cr, b.get("username", ""), b.get("password", ""))

    def _tr069_download(self, b):
        name = os.path.basename(b.get("file", ""))
        host = self.headers.get("Host") or ("%s:%d" % (HOST_BIND, self.server.server_address[1]))
        url = b.get("url", "") or (("http://%s/files/%s" % (host, name)) if name else "")
        size = 0
        fp = PUSH_DIR / name if name else None
        if fp and fp.is_file():
            size = fp.stat().st_size
        self.state.acs.queue_download(url, file_type=b.get("file_type", "1 Firmware Upgrade Image"),
                                      target=name, size=size)
        return {"ok": bool(url), "url": url, "size": size}

    # -- shell handlers --
    def _shell_open(self, b):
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

    def _shell_reboot(self, b):
        st = self.state
        transport = b.get("transport", "telnet")
        pw = b.get("password", "") or ""
        with st.lock:
            self._shell_close_locked()
            try:
                c = st.client()
                res = shmod.reboot_apply(c, st.device_host, want_ssh=(transport == "ssh"))
                if not res["transport"]:
                    return {"ok": False, "error": res["error"]}
                sh = shmod.open_shell(st.device_host, res["transport"], password=pw)
                banner = sh.exec("") if res["transport"] == "telnet" else sh.exec("uname -a; id")
                st.shell, st.shell_transport = sh, res["transport"]
                return {"ok": True, "transport": res["transport"], "banner": banner}
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "error": str(e)}

    def _shell_inject(self, b):
        st = self.state
        transport = b.get("transport", "telnet")
        at = b.get("at", "") or ""
        pw = b.get("password", "") or ""
        with st.lock:
            self._shell_close_locked()
            try:
                c = st.client()
                res = shmod.inject_start(c, st.device_host, at, want_ssh=(transport == "ssh"))
                if not res["transport"]:
                    return {"ok": False, "error": res["error"]}
                sh = shmod.open_shell(st.device_host, res["transport"], password=pw)
                banner = sh.exec("") if res["transport"] == "telnet" else sh.exec("uname -a; id")
                st.shell, st.shell_transport = sh, res["transport"]
                return {"ok": True, "transport": res["transport"], "banner": banner}
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "error": str(e)}

    def _shell_exec(self, b):
        st = self.state
        with st.lock:
            if not st.shell:
                return {"ok": False, "error": "not connected"}
            try:
                return {"ok": True, "out": st.shell.exec(b.get("cmd", ""))}
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "error": str(e)}

    def _shell_raw(self, b):
        st = self.state
        with st.lock:
            sh = st.shell
            if not sh:
                return {"ok": False, "error": "not connected"}
            try:
                data = b.get("data", "")
                if hasattr(sh, "_write") and hasattr(sh, "_read"):
                    sh._write(data)
                    time.sleep(float(b.get("wait", 0.3)))
                    return {"ok": True, "out": sh._read(0.8)}
                return {"ok": True, "out": sh.exec(data)}
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "error": str(e)}

    def _fw_list(self):
        st = self.state
        with st.lock:
            if not st.shell:
                return {"ok": False, "error": "connect the shell first"}
            try:
                from zlts20 import firmware as fw
                return {"ok": True, "parts": fw.read_mtd(st.shell)}
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "error": str(e)}

    def _fw_dump(self, b):
        st = self.state
        dev = b.get("dev", "")
        with st.lock:
            if not st.shell:
                return {"ok": False, "error": "connect the shell first"}
            try:
                from zlts20 import firmware as fw
                out_dir = os.path.join(os.path.expanduser("~"), "Desktop", "zlts20-firmware")
                os.makedirs(out_dir, exist_ok=True)
                if dev:
                    name = dev.split("/")[-1]
                    r = fw.dump_partition(st.shell, dev, os.path.join(out_dir, name + ".bin"))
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
    def _acs_url(self):
        host = self.headers.get("Host") or ("%s:%d" % (HOST_BIND, self.server.server_address[1]))
        return "http://%s/cwmp" % host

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
    def __init__(self, device_host, password, port=8720):
        self.state = _State(device_host, password)
        self.port = port
        self._httpd = None
        self._thread = None

    def start(self):
        if self._httpd:
            return self.url
        handler = type("H", (_Handler,), {"state": self.state})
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
    def url(self):
        return "http://%s:%d" % (HOST_BIND, self.port)
