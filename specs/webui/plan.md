# Web console - plan (how to work on it cheaply)

## Where everything lives

All in `gui/server.py` (single file, stdlib only):
- `_CSS`        the whole stylesheet (one <style>); shell-view rules are the
               `.shellview` / `.connpill` / `.sh-*` block near the end of _CSS.
- `_page()`     wraps a view body with sidebar + CSS + persistence scripts.
- `_NAME` templates   one per view (see spec.md list).
- `_PERSIST`    per-view sessionStorage restore, keyed by device; skips #devsel.
- Handshake: `_ws_send`, `_ws_recv_frame`, `_telnet_filter`.
- Handlers: `do_GET` (routes ~line 1355), `do_POST` (~1841),
            `_ws_shell`, `_ws_tr069`, `_ws_adb`, `_ws_ssh`, `_shell_methods`.

## Cheap-iteration workflow (keeps token cost low)

1. Read spec.md + this file. Read ONLY the one `_NAME` template you are changing
   and its matching handler. Do not sweep the whole file.
2. Edit the template string in place (python splice or targeted edit).
3. Validate without a device:
   - python: `python3 -c "import ast; ast.parse(open('gui/server.py').read())"`
   - per-view JS: extract each `<script>` from the `_NAME` templates and run
     `node --check`. One-liner lives in specs/webui/check.py (run: `python3
     specs/webui/check.py` then `node --check /tmp/js_*.js`).
4. Optional visual: build a self-contained preview (inline _CSS + vendor xterm +
   the view body, stub `fetch`/`WebSocket`) and open locally. The device browser
   cannot open the Windows path directly, so previewing is optional, not required.

## WebSocket handshake notes (do not regress)

- Upgrade MUST be written as raw HTTP/1.1 101 (BaseHTTPRequestHandler defaults to
  1.0; browsers reject a 101 on 1.0). Both `_ws_shell` and `_ws_tr069` do this.
- `_ws_shell` reads only `transport` from the query. The link is fixed per console.
- telnet path logs in BEFORE handing the socket to xterm (stock telnetd on 4719
  prints "TZ login:"; attaching raw made the first keystrokes the username and the
  daemon dropped the session - the old connect/disconnect loop). Keep that order.
- `_telnet_filter` refuses all telnet options so the daemon gives a plain cooked PTY.

## Constraints to honour on every edit

- No hardcoded transport/link/model/IP; discover + fall back.
- Per-device keying for any new buffer/cache/state.
- Square corners; warm light palette; no em dashes in committed text.
