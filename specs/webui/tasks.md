# Web console - tasks

## Done

- [x] Shell (websocket) view layout redone: full-height flbox so the terminal
      fills the window (was a fixed 56vh box with page scroll). Header (title +
      status pill), toolbar (transport, Reconnect, Enable, link/best hint),
      terminal, footer hint bar.
- [x] Bug: the Shell "Connection" selector (Auto/WiFi/LAN/USB) sent `&method=` in
      the ws URL but `_ws_shell` never read it - dead control that implied the link
      could be switched here. Removed it; the box/link is fixed per console. Socket
      query is now `?transport=` only.
- [x] Status pill rework: single `setConn()` maps state -> {label, class} so the
      coloured dot and text can never drift apart (was setting raw colour inline;
      the "no shell" case set text out of band).
- [x] Terminal bg aligned to the panel (#0b0d10) instead of near-black (#060708).
- [x] TR-069 (websocket) view layout redone to match the shell system: status
      header with a live push pill (#acslive, reuses .connpill: live/polling/offline,
      wired to the /ws/tr069 socket), wider canvas, and two paired responsive grids
      (point-device + last-inform; data-model + result-log). All element ids and the
      RPC/preset/files JS preserved; only structure, cardheads and CSS changed.
      Replaced the "&mdash;" in the Files heading (no em dashes in committed text).
- [x] Console-wide consistency pass: shared `.view-head` header on Device, Unlock,
      Files, Firmware, Drivers and Landing (Shell/TR-069 keep their own live-status
      headers, same visual shape). Landing rebuilt to list all seven destinations
      (added Unlock + Files, which the sidebar already had).
- [x] nit: TR-069 `esc()` now escapes > as well as & < .
- [x] nit: `_DEVICE` setApn reads inputs via getElementById, not id-as-global.
- [x] nit: `_FILES` dir-first sort comparator made explicit (no boolean subtraction).

## Backlog

None open. Non-WebSocket views now share the header/grid system; the
four candidate nits are fixed (see Done).

## How to continue in a new chat (cheap)

1. Open the repo folder; read specs/webui/spec.md, plan.md, tasks.md ONLY.
2. Pick a task. Read just that view's `_NAME` template + its handler.
3. Edit, validate (python ast + `python3 specs/webui/check.py` then node --check),
   commit with a lowercase area prefix, push. No attribution, author sirbits only.

## 2026-12-04 fixes
- [x] shell: ssh connect-failure no longer loops on password; points to telnet
- [x] app: console + hidden pages open IN-APP (native webview window), never external browser
- [x] app: snapshot 2s cache stops stacked refreshes (pywebviewready+timeout+pick) hammering device
- [ ] box2 web password: separate unit + patched -> read/reset via telnet 4719 shell (not a code bug)
- [x] hidden pages: transparent reverse-proxy of the box web UI (/hidden) + dropdown
      - live render of vendor-hidden pages; native saves persist on the box
      - route discovery from device JS (vue-router/name/hash) + editable selector + fallbacks
      - bound via read_client() -> correct per box (box1 wifi / box2 rndis) and any variant
      - X-Frame-Options/CSP not relayed (renders in frame); Set-Cookie rewritten for 127.0.0.1
