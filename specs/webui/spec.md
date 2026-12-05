# Web console (webui) - spec

Source of truth for the local management console the desktop app hosts.
Read THIS before touching the console; do not re-read all of gui/server.py.
Spec-driven: a new chat reads spec.md + plan.md + tasks.md (~3 short files),
not the 3200-line server.

## What it is

gui/server.py runs a stdlib-only HTTP server on 127.0.0.1 (bound 0.0.0.0 so
the CPE can reach /cwmp). It serves a multi-view console for one ZLT S20-family
unit, chosen in the desktop app and fixed for the life of the console.

Views (server-rendered HTML template strings, one per `_NAME = r"""..."""`):
- `_LANDING` /            cards to each view
- `_DEVICE`  /device      APN, bearer, operator, band lock, antenna, login
- `_UNLOCK`  /unlock      read + clear SIM/network lock
- `_SHELL`   /shell       interactive root terminal over WebSocket  <- websocket UI
- `_FILES`   /fs          pull/push files over TFTP/wget
- `_FIRMWARE`/firmware    /proc/mtd partitions, dump to Desktop
- `_TR069`   /tr069       CWMP ACS console (WebSocket push for live state)
- `_DRIVERS` /drivers     USB driver install for this unit

WebSocket endpoints:
- `/ws/shell`  raw xterm <-> device shell bridge (telnet 4719/23, adb 5555, ssh 8357)
- `/ws/tr069`  one-way change-notification ping; client re-fetches /api/tr069/state

## Requirements / invariants (from SPEC.md + AGENTS.md)

- Device-agnostic: no hardcoded transport, link, model or IP. Discover key names,
  nv tools, ports, goform ids and daemons from the unit; fall back, never assume.
- Per-device isolation: pages, view state, buffers, caches and readings are keyed
  by (host, source_ip). Two units can share 192.168.1.1 on different links.
- The box and its link are chosen in the desktop app. The console targets that one
  box; it shows the box (read-only) and offers no box/link switcher.
- Console visual system: square corners everywhere (the app window stays rounded,
  that is separate), warm light palette, left sidebar + scrolling main column.
- Committed text: no em dashes. Commits: lowercase area prefix, terse, why over what.
  Author sirbits only, no AI/co-author/attribution of any kind.

## WebSocket shell UI - behaviour contract

- Transport is the only per-session choice (telnet | adb | ssh). The link is fixed,
  so the socket query is `?transport=<t>` ONLY. (A `method`/link param is NOT read by
  the server; sending one is dead weight - see tasks.md history.)
- `/api/shell/methods` drives the UI: `{reachable, rtt, link, recommended, has_shell,
  obtainable:{telnet,adb,ssh}, open:{...}, no_shell_reason}`. Disable transports whose
  `obtainable` is false; if `has_shell` is false, disable controls and explain in-term.
- Status pill reflects exactly one of: connecting / connected / reconnecting / offline /
  no shell. Auto-reconnect backs off, caps at 8 tries, then waits for Reconnect.
- Scrollback survives leaving/returning (sessionStorage ring, keyed by device).
- Select-to-copy; Ctrl+Shift+V or right-click to paste; Ctrl+F find.
- Terminal fills the viewport height (fit addon); no outer page scroll on this view.

## Acceptance

- Each view's inline JS passes `node --check` (see plan.md validation).
- `python3 -c "import ast; ast.parse(open('gui/server.py').read())"` is clean.
- No reference to a removed DOM id remains.
- Shell view: terminal fills the window, status pill matches socket state, only the
  transport select is present, Reconnect/Enable work.
