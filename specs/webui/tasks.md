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

## Backlog (candidate webui errors - review, do not assume)

- [ ] `_TR069` `esc()` escapes only & and < , not > . Confirm no context needs > escaped;
      the other views escape & < > . Low risk (attribute values use quotes), but align.
- [ ] `_LANDING` cards omit Unlock and Files, while the sidebar lists all seven views.
      Decide: add the two cards, or leave the landing as a curated subset.
- [ ] `_DEVICE` `setApn()` reads inputs via bare id-as-global (`apn_name.value`).
      Works in browsers but fragile; prefer `document.getElementById` for consistency
      with the rest of the file.
- [ ] `_FILES` dir-first sort relies on boolean subtraction (`!!b.dir - !!a.dir`).
      Works, but make the comparator explicit.

## How to continue in a new chat (cheap)

1. Open the repo folder; read specs/webui/spec.md, plan.md, tasks.md ONLY.
2. Pick a task. Read just that view's `_NAME` template + its handler.
3. Edit, validate (python ast + `python3 specs/webui/check.py` then node --check),
   commit with a lowercase area prefix, push. No attribution, author sirbits only.
