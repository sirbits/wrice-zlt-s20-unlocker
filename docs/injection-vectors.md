# Injection vectors: every goform that pastes a field into a shell

Goal: never be without a shell because one handler is missing. The unit's own
web UI names every handler it calls, so the channel list is read out of it
instead of guessed.

## Where the list comes from

The SPA loads `js/main.js`, which requires `service.js`. That file is a plain
static asset: no login, no session, no device write. Fetched from the unit:

```text
GET /js/main.js     -> require.config + module list
GET /js/service.js  -> every call the UI makes, shape:
                       {isTest:o, goformId:"NAME", field:t.field, ...}
```

`specs/webui/goforms-from-service-js.json` is the machine record of what that
fetch found (59 handlers with their fields). Re-run the same two GETs on another
variant and diff it; a build with a different `js/config/<DEVICE>/` keeps the
same service surface.

## The table

`zlts20.shell.INJECT_VECTORS`, tried in this order by `bootstrap_shell` until a
shell answers. `changes` is what the write leaves behind, because only the first
entry is inert by construction.

| # | goform | field | what it leaves behind |
|---|--------|-------|-----------------------|
| 1 | `REMOVE_WHITE_SITE` | `ids` | nothing, the id cannot exist (measured live) |
| 2 | `GOFORM_HTTPSHARE_CHECK_FILE` | `path_SD_CARD` | nothing, the handler only tests a path |
| 3 | `EDIT_HOSTNAME` | `hostname` | hostname of a mac that is not on the lan |
| 4 | `DEL_DEVICE` | `hostname` | nothing, no such client |
| 5 | `ADD_WHITE_SITE` | `site` | one whitelist row named `bootstrap` |
| 6 | `ADD_WHITE_SITE` | `name` | one whitelist row named after the command |
| 7 | `USSD_PROCESS` | `USSD_send_number` | one USSD attempt on the network |

Every value is `prefix + template % cmd`, so the single-shot chain that the DEMO
build needs still fits: `ids="1 $(a)$(b)…"`. A build that answers no handler at
all reports all seven with what each left behind, and no transport is claimed.

Candidates deliberately NOT used, though their fields reach a shell on some
builds: `SET_WIFI_SSID*` (renames the network), `SEND_SMS` (sends a real SMS),
`saveTsw`/`SAVE_TIME_LIMITED` (changes parental-control times), `SET_NETWORK`
(drops the data link). They are last-resort material for an offline unit only.

## Still unexplored

- `/cgi-bin/*` upload paths (`sys_update`, `fw_update`, `httpshare`): no path or
  exec control found from the UI, so nothing to inject through yet.
- TR-069 `Download` of a flipped config: the cleanest path of all, but gated on
  the export/restore field names, which are not pinned.
- `send_at_tools` with `url=<AT>`: reaches the vendor AT parser, not a shell, and
  the only shell-starting verb seen (`AT+ZTELNET`) runs the stock telnetd.

## Going further on a variant

1. Fetch `/js/main.js` and `/js/service.js` from the unit, grep `goformId`.
2. For each handler whose field is free text, add an entry with an inert extra
   and a `changes` line that says exactly what it writes.
3. Never add one without that line: these are real goforms, not read commands.
