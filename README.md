# zlt-s20-unlocker

Device-ownership toolkit for the **MTN HomeBox ZLT S20** LTE router
(ZTE welink firmware `S20_1.13.6`, web UI `http://192.168.1.1`).

It reads and edits the router's own configuration through the same API its web
UI uses: login, signal/band/APN reads, band lock, APN and bearer control, and
(opt-in, flagged) deeper device access. It is management tooling for hardware
**you own**.

## Honest note about speed

**This toolkit does not and cannot raise your connection speed.**

The ZLT S20's ~4-5 Mbit/s is a **core-network subscription cap** enforced by the
carrier, not by the router. It was measured, not guessed:

- The router does no shaping: `qos_enable`, `speedlimit_enable`, `ttl` are all
  empty and `data_volume_limit_switch=0` (the toolkit can show you this:
  `zlts20 get qos_enable speedlimit_enable ttl data_volume_limit_switch`).
- The cap holds across sites, ports, SNI, tunnels and parallel connections,
  including MTN's own on-net traffic (capped at ~3.65 Mbit/s).
- The SIM is IMEI/TAC-locked to the HomeBox device class.

What *can* help your experience (and is in scope here) is correcting device
config: the broadband APN (`internet`) instead of the restricted WAP APN
(`mtnwap`), and band selection away from congested Band 41. Neither removes the
cap; they just stop the router making a capped line worse.

## Install (from source)

```
pip install .            # installs the `zlts20` command
zlts20 ping              # no install? use: python run.py ping
```

## Usage

```
zlts20 ping                 # reach the router (no login needed)
zlts20 identify --deep      # detect the real device (no login)
zlts20 info                 # device + signal + APN summary
zlts20 get imei cr_version  # raw proc_get read
zlts20 get get_token --anon # anonymous probe
zlts20 dump                 # every known read group as JSON
```

Password: pass `--password`, set `ZLT_PASSWORD`, or you are prompted. It is
never stored. Login uses the firmware's algorithm
`Base64(sha256(random_login + password))` with single-use `get_random_login`
and a `get_token` CSRF token. **Five failed logins lock the account**
(`MAX_LOGIN_COUNT=5`); the client makes one attempt per `login()` call.

## Two detection paths: WiFi and USB

The device can be reached two ways, and the toolkit supports both:

- **WiFi / HTTP** (`zlts20.client`, the default): the welink web API on
  `192.168.1.1`. Login, reads, and config writes go here.
- **USB** (`zlts20.usb`): the modem's serial/diagnostic COM ports (also where
  AMT / engineering mode lives). Read-only: it enumerates serial ports, flags
  ZTE ones (USB VID `19D2`), and reads identity with harmless AT commands
  (`zlts20 usb`). Needs `pip install pyserial`.

## Device detection (industry-standard, two-axis)

These routers do not have one "model" that tells you how to talk to them. The
same hardware can run different firmware (changing login, goformId names, menus,
shell support), and different hardware can run the same firmware. So the toolkit
identifies **hardware** and **software** as independent axes and resolves
capabilities from both:

- **Hardware axis** (readable before login): `cr_version`
  (`CPE_S20_RR21S_G_RF01-P33U04` -> product/board/rf/bootloader) and the IMEI
  TAC (device-type code).
- **Software axis** (usually needs login): firmware `wa_inner_version`
  (e.g. `S20_1.13.6`) and the UI build.
- **Declared config** (anonymous): `/js/config/config.js` states the device's
  own auth scheme (`PASSWORD_ENCODE`, `HAS_LOGIN`, `MAX_LOGIN_COUNT`), so login
  is driven by what the device says, not by a hardcoded guess.

**Camouflage.** Rebadged units lie about themselves. This very unit's UI config
declares `PRODUCT_TYPE=UFI` while its hardware string is `CPE_S20`. `identify`
cross-checks every source, trusts the authoritative hardware string over the
cosmetic UI config, and reports the contradiction. `--deep` probes alternate id
fields and MAC/OUI for units that hide the usual ones. Capability matching
(`zlts20.devices`) keys rules on the hardware axis, the software axis, or both,
so a new firmware or a rebadged board is handled by adding a rule, not by
rewriting code.

## Library

```python
from zlts20 import ZltClient
from zlts20.commands import Reads
from zlts20.goforms import Writes

c = ZltClient("192.168.1.1")
c.login("admin")                      # your UI password
print(Reads(c).device())              # imei, cr_version, iccid, ...
Writes(c).set_bearer_preference("Only_LTE")
```

- `zlts20.client` - session, login, `proc_get` / `proc_post` transport.
- `zlts20.commands` - typed read groups (signal, band/cell, APN, device,
  limits, hidden-UI flags).
- `zlts20.goforms` - typed writes (APN, bearer preference, operator select,
  band lock, antenna/Tx-power, login lock).

## Build a standalone exe (PyInstaller)

No Python needed on the target machine, and faster repeat launches than
re-resolving the interpreter each time.

```
pip install -r requirements-build.txt
python build.py                        # -> dist/zlts20.exe
```

`build.py` wraps PyInstaller (one-folder build by default for fast startup; add
`--onefile` for a single portable exe). Run it:

```
dist\zlts20\zlts20.exe ping
```

## Desktop GUI

A frameless desktop app in the MyExe VPN design language (fixed 386x235, clay
theme, custom drag), laid out in **columns**: a main display column plus a
control rail (close, minimize, theme, export data, shell, disclaimer). It reads
the device read-only through the zlts20 library.

```
pip install pywebview
python gui/app.py
```

`AMT` (engineering mode) is documented in [docs/AMT.md](docs/AMT.md): it is a
ZTE modem *mode*, not an AT command, so it is exposed read-only behind a guard.

## Project layout

```
src/zlts20/        package (importable, src-layout)
  client.py        session, login, proc_get/proc_post transport
  devices.py       two-axis detection, camouflage checks, capability matcher
  commands.py      typed read groups
  goforms.py       typed writes (APN, band lock, bearer, operator)
  cli.py           command-line front end
tests/             safe self-tests (offline + anonymous live probe)
run.py             no-install / PyInstaller entry point
build.py           PyInstaller build wrapper
pyproject.toml     packaging + `zlts20` console script
```

## Scope / roadmap

Proven and working: device client, login, reads, config writes, CLI, exe build.

Planned (opt-in, clearly flagged, some touch the live router):

- Shell access probe: the repo's `REMOVE_WHITE_SITE` busybox/telnet injection,
  tested against `S20_1.13.6` (RR21S/P33U04) with the result documented.
- Firmware / mtd partition dump (once a shell is available).
- Local TR-069 ACS server (point the CPE at your own ACS; does **not** remove
  the core-network cap).
- WebUI tooling: settings editor and exposure of menus the stock UI hides via
  `hideItemsBitList` / `tz_*` flags.
- "AMT mode" exposed read-only behind a guard (scope being confirmed).

## Safety

This is for your own device. Writes can drop the radio link; band lock and APN
changes are reversible from the UI. The toolkit never bypasses the carrier cap,
never stores your password, and makes one login attempt at a time to respect the
lockout counter.
