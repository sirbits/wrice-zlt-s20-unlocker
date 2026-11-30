# AMT mode (ZTE engineering mode)

On ZTE/ZLT cellular modems, **AMT is an operating *mode*, not an AT command**.
The modem enumerates in one of several compositions; on related ZTE units
(e.g. the ZTE U20, documented on the Russian forum 4PDA) **mode 3 = AMT**, an
engineering/factory mode. It is entered and left with a vendor tool
(`AmtTool.exe`, "Switch to Normal" to exit), over a diagnostic port - **not**
with standard `AT` commands. The true AT port on these boards is often only
reachable through a test point, i.e. with the case open.

So "AMT mode" here means the device's **engineering mode**, and it deliberately
does not follow the standard AT command set.

## Why this toolkit exposes it read-only, behind a guard

- AMT is a low-level modem composition switch. Entering it can drop data
  service and, on some units, needs the vendor tool (or the hardware AT port)
  to recover. That is exactly the "accidental change" the owner asked to
  prevent.
- On this unit (ZLT S20, `S20_1.13.6`), the welink web API
  (`proc_get`/`proc_post`) does **not** expose a mode field pre-login, and no
  verified web-API command to switch AMT on the S20 is known. We will not ship
  an unverified mode-switch write: a wrong one risks the link.

Therefore the toolkit:

1. **Reports** what it can observe read-only (`modem_main_state`, `ppp_status`,
   and any `*_mode` fields the firmware exposes once logged in).
2. **Guards** mode switching: it is disabled by default and refuses unless a
   future, *verified* switch command is supplied together with an explicit
   unsafe override. Until a command is verified against the live S20, the guard
   raises and does nothing.

## CLI

```
zlts20 amt status        # read-only: current modem/engineering state
```

## The vendor AmtTool (not used here)

A vendor `AmtTool.exe` exists for switching AMT. It is a Qt Windows GUI packed
with **Enigma Protector** (which is why antivirus flags it), and it reaches the
modem by enumerating USB serial ports (`SetupDiGetClassDevs`). Because it is
packed, its AMT wire protocol is encrypted and cannot be read statically. This
project does **not** run, bundle, or ship that binary. Our USB path
(`zlts20.usb`) instead uses standard ZTE knowledge: enumerate serial ports,
match ZTE USB VID `19D2`, and read identity with harmless AT commands.

## Status / to verify

- Confirm whether `S20_1.13.6` exposes `work_mode` / modem composition over the
  web API after login (pre-login it does not).
- If the S20 only switches AMT over USB/diagnostic (AmtTool-class), document
  that path separately; it is out of scope for the web toolkit and must stay
  owner-driven and guarded.
