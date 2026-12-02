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

## Verified live on box2 (DEMO new_RR_B, 2026-12-02)

The DEMO/Transsion build DOES expose a web mode switch the retail S20_1.13.6 did
not: goform **`SET_DEVICE_MODE`** (goahead `zte_mgmt_set_devicemode`, field
`debug_enable` in `user|debug|factory|amt`), authenticated, answers
`"set_devicemode successfully!"`. Confirmed against the live unit.

- **Exit amt while still reachable:** `SET_DEVICE_MODE debug_enable=user`. This is
  wired into `amt.switch_mode(client, "user")` and the GUI Device page
  ("Recovery -> Exit AMT"). It restores the normal usb gadget.
- **What amt actually is (nv, read live):** `usb_devices_amt=acm,diag`,
  `PID_AMT=0201`, `usb_acm_num_amt=2`, `lte_amt_bands=68,0,8,0,160,1,0,0,0`. So in
  amt the gadget is **acm,diag only** - rndis AND adb drop, the web dies, and the
  unit looks bricked. That is why the web exit must be run BEFORE a reboot into
  amt; once fully in amt there is no rndis/web to carry the goform.
- **debug/factory do NOT start a shell daemon** (tested: no adbd, usb functions
  unchanged). They are not a shell path.
- **Fully-bricked amt recovery** still needs the diag port. `AmtTool.exe`
  ("Switch to Normal") does it but is Enigma-packed: `strings` yields nothing, so
  its wire protocol cannot be lifted statically. An open replacement would be a
  QCDM/diag NV write restoring the usb-composition nv over the acm/diag port, but
  the exact nv item is not yet identified (would need a USB capture of AmtTool or
  deeper modem-nv recon). Not implemented.

## Status / to verify

- Retail `S20_1.13.6`: `SET_DEVICE_MODE` is absent (no backend handler), so the
  web exit raises there; such units switch amt only over diag/AmtTool.
- Identify the diag NV item for usb composition to enable an injection-free,
  web-independent amt exit on a fully bricked unit.
