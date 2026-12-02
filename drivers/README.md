# ZLT S20 USB drivers (box1 + box2)

Windows drivers so the PC enumerates the unit's USB interfaces (RNDIS network,
diag/LOG, AT, ADB, download). Bundled into the exe and installable from the app.
amd64 only.

Interface names are the device's own defaults, taken from ZXIC's inf: **AT
Interface** (MI_04) and **LOG Interface** (MI_02). MI_05 had no COM name there
(it was the unhandled "DEMO Mobile Boardband"), so it uses the same convention
as **Modem Interface**. No model prefix is added.

## What was verified (not assumed)

Read live from box1's own filesystem (`/sys/class/android_usb/android0`) and
cross-checked against this PC's USB enumeration history
(`HKLM\SYSTEM\CurrentControlSet\Enum\USB`, VID_19D2):

- **Both boxes enumerate as `VID_19D2&PID_0582` in normal mode** with the same
  interface layout. box1 (retail RR21S) reports idProduct 0582 live; box2
  (DEMO/Transsion) left the `PID_0582` registry node with product string
  "DEMO Mobile Boardband", and box1's filesystem contains no such string, so the
  0582 node was box2. Same PID, same MIs on both:

  | MI | interface | driver |
  |----|-----------|--------|
  | MI_00 | RNDIS (network) | Microsoft inbox `usbrndis6` |
  | MI_02 | LOG (diag) | `zte_usbser.inf` on inbox `usbser.sys` -> `LOG Interface (COMx)` |
  | MI_03 | ADB | Android WinUSB (adb-winusb) |
  | MI_04 | AT | `zte_usbser.inf` -> `AT Interface (COMx)` |
  | MI_05 | modem / boardband | `zte_usbser.inf` -> `Modem Interface (COMx)` |

- Other modes, from box1 nv (`usb_devices_*`, `PID_*`): AMT `0201` (acm,diag),
  FACTORY `0534` (acm,diag), TRAP `0197`, DOWNLOAD/bootloader `0256` (DL1/DL2),
  box1 USER profile `0583`/`0580`. Those modes still use the ZXIC serial package.

## Contents

- `zte-usbser/` - `zte_usbser.inf` + `zte_usbser.cat`. Binds MI_02/04/05 to
  Microsoft's inbox `usbser.sys`: real COM ports, no yellow triangle, no reboot,
  and Memory Integrity (HVCI) stays on. Primary package; one inf covers both
  boxes.
- `adb-winusb/` - `Adb_driver_dev.inf` + `androidwinusb.cat` + the WinUSB
  coinstaller DLLs. The ADB interface (MI_03) for `adb` over USB.
- `zte-winusb/` - alternative: the same three interfaces on WinUSB. Clean
  install, but no COM ports, so it is not installed by default (it conflicts
  with `zte-usbser`).
- `zte-serial/` - `zxicser.inf` + `zxicser.cat` + `amd64/*.sys`. ZXIC kernel
  serial for download/AMT/factory/trap modes. Memory Integrity blocks it in
  normal mode, so it is the advanced option, not the default.

## Install (elevated)

```
pnputil /add-driver drivers\zte-usbser\zte_usbser.inf /install
pnputil /add-driver drivers\adb-winusb\Adb_driver_dev.inf /install
```

RNDIS needs no package (Windows inbox). If the ADB interface
(`PID_0582&MI_03`) does not bind automatically, point it at
`adb-winusb\Adb_driver_dev.inf` by hand (Device Manager -> Update driver). The
app exposes this install from the GUI and `zlts20 drivers install`.

The `.cat` files are generated from the inf with `New-FileCatalog` and signed
with the local `CN=ZLT S20 tools` certificate (trusted in Root and Trusted
Publisher on this PC), because these packages are rebuilt and cannot carry the
vendor's original signature. Re-run `tools/sign-drivers.ps1` after editing an
inf or its catalog no longer matches and the package will not install.
