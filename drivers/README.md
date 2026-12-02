# ZLT S20 USB drivers (box1 + box2)

Windows drivers so the PC enumerates the unit's USB interfaces (RNDIS network,
diag/LOG, AT, ADB, download) in each mode. Bundled into the exe and installable
from the app. amd64 only (these are 64-bit signed ZXIC/Android packages).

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
  | MI_00 | RNDIS (network) | Microsoft inbox `usbrndis6` (not shipped) |
  | MI_02 | LOG (diag) | `Diag_driver_dev` (zte-serial) |
  | MI_03 | ADB | Google WinUSB (adb-winusb) |
  | MI_04 | AT | `Nmea_driver_dev` (zte-serial) |
  | MI_05 | modem / boardband (acm data) | `Modem`/acm |

- Other modes, from box1 nv (`usb_devices_*`, `PID_*`): AMT `0201` (acm,diag),
  FACTORY `0534` (acm,diag), TRAP `0197`, DOWNLOAD/bootloader `0256` (DL1/DL2),
  box1 USER profile `0583`/`0580`.

## Why these two sets (and not the others)

The vendor dump held four driver sets (DrvOne/DrvTwo/DrvTwz/DrvTwp). Only
**DrvOne/zxicser.inf lists PID_0582** (and 0201/0197/0256/0534/0583) - i.e. it is
the only provided serial/diag package that actually binds our two units.
DrvTwo/DrvTwz/DrvTwp's serial+modem infs cover other ZTE normal PIDs (no 0582),
so they are for different models and are not shipped. The one piece taken from
DrvTwp is the Android ADB WinUSB package (the only ADB inf), needed for MI_03.

Ignored per the owner: every driver shipped inside an `.exe` installer
(busybox.exe, ztool.exe, mino-u.exe, zte_hardcode_dump.exe) - only the loose
signed `.inf`/`.cat`/`.sys` packages were taken.

## Contents

- `zte-serial/` - DrvOne: `zxicser.inf` + `zxicser.cat` + `amd64/*.sys`
  (Diag=LOG, Nmea=AT, Boot=DL1/DL2, AMT, Gps, Data, Trap, Updt). Covers the
  COM-port interfaces of 0582/0583/0201/0197/0256/0534 - both boxes.
- `adb-winusb/` - `Adb_driver_dev.inf` + `androidwinusb.cat` + the WinUSB
  coinstaller DLLs. The ADB interface (MI_03) for `adb` over USB.

## Install (elevated)

```
pnputil /add-driver drivers\zte-serial\zxicser.inf /install
pnputil /add-driver drivers\adb-winusb\Adb_driver_dev.inf /install
```

RNDIS needs no package (Windows inbox). If the ADB interface (`PID_0582&MI_03`)
does not bind automatically, point it at `adb-winusb\Adb_driver_dev.inf` by hand
(Device Manager -> Update driver). The app exposes this install from the GUI.

box2 confirmation pending: box2 was offline during this analysis; its sysfs
layout should be read the same way once it is connected, to confirm it also
presents 0582 with these MIs (expected from the registry evidence above).
