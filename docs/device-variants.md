# ZLT S20 family: device/firmware variants (box1 vs box2)

Recon of two physical units so the tool can detect and drive either. "box1" is
the Wi-Fi/LAN unit (`192.168.1.1`); "box2" is a second unit reached over USB.

## Identity

| | box1 | box2 |
|---|---|---|
| SoC / board | **TSP ZX297520V3** (ARMv7 rev4) | **TSP ZX297520V3** (ARMv7 rev4) — *identical* |
| RAM (MemTotal) | ~55516 kB | ~55192 kB — *same* |
| MTD layout | zloader/uboot/nvrofs/imagefs/rootfs35M/resource/userdata66M/yaffs | *byte-for-byte identical* |
| hw_version | `7520V3SCV2.01.01.02P33-CPE` | `7520V3SCV2.01.01.02P24U02-CPE` |
| firmware build | `CPE_S20_RR21S_G_RF01-P33U04` (retail) | `CPE_S20_new_RR_B-P24U02` (DEMO) |
| OEM branding | ZTE/Tozed welink | **TRANSSION** (Tecno/Itel parent), `DEVICE:"ufi"` |
| BusyBox | 1.21.0 (2023-02-08) | 1.33.1 (2021-10-28), **DEMO/engineering** build |
| web server | Demo-Webs | GoAhead (`goahead` / `/bin/webs`), Vue SPA |
| entry page | `/index.html` | `/main.html` |

**Hardware is identical** - same ZX297520V3 SoC, RAM and flash layout; only the
firmware *branch/build* differs. So a full box1 firmware (or matching partitions)
is hardware-compatible with box2.

## Web API — SAME endpoint, different login detail

Both boxes use the **same ZTE unified API**: `POST /reqproc/proc_post` and
`GET /reqproc/proc_get` with `goformId=`, `cmd=`, `isTest=`. The old
`/goform/goform_*_cmd_process` path just 302-redirects to the SPA. So the app's
`ZltClient` transport already fits both; there is **no goform-vs-reqproc split**.

What differs is the **login / CSRF detail** (this is the "login is different"):
- Password: both set `PASSWORD_ENCODE=1`, i.e. `password = Base64(sha256(random_login + password))`
  (client.py `login(encode=True)`). Some builds use `Base64(password)` (`encode=False`);
  the app reads the flag per device.
- **CSRFToken:** box2's SPA sends the token **sha256-wrapped** on writes
  (`CSRFToken: sha256(token)`); older builds send it raw. A client that targets
  both should detect this (e.g. try raw, then sha256 of the token) per device.
- Login nonce via `get_random_login`; token via `cmd=get_token` (empty until logged in).

## Access / shell — box2 is stripped

box2's stock firmware has **no `telnetd`, no `adbd`, no `sshd`**, and the stock
`/bin/busybox` is minimal (no `telnetd`/`base64`/`httpd`/`nc`). The USB gadget
exposes `rndis,diag,adb,acm` (`/sys/class/android_usb/android0/functions`) but
with **no adbd running**, so `adb` sees the device yet reports `offline`.
`/dropbear` exists but `dropbear_enable=n`.

So box2 is reached only by **pushing the full busybox** (see `payload/busybox`)
and running `busybox telnetd -l /bin/sh -p 23` — a no-login root shell. The
original wrice did this over USB-ADB (when adbd was present). It persists until
reboot (`/tmp` is tmpfs). box1 instead exposes stock telnet on **4719** behind
`TZ login:` (admin/admin) plus a bundled busybox telnetd on 23.

`shell.TELNET_PORTS = (23, 4719)` already covers both; box2 answers on 23 (no
login), box1 on 4719 (login) or 23.

## SIM / network unlock — SAME scheme on both

Unlock is identical and done over the shell via `nv`/`cfg`, not the web API, so
it is firmware-agnostic. Both units ship **already unlocked** at the nv layer:
`tz_lock_sim=0`, `use_lock_net=no`, `tz_lock_plmn_state=no`, empty
`tz_lock_plmn_list`, `plmn_unlock=0`. The vendor unlock password / PSK / dialer
code live in nv (`tz_unlock_plmn_pwd`, `unlock_plmn_psk`, `tz_plmn_private_mark`)
and are **read from the device at runtime, never hardcoded** (see `simunlock.py`
and `discover.py`) - so they are not reproduced here.

box2 adds operator-specific keys handled by `simunlock.py`:
`orange_lock_plmn_state`, `orange_unlock_plmn_pwd`, `tz_unlock_private_mark=*#865625#`.
`nv` is `/bin/nv` (usage printed as `cfg …`) on both; NV data on box2 lives under
`/mnt/userdata/etc_rw/nv` (`main`, `backup`, `nvshow`).

## Hidden web-UI features (box2) and how to enable

box2 gates many features behind nv `*_show` / `*_enable` / `*_hide` flags, set
to off. Enable = `nv set <flag>=<on>; nv save` then restart the web server
(`killall goahead webs` and let it respawn, or reboot). Notable OFF flags:

| flag | effect when enabled |
|---|---|
| `is_show_hotspot_web=no` / `hotspot_enable=0` | public Wi-Fi hotspot page |
| `set_show_network_mode=no` | network-mode (2G/3G/4G) selector |
| `tr069_apn_show=no` / `tr069_apn_enable=0` / `tr069_app_enable=0` | TR-069 / APN management |
| `dropbear_enable=n` | SSH (also needs the binary enabled) |
| `tz_apn2_enable=0` / `tz_dhcp2_enable=0` / `tz_ssid3_enable=0` | 2nd APN / 2nd DHCP / 3rd SSID |
| `m_show_qrcode_flag=0`, `is_show_showBattery=yes`, `is_show_wifi_wpa3=1` | misc UI toggles |

Also present in the webroot as diagnostic exports:
`export_sys_config.bin` (decodable with `config_bin.py`), `export_information.zip`,
`tcpdump.pcap`, `voip_log.zip`, `fw_save.tar.gz`.

## Cross-flashing box1's webUI/firmware onto box2

Hardware is identical (same ZX297520V3, same MTD map) and both use the same
`/reqproc/proc_post` + `goformId` backend, so box1's webUI/firmware runs on box2.
Caveats (why "works fine without problem" is not guaranteed):
- `/etc_ro/web` is **read-only** (baked into rootfs/imagefs, mtd4/mtd5) - a
  "webUI flash" means reflashing that partition, not copying a folder.
- The webUI is coupled to the backend's **login/CSRF** scheme (box2 sha256-wraps
  `CSRFToken`) and to `config.js` (`DEVICE`, `PASSWORD_ENCODE`, feature flags);
  a web-only swap can break login or specific pages if they don't match box2's
  backend handlers.
- Safe route: flash box1's **matching partitions** (web + its paired backend) or
  the full box1 firmware - fully hardware-compatible since the SoC/flash match.

### Procedure (what the tool does; `firmware.py` + Firmware page)

> The flash path is implemented and guarded but **UNTESTED on a live unit**.
> Treat it as untested until it has written a real device and booted. Never
> flash a unit you cannot recover over u-boot/USB.

1. **Back up box1** (the source) and **box2** (the target), each with
   `Back up all + manifest`: this pulls every partition over TFTP, checks each
   on-disk size against `/proc/mtd`, compares an on-device md5 (over the clean
   `mtdblock`) to the local file, and writes `manifest.json`
   (dev/name/size/erasesize + md5 + hw/fw identity). A restore can only validate
   against a manifest, so this is the first step, not optional.
2. **Compatibility check.** Before any write, `check_compat(target_mtd, box1_manifest)`
   requires the **MTD layout to match** (same devs + sizes) and surfaces hw/name
   differences as warnings. A layout mismatch is refused (no force override in
   the GUI makes layout mismatch safe; it only exists for partial images).
3. **Mandatory pre-flash backup.** `flash_partition` saves the exact partition it
   is about to overwrite to `Desktop/zlts20-firmware/preflash/` and verifies its
   size **before erasing**. If that backup fails, the write aborts. There is no
   code path that flashes without a backup.
4. **Write + verify.** The image is pushed to the unit over TFTP GET (device
   pulls from us), md5-checked on the device, then `flash_erase` + `nandwrite -p`
   (or `dd` to `mtdblock` if nandwrite is absent). The first image-length bytes
   are read back and md5-compared; `ok` is true only on a match. An image larger
   than the partition is always refused; a smaller one needs `force`.
5. **Order: bootloaders last.** zloader/uboot/fota are `SENSITIVE_PARTS`; they are
   refused unless the sensitive override is set and should be written **last** so
   a failure mid-run still leaves a bootable loader. Prefer to **skip** uboot/zloader
   entirely on a cross-flash: box1 and box2 share the SoC, so box2's own loader
   already boots box1's rootfs/imagefs. Reflash a loader only if a specific
   feature needs it, and only with a recovery cable attached.

### Recovery path (if a flash leaves it unbootable)

- **u-boot TFTP recovery.** These ZX297520V3 boards carry a u-boot that can pull
  an image over the serial console / USB-dload. If the rootfs/imagefs flash is
  bad but uboot/zloader are intact (the reason they flash last / are skipped),
  recover from the u-boot prompt: set the board/server IP, `tftpboot` the good
  image into RAM, then `nand erase` + `nand write` the partition, using the
  `preflash` backup from step 3 as the known-good image. (Exact u-boot commands
  are board-specific; capture them from the live console before relying on them.)
- **If uboot/zloader themselves are bad**, recovery needs the SoC USB download
  mode (ZTE/UNISOC-style `dload`) or JTAG - which is exactly why the tool refuses
  them by default and flashes them last. Do not flash a loader without that path
  proven.
- Every write leaves the original partition in `Desktop/zlts20-firmware/preflash/`;
  re-flashing that file restores the prior state.

## Getting a shell per box, and the NATIVE bootstrap (no upload)

| | box1 (RR21S) | box2 (DEMO/Transsion) |
|---|---|---|
| stock telnetd 4719 | yes, `TZ login:` (admin/admin) | **commented out** in `/etc/rc` (`#/usr/sbin/telnetd -p 4719`) |
| busybox telnetd 23 | present (no-login) | only after pushing full busybox |
| dropbear (SSH) | 8357 (old kex) | `/dropbear` v2016.74 **present** but `dropbear_enable=n` |
| adbd | reachable | **absent** (USB `adb` function on, no daemon -> adb `offline`) |
| stock busybox | has telnetd | minimal: no telnetd/base64/httpd/nc |

**The injection (push full busybox -> `busybox telnetd -l /bin/sh -p 23`) is a
fallback, not the goal.** box2 can be entered with NO upload, using firmware that
is already there:

- `/etc/rc` runs `/etc/rc.d/rc.sshd` (starts the native `/dropbear`) **iff**
  `nv get dropbear_enable == "y"`. So: set `dropbear_enable=y`, reboot, SSH in.
  Nothing is uploaded - the dropbear binary ships in the firmware.
- `/sbin/start_telnetd.sh` is the telnet gate (checks an nv flag similarly).
- Setting that nv flag without a shell = the web **config import/update** path
  (`goahead "call upload system/config update"`); `config_bin.py` encodes a ZTE
  config. Export the running config, flip `dropbear_enable=y` (and/or the telnet
  flag), re-import, reboot -> native SSH/telnet. The admin password can also be
  read out of `export_sys_config.bin`.
- So the device-agnostic strategy is: **try existing shells first (telnet 23/4719,
  dropbear, adb); if none, enable a native daemon via nv/web + reboot; only as a
  last resort push busybox.** `discover.open_shell` already tries the existing
  transports in that order.

dropbear is v2016.74 (old kex/host-key) - `server._ws_ssh` already negotiates
legacy algorithms per-name for exactly this.

## Battery / power (box2)

box2 has a battery (`battery_exist=1`, `is_show_showBattery=yes`,
`battery_value`, `battery_high`, `battery_charge_full`, and an mmi voltage curve
`mmi_battery_voltage_line=3090..4060`). No explicit "charge over USB" nv toggle
was found; on this hardware the USB gadget port draws charge from VBUS
automatically, so a male-to-male USB cable to a powered port charges it without a
software switch. (If a build gates it, it would be a `*charge*`/`*vbus*` nv flag -
none present here.) `/sys/class/power_supply/*` is the place to verify/kick
charging at runtime.

## Web backend (goahead) and goforms

Server `/bin/goahead` (344 KB) + `/bin/webs` launcher. API: `POST /reqproc/proc_post`
/ `GET /reqproc/proc_get` with `goformId`, `cmd`, `isTest`. goformIds seen in the
SPA include: `LOGIN`, `GET_RANDOM_LOGIN`, `CHANGE_PASSWORD`, `APN_PROC(_EX)`,
`CONNECT_NETWORK`/`DISCONNECT_NETWORK`, `ADD_PORT_MAP`/`DEL_PORT_MAP`, `DMZ_SETTING`,
`FW_FORWARD_ADD/DEL`, `DHCP(_SETTING)`, `EDIT_HOSTNAME`, `ENABLE_WPS_SET`,
`DATA_LIMIT_SETTING`, `RESTORE_FACTORY_SETTINGS`, `GOFORM_AUTO_OTA_UPGRADE`/`FOTA`,
and carrier packs (`AIRTEL_*`, `GLOBE_*`). The config/firmware **upload-update**
path is the no-shell lever for enabling access. `EDIT_HOSTNAME` and the
diagnostics are the usual ZTE command-injection candidates (unverified here).

## Self-discovery (`src/zlts20/discover.py`)

So the app works on box1, box2 and future variants without per-model code, a
`discover.profile()` studies an unknown unit at runtime:

- `find_device()` - locate the unit's IP even if the engineer changed it (gateway
  `.1` of each local subnet + common CPE IPs), over LAN/Wi-Fi/USB-RNDIS.
- `open_shell()` - try existing transports best-first (no-login telnet 23, telnet
  4719 with known creds, adb); source-bind optional (only for the rare two-units-
  on-one-subnet-over-USB case).
- `find_nv()` - detect the nv/cfg tool.
- `scan_locks()` - **discover** lock keys from `nv show` by pattern (not a fixed
  list), so new key names on a third box still unlock; the vendor unlock password
  is read from the unit, never hardcoded.
- `detect_web()` - reqproc vs goform endpoint.

Verified live: profiles both box1 (RR21S P33) and box2 (new_RR_B P24) - transport,
nv tool, model, firmware, lock keys.

## MTD (box2)

mtd0 zloader, mtd1/2 uboot(+mirror), mtd3 nvrofs, mtd4 imagefs,
mtd5 rootfs (35M), mtd6 resource, mtd7 userdata (66M), mtd8 yaffs.
