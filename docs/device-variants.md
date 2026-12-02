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
`/reqproc/proc_post` + `goformId` backend, so box1's webUI would very likely run
on box2. Caveats (why "works fine without problem" is not guaranteed):
- `/etc_ro/web` is **read-only** (baked into rootfs/imagefs, mtd4/mtd5) - a
  "webUI flash" means reflashing that partition, not copying a folder.
- The webUI is coupled to the backend's **login/CSRF** scheme (box2 sha256-wraps
  `CSRFToken`) and to `config.js` (`DEVICE`, `PASSWORD_ENCODE`, feature flags);
  a web-only swap can break login or specific pages if they don't match box2's
  backend handlers.
- Safe route: flash box1's **matching partitions** (web + its paired backend) or
  the full box1 firmware - fully hardware-compatible since the SoC/flash match.
  Back up box2's partitions first (TFTP dump via the pushed busybox).

**Implemented** in `src/zlts20/reflash.py` + the Firmware page (guarded cross-flash
card). It writes only the OS/shell partitions (`imagefs`, `rootfs`, matched by
name), and NEVER the bootloader (`zloader`/`uboot`), NV (`nvrofs`) or `userdata`,
so box2 keeps its own IMEI/calibration and gains box1's telnetd + rc.sshd +
TZ_CMD_SECURE_LOGIN handler. Owner-driven, no auto-run: a write refuses unless a
full backup exists, `verify_identity` confirms the SoC fingerprint and byte-for-
byte MTD layout match, and the operator types back the exact confirm token. The
write runs over a telnet root shell only (its marker-wait blocks for the whole
flash; no SSH/ADB channel to drop mid-write), erasing then streaming each image
with the unit's own `flashcp`/`nandwrite`, then reads it back to verify.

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

## Live recon 2026-12-02 (box2 over USB-RNDIS, root telnet 23)

Re-verified on the Transsion DEMO unit (`CPE_S20_new_RR_B-P24U02`, BusyBox
1.33.1, `uid=0(admin) gid=0(root)`, `uname: Linux TZ 3.4.110-rt140 armv7l`).
Procs: `goahead` (web), `/bin/webs -x`, `zte_cpe`, `zte_volte_main`, `zte_pcs`.

**`TZ_CMD_SECURE_LOGIN` is the telnet/dropbear ENABLE goform, not a login.**
In `app.js`, `device_setServer` POSTs
`{goformId:"TZ_CMD_SECURE_LOGIN", telnetdEnable, dropbearEnable}` to
`/reqproc/proc_post`. Why a raw call "fails":
- it is a **write**, so it needs an authenticated session and
  `CSRFToken: sha256(token)` (the SPA adds this for every `post`; `token` is
  empty until logged in). Anonymous or raw-token calls are rejected.
- box2 locks out fast: observed `psw_fail_num_str=2`, `login_lock_time=194`
  (seconds) - while locked you cannot get a token at all, so the enable fails
  upstream of the goform.
- even on success the daemon only starts at **reboot** (`telnetd_enable` /
  `dropbear_enable` nv flags read by the boot scripts); the nv keys are absent
  until first set, `telnet_en=n`, `ssh_en=n`.

**Clean no-reboot root SSH (verified):** `/dropbear` (125460 B, at `/`) can be
started live from any shell: `/dropbear -p 8357 -r /tmp/dbkey` -> 8357 LISTEN
immediately, no reboot, no upload. So the native path is: get any shell (telnet
23 injection, or the goform+reboot) -> run `/dropbear` for persistent root SSH.

**Web root `/etc_ro/web`** (read-only): `main.html`, `jquery-3.1.1.min.js`,
`static/{css,img,js}` - a real Vue SPA (`app.js` 742 KB, chunked). GET API is
`/reqproc/proc_get` (adds `isTest:false`); writes add `CSRFToken=sha256(token)`.

### Login - exact recipe and why box2 "fails" (verified live, both boxes)

The two boxes log in **differently**; the API actively misleads, so this is the
map to avoid the rabbit hole. Common to both: `POST /reqproc/proc_post` with
`goformId=LOGIN`, `username=Base64(account)`, `password=Base64(sha256hex(nonce+pw))`.
`result:"0"` = success (response carries a `cookie`); the password hash is
**Base64 of the sha256 HEX string**, not of the raw digest.

|  | box1 (retail Demo-Webs) | box2 (new_RR_B Vue SPA, LOGIN_SECURITY_SUPPORT) |
|---|---|---|
| nonce source | `get_random_login` **proc_get cmd** | that cmd is **empty**; nonce is the **`GET_RANDOM_LOGIN` goform** (a POST) |
| CSRFToken pre-login | (empty, sent or omitted) | **must be ABSENT** on LOGIN; sending `sha256("")` makes it reject |
| CSRFToken on writes | raw token (`get_token`) | **sha256(token)**, and the token is the LOGIN response's **`cookie`** (its `get_token` cmd stays empty) |

So the one lever that distinguishes them is **which source returns the nonce**;
`client.get_random_login()` tries the cmd then the goform and sets
`_nonce_via_goform`, from which `login()` derives `secure_token` (the sha256-CSRF
+ cookie-token scheme). Verified live with the unit's own webui password ->
`result:"0"`.

**The API lies (confirmed):** a malformed box2 LOGIN returns `result:"1"`
(looks like "wrong password") or `"3"` **without incrementing `psw_fail_num_str`**
- so a non-incrementing "1"/"3" means the REQUEST is wrong (missing nonce,
stray CSRFToken, no username), not the credentials. nv can also mislead:
`admin_Password` and the per-account `user_Password` key hold different values,
so trust a login against a fresh nonce over a single nv read. (Actual passwords
are read from the unit at runtime, never written here or into the code.)

**Shell output pollution (code impact):** box2's BusyBox echoes the command
back, colours `ls` with ANSI (`\x1b[1;34m..\x1b[m`) and prints a long prompt
`/mnt/userdata/etc_rw/nv # `. box1 did not, so readers that split shell output
were fed the prompt/ANSI as data (garbled Unlock/Files/Device pages). Fixed in
`shell.TelnetShell.exec` via `_clean_telnet_output` (strips ANSI + echoed cmd +
trailing prompt).
