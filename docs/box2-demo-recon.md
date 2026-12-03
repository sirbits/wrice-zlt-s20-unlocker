# box2 (DEMO new_RR_B) live recon: shell access, AMT, boot, endpoints

Verified live 2026-12-02 against the physical box2 unit over USB-RNDIS (egress
source `192.168.1.178`, IP `192.168.1.1`, root telnet on port 23 from an injected
busybox telnetd). Firmware `CPE_S20_new_RR_B-P24U02`, BusyBox 1.33.1,
`uid=0(admin) gid=0(root)`, `Linux TZ 3.4.110-rt140 armv7l`. This is the stripped
DEMO/Transsion build; box1 is the retail RR21S build. Everything below is what the
unit actually reports, not assumption. Companion docs: `device-variants.md`
(identity, MTD map, cross-flash), `AMT.md`.

## 1. Why TZ_CMD_SECURE_LOGIN fails on box2 (definitive)

`TZ_CMD_SECURE_LOGIN` is the SPA's `device_setServer` goform
(`{goformId:"TZ_CMD_SECURE_LOGIN", telnetdEnable, dropbearEnable}`; the retail
`set_n` also sends `notCallback:"true"` and `adbEnable` only when enabling adb).

- Login and CSRF are correct: box2 login succeeds (nonce via `GET_RANDOM_LOGIN`
  goform, no pre-login CSRFToken, write token = LOGIN response `cookie`, writes
  carry `CSRFToken=sha256(cookie)`). Reads work.
- The write returns `result:"failure"` for every body tried: 3-field, the SPA's
  exact 2-field, with `notCallback:"true"`, and in every device mode.
- Root cause: the goformId exists only in the SPA (`app.js`). The backend does
  NOT implement it. `strings /bin/goahead` and `/sbin/zte_cpe` contain no
  `SECURE_LOGIN`, `telnetdEnable`, `dropbearEnable`, or `dropbear` string.
  goahead holds the goform table (LOGIN, SET_DEVICE_MODE, REMOVE_WHITE_SITE,
  GET_RANDOM_LOGIN all match) but not this one. Unknown goform -> generic
  `failure`.
- box1 (retail) implements the handler, so it works there. This is the
  box1-vs-box2 split. On box2 it is NOT a body bug and cannot be fixed by
  changing the request; route box2 off it. (A client fix now accepts human
  success strings like `set_devicemode successfully!` as success.)

## 2. Starting dropbear natively on box2 (no injection, no upload)

- The boot hook EXISTS. `/etc/inittab` = `::sysinit:/etc/rc`.
  `/etc/rc` lines 308-317:
  ```
  #/usr/sbin/telnetd -p 4719 &
  /sbin/start_telnetd.sh &
  ...
  dropbearflag=$(nv get dropbear_enable)
  if [ "$dropbearflag" == "y" ]; then
  /etc/rc.d/rc.sshd &
  fi
  ```
- `/sbin/start_telnetd.sh` runs `/usr/sbin/telnetd -p 4719` iff
  `nv telnetd_enable == y`, and on box2 as shipped `/usr/sbin/telnetd` was ABSENT.
- Both paths the firmware calls are missing: `/etc/rc.d/rc.sshd` is absent from
  `/etc/rc.d`, and `/usr/sbin/telnetd` (`/sbin/start_telnetd.sh` runs it iff
  `telnetd_enable=y`) does not exist. The jffs2 rootfs does remount rw, so a hand
  can write them - that was tried and it works - but it is a manual box edit that
  needs a shell first, which is the opposite of the goal: a stock unit has to be
  reachable by the software alone.
- Those edits were REVERTED. Nothing written by hand is left on the box: no
  `/etc/rc.d/rc.sshd`, no `/usr/sbin/telnetd`, no `/.ssh`, `dropbear_enable=n`,
  `telnetd_enable=n`, rootfs remounted `ro`.
- Consequence, stated plainly: this image has no vendor daemon to start and no
  goform switch, so a stock box2 offers no clean shell path. That is a property
  of the DEMO image, not of the tooling: box1 (retail) has both, and the app
  drives those (section 9).

### 2b. Boot chain, re-checked with root on the unit (2026-12-03)

Read directly off box2 through a root shell, so this is the DEMO image's own
state, not the retail dump's:

- `/etc/rc.d` contains exactly `rc.iptables_filter`, `rc.l2tp_ipsec_psk`,
  `rc.pptp`, `rc.xl2tpd`. There is NO `rc.sshd`, so `dropbear_enable=y` runs a
  path that does not exist.
- `/etc/rc:203` is `bootflag=$(nv get LanEnable)`, and `rc:307` starts telnetd
  only when that is 1: `if [[ $bootflag == "1" ]]; then /sbin/start_telnetd.sh &`.
  `start_telnetd.sh` is present and does `nv get telnetd_enable` then
  `/usr/sbin/telnetd -p 4719`, and `/usr/sbin/telnetd` is absent, so even with
  `telnetd_enable=y` (which the unit now reports) nothing starts.
- `/bin/busybox` (337144 B, v1.33.1 multi-call) IS present, so the applets exist
  on this build; the vendor wrapper that would call them is what was removed.
- `/dropbear` (125460 B) is present and executable, with host keys in
  `/etc/dropbear`.
- `/etc` and `/etc/rc.d` sit on the jffs2 rootfs, mounted `ro` at boot; writing
  either needs a remount, i.e. a box edit.
- Long-running services: `tz_listen`, `auto_upgrade`, `goahead`. `netcwmpd` and
  `tz_upgrade_client` are NOT running here (so the CWMP client and the LAN L2
  upgrade listener are both idle on this unit).
- `/yaffs` holds `apply_config.conf`, `gmac_addr`, `wifi_calibration*`,
  `4G_signal`, `wifi_signal`, `user_passwd`, `write_sn`. Nothing boot executes
  from it.
- The root shell this was read through is `/tmp/busybox telnetd -l /bin/sh`
  (pid 2998, from the earlier injection session). It is root, but it lives in
  `/tmp`: it is NOT a software-only result and it dies at reboot.
- `/yaffs/apply_config.conf` is the vendor's own boot config: `export
  <key>_u="..."` lines, including `telnetd_enable_u="n"`,
  `dropbear_enable_u="n"`, `admin_user_u="root"`, `admin_Password_u="admin"`,
  `tozed_user_u`/`tozed_Password_u`, `tz_config_file_version_s="S20-ORG-v1.08"`
  and lock state. `tz_listen` reads it (`apply_config ver: %s`), and it lives on
  the writable jffs2 `/yaffs`; that is why a flag set live can read back
  differently at boot (this unit reports `telnetd_enable=y` while the file says
  `n`). It is the vendor-native place to make a flag stick on a build that
  SHIPS the daemon, but writing it needs a shell first, so it gives a stock DEMO
  unit no first execution.

Conclusion unchanged, now proven on the unit itself: the DEMO image omits both
vendor daemons and both boot hooks' targets, and no writable location is
executed at boot, so a stock box2 cannot get a shell from software alone. The
remaining routes are the injection bootstrap (then write the two vendor files),
the vendor updater, or a retail reflash.

### 2c. Durable root on box2 from vendor artifacts only (2026-12-03)

Done and verified by reboot. This does NOT contradict section 6: it needs one
bootstrap shell to place the files, so it is not a stock-unit path. What it does
show is that once anything gives a shell, the unit becomes self-sufficient with
nothing hand-written, because the firmware's own boot hooks are intact and only
their targets were stripped.

Installed, both byte-identical to the retail S20_1.13.6 dump in `old/`:

| path | sha256 (first 16) | size |
|------|-------------------|------|
| `/usr/sbin/telnetd` | `d768a7dcde025eb2` | 275k |
| `/etc/rc.d/rc.sshd` | `506a1a99e5404514` | 575 B |
| `/usr/sbin/dropbear` | `bd81045f4fc09c46` | 125460 B |

The box's own `/dropbear` is byte-identical to the retail `usr/sbin/dropbear`, so
that one was `cp`-ed from the unit itself rather than transferred. No script was
authored: `/sbin/start_telnetd.sh` and `/etc/rc` are the unit's own, and the only
state changed is their nv flags (`telnetd_enable=y`, `dropbear_enable=y`;
`LanEnable` was already 1). Rootfs was remounted `rw`, written, then `ro` again.

Reboot evidence: the unit answered again after 27 s with `8357` and `4719` open
before any client touch, `/tmp` empty (so the injection busybox was gone, port 23
closed) and uptime 42 s. `telnet 4719` logs in as `admin/admin` and returns
`uid=0(admin) gid=0(root)`. Two independent boot hooks were installed on purpose
so one failing cannot lock the unit out.

SSH on 8357 runs but does not authenticate from modern paramiko: dropbear
2016.74 offers only legacy kex and paramiko 4 has removed
`diffie-hellman-group14-sha1`, so `connect_ssh` fails with `no acceptable kex`.
Telnet 4719 is the working transport (and what `discover.open_shell` picks).

## 3. dropbear on box2

- `/dropbear` (125460 B, v2016.74) ships in the rootfs and WORKS. Host keys live
  in `/etc/dropbear/` (`dropbear_rsa_host_key`, `dropbear_dss_host_key`).
- It is NOT the uploaded busybox; it is box2's own native binary. Starting SSH
  needs no upload: `/dropbear -p 8357` from any shell. It was observed running as
  `/dropbear -p 8357 -r /tmp/dbkey` (started by the injection session).
- Starting it needs one code execution, and this build gives none on its own.
  `zlts20.onbox.start_dropbear` runs the binary the firmware ships (`/dropbear
  -p 22`, host keys already in `/etc/dropbear`) over whatever root shell the
  tooling obtained; it writes nothing to flash, so the daemon dies with the
  reboot. The injection session's `/dropbear -p 8357 -r /tmp/dbkey` died with
  `/tmp` instead.

## 4. Filesystem / mount facts

- `/tmp` = tmpfs `rw,relatime` (NO noexec): exec from `/tmp` works directly; the
  old injection `mount -o remount,exec,suid /tmp` was for suid, not exec. Wiped
  on reboot.
- `/mnt/userdata` = jffs2 on `/dev/mtdblock7`, `rw,sync,nosuid,noexec,relatime`
  (NOEXEC), remounted noexec again at `/etc/rc:367`. Writable but cannot exec.
- `/` (rootfs, `/dev/root` jffs2) is mounted `ro` at boot but remounts `rw`
  (`mount -o remount,rw /`, rc=0); `/etc` is writable once remounted.
- `/etc_rw` and `/mnt/userdata/etc_rw/` are writable (nv store, some runtime
  state); nv files at `/mnt/userdata/etc_rw/nv/` (`main/`, `backup/`, `nvshow`).
- `nv` tool usage: `cfg [get name] [getro name] [set name=value] [unset name]
  [show] [erase] [save] [restore]`.

## 5. Clean upload endpoints (no injection) and where files land

box2 cgi handlers (from goahead strings): `cgi-bin/sys_update/`, `cgi-bin/upload/`,
`cgi-bin/httpshare/`, `cgi-bin/fw_update/`, `cgi-bin/export_update/`,
`cgi-bin/export_tcpdump/` (WEBS_CGI_SYS_UPDATE_UPLOAD / FW_UPDATE_UPLOAD /
FIRMWARE_UPLOAD / EXPORT_UPLOAD / EXPORT_TCPDUMP / REQUEST).

- `POST /cgi-bin/sys_update/<name>` field `file` -> `{"result":"success"}`,
  authenticated, NO CSRF. The SPA `.img/.bin` + 1-30 MB checks are client-side
  only (it accepted a 59-byte blob). But `<name>` does NOT control the path: the
  file always lands at the FIXED, persistent `/mnt/userdata/tz_upgrade_file_path/
  V3Tupdatefile`. Staging only; the flash/apply is a separate trigger
  (`/bin/tz_upgrade_client`, `/bin/auto_upgrade`, `/sbin/auto_upgrade_check.sh`).
- A second probe landed the body at a RANDOM temp name
  `/mnt/userdata/var/cgiXXXXXX` (CGI multipart buffer). Either way: persistent
  store, not `/tmp`, not a path we choose, and never executed.
- `/cgi-bin/upload/` returned a CGI error; `/cgi-bin/httpshare/` returned
  `{"result":"failure","reason":"data_lost"}` (wants more fields).
- Config import name is `configupdate.zip`; config export is
  `export_sys_config.bin` (decoded by `config_bin.py`). `/etc/rc:36` moves
  `/etc/configupdate.zip` to `/mnt/userdata/tz_upgrade_file_path` at boot.
- No cron daemon was found (no write-triggered exec).
- Net: a clean file-write primitive exists but gives no path control and no
execution, so it cannot drop and run a busybox/dropbear.
- Wire shape, from the SPA itself (`chunk-6a9a0670.js` / `chunk-004706b0.js`),
  re-verified live 2026-12-03 with the egress source bound to `192.168.1.178`:
  - `POST {baseUrl}/cgi-bin/sys_update/<original filename>`, multipart field
    `file`. The `<name>` is literally the uploaded file's name.
  - Client-side only: `.img`/`.bin` and 1-30 MB (or any name when the account
    has power). The handler does not check.
  - Apply step is a separate goform, `goformId=TZ_START_SYSTEM_UPGRADE`
    (`device_upgrade`), with no path argument - the server stages the file.
  - `POST {baseUrl}/cgi-bin/fw_update/<name>.zip|.gz`, same field, <=64 MB;
    an invalid body is rejected with `{"result":"failure5"}`.
  - The upload on this run succeeded with NO login and no CSRFToken (the SPA
    sends neither for these two URLs), so the handler is not auth-gated. That
    does not change the outcome: the body still lands on the fixed staging path
    above and nothing executes it.
  - Suffix is not a path: `..%2f`/`%2e%2e/` are accepted but change nothing, and
    goahead normalises a literal `../` and answers the dispatcher
    (`Document Error: Site or Page Not Found`). A marker uploaded this way is
    not served by the web root either (unknown paths 302 to `main.html`).

## 5b. TR-069 is closed on this build (final)

Asked directly whether TR-069 can be the first-exec lever: it cannot, for four
independent reasons, all verified 2026-12-03.

- No way to point the unit at our ACS: `setTR069Config`, `TR069_SET`,
  `SET_TR069`, `set_tr069` all return `{"result":"failure"}` while a control
  goform (`ORANGE_SET_NEED_LANGUAGE`) returns `success`, so the dispatcher is
  live and these handlers are simply absent. `setTR069Config` appears once in
  the SPA, in a response mapper only; there is no TR-069 page.
- No CWMP listener: a 28-port sweep of `192.168.1.1` from `192.168.1.178` finds
  only 53/80/443 - no 7547, so no connection-request endpoint.
- No Inform to a listener we control: a full ACS (`zlts20.acs`) ran 5 minutes on
  `192.168.1.178:8720` and logged `informs=0 params=0`.
- No AT shortcut either: the TR-069 verbs (`AT+ZTR069`, `AT+ZCWM`, `AT+ZACS`,
  `AT+ZCWMP?`) all answer `6003` (unsupported).

A CPE only Informs to the URL it already holds, and we can neither write that
URL nor spoof its DNS from the LAN side, so TR-069 cannot be the first code
execution on a stock box2. The only levers remain those in section 6.

## 6. box2 first-exec: exhaustive negative

Every non-injection path to the FIRST code execution was tested and fails:
TZ_CMD_SECURE_LOGIN (no handler); nv flip + reboot (no telnetd, no rc.sshd until
one is written); SET_DEVICE_MODE debug/factory
(does not start adbd; USB functions unchanged); the clean upload endpoints (random
or fixed non-executed temp paths); no cron. So the only levers that actually
execute code on box2 are: (a) injection (`REMOVE_WHITE_SITE` ids
`1 $(cmd)`, the original wrice method) as a one-time bootstrap, then write the two
vendor paths so the shipped `/dropbear` starts on its own (section 2); (b) reflash box1's retail firmware (identical
hardware, byte-identical MTD map); (c) the firmware updater with a crafted package
(brick risk). `send_at_tools` (the current code's AT injection) is NOT even
present in box2's SPA.

## 7. AMT mode (engineering/manufacturing test)

- `SET_DEVICE_MODE` goform (goahead `zte_mgmt_set_devicemode`, AUTHENTICATED,
  field `debug_enable` in `user|debug|factory|amt`) works on box2 and answers
  `"set_devicemode successfully!"`. There is also a `/bin/zte_amt` binary
  (37164 B) and `/bin/zte_bip`.
- What AMT is: modem Assembly/Manufacturing Test. goahead strings: `g_amtCommNvCfg`,
  `lte_amt_bands`, `amt_write_nv_item`, `amt_write_test_flag_item`, `amtnv.c`.
- nv profile (read live, these are DEFAULTS, not an active flag):
  `usb_devices_amt=acm,diag`, `PID_AMT=0201`, `usb_acm_num_amt=2`,
  `lte_amt_bands=68,0,8,0,160,1,0,0,0`.
- Why it bricks: in AMT the USB gadget switches to `acm,diag` only (PID 0201),
  dropping RNDIS and ADB. The network and web UI disappear; only a diag/acm
  serial pair remains. The unit is not dead, just unreachable by normal means.
- Normal USB composition (verified now): `rndis,diag,adb,acm`, `debug_enable`
  empty.
- Exit while STILL reachable: `SET_DEVICE_MODE debug_enable=user` restores the
  normal gadget. Wired into `amt.switch_mode(client,"user")` and the GUI Device
  page (Recovery -> Exit AMT). `amt` is refused by the code on purpose.
- Exit once FULLY in AMT (rebooted, acm,diag only): the web path is gone, so the
  button cannot help. Recovery is over the diag port. The vendor `AmtTool.exe`
  ("Switch to Normal") does this but is Enigma-packed; `strings` on it yields
  nothing, so its wire protocol cannot be lifted statically. An open replacement
  would be a QCDM/diag NV write that restores the USB-composition NV, but the
  exact NV item is not yet identified (would need an AmtTool USB capture or deeper
  modem-NV recon, likely via `/bin/zte_amt`). NOT implemented.
- debug and factory modes do NOT start a shell daemon (tested: no adbd, functions
  unchanged). They are not a shell path. NEVER switch to amt: it bricks.

## 8. Core binaries (box2)

`/bin/goahead` (344640 B, web/goform backend) + `/bin/webs` launcher;
`/sbin/zte_cpe` (675536 B, core daemon); `/bin/zte_volte_main` (746408);
`/bin/zte_amt`, `/bin/zte_bip`, `/bin/zte_pcs`, `/bin/zte_log_agent`;
`/bin/auto_upgrade`, `/bin/tz_upgrade_client`, `/sbin/auto_upgrade_check.sh`.
`/dropbear` at `/`. No `/usr/sbin/telnetd`, no `/etc/rc.d/rc.sshd`, no adbd. None
of them is added by hand any more (section 2).

## 9. AT over USB: the shell trigger on box2

box2's AT channel works over the vendor interfaces once they are on WinUSB
(`zte-winusb` package, MI_02/MI_04/MI_05). MI_04 (`0x04` out, `0x84` in) and
MI_05 (`0x05`/`0x85`) both speak AT, `\r` terminated, drain until 400 ms idle.

- usbser is NOT an option, measured: bound to `zte_usbser`, COM15 (AT), COM14
  (LOG) and COM13 (modem) appear and open, but every `SetCommState` fails with
  ERROR_GEN_FAILURE (31) because the interfaces refuse SET_LINE_CODING - they
  are raw vendor pipes, not CDC-ACM. WinUSB is the binding that works, which is
  what `zlts20.atusb` drives through `winusb.dll` (bulk 0x04/0x84), no libusb.
  `winusb` also needs the handle opened with FILE_FLAG_OVERLAPPED, otherwise
  `WinUsb_Initialize` returns ERROR_INVALID_HANDLE (6).
- The device interface GUID per node is not the USB class GUID; it is whatever
  the bound INF registered (`{EBD41EB1-...}` for `zte-winusb`). `atusb` reads it
  per device from `...\Enum\USB\VID_19D2&PID_0582&MI_0x\<inst>\Device
  Parameters`, so any WinUSB INF works.
- Crosstalk trap, hit and fixed: with the AT channel on USB, probing
  `192.168.1.1:4719` on the default route reached box1 over Wi-Fi and reported a
  false success. `atusb` now pins the port probe to this PC's RNDIS address
  (`own_link_source()`), and the same run correctly reports no port.

- `AT` OK, `AT+CGMM` `S20-V3T-B-P24U02-20210326`, `AT+CGMR`
  `CPE_S20_new_RR_B-P24U02`, `AT+CGSN` `860491052835626`.
- The only vendor-specific command in this build is `AT+ZTELNET`. Set form is
  supported (`AT+ZTELNET=1` -> `+ZTELNET: 1`, OK, also `=1,1`), query `=?` is
  not. Everything else probed returns `+CME ERROR: 6003` (unsupported):
  ZSEC/ZADB/ZADBD/ZSSH/ZSSHD/ZDROPBEAR/ZDEBUG/ZSHELL/ZSH/SHELL/ZCMD/ZEXEC/
  ZCDRUN/ZUSBMODE/ZOPRT/ZPORT/ZUSB/ZHELP/ZVER/ZPAS/ZDBG/ZNV, plus `ATI` and
  `AT+CLAC`. There is no AT command that runs a command or starts dropbear
  directly.
- `AT+ZTELNET` is implemented in `/lib/libatext.so` (the only file on the box
  carrying the `ZTELNET` string; `zte_cpe`, `goahead` and `webs` carry none). Its
  strings give the exact set-form behaviour: `killall -9 telnetd`, then
  `/usr/sbin/telnetd -p 4719`, plus the nv key `telnetd_enable`. The path is
  hardcoded and the argument is an integer (`invaild user_cmd == %d`), so AT
  cannot name another binary or pass a command line.
- Correction to an earlier reading: the no-login root shell on :23 was NOT
  started by AT. It was the injected `/tmp/busybox telnetd -l /bin/sh` (ppid 1,
  that exact argv, while `PATH=/sbin:/usr/sbin:/bin:/usr/bin` has no `/tmp`, so
  nothing on the box resolves a bare `busybox` to it). `/tmp` is tmpfs, so it
  dies on reboot and no vendor path restarts it.
- The app now drives this itself, over the interfaces it finds: `zlts20.atusb`
  enumerates the unit's WinUSB (or COM) nodes, labels them by the name the unit
  gives them, proves the AT one with `AT`, sends `ZTELNET`, and accepts the
  result only if a port actually opens on the unit's own link. `zlts20 at`,
  `zlts20 at --send`, `zlts20 at --start-shell` and `zlts20 discover --enter`
  (which falls back to AT after the goform path) all use it.
- Live on box2, over MI_04 on WinUSB: `AT` -> `OK`; `AT+CGMM` ->
  `+CGMM: S20-V3T-B-P24U02-20210326`; `AT+CGMR` ->
  `+CGMR: CPE_S20_new_RR_B-P24U02`; `AT+ZTELNET=1` -> `+ZTELNET: 1` + `OK`. No
  port opens afterwards, which is the honest result for this build: its handler
  runs `/usr/sbin/telnetd`, and this rootfs does not ship that binary.
- From that root shell the native binary starts as documented in section 8:
  `/dropbear -p 22 -r /etc/dropbear/dropbear_rsa_host_key -P /tmp/dropbear.pid`
  returns 0 and the port answers `SSH-2.0-dropbear_2016.74`. The host keys are
  already on disk in `/etc/dropbear` (`dropbear_rsa_host_key`,
  `dropbear_dss_host_key`), so no key generation is needed. Login is still the
  box's `/etc/passwd` root entry, so SSH is reachable but needs that password.
- The route is independent of `TZ_CMD_SECURE_LOGIN` (unimplemented here) and of
  login: no web credentials, no CSRF token, no goform. What it is not is a
  dropbear starter by itself: it only ever runs `/usr/sbin/telnetd`.

## 10. Login / CSRF recap (both boxes)

`POST /reqproc/proc_post goformId=LOGIN`, `username=Base64(account)`,
`password=Base64(sha256hex(nonce+pw))`, `result:"0"` = success. box1 nonce via
`get_random_login` proc_get cmd + raw CSRFToken on writes; box2 nonce via
`GET_RANDOM_LOGIN` goform, NO pre-login CSRFToken, and writes use
`CSRFToken=sha256(cookie)` where cookie is the LOGIN response token (its
`get_token` cmd stays empty). A non-incrementing `result:"1"`/`"3"` means the
REQUEST is malformed, not wrong credentials. See `client.py` and
`device-variants.md`.
