# box2 (DEMO new_RR_B) live recon: shell access, AMT, boot, endpoints

Verified live 2026-12-02 against the physical box2 unit over USB-RNDIS (egress
source `192.168.1.178`, IP `192.168.1.1`, root telnet on port 23 from an injected
busybox telnetd). Firmware `CPE_S20_new_RR_B-P24U02`, BusyBox 1.33.1,
`uid=0(admin) gid=0(root)`, `Linux TZ 3.4.110-rt140 armv7l`. This is the stripped
DEMO/Transsion build; box1 is the retail RR21S build. Everything below is what the
unit actually reports, not assumption. Companion docs: `device-variants.md`
(identity, MTD map, cross-flash), `AMT.md`.

> **THIS PHYSICAL UNIT IS NO LONGER STOCK (2026-12-03).** Files were INSTALLED on
> it by us, taken from the vendor's own retail image. Section 2c lists them,
> classifies them as installed, and gives the revert steps. None of it is a
> stock-unit result: it needed a bootstrap shell to put the files in place.
>
> **NEXT AGENT: do not treat this unit as evidence for "software alone".** Keep
> looking for a path that works on a factory unit. Section 13 lists the open
> leads in priority order and section 12 lists what the binaries already prove,
> including what is dead, so nothing here is re-tested from scratch.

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
Login on 4719 is `admin/admin` and returns `uid=0(admin)`; it presents `TZ login:`
first in a plain client, and the banner after login is the busybox ash prompt.

**Classification: INSTALLED BY US, on this unit only.** It is not part of the
firmware, not reproducible on a factory box, and not the objective. It shows what
the DEMO image is missing and that the boot chain works once those vendor files
exist.

**Revert** (leaves the unit as it was found, apart from nv):

```
mount -o remount,rw /
rm -f /usr/sbin/telnetd /usr/sbin/dropbear /etc/rc.d/rc.sshd
mount -o remount,ro /
nv set telnetd_enable=n; nv set dropbear_enable=n; nv save
```

`zlts20.onbox` has the pieces: `missing_targets()` reports what the unit's own
boot hooks call but the build lacks, `install_file()` writes a file with a hash
check and the remount sandwich, `unpersist_dropbear()` clears the ssh hook.

The app now does this in one place, for any unit that exposes a root shell: the
Shell page's **Patch box...** button (POST `/api/shell/patch`, `onbox.patch_unit`)
asks first, reads that unit's own hooks, installs the matching vendor file from
`payload/` by basename (or copies the build's own dropbear when it already ships
it), sets only the `*_enable` flags of daemons it actually restored, starts them
with the vendor's own starter scripts, and verifies every file (exists,
executable, hash) and flag on the unit. Hook targets with no payload file are
reported and left alone, and a build that already has its daemons is untouched.
`unpatch_unit()` clears the flags again. Verified live on box2 for the no-op
path and the fetch/hash path; the write branch is the same `install_file` used
for the manual install above.

**Live state after the install (2026-12-03, uptime 647 s):**
`/usr/sbin/telnetd -p 4719` and `dropbear -p 8357` both running, started by
`/etc/rc` and `/sbin/start_telnetd.sh` at boot with no client action;
`telnetd_enable=y`, `dropbear_enable=y`; `/yaffs/apply_config.conf` still says
`telnetd_enable_u="n"` yet the flags survived the reboot, so `tz_listen` did not
re-apply that file on this boot.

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
  file was reported to land at the FIXED, persistent
  `/mnt/userdata/tz_upgrade_file_path/V3Tupdatefile`. **That is not reproduced.**
  Measured with a root shell on 2026-12-03: the `V3Tupdatefile` there is a
  pre-existing 64-byte userdata placeholder (md5
  `dc6719f047e2144a264f3c820748c3f7`, mtime `Jan 1 2000`), and four uploads
  (64 B of `Z` as `probe.bin`, a 121-byte zip as `probe.zip`, the same zip as
  `V3Tupdatefile`, and `fw_probe.gz`) all answered `{"result":"success"}` while
  leaving size and md5 byte-identical. The handler acks without storing the body
  in that directory for these request shapes, so "the upload lands at
  V3Tupdatefile" is an open question, not a fact; every note that depended on it
  is marked. Staging only either way: the flash/apply is a separate trigger
  (`/bin/tzextract`, `/bin/tz_upgrade_client`, `/bin/auto_upgrade`,
  `/sbin/auto_upgrade_check.sh`).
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
- **Uploads DO write, and this needed no injection (2026-12-03).** The same URL
  writes the body byte for byte when the request carries the SPA's session shape:
  a `requests` session from `ZltClient` (its headers plus the pre-login cookie it
  obtains from `GET_RANDOM_LOGIN`). A 4096-byte random body landed as
  `V3Tupdatefile` with a matching md5, and a second 4096-byte body replaced it
  with a matching md5 again. So the delivery half of the problem is solved
  without a shell. What does not work is a bare anonymous multipart POST with a
  fresh `requests` session: that one returns `success` and stores nothing, which
  is what the earlier retest measured.
- The uploaded NAME is still ignored: `probe2.bin` and `configupdate.zip` both
  land as `V3Tupdatefile`, so this endpoint cannot target `configupdate.zip`.
- Decisive retest (2026-12-03): two 200 KB random bodies, posted as
  `ZLT200K.bin` and `upgrade.img`, each answered `{"result":"success"}` and left
  the staging directory byte-identical (still the 64-byte placeholder, same md5)
  with no new file anywhere under `/mnt/userdata`. The handler on this build
  acknowledges and discards the body, so it is not a write primitive at all.
- Delivery reached the appliers only as far as staging. `TZ_START_SYSTEM_UPGRADE`
  and `TZ_START_CONFIG_UPDATE` both exist in box2's own goahead (string present,
  and `tzextract` / `tz_macwriter` too) but both answer `{"result":"failure"}`
  without a session, and box2's `LOGIN` still answers `result` `1`/`3` from our
  client even with the SPA's exact body (`username`/`password` base64 of
  `sha256(random_login + password)` from `GET_RANDOM_LOGIN`). `cmd=get_token`
  answers `invalid cmd` on this build and `get_random_login` then began answering
  that too, so the web layer needs a fresh look before the apply trigger can be
  called at all. Nothing was flashed and nothing was extracted by these attempts.
- The update package format was proved on the unit: an `openssl enc -aes256 -k
  tzv3tkeeper -md md5` blob uploaded this way decrypts with the unit's own
  `openssl enc -d` and passes `unzip -l`, so a package can be built and delivered.
- Both extraction paths refuse traversal, measured: `busybox tar` prints
  `removing leading '../'` and writes nothing outside the target directory, and
  `/bin/unzip` is Info-ZIP, which strips `../` the same way.
- The signature gate is real, measured on the unit's `openssl 1.1.0`: a failed
  `rsautl -verify -out digest.txt` truncates `digest.txt` to 0 bytes, so a
  pre-seeded `digest.txt` inside the package does not survive, and `updateit`
  cannot be reached without a signature over the `.img`.
- Retested from a root shell (2026-12-03): the directory held only
  `V3Tupdatefile` after every upload, and that file is a placeholder the userdata
  image ships, unchanged by four uploads of different names, types and sizes
  (section 5). No path to `/mnt/userdata/tz_upgrade_file_path/configupdate.zip`
  was observed through this endpoint, which is what the config update applier
  reads (section 12), and no traversal write was observed either.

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

## 11. Session log: what was established, and in which pass

Earlier pass (before 2026-12-03):

- AT works over USB on MI_04/MI_05 (WinUSB, or COM where the build is CDC).
  `AT`, `AT+CGMI`, `AT+CGMM`, `AT+CGMR`, `AT+ZTELNET?` answer; `AT+ZTELNET=1`
  is accepted but starts nothing because `/usr/sbin/telnetd` is absent.
- The AT whitelist answers 6003 for CLAC, ZHELP, ZSHELL, ZFILE, ZFTP, ZSEC
  writes, ZCFG, ZNV, ZNVRAM, ZUSB, ZADB, ZLOG, ZDIAG, ZPORT, ZUPGRADE, ZFOTA,
  ZDEBUG, ZTR069, ZCWM, ZACS. `AT+ZSEC?` is read-only (`+ZSEC:0,0`).
- `TZ_CMD_SECURE_LOGIN` and eleven naming variants return `failure`; a control
  goform returns `success`, so the dispatcher is live and the handler is absent.
- The SPA was pulled over RNDIS and read: the daemon switches and every goform
  name used by both UIs came from there.
- Port sweep of 28 ports: only 53/80/443.

This pass:

- Source binding decides which unit is under test: `192.168.1.178` reaches box2
  (`/main.html`, Orange SPA), the default route reaches box1 (`/index.html`).
  Several earlier "box2" results were really box1 until this was enforced.
- `cgi-bin/sys_update/` accepts an invalid 64-byte body anonymously and answers
  `success`; `fw_update/` rejects it with `failure5`. Both need POST.
- The upload answers `success` but was not observed to store the body; see the
  measured retraction in section 5. The name is ignored.
- TR-069 is closed for four independent reasons (section 5b).
- The hidden engineering pages (`/export.html`, `/export_content.html`, tool
  password, `export_information`, `send_at_tools`) belong to the RETAIL unit.
  box2 serves neither page. `zlts20.webtools` now drives that AT passthrough on
  builds that have it, with USB AT as the fallback.
- A complete retail S20_1.13.6 flash dump exists in `old/` (rootfs, userdata,
  yaffs, imagefs, nvrofs, resource, uboot, zloader). It is the vendor source for
  every file installed on box2 and for the boot-script facts below.
- Boot chain on the DEMO unit, read with root: `/etc/rc.d` has no `rc.sshd`;
  telnetd needs the absent `/usr/sbin/telnetd` and `nv LanEnable == 1`;
  `/bin/busybox` and `/dropbear` are present; nothing under `/yaffs` or
  `/mnt/userdata` is executed at boot.
- Durable root installed from vendor files and proven across a reboot
  (section 2c). Classification: INSTALLED BY US.

## 12. Binary reconnaissance (strings/logic, the way goahead was read)

All of these are from the retail dump in `old/`, which is the same family as the
DEMO unit; each line is what the binary or script actually contains.

- `bin/goahead`: owns every path under `/mnt/userdata/tz_upgrade_file_path/`
  (`V3Tupdatefile`, `configupdate.zip`, `export_sys_config.bin`, `fw_*`, `pbm.db`,
  `tcpdump.pcap`, `tz_nvshow`, `userConfig`). Handlers: `cgi-bin/sys_update/`,
  `upload/` (runs `upload.cgi`), `fw_update/`, `export_update/`,
  `export_tcpdump/`, `httpshare/`, all POST only. Serves
  `export_sys_config.bin` with `Content-Disposition: attachment`. Publishes
  generated files into the web root with `ln -sf` (`/tmp/export_information.bin`,
  `/tmp/one_key_export1.bin`, `/tmp/at_send.log` -> `/data/send_at.html`).
  Decrypts firmware with `openssl enc -d -aes256 -k` and a literal key
  `Haha_Meixiang1daoba?`, and reports `failure5` when a package is rejected.
- `bin/tz_macwriter` (`tz_macwriter tz_update`, which goahead and netcwmpd call)
  is the CONFIG APPLIER: `mkdir %stz_config_update && unzip -q -o %s -d
  %stz_config_update`, `mv %stz_config_update/*.conf %s`, `mv imsi.txt`, then
  `cp -f *.png *.jpg *.gif` into the web tree, `nv set tz_update_config_state`,
  and `apply_config` of `/yaffs/apply_config.conf`. Its input is
  `/mnt/userdata/tz_upgrade_file_path/configupdate.zip`. It also contains
  `send_system_cmd %s`, `system`, `popen` and the literal `telnetd -l /bin/sh`.
- `/bin/tzextract` is a SHELL SCRIPT on the unit (2745 B, Oct 2021, present on
  box2 as well as in the dump). It is the system-update applier and it opens with
  `mount -o remount w /`:
  1. `unzip -P tzv3tkeeper -t /mnt/userdata/tz_upgrade_file_path/V3Tupdatefile`;
     if that fails, `openssl enc -d -aes256 -k tzv3tkeeper -p` onto
     `tmp_aes_decry`, then test again.
  2. If it is a zip: `unzip -P tzv3tkeeper $updatefile` (all entries, into the
     staging dir), then `rm V3Tupdatefile`.
  3. `openssl rsautl -verify -pubin -inkey /etc/rsa_public_key.pem -in
     signature.bin -out digest.txt`, then compare the sha256 of the `*.img` in
     the directory against the first 64 characters of that digest (and its second
     field, for the Windows-generated variant). Mismatch: remove the payload,
     `nv set tz_upgrade_state=error`, exit 1.
  4. Only if it matches: `unzip -P tzv3tkeeper $updatefile updateit`,
     `chmod +x updateit`, `./updateit $updatefile`. A `check_version` guard
     compares `nv tz_version` with the `TOZED_VERSION` line inside `updateit`
     unless `nv tz_account_power=1`, `nv tz_upgrade_state=tr069_update`, or
     `nv tz_web_desc_update_switch=1`.
  Consequences: the zip password is a hardcoded literal (`tzv3tkeeper`), so a
  package can be BUILT, but `updateit` runs only after the RSA check passes over a
  real `.img`, which needs the vendor's private key. The extraction is done by
  `/bin/unzip`, which is Info-ZIP on this build (busybox here has no `unzip`
  applet), and Info-ZIP strips leading `../` from entry names, so the bulk
  extraction before the signature check is not a traversal write either.
- `bin/netcwmpd` runs `tzextract > %s 2>&1 &` and
  `mv -f //mnt/userdata/tz_upgrade_file_path/%s /%s` for a downloaded module, so
  the TR-069 side is the other caller; it is not running on this unit.
- `bin/goahead`'s upgrade path does `rm /mnt/userdata/tz_upgrade_file_path/*`,
  then `tz_macwriter tz_update &` and `tzextract &`. That is what
  `goformId=TZ_START_SYSTEM_UPGRADE` ends up calling. The config side is the same
  shape: an "open config update temp file" branch writes
  `tz_upgrade_file_path/configupdate.zip` and `TZ_START_CONFIG_UPDATE` applies it,
  which is the path `netcwmpd` drives, not the web UI.
- `bin/goahead` routes `.bin` uploads to `/cgi-bin/zte_upload/upload.cgi`. On
  box2 that URL answers `404 Document Error: Site or Page Not Found`, and
  `/cgi-bin/upload/` answers `Access Error: Data follows` (the CGI program is
  missing), so both are dead ends on this build, like the engineering pages.
- `cgi-bin/httpshare/` is the SD/USB card manager: its database lives at
  `/etc_rw/config/httpshare_db`, its goforms are `HTTPSHARE_NEW/DEL/RENAME/
  ENTERFOLD/AUTH_*/MODE_SET/CHECK_FILE`, and every path it names is a card or
  USB mount. It has no rootfs or `/mnt/userdata` target.
- `lib/libatext.so` (the AT extension library box2 loads): `killall -9 telnetd`
  and `/usr/sbin/telnetd -p 4719` behind `AT+ZTELNET`, plus an FTP/FOTA module:
  `MYFTPOPEN=`, `MYFTPGET=`, `MYFTPPUT=`, `MYFTPSIZE=`, `MYFTPCLOSE`,
  `ext_ftpopen_req %d,%s,%s,%s,%d,%d,%d`, `zteftp_fota_reqmsg`. So the CODE for
  AT-driven file transfer is in the family build; box2's AT table does not
  expose it (`AT+MYFTPOPEN?`/`=?` and the rest answer 6003).
- `bin/auto_upgrade`: curls `nv auto_upgrade_url` / `auto_upgrade_host` /
  `port1|2` / user+pass into `V3Tupdatefile`, then runs
  `/sbin/auto_upgrade_check.sh`. That script requires `signature.bin` verified
  against `/etc/rsa_public_key.pem` AND `version.img` decrypted with
  `openssl -aes256 -k tzv3tkeeper -md md5`. A crafted package is out.
- `sbin/zte_cpe`: AT verb table and the WiFi/PPP/TR-069 glue; the scripts it
  runs (`/sbin/ppp_updown.sh`, `/sbin/tc_tbf.sh`, `/sbin/wan_ipv4.sh`, ...) are
  all fixed-path vendor scripts with numeric arguments, no user string.
- `bin/flash`: MTD writer with `default_config_path=` and file read helpers, no
  command string from input. `bin/fs_check`: mounts/attaches mtd and yaffs2 with
  fixed arguments.
- `etc/rc.d/rc.sshd`: `killall dropbear` then `dropbear -p ${SSH_PORT:-8357}
  -r /etc/dropbear/dropbear_dss_host_key -r .../dropbear_rsa_host_key`. Bare
  `dropbear`, so PATH must contain it: retail ships `/usr/sbin/dropbear`, box2
  ships `/dropbear` only.

## 13. Open leads for the next agent (priority order)

1. **AT table on other variants.** The FTP/FOTA AT code exists in
   `libatext.so` but this build answers 6003. On any new unit, enumerate first
   (`AT+CLAC`, then a dictionary sweep of `MYFTP*`/`ZFILE`/`ZUDISK*` in query
   form only): if a verb is exposed, AT can move a file with no daemon, no
   reboot, no shell and no web login. Cheapest unexplored lever in the family.
2. **The staging write is solved; the apply trigger is not.** `cgi-bin/sys_update/`
   writes `V3Tupdatefile` byte for byte from a request shaped like the SPA's
   (a session carrying its pre-login cookie and headers), with no login and no
   shell (section 5). What is still missing on box2 is the session that lets
   `TZ_START_SYSTEM_UPGRADE` / `TZ_START_CONFIG_UPDATE` run: both exist in its
   goahead and both answer `failure` without one. Re-derive `LOGIN` from
   `/static/js/chunk-85b75b8e.js` (`user_get_token` returns `random_login`, the
   body is `username`/`password` base64 of `sha256(random_login + password)`, and
   writes then carry `CSRFToken = sha256(response.cookie)`); our client's flow is
   not reproducing it yet. The other writers to look for are `netcwmpd` (needs
   `tr069_app_enable=1` and a reachable ACS, and it is not running here) and the
   L2 listener `tz_upgrade_client -i br0 -D`. Measured on box2: `tz_listen`
   is running (its own IPC daemon) but no `tz_upgrade_client` process exists and
   `/proc/net/packet` is empty, so no raw-socket listener is bound on this boot.
   A variant that does start one is a real LAN-side lead.
3. **`tzextract` and the signature gate (measured, not guessed).** The applier is
   on box2; it unzips with the hardcoded password `tzv3tkeeper` and runs
   `./updateit`, but only after `openssl rsautl -verify` against
   `/etc/rsa_public_key.pem` matches the sha256 of the `.img`. Info-ZIP's `unzip`
   strips `../`, so the bulk extraction that happens before the check is not a
   traversal write. The one branch not exercised is the `check_version` guard,
   which is skipped when `nv tz_account_power=1`; it only matters after a
   signature, so it is not a way in by itself.
4. **What a config package can write, if one ever reaches the applier.** It is
   extracted into `tz_config_update`, `*.conf` is moved to `/yaffs` (becoming
   `apply_config.conf`, which sets the daemon flags at boot) and images are copied
   into the web tree. That is a legitimate stock-unit shape for the daemon flags,
   but it still needs a body at `configupdate.zip`.
5. **Updater with a real package.** `auto_upgrade` and `tzextract` are both
   signature-gated, so only a genuine vendor package is usable. If one is
   obtained, diff it against the dump in `old/` before touching a unit.
6. **The shape to reuse once any write exists.** Do not repeat the manual
   install: `onbox.patch_unit` (the Shell page's **Patch box...** button) reads
   the unit's own hooks, installs what they call from `payload/`, sets only the
   matching `*_enable` flags and verifies all of it on the unit. Proven on box2
   across a reboot, and now repeatable per unit instead of per session.

## 14. Web session on box2: how it is obtained

The DEMO SPA logs in as `admin` with the unit's own `user_Password` from
`/yaffs/apply_config.conf` (`x2UeUCfY` here), not `admin_Password` (`admin`,
which is the *shell* login).

Exact sequence, captured from the SPA itself through a loopback proxy that
forwards to the unit with the USB source address bound (the browser cannot bind
a source address, and 192.168.1.1 otherwise resolves to the Wi-Fi unit):

1. `POST /reqproc/proc_post` `isTest=false&goformId=GET_RANDOM_LOGIN` ->
   `{"random_login":"NNNNNNN"}`
2. `POST /reqproc/proc_post` `isTest=false&username=<b64 admin>&password=<b64
   sha256(nonce+password)>&goformId=LOGIN` ->
   `{"result":"0","power":"3","cookie":"1702306"}`
3. The session is a cookie the CLIENT mints: `random=<sha256(cookie)>`. Without
   it the unit treats every later request as anonymous.
4. With that cookie set, `GET /reqproc/proc_get?cmd=get_token` returns a real
   token and writes carry `CSRFToken=<sha256(token)>`.

Failure modes measured on this build: LOGIN with the nonce reply hashed whole
(the old wrapper bug) or without `isTest` answers `{"result":"1"}`;
`{"result":"3"}` is a real wrong password. After a failed LOGIN the parser
answers `{"result":"invalid cmd"}` for about ten seconds per client IP, not per
session, so attempts need spacing.

What the session unlocks: `TZ_START_SYSTEM_UPGRADE` answers
`{"result":"success"}` for a staged package and `tzextract` runs (staging dir
emptied, `tz_upgrade_state=error` at the RSA gate, no reboot). Cookie-less
requests to the same goform answer `{"result":"failure"}`, which is why the path
looked gated by something other than a session.

## 15. Authenticated upgrade chain, and what still gates it

With the session from section 14 the web path is now exercised end to end. No
step used a shell on the unit; the shell was only used to observe results.

1. `POST /cgi-bin/sys_update/<name>` with the package as the RAW request body
   writes `/mnt/userdata/tz_upgrade_file_path/V3Tupdatefile` byte for byte
   (md5 matches locally). The SPA's multipart upload adds a couple of hundred
   bytes around the file, so it is not byte-exact; the CGI answers
   `{"result":"failure2"}` for the raw shape but still stores it exactly.
2. `POST proc_post goformId=TZ_START_SYSTEM_UPGRADE` answers
   `{"result":"success"}` and runs `/bin/tzextract`.
3. `tzextract` uses the key `E=m*c^2_v3t` for BOTH the outer AES-256 layer
   (`openssl enc -d -aes256 -k E=m*c^2_v3t -md md5`) and the inner zip password.
   The earlier note about `tzv3tkeeper` is wrong for this unit.
4. The script extracts every member BEFORE the RSA verify. On a failed verify
   it removes only the `*.img`, `digest.txt` and `signature.bin`; everything
   else stays in the staging directory, `tz_upgrade_state=error`, no reboot.
   That makes the staging dir a drop for arbitrary files.

The config path then hands that drop to `tz_macwriter tz_update`
(`TZ_START_CONFIG_UPDATE`). Measured behaviour:

* it reads `<staging>/tz_config_update/tzupdate_config.conf` as its "encry
  config", requires a checksum, writes `<staging>/apply_config.conf`, moves
  `*.conf` to `/yaffs`, then runs `apply_config`;
* a plaintext config is refused with `encry config file check sum FAIL` and
  `/yaffs/apply_config.conf` keeps its md5 (`fedc93ad...`), although `/yaffs`
  is mounted rw and writable;
* its own `mkdir ... && unzip -q -o ...` step extracts nothing on this build
  (`mv` then reports the files missing), so a `tz_config_update/` directory
  carried inside the package is picked up instead.

`util_encrypt_file_content` in `libtozed.so` (ARM, symbols intact) is an 8-byte
repeating XOR with key `89 ef de bc 9a f8 78 89`; XOR alone does not satisfy the
config guard, so the checksum header or a further cipher sits in front of it.

Two gates remain, both crypto, neither auth:

* system upgrade: 1024-bit RSA verify against `/etc/rsa_public_key.pem`;
* config update: the encrypted, checksummed `tzupdate_config.conf` body.

Nothing from these tests persisted: staging is empty, no nv flag was written,
`apply_config.conf` is unchanged, and no applier process is left running.

## 16. The config body: what the guard expects, and what it rejects

`libtozed.so` keeps symbols, so the validator is readable. Both relevant
functions are Thumb and can be dumped with capstone plus pyelftools (pyelftools
and capstone installed locally; the unit has no binutils).

`util_check_if_config_file_is_valid(path)` reads the whole file, refuses it
above 0x19000 bytes, runs `util_encrypt_file_content` over the buffer in place,
then takes the FIRST FOUR BYTES as a big-endian length N and requires

    file size == ((N + 1) & ~1) + 6

so a valid body is `[BE32 N][N bytes][2 bytes]` and must total an even length.
The payload is then handed on as plaintext, which is why the guard is reported
as a checksum: the remaining test sits behind `util_check_if_config_file_is_valid`
and a second helper whose import could not be resolved without a PLT reader.

`util_encrypt_file_content` is an 8-byte repeating XOR over the buffer
(key `89 ef de bc 9a f8 78 89`), read from the literal pool at 0x1bdea.

Ruled out on box2 as `tzupdate_config.conf` for the config goform, each staged
through tzextract and replayed with `tz_macwriter tz_update`, all answering
`encry config file check sum FAIL` with `/yaffs/apply_config.conf` unchanged
(md5 `fedc93ad...`):

* plain text apply_config.conf;
* AES-256/CBC with `E=m*c^2_v3t` (the package key);
* XOR(key) over the plain text only;
* BE32 length + payload + two zero bytes, not XOR-ed;
* the same with the payload padded to even length;
* the same XOR-ed, both with a zero trailer and with a trailer that makes the
  ones-complement checksum of the plaintext zero;
* XOR-ed with a trailer solved so the checksum of the STORED bytes is zero.

Next: resolve `tz_macwriter`'s PLT (12-byte Thumb entries after a 20-byte
header, 77 entries against 75 `.rel.plt`) to identify the helper the guard
calls after the XOR, or obtain one genuine `configupdate.zip` and diff it.

### 16a. Corrections from the PLT attempt

The helpers the validator calls at 0x8b70 and 0x8f34 are NOT imports: `.plt`
starts at 0x9248 and its 75 entries run 0x925c..0x95ec, so both addresses sit
below it and are local functions of tz_macwriter. The stub form is
`add ip, pc, #0` / `add ip, ip, #imm2` / `ldr pc, [ip, #imm3]!`, which resolves
74 of 75 slots as `slot = (b.addr + 8) + imm2 + imm3` against `.rel.plt`; that
mapping is only useful for calls at or above 0x925c.

`tz_macwriter` with no argument removes `V3Tupdatefile` and prints only the rm
error, and `tz_macwriter restore` printed nothing and changed no file, so there
is no plaintext import mode to abuse.

No factory or default encrypted config exists to diff: a scan of every file in
the retail dump (581 files, 32..102400 bytes, even length) found zero that
satisfy the validator's size formula, with or without the XOR key.
