# Device payloads

Binaries the app pushes onto a device to bootstrap access. Kept here so the tool
can reproduce what the original wrice did, without re-deriving it each time.

## rc.sshd

The firmware's own SSH boot hook, for builds that call it but do not ship it.

- size: 575 bytes, `#!/bin/sh`
- sha256: `506a1a99e540451445727db447d527c9ad7cde70f13c13b9b2bb1f47cceb7446`
- origin: `/etc/rc.d/rc.sshd` from the retail S20_1.13.6 dump (kept under
  `old/`), byte for byte
- what it does: `killall dropbear`, then
  `dropbear -p ${SSH_PORT:-8357} -r /etc/dropbear/dropbear_dss_host_key
  -r /etc/dropbear/dropbear_rsa_host_key`
- it calls bare `dropbear`, so the build must also have it on `PATH`; on a box
  that ships `/dropbear` only, the app copies that binary to `/usr/sbin/dropbear`
  (no upload, no authored binary)

## telnetd

The vendor telnetd a stripped build calls but does not ship.

- size: 281644 bytes
- arch: ARM (ELF, 32-bit LE), same family as the busybox above
- sha256: `d768a7dcde025eb2226c972945ea9464a79dfa44e237f75fe1955d6d200c5058`
- origin: `/usr/sbin/telnetd` from the retail S20_1.13.6 dump, byte for byte
- used by `/sbin/start_telnetd.sh` and by `AT+ZTELNET` (which runs
  `/usr/sbin/telnetd -p 4719`), so restoring it makes both paths work

### How the app installs these (Shell page, "Patch box...")

`zlts20.onbox.patch_unit` reads the unit's own boot hooks (`/etc/rc`,
`/sbin/start_telnetd.sh`), takes the absolute programs they call that the build
does not have, and installs a payload file whose basename matches each one, or
copies the unit's own binary when it already has it (dropbear). It then sets the
`*_enable` flag of each daemon it restored (`nv save`), starts them through the
vendor's own starter scripts, and verifies every file (exists, executable, hash)
and flag on the unit. A hook target with no payload file is reported and left
alone, and flags for daemons the run did not restore (siproxd, adbd, ...) are
never written. Nothing is installed for a build that already has its daemons.

## busybox

A full BusyBox for the ZLT S20 family, as opposed to the minimal busybox baked
into the stock firmware (which lacks `base64`, `httpd`, `nc`, `od`, ...).

- size: 2124876 bytes
- arch: ARM (ELF, `e_machine` 0x28 / EM_ARM), 32-bit LE
- sha256: `403e64f5267f1eb4ed576f337da49e990d887d513d188833c91dcdf412acb94f`
- origin: extracted live from a second unit's `/tmp/busybox` over telnet
  (`busybox gzip -c | busybox base64`), i.e. the exact binary the original
  wrice tool uploads.

### Why / how it's used (the bootstrap)

A fresh unit over USB exposes an `adbd` (often an old/`offline`-to-modern-adb
build) and, once networking is up, an RNDIS link - but **no telnetd and only the
minimal busybox**, so the app's IP tooling (telnet shell, TFTP) has nothing to
talk to. The original tool bootstraps it via ADB:

1. `adb push payload/busybox /tmp/busybox`
2. `adb shell chmod 755 /tmp/busybox`
3. `adb shell /tmp/busybox telnetd -l /bin/sh -p 23`   # no-login root shell

After that, `telnet <device> 23` is a password-free root shell and the full
busybox provides `base64`/`tar`/`httpd` for file transfer. This persists until
the device reboots (`/tmp` is tmpfs), so it must be re-pushed after a reboot.

On a unit reachable only over USB-RNDIS that shares `192.168.1.1` with another
box, address it by binding the socket source to the RNDIS interface IP.

### Device recon (second unit, DEMO/engineering firmware)

- BusyBox v1.33.1 (2021-10-28); stock busybox at `/bin/busybox` (337144 bytes)
- NV store under `/mnt/userdata/etc_rw/nv` (`main`, `backup`, `nvshow`)
- MTD: mtd0 zloader, mtd1/2 uboot(+mirror), mtd3 nvrofs, mtd4 imagefs,
  mtd5 rootfs (35M), mtd6 resource, mtd7 userdata (66M), mtd8 yaffs
- also present: `/dropbear`, `/amt`, `/recovery`
