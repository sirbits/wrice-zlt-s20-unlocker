# zlt-s20-unlocker SPEC (terse, source of truth)

Device-ownership toolkit for ZLT S20 (ZTE welink). NOT a speed-cap bypass (cap
is carrier core-network). Repo: sirbits/wrice-zlt-s20-unlocker. Commits: sirbits
only, no co-author. No em dash.

## Components (status)
- client [done]: login Base64(sha256(random_login+pw)); proc_get/proc_post;
  login_auto (lockout-safe); PASSWORD_ENCODE from config.js.
- devices [done]: 2-axis (hardware cr_version/TAC + software firmware);
  config.js fingerprint; camouflage detection (UI says UFI, hw is CPE_S20).
- commands/goforms [done]: typed reads + writes (APN, band, bearer, operator).
- usb [done, read-only]: serial ports, ZTE VID 19D2, AT identify (pyserial opt).
- amt [done, read-only+guarded]: engineering MODE (not AT); switch disabled.
- cli [done]: ping/identify/info/dump/get/amt/usb.
- gui [in progress]: see below.
- shell [SOLVED - live 2026-11-30]: a root shell IS reachable; prior "patched"
  note was wrong - it probed only 23/22. REAL ports on this build: stock telnetd
  4719 (/sbin/start_telnetd.sh runs telnetd -p 4719), dropbear ssh 8357, our
  BUNDLED busybox telnetd 23, adbd 5555. Drops straight to root BusyBox (ash),
  no login, uid=0. shell.py probes TELNET_PORTS=(23,4719)/SSH_PORTS=(8357,22)
  and open_shell auto-detects. Flag path (TZ_CMD_SECURE_LOGIN) + AT-injection
  fallback kept for other builds. From an open shell, onbox.enable_telnet starts
  stock telnetd with no injection/reboot.
- tr069 [SOLVED - live Inform 2026-11-30]: app hosts a real CWMP ACS
  (zlts20/acs.py) on 0.0.0.0:8720 POST /cwmp. The no-injection, no-config.bin
  way to point THIS patched unit at our ACS: over the root shell, the ACS URL is
  a plain NV param (nv get/set tr069_ServerURL). onbox.point_acs sets
  tr069_ServerURL + connection-request creds + PeriodicInform, then restarts
  netcwmpd (kill $(pidof netcwmpd); netcwmpd & - it is a child of init, PPid 1,
  not respawned). Default leaves it in RAM only (no nv save) so a reboot reverts;
  --save persists. VERIFIED: patched unit sent a real BOOTSTRAP Inform to our ACS
  (OUI 98A942, ProductClass ZLT S20); original URL restored after. The web API
  still exposes NO tr069 write goform; the shell path is how we set it.
- config.bin ACS-pointing [SUPERSEDED by the shell path; offline tooling kept]:
  with a root shell the on-box nv set is the clean route, so no config.bin
  upload is needed. goahead recon showed config import is a configupdate.zip (not
  raw config.bin) via websCgiHandler/UPLOAD_FILENAME, and export is
  export_sys_config.bin - left unused. zlts20/config_bin.py (offline ZTE crypto +
  edit/round-trip, self-test passes) is retained for off-box config.bin work.
- onbox [done - live]: zlts20/onbox.py = no-injection on-box ops over a root
  shell: nv_get/set/save, read_tr069, point_acs/restore_acs, restart_cwmp,
  daemons, enable_telnet, pull_file. CLI: zlts20 onbox tr069|daemons|
  enable-telnet|point-acs|pull. Marker-wrapped command capture strips telnet
  echo/prompt noise.
- busybox limitation: the device busybox is minimal (NO base64/nc/od), so raw
  telnet can't transfer big binaries and we BUNDLE a full busybox (lands at
  /tmp/busybox, gone on reboot). pull_file serves the target via the bundled
  busybox httpd and fetches over HTTP (goahead pulled this way, 336272 bytes).
  Must kill the httpd by its captured pid, never pidof busybox (that would also
  kill the bundled telnetd serving the shell on 23).
- firmware dump [done]: over an open shell, parse /proc/mtd, stream partitions
  out as base64 (zlts20/firmware.py).
- mgmt server [done]: gui/server.py hosts shell terminal + ACS console in the
  user's browser (127.0.0.1) since they don't fit the 386px window; /cwmp binds
  0.0.0.0 so a CPE can reach it.

## Detection: three paths
WiFi/HTTP (192.168.1.1), LAN/HTTP (Ethernet, same web API), USB (serial/diag).
All three feed one DeviceInfo.

## Login
Auto-login default admin once (lockout-safe). Password is NOT always admin and
API may not expose it -> GUI shows a login box on failure; user supplies it;
store working pw for session.

## GUI (MyExe VPN design language, must-match)
- ONE frameless window, two columns (no detached windows; a lone top-level
  window is OS-clamped to ~120px min width, so a slim rail must live inside).
- Footprint = VPN's: 386 wide x 311 tall. main(346) + GAP(2) + rail(38).
- Columns: left = main display; right = rail of fixed 38px buttons
  (close, minimize, theme, export, shell, disclaimer), spaced down 311.
- Clay theme #fdfaf7, accent #c15f3c. Frameless, native pywebview-drag-region
  (NOT custom Win32 begin_drag). No scrollbars; content fits fixed size.

## AMT / AmtTool.exe
AmtTool.exe is Enigma-packed (hence AV-flagged) -> protocol NOT statically
recoverable; do NOT run/bundle/commit it (git-ignored). To get its exact
protocol: USB capture while user runs it, then parse. Until then implement
STANDARD ZTE AMT over the USB path; AMT stays read-only + guarded.

## Rules
Token-lean: terse replies, cite path:line, no re-reads, cap command output.
Verify against live router at 192.168.1.1 (anonymous/read-only unless user OKs).
