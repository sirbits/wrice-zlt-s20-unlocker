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
- shell [code done; blocked on THIS firmware]: enable daemons via
  goformId=TZ_CMD_SECURE_LOGIN (telnetdEnable/dropbearEnable/adbEnable). The
  flag PERSISTS (reads back 'y') but VERIFIED on the live unit: no daemon binds
  on WiFi/LAN even after REBOOT_DEVICE (telnet 23, ssh 22, adb 5555 all closed).
  The vendor patched the LAN-side daemon start. So on this build the shell needs
  either (a) AT injection via send_at_tools (url=<AT cmd>) - the engineers'
  workaround, exact AT string needs a USB capture (not shipped), or (b) the USB/
  diag interface (daemon may bind there, not LAN). Code supports flag + reboot
  (reliable on UNpatched builds) and the injection fallback.
- tr069 [done]: app hosts a real CWMP ACS (zlts20/acs.py): Inform/InformResponse,
  GetParameterValues/SetParameterValues, and the Download RPC (file-push: the CPE
  fetches a file the app hosts at /files/<name> and applies it as root - the
  clean way to push busybox/config, no injection/CGI). NOTE this firmware exposes
  NO tr069 write goform, so the router's ACS URL cannot be set via the web API
  here; remaining link to point THIS unit at the ACS = edit ManagementServer.URL
  in the config.bin (see mkst/zte-config-utility) + config-restore upload, then
  reboot. The ACS serves any CPE already pointed at it.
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
