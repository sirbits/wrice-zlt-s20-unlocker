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
- firmware dump, TR-069 ACS, shell injection [todo].

## Detection: two paths
WiFi/HTTP (192.168.1.1) + USB (serial/diag). Both feed one DeviceInfo.

## Login
Auto-login default admin once (lockout-safe). Password is NOT always admin and
API may not expose it -> GUI shows a login box on failure; user supplies it;
store working pw for session.

## GUI (MyExe VPN design language, must-match)
- Two detached frameless windows that move together (rail docks to main via
  Win32 SetWindowPos from a bg thread; pywebview move() freezes -> do not use).
- Whole-app footprint = VPN: 386 wide x 311 tall, gap included.
  main 346 + GAP 2 + rail 38 = 386. height 311.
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
