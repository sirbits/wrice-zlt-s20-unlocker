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

## Requests registry (spec-driven; keep current)
Status: [x]=done+in repo, [~]=partial, [ ]=pending.
- [x] GUI: muted dark "operator" theme for the browser consoles (not the MyExe clay look). gui/server.py _CSS.
- [x] GUI: interactive device shell - persistent session, command history (Up/Down), Ctrl-C/raw, click-to-focus. (Line shell; full-screen TUIs not supported over telnet.)
- [x] GUI: full-fledged CWMP ACS console - every RPC (Get/SetParameterValues, GetParameterNames, Get/SetParameterAttributes, AddObject/DeleteObject, Download/Upload, Reboot, FactoryReset, GetRPCMethods, ScheduleInform), ConnectionRequest, data-model browser, param search, name+value dropdowns from discovered params. acs.py + gui/server.py _TR069.
- [x] GUI: device admin login box (POST /api/login) for web-API ops.
- [x] GUI: WebSocket real-time ACS state push (/ws/tr069) with polling fallback.
- [x] Hidden TR-069 write goform FOUND + verified live: goformId=setTR069Config (acsUrl/acsUsername/acsPassword/acsAuth/tr069Enable), handled by goahead, absent from service.js. Sets tr069_ServerURL over the plain web API, no shell/injection/config.bin. goforms.set_tr069_config + GUI "point device at ACS". (restartTr069 goform returns result=failure on web; apply via onbox.restart_cwmp or reboot.)
- [x] Window background translucent while content stays solid: app.py transparent=True + index.html body rgba tint (cards/panels remain opaque).
- [x] GUI: REAL interactive terminal (xterm.js 5.3.0 + fit, vendored at gui/web/vendor/). NO type-at-bottom box: the prompt is inline in the terminal. gui/server.py serves /vendor/<f> and a /ws/shell WebSocket that raw-bridges the device telnet socket - enable_shell first, reader thread device->ws (IAC-filtered, _telnet_filter), client frames ws->device (_ws_recv_frame handles mask + partial reassembly + 126-len + close/ping). Shell page: term.onData->ws, ws(binary)->term.write, fit-to-size. Firmware buttons lazily open the line shell. Verified offline (filter + frame parser self-tests pass); live-untested (server launch blocked in this session - user runs via the app).
- [x] GUI: contrast/readability fix. Console was too dark to read; lifted _CSS tokens (bg #161a20, ink #e4e8ed/#fff, brighter muted #a6b1bd, teal accent #64d8c6), base font 13->14px, brighter buttons/inputs/tables, h3 + nav use full-contrast ink.
- [x] Professional terminal pass (Shell): scrollback persistence (sessionStorage), auto-reconnect w/ backoff+cap, copy-on-select + Ctrl+Shift+V/right-click paste, Ctrl+F find over buffer, ResizeObserver refit, colourised ls (ls --color alias; device busybox supports it), telnet default transport + auto-connect/focus on open, Clear keeps session.
- [x] Device-info speed: TelnetShell.exec now prompt-aware (returns on busybox # prompt) - ~30x faster (6 cmds 11s -> 0.32s). Was always sleeping settle+1.2s idle per cmd.
- [x] File transfer FIXED. Device native busybox has NO base64/httpd/wget-server/od, so base64-over-PTY (old firmware dump) wrote 0-byte files but reported saved. It DOES have tftp/wget/tar/gzip/dd/awk. New src/zlts20/tftp.py (receive-only TFTP server, octet, binds PC LAN IP). server _pull(): files direct, /dev/* via dd->temp, dirs via tar+gzip; _wait_cmd() blocks on completion marker. Fixed _fw_dump (verified mtd0 131072, nvroall 884736). New Files page (sidebar, colored folders/files, click folder=navigate, click file/Download=pull to Desktop/zlts20-files over tftp; verified /etc/profile, /mnt/nvrofs.tar.gz).
- [x] Advanced ACS (engine acs.py already full CWMP; added UI/presets, NOT a 3rd-party lib - none good in Python, GenieACS=Node). TR-069 page: Quick-task presets (WiFi SSID/pass, APN, periodic-inform interval, Inform-now, Reboot), one-click Discover full tree (GetParameterNames NextLevel=false -> fills data-model table), IPPing diagnostic. Each fires a ConnectionRequest so the CPE acts now. Live behaviour needs the device pointed at this ACS (untested live this session).
- [x] Multi-device support (two+ devices). device_host is now switchable at runtime: sidebar device selector (live up/down probe of 192.168.1.1 WiFi/LAN + 192.168.0.1 USB-RNDIS + any added IP), /api/device/host get+set, switching closes the old shell and retargets shell/tftp/files/unlock/firmware/ACS. NB a ZLT S20 on USB must present an interface (RNDIS gives it an IP, usually 192.168.0.1) for this to reach it; if Windows shows only a generic USB Composite Device (no VID_19D2, no RNDIS adapter, no COM), the device is not enumerating (cable/driver/USB-mode), not an app issue.
- [x] BUG fix: NameError 're' on file download - re was only imported locally in _fw_dump, not module-level, so _fs_pull crashed. Imported at top.
- [ ] Enumerate ALL hidden goforms; especially hidden enables for telnetd / dropbear(ssh) / adbd. NB engineers may REMOVE those binaries, so also find the best-available path.
- [x] CARRIER unlock (SIM/network unlock), one-click. LIVE-CONFIRMED on the unit: the lock is NOT Qualcomm baseband (AT+CLCK="PN",2 -> +CME ERROR 4, not implemented) but the welink nv/cfg store. Keys: tz_lock_sim, use_lock_net, tz_lock_plmn_state, tz_lock_plmn_list, plmn_unlock, net_select; unlock secret tz_unlock_plmn_pwd is READ off the device (family-safe, not hardcoded). This unit shipped already open (all flags 0/no, empty list, CPIN READY, COPS auto) - the perceived "lock" is the MTN data cap (carrier core), not a device lock. New src/zlts20/simunlock.py (read_status + idempotent unlock: nv set flags off, clear PLMN list, nv save, best-effort AT+CLCK unlock). New GUI /unlock page + sidebar "Unlock" (between Device and Shell), /api/unlock/status + /do open a short-lived telnet root shell (admin/admin) so it is truly one-click. Tool is `nv` (alias of cfg: get/getro/set/unset/show/save); AT via /bin/at_cmd on /dev/at_ps. AMT/AmtTool path unneeded. Verified live: compile, open_shell(admin), read_status, unlock ok=True saved=True.
- [x] BUG: app stuck on "Detecting device...". Root cause: index.html referenced the status element via the bare global `status`, which resolves to the built-in window.status STRING, not the element, so the text never updated (device/fw/signal did). Detection itself works on the RR21S build. Fixed: look up #status via getElementById.
- [x] App WINDOW rounded corners + translucent (NOT square). transparent=True makes the window layered so DWM/Win32 rounding is ignored; instead round the body's own translucent fill (index.html body border-radius:13px, inner panel 11px). "No border-radius" was only ever about the web CONSOLE pages, never the app window.
- [~] Port EVERY old-app function via the BETTER path (web-API goforms / nv over shell) NOT AT injection. DONE: /device console page + handlers exposing APN (APN_PROC_EX), network mode (SET_BEARER_PREFERENCE), operator scan+select (SET_NETWORK + poll m_netselect_status), band lock (TZ_GET/SET_LOCK_BAND), antenna/txpower, SIM/login lock (loginLock), plus a live status read (commands.Reads). All over the logged-in web API, no shell/injection. REMAINING: confirm against the actual OLD-app feature list (operator-scan parse is best-effort, needs a live sample to finalize); reachable via console nav (device/shell/tr-069).
- [ ] Keep AT-injection as a FALLBACK only where it actually applies. NB the web-API goform is primary for every ported function; AT fallback needs firmware-specific AT strings from a USB capture (per SPEC AMT note), so it is not wired yet - add per-function once the AT strings exist.
- [x] Web CONSOLE corners square again (app WINDOW stays rounded); console theme still light pending the user's own palette (they said "something else", will specify).
- DELIVERY NOTE: the user's running app launches from the MAIN checkout; commits must be pulled there (git pull) + the app restarted, or none of this is visible.
- [x] TR-069 CR username/password AUTO-FILLED when gettable: /api/tr069/devcfg reads tr069_ConnectionRequestUname/Password (logged client); falls back to the last Inform's ManagementServer.ConnectionRequest* params, then to our ACS's own creds (_CR_USER/_CR_PASS = zlts20) so the fields fill with creds that authenticate on units we pointed. This unit reports CR user=(none), so the fallback is why it is not blank.
- [x] Web console LAYOUT redesign: left sidebar app-shell (brand + vertical nav device/shell/tr-069) replacing the sparse stretched top navbar; content left-aligned, uses the width.
- [x] Terminal fix: /ws/shell connected an UNAUTH client so the telnet-enable goform silently failed. Now connects if telnet already up, else enables with logged_client(); clearer status when the daemon needs a reboot.
- [x] App WINDOW rounded reliably: transparent=True made it layered (Win ignores DWM + SetWindowRgn there) so it stayed square. Dropped transparent, resizable=False, round via SetWindowRgn hard clip. Trade-off: no true see-through (soft translucent tint only); acrylic can restore see-through later if wanted.
- [x] Core UX rule: the user does NOTHING manual (no reboot/shell/cmd knowledge). "Set ACS on device" now APPLIES itself: set URL (setTR069Config) then restart the CWMP client over the web (restartTr069); if the build refuses, auto-reboot via REBOOT_DEVICE goform. /api/tr069/reboot added. No "restart netcwmpd" text shown to the user.
- [x] WS upgrade fix: BaseHTTPRequestHandler sent HTTP/1.0 101 which browsers reject ("websocket error"); now writes HTTP/1.1 101. Fixes the real terminal + tr069 live push.
- [x] Terminal reader-thread crash (WinError 10038 on a closed socket) hardened; added "Enable telnet (reboot)" button -> /api/shell/reboot (set persisted flag + reboot) for when live goform enable does not start the daemon.
- [x] TR-069 Queue-an-RPC: parameter dropdown now adapts to the chosen RPC (objects for Add/Delete/GetParameterNames, leaf params for Get*/Set*), from the discovered data model or a preset list.
- [x] TR-069 file transfer BOTH ways (round-trip tested in-process): Send to device = Download RPC (from gui/push-files, dest by FileType: firmware/config/web). Get from device = Upload RPC: ACS tells the CPE to PUT its Vendor Config / Vendor Log to http://<LAN-IP>:8720/upload/<name>; do_PUT/do_POST receiver saves under gui/push-files/received/ (gitignored); /received/<name> downloads it, auto-listed on the page. CRUCIAL FIX: file URLs now use the PC's LAN IP (_lan_ip via UDP getsockname to the device) not the browser's 127.0.0.1 Host, so the CPE can actually reach them (also fixes the old Download). Arbitrary device paths still need the Shell (TR-069 is FileType-based) - noted in the UI.
- [ ] Telnet enable: NOT yet live-verified on this unit. Mechanism = vendor flag telnetdEnable via TZ_CMD_SECURE_LOGIN + REBOOT_DEVICE; stock telnetd already on 4719, dropbear 8357, app's bundled telnetd on 23 (wiped on reboot). User's original access was pre-opened ("old code"); after reboot it closed. Make the flag+reboot path actually bring telnetd up and auto-connect, verified. AT is now a real transport, not an injection: `zlts20.atusb` finds the ZTE USB interfaces that have a COM port here (the usbser binding the Drivers view installs), proves the channel with `AT`, sends the vendor start command and accepts it only if a port opens. Commands live on the box in `/lib/libatext.so`, whose only shell command is `AT+ZTELNET` -> `killall -9 telnetd; /usr/sbin/telnetd -p 4719`. No injected AT string is needed and nothing is uploaded; `zlts20 at` / `--start-shell` and `discover --enter` use it.
- [x] Shell page reorg: controls moved to a TOP toolbar; Clear embedded in the terminal's bottom-right corner. Added a connection-method dropdown (Auto/WiFi/LAN/USB, auto-detected via /api/shell/methods: IP reachability+RTT, USB serial presence, best-effort wired-vs-wifi on Windows via netsh; user override) and a shell-type dropdown (telnet/SSH). SSH bridges dropbear 8357 via paramiko (_ws_ssh). Telnet remains the solid path.
- [x] Firmware moved to its OWN view (/firmware + sidebar link): List partitions -> table, then Dump (all or per-partition) to Desktop. Opens a root line-shell on demand; Dump-all disabled until the shell is ready. Removed from the Shell page.
- [ ] OPEN: stock telnetd on 4719 presents "TZ login:" after reboot (the no-login port-23 telnetd was the app's bundled one, wiped on reboot). Password unknown. Options floated to user: recover from device config (export_sys_config.bin + config_bin.py decode), auto-try defaults (lockout risk), or user-supplied. Inject path still needs the old code's AT string.
- [x] GUI: professional layout pass on the web console (user: TR-069 sections "very poor"). Shared _CSS gains a form system: .field (label-above-input), .fgrid.c2/.c3 aligned grids, .cardhead (titled header band with action slot + divider), .subpanel, .hint; every .card>h3:first-child gets the same divider so all views (device/shell/firmware) get clean titled sections for free. _TR069 rebuilt: ACS+CR merged into one labeled card, Queue-an-RPC first row (method/param-dropdown/name) in a 3-col labeled grid with the dynamic option controls in their own row, Files split into two labeled subpanels. All element IDs + onclick handlers preserved so the JS is untouched.
- [x] GUI: all buttons/inputs/selects share one control height (36px) across every view, not just the shell toolbar. Global _CSS rule instead of per-page .stoolbar.
- [ ] GENERALIZATION PRINCIPLE (user, standing): everything must work across the ZLT S20 device FAMILY, not just this unit - the old code showed per-device variation. So: no hardcoded ports/paths/goforms/creds in UI or logic; drive from discovery (config.js fingerprint, data-model/param discovery, port probing, daemons scan) with sensible presets + fallbacks. The layout pass already uses discovered params (PARAMS) with a PRESET fallback. Carry this into every feature; where a value differs by build, probe/detect rather than assume.
- [x] GUI: density/tightening pass on the professional layout (card padding 16x18, 34px controls, tighter grid/section gaps) - user asked to "tighten more".
- [x] SSH shell type failed live: "Incompatible ssh peer (no acceptable kex algorithm)" (paramiko 3.x / Py3.14 vs old dropbear 8357). Root cause: the prior legacy-kex injection assigned the whole kex list at once, which paramiko's setter rejects if ANY name is unimplemented, wiping the attempt back to modern-only defaults. Fix (_ws_ssh): Transport(disabled_algorithms={}) + a _prefer() that prepends each legacy kex/hostkey/cipher/mac (group14-sha1, group1-sha1, group-exchange-sha1, ssh-rsa/dss, aes-cbc, 3des, hmac-sha1) ONE AT A TIME so whichever names this paramiko supports stick. Live-retest pending on the user's unit. Telnet 4719 remains the solid path (but hits the TZ-login keystone, below).
- [x] GUI: Firmware view auto-opens the root line-shell on load (ensureLineShell) so work can begin without first visiting the Shell tab; status line shows ready / needs-login.
- [x] GUI: per-view persistence. Each page is a full navigation, so inputs/selections cleared on return. _PERSIST script (injected by _page into every view) saves every id'd input/select/textarea value + data-keep panels' innerHTML to localStorage keyed by pathname, restores on load; passwords + file inputs excluded. data-keep tagged on #plmn, #scanres, #stat, #fwtbl so scanned operators / status / partition table survive navigation.
- LIVE STATE 2026-11-30 (user's unit, from screenshot): Shell page connects telnet 4719 -> stock telnetd shows "TZ login:" (password unknown = KEYSTONE blocker, item above); SSH 8357 dropbear too old for default paramiko (kex fix just landed, retest). Layout confirmed clean by user.
- [x] KEYSTONE ATTACK - passwordless root via ADB (new src/zlts20/adb.py). The TZ-login telnet password and old-dropbear SSH are both dead ends, but these headless units also run adbd (5555) and, like most screenless CPE/MiFi, ship it as ROOT with auth effectively off (no UI to approve a key). So ADB = password-free root, and adbEnable is already a plain web goform flag (shell.set_secure(adb=True)). Implemented a from-scratch, dependency-free ADB client (CNXN/AUTH/OPEN/WRTE/OKAY/CLSE framing; no-auth path + best-effort RSA sign/pubkey-push if a key exists; shell: streams give CLEAN output, no PTY/prompt noise). Wiring: shell.ADB_PORTS + enable_adb + open_shell(transport="adb")->adb.AdbShell(.exec for onbox); server _ws_adb bridges xterm to adbd with a single-reader-thread model; /api/shell/open + /reboot handle adb (enable, else flag+reboot+wait 5555); GUI shell-type dropdown gains "ADB (root, no password)" as the DEFAULT, Enable-ADB button, and Firmware auto-connect tries adb before telnet. Offline-verified (framing self-test + imports + page). LIVE-UNTESTED on the user's unit: needs confirmation adbd is reachable/insecure on 5555 (if adbEnable was off, it may require one reboot; if this build's adbd enforces auth, it cannot be approved headless and telnet/config remain). This is the leading unblock for shell/firmware/file-mgr/nv-unlock.
- [x] SELF-DISCOVERY WIRED (it was engine-only after the last commit). CLI:
  `zlts20 discover [--target IP] [--source IP] [--enter] [--unlock]` prints the
  profile (host/transport/creds/nv/model/firmware/web endpoint/locks) and
  `--enter` gets a root shell by any means. GUI Device page: "Discover on this
  network" -> /api/device/discover (retargets the app at the found IP and adds
  it to the switcher) and "Enter shell (no upload)" -> /api/shell/enter.
  /api/shell/open now falls back to discovery (no web login needed) whenever the
  goform path fails. discover.open_shell also tries SSH, so the native dropbear
  path is usable, and find_device counts an SSH-only unit as reachable.
- [x] NATIVE ACCESS BOOTSTRAP, no payload (the box2 finding, implemented):
  discover.native_access() flips the firmware's own daemon switch
  (TZ_CMD_SECURE_LOGIN) for dropbear/telnetd/adbd, reboots, and waits for the
  port - so a stripped unit is entered with what it already ships, not a busybox
  upload. discover.ensure_shell() = existing transport first, bootstrap second.
  shell.connect_ssh() re-enables the old dropbear's legacy kex/cipher/hostkey one
  name at a time (shared by discovery, onbox --transport ssh). Offline tests
  cover host discovery + lock scan/unlock; the reboot path is LIVE-UNTESTED this
  session (no unit attached) - one live run on box2 remains.
- [x] BUG: device dropdown mixed the boxes. View state was persisted by
  pathname only, so box2's data-keep panels (unlock flags, status table,
  partition table) were restored into box1's page, and the switcher value
  itself was restored, so the label lied about the active host. Fixed:
  every page carries window.__DEV__ (the server's device_host) and the
  persistence key includes it; the switcher is never restored from storage;
  shell scrollback is per device too. The unlock page now states "live from
  <host>" or "offline - last saved reading" and disables Unlock when the
  unit cannot be reached. Successful unlock reads are saved per host in
  gui/.cache/readings.json (gitignored) so a powered-down box still shows
  ITS last known state, never another unit's. This is the app-side half of
  the family rule: per-device data, no cross-talk.
- [x] Band lock fixed + laid out. The write already matched service.js
  (TZ_SET_LOCK_BAND with band_state/band_list/wcdma_list/tds_list/zeact), but
  the READ used proc_get `band_list` instead of the device's own
  TZ_GET_LOCK_BAND, and _ok() treated an empty reply as success, so an applied
  lock read back unchanged (looked like it did nothing). Now: read via
  TZ_GET_LOCK_BAND (proc_get only as fallback), and a write is only reported
  done when the read-back equals the requested set; otherwise the UI shows what
  the device actually reports plus its raw reply. Card rebuilt as a band grid
  of tiles (auto-fill, accent border when ticked) with a live selected count
  and the device's current lock shown above it. Offline-verified (compile,
  tests, page render); the live apply is untested here (needs the device
  password/session).
- [x] Unlock page showed another variant's keys: `orange_lock_plmn_state`
  (box2 / Transsion DEMO) appeared on box1 as "(unset)". read_status read a
  FIXED key list, and a missing key returns empty, so absence looked like an
  unset value. Now `nv_show_keys()` reads `nv show` once and every key is
  reported only if this unit has it (password keys too), so the page shows what
  the unit has and nothing else. unlock() also skips keys the unit lacks
  instead of creating them, and reuses the same presence set for before/after
  (one nv show instead of three). Offline-tested with a box1-style store and a
  box2-style store (orange flag present).

- [x] Files: UPLOAD from Windows to any device path (was download-only).
  Browser PUTs the raw bytes to /local/<name> (no base64, capped at 64 MB),
  then /api/fs/push gives the device a URL it fetches with its own busybox
  wget, so nothing extra is needed on the unit and it works on every build.
  The size is read back with `wc -c` and compared, so a truncated transfer is
  reported rather than "done"; the staged copy is removed afterwards, and names
  are %-decoded so spaces survive. Files page gains an Upload card (file,
  target folder, optional rename) and refreshes the listing at the target.

- [x] Shell stability + reuse. The terminal looped connect/disconnect because
  /ws/shell attached xterm raw to telnet 4719, where the stock telnetd prints
  "TZ login:": the first keystroke became a username, the daemon dropped the
  session, and the client reconnected forever. The bridge now logs in
  server-side (admin + the app password) and verifies `id -u` is 0 before
  handing over the socket; a failed login is a fatal message that stops the
  retry loop instead of spinning. And a single device shell is now kept in
  state.shell (shell_lock) and reused by Files, Firmware, Unlock and every
  other view: they borrow a _SharedShell whose close() is a no-op, so no view
  opens its own telnet any more and the unit is not re-logged-in per click.

- [x] LOGIN LOCKOUT read + reset (verified live on box1, 5 -> 0). There is no
  goform for it among the firmware's 144: the counter is nv `psw_fail_num_str`
  and the firmware refuses logins for `login_lock_time` (300 s) once it reaches
  MAX_LOGIN_COUNT. So the reset is over the root shell: nv set ...=0 + nv save,
  and the web API reports 0 immediately, no reboot and no web-server restart.
  New: client.lockout_state() reads psw_fail_num_str/login_lock_time
  anonymously (reading cannot spend an attempt); onbox.clear_login_lockout();
  CLI `zlts20 lockout [--reset]`; app login box "Reset lockout" button; GUI
  /api/login/reset. ROOT CAUSE of the lockout: every view called logged_client()
  and each call was a fresh LOGIN, so one stale password burned all five in
  seconds. logged_client now caches the working session and will not retry a
  failure for 20 s (or until the password changes), so a wrong password costs
  one attempt, not one per click.

- Process: spec-driven, token-lean; every new request recorded here before coding.

## box2 dropbear: clean start (DECISION 2026-12-02)

Stock box2 (DEMO new_RR_B) has NO clean first-exec. Exhaustively proven
(docs/box2-demo-recon.md): TZ_CMD_SECURE_LOGIN has no backend handler;
AT+ZTELNET execs /usr/sbin/telnetd which is ABSENT; nv dropbear_enable=y +
reboot calls /etc/rc.d/rc.sshd which is ABSENT; SET_DEVICE_MODE debug/factory
starts no adbd (binary absent too, so the ADB keystone does not apply here);
config import is encrypted-XML nv only - no file drop (config_bin.py); the clean
upload endpoints give no path control and no exec; no cron. The native /dropbear
(v2016.74) + host keys DO ship in the rootfs.
=> The only levers that execute code on box2 are injection (REMOVE_WHITE_SITE),
reflash to box1 retail, or a crafted FW package (brick). Starting dropbear with
NO injection on a STOCK box2 is impossible - a property of the stripped DEMO
image, not the tooling.

Clean steady state (supported):
- One bootstrap shell (injection once, OR reflash box1 retail which ships the
  daemons + implements the goform) -> onbox.persist_dropbear(sh): writes the one
  missing vendor file /etc/rc.d/rc.sshd (execs native /dropbear) to the
  rw-remounted rootfs + nv set dropbear_enable=y + nv save. From then on the
  firmware's OWN boot hook (/etc/rc ~l.308) starts dropbear every boot - native,
  persistent, no re-injection, no upload. Reverse: onbox.unpersist_dropbear(sh).
- box1 retail: unchanged - TZ_CMD_SECURE_LOGIN / AT+ZTELNET / ADB keystone all
  work there; no persist hook needed.

## Rules
Token-lean: terse replies, cite path:line, no re-reads, cap command output.
Verify against live router at 192.168.1.1 (anonymous/read-only unless user OKs).

## Injection wired (2026-12-03)

REMOVE_WHITE_SITE was documented but never wired: no code posted it, so the
"Patch box..." flow could only repair a unit that already had a shell.
Now `shell.inject_cmd(client, cmd)` posts `goformId=REMOVE_WHITE_SITE` with
`ids="1 $(cmd)"` (root exec, needs a web login only) and
`shell.bootstrap_shell()` ladders: already-listening daemon -> the unit's own
dropbear -> its own busybox telnetd applet -> a busybox the app serves.
`gui._ensure_device_shell` calls it as the last resort, so Patch box bootstraps
itself.

Measured live on box2 (DEMO new_RR_B) the same day:

- `ids="1 $(echo ... )"` writes a file as root and answers success; a
  `busybox wget` payload lands byte-exact in /mnt/userdata.
- Each injected command resets the HTTP connection and the unit reboots
  seconds later (uptime 119 -> 26). A multi-step injection ladder therefore
  cannot finish inside one boot, and /tmp is wiped by that reboot.
- /tmp, /yaffs and /mnt/userdata are all mounted noexec; only a remounted
  /tmp execs, and `df /tmp` reports zero capacity.
- box2's /bin/busybox has wget but NO telnetd applet, so no on-box telnetd is
  available to start.
- The native /usr/sbin/dropbear does start from the injection (port 8357), but
  paramiko 5.1 cannot negotiate its 2016 kex (group14-sha1 and friends), so
  the app's ssh transport cannot use it either.
- Persistence already in place on this unit wins: /etc/rc.d/rc.sshd plus nv
  dropbear_enable=y means the boot hook starts dropbear by itself, so box2 now
  has a shell after reboot with no injection at all.

Conclusion: injection is wired and proven as root exec; a self-bootstrapping
telnetd on box2 is still blocked by the reboot-per-injection behaviour and the
noexec mounts, so the single-shot variant (fetch and start in one `ids` value)
or an ssh client that speaks sha1 kex are the next things to try.

### Injection refined: one POST, and no transport without a command (2026-12-03)

Measured on box2 the same day:

- The handler does not pass shell operators through. `ids="1 $(a; b)"` and
  `ids="1 $(a && b)"` answer result success and then run nothing at all (no
  file written, no reboot either). A quoted `sh -c "a; b"` is equally dead.
- Consecutive substitutions DO run in order: `ids="1 $(a)$(b)"` executed both
  commands and wrote both files. That is the only chain form this handler
  accepts, so it is what `shell.inject_steps()` emits.
- With the fetch inside that one POST, the device did download the payload
  (the app's HTTP server logged the GET), but it still rebooted before a
  telnetd could answer, and /tmp is tmpfs: the reboot wipes the binary and the
  daemon with it.

So `bootstrap_shell()` is now single-shot (mount, fetch, chmod, start in one
`ids` value, fetch first), swallows the expected connection reset, and reports
a transport only after `id -u` came back over it (`shell._verify_shell`). On
box2 that verification is what keeps it honest: it currently finds the unit's
own dropbear on 8357 but cannot use it, because paramiko 5.1 will not negotiate
that 2016 server's group14-sha1 kex, so the call reports no transport.

Nothing outside volatile /tmp is written by the bootstrap and no nv key is
touched, so a reset leaves the unit behaving exactly as it did before.

### Bootstrap gated, and dropbear reached with the system client (2026-12-03)

The injection is now opt-in and spent once per device:

- `_ensure_device_shell(injection=False)` never injects. Without the flag it
  records "not requested" and fails with what it has.
- `POST /api/shell/bootstrap` is the only caller that passes `injection=True`,
  and the Shell view has a "Bootstrap (injection)" button for it, behind a
  confirm that says the unit reboots and only /tmp is written.
- `_State.inject_tried` is keyed by `_dev_key(host, source)`, the same identity
  the view state uses, and is marked BEFORE the POST: one attempt per device
  even when the attempt fails, and another box on another link gets its own.
  Measured with the transport paths stubbed: normal request 0 injections,
  explicit request 1, the next explicit request refused, a second device 1 more.

The 8357 question, measured on both units (default route is box1, `-b
192.168.1.178` is box2):

- The peer is `dropbear_2016.74`. paramiko 5.1 offers only modern kex and fails
  with "no acceptable kex algorithm".
- OpenSSH 10.5 on the host still ships `diffie-hellman-group14-sha1`, so with
  `KexAlgorithms=+diffie-hellman-group14-sha1` and `HostKeyAlgorithms=+ssh-rsa`
  it negotiates, picks the ssh-rsa host key and reaches "Authentications that
  can continue: publickey,password". The transport therefore works.
- The LOGIN does not: every password tried (the admin one, admin, root, toor,
  empty) is refused, and box2 has no `/etc/shadow` and no `root:` line in
  `/etc/passwd`, so that dropbear has no password to check on this build. Only
  a key would open it, and adding one would persist a change the unit did not
  ask for, so the bootstrap does not do it.

`shell.connect_ssh` now falls back to the host's OpenSSH client (`CliSshShell`)
when paramiko refuses the kex, passing the password through `SSH_ASKPASS` in
the environment so it never reaches a command line or disk, and binding the
egress address with `-b` for a second unit on another link. It returns a shell
only after `id -u` answered with a bare uid, so a denied login is reported as
an error instead of a transport. `_verify_shell` applies the same rule.

### Terminal bridge fixed: root login ladder and a real ssh client (2026-12-03)

The two errors the Shell console produced came from its own bridge, which had
drifted from the rest of the app:

- The telnet branch logged in as `admin` with the stored web password only,
  with no source-IP binding, then refused anything that was not uid 0. On box2
  the 4719 account is admin/admin, not the web password, and the unit has to be
  reached on its own link, so the session ended in "could not get a root shell
  on 192.168.1.1:4719 (logged in but not root)". `_Handler._telnet_root` now
  tries the stored password first and then the family defaults for admin and
  root, on `state.device_source`, and requires uid 0. The same ladder backs
  `_ensure_device_shell`, so Files/Firmware/Unlock open the same way.
- The ssh branch called paramiko directly, which cannot negotiate dropbear
  2016's kex at all, so every reconnect printed the same failure and the tip to
  use telnet. It now goes through `shell.connect_ssh_pty`, the pty form of the
  client that falls back to the host OpenSSH, and a refusal is sent as a fatal
  frame so the browser stops reconnecting instead of looping.

Measured on box2 (bind 192.168.1.178, no stored password): telnet root in 5.4s,
`_ensure_device_shell` in 7.4s with transport telnet, a wrong stored password
still reaches root in 11.3s, and the ssh pty refuses in 2.5s with
"Permission denied" rather than a kex error.

### The shell asks for the password (2026-12-03)

A root login the app cannot work out is no longer a dead end. Both terminal
transports run the automatic ladder first, and when it fails they prompt in
the terminal itself, so the password is typed where it is needed:

- telnet: the prompt appears after the ladder's own error, two prompts at most,
  then a real failure frame. Typing it once is enough to open the session.
- ssh: same, and the typed password is passed to `connect_ssh_pty`, which is
  what gets past dropbear 2016 once a password exists for it.
- A password entered this way is masked on screen (never echoed, so it does not
  land in the console's restored scrollback), kept in memory for that device
  only, keyed by host and link, and saved with the rest of that box's creds.

Verified through the real WebSocket handler with a fake device login: the
prompt appears, a wrong entry prompts again, the right one connects, the
password is remembered, and device output is relayed to the terminal. Same for
the ssh branch with a fake ssh client.

Note for anyone testing: the app process holds the code it started with, so a
running window keeps the previous behaviour until it is restarted.

### A client that walks away is not a crash (2026-12-03)

The console logged a full traceback when a browser tab closed while a request
was still being answered (a push waits on the unit's own download), then the
response write hit WinError 10053. Nothing had failed; the peer was gone.

- `_Handler._send` tolerates a reset or broken pipe on the write, marks the
  connection closed, and returns instead of raising.
- `_ExclusiveServer.handle_error` drops the same family (10053/10054 and
  timeouts) from the per-request log. It lives on the server because
  socketserver reports a request-thread exception through the server object,
  not the handler; a handler-level override is never called.

Verified against a live server: four clients that reset right after sending a
request and one that resets mid-body now log nothing, and the next request is
still served normally.

### Every added piece has a control (2026-12-03)

Audit of what the recent work added, and where it is reachable from the
console (not just a Python function):

| capability | surface |
| --- | --- |
| injection bootstrap | Shell view, `Bootstrap (injection)` button -> `POST /api/shell/bootstrap` |
| one attempt per device | same button; `/api/shell/methods` now returns `injection_attempted` and the page disables the button with that reason |
| single-shot chain | only inside the bootstrap, no separate control by design |
| ssh with the old kex | Shell view transport selector -> `SSH`, which opens `/ws/shell?transport=ssh` |
| password prompt | appears in the terminal itself when a root login is not automatic, on both transports |
| root login ladder | every shell open (terminal, Files, Firmware, Unlock) |
| disconnect instead of traceback | not a control: the console just stops printing a stack |

Measured on a live server: the served `/shell` html contains the button and its
state wiring, `POST /api/shell/bootstrap` answers `{"ok": true, "transport":
"telnet:4719"}` on box2 without spending an injection (telnet was already
good), and `injection_attempted` flips to true with its hint after the attempt
is marked.

### Injection is a list, not one handler (2026-12-04)

The unit's SPA is the ground truth for its own endpoint surface, and it is a
plain static asset: `/js/main.js` names the modules and `/js/service.js` (177 kB,
no login) carries 59 goformIds with their fields. Census saved to
`specs/webui/goforms-from-service-js.json`, rationale in
`docs/injection-vectors.md`.

- `shell.INJECT_VECTORS` holds seven handlers that paste a field into a shell,
  each with what its write leaves behind. `REMOVE_WHITE_SITE` stays first: it is
  the measured one and inert by construction.
- `inject_cmd` / `inject_steps` take an optional vector; the payload is still one
  `$(a)$(b)` chain, since the handlers drop `;` and `&&`.
- `bootstrap_shell` walks the list until a shell verifies, waiting for the web
  port between attempts (a previous attempt may have rebooted the unit), and
  returns `attempts` plus the `vector` that answered.
- Console: `GET /api/shell/vectors` and a `Vectors` button list the table;
  `POST /api/shell/bootstrap` accepts `{"vector": "NAME"}` to pin one.

Verified with fakes: a dead primary handler falls through to the second channel
and reports `vector=GOFORM_HTTPSHARE_CHECK_FILE`; seven dead handlers report all
seven attempts and no transport. The live endpoint lists the seven, and the
served page carries the button and the attempt printing.

### The SPA is not the endpoint surface (2026-12-04)

`/bin/goahead` on the unit carries 287 goform handler strings; the SPA calls 144
of them. The rest exist anyway, so the census was taken from the binary: find
the httpd by whoever holds :80, read the exe from /proc, grep the strings on the
box (no transfer; telnet `cat` corrupts binaries, and there is no base64).

New `zlts20.census`: `spa_ids`, `httpd_path`, `station_handlers`, `pull` (TFTP,
md5-checked), `whitelist_from`, `fuzz` (marker in every candidate field, then
look for it on the unit). `fuzz` is proof: a handler that echoes input cannot
create a file.

Result on the DEMO build: 23 hidden handlers probed across 14-32 field names
each, zero executed, with the known handler as a passing control. The binary's
own command builders (`mv %s %s`, `touch %s`, `iptables-restore < %s`) belong to
export/restore and the `cgi-bin/*` upload routes, and `/etc_ro/cgi-bin` is
absent here, so that spawn path cannot be reached on this build. Details and the
whitelist array are in docs/injection-vectors.md.

### A solver instead of a ladder, and a real revert (2026-12-04)

Two additions, because they only make sense together.

`zlts20.agent` runs capabilities as scored steps (existing daemon, web flag, AT
passthrough, injection): each declares risk, cost and needed facts, a step
proves itself with a command over the transport it opened, a failure is recorded
and never repeated, and a step that raises cannot end the run. When nothing
works the report is one `gap` line per capability with its reason, not a bare
failure. `needs_shell=True` keeps non-routes (installing files) out of the ways
in.

`onbox.patch_unit` now records what it writes in
`/mnt/userdata/.zlts20_patch.json` (installed paths, and each flag's value
before it was set), and `unpatch_unit` uses that record to delete exactly those
files, restore exactly those values, stop the daemons and delete the record.
With no record it only clears the flags and says so; it never removes a file it
cannot attribute.

Console: `Unpatch box...` (`POST /api/shell/unpatch`) and `Auto solve`
(`POST /api/shell/solve`, adopts the shell it finds into the session).

Verified with fakes: revert removed 2 files, restored an unset flag to n while
leaving an already-y flag alone, cleared the record; solver ordered existing,
web, at, injection, stopped at the first shell, contained a raising step, and
reported 4 gaps when everything failed. Both routes exercised through the real
handler. docs/solve-and-revert.md has the contract.

## 2026-12-04 - the solver plans, remembers, and says what a build lacks

`zlts20.agent` is now goal-directed rather than a scored ladder. Recon
(`zlts20.recon`) reads what a unit still has: listening transports, whether the
hidden web surface is served *and* answers, and over a shell the version, the
httpd hash, whether /tmp executes, which daemons survived and where the nv tools
are. That yields capability facts plus a build fingerprint, and two units of the
same build share it.

A `Recipe` provides a capability and may require others, so a route nobody wrote
out can be composed (a spawn that needs `exec` plus an upload that provides it).
`Planner` plans backwards from the goal, runs the first unmet link, replans after
each answer, and replaces a failed provider with the next one that provides the
same thing - which is how a build that dropped one goform still gets tried on
the one it kept. `Knowledge` stores worked/failed per fingerprint in
`gui/.cache/solve/known.json`: known-good first, known-bad last, never
impossible. Every route that never ran is reported with the capability it
wanted, so the failure on a stripped unit names the missing prerequisite.

Console: Auto solve runs recon then the planner and adopts only a verified
transport; the log shows recon, goal, plan, each attempt, the route taken and
the build id. Verified with fakes: prerequisite composition, alternate provider
after a failure, memory round trip and ranking, recon capabilities and a
fingerprint stable per build but different per variant, the real handler
adopting a verified shell, and a failure that explains all 11 routes.

## 2026-12-04 - the solver answers over a websocket

`GET /ws/solve` upgrades to a socket where each text frame is one command and
the answer streams back one line per frame, ending with a blank line.
`zlts20.assistant.Assistant` holds the conversation and none of the device
knowledge: recon, plan, solve (optionally one named provider), why, build,
learn, forget, status, help. It runs the same recipes and the same memory file
as Auto solve, so the two cannot disagree, and `plan` sends nothing to the unit
so a route can be inspected before it is attempted.

The shell view gained an `Ask the solver` panel under the terminal: a transcript,
an input with Enter to send, and a state line (ready, thinking, offline). It
connects on focus and retries a bounded number of times, so a closed panel never
spins.

Verified with a real socket against the real handler: the upgrade returns 101,
the banner arrives, and help, plan, why, learn and unknown input each answer
correctly (plan reconnects reconnects the route from recon and shows the
provider that provides shell).

## 2026-12-04 - chat recon sees the shell the console already holds

`_solver_recon` passes `_State.shell` into `recon.collect` when a session is
open, under `shell_lock`, so `recon` in the chat panel reports exec, daemon, the
surviving tools and `/tmp` instead of only the web surface. Without a session it
is the old web-only read. Auto solve goes through the same helper, so the button
and the chat still see one recon.

Only a root session is used. `_shell_is_root` runs one `id -u` under the same
lock; a session sitting at the `TZ login:` prompt (discovery can hand one back)
answers every read with the login text, which would key the memory to a build the
unit is not, so it is skipped and the recon stays web-only.

Verified with fakes (root session gives exec + daemon and a different build id;
a login-prompt session gives exactly the no-shell reading) and live: `recon` in
`/ws/solve` on the connected unit reported tools telnetd/busybox/dropbear/wget/
tftp, `/tmp exec yes`, capabilities daemon + exec + web + web_pages, and `plan`
kept the route at the existing daemon.

## 2026-12-04 - the solver gets its own page

The `Ask the solver` panel lived under the terminal in the shell view, which
made one page carry two jobs and cost the terminal height. It is now `/solver`,
its own entry in the sidebar between Shell and Files, with the transcript
filling the page, a state pill (ready, thinking, offline) and the command list
as keys under the input. The shell view goes back to just the terminal and its
buttons; `/ws/solve` is unchanged, and the page speaks to the same assistant,
recipes and memory as Auto solve.

Verified in the running console: `/solver` renders standalone and answers
`help` over the socket, `/shell` keeps the full height terminal with no leftover
panel, and both pages show the sidebar item highlighted for their own route.

## 2026-12-05 - the build fingerprint names the image, not the live state

`recon.fingerprint` hashed the listening ports and the surviving tool set along
with the version, the httpd binary and its hash. Every one of those live parts
changes when the solver works: turning telnet on, installing a daemon. So a unit
that had just been unlocked hashed as a new build, and the memory it built up
(`gui/.cache/solve/known.json`) could never be found again.

The key is now `recon.identity` + a hash: the version string the image reports,
the web server path and md5, and the static pages the image serves. Ports and
tools stay in the recon output (they are capabilities, and recipes use them) but
no longer in the identity. Recon with no image evidence - pages only - returns an
empty fingerprint instead of one key shared by every build.

Records written under the old key are migrated, not dropped: `recon.legacy_keys`
regenerates every ports/tools combination the old hash could have had for this
unit (also with and without the image evidence an older recon may have lacked),
and `Knowledge.adopt` moves any record found under one of them to the new key,
unioning worked/failed, summing runs and keeping the old key as `migrated_from`.
The migration is saved immediately, so it survives a solve that then fails. New
records also store the identity parts as `id`, so a future change can re-key them
without a live unit.

`_shell_solve` now runs its post-solve recon with the same web session as the
pre-solve one - it used to omit the client, so the recorded key could differ from
the one the next run looked for - and moves a record made under the coarser key
when the deeper recon can name the build.

Verified with fakes: the same image hashes the same with and without ports and
tools (and with different tools), a different md5 or page set changes it, an
image-less recon gives no key, the old key of every port/tool combination is in
`legacy_keys`, and a legacy record with chain/failed/worked/runs migrates onto
the new key, is not lost on a second run, and keeps ranking. Live migration of
the existing record happens on the next recon of that unit, since the old key
cannot be re-derived without the identity parts it never stored.
