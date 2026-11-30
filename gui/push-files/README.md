# push-files

Files placed here are served by the app's management server at
`/files/<name>` so a CPE can fetch them via a TR-069 **Download** RPC
(TR-069 console -> "Push a file"). The router applies the file as root, so no
telnet/injection is needed to get code onto the device.

Typical use for a shell: drop a per-architecture `busybox` here (the stock
telnetd binary is removed on patched builds), queue a Download, then use
`SetParameterValues` / a config file to run `busybox telnetd`.

Pick the busybox build for the device CPU arch (ARM/ARMv7/MIPS). Get the arch
from a firmware dump or `/proc/cpuinfo` once any shell is up, or from the
vendor's firmware image. Keep binaries out of git if large.
