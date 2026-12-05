"""Minimal TFTP receive server - the one reliable way to pull bytes off these
units.

Why TFTP
--------
The device's stock busybox is minimal: no ``base64``, ``od``, ``httpd`` or
``nc``, so a file cannot be encoded over the telnet PTY (binary is mangled) and
the device cannot serve HTTP. But it DOES ship a busybox ``tftp`` client with
PUT (``tftp -p -l <local> -r <remote> <host> [port]``), so the device uploads
the file to us. This server receives one PUT (WRQ -> DATA/ACK, RFC 1350, octet
mode) and writes it to disk. It binds a high UDP port on the PC's LAN address so
the CPE can reach it; it runs only for the duration of one pull and then stops.

Device-family note (per SPEC): nothing here is model specific - any unit with a
busybox tftp client works, and the caller tars directories first so folders pull
too.
"""
from __future__ import annotations

import socket
import struct
import threading
import time
from typing import Optional

_RRQ, _WRQ, _DATA, _ACK, _ERROR = 1, 2, 3, 4, 5
_BLK = 512


class TftpReceiver:
    """Receive exactly one file via TFTP PUT, into memory, then stop."""

    def __init__(self, bind_ip: str = "0.0.0.0", port: int = 0, timeout: float = 30.0):
        self.bind_ip = bind_ip
        self.timeout = timeout
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((bind_ip, port))
        self.port = self.sock.getsockname()[1]
        self.data = bytearray()
        self.error: str = ""
        self.done = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> "TftpReceiver":
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self

    def wait(self, timeout: Optional[float] = None) -> bool:
        return self.done.wait(timeout if timeout is not None else self.timeout)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    # -- internals --
    def _serve(self) -> None:
        self.sock.settimeout(self.timeout)
        try:
            # First packet must be a WRQ from the device.
            pkt, peer = self.sock.recvfrom(2048)
            op = struct.unpack("!H", pkt[:2])[0]
            if op != _WRQ:
                self.error = "expected WRQ, got op %d" % op
                self._send_error(peer, "not a write request")
                return
            # ACK block 0 to accept the write.
            self.sock.sendto(struct.pack("!HH", _ACK, 0), peer)
            expected = 1
            self.sock.settimeout(8.0)
            while True:
                try:
                    pkt, p2 = self.sock.recvfrom(2048)
                except socket.timeout:
                    self.error = self.error or "timed out waiting for data"
                    return
                op = struct.unpack("!H", pkt[:2])[0]
                if op == _ERROR:
                    self.error = "device error: %s" % pkt[4:].split(b"\x00")[0].decode("latin1")
                    return
                if op != _DATA:
                    continue
                blk = struct.unpack("!H", pkt[2:4])[0]
                payload = pkt[4:]
                if blk == expected:
                    self.data += payload
                    self.sock.sendto(struct.pack("!HH", _ACK, blk), p2)
                    expected = (expected + 1) & 0xFFFF
                    if len(payload) < _BLK:  # final block
                        return
                elif blk < expected or (expected == 0 and blk == 0xFFFF):
                    # duplicate - re-ACK
                    self.sock.sendto(struct.pack("!HH", _ACK, blk), p2)
        except OSError as e:
            self.error = self.error or str(e)
        finally:
            self.done.set()

    def _send_error(self, peer, msg: str) -> None:
        try:
            self.sock.sendto(struct.pack("!HH", _ERROR, 0) + msg.encode() + b"\x00", peer)
        except OSError:
            pass


def put_command(local_path: str, remote_name: str, host: str, port: int) -> str:
    """The busybox device-side command that uploads `local_path` to us."""
    return "tftp -p -l '%s' -r '%s' %s %d" % (local_path, remote_name, host, port)
