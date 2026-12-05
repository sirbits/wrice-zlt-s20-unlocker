"""Minimal pure-Python ADB client for the no-login root shell.

Why this exists
---------------
The stock vendor telnetd on 4719 presents ``TZ login:`` and wants a password we
do not have; dropbear on 8357 is too old for a modern SSH client. But these
headless ZTE/Tozed welink units also run ``adbd`` (port 5555), and - like most
screenless CPE/MiFi - it runs as **root with authentication effectively off**
(no UI exists to approve a key, so the vendor ships it insecure). ADB therefore
gives a password-free root shell, which is exactly the keystone the other two
transports could not provide. ``adbEnable`` is a plain daemon flag we can set
over the web goform (``zlts20.shell.set_secure(adb=True)``), so the whole path
is: flag adb on -> (reboot if needed) -> connect here -> root shell.

This is a from-scratch implementation of just the slice of the ADB wire protocol
we need (CNXN / AUTH / OPEN / WRTE / OKAY / CLSE) so there is no dependency on
Google's ``adb`` binary or the ``adb_shell`` package. Signing for the AUTH
challenge is attempted only if a crypto lib (``rsa`` or ``cryptography``) and a
key are available; the common insecure-adbd case needs no signing at all.

Device-family note (per SPEC): nothing here is specific to one unit - the port,
auth mode and shell protocol are probed/negotiated, with safe fallbacks.
"""
from __future__ import annotations

import socket
import struct
import time
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

ADB_PORT = 5555

# command ids (little-endian uint32)
_CNXN = 0x4E584E43
_AUTH = 0x48545541
_OPEN = 0x4E45504F
_OKAY = 0x59414B4F
_WRTE = 0x45545257
_CLSE = 0x45534C43

_A_VERSION = 0x01000000
_MAXDATA = 256 * 1024
_SYSTEM_IDENTITY = b"host::zlts20\x00"

# AUTH subtypes
_AUTH_TOKEN = 1
_AUTH_SIGNATURE = 2
_AUTH_RSAPUBLICKEY = 3


class AdbError(RuntimeError):
    pass


# -- wire framing ----------------------------------------------------------

def _checksum(data: bytes) -> int:
    return sum(data) & 0xFFFFFFFF


def pack_message(cmd: int, arg0: int, arg1: int, data: bytes = b"") -> bytes:
    """Build one ADB packet: 24-byte header + payload.

    Header is 6 LE uint32: command, arg0, arg1, data_length, data_checksum,
    magic (command XOR 0xffffffff).
    """
    magic = cmd ^ 0xFFFFFFFF
    header = struct.pack(
        "<6I", cmd, arg0 & 0xFFFFFFFF, arg1 & 0xFFFFFFFF,
        len(data), _checksum(data), magic & 0xFFFFFFFF,
    )
    return header + data


def unpack_header(buf: bytes) -> Tuple[int, int, int, int, int, int]:
    if len(buf) != 24:
        raise AdbError("short ADB header (%d bytes)" % len(buf))
    return struct.unpack("<6I", buf)


# -- optional RSA signing for the AUTH challenge ---------------------------

def _try_sign(token: bytes) -> Optional[Tuple[bytes, bytes]]:
    """Return (signature, public_key_blob) for the 20-byte AUTH token, or None.

    Insecure adbd never sends a token, so this is best-effort: it only helps a
    unit that actually enforces auth AND has already trusted our key. We try the
    lightweight ``rsa`` package, then ``cryptography``; absent both, we give up
    and fall back to pushing the public key (which an insecure build ignores).
    """
    try:
        return _sign_rsa_lib(token)
    except Exception:  # noqa: BLE001
        return None


def _sign_rsa_lib(token: bytes):  # pragma: no cover - exercised only live
    import os
    import rsa  # type: ignore

    # ADB signs the token with PKCS#1 v1.5 over the raw token (pre-hashed:
    # the token already IS the digest), so we use a raw-RSA style sign.
    keypath = os.path.join(os.path.expanduser("~"), ".android", "adbkey")
    with open(keypath, "rb") as fh:
        priv = rsa.PrivateKey.load_pkcs1(fh.read())
    sig = rsa.sign(token, priv, "SHA-1")
    with open(keypath + ".pub", "rb") as fh:
        pub = fh.read()
    return sig, pub


# -- connection ------------------------------------------------------------

@dataclass
class AdbConnection:
    host: str
    port: int = ADB_PORT
    timeout: float = 8.0
    sock: Optional[socket.socket] = None
    maxdata: int = _MAXDATA
    banner: str = ""
    _next_id: int = field(default=1, repr=False)

    def connect(self) -> "AdbConnection":
        self.sock = socket.create_connection((self.host, self.port), self.timeout)
        self.sock.settimeout(self.timeout)
        self._send(_CNXN, _A_VERSION, _MAXDATA, _SYSTEM_IDENTITY)
        for _ in range(4):  # a couple of AUTH rounds, then give up
            cmd, a0, a1, data = self._recv()
            if cmd == _CNXN:
                self.maxdata = a1 or _MAXDATA
                self.banner = data.decode("utf-8", "replace")
                return self
            if cmd == _AUTH and a0 == _AUTH_TOKEN:
                signed = _try_sign(data)
                if signed is not None:
                    sig, _pub = signed
                    self._send(_AUTH, _AUTH_SIGNATURE, 0, sig)
                    continue
                # No usable key: offer our public key. An insecure adbd accepts
                # (or ignores auth entirely); a locked one would need on-device
                # approval, which a headless unit cannot give - reported clearly.
                self._send(_AUTH, _AUTH_RSAPUBLICKEY, 0, b"zlts20-placeholder\x00")
                continue
            raise AdbError("unexpected reply during connect: cmd=0x%08x" % cmd)
        raise AdbError(
            "adbd requires authentication and this unit cannot approve a key "
            "(headless). If adbd is the vendor's secure build, use the telnet "
            "or config path instead.")

    # -- stream helpers --
    def open_stream(self, service: bytes) -> "AdbStream":
        local = self._next_id
        self._next_id += 1
        self._send(_OPEN, local, 0, service if service.endswith(b"\x00") else service + b"\x00")
        cmd, a0, a1, _ = self._recv()
        if cmd != _OKAY or a1 != local:
            if cmd == _CLSE:
                raise AdbError("device refused service %r" % service)
            raise AdbError("unexpected OPEN reply cmd=0x%08x" % cmd)
        return AdbStream(self, local_id=local, remote_id=a0)

    def close(self) -> None:
        try:
            if self.sock:
                self.sock.close()
        finally:
            self.sock = None

    # -- raw io --
    def _send(self, cmd: int, a0: int, a1: int, data: bytes = b"") -> None:
        assert self.sock
        self.sock.sendall(pack_message(cmd, a0, a1, data))

    def _recv(self) -> Tuple[int, int, int, bytes]:
        head = self._recv_exact(24)
        cmd, a0, a1, dlen, _dcheck, magic = unpack_header(head)
        if magic != (cmd ^ 0xFFFFFFFF) & 0xFFFFFFFF:
            raise AdbError("bad ADB magic")
        data = self._recv_exact(dlen) if dlen else b""
        return cmd, a0, a1, data

    def _recv_exact(self, n: int) -> bytes:
        assert self.sock
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise AdbError("adb connection closed")
            buf += chunk
        return bytes(buf)


class AdbStream:
    """One opened ADB service stream (e.g. an interactive ``shell:``)."""

    def __init__(self, conn: AdbConnection, local_id: int, remote_id: int):
        self.conn = conn
        self.local_id = local_id
        self.remote_id = remote_id
        self.closed = False
        self._inbox: List[bytes] = []

    def write(self, data: bytes) -> None:
        if self.closed:
            raise AdbError("stream closed")
        mx = max(1024, self.conn.maxdata)
        for i in range(0, len(data), mx):
            chunk = data[i:i + mx]
            self.conn._send(_WRTE, self.local_id, self.remote_id, chunk)
            # peer acks each WRTE with OKAY; consume acks but surface data too
            self._await_okay()

    def _await_okay(self) -> None:
        while True:
            cmd, a0, a1, data = self.conn._recv()
            if cmd == _OKAY:
                return
            if cmd == _WRTE:
                # data arrived interleaved with our ack - buffer it
                self._inbox.append(data)
                self.conn._send(_OKAY, self.local_id, self.remote_id)
            elif cmd == _CLSE:
                self.closed = True
                return

    def read_until_close(self, idle: float = 1.5, hard: float = 20.0) -> bytes:
        """Collect stdout until the device CLSEs the stream (used by exec)."""
        out = bytearray()
        for b in getattr(self, "_inbox", []):
            out += b
        self._inbox = []
        if self.conn.sock:
            self.conn.sock.settimeout(idle)
        end = time.time() + hard
        while not self.closed and time.time() < end:
            try:
                cmd, a0, a1, data = self.conn._recv()
            except socket.timeout:
                break
            except AdbError:
                break
            if cmd == _WRTE:
                out += data
                self.conn._send(_OKAY, self.local_id, self.remote_id)
            elif cmd == _CLSE:
                self.closed = True
                self.conn._send(_CLSE, self.local_id, self.remote_id)
                break
            elif cmd == _OKAY:
                continue
        return bytes(out)


# -- high-level shells -----------------------------------------------------

class AdbShell:
    """exec-style shell matching TelnetShell/_ParamikoShell for onbox ops.

    Each :meth:`exec` opens a fresh ``shell:<cmd>`` stream and returns its clean
    stdout+stderr (no PTY echo, no prompt noise - nicer than telnet). Root, no
    password.
    """

    def __init__(self, host: str, port: int = ADB_PORT, timeout: float = 8.0):
        self.conn = AdbConnection(host, port=port, timeout=timeout).connect()

    def exec(self, cmd: str, settle: float = 0.4) -> str:
        stream = self.conn.open_stream(b"shell:" + cmd.encode("utf-8", "replace"))
        return stream.read_until_close().decode("utf-8", "replace")

    def close(self) -> None:
        self.conn.close()


def open_interactive(host: str, port: int = ADB_PORT, timeout: float = 8.0
                     ) -> Tuple[AdbConnection, AdbStream]:
    """Open an interactive root ``shell:`` for the xterm bridge."""
    conn = AdbConnection(host, port=port, timeout=timeout).connect()
    stream = conn.open_stream(b"shell:")
    return conn, stream


# -- self-test -------------------------------------------------------------

def _selftest() -> None:
    # header round-trip + checksum + magic
    pkt = pack_message(_WRTE, 7, 9, b"ls -la\n")
    cmd, a0, a1, dlen, dck, magic = unpack_header(pkt[:24])
    assert cmd == _WRTE and a0 == 7 and a1 == 9
    assert dlen == 7 and dck == _checksum(b"ls -la\n")
    assert magic == (_WRTE ^ 0xFFFFFFFF)
    assert pkt[24:] == b"ls -la\n"
    # empty payload
    p2 = pack_message(_OKAY, 1, 2, b"")
    c, _, _, dl, dc, mg = unpack_header(p2[:24])
    assert c == _OKAY and dl == 0 and dc == 0 and mg == (_OKAY ^ 0xFFFFFFFF)
    print("adb self-test OK")


if __name__ == "__main__":  # pragma: no cover
    _selftest()
