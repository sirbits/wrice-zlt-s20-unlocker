"""ZTE config.bin: decode / edit / re-encode, plus a GATED device round-trip.

Why this exists
---------------
This firmware has NO tr069 write goform, so the router's ManagementServer.URL
cannot be set through the web API (see SPEC.md). The remaining way to point THIS
unit at our hosted ACS (zlts20.acs) is a config.bin round-trip: pull the current
config, flip ManagementServer.URL (+ connection-request creds + periodic inform)
to our ACS, push it back through the config-restore path, reboot -> the CPE
Informs our ACS and the Download/SetParameterValues chain takes over.

The OFFLINE half (this module's decode/encode/edit) is a faithful port of
mkst/zte-config-utility (MIT, (c) 2024 Mark Street) and is fully unit-testable
without the device. The DEVICE half is deliberately gated:

  * download_config() and upload_config() are UNCONFIRMED on this build. Verified
    live 2026-11-30: there is no config export endpoint, and service.js (the whole
    web API) has no config file-upload code. The /cgi-bin/ dispatcher routes POSTs
    by content, and its field names are not derivable from any UI asset. Firing a
    blind multipart write at it = guessing writes at the device, which we do not do.
    They therefore REQUIRE an explicit, caller-supplied endpoint + field spec and
    confirm=True; otherwise they raise ZteConfigError with the blocker.

So: the crypto/edit works today on any config.bin you already hold (e.g. one
pulled via a shell or USB). The live push unlocks itself the moment the
restore endpoint + fields are captured (same capture gap as the AT-injection
string in SPEC.md / AMT.md).

Format reference: mkst/zte-config-utility (zcu), master branch.
"""

from __future__ import annotations

import io
import struct
import zlib
from dataclasses import dataclass, field
from hashlib import sha256
from typing import List, Optional, Tuple

# -- constants (zcu/constants.py) -----------------------------------------

PAYLOAD_MAGIC = 0x01020304
SIGNATURE_MAGIC = 0x04030201
ZTE_MAGIC = (0x99999999, 0x44444444, 0x55555555, 0xAAAAAAAA)

DEFAULT_CHUNK = 65536

# Type-2 (AES-128-ECB) known keys, matched by signature prefix (lowercased).
KNOWN_KEYS = {
    "zxhn h118n e": b"MIK@0STzKpB%qJZe",
    "zxhn h118n v": b"MIK@0STzKpB%qJZf",
    "zxhn h267a": b"402c38de39bed665",
    "zxhn h168n v2": b"Q#Zxn*x3kVLc",
    "zxhn h298n": b"Wj",  # zcu note: orig is "Wj%2$CjM" (a vendor bug truncates it)
    "zxhn h298a": b"m8@96&ZG3Nm7N&Iz",
    "zxhn h108n": b"GrWM2Hz&LTvz&f^5",
    "zxhn h168n v3": b"GrWM3Hz&LTvz&f^9",
    "zxhn h168n h": b"GrWM3Hz&LTvz&f^9",
    "zxhn h208n": b"Renjx%2$CjM",
    "zxv10 h201l": b"Renjx%2$CjM",
    "zxhn h267n": b"tHG@Ti&GVh@ql3XN",
}

# Type-3/4 signature-keygen suffixes (default + per-signature overrides).
_DEFAULT_KEYGEN = ("Key02721401", "Iv02721401")
KNOWN_KEYGENS = {
    "ZXHN H298Q": ("Key02710010", "Iv02710010"),
    "ZXHN H268Q": ("Key02710010", "Iv02710010"),
    "H188A": ("Key02710001", "Iv02710001"),
    "H288A": ("Key02710001", "Iv02710001"),
    "H196Q": ("Key02660004", "Iv02660004"),
    "ZTE H1600": ("Key02670001", "Iv02670001"),
    "ZXHN H1600": ("Key02670001", "Iv02670001"),
    "H1600": ("Key02670001", "Iv02670001"),
}


class ZteConfigError(RuntimeError):
    """A config.bin could not be decoded/encoded, or a gated op was blocked."""


def _aes():
    try:
        from Crypto.Cipher import AES  # pycryptodome
        return AES
    except ImportError:  # pragma: no cover - optional dep
        try:
            from Cryptodome.Cipher import AES  # pycryptodomex
            return AES
        except ImportError:
            raise ZteConfigError(
                "encrypted config.bin needs pycryptodome (pip install pycryptodome). "
                "Plain (type 0) configs decode without it."
            )


# -- key derivation -------------------------------------------------------

def find_key(signature: bytes) -> Optional[bytes]:
    """Type-2 AES-128 key for a signature (model string), or None."""
    sig = signature.decode("latin-1").lower()
    for prefix, key in KNOWN_KEYS.items():
        if sig.startswith(prefix):
            return key
    return None


def signature_keygen(signature: bytes) -> Tuple[str, str]:
    """Type-3/4 AES-256-CBC (key_str, iv_str) derived from the signature."""
    nospaces = signature.decode("latin-1").replace(" ", "")
    key_suf, iv_suf = KNOWN_KEYGENS.get(signature.decode("latin-1"), _DEFAULT_KEYGEN)
    return nospaces + key_suf, nospaces + iv_suf


# -- compression (zcu/compression.py) -------------------------------------

def _compress(data: bytes, chunk_size: int = DEFAULT_CHUNK) -> bytes:
    """Build a type-0 payload: 60-byte header + zlib (level 9) blocks."""
    cumulative = 15 * 4
    total_unc = 0
    crc = 0
    body = io.BytesIO()
    pos = 0
    if not data:  # emit a single empty terminator block
        body.write(struct.pack(">3I", 0, len(zlib.compress(b"", 9)), 0))
        body.write(zlib.compress(b"", 9))
    while pos < len(data):
        chunk = data[pos:pos + chunk_size]
        pos += len(chunk)
        total_unc += len(chunk)
        comp = zlib.compress(chunk, zlib.Z_BEST_COMPRESSION)
        crc = zlib.crc32(comp, crc) & 0xFFFFFFFF
        if len(chunk) < chunk_size or pos >= len(data):
            more = 0  # last block
        else:
            cumulative += len(comp) + 3 * 4
            more = cumulative
        body.write(struct.pack(">3I", len(chunk), len(comp), more))
        body.write(comp)
    header = struct.pack(">6I", PAYLOAD_MAGIC, 0, total_unc, cumulative, chunk_size, crc)
    out = io.BytesIO()
    out.write(header)
    out.write(struct.pack(">I", zlib.crc32(header) & 0xFFFFFFFF))
    out.write(struct.pack(">8I", *([0] * 8)))
    out.write(body.getvalue())
    return out.getvalue()


def _decompress(buf: io.BytesIO) -> bytes:
    """Read (dec,comp,more) zlib blocks until more==0; return the raw bytes."""
    out = io.BytesIO()
    while True:
        hdr = buf.read(12)
        if len(hdr) < 12:
            break
        dec_len, comp_len, more = struct.unpack(">3I", hdr)
        comp = buf.read(comp_len)
        chunk = zlib.decompress(comp)
        if len(chunk) != dec_len:
            raise ZteConfigError(f"block length mismatch: {len(chunk)} != {dec_len}")
        out.write(chunk)
        if more == 0:
            break
    return out.getvalue()


# -- payload header helpers -----------------------------------------------

def _read_payload_header(buf: io.BytesIO) -> Tuple[int, ...]:
    raw = buf.read(60)
    if len(raw) < 60:
        raise ZteConfigError("truncated payload header")
    hdr = struct.unpack(">15I", raw)
    if hdr[0] != PAYLOAD_MAGIC:
        raise ZteConfigError("bad payload magic (wrong key, or not a ZTE config.bin)")
    return hdr


# -- decoded-config container ---------------------------------------------

@dataclass
class DecodedConfig:
    """A decoded config plus the metadata needed to re-encode it identically."""
    xml: bytes
    payload_type: int
    signature: bytes = b""
    include_header: bool = False
    version: int = 1
    little_endian: bool = False
    chunk_size: int = DEFAULT_CHUNK
    key_str: Optional[str] = None   # CBC key material actually used
    iv_str: Optional[str] = None
    aes_key: Optional[bytes] = None  # ECB key actually used


# -- decode ---------------------------------------------------------------

def decode(blob: bytes, *, key: Optional[bytes] = None,
           cbc_key: Optional[str] = None, cbc_iv: Optional[str] = None) -> DecodedConfig:
    """Decode a config.bin to its XML, resolving crypto from the signature.

    `key` overrides the type-2 ECB key; `cbc_key`/`cbc_iv` override type-3/4/6.
    """
    buf = io.BytesIO(blob)
    include_header = False
    version = 1
    little_endian = False

    # outer 128-byte header (optional)
    first = buf.read(16)
    if len(first) == 16 and struct.unpack(">4I", first) == ZTE_MAGIC:
        include_header = True
        le = False
        words = struct.unpack(">28I", buf.read(112))
        if words[2] == 0x4000000:          # little-endian variant
            le = True
            buf.seek(16)
            words = struct.unpack("<28I", buf.read(112))
        little_endian = le
        version = (words[12] >> 16) if not le else words[12]
        if version == 0:
            version = 1
    else:
        buf.seek(0)

    # signature block (optional)
    signature = b""
    sig_hdr = buf.read(12)
    if len(sig_hdr) == 12 and struct.unpack(">3I", sig_hdr)[0] == SIGNATURE_MAGIC:
        sig_len = struct.unpack(">3I", sig_hdr)[2]
        signature = buf.read(sig_len)
    else:
        buf.seek(buf.tell() - len(sig_hdr))

    hdr = _read_payload_header(buf)
    ptype = hdr[1]
    chunk_size = hdr[4] or DEFAULT_CHUNK
    used_key = key
    used_cbc = (cbc_key, cbc_iv)

    if ptype == 0:
        xml = _decompress(buf)
    elif ptype == 2:
        if used_key is None:
            used_key = find_key(signature)
            if used_key is None:
                raise ZteConfigError(
                    f"no type-2 key for signature {signature!r}; pass key=")
        inner = _ecb_decrypt(buf, used_key)
        ib = io.BytesIO(inner)
        _read_payload_header(ib)  # inner type-0 header
        xml = _decompress(ib)
    elif ptype in (3, 4, 6):
        ks, iv = used_cbc
        if ks is None:
            ks, iv = signature_keygen(signature)
        inner = _cbc_decrypt(buf, ks, iv)
        ib = io.BytesIO(inner)
        _read_payload_header(ib)
        xml = _decompress(ib)
        used_cbc = (ks, iv)
    else:
        raise ZteConfigError(f"unsupported payload type {ptype}")

    return DecodedConfig(
        xml=xml, payload_type=ptype, signature=signature,
        include_header=include_header, version=version, little_endian=little_endian,
        chunk_size=chunk_size, key_str=used_cbc[0], iv_str=used_cbc[1], aes_key=used_key,
    )


def _ecb_decrypt(buf: io.BytesIO, aes_key: bytes) -> bytes:
    AES = _aes()
    key = aes_key.ljust(16, b"\0")[:16]
    cipher = AES.new(key, AES.MODE_ECB)
    enc = io.BytesIO()
    total = 0
    while True:
        chunk_size, dec_size, more = struct.unpack(">3I", buf.read(12))
        enc.write(buf.read(chunk_size))
        total += dec_size
        if more == 0:
            break
    return cipher.decrypt(enc.getvalue())[:total]


def _cbc_decrypt(buf: io.BytesIO, key_str: str, iv_str: str) -> bytes:
    AES = _aes()
    key = sha256(key_str.encode()).digest()
    iv = sha256((iv_str or key_str).encode()).digest()[:16]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    enc = io.BytesIO()
    total = 0
    while True:
        dec_size, chunk_size, more = struct.unpack(">3I", buf.read(12))
        enc.write(buf.read(chunk_size))
        total += dec_size
        if more == 0:
            break
    return cipher.decrypt(enc.getvalue())[:total]


# -- encode ---------------------------------------------------------------

def encode(xml: bytes, meta: DecodedConfig) -> bytes:
    """Re-encode XML into a config.bin matching `meta`'s format exactly."""
    inner = _compress(xml, meta.chunk_size)
    if meta.payload_type == 0:
        payload = inner
    elif meta.payload_type == 2:
        key = meta.aes_key if meta.aes_key is not None else find_key(meta.signature)
        if key is None:
            raise ZteConfigError("type-2 re-encode needs the ECB key")
        payload = _ecb_encrypt(inner, key, meta.chunk_size)
    elif meta.payload_type in (3, 4, 6):
        ks, iv = meta.key_str, meta.iv_str
        if ks is None:
            ks, iv = signature_keygen(meta.signature)
        payload = _cbc_encrypt(inner, ks, iv, meta.payload_type)
    else:
        raise ZteConfigError(f"cannot encode payload type {meta.payload_type}")

    out = io.BytesIO()
    if meta.include_header:
        out.write(_outer_header(len(payload), meta))
    if meta.signature:
        out.write(struct.pack(">3I", SIGNATURE_MAGIC, 0, len(meta.signature)))
        out.write(meta.signature)
    out.write(payload)
    return out.getvalue()


def _outer_header(payload_len: int, meta: DecodedConfig) -> bytes:
    signed = payload_len + (12 + len(meta.signature) if meta.signature else 0)
    words = [0] * 28
    words[2] = 4
    words[11] = 0x40
    words[12] = (meta.version << 16) if not meta.little_endian else meta.version
    words[13] = 0x80
    words[14] = signed
    fmt = "<28I" if meta.little_endian else ">28I"
    return struct.pack(">4I", *ZTE_MAGIC) + struct.pack(fmt, *words)


def _ecb_encrypt(inner: bytes, aes_key: bytes, chunk_size: int) -> bytes:
    AES = _aes()
    key = aes_key.ljust(16, b"\0")[:16]
    cipher = AES.new(key, AES.MODE_ECB)
    data = inner
    if len(data) % 16:
        data += b"\0" * (16 - len(data) % 16)
    enc = cipher.encrypt(data)
    out = io.BytesIO()
    out.write(struct.pack(">6I", PAYLOAD_MAGIC, 2, 0, len(enc) + 60 + 12, chunk_size, 0))
    out.write(struct.pack(">9I", *([0] * 9)))
    out.write(struct.pack(">3I", len(enc), len(enc), 0))
    out.write(enc)
    return out.getvalue()


def _cbc_encrypt(inner: bytes, key_str: str, iv_str: str, ptype: int) -> bytes:
    AES = _aes()
    key = sha256(key_str.encode()).digest()
    iv = sha256((iv_str or key_str).encode()).digest()[:16]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    unenc_len = len(inner)
    data = inner
    if len(data) % 16:
        data += b"\0" * (16 - len(data) % 16)
    enc = cipher.encrypt(data)
    out = io.BytesIO()
    out.write(struct.pack(">6I", PAYLOAD_MAGIC, ptype, 0, 0, 0, 0))
    out.write(struct.pack(">9I", *([0] * 9)))
    out.write(struct.pack(">3I", unenc_len, len(enc), 0))
    out.write(enc)
    return out.getvalue()


# -- edit: point the config at our ACS ------------------------------------
#
# ZTE config XML is the vendor's own tree, not TR-069 SOAP. Parameters appear
# either as attribute DM nodes (<DM name="IGD.ManagementServer.URL" val="..."/>)
# or as element nodes. We update by a flexible leaf-name match and fall back to
# a regex on the raw text so an unknown-but-present schema still gets patched.
# The exact leaf names on THIS build MUST be confirmed against a real sample
# before a live push; this operates on whatever ManagementServer nodes it finds.

_MGMT_PARAMS = {
    "URL": None,                      # set to the ACS url
    "ConnectionRequestUsername": None,
    "ConnectionRequestPassword": None,
    "PeriodicInformEnable": "1",
    "PeriodicInformInterval": None,
    "EnableCWMP": "1",
}


def point_to_acs(xml: bytes, acs_url: str, *, username: str = "zlts20",
                 password: str = "zlts20", interval: int = 60) -> Tuple[bytes, List[str]]:
    """Set ManagementServer.* params in the config XML to our ACS.

    Returns (new_xml, changed) where `changed` lists the leaf names updated.
    Raises ZteConfigError if no ManagementServer node is found at all (so a
    caller never silently uploads a config that still points elsewhere).
    """
    import re

    wanted = dict(_MGMT_PARAMS)
    wanted["URL"] = acs_url
    wanted["ConnectionRequestUsername"] = username
    wanted["ConnectionRequestPassword"] = password
    wanted["PeriodicInformInterval"] = str(interval)

    text = xml.decode("utf-8", "surrogateescape")
    changed: List[str] = []

    # attribute-style: name="...ManagementServer.<Leaf>" val="..."
    def _attr(m: "re.Match") -> str:
        name = m.group("name")
        leaf = name.rsplit(".", 1)[-1]
        if leaf in wanted and wanted[leaf] is not None:
            changed.append(leaf)
            return f'{m.group("pre")}{_sub_val(m.group("tail"), wanted[leaf])}'
        return m.group(0)

    attr_re = re.compile(
        r'(?P<pre><DM\b[^>]*\bname="(?P<name>[^"]*ManagementServer\.[^"]+)")'
        r'(?P<tail>[^>]*?/?>)', re.I)
    text2 = attr_re.sub(_attr, text)

    # element-style: <Leaf>old</Leaf> under a ManagementServer block
    if not changed:
        for leaf, val in wanted.items():
            if val is None:
                continue
            el = re.compile(rf"(<{leaf}>)(.*?)(</{leaf}>)", re.I | re.S)
            new, n = el.subn(rf"\g<1>{re.escape(val).replace(chr(92),'')}\g<3>", text2)
            if n:
                text2 = new
                changed.append(leaf)

    if not changed:
        raise ZteConfigError(
            "no ManagementServer parameters found in this config XML; dump the "
            "decoded XML and confirm the real leaf names before a live push")
    return text2.encode("utf-8", "surrogateescape"), changed


def _sub_val(tail: str, value: str) -> str:
    import re
    new, n = re.subn(r'\bval="[^"]*"', f'val="{value}"', tail, count=1)
    return new if n else tail


# -- device round-trip (GATED - see module docstring) ---------------------

_BLOCKER = (
    "config-restore endpoint UNCONFIRMED on this firmware (verified live "
    "2026-11-30: no export endpoint; service.js has no upload code; /cgi-bin/ "
    "routes POSTs by content with field names not derivable from the UI). "
    "Pass endpoint=, field=, extra= and confirm=True once a USB capture of the "
    "vendor restore POST pins them - see SPEC.md. Refusing to guess a device write."
)


def download_config(client, *, endpoint: Optional[str] = None,
                    confirm: bool = False) -> bytes:
    """Fetch the current config.bin. GATED: no confirmed endpoint on this build."""
    if not (endpoint and confirm):
        raise ZteConfigError("download_config blocked: " + _BLOCKER)
    r = client.session.get(f"{client.base}{endpoint}", timeout=max(client.timeout, 30))
    r.raise_for_status()
    return r.content


def upload_config(client, blob: bytes, *, endpoint: Optional[str] = None,
                  field: str = "file", filename: str = "config.bin",
                  extra: Optional[dict] = None, confirm: bool = False,
                  trigger: bool = True) -> dict:
    """Upload an edited config.bin, then fire TZ_START_CONFIG_UPDATE to apply.

    GATED: refuses unless the caller supplies a confirmed endpoint + field and
    confirm=True. This WRITES to the device and causes a reboot (~60s link drop);
    it is never called without an explicit, user-confirmed endpoint.
    """
    if not (endpoint and confirm):
        raise ZteConfigError("upload_config blocked: " + _BLOCKER)
    resp = client.upload_file(endpoint, blob, field=field, filename=filename,
                              extra=extra)
    out = {"upload_status": resp.status_code}
    if trigger:
        # startConfigUpdate -> goformId=TZ_START_CONFIG_UPDATE (the apply trigger)
        out["apply"] = client.post("TZ_START_CONFIG_UPDATE")
    return out


# -- offline self-test ----------------------------------------------------

if __name__ == "__main__":  # python -m zlts20.config_bin
    sample = (b'<DB><DM name="IGD.ManagementServer.URL" val="http://old.acs/x"/>'
              b'<DM name="IGD.ManagementServer.PeriodicInformEnable" val="0"/>'
              b'</DB>') * 500  # force multi-chunk
    for meta in (
        DecodedConfig(xml=b"", payload_type=0, chunk_size=256),
        DecodedConfig(xml=b"", payload_type=0, signature=b"ZXHN H298N",
                      include_header=True, version=2, chunk_size=256),
    ):
        blob = encode(sample, meta)
        back = decode(blob, key=find_key(meta.signature))
        assert back.xml == sample, f"type0 roundtrip failed ({meta.signature!r})"
    # encrypted round-trips (skipped cleanly if pycryptodome absent)
    try:
        for meta in (
            DecodedConfig(xml=b"", payload_type=2, signature=b"ZXHN H298N", chunk_size=256),
            DecodedConfig(xml=b"", payload_type=3, signature=b"ZXHN H298Q", chunk_size=256),
        ):
            blob = encode(sample, meta)
            back = decode(blob)
            assert back.xml == sample, f"enc roundtrip failed ({meta.payload_type})"
        enc_note = "ok"
    except ZteConfigError as e:
        enc_note = f"skipped ({e})"
    patched, changed = point_to_acs(sample, "http://192.168.1.100:8720/cwmp")
    assert b"192.168.1.100:8720/cwmp" in patched and "URL" in changed
    print(f"self-test OK  type0=ok  encrypted={enc_note}  edit changed={sorted(set(changed))}")
