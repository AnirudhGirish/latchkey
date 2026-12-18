"""ESP<->Pi link protocol primitives.

Frames are ASCII lines: BODY*HMAC\\n, HMAC = lowercase hex HMAC-SHA256(pairKey, BODY).
Nonces are 8 random bytes -> 16 lowercase hex chars. Key wrap: ek = HMAC(pairKey, "ENC"||pn||en),
AES-256-CTR with counter block en||00x8.
"""
import hmac as _hmac
import hashlib
import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

MAX_LINE = 320
MAX_NONCE_CACHE = 32


def hmac_sha256_hex(key: bytes, body: bytes) -> str:
    return _hmac.new(key, body, hashlib.sha256).hexdigest()


def make_frame(pairkey: bytes, body: str) -> bytes:
    b = body.encode("utf-8")
    return b + b"*" + hmac_sha256_hex(pairkey, b).encode("ascii") + b"\n"


def parse_frame(pairkey: bytes, line: bytes):
    """Return body str if the frame is valid, else None."""
    line = line.strip()
    if not line or len(line) > MAX_LINE:
        return None
    if b"*" not in line:
        return None
    body, _, h = line.rpartition(b"*")
    if not body or len(h) != 64:
        return None
    try:
        expected = hmac_sha256_hex(pairkey, body)
    except Exception:
        return None
    if not _hmac.compare_digest(expected.encode("ascii"), h.lower()):
        return None
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError:
        return None


def aes256ctr(key: bytes, iv: bytes, data: bytes) -> bytes:
    c = Cipher(algorithms.AES(key), modes.CTR(iv))
    e = c.encryptor()
    return e.update(data) + e.finalize()


def wrap_key(pairkey: bytes, pn: bytes, en: bytes, lukskey: bytes) -> bytes:
    ek = _hmac.new(pairkey, b"ENC" + pn + en, hashlib.sha256).digest()
    iv = en + b"\x00" * 8
    return aes256ctr(ek, iv, lukskey)


def unwrap_key(pairkey: bytes, pn: bytes, en: bytes, ct: bytes) -> bytes:
    ek = _hmac.new(pairkey, b"ENC" + pn + en, hashlib.sha256).digest()
    iv = en + b"\x00" * 8
    c = Cipher(algorithms.AES(ek), modes.CTR(iv))
    d = c.decryptor()
    return d.update(ct) + d.finalize()


def new_nonce() -> bytes:
    return os.urandom(8)


def nonce_hex(b: bytes) -> str:
    return b.hex()


def hex_nonce(s: str) -> bytes:
    return bytes.fromhex(s)


class NonceCache:
    """Remember recent nonces to reject replays."""

    def __init__(self, size=MAX_NONCE_CACHE):
        self._seen = []
        self._size = size

    def seen(self, nonce_hex: str) -> bool:
        if nonce_hex in self._seen:
            return True
        self._seen.append(nonce_hex)
        if len(self._seen) > self._size:
            self._seen = self._seen[-self._size:]
        return False
