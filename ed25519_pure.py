#!/usr/bin/env python3
"""Чистая реализация Ed25519 (RFC 8032) на одной стандартной библиотеке Python — без `cryptography`.

Нужна, чтобы публичный клиент Aurum Navi ставился двойным кликом на любом Mac со встроенным Python 3.9+
без Homebrew и без `pip install`. Формат ключей и подписей на 100% совместим с OpenSSH и `cryptography`.

Интерфейс объектов повторяет минимально нужный у библиотеки `cryptography`:
- PurePrivateKey.generate() -> ключ с .sign(msg), .public_key(), .private_bytes(...)
- PurePublicKey из .verify(sig, msg) (бросает ValueError при неверной подписи), .public_bytes(...)
"""
from __future__ import annotations

import base64
import hashlib
import os
import struct

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _inv(x: int) -> int:
    return pow(x, P - 2, P)


def _recover_x(y: int, sign_bit: int) -> int:
    if y >= P:
        raise ValueError("non-canonical point y")
    yy = (y * y) % P
    u = (yy - 1) % P
    v = (D * yy + 1) % P
    if v == 0:
        raise ValueError("point not on curve")
    x2 = (u * _inv(v)) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = (x * SQRT_M1) % P
    if (x * x - x2) % P != 0:
        raise ValueError("point not on curve (sqrt failed)")
    if (x & 1) != sign_bit:
        x = (-x) % P
    if x == 0 and sign_bit == 1:
        raise ValueError("negative zero x")
    return x


_BY = (4 * _inv(5)) % P
_BX = _recover_x(_BY, 0)
# Extended coordinates (X, Y, Z, T): x = X/Z, y = Y/Z, x*y = T/Z.
_B = (_BX, _BY, 1, (_BX * _BY) % P)
_NEUTRAL = (0, 1, 1, 0)


def _pt_add(p1, p2):
    X1, Y1, Z1, T1 = p1
    X2, Y2, Z2, T2 = p2
    A = ((Y1 - X1) * (Y2 - X2)) % P
    B = ((Y1 + X1) * (Y2 + X2)) % P
    C = (2 * D * T1 * T2) % P
    DD = (2 * Z1 * Z2) % P
    E = (B - A) % P
    F = (DD - C) % P
    G = (DD + C) % P
    H = (B + A) % P
    return ((E * F) % P, (G * H) % P, (F * G) % P, (E * H) % P)


def _pt_mul(pt, n: int):
    res = _NEUTRAL
    base = pt
    n = int(n)
    while n > 0:
        if n & 1:
            res = _pt_add(res, base)
        base = _pt_add(base, base)
        n >>= 1
    return res


def _pt_encode(pt) -> bytes:
    X, Y, Z, _ = pt
    zinv = _inv(Z)
    x = (X * zinv) % P
    y = (Y * zinv) % P
    b = bytearray(y.to_bytes(32, "little"))
    if x & 1:
        b[31] |= 0x80
    return bytes(b)


def _pt_decode(b: bytes):
    if len(b) != 32:
        raise ValueError("encoded point must be 32 bytes")
    sign_bit = b[31] >> 7
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    x = _recover_x(y, sign_bit)
    return (x, y, 1, (x * y) % P)


def _same_point(p1, p2) -> bool:
    X1, Y1, Z1, _ = p1
    X2, Y2, Z2, _ = p2
    return (X1 * Z2 - X2 * Z1) % P == 0 and (Y1 * Z2 - Y2 * Z1) % P == 0


def _clamp_scalar(k32: bytes) -> int:
    h = bytearray(k32)
    h[0] &= 248
    h[31] &= 63
    h[31] |= 64
    return int.from_bytes(h, "little")


def _pack_str(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def _read_str(buf: bytes, off: int) -> tuple[bytes, int]:
    if off + 4 > len(buf):
        raise ValueError("truncated openssh field length")
    n = struct.unpack(">I", buf[off:off + 4])[0]
    end = off + 4 + n
    if end > len(buf):
        raise ValueError("truncated openssh field")
    return buf[off + 4:end], end


def public_blob_from_raw32(pub32: bytes) -> bytes:
    return _pack_str(b"ssh-ed25519") + _pack_str(pub32)


class PurePublicKey:
    def __init__(self, raw32: bytes):
        if len(raw32) != 32:
            raise ValueError("public key must be 32 bytes")
        _pt_decode(raw32)  # проверка принадлежности кривой сразу при загрузке
        self._raw = bytes(raw32)

    def public_bytes(self, encoding=None, fmt=None) -> bytes:
        if encoding == "openssh" or (encoding is None and fmt is None):
            return b"ssh-ed25519 " + base64.b64encode(public_blob_from_raw32(self._raw))
        return self._raw

    def raw_bytes(self) -> bytes:
        return self._raw

    def verify(self, signature: bytes, message: bytes) -> None:
        if len(signature) != 64:
            raise ValueError("signature must be 64 bytes")
        r_bytes = signature[:32]
        s_val = int.from_bytes(signature[32:], "little")
        if s_val >= L:
            raise ValueError("non-canonical S (malleability rejected)")
        A = _pt_decode(self._raw)
        R = _pt_decode(r_bytes)
        k = int.from_bytes(hashlib.sha512(r_bytes + self._raw + message).digest(), "little") % L
        left = _pt_mul(_B, s_val)
        right = _pt_add(R, _pt_mul(A, k))
        if not _same_point(left, right):
            raise ValueError("signature verification failed")


class PurePrivateKey:
    def __init__(self, seed32: bytes):
        if len(seed32) != 32:
            raise ValueError("private seed must be 32 bytes")
        self._seed = bytes(seed32)
        h = hashlib.sha512(self._seed).digest()
        self._a = _clamp_scalar(h[:32])
        self._prefix = h[32:]
        self._pub32 = _pt_encode(_pt_mul(_B, self._a))

    @classmethod
    def generate(cls) -> "PurePrivateKey":
        return cls(os.urandom(32))

    def public_key(self) -> PurePublicKey:
        return PurePublicKey(self._pub32)

    def sign(self, message: bytes) -> bytes:
        r = int.from_bytes(hashlib.sha512(self._prefix + message).digest(), "little") % L
        R_bytes = _pt_encode(_pt_mul(_B, r))
        k = int.from_bytes(hashlib.sha512(R_bytes + self._pub32 + message).digest(), "little") % L
        S = (r + k * self._a) % L
        return R_bytes + S.to_bytes(32, "little")

    def private_bytes(self, encoding=None, fmt=None, encryption_algorithm=None) -> bytes:
        check = int.from_bytes(os.urandom(4), "big")
        inner = struct.pack(">I", check) + struct.pack(">I", check)
        inner += _pack_str(b"ssh-ed25519")
        inner += _pack_str(self._pub32)
        inner += _pack_str(self._seed + self._pub32)
        inner += _pack_str(b"aurum-navi")
        pad_len = (8 - (len(inner) % 8)) % 8
        inner += bytes(range(1, pad_len + 1))
        outer = b"openssh-key-v1\x00" + _pack_str(b"none") + _pack_str(b"none") + _pack_str(b"")
        outer += struct.pack(">I", 1) + _pack_str(public_blob_from_raw32(self._pub32)) + _pack_str(inner)
        b64 = base64.b64encode(outer).decode("ascii")
        lines = [b64[i:i + 70] for i in range(0, len(b64), 70)]
        return ("-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END OPENSSH PRIVATE KEY-----\n").encode("ascii")


def load_openssh_private_pem(pem_bytes: bytes) -> PurePrivateKey:
    text = pem_bytes.decode("utf-8", errors="strict")
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.startswith("-----")]
    raw = base64.b64decode("".join(lines), validate=True)
    magic = b"openssh-key-v1\x00"
    if not raw.startswith(magic):
        raise ValueError("ожидается OpenSSH ключ Ed25519")
    off = len(magic)
    cipher, off = _read_str(raw, off)
    kdf, off = _read_str(raw, off)
    _, off = _read_str(raw, off)
    if cipher != b"none" or kdf != b"none":
        raise ValueError("ключ с паролем не поддерживается клиентом")
    nkeys = struct.unpack(">I", raw[off:off + 4])[0]
    off += 4
    if nkeys != 1:
        raise ValueError("ожидается один ключ в OpenSSH файле")
    _, off = _read_str(raw, off)  # публичный blob
    priv_blob, off = _read_str(raw, off)
    c1, c2 = struct.unpack(">II", priv_blob[:8])
    if c1 != c2:
        raise ValueError("checkint mismatch (повреждён ключ)")
    ktype, p = _read_str(priv_blob, 8)
    if ktype != b"ssh-ed25519":
        raise ValueError("ключ не Ed25519")
    _, p = _read_str(priv_blob, p)  # pub32
    sk64, p = _read_str(priv_blob, p)
    if len(sk64) != 64:
        raise ValueError("неверная длина приватного ключа")
    return PurePrivateKey(sk64[:32])
