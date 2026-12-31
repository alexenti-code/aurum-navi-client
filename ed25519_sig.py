#!/usr/bin/env python3
"""Быстрая детерминированная подпись Ed25519 (RFC 8032) с пространством имён сообщения.

Использует библиотеку `cryptography` без запуска внешних процессов и временных файлов —
пригодна для горячего серверного контура (сотни проверок в секунду) и для клиентского кода.

Формат подписываемых байтов (domain separation между типами сообщений):
    b"AURUM-ED25519-V1\\x00" + namespace.encode("ascii") + b"\\x00" + payload_bytes

Публичный ключ задаётся строкой OpenSSH вида "ssh-ed25519 <base64> [комментарий]".
Отпечаток device_key_sha256 — SHA-256 от бинарного OpenSSH-блоба открытого ключа (поле base64),
одинаково вычисляется клиентом и сервером независимо от комментария ключа.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import (
        Encoding, PrivateFormat, PublicFormat, NoEncryption,
        load_ssh_private_key, load_ssh_public_key,
    )
    HAS_CRYPTOGRAPHY = True
except ImportError:
    # Запасной путь для чистого Python 3.9+ на Mac пользователя — без pip и Homebrew.
    import ed25519_pure as pure
    InvalidSignature = ValueError
    HAS_CRYPTOGRAPHY = False
    Ed25519PrivateKey = pure.PurePrivateKey
    Ed25519PublicKey = pure.PurePublicKey

    class Encoding:
        OpenSSH = "openssh"
        PEM = "PEM"
        Raw = "Raw"

    class PrivateFormat:
        OpenSSH = "OpenSSH"
        Raw = "Raw"

    class PublicFormat:
        OpenSSH = "OpenSSH"
        Raw = "Raw"

    class NoEncryption:
        pass

_PREFIX = b"AURUM-ED25519-V1\x00"


def canonical_json_bytes(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def domain_message(data: bytes, namespace: str) -> bytes:
    if not namespace or any(c in namespace for c in ("\x00", "\n", "\r")):
        raise ValueError("некорректный namespace подписи")
    return _PREFIX + namespace.encode("ascii") + b"\x00" + data


def load_private_key_pem(pem_bytes: bytes):
    if not HAS_CRYPTOGRAPHY:
        return pure.load_openssh_private_pem(pem_bytes)
    key = load_ssh_private_key(pem_bytes, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("ожидается приватный ключ Ed25519")
    return key


def load_public_key_openssh(openssh_pub: str):
    parts = (openssh_pub or "").strip().split()
    if len(parts) < 2 or parts[0] != "ssh-ed25519":
        raise ValueError("ожидается открытый ключ формата ssh-ed25519")
    if not HAS_CRYPTOGRAPHY:
        blob = public_key_blob(openssh_pub)
        if len(blob) != 51 or blob[4:15] != b"ssh-ed25519" or blob[15:19] != b"\x00\x00\x00\x20":
            raise ValueError("неверная структура ssh-ed25519 ключа")
        return pure.PurePublicKey(blob[19:51])
    key = load_ssh_public_key((parts[0] + " " + parts[1]).encode("ascii"))
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("ожидается ключ Ed25519")
    return key


def generate_private_key():
    return Ed25519PrivateKey.generate()


def private_key_from_raw(raw32: bytes):
    if len(raw32) != 32:
        raise ValueError("приватный ключ Ed25519 должен быть 32 байта")
    if not HAS_CRYPTOGRAPHY:
        return pure.PurePrivateKey(raw32)
    return Ed25519PrivateKey.from_private_bytes(raw32)


def public_key_openssh_text(pub) -> str:
    return pub.public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode("ascii")


def private_key_openssh_pem(priv) -> bytes:
    if not HAS_CRYPTOGRAPHY:
        return priv.private_bytes()
    return priv.private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption())


def public_key_blob(openssh_pub: str) -> bytes:
    parts = openssh_pub.strip().split()
    if len(parts) < 2:
        raise ValueError("некорректная строка открытого ключа")
    try:
        return base64.b64decode(parts[1], validate=True)
    except (binascii.Error, ValueError) as e:
        raise ValueError("некорректный base64 открытого ключа") from e


def openssh_pubkey_fingerprint_sha256(openssh_pub: str) -> str:
    return hashlib.sha256(public_key_blob(openssh_pub)).hexdigest()


def sha256_hex(data: bytes | str) -> str:
    b = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(b).hexdigest()


def sign_detached(priv: Ed25519PrivateKey, data: bytes, namespace: str) -> bytes:
    return priv.sign(domain_message(data, namespace))


def verify_detached(pub, signature: bytes, data: bytes, namespace: str) -> bool:
    try:
        pub_key = pub if isinstance(pub, Ed25519PublicKey) else load_public_key_openssh(str(pub))
        pub_key.verify(bytes(signature), domain_message(data, namespace))
        return True
    except Exception:
        return False


def sign_json_b64(priv: Ed25519PrivateKey, payload: dict, namespace: str) -> str:
    raw = sign_detached(priv, canonical_json_bytes(payload), namespace)
    return base64.b64encode(raw).decode("ascii")


def verify_json_b64(pub, payload: dict, signature_b64: str, namespace: str) -> bool:
    try:
        sig = base64.b64decode(signature_b64, validate=True)
    except (binascii.Error, ValueError):
        return False
    return verify_detached(pub, sig, canonical_json_bytes(payload), namespace)
