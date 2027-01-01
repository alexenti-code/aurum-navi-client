#!/usr/bin/env python3
"""Постквантовая подпись ядра Aurum: чистый ML-DSA-65 по стандарту NIST FIPS 204.

Используется ТОЛЬКО режим Pure ML-DSA-65 с нативным параметром контекста FIPS 204:
    context = namespace.encode("ascii")   (1..255 байт ASCII, без NUL/переводов строк)
Подпись HashML-DSA и external μ сюда не смешиваются (они несовместимы с Pure ML-DSA).

Открытый ключ передаётся в одну строку:
    "mldsa65:" + base64(1952 байта сырого открытого ключа)
Идентификатор устройства (device_key_hash / X-Aurum-Device) — SHA-256 (hex, 64 знака)
от этих 1952 байт сырого открытого ключа.

Криптографическая реализация — только проверенный пакет pyca/cryptography (>=48, бэкенд OpenSSL 3.5+).
Никакой самописной математики и никакого молчаливого отката на Ed25519.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import sys

ALG = "ML-DSA-65"
PUB_PREFIX = "mldsa65:"
SIG_FORMAT = "AURUM-MLDSA65-CTX-V1"
RAW_PUB_LEN = 1952
RAW_SIG_LEN = 3309


def _ensure_vendor_paths() -> None:
    candidates = []
    env_dir = os.environ.get("AURUM_SIG_VENDOR", "")
    if env_dir:
        candidates.append(env_dir)
    here = os.path.dirname(os.path.abspath(__file__))
    candidates.append(os.path.join(here, "vendor"))
    candidates.append(os.path.join(os.path.expanduser("~"), ".aurum-navi-client", "vendor"))
    for d in candidates:
        if d and os.path.isdir(d) and d not in sys.path:
            sys.path.insert(0, d)


def _load_mldsa():
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa as _m
        return _m
    except ImportError:
        _ensure_vendor_paths()
        try:
            from cryptography.hazmat.primitives.asymmetric import mldsa as _m
            return _m
        except ImportError as e:
            raise RuntimeError(
                "Для подписи ML-DSA-65 нужен пакет cryptography>=48. "
                "Запустите штатный install.py клиента — он установит библиотеку в папку пакета."
            ) from e


mldsa = _load_mldsa()
from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives.serialization import (  # noqa: E402
    Encoding, PublicFormat, PrivateFormat, NoEncryption, load_pem_private_key,
)

MLDSA65PrivateKey = mldsa.MLDSA65PrivateKey
MLDSA65PublicKey = mldsa.MLDSA65PublicKey


def canonical_json_bytes(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _context_bytes(namespace: str) -> bytes:
    if not isinstance(namespace, str) or not namespace or not namespace.isascii():
        raise ValueError("namespace контекста ML-DSA должен быть непустой ASCII-строкой")
    if any(c in namespace for c in ("\x00", "\n", "\r")):
        raise ValueError("недопустимый символ в namespace контекста ML-DSA")
    b = namespace.encode("ascii")
    if len(b) > 255:
        raise ValueError("context ML-DSA не может быть длиннее 255 байт")
    return b


def generate_private_key():
    return MLDSA65PrivateKey.generate()


def private_key_pem(priv) -> bytes:
    if not isinstance(priv, MLDSA65PrivateKey):
        raise ValueError("ожидается приватный ключ ML-DSA-65")
    return priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())


def load_private_key_pem(pem_bytes: bytes):
    key = load_pem_private_key(bytes(pem_bytes), password=None)
    if not isinstance(key, MLDSA65PrivateKey):
        raise ValueError("ожидается приватный ключ ML-DSA-65, а не другого алгоритма")
    return key


def public_key_raw_bytes(pub) -> bytes:
    if not isinstance(pub, MLDSA65PublicKey):
        raise ValueError("ожидается открытый ключ ML-DSA-65")
    raw = pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
    if len(raw) != RAW_PUB_LEN:
        raise ValueError("неверный размер сырого открытого ключа ML-DSA-65")
    return raw


def public_key_text(pub) -> str:
    return PUB_PREFIX + base64.b64encode(public_key_raw_bytes(pub)).decode("ascii")


def load_public_key(text: str):
    if not isinstance(text, str):
        raise ValueError("открытый ключ должен быть строкой mldsa65:...")
    t = text.strip()
    if not t.startswith(PUB_PREFIX):
        raise ValueError("ожидается открытый ключ формата mldsa65:<base64>")
    b64 = t[len(PUB_PREFIX):]
    try:
        raw = base64.b64decode(b64, validate=True)
    except (binascii.Error, ValueError) as e:
        raise ValueError("некорректный base64 открытого ключа mldsa65") from e
    if len(raw) != RAW_PUB_LEN:
        raise ValueError(f"неверная длина открытого ключа ML-DSA-65: {len(raw)} вместо {RAW_PUB_LEN}")
    return MLDSA65PublicKey.from_public_bytes(raw)


def public_key_fingerprint_sha256(text_or_pub) -> str:
    """SHA-256 в hex от сырых 1952 байт открытого ключа ML-DSA-65 (64 знака hex)."""
    if isinstance(text_or_pub, str):
        pub = load_public_key(text_or_pub)
    else:
        pub = text_or_pub
    return hashlib.sha256(public_key_raw_bytes(pub)).hexdigest()


def sha256_hex(data: bytes | str) -> str:
    b = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(b).hexdigest()


def sign_detached(priv, data: bytes, namespace: str) -> bytes:
    if not isinstance(priv, MLDSA65PrivateKey):
        raise ValueError("подписание возможно только приватным ключом ML-DSA-65")
    return priv.sign(bytes(data), context=_context_bytes(namespace))


def verify_detached(pub, signature: bytes, data: bytes, namespace: str) -> bool:
    try:
        key = pub if isinstance(pub, MLDSA65PublicKey) else load_public_key(str(pub))
        key.verify(bytes(signature), bytes(data), context=_context_bytes(namespace))
        return True
    except Exception:
        return False


def sign_json_b64(priv, payload: dict, namespace: str) -> str:
    raw = sign_detached(priv, canonical_json_bytes(payload), namespace)
    return base64.b64encode(raw).decode("ascii")


def verify_json_b64(pub, payload: dict, signature_b64: str, namespace: str) -> bool:
    try:
        sig = base64.b64decode(signature_b64, validate=True)
    except (binascii.Error, ValueError, TypeError):
        return False
    return verify_detached(pub, sig, canonical_json_bytes(payload), namespace)
