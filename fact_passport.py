#!/usr/bin/env python3
"""Паспорт факта — общий формат проверяемой записи для Aurum Navi и будущих продуктов Aurum Standard.

Паспорт факта доказывает ПРОИСХОЖДЕНИЕ И МЕТОД получения сведений:
- откуда взято значение (URL карточки, источник данных, момент снятия по часам системы);
- каким инструментом/ступенью и версией методики оно получено;
- какие критерии задачи подтверждены в источнике (`verified`), какие являются предположением
  агента (`assumed`) и какие не удалось проверить (`missing`), с указанием причины;
- контрольную сумму SHA-256 снимка сырого фрагмента (для последующей сверки, что фрагмент
  не подменялся задним числом) и криптографическую подпись Ed25519 (опционально через OpenSSH).

Граница ответственности: паспорт факта подтверждает, что конкретное значение было прочитано
в указанном источнике в указанное время и что такие-то критерии в нём присутствуют или
отсутствуют. Юридические права на имущество, физическое состояние объекта или авторство
человека паспорт факта сам по себе не подтверждает — для этого Certi/Passport используют
официальные реестры и отдельные методики, на которые паспорт ссылается.
"""
import hashlib
import json
from datetime import datetime, timezone

SCHEMA_VERSION = "fact-passport-1"
STATUSES = ("verified", "assumed", "missing")


class FactPassportError(ValueError):
    pass


def snapshot_hash(text_or_bytes):
    b = text_or_bytes if isinstance(text_or_bytes, bytes) else str(text_or_bytes or "").encode("utf-8")
    return hashlib.sha256(b).hexdigest()


def make_criterion(status, value=None, evidence=None, note=None):
    if status not in STATUSES:
        raise FactPassportError(f"статус критерия должен быть одним из {STATUSES}: {status!r}")
    out = {"status": status}
    if value is not None and status != "missing":
        out["value"] = value
    if evidence:
        # evidence — ссылка на конкретный фрагмент/селектор/пункт документа, где это видно
        out["evidence"] = str(evidence)[:500]
    if note:
        out["note"] = str(note)[:500]
    elif status == "missing":
        out["note"] = "не подтверждено в прочитанном источнике"
    return out


def make_passport(source_url, criteria, collector="aurum-navi", method_version="1",
                  snapshot_sha256=None, fetched_at=None, extra_facts=None):
    """Собирает словарь паспорта факта по проверяемой схеме."""
    if not isinstance(source_url, str) or not source_url.startswith(("https://", "http://")):
        raise FactPassportError("source_url должен быть http(s) адресом источника")
    if not isinstance(criteria, dict) or not criteria:
        raise FactPassportError("criteria должен быть непустым словарём критериев")
    checked = {}
    summary = {"verified": 0, "assumed": 0, "missing": 0}
    for k, v in criteria.items():
        if not isinstance(v, dict) or v.get("status") not in STATUSES:
            raise FactPassportError(f"некорректный статус критерия {k!r}: {v!r}")
        if v["status"] == "verified" and "value" not in v:
            raise FactPassportError(f"критерий {k!r} помечен verified, но значение value отсутствует")
        checked[str(k)] = dict(v)
        summary[v["status"]] += 1

    ts = fetched_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    passport = {
        "schema": SCHEMA_VERSION,
        "source": {
            "url": source_url,
            "collector": collector,
            "fetched_at": ts,
            "method_version": str(method_version),
        },
        "criteria": checked,
        "summary": summary,
    }
    if snapshot_sha256:
        if len(snapshot_sha256) != 64 or not all(c in "0123456789abcdef" for c in snapshot_sha256.lower()):
            raise FactPassportError("snapshot_sha256 должен быть 64 символами hex")
        passport["source"]["snapshot_sha256"] = snapshot_sha256.lower()
    if extra_facts:
        if not isinstance(extra_facts, dict):
            raise FactPassportError("extra_facts должен быть объектом")
        passport["facts"] = dict(extra_facts)
    return passport


def passport_bytes(passport):
    """Канонические байты паспорта (для хэширования и подписи через rules_format.sign_payload)."""
    return (json.dumps(passport, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def passport_digest(passport):
    return snapshot_hash(passport_bytes(passport))
