#!/usr/bin/env python3
"""Клиентский модуль Aurum Navi для серверного оракула и протокола Passport v2.

- Подписывает запросы приватным ключом устройства ML-DSA-65 (namespace "aurum-client-request").
- Хранит приватный ключ устройства в macOS Keychain через интерактивный `/usr/bin/security -i`
  (значение передаётся только в stdin — в списке аргументов процесса секрета нет никогда).
- Для тестов и Linux предусмотрено хранилище в приватном файле `0600` (каталог `0700`).
- Проверяет подпись каждого ответа оракула известным публичным ключом сервера (доверие к серверу
  закреплено за отпечатком ключа, а не просто принимается из первого ответа).
- Содержит PartnerVerifier — модель проверки принимающей площадкой (локальная проверка подписи
  и aud, кэш CRL с TTL 60 с, опциональный push-бан от webhook).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

import aurum_sig

KEYCHAIN_SERVICE = "aurum-navi/device-key"
DEVICE_ID_ACCOUNT = "device-key-mldsa65-pem"


def _login_keychain_path() -> str:
    """Путь к настоящей login-связке текущего UID через базу учётных записей (не через $HOME).

    Нужно, чтобы изолированные профили с подменённой переменной HOME (например Клиент №2
    в своём домашнем каталоге на том же Mac) не заставляли security искать пустую связку
    во временном каталоге и не зависали на запросе пароля к ней.
    """
    import pwd
    try:
        home = pwd.getpwuid(os.getuid()).pw_dir
    except Exception:
        home = os.path.expanduser("~")
    return os.path.join(home, "Library", "Keychains", "login.keychain-db")


class KeychainStore:
    """Запись и чтение строкового приватного ключа в Keychain через security -i (stdin)."""

    def __init__(self, service: str = KEYCHAIN_SERVICE, account: str = DEVICE_ID_ACCOUNT, runner=None, keychain_path: str | None = None):
        self.service = service
        self.account = account
        self.runner = runner or subprocess.run
        self.keychain_path = keychain_path or _login_keychain_path()

    @staticmethod
    def _validate_component(s: str) -> None:
        # Строки сервиса/аккаунта входят в команду security -i — исключаем кавычки и переносы строк.
        if not s or any(c in s for c in ('"', "\n", "\r", "\x00")):
            raise ValueError("недопустимые символы в имени записи Keychain")

    def set(self, secret_value: str) -> None:
        self._validate_component(self.service)
        self._validate_component(self.account)
        # Приватный ключ ML-DSA PEM содержит переносы строк — кодируем в base64 перед записью в Keychain.
        b64_val = base64.b64encode(secret_value.encode("utf-8")).decode("ascii")
        self._validate_component(self.keychain_path)
        cmd = f'add-generic-password -U -s "{self.service}" -a "{self.account}" -w "{b64_val}" "{self.keychain_path}"\n'
        proc = self.runner(["/usr/bin/security", "-i"], input=cmd.encode("utf-8"),
                           capture_output=True, timeout=20)
        if proc.returncode != 0:
            raise RuntimeError(f"Keychain не приняла запись ключа (rc={proc.returncode})")
        # Обратное чтение для подтверждения записи (паттерн aurum-twin).
        got = self.get()
        if got != secret_value:
            raise RuntimeError("Ключ после записи в Keychain не совпал при чтении")

    def get(self) -> str | None:
        proc = self.runner(
            ["/usr/bin/security", "find-generic-password", "-s", self.service, "-a", self.account, "-w", self.keychain_path],
            capture_output=True, timeout=15,
        )
        if proc.returncode != 0:
            return None
        raw = proc.stdout.strip() if isinstance(proc.stdout, bytes) else proc.stdout.strip().encode()
        try:
            return base64.b64decode(raw, validate=True).decode("utf-8")
        except Exception:
            # Обратная совместимость, если значение записано не в base64.
            return raw.decode("utf-8")


class PrivateFileKeyStore:
    """Файловое хранилище приватного ключа с правами 0600 (каталог 0700) для тестов и Linux."""

    def __init__(self, key_path: str):
        self.key_path = os.path.abspath(key_path)
        os.makedirs(os.path.dirname(self.key_path), mode=0o700, exist_ok=True)
        os.chmod(os.path.dirname(self.key_path), 0o700)

    def set(self, secret_value: str) -> None:
        tmp = self.key_path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(secret_value)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.key_path)
        os.chmod(self.key_path, 0o600)

    def get(self) -> str | None:
        if not os.path.exists(self.key_path):
            return None
        with open(self.key_path, "r", encoding="utf-8") as f:
            return f.read()


def device_keychain_account(cdir: str) -> str:
    """Отдельная запись Связки ключей на каждую папку конфигурации клиента.

    Папка Клиента №1 (~/.aurum-navi-client) и изолированная папка Клиента №2 не делят
    один слот в общей Связке ключей пользователя macOS — ключи не перезаписывают друг друга.
    """
    h = hashlib.sha256(os.path.abspath(cdir).encode("utf-8")).hexdigest()[:16]
    return "device-mldsa65-" + h


def default_device_keystore(cdir: str, backend: str | None = None, keystore_instance=None, trash_fn=None):
    """Единая фабрика хранения ключа устройства для CLI, установщика и MCP.

    macOS (режим auto): приватный ключ живёт в Связке ключей macOS через KeychainStore.
    Старый файл <cdir>/device_mldsa65.pem переносится в Связку с проверкой отпечатка ключа
    после обратного чтения; только после успешной сверки файл убирается в Корзину
    (/usr/bin/trash — восстановимо, без безвозвратного удаления). Если Связка недоступна —
    ошибка явно поднимается, а не молчаливая запись нового ключа в файл.

    Linux / Windows и явный backend="file": файловое хранилище 0600 в папке 0700
    (переход на DPAPI/Secret Service — отдельная задача в ЗАДАЧИ.md).
    """
    chosen = (backend or os.environ.get("AURUM_KEYSTORE_BACKEND", "auto")).strip().lower()
    if chosen == "auto":
        chosen = "keychain" if sys.platform == "darwin" else "file"

    if chosen == "keychain":
        ks = keystore_instance or KeychainStore(
            service=KEYCHAIN_SERVICE, account=device_keychain_account(cdir),
        )
        legacy = os.path.join(cdir, "device_mldsa65.pem")
        if not ks.get() and os.path.isfile(legacy):
            import aurum_sig
            with open(legacy, encoding="utf-8") as f:
                pem = f.read()
            priv_before = aurum_sig.load_private_key_pem(pem.encode("utf-8"))
            fp_before = aurum_sig.public_key_fingerprint_sha256(priv_before.public_key())
            ks.set(pem)
            got = ks.get()
            if not got:
                raise RuntimeError("Связка ключей не вернула ключ после записи — миграция остановлена, файл сохранён")
            fp_after = aurum_sig.public_key_fingerprint_sha256(
                aurum_sig.load_private_key_pem(got.encode("utf-8")).public_key()
            )
            if fp_before != fp_after:
                raise RuntimeError("Ключ в Связке ключей не совпал с файлом — миграция отменена, файл сохранён")
            if trash_fn is not None:
                trash_fn(legacy)
            else:
                try:
                    subprocess.run(["/usr/bin/trash", legacy], check=True, capture_output=True, timeout=15)
                except Exception:
                    os.replace(legacy, legacy + ".migrated-bak")
        return ks

    if chosen == "file":
        return PrivateFileKeyStore(os.path.join(cdir, "device_mldsa65.pem"))
    raise ValueError("неизвестный backend хранения ключа: " + str(chosen))


class OracleClient:
    def __init__(self, server_url: str, server_pubkey: str, keystore, client_key: str | None = None,
                 timeout_s: float = 15.0, clock=time.time, http_opener=None):
        self.server_url = server_url.rstrip("/")
        self.server_pubkey = server_pubkey
        self.keystore = keystore
        self.client_key = client_key
        self.timeout_s = timeout_s
        self.clock = clock
        self.http_opener = http_opener or urllib.request.urlopen
        self._priv, self._pub_text, self.device_id = self._ensure_device_key()
        self._vcache_lock = threading.Lock()
        self._vcache: dict = {}

    def _ensure_device_key(self):
        existing = self.keystore.get()
        if existing:
            priv = aurum_sig.load_private_key_pem(existing.encode("utf-8"))
            pub_text = aurum_sig.public_key_text(priv.public_key())
            return priv, pub_text, aurum_sig.public_key_fingerprint_sha256(pub_text)
        priv = aurum_sig.generate_private_key()
        pub_text = aurum_sig.public_key_text(priv.public_key())
        pem = aurum_sig.private_key_pem(priv).decode("ascii")
        self.keystore.set(pem)
        return priv, pub_text, aurum_sig.public_key_fingerprint_sha256(pub_text)

    @property
    def public_key_text(self) -> str:
        return self._pub_text

    def device_pubkey_pem_pair(self):
        return self._priv, self._pub_text

    def _http(self, method: str, path: str, payload: dict | None = None, extra_headers: dict | None = None) -> tuple[int, dict]:
        import hashlib
        import secrets as _s
        from urllib.parse import urlparse

        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8") if payload is not None else b""
        clean_path = urlparse(path).path
        ts = int(self.clock())
        nonce = _s.token_hex(16)
        body_sha = hashlib.sha256(body).hexdigest()
        msg = f"{method.upper()}\n{clean_path}\n{ts}\n{nonce}\n{body_sha}".encode("utf-8")
        sig = aurum_sig.sign_detached(self._priv, msg, "aurum-client-request")
        headers = {
            "X-Aurum-Device": self.device_id,
            "X-Aurum-Timestamp": str(ts),
            "X-Aurum-Nonce": nonce,
            "X-Aurum-Signature": base64.b64encode(sig).decode("ascii"),
        }
        if body:
            headers["Content-Type"] = "application/json"
        if extra_headers:
            headers.update(extra_headers)
        if self.client_key:
            headers["Authorization"] = "Bearer " + self.client_key

        req = urllib.request.Request(self.server_url + path, data=(body if method == "POST" else None),
                                     headers=headers, method=method)
        try:
            with self.http_opener(req, timeout=self.timeout_s) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read().decode("utf-8"))
            finally:
                e.close()
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as e:
            # Сервер недоступен (сеть, таймаут, закрытый порт): возвращаем структурированный отказ,
            # а не исключение — локальное чтение сайтов на клиенте должно продолжаться.
            return 503, {"ok": False, "code": "oracle_unreachable", "detail": type(e).__name__}

    def _unwrap_signed(self, resp: dict, expected_ns: str) -> dict:
        if not isinstance(resp, dict) or "payload" not in resp or "signature_b64" not in resp:
            raise ValueError("ответ сервера не является подписанным конвертом")
        if resp.get("namespace") != expected_ns:
            raise ValueError(f"неожиданное пространство имён подписи: {resp.get('namespace')!r}")
        if resp.get("alg") != aurum_sig.ALG:
            raise ValueError(f"неподдерживаемый алгоритм подписи ответа: {resp.get('alg')!r}")
        if not aurum_sig.verify_json_b64(self.server_pubkey, resp["payload"], resp["signature_b64"], expected_ns):
            raise ValueError("подпись ответа сервера оракула не прошла проверку")
        return resp["payload"]

    def post_signed(self, path: str, payload: dict) -> tuple[int, dict]:
        return self._http("POST", path, payload)

    def master_passport_envelope(self) -> dict:
        code, resp = self._http("GET", "/v1/passport")
        if code != 200:
            raise RuntimeError(f"Оракул не выдал Master Passport (HTTP {code}): {resp.get('code', resp)}")
        self._unwrap_signed(resp, "aurum-passport")
        return resp

    def verdicts(self, domains: list[str], purpose: str = "fetch") -> dict:
        """Запрос вердиктов с локальным кэшем на время ttl_s из ответа сервера.

        Повторный вопрос про тот же домен и purpose внутри TTL не ходит на сервер,
        но новые домены уходят только свежим пакетом (поэтому учёт живого паспорта на сервере продолжается).
        """
        req_domains = []
        for d in domains:
            s = str(d)
            if s not in req_domains:
                req_domains.append(s)
        now = float(self.clock())
        cached_map: dict = {}
        with self._vcache_lock:
            for d in req_domains:
                hit = self._vcache.get((d, purpose))
                if hit and hit["expires_at"] > now:
                    cached_map[d] = hit["item"]
            to_fetch = [d for d in req_domains if d not in cached_map]
        base_payload = None
        if to_fetch:
            code, resp = self._http("POST", "/v1/verdict", {"domains": to_fetch, "purpose": purpose})
            if code != 200:
                return {"ok": False, "http": code, "error": resp}
            fresh_payload = self._unwrap_signed(resp, "aurum-verdict")
            ttl = int(fresh_payload.get("ttl_s") or 300)
            with self._vcache_lock:
                for item in fresh_payload.get("verdicts") or []:
                    dm = str(item.get("domain") or "")
                    if dm:
                        self._vcache[(dm, purpose)] = {"item": item, "expires_at": self.clock() + ttl}
                        cached_map[dm] = item
            base_payload = fresh_payload
        ordered = [cached_map[d] for d in req_domains if d in cached_map]
        out = dict(base_payload) if base_payload is not None else {
            "rule_ver": 0, "ttl_s": 300, "purpose": purpose, "ok": True,
        }
        out["ok"] = True
        out["purpose"] = purpose
        out["verdicts"] = ordered
        return out

    def master_passport(self) -> dict:
        code, resp = self._http("GET", "/v1/passport")
        if code != 200:
            return {"ok": False, "http": code, "error": resp}
        return {"ok": True, **self._unwrap_signed(resp, "aurum-passport")}

    def presentation_token(self, aud: str, partner_id: str | None = None) -> dict:
        body = {"aud": aud}
        if partner_id:
            body["partner_id"] = partner_id
        code, resp = self._http("POST", "/v1/passport/token", body)
        if code != 200:
            return {"ok": False, "http": code, "error": resp}
        env = self._unwrap_signed(resp, "aurum-pt")
        # Возвращаем конверт предъявления, а не распакованное payload, чтобы площадка проверяла подпись сама.
        return {"ok": True, "token": resp, "claims": env}


class PartnerVerifier:
    """Модель проверяющей стороны (B2B-площадки) по спецификации v2 раздел 4."""

    def __init__(self, server_pubkey: str, audience_domain: str,
                 crl_fetcher=None, crl_cache_ttl_s: int = 60, clock=time.time):
        self.server_pubkey = server_pubkey
        self.audience = audience_domain
        self.crl_fetcher = crl_fetcher  # функция () -> подписанный CRL-конверт или None
        self.crl_cache_ttl_s = int(crl_cache_ttl_s)
        self.clock = clock
        self._crl_cache: dict | None = None
        self._crl_fetched_at = 0.0
        self.pushed_revoked_devices: set[str] = set()
        self.pushed_revoked_jtis: set[str] = set()

    def on_webhook(self, payload: dict) -> None:
        """Push-обработчик тревожного вебхука от сервера оракула (мгновенный локальный бан)."""
        ev = payload.get("event")
        if ev == "passport.revoked":
            dk = payload.get("device_key_sha256")
            if dk:
                self.pushed_revoked_devices.add(str(dk))
            jti = payload.get("jti")
            if jti:
                self.pushed_revoked_jtis.add(str(jti))

    def _refresh_crl_if_needed(self, force: bool = False) -> None:
        now = self.clock()
        if self.crl_fetcher is None:
            return
        if not force and self._crl_cache is not None and (now - self._crl_fetched_at) < self.crl_cache_ttl_s:
            return
        env = self.crl_fetcher()
        if not isinstance(env, dict) or env.get("namespace") != "aurum-crl" or env.get("alg") != aurum_sig.ALG:
            return
        if not aurum_sig.verify_json_b64(self.server_pubkey, env["payload"], env["signature_b64"], "aurum-crl"):
            return
        self._crl_cache = env["payload"]
        self._crl_fetched_at = now

    def verify(self, token_envelope: dict, expected_aud: str | None = None) -> dict:
        now = self.clock()
        expected_aud = expected_aud or self.audience
        # 1. Локальная проверка подписи без сети (как требует схема локальной проверки ML-DSA-65).
        if not isinstance(token_envelope, dict) or token_envelope.get("namespace") != "aurum-pt" or token_envelope.get("alg") != aurum_sig.ALG:
            return {"valid": False, "reason_codes": ["bad_token_envelope"]}
        p = token_envelope.get("payload") or {}
        if not aurum_sig.verify_json_b64(self.server_pubkey, p, token_envelope.get("signature_b64", ""), "aurum-pt"):
            return {"valid": False, "reason_codes": ["bad_signature"]}
        if p.get("aud") != expected_aud:
            return {"valid": False, "reason_codes": ["aud_mismatch"]}
        if int(p.get("exp", 0)) <= int(now):
            return {"valid": False, "reason_codes": ["token_expired"]}
        dev_id = (p.get("cnf") or {}).get("device_key_sha256", "")
        jti = str(p.get("jti", ""))
        if dev_id in self.pushed_revoked_devices or jti in self.pushed_revoked_jtis:
            return {"valid": False, "reason_codes": ["revoked_by_push_webhook"]}

        # 2. Pull-режим: кэш CRL на 60 секунд (при наличии fetcher).
        self._refresh_crl_if_needed(force=(self._crl_cache is None))
        if self._crl_cache:
            if dev_id in self._crl_cache.get("revoked_device_key_sha256", []):
                return {"valid": False, "reason_codes": ["in_crl_revoked_device"]}
            if jti in self._crl_cache.get("revoked_jti", []):
                return {"valid": False, "reason_codes": ["in_crl_revoked_jti"]}
        return {"valid": True, "pts": p.get("pts"), "archetype": p.get("archetype"), "tier": p.get("tier")}
