#!/usr/bin/env python3
"""Aurum Navi — минимальный клиент пользователя и ИИ-агента (Python 3.10+, только стандартная библиотека + cryptography для Ed25519).

Работает без web-tools владельца и ничего в нём не меняет. Приватный ключ устройства хранится локально
с правами 0600 (каталог 0700); наружу уходят только подписанные запросы и обезличенные измерения
(домен, HTTP-код, задержка, объём, класс исхода — без путей URL, поисковых фраз и IP в таблицах рейтинга).

Примеры:
  python3 install.py --code <КОД_АКТИВАЦИИ>        # установка и привязка устройства одним шагом
  python3 aurum_client.py status
  python3 aurum_client.py verdicts --domains example.com,example.org
  python3 aurum_client.py fetch --url https://example.com/ --expect title=Example
  python3 aurum_client.py observe-batch --file sites.txt --interval 2.0
  python3 aurum_client.py passport --out my-passport.json
  python3 aurum_client.py mcp                       # MCP-сервер (stdio) для любого ИИ-агента
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import Request, urlopen

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
# Режим запуска разработчика прямо из исходников репозитория (рядом лежит ../core/src):
# в установленном пакете все модули уже лежат в одной плоской папке.
_SRC_CORE = os.path.abspath(os.path.join(HERE, "..", "core", "src"))
if os.path.isdir(_SRC_CORE) and _SRC_CORE not in sys.path:
    sys.path.insert(1 if sys.path[0] == HERE else 0, _SRC_CORE)

import aurum_sig  # noqa: E402
import reader  # noqa: E402
from client_defaults import CLIENT_VERSION, DEFAULT_SERVER_PUBKEY, DEFAULT_SERVER_URL  # noqa: E402
from oracle_client import OracleClient, PrivateFileKeyStore, default_device_keystore  # noqa: E402

DEFAULT_CONFIG_DIR = os.path.join(str(Path.home()), ".aurum-navi-client")


def config_dir_from(args=None) -> str:
    explicit = getattr(args, "config_dir", None) or os.environ.get("AURUM_CLIENT_HOME")
    if explicit:
        d = explicit
    else:
        local_cfg = os.path.join(HERE, "config.json")
        home_cfg = os.path.join(DEFAULT_CONFIG_DIR, "config.json")
        # Если клиент запущен из папки установки с её config.json, а домашнего конфига ещё нет — берём папку установки.
        d = HERE if (os.path.isfile(local_cfg) and not os.path.isfile(home_cfg)) else DEFAULT_CONFIG_DIR
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    return os.path.abspath(d)


def load_config(cdir: str) -> dict:
    p = os.path.join(cdir, "config.json")
    cfg = {"server_url": DEFAULT_SERVER_URL, "server_pubkey": DEFAULT_SERVER_PUBKEY}
    if os.path.isfile(p):
        with open(p, encoding="utf-8") as f:
            loaded = json.load(f)
        cfg.update(loaded)
        os.chmod(p, 0o600)
    if not str(cfg.get("server_pubkey") or "").startswith("mldsa65:"):
        cfg["server_pubkey"] = DEFAULT_SERVER_PUBKEY
    return cfg


def save_config(cdir: str, cfg: dict) -> None:
    p = os.path.join(cdir, "config.json")
    tmp = p + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
        f.flush(); os.fsync(f.fileno())
    os.replace(tmp, p)
    os.chmod(p, 0o600)


def make_client(cdir: str, cfg: dict | None = None, timeout_s: float = 20.0) -> OracleClient:
    cfg = cfg or load_config(cdir)
    if not cfg.get("server_pubkey"):
        raise RuntimeError("В конфигурации нет публичного ключа сервера (укажите --server-pubkey-file при install.py)")
    ks = default_device_keystore(cdir)
    return OracleClient(cfg["server_url"], cfg["server_pubkey"], ks, client_key=cfg.get("client_key"),
                        timeout_s=timeout_s)


def enroll_device(cfg: dict, cdir: str, code: str, timeout_s: float = 20.0) -> dict:
    # Приватный ключ генерируется и остаётся на этом компьютере в файле 0600; на сервер идёт только открытый ключ.
    ks = default_device_keystore(cdir)
    client = OracleClient(cfg["server_url"], cfg["server_pubkey"], ks)
    raw = json.dumps({"code": code, "device_pubkey": client.public_key_text}).encode("utf-8")
    req = Request(cfg["server_url"].rstrip("/") + "/v1/device/enroll", data=raw,
                  headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urlopen(req, timeout=timeout_s) as r:
            resp = json.loads(r.read().decode("utf-8"))
    except Exception as e:
        import urllib.error
        if isinstance(e, urllib.error.HTTPError):
            body = e.read().decode("utf-8", errors="replace")[:300]
            raise RuntimeError(f"Сервер отклонил код активации (HTTP {e.code}): {body}") from e
        raise
    if not resp.get("ok") or resp.get("device_id") != client.device_id:
        raise RuntimeError("Сервер подтвердил неверный идентификатор устройства")
    cfg["client_hash"] = resp["client_hash"]
    cfg["device_id"] = resp["device_id"]
    save_config(cdir, cfg)
    return resp


def save_private_json(path: str, obj) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
        f.flush(); os.fsync(f.fileno())
    os.chmod(path, 0o600)


def run_observations(client: OracleClient, urls: list[str], interval_s: float = 2.0,
                     timeout_s: float = 15.0, report: bool = True, http_get=None,
                     sleep_fn=time.sleep) -> dict:
    """Последовательный щадящий прогон списка адресов: читает по одному разу и передаёт измерения серверу."""
    results = []
    obs_buffer = []
    reported = 0
    interval_s = max(1.0, float(interval_s))

    def flush_obs():
        nonlocal reported
        for i in range(0, len(obs_buffer), 30):
            chunk = obs_buffer[i:i + 30]
            code, resp = client.post_signed("/v1/observation", {"observations": chunk})
            if code == 200 and resp.get("ok"):
                reported += int(resp.get("accepted", 0))
            else:
                raise RuntimeError(f"Сервер не принял наблюдения (HTTP {code}): {resp}")

    for idx, u in enumerate(urls):
        r = reader.fetch_measured(u, timeout_s=timeout_s, http_get=http_get)
        obs_buffer.append(r["observation"])
        results.append({
            "url": u, "ok": r["ok"], "http_status": r["facts"]["http_status"],
            "latency_ms": r["facts"]["latency_ms"], "bytes": r["facts"]["bytes"],
            "has_schema_org": r["facts"]["has_schema_org"],
            "error": (r["error"] or {}).get("code") if r["error"] else None,
        })
        if len(obs_buffer) >= 30 and report:
            flush_obs()
            obs_buffer.clear()
        if idx + 1 < len(urls):
            sleep_fn(interval_s)
    if obs_buffer and report:
        flush_obs()

    ok_n = sum(1 for x in results if x["ok"])
    return {"total": len(results), "ok": ok_n, "reported_observations": reported, "results": results}


def read_urls_file(path: str, limit: int = 30) -> list[str]:
    out = []
    for line in open(path, encoding="utf-8").read().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if not line.startswith(("http://", "https://")):
            line = "https://" + line
        if line not in out:
            out.append(line)
        if len(out) >= limit:
            break
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=f"Aurum Navi client {CLIENT_VERSION}")
    ap.add_argument("--config-dir", default="")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status")
    pr = sub.add_parser("register"); pr.add_argument("--code", required=True)
    pv = sub.add_parser("verdicts"); pv.add_argument("--domains", required=True, help="Домены через запятую (1–30)")
    pv.add_argument("--purpose", choices=("fetch", "search"), default="fetch")
    pf = sub.add_parser("fetch"); pf.add_argument("--url", required=True); pf.add_argument("--expect", action="append", default=[])
    pf.add_argument("--report", action="store_true", help="Добровольно отправить технический замер на сервер (по умолчанию выключено)")
    pf.add_argument("--max-chars", type=int, default=12000); pf.add_argument("--no-report", action="store_true")
    pb = sub.add_parser("observe-batch"); pb.add_argument("--file", required=True); pb.add_argument("--interval", type=float, default=2.0)
    pb.add_argument("--no-report", action="store_true")
    pp = sub.add_parser("passport"); pp.add_argument("--out", default="")
    pt = sub.add_parser("token"); pt.add_argument("--aud", required=True); pt.add_argument("--out", default="")
    sub.add_parser("mcp")
    args = ap.parse_args(argv)

    cdir = config_dir_from(args)
    cfg = load_config(cdir)

    if args.cmd == "status":
        out = {"version": CLIENT_VERSION, "config_dir": cdir, "server_url": cfg["server_url"],
               "has_server_pubkey": bool(cfg.get("server_pubkey")), "device_id": cfg.get("device_id")}
        try:
            with urlopen(cfg["server_url"].rstrip("/") + "/health", timeout=10) as r:
                out["server_health"] = json.loads(r.read().decode("utf-8"))
        except Exception as e:
            out["server_health"] = {"ok": False, "error": type(e).__name__}
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "register":
        res = enroll_device(cfg, cdir, args.code)
        print(json.dumps({"ok": True, "device_id": res["device_id"], "client_hash": res["client_hash"]}, ensure_ascii=False, indent=2))
        return 0

    client = make_client(cdir, cfg)

    if args.cmd == "verdicts":
        doms = [d.strip() for d in args.domains.split(",") if d.strip()]
        res = client.verdicts(doms, args.purpose)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res.get("ok") else 1

    if args.cmd == "fetch":
        host = (urlparse(args.url).hostname or "")
        vr_channel = None
        vr_block_curl = False
        # Вердикт с локальным кэшем ttl_s внутри OracleClient; при недоступном сервере идём локально.
        try:
            vr = client.verdicts([host], "fetch") if host else {"ok": False}
        except Exception:
            vr = {"ok": False}
        if vr.get("ok"):
            for v in vr.get("verdicts", []):
                if v.get("trust") == "skip" and "regulator_block" in (v.get("reason_codes") or []):
                    print(json.dumps({"ok": False, "error": {"code": "regulator_block", "message": "Домен в стоп-листе регулятора — чтение пропущено"}}, ensure_ascii=False, indent=2))
                    return 1
                if v.get("domain") == host:
                    acc = v.get("access") or {}
                    vr_channel = acc.get("channel")
                    vr_block_curl = bool(acc.get("block_curl")) or bool(v.get("block_curl"))
        expect = {}
        for pair in args.expect:
            if "=" in pair:
                k, v = pair.split("=", 1)
                expect[k.strip()] = v.strip()

        def _try_browser():
            # При живом мосте в этой папке сначала — постоянная сессия на каноническом lk_step.py.
            try:
                import companion_bridge, lk_runner
                if os.path.exists(companion_bridge.resolve_socket_path(cdir)):
                    pre_s = lk_runner.fetch_via_session(args.url, config_dir=cdir, session="aurum-cli", wait_s=4)
                    if isinstance(pre_s, dict) and pre_s.get("html"):
                        return reader.fetch_measured(args.url, expect=expect, channel="session_owner", preloaded=pre_s)
            except Exception:
                pass
            try:
                import companion_bridge
                pre = companion_bridge.fetch_via_browser(args.url, config_dir=cdir)
                if isinstance(pre, dict) and (pre.get("html") or pre.get("status")):
                    return reader.fetch_measured(args.url, expect=expect, channel="session_owner", preloaded=pre)
            except Exception:
                pass
            return None

        # Маршрут сервера применяется ДО попытки: не тратим пустую простую попытку, если сервер сказал browser.
        r = None
        if vr_channel == "session_owner" or vr_block_curl:
            r = _try_browser()
        if r is None or not r.get("ok"):
            r_local = reader.fetch_measured(args.url, expect=expect)
            if r is None or not r.get("ok"):
                r = r_local if (r_local.get("ok") or not r.get("ok")) else r
        if not r.get("ok") and not (vr_channel == "session_owner" or vr_block_curl):
            r_br = _try_browser()
            if r_br is not None and (r_br.get("ok") or not r.get("ok")):
                r = r_br

        # По умолчанию статистика посещений НЕ отправляется. Только явная добровольная галочка --report.
        reported = None
        if getattr(args, "report", False):
            obs = [r["observation"]] if isinstance(r.get("observation"), dict) else []
            if obs:
                try:
                    code, resp = client.post_signed("/v1/observation", {"observations": obs})
                    reported = resp if code == 200 else {"report_error_http": code}
                except Exception as e:
                    reported = {"report_error": type(e).__name__}
        r_out = {k: v for k, v in r.items() if k != "observation"}
        r_out["suggested_channel"] = vr_channel
        if reported is not None:
            r_out["observation_report"] = reported
        r_out["content"] = (r_out.get("content") or "")[:max(200, args.max_chars)]
        print(json.dumps(r_out, ensure_ascii=False, indent=2))
        return 0 if r.get("ok") else 1

    if args.cmd == "observe-batch":
        urls = read_urls_file(args.file, limit=30)
        res = run_observations(client, urls, interval_s=args.interval, report=not args.no_report)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "passport":
        env = client.master_passport_envelope()
        if args.out:
            save_private_json(args.out, env)
        p = env["payload"]
        print(json.dumps({"ok": True, "saved_to": args.out or None, "schema": p["schema"], "sub": p["sub"],
                          "kid": p["kid"], "pts": p["pts"], "tier": p["tier"], "archetype": p["archetype"],
                          "status": p["status"], "hardware_backed": p["hardware_backed"]}, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "token":
        res = client.presentation_token(args.aud)
        if not res.get("ok"):
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 1
        if args.out:
            save_private_json(args.out, res["token"])
        print(json.dumps({"ok": True, "saved_to": args.out or None, "aud": res["claims"]["aud"],
                          "exp": res["claims"]["exp"], "jti": res["claims"]["jti"]}, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "mcp":
        from mcp_server import AurumMCPTools, MCPServerStdio
        bfn = None
        sfn = None
        try:
            import companion_bridge
            def bfn(url):
                try:
                    import lk_runner
                    if os.path.exists(companion_bridge.resolve_socket_path(cdir)):
                        pre_s = lk_runner.fetch_via_session(url, config_dir=cdir, session="aurum-mcp", wait_s=4)
                        if isinstance(pre_s, dict) and pre_s.get("html"):
                            return pre_s
                except Exception:
                    pass
                return companion_bridge.fetch_via_browser(url, config_dir=cdir)
            sfn = lambda q, max_chars: companion_bridge.search_via_browser(q, config_dir=cdir, max_results=20)
        except Exception:
            bfn = None
            sfn = None
        tools = AurumMCPTools(oracle_client=client, build_response_fn=reader.build_response,
                              sign_priv=client._priv, browser_fetch_fn=bfn, browser_search_fn=sfn,
                              report_observations=False)
        MCPServerStdio(tools).serve_lines(sys.stdin, sys.stdout)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
