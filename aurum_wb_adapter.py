#!/usr/bin/env python3
"""Транспорт для канонического lk_step.py поверх моста клиента Aurum Navi (или WebbridgeA).

Предоставляет ровно интерфейс web-tools/wb.py, который ждёт lk_step.py:
    token() -> str
    call(name, args=None, _token=None, meta=None, timeout=40) -> dict
Формат ответа — как у демона WebbridgeA: {"success": True, "data": {...}} или {"error": "..."}.
Токен WebbridgeA читается только в памяти процесса из файла демона и нигде не печатается.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))


def _config_dir() -> str:
    c = os.environ.get("AURUM_CLIENT_HOME")
    if c:
        return os.path.abspath(os.path.expanduser(c))
    return os.path.abspath(os.path.expanduser("~/.aurum-navi-client"))


def _backend() -> str:
    b = os.environ.get("AURUM_LK_BACKEND", "").strip()
    if b:
        return b
    try:
        cfg = json.load(open(os.path.join(_config_dir(), "config.json"), encoding="utf-8"))
        b = str(cfg.get("lk_backend") or "").strip()
    except Exception:
        b = ""
    return b or "companion"


def token():
    if _backend() == "webbridgea":
        tf = os.environ.get("WEBBRIDGE_TOKEN_FILE", os.path.expanduser("~/WebbridgeA/daemon/token.txt"))
        with open(tf, encoding="utf-8") as f:
            return f.read().strip()
    return "aurum-companion-bridge"


def call(name, args=None, _token=None, meta=None, timeout=40):
    if _backend() == "webbridgea":
        url = os.environ.get("WEBBRIDGE_URL", "http://127.0.0.1:10086/command")
        body = json.dumps({"name": name, "args": args or {}, "meta": meta or {}}, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(url, data=body, method="POST", headers={
            "Content-Type": "application/json", "X-Webbridge-Token": _token or token(),
        })
        try:
            with urllib.request.urlopen(req, timeout=float(timeout)) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            try:
                d = json.loads(e.read().decode("utf-8"))
                if isinstance(d, dict) and d.get("error"):
                    return d
            except Exception:
                pass
            return {"error": f"WebbridgeA HTTP {e.code}"}
        except Exception as e:
            return {"error": f"WebbridgeA недоступен: {type(e).__name__}"}

    from companion_bridge import browser_cmd_via_bridge
    return browser_cmd_via_bridge(str(name), args=args or {}, config_dir=_config_dir(),
                                  timeout_s=float(timeout), meta=meta)
