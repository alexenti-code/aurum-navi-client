#!/usr/bin/env python3
"""Вызов канонического lk_step.py (из пакета клиента) для работы агента в сессии вкладки.

Один и тот же файл lk_step.py используется и в web-tools владельца, и в пакете клиента.
Здесь задаются только параметры окружения моста (какой транспорт вызывать и где хранить
номера вкладок сессий с правами 0600) и последовательный замок шагов.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import threading
import time

_LOCK = threading.RLock()
_MODULE = None
_MODULE_KEY = None


def _paths():
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "lk_step.py"), os.path.join(here, "aurum_wb_adapter.py")


def _load_lk(cdir: str, backend: str = ""):
    global _MODULE, _MODULE_KEY
    lk_path, adapter_path = _paths()
    key = (lk_path, adapter_path)
    os.environ["AURUM_LK_WB_MODULE"] = adapter_path
    os.environ["AURUM_CLIENT_HOME"] = os.path.abspath(cdir)
    if backend:
        os.environ["AURUM_LK_BACKEND"] = backend
    if _MODULE is None or _MODULE_KEY != key:
        spec = importlib.util.spec_from_file_location("aurum_client_canonical_lk_step", lk_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _MODULE = mod
        _MODULE_KEY = key
    return _MODULE


def run_step(cmd: str, args: list | None = None, opts: dict | None = None,
             config_dir: str | None = None, backend: str = "") -> tuple[int, str, str]:
    """Выполняет команду lk_step (open, fill, click, text, keys, links, find, close...) -> (rc, stdout, stderr)."""
    cdir = os.path.abspath(os.path.expanduser(config_dir or os.path.join(str(Path_home()), ".aurum-navi-client")))
    o = dict(opts or {})
    o.setdefault("session", "aurum-session")
    state_dir = os.path.join(cdir, "lk-tabs")
    with _LOCK:
        lk = _load_lk(cdir, backend=backend)
        lk.STATE_DIR = state_dir
        os.environ["AURUM_LK_STATE_DIR"] = state_dir
        lk.SESSION_OPTS = o
        lk.CURRENT_TAB_ID = lk._load_tab(o)
        out, err = io.StringIO(), io.StringIO()
        fn = lk.COMMANDS.get(cmd)
        if not fn:
            return 2, "", "неизвестная команда lk_step: " + str(cmd)
        rc = 0
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                r = fn(list(args or []), o)
                rc = int(r or 0) if isinstance(r, int) or r is None else 0
            except Exception as e:
                err.write("lk_step ошибка: " + type(e).__name__ + ": " + str(e)[:300] + "\n")
                rc = 1
        return rc, out.getvalue(), err.getvalue()


def Path_home() -> str:
    return os.path.expanduser("~")


def fetch_via_session(url: str, config_dir: str | None = None, session: str = "aurum-fetch",
                      wait_s: int = 5, backend: str = "") -> dict:
    """Открывает URL в постоянной вкладке сессии через lk_step и возвращает preloaded для reader.fetch_measured.

    Возвращает словарь с ok=False и transport_error при недоступности моста — вызывающий код
    решает, идти ли запасным способом. Сам ничего не печатает.
    """
    t0 = time.monotonic()
    rc, out, err = run_step("open", [url], {"session": session, "wait": int(wait_s)},
                           config_dir=config_dir, backend=backend)
    if rc != 0:
        return {"ok": False, "transport_error": ((err or out or "session open failed").strip()[:300])}
    code_js = ("JSON.stringify((function(){var n=(performance.getEntriesByType('navigation')||[])[0];"
               "return {html: (document.documentElement ? document.documentElement.outerHTML.slice(0, 360000) : ''),"
               " url: location.href, title: document.title || '', status: (n && n.responseStatus) ? n.responseStatus : 200};})())")
    cdir = config_dir
    # Значение через evaluate внутри канонического lk модуля (с сохранением сессии вкладки).
    with _LOCK:
        lk = _load_lk(cdir or os.path.join(Path_home(), ".aurum-navi-client"), backend=backend)
        lk.STATE_DIR = os.path.join(os.path.abspath(os.path.expanduser(cdir or os.path.join(Path_home(), ".aurum-navi-client"))), "lk-tabs")
        o = {"session": session}
        lk.SESSION_OPTS = o
        lk.CURRENT_TAB_ID = lk._load_tab(o)
        val, verr = lk.ev_value(code_js)
    if verr or not val:
        return {"ok": False, "transport_error": "evaluate failed: " + str(verr or "пустой ответ")}
    try:
        d = json.loads(val)
    except Exception:
        return {"ok": False, "transport_error": "нечитаемый JSON страницы"}
    html = str(d.get("html") or "")
    st = int(d.get("status") or 200)
    return {
        "ok": bool(html) and st < 400 or (bool(html) and st in (403, 401)),
        "status": st,
        "html": html,
        "text": "",
        "final_url": d.get("url") or url,
        "latency_ms": max(1, int((time.monotonic() - t0) * 1000)),
        "session_bridge": True,
    }
