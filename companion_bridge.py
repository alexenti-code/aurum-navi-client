#!/usr/bin/env python3
"""Локальный мост между клиентом Aurum Navi и расширением браузера пользователя.

Две стороны моста живут ТОЛЬКО внутри компьютера пользователя:
1. Браузер запускает этот файл в режиме native-host через механизм Native Messaging
   (браузер сам открывает нам входной и выходной поток, формат сообщения: 4 байта длины + JSON в UTF-8).
   Никаких открытых TCP-портов и токенов доступа в файлах.
2. Клиент Aurum Navi (CLI или MCP) связывается с мостом через локальный сокет Unix-домена
   (файл с правами 0600 в личном каталоге клиента 0700).

Расширение открывает фоновую вкладку с запрошенным URL, читает HTML, закрывает только свою вкладку
и возвращает результат мосту. Мост отдаёт его клиенту. В интернет мост сам не обращается.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import stat
import struct
import sys
import threading
import time
import uuid

NATIVE_HOST_NAME = "ru.aurumnavi.companion"
EXTENSION_ID = "onfbehpljfnpflafhmkbhlmjjmibjona"
MAX_NATIVE_MSG = 8 * 1024 * 1024  # 8 МБ максимум на одно сообщение от браузера


def default_config_dir():
    return os.path.abspath(os.path.expanduser("~/.aurum-navi-client"))


def resolve_socket_path(cdir: str) -> str:
    """Путь к локальному сокету; при слишком длинном пути — короткий в /tmp и файл-указатель 0600."""
    ptr = os.path.join(cdir, "bridge_socket_path.txt")
    if os.path.isfile(ptr):
        try:
            with open(ptr, encoding="utf-8") as f:
                s = f.read().strip()
            if s:
                return s
        except OSError:
            pass
    cand = os.path.join(cdir, "browser_bridge.sock")
    if len(cand.encode("utf-8")) <= 96:
        return cand
    short = "/tmp/aurum-bridge-" + hashlib.sha256(cdir.encode("utf-8")).hexdigest()[:12] + ".sock"
    try:
        fd = os.open(ptr, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(short + "\n")
        os.chmod(ptr, 0o600)
    except OSError:
        pass
    return short


def encode_native_frame(obj) -> bytes:
    payload = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(payload) > MAX_NATIVE_MSG:
        raise ValueError("native message too large")
    return struct.pack("<I", len(payload)) + payload


def read_exact(stream, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = stream.read(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def read_native_frame(stream):
    hdr = read_exact(stream, 4)
    if len(hdr) < 4:
        return None
    n = struct.unpack("<I", hdr)[0]
    if n == 0 or n > MAX_NATIVE_MSG:
        raise ValueError("invalid native frame length " + str(n))
    body = read_exact(stream, n)
    if len(body) != n:
        raise ValueError("truncated native frame")
    return json.loads(body.decode("utf-8"))


class NativeBridgeHost:
    def __init__(self, cdir: str, in_stream=None, out_stream=None, alive_window_s: float = 35.0):
        self.cdir = os.path.abspath(cdir)
        os.makedirs(self.cdir, mode=0o700, exist_ok=True)
        try:
            os.chmod(self.cdir, 0o700)
        except OSError:
            pass
        self.in_stream = in_stream if in_stream is not None else sys.stdin.buffer
        self.out_stream = out_stream if out_stream is not None else sys.stdout.buffer
        self.alive_window_s = alive_window_s
        self.write_lock = threading.Lock()
        self.cond = threading.Condition()
        self.pending = {}
        self.last_native_seen = 0.0
        self.stop_ev = threading.Event()
        self.sock_path = resolve_socket_path(self.cdir)
        self._srv = None

    def send_native(self, obj) -> bool:
        data = encode_native_frame(obj)
        with self.write_lock:
            try:
                self.out_stream.write(data)
                self.out_stream.flush()
                return True
            except (BrokenPipeError, ValueError, OSError):
                return False

    def handle_native_msg(self, msg: dict) -> None:
        if not isinstance(msg, dict):
            return
        with self.cond:
            self.last_native_seen = time.time()
        t = msg.get("type")
        if t in ("hello", "ping"):
            self.send_native({"type": "ping", "ts": time.time()})
        elif t in ("job_result", "search_result") and isinstance(msg.get("job_id"), str):
            with self.cond:
                entry = self.pending.get(msg["job_id"])
                if entry is not None:
                    entry["result"] = dict(msg)
                    entry["event"].set()

    def is_bridge_alive(self) -> bool:
        with self.cond:
            return (time.time() - self.last_native_seen) <= self.alive_window_s

    def fetch_via_extension(self, url: str, timeout_s: float = 25.0) -> dict:
        if not self.is_bridge_alive():
            return {"ok": False, "status": 0, "transport_error": "browser_bridge_offline", "html": "",
                    "note": "Расширение-мост в браузере не подключено. Откройте браузер с расширением Aurum Navi или пользуйтесь простым запросом."}
        job_id = uuid.uuid4().hex
        entry = {"event": threading.Event(), "result": None}
        with self.cond:
            self.pending[job_id] = entry
        try:
            if not self.send_native({"type": "open_url", "job_id": job_id, "url": url}):
                return {"ok": False, "status": 0, "transport_error": "browser_bridge_offline", "html": ""}
            if not entry["event"].wait(timeout_s):
                return {"ok": False, "status": 0, "transport_error": "timeout", "html": ""}
            r = entry["result"] or {}
            html = str(r.get("html") or "")
            return {
                "ok": bool(r.get("ok", True)) and int(r.get("status") or 0) > 0,
                "status": int(r.get("status") or 0),
                "final_url": r.get("final_url") or url,
                "html": html, "body": html, "text": r.get("text") or "",
                "latency_ms": max(1, int(r.get("latency_ms") or 1)),
                "headers": r.get("headers") or {},
                "transport_error": str(r.get("transport_error") or ""),
            }
        finally:
            with self.cond:
                self.pending.pop(job_id, None)

    def search_via_extension(self, query: str, max_results: int = 20, timeout_s: float = 30.0) -> dict:
        if not self.is_bridge_alive():
            return {"items": [], "transport_error": "browser_bridge_offline"}
        job_id = uuid.uuid4().hex
        entry = {"event": threading.Event(), "result": None}
        with self.cond:
            self.pending[job_id] = entry
        try:
            if not self.send_native({"type": "search_web", "job_id": job_id, "query": query, "max_results": max_results}):
                return {"items": [], "transport_error": "browser_bridge_offline"}
            if not entry["event"].wait(timeout_s):
                return {"items": [], "transport_error": "timeout"}
            r = entry["result"] or {}
            items = r.get("items") if isinstance(r.get("items"), list) else []
            return {"items": items[:max_results], "engine": r.get("engine") or ""}
        finally:
            with self.cond:
                self.pending.pop(job_id, None)

    def browser_cmd(self, name: str, args: dict | None = None, timeout_s: float = 40.0, meta: dict | None = None) -> dict:
        """Обобщённый шаг браузера (контракт WebbridgeA) через расширение, без закрытия вкладки сессии."""
        if not self.is_bridge_alive():
            return {"error": "browser_bridge_offline: расширение-мост Aurum Navi не подключено в браузере"}
        job_id = uuid.uuid4().hex
        entry = {"event": threading.Event(), "result": None}
        with self.cond:
            self.pending[job_id] = entry
        try:
            msg = {"type": "browser_cmd", "job_id": job_id, "cmd": str(name),
                   "args": args or {}, "timeout_s": float(timeout_s), "meta": meta or {}}
            if not self.send_native(msg):
                return {"error": "browser_bridge_offline: не удалось отправить команду расширению"}
            if not entry["event"].wait(float(timeout_s)):
                return {"error": f"browser bridge timeout ({int(float(timeout_s))} s): расширение не ответило вовремя"}
            r = entry["result"] or {}
            res = r.get("result")
            if isinstance(res, dict):
                return res
            return {"error": str(r.get("transport_error") or "ошибка ответа расширения")}
        finally:
            with self.cond:
                self.pending.pop(job_id, None)

    def _serve_local_client(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(45.0)
            f = conn.makefile("rb")
            try:
                line = f.readline(65536)
            finally:
                f.close()
            if not line:
                return
            try:
                req = json.loads(line.decode("utf-8"))
            except ValueError:
                req = {}
            kind = str(req.get("kind") or "fetch")
            if kind == "browser_cmd":
                ts = float(req.get("timeout_s") or 40.0)
                try:
                    conn.settimeout(max(45.0, ts + 15.0))
                except OSError:
                    pass
                out = self.browser_cmd(
                    str(req.get("cmd") or ""), req.get("args") if isinstance(req.get("args"), dict) else {},
                    timeout_s=ts, meta=req.get("meta") if isinstance(req.get("meta"), dict) else None,
                )
            elif kind == "search":
                q = str(req.get("query") or "")
                if not q.strip():
                    out = {"items": [], "transport_error": "empty_query"}
                else:
                    out = self.search_via_extension(q, max_results=int(req.get("max_results") or 20), timeout_s=float(req.get("timeout_s") or 30.0))
            else:
                url = str(req.get("url") or "")
                if not url.startswith(("http://", "https://")):
                    out = {"ok": False, "status": 0, "transport_error": "bad_url", "html": ""}
                else:
                    out = self.fetch_via_extension(url, timeout_s=float(req.get("timeout_s") or 25.0))
            payload = (json.dumps(out, ensure_ascii=False) + "\n").encode("utf-8")
            conn.sendall(payload)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _accept_loop(self) -> None:
        while not self.stop_ev.is_set():
            try:
                conn, _ = self._srv.accept()
            except (OSError, ValueError):
                break
            t = threading.Thread(target=self._serve_local_client, args=(conn,), daemon=True)
            t.start()

    def run(self) -> int:
        import fcntl
        lock_path = os.path.join(self.cdir, "bridge_host.lock")
        fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT, 0o600)
        os.fchmod(fd, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            return 0

        if os.path.lexists(self.sock_path):
            try:
                st = os.lstat(self.sock_path)
                if stat.S_ISSOCK(st.st_mode):
                    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    busy = True
                    try:
                        probe.settimeout(0.3)
                        probe.connect(self.sock_path)
                    except OSError:
                        busy = False
                    finally:
                        try:
                            probe.close()
                        except OSError:
                            pass
                    if busy:
                        os.close(fd)
                        return 0
                    os.unlink(self.sock_path)
            except OSError:
                pass

        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(self.sock_path)
        os.chmod(self.sock_path, 0o600)
        self._srv.listen(16)
        threading.Thread(target=self._accept_loop, daemon=True).start()

        try:
            while not self.stop_ev.is_set():
                msg = read_native_frame(self.in_stream)
                if msg is None:
                    break
                self.handle_native_msg(msg)
        except (ValueError, BrokenPipeError, OSError):
            pass
        finally:
            self.stop_ev.set()
            try:
                self._srv.close()
            except OSError:
                pass
            try:
                if os.path.lexists(self.sock_path):
                    st = os.lstat(self.sock_path)
                    if stat.S_ISSOCK(st.st_mode):
                        os.unlink(self.sock_path)
            except OSError:
                pass
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(fd)
        return 0


def fetch_via_browser(url: str, config_dir: str | None = None, timeout_s: float = 25.0) -> dict:
    """Вызывает мост-расширение через локальный сокет. При выключенном мосте сразу возвращает offline."""
    cdir = os.path.abspath(os.path.expanduser(config_dir or default_config_dir()))
    try:
        sock_path = resolve_socket_path(cdir)
    except Exception:
        sock_path = os.path.join(cdir, "browser_bridge.sock")
    if not os.path.exists(sock_path):
        return {"ok": False, "status": 0, "transport_error": "browser_bridge_offline", "html": ""}
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(timeout_s + 5.0)
        connected = False
        for _ in range(6):
            try:
                s.connect(sock_path)
                connected = True
                break
            except OSError:
                time.sleep(0.05)
        if not connected:
            return {"ok": False, "status": 0, "transport_error": "bridge_unreachable_connect", "html": ""}
        s.sendall((json.dumps({"url": url, "timeout_s": timeout_s}, ensure_ascii=False) + "\n").encode("utf-8"))
        chunks = bytearray()
        while len(chunks) < 12 * 1024 * 1024:
            part = s.recv(65536)
            if not part:
                break
            chunks.extend(part)
        line = bytes(chunks).splitlines()[0] if chunks else b""
        if not line:
            return {"ok": False, "status": 0, "transport_error": "bridge_empty_reply", "html": ""}
        obj = json.loads(line.decode("utf-8"))
        return obj if isinstance(obj, dict) else {"ok": False, "status": 0, "transport_error": "bridge_bad_reply", "html": ""}
    except Exception as e:
        return {"ok": False, "status": 0, "transport_error": "bridge_unreachable_" + type(e).__name__, "html": ""}
    finally:
        try:
            s.close()
        except OSError:
            pass


def search_via_browser(query: str, config_dir: str | None = None, max_results: int = 20, timeout_s: float = 30.0) -> dict:
    """Поиск через браузер пользователя по мосту (возвращает {items: [{title,url}]}). При выключенном мосте — пустой список."""
    cdir = os.path.abspath(os.path.expanduser(config_dir or default_config_dir()))
    try:
        sock_path = resolve_socket_path(cdir)
    except Exception:
        return {"items": []}
    if not os.path.exists(sock_path):
        return {"items": []}
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(timeout_s + 5.0)
        connected = False
        for _ in range(4):
            try:
                s.connect(sock_path)
                connected = True
                break
            except OSError:
                time.sleep(0.05)
        if not connected:
            return {"items": []}
        s.sendall((json.dumps({"kind": "search", "query": query, "max_results": max_results, "timeout_s": timeout_s}, ensure_ascii=False) + "\n").encode("utf-8"))
        chunks = bytearray()
        while len(chunks) < 4 * 1024 * 1024:
            part = s.recv(65536)
            if not part:
                break
            chunks.extend(part)
        line = bytes(chunks).splitlines()[0] if chunks else b""
        obj = json.loads(line.decode("utf-8")) if line else {}
        return obj if isinstance(obj, dict) and isinstance(obj.get("items"), list) else {"items": []}
    except Exception:
        return {"items": []}
    finally:
        try:
            s.close()
        except OSError:
            pass



def browser_cmd_via_bridge(cmd: str, args: dict | None = None, config_dir: str | None = None,
                           timeout_s: float = 40.0, meta: dict | None = None) -> dict:
    """Локальный клиентский вызов шага браузера через сокет моста (возвращает ответ формата WebbridgeA)."""
    cdir = os.path.abspath(os.path.expanduser(config_dir or default_config_dir()))
    try:
        sock_path = resolve_socket_path(cdir)
    except Exception:
        sock_path = os.path.join(cdir, "browser_bridge.sock")
    if not os.path.exists(sock_path):
        return {"error": "browser_bridge_offline: локальный сокет моста не найден (браузер с расширением не запущен)"}
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(max(15.0, float(timeout_s) + 15.0))
        s.connect(sock_path)
        req = {"kind": "browser_cmd", "cmd": str(cmd), "args": args or {},
               "timeout_s": float(timeout_s), "meta": meta or {}}
        s.sendall((json.dumps(req, ensure_ascii=False) + "\n").encode("utf-8"))
        chunks = bytearray()
        while len(chunks) < 12 * 1024 * 1024:
            part = s.recv(65536)
            if not part:
                break
            chunks.extend(part)
        line = bytes(chunks).splitlines()[0] if chunks else b""
        if not line:
            return {"error": "bridge_empty_reply: мост вернул пустой ответ"}
        obj = json.loads(line.decode("utf-8"))
        return obj if isinstance(obj, dict) else {"error": "bridge_bad_reply"}
    except socket.timeout:
        return {"error": "таймаут ожидания ответа моста браузера"}
    except Exception as e:
        return {"error": f"bridge_unreachable_{type(e).__name__}"}
    finally:
        try:
            s.close()
        except OSError:
            pass


def install_native_host(prefix: str, config_dir: str, home_dir: str | None = None, extension_id: str = EXTENSION_ID,
                        user_data_dirs: list[str] | None = None) -> dict:
    """Регистрирует разрешение браузеру запускать наш мост (только при явном флаге автоустановки)."""
    prefix = os.path.abspath(prefix)
    config_dir = os.path.abspath(config_dir)
    home = os.path.abspath(os.path.expanduser(home_dir or "~"))
    host_script = os.path.join(prefix, "aurum-navi-bridge-host")
    py_bin = "/usr/bin/python3"
    if not os.path.exists(py_bin):
        import shutil
        py_bin = shutil.which("python3") or "/usr/bin/python3"

    wrapper = (
        "#!/bin/bash\n"
        f'exec "{py_bin}" "{os.path.join(prefix, "companion_bridge.py")}" native-host '
        f'--config-dir "{config_dir}"\n'
    )
    fd = os.open(host_script, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o755)
    os.fchmod(fd, 0o755)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(wrapper)
    os.chmod(host_script, 0o755)

    manifest = {
        "name": NATIVE_HOST_NAME,
        "description": "Aurum Navi local browser companion bridge (native messaging)",
        "path": host_script,
        "type": "stdio",
        "allowed_origins": ["chrome-extension://" + extension_id + "/"],
    }
    rel_dirs = [
        "Library/Application Support/Google/Chrome/NativeMessagingHosts",
        "Library/Application Support/Google/Chrome for Testing/NativeMessagingHosts",
        "Library/Application Support/Yandex/YandexBrowser/NativeMessagingHosts",
        "Library/Application Support/Chromium/NativeMessagingHosts",
        ".config/google-chrome/NativeMessagingHosts",
        ".config/chromium/NativeMessagingHosts",
        ".config/yandex-browser/NativeMessagingHosts",
    ]
    target_dirs = []
    for rel in rel_dirs:
        is_linux_path = rel.startswith(".config/")
        if is_linux_path and sys.platform != "linux":
            continue
        if not is_linux_path and sys.platform == "linux" and "Library" in rel:
            continue
        target_dirs.append(os.path.join(home, rel))
    for udd in (user_data_dirs or []):
        if str(udd).strip():
            target_dirs.append(os.path.join(os.path.abspath(os.path.expanduser(str(udd))), "NativeMessagingHosts"))
    written = []
    for target_dir in target_dirs:
        os.makedirs(target_dir, mode=0o700, exist_ok=True)
        mp = os.path.join(target_dir, NATIVE_HOST_NAME + ".json")
        tmp = mp + ".tmp"
        fd2 = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.fchmod(fd2, 0o600)
        with os.fdopen(fd2, "w", encoding="utf-8") as f:
            json.dump(manifest, f, ensure_ascii=False, indent=2)
            f.write("\n")
        os.replace(tmp, mp)
        os.chmod(mp, 0o600)
        written.append(mp)

    ext_src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "companion-extension")
    ext_dst = os.path.join(prefix, "companion-extension")
    if os.path.isdir(ext_src) and ext_src != ext_dst:
        import shutil
        os.makedirs(ext_dst, mode=0o755, exist_ok=True)
        for fn in ("manifest.json", "background.js", "README-USER.txt"):
            s = os.path.join(ext_src, fn)
            if os.path.isfile(s):
                shutil.copyfile(s, os.path.join(ext_dst, fn))

    return {"host_script": host_script, "manifest_files": written, "extension_dir": ext_dst, "extension_id": extension_id}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Aurum Navi local browser companion bridge")
    sub = ap.add_subparsers(dest="cmd", required=True)
    ph = sub.add_parser("native-host")
    ph.add_argument("--config-dir", default=default_config_dir())
    args = ap.parse_args(argv)
    if args.cmd == "native-host":
        import traceback
        log_path = os.path.join(os.path.abspath(args.config_dir), "bridge_host.log")
        try:
            os.makedirs(os.path.dirname(log_path), mode=0o700, exist_ok=True)
            lfd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            os.fchmod(lfd, 0o600)
            with os.fdopen(lfd, "w", encoding="utf-8") as lf:
                lf.write(f"{int(time.time())} native-host start pid={os.getpid()}\n")
        except OSError:
            pass
        try:
            host = NativeBridgeHost(args.config_dir)
            rc = host.run()
            with open(log_path, "a", encoding="utf-8") as lf:
                os.chmod(log_path, 0o600)
                lf.write(f"{int(time.time())} native-host exit rc={rc}\n")
            return rc
        except Exception as e:
            with open(log_path, "a", encoding="utf-8") as lf:
                os.chmod(log_path, 0o600)
                lf.write("native-host exception: " + traceback.format_exc()[-500:] + "\n")
            raise
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
