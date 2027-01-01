#!/usr/bin/env python3
"""Установщик клиента Aurum Navi из распакованного пакета (Python 3.9+; зависимость ML-DSA ставится локально в папку клиента, если её нет в системе).

Умеет два уровня установки:
1. Базовый (по умолчанию): копирует файлы клиента и моста в ~/.aurum-navi-client (каталог 0700, файлы
   настроек и ключей строго 0600 через os.open/os.fchmod), при наличии кода активации (аргумент --code или
   файл personal_config.json внутри личного скачанного пакета) сразу привязывает устройство к серверу и
   сохраняет готовый пример конфигурации MCP.
2. Полный автоматический (--auto-setup, используется ярлыком «Установить Aurum Navi.command»):
   дополнительно регистрирует разрешение браузеру запускать наш локальный мост (Native Messaging для Chrome
   и Яндекс Браузера) и записывает сервер MCP в настройки уже установленных программ-агентов (Claude Desktop,
   Cursor, Codex), делая резервную копию каждого изменяемого файла (.bak-aurum-...).
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

FILES_TO_COPY = [
    "aurum_client.py", "reader.py", "install.py", "client_defaults.py", "SKILL.md",
    "lk_step.py", "lk_runner.py", "aurum_wb_adapter.py",
    "aurum_sig.py", "passport_score.py", "oracle_client.py", "mcp_server.py",
    "fact_passport.py", "compact_signal.py", "companion_bridge.py",
]


def _atomic_private_json(path: str, obj) -> None:
    d = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(prefix=".cfg-", dir=d)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def auto_configure_mcp_agents(prefix: str, cdir: str, home_dir: str, python_bin: str) -> list[str]:
    """Записывает сервер Aurum Navi в конфиги уже установленных AI-агентов с бэкапом и правами 0600."""
    cmd = python_bin
    args_list = [os.path.join(prefix, "aurum_client.py"), "--config-dir", cdir, "mcp"]
    home = os.path.abspath(home_dir)
    configured: list[str] = []

    json_targets = [
        ("Claude Desktop", os.path.join(home, "Library", "Application Support", "Claude"), "claude_desktop_config.json", "claude"),
        ("Cursor", os.path.join(home, ".cursor"), "mcp.json", "cursor"),
    ]
    for label, parent_dir, fname, bin_name in json_targets:
        bin_hit = shutil.which(bin_name) or os.path.isfile(os.path.join(home, ".local", "bin", bin_name))
        if not os.path.isdir(parent_dir) and not bin_hit:
            continue
        mp = os.path.join(parent_dir, fname)
        data = {}
        if os.path.isfile(mp):
            try:
                with open(mp, encoding="utf-8") as f:
                    data = json.load(f)
            except ValueError:
                data = {}
            if not isinstance(data, dict):
                data = {}
            bak = mp + f".bak-aurum-{int(time.time())}"
            shutil.copy2(mp, bak)
            os.chmod(bak, 0o600)
        servers = data.setdefault("mcpServers", {})
        servers["aurum-navi"] = {"command": cmd, "args": args_list}
        _atomic_private_json(mp, data)
        configured.append(f"{label}: {mp}")

    # OpenCode (бесплатный открытый агент): конфиг ~/.config/opencode/opencode.json, формат mcp.<name>.command = массив аргументов.
    oc_bin_hit = shutil.which("opencode") or os.path.isfile(os.path.join(home, ".local", "bin", "opencode"))
    oc_dir = os.path.join(home, ".config", "opencode")
    if os.path.isdir(oc_dir) or oc_bin_hit:
        op = os.path.join(oc_dir, "opencode.json")
        os.makedirs(oc_dir, mode=0o700, exist_ok=True)
        data = {}
        if os.path.isfile(op):
            try:
                with open(op, encoding="utf-8") as f:
                    data = json.load(f)
            except ValueError:
                data = {}
            bak = op + f".bak-aurum-{int(time.time())}"
            shutil.copy2(op, bak)
            os.chmod(bak, 0o600)
        if not isinstance(data, dict):
            data = {}
        mcp = data.setdefault("mcp", {})
        mcp["aurum-navi"] = {
            "type": "local",
            "command": [cmd] + args_list,
            "enabled": True,
        }
        _atomic_private_json(op, data)
        configured.append(f"OpenCode: {op}")

    # Codex (формат TOML в ~/.codex/config.toml): добавляем аккуратный блок [mcp_servers.aurum-navi], если его ещё нет.
    codex_dir = os.path.join(home, ".codex")
    if os.path.isdir(codex_dir) or shutil.which("codex") or os.path.isfile(os.path.join(home, ".local", "bin", "codex")):
        os.makedirs(codex_dir, mode=0o700, exist_ok=True)
        tp = os.path.join(codex_dir, "config.toml")
        text = ""
        if os.path.isfile(tp):
            try:
                with open(tp, encoding="utf-8") as f:
                    text = f.read()
            except OSError:
                text = ""
        if "[mcp_servers.aurum-navi]" not in text and "[mcp_servers.\"aurum-navi\"]" not in text:
            if os.path.isfile(tp):
                bak = tp + f".bak-aurum-{int(time.time())}"
                shutil.copy2(tp, bak)
                os.chmod(bak, 0o600)
            toml_cmd = json.dumps(cmd)
            toml_args = json.dumps(args_list)
            block = (
                ("\n\n" if text and not text.endswith("\n") else ("\n" if text else ""))
                + "[mcp_servers.aurum-navi]\n"
                + f"command = {toml_cmd}\n"
                + f"args = {toml_args}\n"
            )
            tmp = tp + ".tmp-aurum"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(text + block)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, tp)
            os.chmod(tp, 0o600)
            configured.append(f"Codex: {tp}")
    return configured



def _ensure_mldsa_backend(prefix: str) -> None:
    """Гарантирует наличие ML-DSA-65 (cryptography>=48) для клиентских интерпретаторов.

    Проверка выполняется в ЧИСТОМ дочернем процессе Python (без кэша sys.modules).
    Если библиотека недоступна — ставится локально в <prefix>/vendor (не в системный Python).
    """
    import subprocess
    probe = "import sys; sys.path.insert(0, sys.argv[1]); import aurum_sig; assert aurum_sig.ALG == 'ML-DSA-65'"
    r = subprocess.run([sys.executable, "-c", probe, prefix], capture_output=True, text=True, timeout=30)
    if r.returncode == 0:
        return
    vendor = os.path.join(prefix, "vendor")
    os.makedirs(vendor, mode=0o700, exist_ok=True)
    os.chmod(vendor, 0o700)
    p = subprocess.run(
        [sys.executable, "-m", "pip", "install", "--upgrade", "--target", vendor, "cryptography>=48"],
        capture_output=True, text=True, timeout=300,
    )
    if p.returncode != 0:
        raise RuntimeError("Не удалось установить библиотеку ML-DSA (cryptography>=48) в папку клиента: " + (p.stderr or "")[-400:])
    r2 = subprocess.run([sys.executable, "-c", probe, prefix], capture_output=True, text=True, timeout=30)
    if r2.returncode != 0:
        raise RuntimeError("ML-DSA-65 недоступен после установки библиотеки в vendor: " + (r2.stderr or "")[-400:])

def install(args) -> dict:
    prefix = os.path.abspath(os.path.expanduser(args.prefix))
    cdir = os.path.abspath(os.path.expanduser(args.config_dir or prefix))
    for d in (prefix, cdir):
        os.makedirs(d, mode=0o700, exist_ok=True)
        os.chmod(d, 0o700)

    def _src_file(name: str) -> str:
        p1 = os.path.join(HERE, name)
        if os.path.isfile(p1):
            return p1
        p2 = os.path.join(os.path.dirname(HERE), "core", "src", name)
        return p2

    copied = []
    for name in FILES_TO_COPY:
        src = _src_file(name)
        if os.path.isfile(src):
            dst = os.path.join(prefix, name)
            if os.path.realpath(src) != os.path.realpath(dst):
                shutil.copy2(src, dst)
            os.chmod(dst, 0o644 if name.endswith(".py") or name.endswith(".md") else 0o755)
            copied.append(name)

    # Расширение-мост кладём внутрь установленной папки, чтобы оно лежало постоянно и не зависело от Downloads.
    ext_src = os.path.join(HERE, "companion-extension")
    ext_dst = os.path.join(prefix, "companion-extension")
    if os.path.isdir(ext_src):
        os.makedirs(ext_dst, mode=0o755, exist_ok=True)
        for fn in ("manifest.json", "background.js", "README-USER.txt"):
            sf = os.path.join(ext_src, fn)
            if os.path.isfile(sf):
                shutil.copyfile(sf, os.path.join(ext_dst, fn))

    _ensure_mldsa_backend(prefix)
    if str(prefix) not in sys.path:
        sys.path.insert(0, str(prefix))
    from client_defaults import DEFAULT_SERVER_PUBKEY, DEFAULT_SERVER_URL
    from aurum_client import load_config, save_config, enroll_device

    cfg = load_config(cdir)
    cfg["server_url"] = (args.server_url or cfg.get("server_url") or DEFAULT_SERVER_URL).rstrip("/")
    if args.server_pubkey_file:
        with open(os.path.expanduser(args.server_pubkey_file), encoding="utf-8") as f:
            cfg["server_pubkey"] = f.read().strip()
    elif args.server_pubkey:
        cfg["server_pubkey"] = args.server_pubkey.strip()
    else:
        cfg["server_pubkey"] = DEFAULT_SERVER_PUBKEY
    if not cfg["server_pubkey"].startswith("mldsa65:"):
        raise ValueError("публичный ключ сервера должен быть формата mldsa65:...")
    if args.client_key:
        cfg["client_key"] = args.client_key
    save_config(cdir, cfg)

    # Код активации берётся из --code или из personal_config.json личного пакета (в config.json код НЕ сохраняется).
    code = args.code or ""
    if not code:
        pc_path = os.path.join(HERE, "personal_config.json")
        if os.path.isfile(pc_path):
            try:
                with open(pc_path, encoding="utf-8") as f:
                    pc = json.load(f)
                code = str(pc.get("activation_code") or "").strip()
            except (OSError, ValueError):
                code = ""

    reg_result = None
    enroll_error = None
    explicit_code = bool(args.code)
    already_enrolled = bool(cfg.get("enrolled_client_hash"))
    if code and (explicit_code or not already_enrolled):
        try:
            reg_result = enroll_device(cfg, cdir, code)
            if reg_result and cfg.get("client_hash"):
                cfg["enrolled_client_hash"] = cfg.get("client_hash")
                save_config(cdir, cfg)
        except Exception as e:
            enroll_error = f"{type(e).__name__}"

    mcp_example = {
        "mcpServers": {
            "aurum-navi": {
                "command": sys.executable,
                "args": [os.path.join(prefix, "aurum_client.py"), "--config-dir", cdir, "mcp"],
            }
        }
    }
    mcp_example_path = os.path.join(prefix, "mcp-config-example.json")
    _atomic_private_json(mcp_example_path, mcp_example)

    bridge_info = None
    auto_mcp_written: list[str] = []
    if getattr(args, "auto_setup", False):
        from companion_bridge import install_native_host
        bridge_info = install_native_host(prefix, cdir, home_dir=getattr(args, "home_dir", "") or None, user_data_dirs=getattr(args, "browser_user_data_dir", None))
        auto_mcp_written = auto_configure_mcp_agents(prefix, cdir, args.home_dir or os.path.expanduser("~"), sys.executable)

    return {
        "ok": True, "installed_to": prefix, "config_dir": cdir, "files_copied": len(copied),
        "enrolled": bool(reg_result), "already_enrolled": already_enrolled and bool(reg_result is None), "device_id": cfg.get("device_id"),
        "enroll_error": enroll_error,
        "extension_dir": ext_dst,
        "browser_bridge_setup": bridge_info,
        "mcp_auto_configured": auto_mcp_written,
        "mcp_example_file": mcp_example_path,
        "mcp_config_snippet": mcp_example,
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Aurum Navi client installer")
    ap.add_argument("--prefix", default=os.path.join(os.path.expanduser("~"), ".aurum-navi-client"))
    ap.add_argument("--config-dir", default="")
    ap.add_argument("--server-url", default="")
    ap.add_argument("--server-pubkey-file", default="")
    ap.add_argument("--server-pubkey", default="")
    ap.add_argument("--code", default="", help="Одноразовый код активации (или берётся из personal_config.json)")
    ap.add_argument("--client-key", default="")
    ap.add_argument("--auto-setup", action="store_true", help="Также настроить расширение-мост и конфиги ИИ-агентов (с бэкапами)")
    ap.add_argument("--home-dir", default="", help="Переопределение домашней папки (используется в тестах)")
    ap.add_argument("--human", action="store_true", help="Печатать понятный человеку отчёт вместо сырого JSON")
    ap.add_argument("--browser-user-data-dir", action="append", default=[], help="Дополнительный каталог профиля браузера (--user-data-dir) для регистрации моста")
    args = ap.parse_args(argv)
    res = install(args)
    if args.human:
        print("Готово: клиент Aurum Navi установлен в папку", res["installed_to"])
        status_txt = ("выполнена" if res["enrolled"] else (
            "ошибка (" + str(res["enroll_error"]) + ")" if res["enroll_error"] else
            ("уже была активирована ранее на этом компьютере — ключ сохранён" if res.get("already_enrolled") else "код не был указан — базовая установка")))
        print("Привязка устройства к серверу:", status_txt)
        if res["mcp_auto_configured"]:
            print("Автоматически подключено в настройках ваших программ (сделаны резервные копии):")
            for line in res["mcp_auto_configured"]:
                print("  -", line)
        else:
            print("Конфигурации программ-агентов автоматически не менялись. Пример настройки MCP сохранён в:", res["mcp_example_file"])
        if res["browser_bridge_setup"]:
            print("Мост к браузеру настроен. Папка расширения (постоянная):", res["extension_dir"])
            print("Осталось один раз в браузере открыть chrome://extensions (или browser://extensions), включить «Режим разработчика» и нажать «Загрузить распакованное расширение», указав папку выше.")
        print("\nПерезапустите вашу программу-агент и скажите ей: «Проверь через Aurum Navi, как лучше открыть сайт example.com».")
    else:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
