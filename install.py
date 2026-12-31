#!/usr/bin/env python3
"""Минимальная установка клиента Aurum Navi из распакованного архива (Python 3.10+, без pip).

Копирует файлы клиента в свой каталог (по умолчанию ~/.aurum-navi-client), создаёт приватные
файлы с правами 0600, при наличии кода активации сразу привязывает ключ устройства к серверу
и пишет готовый пример конфигурации MCP для вашего ИИ-агента.

Не изменяет web-tools, системные папки или чужие настройки без явного запуска на это.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

FILES_TO_COPY = [
    "aurum_client.py", "reader.py", "install.py", "client_defaults.py", "SKILL.md",
    "ed25519_sig.py", "passport_score.py", "oracle_client.py", "mcp_server.py",
    "fact_passport.py", "compact_signal.py",
]


def install(args) -> dict:
    prefix = os.path.abspath(os.path.expanduser(args.prefix))
    cdir = os.path.abspath(os.path.expanduser(args.config_dir or prefix))
    for d in (prefix, cdir):
        os.makedirs(d, mode=0o700, exist_ok=True)
        os.chmod(d, 0o700)

    copied = []
    for name in FILES_TO_COPY:
        src = os.path.join(HERE, name)
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(prefix, name))
            os.chmod(os.path.join(prefix, name), 0o644)
            copied.append(name)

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
        cfg["server_pubkey"] = cfg.get("server_pubkey") or DEFAULT_SERVER_PUBKEY
    if args.client_key:
        cfg["client_key"] = args.client_key
    save_config(cdir, cfg)

    reg_result = None
    if args.code:
        reg_result = enroll_device(cfg, cdir, args.code)

    mcp_example = {
        "mcpServers": {
            "aurum-navi": {
                "command": sys.executable,
                "args": [os.path.join(prefix, "aurum_client.py"), "--config-dir", cdir, "mcp"],
            }
        }
    }
    mcp_example_path = os.path.join(prefix, "mcp-config-example.json")
    fd = os.open(mcp_example_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(mcp_example, f, ensure_ascii=False, indent=2)
    os.chmod(mcp_example_path, 0o600)

    return {"ok": True, "installed_to": prefix, "config_dir": cdir, "files_copied": len(copied),
            "enrolled": bool(reg_result), "device_id": cfg.get("device_id"),
            "mcp_example_file": mcp_example_path,
            "mcp_config_snippet": mcp_example}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Aurum Navi client installer")
    ap.add_argument("--prefix", default=os.path.join(os.path.expanduser("~"), ".aurum-navi-client"))
    ap.add_argument("--config-dir", default="")
    ap.add_argument("--server-url", default="")
    ap.add_argument("--server-pubkey-file", default="")
    ap.add_argument("--server-pubkey", default="")
    ap.add_argument("--code", default="", help="Одноразовый код активации устройства (если выдан при скачивании)")
    ap.add_argument("--client-key", default="")
    args = ap.parse_args(argv)
    res = install(args)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
