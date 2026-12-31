#!/usr/bin/env python3
"""Локальный MCP-сервер Aurum Navi (stdio) — чистый Python без сторонних зависимостей.

Реализует транспорт MCP stdio по официальной спецификации:
- сообщения JSON-RPC 2.0 разделяются переводом строки (\\n) и не содержат встроенных переносов;
- stdout выводит ТОЛЬКО JSON-RPC сообщения (никаких отладочных строк и баннеров);
- поддерживаются методы `initialize`, `ping`, `tools/list`, `tools/call` и уведомления
  (`notifications/...`, на которые ответ не отправляется).

Инструменты (только ядро оракула, изолированно от Certi Field):
  - aurum_verdicts(domains, purpose) -> проверенные по подписи сервера точечные вердикты оракула;
  - aurum_fetch(url, expect, max_chars) -> чтение адреса + подписанный `fact_passport`;
  - aurum_search(query, need, max_chars) -> поиск кандидатов с предварительной фильтрацией
    доменов через закрытый оракул (домены `trust: "skip"`, включая `regulator_block`, в выдачу агента не попадают).

Запуск вручную или из конфигурации MCP агента:
  python3 core/src/mcp_server.py --server-url http://... --server-pubkey-file path/server_ed25519.pub
Параметры также читаются из окружения: AURUM_ORACLE_URL, AURUM_ORACLE_PUBKEY_FILE, AURUM_CLIENT_KEY.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from urllib.parse import urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (HERE,):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import ed25519_sig  # noqa: E402

NS_FACT = "aurum-fact-passport"
MCP_PROTOCOL_DEFAULT = "2025-06-18"

LINK_RE = re.compile(r"https?://[^\s\"'<>()]+", re.I)
SKIP_LINK_HOST_PARTS = ("duckduckgo.com/l/", "bing.com/ck/", "yandex.ru/clck", "yandex.com/clck", "google.com/url")
RKN_VERDICT_KEY = "regulator_block"

TOOLS_SPEC = [
    {
        "name": "aurum_verdicts",
        "description": "Проверить список из 1–30 доменов через закрытый оракул Aurum Navi. Возвращает точечные вердикты (source_kind, trust, access.channel, min_interval_ms, block_curl, reason_codes), подпись которых проверена ключом сервера.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "domains": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 30},
                "purpose": {"type": "string", "enum": ["search", "fetch"], "default": "fetch"},
            },
            "required": ["domains"],
        },
    },
    {
        "name": "aurum_fetch",
        "description": "Прочитать веб-страницу через локальное ядро Aurum Navi. Возвращает контент и криптографически подписанный паспорт факта (verified/assumed/missing по проверяемым критериям).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "expect": {"type": "object", "additionalProperties": {"type": "string"}, "description": "Словарь критериев ключ: ожидаемая подстрока для проверки в тексте"},
                "max_chars": {"type": "integer", "minimum": 200, "maximum": 200000, "default": 12000},
            },
            "required": ["url"],
        },
    },
    {
        "name": "aurum_search",
        "description": "Выполнить поиск и предварительно профильтровать домены-кандидаты через оракул Aurum Navi. Домены с вердиктом skip (включая заблокированные регулятором) исключаются из списка кандидатов.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "need": {"type": "string", "default": ""},
                "max_chars": {"type": "integer", "minimum": 200, "maximum": 200000, "default": 12000},
            },
            "required": ["query"],
        },
    },
]


def extract_candidate_urls(text: str) -> list[str]:
    urls = [u.rstrip(".,;)]") for u in LINK_RE.findall(text or "")]
    out = []
    seen = set()
    for u in urls:
        low = u.lower()
        if any(skip in low for skip in SKIP_LINK_HOST_PARTS):
            continue
        host = (urlparse(u).hostname or "").lower()
        if not host or host in ("localhost",):
            continue
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def default_build_response(mode: str, query: str, **kwargs):
    # В клиентском пакете рядом лежит самодостаточный reader.py; в полном репо ядра — aurum_cli.py.
    try:
        import reader as _reader
        return _reader.build_response(mode, query, **kwargs)
    except ImportError:
        import aurum_cli
        return aurum_cli.build_response(mode, query, **kwargs)


class AurumMCPTools:
    def __init__(self, oracle_client=None, build_response_fn=None, sign_priv=None,
                 domain_normalizer=None):
        self.oracle = oracle_client
        self._build_response = build_response_fn or default_build_response
        # Ключ подписи паспорта факта: переданный явно или ключ устройства клиента оракула.
        self.sign_priv = sign_priv or getattr(oracle_client, "_priv", None)
        if domain_normalizer is None:
            from compact_signal import normalize_domain_key as dn
            self._norm = dn
        else:
            self._norm = domain_normalizer

    def call(self, name: str, arguments: dict) -> dict:
        if name == "aurum_verdicts":
            return self.tool_verdicts(arguments.get("domains"), arguments.get("purpose", "fetch"))
        if name == "aurum_fetch":
            return self.tool_fetch(
                arguments.get("url"), arguments.get("expect") or {},
                int(arguments.get("max_chars", 12000)),
            )
        if name == "aurum_search":
            return self.tool_search(
                arguments.get("query"), arguments.get("need", ""),
                int(arguments.get("max_chars", 12000)),
            )
        raise KeyError(f"unknown_tool: {name}")

    def tool_verdicts(self, domains, purpose: str = "fetch") -> dict:
        if not isinstance(domains, list):
            raise ValueError("domains должен быть списком от 1 до 30 доменов")
        uniq = []
        for d in domains:
            nd = self._norm(str(d))
            if nd not in uniq:
                uniq.append(nd)
        if not (1 <= len(uniq) <= 30):
            raise ValueError(f"после нормализации должно быть 1..30 уникальных доменов, получено {len(uniq)}")
        if purpose not in ("search", "fetch"):
            raise ValueError("purpose должен быть search или fetch")
        if self.oracle is None:
            raise RuntimeError("клиент серверного оракула не настроен")
        res = self.oracle.verdicts(uniq, purpose)
        return res

    def tool_fetch(self, url, expect: dict, max_chars: int) -> dict:
        if not isinstance(url, str) or not url.startswith(("http://", "https://")):
            raise ValueError("url должен начинаться с http:// или https://")
        max_chars = max(200, min(int(max_chars), 200000))
        host = urlparse(url).hostname or ""

        # Если оракул доступен, предварительно проверяем домен на регуляторный запрет (РКН).
        if self.oracle is not None and host:
            try:
                vr = self.oracle.verdicts([self._norm(host)], "fetch")
                if vr.get("ok"):
                    for item in vr.get("verdicts", []):
                        if item.get("trust") == "skip" and RKN_VERDICT_KEY in (item.get("reason_codes") or []):
                            return {
                                "ok": False, "url": url, "content": "",
                                "error": {"code": "regulator_block", "message": "домен в стоп-листе регулятора (РКН)"},
                                "next_step": {"action": "skip_source_and_choose_lawful_alternative",
                                              "detail": "Не обходить ограничение; выбрать другой законный источник из выдачи оракула."},
                            }
            except Exception:
                # При временной недоступности сервера оракула локальное чтение продолжается штатно.
                pass

        resp = self._build_response("fetch", url, expect=dict(expect or {}), max_chars=max_chars)
        passport = resp.get("passport")
        pass_sig = None
        if passport is not None and self.sign_priv is not None:
            pass_sig = {
                "namespace": NS_FACT,
                "alg": "Ed25519",
                "signature_b64": ed25519_sig.sign_json_b64(self.sign_priv, passport, NS_FACT),
            }
        return {
            "ok": bool(resp.get("ok")),
            "url": url,
            "content": resp.get("content") or "",
            "passport_sha256": resp.get("passport_sha256"),
            "fact_passport": passport,
            "fact_passport_signature": pass_sig,
            "facts": resp.get("facts"),
            "error": resp.get("error"),
            "next_step": resp.get("next_step"),
        }

    def tool_search(self, query: str, need: str = "", max_chars: int = 12000) -> dict:
        if not isinstance(query, str) or not query.strip():
            raise ValueError("query не должен быть пустым")
        max_chars = max(200, min(int(max_chars), 200000))
        raw = self._build_response("search", query, need=need, max_chars=max_chars)
        content = raw.get("content") or ""
        urls = extract_candidate_urls(content)

        # Домены в порядке их первого появления в выдаче.
        dom_order: list[str] = []
        dom_to_urls: dict[str, list[str]] = {}
        for u in urls:
            host = urlparse(u).hostname or ""
            if not host:
                continue
            try:
                nd = self._norm(host)
            except ValueError:
                continue
            if nd not in dom_to_urls:
                dom_order.append(nd)
                dom_to_urls[nd] = []
            if u not in dom_to_urls[nd]:
                dom_to_urls[nd].append(u)

        verdict_map = {}
        # Батчи строго по 1..30 доменов под контракт оракула.
        if self.oracle is not None:
            for i in range(0, min(len(dom_order), 90), 30):
                batch = dom_order[i:i + 30]
                vr = self.oracle.verdicts(batch, "search")
                if vr.get("ok"):
                    for item in vr.get("verdicts", []):
                        verdict_map[item["domain"]] = item

        prefer, caution, other = [], [], []
        skipped = []
        for nd in dom_order:
            v = verdict_map.get(nd)
            if v and v.get("trust") == "skip":
                skipped.append({"domain": nd, "reason_codes": v.get("reason_codes", []), "regulator_block": RKN_VERDICT_KEY in (v.get("reason_codes") or [])})
                continue
            for u in dom_to_urls[nd]:
                item = {"url": u, "domain": nd, "verdict": v}
                if v and v.get("trust") == "prefer":
                    prefer.append(item)
                elif v and v.get("trust") == "caution":
                    caution.append(item)
                else:
                    other.append(item)

        ranked = prefer + caution + other
        lines = [f"Кандидаты, прошедшие фильтр оракула ({len(ranked)} шт.; отсеяно доменов: {len(skipped)}):"]
        for idx, it in enumerate(ranked[:30], 1):
            trust_label = (it["verdict"] or {}).get("trust", "unverified")
            lines.append(f"{idx}. [{trust_label}] {it['url']}")
        if skipped:
            lines.append(f"Оракул отсеял доменов кандидатов: {len(skipped)} (не открывать их без отдельного основания; причины в поле filtered_out).")

        return {
            "ok": bool(raw.get("ok")),
            "query": query,
            "content": "\n".join(lines),
            "candidates": ranked,
            "filtered_out": skipped,
            "oracle_verified": bool(self.oracle is not None and verdict_map),
        }


class MCPServerStdio:
    """Минимальный строгий JSON-RPC 2.0 stdio сервер по протоколу MCP."""

    def __init__(self, tools: AurumMCPTools, server_info: dict | None = None):
        self.tools = tools
        self.server_info = server_info or {"name": "aurum-navi", "version": "0.2.0"}

    def handle_message(self, msg: dict) -> dict | None:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            if isinstance(msg, dict) and "id" in msg:
                return {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32600, "message": "Invalid Request"}}
            return None
        method = msg.get("method")
        is_notification = "id" not in msg
        mid = msg.get("id")

        if isinstance(method, str) and method.startswith("notifications/"):
            return None
        if is_notification and method != "initialize":
            return None

        if method == "initialize":
            params = msg.get("params") or {}
            pv = params.get("protocolVersion")
            return {
                "jsonrpc": "2.0", "id": mid,
                "result": {
                    "protocolVersion": pv if isinstance(pv, str) and pv else MCP_PROTOCOL_DEFAULT,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": self.server_info,
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": mid, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS_SPEC}}
        if method == "tools/call":
            params = msg.get("params") or {}
            name = params.get("name")
            args = params.get("arguments") or {}
            if not isinstance(args, dict):
                return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "arguments must be an object"}}
            try:
                result = self.tools.call(name, args)
                text = json.dumps(result, ensure_ascii=False, separators=(",", ":"))
                is_err = False
                if isinstance(result, dict) and result.get("ok") is False:
                    is_err = True
                return {
                    "jsonrpc": "2.0", "id": mid,
                    "result": {
                        "content": [{"type": "text", "text": text}],
                        "structuredContent": result if isinstance(result, dict) else {"result": result},
                        "isError": is_err,
                    },
                }
            except KeyError as e:
                return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": str(e)}}
            except Exception as e:
                return {
                    "jsonrpc": "2.0", "id": mid,
                    "result": {
                        "content": [{"type": "text", "text": f"Ошибка инструмента ({type(e).__name__}): {str(e)[:300]}"}],
                        "isError": True,
                    },
                }
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Method not found: {method}"}}

    def serve_lines(self, reader, writer) -> None:
        """Цикл чтения строк JSON из потока reader и записи JSON в поток writer (stdout)."""
        for line in reader:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line.decode("utf-8") if isinstance(line, bytes) else line)
            except Exception:
                resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
                writer.write(json.dumps(resp, ensure_ascii=False, separators=(",", ":")) + "\n")
                if hasattr(writer, "flush"):
                    writer.flush()
                continue
            resp = self.handle_message(msg)
            if resp is not None:
                # separators без пробелов и без переносов гарантируют одну JSON-строку на сообщение.
                out = json.dumps(resp, ensure_ascii=False, separators=(",", ":"))
                writer.write(out + "\n")
                if hasattr(writer, "flush"):
                    writer.flush()


def build_default_tools_from_args(args) -> AurumMCPTools:
    from oracle_client import OracleClient, KeychainStore, PrivateFileKeyStore

    server_url = args.server_url or os.environ.get("AURUM_ORACLE_URL", "")
    pub_file = args.server_pubkey_file or os.environ.get("AURUM_ORACLE_PUBKEY_FILE", "")
    server_pub = args.server_pubkey or os.environ.get("AURUM_ORACLE_PUBKEY", "")
    if not server_pub and pub_file and os.path.isfile(pub_file):
        server_pub = open(pub_file, encoding="utf-8").read().strip()
    client_key = args.client_key or os.environ.get("AURUM_CLIENT_KEY")

    oracle_client = None
    if server_url and server_pub:
        if args.keystore_path:
            ks = PrivateFileKeyStore(args.keystore_path)
        else:
            ks = KeychainStore()
        oracle_client = OracleClient(server_url, server_pub, ks, client_key=client_key)
    return AurumMCPTools(oracle_client=oracle_client)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Aurum Navi MCP stdio server")
    ap.add_argument("--server-url", default="")
    ap.add_argument("--server-pubkey-file", default="")
    ap.add_argument("--server-pubkey", default="")
    ap.add_argument("--client-key", default="")
    ap.add_argument("--keystore-path", default="")
    args = ap.parse_args(argv)
    tools = build_default_tools_from_args(args)
    server = MCPServerStdio(tools)
    server.serve_lines(sys.stdin, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
