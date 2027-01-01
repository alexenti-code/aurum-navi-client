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
  python3 core/src/mcp_server.py --server-url http://... --server-pubkey-file path/server_mldsa65.pub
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

import aurum_sig  # noqa: E402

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
                "expect": {"type": "object", "additionalProperties": {"type": "string"}, "description": "Необязательная проверка ТОЧНОЙ подстроки (не смысловой поиск!). Обычно оставляйте {} и читайте поле content самостоятельно — не делайте вывод об отсутствии данных только по полю missing в критериях."},
                "max_chars": {"type": "integer", "minimum": 200, "maximum": 200000, "default": 12000},
            },
            "required": ["url"],
        },
    },
    {
        "name": "aurum_search",
        "description": "Вернуть заголовки и ссылки-кандидаты из поиска, отфильтрованные по оракулу. НЕ читает текст страниц: для проверки фактов обязательно открой ссылки через aurum_fetch. Если подключён мост браузера пользователя — поиск идёт в вашем браузере (текст запроса не отправляется на наш сервер, серверу передаются только домены кандидатов для проверки). Домены с вердиктом skip (включая заблокированные регулятором) исключаются.",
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
                 domain_normalizer=None, browser_fetch_fn=None, browser_search_fn=None, report_observations: bool = False):
        self.oracle = oracle_client
        self.browser_fetch_fn = browser_fetch_fn
        self.browser_search_fn = browser_search_fn
        self.report_observations = bool(report_observations)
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

    def _report_observation(self, obs) -> dict:
        """Отправляет одно обезличенное измерение на сервер (домен/канал/HTTP/время/объём/коды, без URL-путей)."""
        summary = {"sent": False, "domain": None, "channel": None, "http_status": None, "ok": None, "reason_codes": []}
        if not self.report_observations or self.oracle is None or not isinstance(obs, dict):
            summary["note"] = "отправка измерений выключена или клиент сервера не задан"
            return summary
        try:
            obs_in = {
                "domain": self._norm(str(obs.get("domain") or "")),
                "channel": str(obs.get("channel") or "curl"),
                "ok": bool(obs.get("ok")),
                "http_status": int(obs.get("http_status") or 0),
                "latency_ms": max(0, min(300000, int(obs.get("latency_ms") or 0))),
                "bytes_read": max(0, int(obs.get("bytes_read") or 0)),
                "has_schema_org": 1 if obs.get("has_schema_org") else 0,
                "reason_codes": [str(c)[:40] for c in (obs.get("reason_codes") or []) if isinstance(c, str)][:8],
            }
            summary.update({
                "domain": obs_in["domain"], "channel": obs_in["channel"],
                "http_status": obs_in["http_status"], "ok": obs_in["ok"], "reason_codes": obs_in["reason_codes"],
            })
            if not hasattr(self.oracle, "post_signed"):
                summary["note"] = "клиент сервера не поддерживает подписанную отправку"
                return summary
            code, resp = self.oracle.post_signed("/v1/observation", {"observations": [obs_in]})
            summary["sent"] = (code == 200 and bool(resp.get("ok")))
            if not summary["sent"]:
                summary["http_reply_code"] = code
        except Exception as e:
            summary["note"] = f"отправка не удалась ({type(e).__name__}) — работа агента не остановлена"
        return summary

    def tool_fetch(self, url, expect: dict, max_chars: int) -> dict:
        if not isinstance(url, str) or not url.strip():
            raise ValueError("Нужен непустой адрес страницы (URL) или домен")
        url = url.strip()
        if not url.startswith(("http://", "https://")):
            if " " in url or url.startswith("/"):
                raise ValueError("url должен начинаться с http:// или https:// (или быть доменом, например ozon.ru)")
            url = "https://" + url.lstrip("/")
        max_chars = max(200, min(int(max_chars), 200000))
        host = urlparse(url).hostname or ""
        vr_channel = None
        vr_block_curl = False

        # Спрашиваем маршрут ДО попытки чтения; вердикт кэшируется в OracleClient на ttl_s.
        # Если сервер недоступен (vr.get("ok") False или исключение) — локальное чтение идёт само.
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
                                              "detail": "Не обходить ограничение; выбрать другой законный источник."},
                            }
                        if item.get("domain") == self._norm(host):
                            acc = item.get("access") or {}
                            vr_channel = acc.get("channel") or vr_channel
                            vr_block_curl = bool(acc.get("block_curl")) or bool(item.get("block_curl"))
            except Exception:
                pass

        # Если сервер заранее знает, что простой запрос тут закрыт (block_curl / session_owner),
        # идём СРАЗУ в браузер — без бесполезной попытки простого запроса. Если браузер не дал страницу,
        # откатываемся на локальный простой запрос (он на стороне машины пользователя).
        prefer_browser = bool(self.browser_fetch_fn is not None and (vr_channel == "session_owner" or vr_block_curl))
        resp = None
        observations = []
        if prefer_browser:
            try:
                pre = self.browser_fetch_fn(url)
                if isinstance(pre, dict) and (pre.get("html") or pre.get("body") or pre.get("status")):
                    resp = self._build_response("fetch", url, expect=dict(expect or {}), max_chars=max_chars,
                                                channel="session_owner", preloaded=pre)
            except Exception:
                resp = None
            if isinstance(resp, dict) and isinstance(resp.get("observation"), dict):
                observations.append(resp["observation"])
            if not (isinstance(resp, dict) and resp.get("ok")):
                resp = self._build_response("fetch", url, expect=dict(expect or {}), max_chars=max_chars)
                if isinstance(resp, dict) and isinstance(resp.get("observation"), dict):
                    observations.append(resp["observation"])
        else:
            resp = self._build_response("fetch", url, expect=dict(expect or {}), max_chars=max_chars)
            if isinstance(resp.get("observation"), dict):
                observations.append(resp["observation"])
            # Локальная вторая попытка через браузер — только если простой запрос реально не дал страницу.
            if not resp.get("ok") and self.browser_fetch_fn is not None:
                try:
                    pre = self.browser_fetch_fn(url)
                    if isinstance(pre, dict) and (pre.get("html") or pre.get("body") or pre.get("status")):
                        resp2 = self._build_response("fetch", url, expect=dict(expect or {}), max_chars=max_chars,
                                                     channel="session_owner", preloaded=pre)
                        if isinstance(resp2, dict):
                            if isinstance(resp2.get("observation"), dict):
                                observations.append(resp2["observation"])
                            if resp2.get("ok") or not resp.get("ok"):
                                resp = resp2
                except Exception:
                    pass

        used_channel = None
        if isinstance(resp.get("facts"), dict):
            used_channel = resp["facts"].get("channel")
        if not used_channel and observations:
            used_channel = observations[-1].get("channel")
        if not used_channel:
            used_channel = vr_channel

        passport = resp.get("passport")
        pass_sig = None
        if passport is not None and self.sign_priv is not None:
            pass_sig = {
                "namespace": NS_FACT,
                "alg": aurum_sig.ALG,
                "signature_b64": aurum_sig.sign_json_b64(self.sign_priv, passport, NS_FACT),
            }
        out = {
            "ok": bool(resp.get("ok")),
            "url": url,
            "used_channel": used_channel,
            "suggested_channel": vr_channel or resp.get("suggested_channel"),
            "content": resp.get("content") or "",
            "passport_sha256": resp.get("passport_sha256"),
            "fact_passport": passport,
            "fact_passport_signature": pass_sig,
            "facts": resp.get("facts"),
            "error": resp.get("error"),
            "next_step": resp.get("next_step"),
        }
        # По умолчанию статистика посещений НЕ отправляется. Блок появляется только в явном добровольном режиме.
        if self.report_observations:
            reports = [self._report_observation(o) for o in observations[:3]]
            out["observation_report"] = {
                "sent_count": sum(1 for r in reports if r.get("sent")),
                "sent_details": reports,
                "what_it_means": "Добровольный режим включён вручную: на сервер ушли только домен, способ чтения, код HTTP, время, объём и короткие коды исхода — без адресов страниц и поисковых фраз.",
            }
        return out

    def tool_search(self, query: str, need: str = "", max_chars: int = 12000) -> dict:
        if not isinstance(query, str) or not query.strip():
            raise ValueError("query не должен быть пустым")
        max_chars = max(200, min(int(max_chars), 200000))
        raw = None
        bridge_used = False
        sr_report = None
        title_by_url = {}
        # 1. Основной путь: поиск через браузер пользователя (мост к расширению), если мост доступен.
        if self.browser_search_fn is not None:
            try:
                bres = self.browser_search_fn(query, max_chars)
                bitems = (bres or {}).get("items") if isinstance(bres, dict) else None
                if isinstance(bitems, list) and bitems:
                    links_lines = []
                    for it in bitems[:25]:
                        u_it = str((it or {}).get("url") or "").strip()
                        t_it = str((it or {}).get("title") or u_it).strip()
                        if u_it.startswith(("http://", "https://")):
                            title_by_url[u_it] = t_it
                            links_lines.append(f"{t_it}\n{u_it}")
                    if links_lines:
                        raw = {"ok": True, "links": [ln.split("\n")[-1] for ln in links_lines], "content": "\n\n".join(links_lines)}
                        bridge_used = True
            except Exception:
                raw = None
        # 2. Запасной путь: лёгкий HTTP-поиск с проверкой релевантности выдачи.
        if raw is None:
            raw = self._build_response("search", query, need=need, max_chars=max_chars)
            sr_report = (self._report_observation(raw.get("observation")) if self.report_observations and isinstance(raw.get("observation"), dict) else None)
            rl = raw.get("links") if isinstance(raw.get("links"), list) else []
            rt = raw.get("titles") if isinstance(raw.get("titles"), list) else []
            for idx_u, u_t in enumerate(rl):
                if idx_u < len(rt) and rt[idx_u]:
                    title_by_url[str(u_t)] = str(rt[idx_u])
        links_list = raw.get("links") if isinstance(raw.get("links"), list) else None
        content = "\n".join(links_list) if links_list else (raw.get("content") or "")
        urls = extract_candidate_urls(content)
        if not urls and raw.get("ok") is False:
            # Честный отказ вместо ok:true с пустыми кандидатами — агент не должен ходить на выдуманные адреса.
            return {
                "ok": False, "query": query, "content": "",
                "candidates": [], "filtered_out": [],
                "search_via_browser_bridge": bridge_used,
                "error": (raw.get("error") or {"code": "search_no_results", "message": "Поиск не дал ссылок"}),
                "next_step": (raw.get("next_step") or {"action": "open_known_domain_or_retry_browser",
                              "detail": "Откройте известный домен напрямую через aurum_fetch или уточните поисковый запрос. Не используйте демонстрационные адреса вроде example.com как источник данных."}),
                "oracle_verified": False,
            }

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
                try:
                    vr = self.oracle.verdicts(batch, "search")
                except Exception:
                    vr = {"ok": False}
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
                item = {"title": title_by_url.get(u, u), "url": u, "domain": nd, "verdict": v}
                if v and v.get("trust") == "prefer":
                    prefer.append(item)
                elif v and v.get("trust") == "caution":
                    caution.append(item)
                else:
                    other.append(item)

        ranked = prefer + caution + other
        lines = [
            f"ВНИМАНИЕ: ниже ТОЛЬКО заголовки и ссылки из поисковой выдачи и оценка домена оракулом ({len(ranked)} шт.; отсеяно доменов: {len(skipped)}).",
            "Текст самих страниц ещё НЕ прочитан! Нельзя писать «подтверждено по тексту страницы», пока не вызван инструмент aurum_fetch и факт не найден в поле content ответа.",
            "",
        ]
        for idx, it in enumerate(ranked[:30], 1):
            trust_label = (it["verdict"] or {}).get("trust", "unverified")
            lines.append(f"{idx}. [{trust_label}] {it.get('title') or it['url']}\n   {it['url']}")
        if skipped:
            lines.append(f"Оракул отсеял доменов кандидатов: {len(skipped)} (не открывать их без отдельного основания; причины в поле filtered_out).")

        out = {
            "ok": bool(raw.get("ok")),
            "query": query,
            "content": "\n".join(lines),
            "candidates": ranked,
            "filtered_out": skipped,
            "search_via_browser_bridge": bridge_used,
            "text_read": False,
            "next_step": {"action": "read_selected_urls_with_aurum_fetch", "detail": "Выберите 2–4 подходящих URL из candidates и откройте их через aurum_fetch (url=..., expect={}), затем проверяйте факты по тексту content."},
                        "oracle_verified": bool(self.oracle is not None and verdict_map),
                }
        if self.report_observations and sr_report is not None:
            out["search_source_report"] = sr_report
        return out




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
                # Логический отказ (страница не открылась, поиск пуст, нужен другой канал) — это обычный
                # структурированный ответ для агента (внутри ok:false, error, next_step), а не сбой протокола MCP.
                # isError=True ставится только в ветке except при неверных параметрах или исключении.
                is_err = False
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
    from oracle_client import OracleClient, KeychainStore, PrivateFileKeyStore, default_device_keystore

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
            ks = default_device_keystore(os.path.join(os.path.expanduser("~"), ".aurum-navi-client"))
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
