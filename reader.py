#!/usr/bin/env python3
"""Самодостаточное чтение веб-страниц клиентом Aurum Navi на чистой стандартной библиотеке.

Не зависит от `web-tools` и ничего в нём не меняет. Один вызов = одна аккуратная попытка HTTP:
- тело ответа ограничено 150 КиБ, честный User-Agent, блокировки и капчи фиксируются, а не обходятся;
- HTML приводится к чистому Markdown (заголовки, списки, абсолютные ссылки, абзацы);
- формируется паспорт факта `fact-passport-1` (verified / assumed / missing);
- возвращается наблюдение для серверного рейтинга сайтов (домен и измерения, без пути URL и без IP).
"""
from __future__ import annotations

import html as _html
import re
import ssl
import time
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse, urlsplit, urlunsplit, quote
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

from fact_passport import make_criterion, make_passport, passport_digest, snapshot_hash
from compact_signal import classify_http_response, decode_bing_redirect, normalize_domain_key

USER_AGENT = "AurumNaviClient/0.2 (+https://aurumnavi.ru/)"
SEARCH_USER_AGENT = "curl/8.0"
DEFAULT_MAX_BYTES = 150 * 1024

WAF_TOKENS = ("just a moment", "checking your browser", "cf-chl-", "access to this page has been denied")
CAPTCHA_TOKENS = ("g-recaptcha", "h-captcha", "cf-turnstile", "подтвердите, что вы не робот", "verify you are not a robot")


class MarkdownExtractor(HTMLParser):
    SKIP_TAGS = {"script", "style", "noscript", "template", "svg", "head", "title"}

    def __init__(self, base_url: str):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.skip_depth = 0
        self.parts: list[str] = []
        self.list_stack: list[dict] = []
        self.link_href: str | None = None
        self.link_parts: list[str] = []

    def _emit(self, s: str) -> None:
        if self.link_href is not None:
            self.link_parts.append(s)
        else:
            self.parts.append(s)

    def handle_starttag(self, tag, attrs):
        t = tag.lower()
        a = dict(attrs or [])
        if t in self.SKIP_TAGS:
            self.skip_depth += 1
            return
        if self.skip_depth:
            return
        if t in ("h1", "h2", "h3", "h4", "h5", "h6"):
            self._emit("\n\n" + "#" * int(t[1]) + " ")
        elif t in ("p", "div", "section", "article", "blockquote", "pre", "tr"):
            self._emit("\n\n")
        elif t in ("td", "th"):
            self._emit(" | ")
        elif t == "br":
            self._emit("\n")
        elif t in ("ul", "ol"):
            self.list_stack.append({"tag": t, "n": 0})
            self._emit("\n")
        elif t == "li":
            if self.list_stack:
                top = self.list_stack[-1]
                top["n"] += 1
                bullet = f"{top['n']}. " if top["tag"] == "ol" else "- "
                self._emit("\n" + "  " * (len(self.list_stack) - 1) + bullet)
        elif t == "a":
            href = (a.get("href") or "").strip()
            if href and not href.startswith(("javascript:", "#", "mailto:")):
                self.link_href = urljoin(self.base_url, href)
                self.link_parts = []

    def handle_endtag(self, tag):
        t = tag.lower()
        if t in self.SKIP_TAGS:
            if self.skip_depth > 0:
                self.skip_depth -= 1
            return
        if self.skip_depth:
            return
        if t in ("ul", "ol") and self.list_stack:
            self.list_stack.pop()
            self._emit("\n")
        elif t in ("h1", "h2", "h3", "h4", "h5", "h6", "p", "blockquote", "pre"):
            self._emit("\n")
        elif t == "a" and self.link_href is not None:
            txt = " ".join("".join(self.link_parts).split()).strip()
            if txt:
                self.parts.append(f"[{txt}]({self.link_href})")
            self.link_href = None
            self.link_parts = []

    def handle_data(self, data):
        if self.skip_depth:
            return
        clean = re.sub(r"[ \t\r\f\v]+", " ", data)
        self._emit(clean)

    def markdown(self) -> str:
        text = "".join(self.parts)
        lines = [ln.strip() for ln in text.splitlines()]
        out: list[str] = []
        blank = True
        for ln in lines:
            if not ln:
                if not blank:
                    out.append("")
                blank = True
            else:
                out.append(ln)
                blank = False
        return "\n".join(out).strip()


def html_to_markdown(html: str, base_url: str) -> str:
    p = MarkdownExtractor(base_url)
    try:
        p.feed(html)
        p.close()
    except Exception:
        pass
    md = p.markdown()
    if len(md) < 20:
        s = re.sub(r"<(script|style|noscript)\b.*?</\1>", " ", html, flags=re.S | re.I)
        md = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", s)).strip()
    return md


def _snippet(text: str, needle: str, radius: int = 60) -> str:
    i = text.find(needle)
    if i < 0:
        return needle[:200]
    return re.sub(r"\s+", " ", text[max(0, i - radius):i + len(needle) + radius]).strip()[:240]


def _iri_to_uri(url: str) -> str:
    """Кодирует кириллические и иные не-ASCII символы в пути и параметрах URL в UTF-8 percent-encoding."""
    try:
        url.encode("ascii")
        return url
    except UnicodeEncodeError:
        pass
    sp = urlsplit(url)
    host = sp.hostname or ""
    try:
        host_ascii = host.encode("idna").decode("ascii")
    except Exception:
        host_ascii = host
    netloc = host_ascii
    if sp.port:
        netloc += ":" + str(sp.port)
    path_enc = quote(sp.path.encode("utf-8"), safe="/%:@-._~!$&'()*+,;=")
    query_enc = quote(sp.query.encode("utf-8"), safe="=&%/?+:@,-._~")
    return urlunsplit((sp.scheme, netloc, path_enc, query_enc, ""))


def _convert_html_to_markdown(html: str, base_url: str) -> str:
    return html_to_markdown(html, base_url)


def fetch_measured(url: str, expect: dict | None = None, max_bytes: int = DEFAULT_MAX_BYTES,
                   timeout_s: float = 15.0, http_get=None, channel: str = "curl", preloaded: dict | None = None) -> dict:
    expect = dict(expect or {})
    if not isinstance(url, str) or not url.strip():
        raise ValueError("Нужен адрес сайта (URL) непустой строкой")
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        if " " in url or "/" == url[0]:
            raise ValueError("URL должен начинаться с http:// или https:// (либо это имя домена)")
        url = "https://" + url.lstrip("/")
    raw_host = (urlparse(url).hostname or "").lower().removeprefix("www.")
    try:
        host = normalize_domain_key(raw_host)
    except ValueError:
        host = raw_host
    t0 = time.monotonic()
    status, body, final_url = 0, b"", url
    headers: dict = {}
    transport_error = ""

    if preloaded is not None:
        # Тело уже получено нашим мостом браузера пользователя — здесь только классифицируем и форматируем.
        status = int(preloaded.get("status") or preloaded.get("http_status") or 0)
        body_b = preloaded.get("body")
        if body_b is None:
            body_b = str(preloaded.get("html") or preloaded.get("content") or "").encode("utf-8")
        raw_b = body_b.encode("utf-8") if isinstance(body_b, str) else bytes(body_b)
        body = raw_b[:max(max_bytes, 300 * 1024) if channel != "curl" else max_bytes]
        final_url = preloaded.get("final_url") or url
        headers = preloaded.get("headers") or {}
        if preloaded.get("latency_ms") is not None:
            t0 = time.monotonic() - max(1, int(preloaded["latency_ms"])) / 1000.0
        transport_error = str(preloaded.get("transport_error") or "")
    else:
        try:
            if http_get is not None:
                r = http_get(url, timeout_s, max_bytes, USER_AGENT)
                status = int(r.get("status") or 0)
                body = (r.get("body") or b"")[:max_bytes]
                final_url = r.get("final_url") or url
                headers = r.get("headers") or {}
            else:
                req = Request(_iri_to_uri(url), headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.7",
                                            "Accept-Language": "ru-RU,ru;q=0.9", "Accept-Encoding": "identity"})
                with urlopen(req, timeout=timeout_s) as resp:
                    status = int(resp.status)
                    final_url = resp.geturl() or url
                    headers = {k.lower(): v for k, v in (resp.headers or {}).items()}
                    body = resp.read(max_bytes + 1)[:max_bytes]
        except HTTPError as e:
            status = int(e.code)
            try:
                body = e.read(min(max_bytes, 65536))
            finally:
                e.close()
            headers = {k.lower(): v for k, v in (e.headers or {}).items()} if e.headers else {}
        except Exception as e:
            status = 0
            # Строка ошибки используется только в памяти для категории (timeout/dns/tls/network), в журнал не уходит.
            transport_error = f"{type(e).__name__} {getattr(e, 'reason', '')} {str(e)[:100]}"

    latency_ms = max(1, int((time.monotonic() - t0) * 1000))
    eff_cap = max(max_bytes, 300 * 1024) if channel != "curl" else max_bytes
    body = body[:eff_cap]
    html = body.decode("utf-8", errors="replace")
    low = html.lower()

    cls = classify_http_response(status, html, headers=headers, transport_error=transport_error,
                                 channel=channel, retry_after_s=None)
    extra_txt_len = len(str(preloaded.get("text") or "").strip()) if (preloaded and isinstance(preloaded, dict)) else 0
    if extra_txt_len >= 200 and 200 <= status < 400 and not cls["ok"] and (cls["reason_codes"] or [""])[0] in ("js_required", "empty_or_stub"):
        cls["ok"] = True
        cls["reason_codes"] = ["session_owner_ok"]
    ok = bool(cls["ok"])
    r_codes = list(cls["reason_codes"])

    has_schema = 1 if (("schema.org" in low and ("application/ld+json" in low or '"@context"' in low))
                       or ("itemtype" in low and "schema.org" in low)) else 0

    content_md = _convert_html_to_markdown(html, final_url).strip() if ok else ""
    if ok and len(content_md) < 200 and isinstance(preloaded, dict) and preloaded.get("text"):
        # Запасной путь: чистый видимый текст страницы, снятый браузером после дорисовки скриптов.
        content_md = str(preloaded["text"]).strip()[:60000]

    err_msg = None
    if not ok:
        err_map = {
            "waf_block": "Сайт показал защиту от автоматических программ (WAF)",
            "http_403": "Сайт ответил «доступ запрещён» (HTTP 403)",
            "captcha": "Сайт потребовал проверку «вы не робот»",
            "login_redirect": "Страница требует входа в аккаунт владельца",
            "http_429": "Сайт просит снизить частоту запросов (HTTP 429)",
            "timeout": "Время ожидания ответа от сайта истекло",
            "dns_error": "Не удалось найти сетевой адрес сайта (ошибка DNS)",
            "tls_error": "Ошибка проверки защищённого соединения сайта",
            "geo_block": "Сайт недоступен из текущего региона",
        }
        code0 = r_codes[0] if r_codes else "http_error"
        err_msg = err_map.get(code0, f"Страница не дала читаемого текста этим способом ({code0}, HTTP {status})")

    criteria = {
        "page_readable": (
            make_criterion("verified", value=True, evidence=f"HTTP {status}, {len(body)} байт")
            if ok else make_criterion("missing", note=err_msg or "читаемый контент не получен")
        )
    }
    norm_content = re.sub(r"[\s\u00a0\u202f]+", " ", content_md)
    for k, needle in expect.items():
        needle = str(needle)
        norm_needle = re.sub(r"[\s\u00a0\u202f]+", " ", needle).strip()
        if ok and norm_needle and norm_needle in norm_content:
            criteria[str(k)[:60]] = make_criterion("verified", value=needle, evidence=_snippet(content_md, needle))
        else:
            criteria[str(k)[:60]] = make_criterion("missing", note="ожидаемая строка не найдена в полученном тексте")

    passport = make_passport(
        source_url=url, criteria=criteria, collector="aurum-navi-client",
        method_version=f"client-0.2-{cls['channel']}", snapshot_sha256=snapshot_hash(body),
        extra_facts={"http_status": status, "latency_ms": latency_ms, "channel": cls["channel"]},
    )
    observation = {
        "domain": host, "channel": cls["channel"], "ok": bool(ok), "http_status": status,
        "latency_ms": latency_ms, "bytes_read": len(body), "has_schema_org": has_schema,
        "reason_codes": r_codes,
    }

    next_step = None
    if not ok:
        if cls["suggested_channel"] == "session_owner":
            next_step = {"action": "try_session_owner",
                         "detail": "Открыть страницу в личном браузере владельца (наш мост-расширение или вручную) или выбрать другой источник; капчу не обходить автоматически."}
        elif cls["suggested_channel"] in ("browser_local", "engine_b"):
            next_step = {"action": "try_browser_channel",
                         "detail": "Попробовать чтение через браузер или движок страниц (без обхода защит) либо другой источник."}
        else:
            next_step = {"action": "try_alternative_source", "detail": err_msg or "Страница недоступна этой ступенью."}

    return {
        "ok": ok, "content": content_md if ok else "",
        "passport": passport, "passport_sha256": passport_digest(passport),
        "facts": {"http_status": status, "latency_ms": latency_ms, "bytes": len(body), "has_schema_org": bool(has_schema)},
        "error": ({"code": (r_codes[0] if r_codes else "http_error"), "message": err_msg} if not ok else None),
        "suggested_channel": cls["suggested_channel"],
        "min_interval_ms": cls["min_interval_ms"],
        "next_step": next_step,
        "observation": observation,
    }


def _decode_ddg(href: str) -> str:
    from urllib.parse import urlsplit, parse_qs, unquote
    h = _html.unescape(href or "")
    if h.startswith("//"):
        h = "https:" + h
    try:
        q = parse_qs(urlsplit(h).query)
        if "uddg" in q and q["uddg"]:
            return unquote(q["uddg"][0])
    except Exception:
        pass
    return h


def _query_relevance_share(query: str, items: list[tuple[str, str]]) -> float:
    """Доля результатов, где в заголовке или адресе встречается хотя бы одно значимое слово запроса (>=4 символов)."""
    words = [w.lower() for w in re.findall(r"[A-Za-zА-Яа-яЁё0-9]{4,}", query or "")]
    words = [w for w in words if w not in ("цена", "купить", "сайт", "лучш", "Москв".lower())][:6]
    if not words or not items:
        return 1.0 if items else 0.0
    hits = 0
    for title, link in items:
        blob = (title + " " + link).lower()
        if any(w in blob for w in words):
            hits += 1
    return hits / max(1, min(len(items), 10))


def search_query(query: str, max_chars: int = 12000, timeout_s: float = 15.0, http_get=None) -> dict:
    """Лёгкий HTTP-поиск с защитой от фальшивой выдачи-заглушки (Bing-обманка отдаёт посторонние ссылки).

    Релевантная выдача проверяется по совпадению слов запроса; нерелевантная страница НЕ выдаётся за успех.
    Основной канал поиска для пользователя — браузерный мост (см. mcp_server.tool_search).
    """
    from urllib.parse import quote_plus, quote
    engines = [
        ("bing", f"https://www.bing.com/search?q={quote(query)}&mkt=ru-RU&setlang=ru"),
        ("duckduckgo", f"https://html.duckduckgo.com/html/?q={quote_plus(query)}"),
    ]
    last_res = None
    irrelevant_seen = False
    for eng_name, u in engines:
        t0 = time.monotonic()
        st, b, hdrs = 0, b"", {}
        terr = ""
        try:
            if http_get is not None:
                r = http_get(u, timeout_s, DEFAULT_MAX_BYTES, SEARCH_USER_AGENT)
                st, b = int(r.get("status") or 0), (r.get("body") or b"")
                hdrs = r.get("headers") or {}
            else:
                req = Request(u, headers={"User-Agent": SEARCH_USER_AGENT, "Accept-Encoding": "identity",
                                          "Accept-Language": "ru-RU,ru;q=0.9,en;q=0.8"})
                with urlopen(req, timeout=timeout_s) as resp:
                    st, b = int(resp.status), resp.read(DEFAULT_MAX_BYTES)
                    hdrs = {k.lower(): v for k, v in (resp.headers or {}).items()}
        except HTTPError as e:
            st = int(e.code)
            try:
                b = e.read(65536)
            finally:
                e.close()
        except Exception as e:
            st = 0
            terr = f"{type(e).__name__} {getattr(e, 'reason', '')} {str(e)[:80]}"

        latency_ms = max(1, int((time.monotonic() - t0) * 1000))
        txt = b.decode("utf-8", errors="replace") if b else ""
        items: list[tuple[str, str]] = []

        if eng_name == "bing":
            blocks = re.findall(r'<li\b[^>]*class\s*=\s*["\'][^"\']*\bb_algo\b[^"\']*["\'][^>]*>(.*?)</li>', txt, re.S | re.I)
            for blk in blocks:
                m = re.search(r'<h2\b[^>]*>\s*<a\b[^>]*href\s*=\s*["\']([^"\']+)["\'][^>]*>(.*?)</a>', blk, re.S | re.I)
                if not m:
                    continue
                real = decode_bing_redirect(m.group(1))
                title = _html.unescape(re.sub(r"<[^>]+>", "", m.group(2))).strip()
                if real.startswith(("http://", "https://")) and not any(x in real.lower() for x in ("bing.com", "microsoft.com")):
                    items.append((title, real))
                if len(items) >= 15:
                    break
        else:
            for href in re.findall(r'class="result__a"[^>]*href="([^"]+)"', txt):
                href = _decode_ddg(href)
                if href.startswith("http") and "duckduckgo.com" not in href.lower():
                    items.append(("", href))
                if len(items) >= 15:
                    break

        share = _query_relevance_share(query, items)
        serp_ok = (st == 200 and len(items) >= 3 and share >= 0.2)
        cls = classify_http_response(st, txt, headers=hdrs, transport_error=terr, channel="curl")
        search_host = "bing.com" if eng_name == "bing" else "duckduckgo.com"

        if serp_ok:
            r_codes = ["curl_ok"]
        elif st == 200 and items and share < 0.2:
            r_codes = ["search_irrelevant_serp"]
            irrelevant_seen = True
        elif st == 200 and not items:
            r_codes = ["empty_or_stub"]
        else:
            r_codes = [c for c in cls["reason_codes"] if c != "curl_ok"] or [f"search_http_{st}"]

        obs = {
            "domain": search_host, "channel": "curl", "ok": bool(serp_ok),
            "http_status": st, "latency_ms": latency_ms, "bytes_read": len(b),
            "has_schema_org": 0, "reason_codes": r_codes,
        }
        links = [link for _, link in items] if serp_ok else []
        titles = [t for t, _ in items] if serp_ok else []
        lines = []
        if serp_ok:
            for i, link in enumerate(links):
                t = titles[i] if i < len(titles) and titles[i] else link
                lines.append(f"{t}\n{link}")
        content = "\n\n".join(lines)[:max_chars]
        passport = make_passport(
            source_url=u,
            criteria={"search_links_found": make_criterion("verified" if serp_ok else "missing", value=len(links) if serp_ok else None)},
            collector="aurum-navi-client", extra_facts={"http_status": st, "search_engine": eng_name},
        )
        err_code = None
        if not serp_ok:
            err_code = "search_irrelevant_serp" if (st == 200 and items and share < 0.2) else f"search_http_{st}"
        last_res = {
            "ok": serp_ok, "content": content, "links": links, "titles": titles, "search_engine": eng_name,
            "passport": passport,
            "error": None if serp_ok else {"code": err_code, "message": f"Поиск {eng_name}: HTTP {st}, релевантных ссылок {len(links)}"},
            "next_step": None if serp_ok else {"action": "use_browser_search_or_known_domain",
                        "detail": "Поисковик отбил автоматический запрос или вернул нерелевантную выдачу. Включите мост браузера для поиска в вашем браузере или откройте известный домен напрямую через aurum_fetch."},
            "observation": obs,
        }
        if serp_ok:
            return last_res
    if last_res and irrelevant_seen and not last_res.get("ok"):
        last_res["observation"]["reason_codes"] = ["search_irrelevant_serp"]
        last_res["error"] = {"code": "search_irrelevant_serp", "message": "Поисковик отдал нерелевантную выдачу-заглушку (ссылки не по теме запроса). Открытие таких ссылок отклонено."}
    return last_res or {"ok": False, "content": "", "links": [], "passport": None, "error": {"code": "search_unreachable", "message": "поиск недоступен"}, "next_step": None}


def build_response(mode: str, query: str, expect: dict | None = None, need: str = "", max_chars: int = 12000,
                   channel: str = "curl", preloaded: dict | None = None, **kwargs) -> dict:
    """Адаптер под интерфейс `AurumMCPTools` (поле observation сохраняется для отправки на сервер)."""
    if mode == "fetch":
        r = fetch_measured(query, expect=expect or {}, timeout_s=20.0, channel=channel, preloaded=preloaded)
        r["content"] = (r["content"] or "")[:max_chars]
        return r
    if mode == "search":
        return search_query(query, max_chars=max_chars)
    raise ValueError(f"unknown mode {mode!r}")
