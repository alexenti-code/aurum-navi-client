#!/usr/bin/env python3
"""Самодостаточное чтение веб-страниц клиентом Aurum Navi на чистой стандартной библиотеке.

Не зависит от `web-tools` и ничего в нём не меняет. Один вызов = одна аккуратная попытка HTTP:
- тело ответа ограничено 150 КиБ, честный User-Agent, блокировки и капчи фиксируются, а не обходятся;
- HTML приводится к чистому Markdown (заголовки, списки, абсолютные ссылки, абзацы);
- формируется паспорт факта `fact-passport-1` (verified / assumed / missing);
- возвращается наблюдение для серверного рейтинга сайтов (домен и измерения, без пути URL и без IP).
"""
from __future__ import annotations

import re
import ssl
import time
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

from fact_passport import make_criterion, make_passport, passport_digest, snapshot_hash

USER_AGENT = "AurumNaviClient/0.1 (+https://aurumnavi.ru/)"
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


def fetch_measured(url: str, expect: dict | None = None, max_bytes: int = DEFAULT_MAX_BYTES,
                   timeout_s: float = 15.0, http_get=None) -> dict:
    expect = dict(expect or {})
    if not isinstance(url, str) or not url.startswith(("http://", "https://")):
        raise ValueError("URL должен начинаться с http:// или https://")
    host = (urlparse(url).hostname or "").lower().removeprefix("www.")
    t0 = time.monotonic()
    status, body, final_url = 0, b"", url
    err_code = err_msg = None

    try:
        if http_get is not None:
            r = http_get(url, timeout_s, max_bytes, USER_AGENT)
            status = int(r.get("status") or 0)
            body = (r.get("body") or b"")[:max_bytes]
            final_url = r.get("final_url") or url
        else:
            req = Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.7",
                                        "Accept-Encoding": "identity"})
            with urlopen(req, timeout=timeout_s) as resp:
                status = int(resp.status)
                final_url = resp.geturl() or url
                body = resp.read(max_bytes + 1)[:max_bytes]
    except HTTPError as e:
        status = int(e.code)
        try:
            body = e.read(min(max_bytes, 65536))
        finally:
            e.close()
        err_code, err_msg = f"http_{status}", f"HTTP {status}"
    except (URLError, TimeoutError, ssl.SSLError, OSError) as e:
        status = 0
        err_code, err_msg = "network_error", f"Ошибка сети или TLS ({type(e).__name__})"

    latency_ms = max(1, int((time.monotonic() - t0) * 1000))
    body = body[:max_bytes]
    html = body.decode("utf-8", errors="replace")
    low = html.lower()
    waf = any(w in low for w in WAF_TOKENS)
    captcha = any(c in low for c in CAPTCHA_TOKENS)
    has_schema = 1 if ("schema.org" in low or "application/ld+json" in low) else 0

    if not err_code and waf:
        err_code, err_msg = "waf_block", "Страница защиты от ботов"
    elif not err_code and captcha:
        err_code, err_msg = "captcha", "Требуется капча"

    content_md = html_to_markdown(html, final_url) if body else ""
    ok = bool(200 <= status < 400 and not err_code and len(content_md) >= 20)

    criteria = {
        "page_readable": (
            make_criterion("verified", value=True, evidence=f"HTTP {status}, {len(body)} байт")
            if ok else make_criterion("missing", note=err_msg or "читаемый контент не получен")
        )
    }
    for k, needle in expect.items():
        needle = str(needle)
        if ok and needle and needle in content_md:
            criteria[str(k)[:60]] = make_criterion("verified", value=needle, evidence=_snippet(content_md, needle))
        else:
            criteria[str(k)[:60]] = make_criterion("missing", note="ожидаемая строка не найдена в полученном тексте")

    passport = make_passport(
        source_url=url, criteria=criteria, collector="aurum-navi-client",
        method_version="client-0.1-curl", snapshot_sha256=snapshot_hash(body),
        extra_facts={"http_status": status, "latency_ms": latency_ms, "channel": "curl"},
    )

    r_codes = []
    if err_code == "waf_block":
        r_codes.append("waf_block")
    elif err_code == "captcha":
        r_codes.append("captcha")
    elif status in (403, 429):
        r_codes.append(f"http_{status}")
    elif ok:
        r_codes.append("curl_ok")
    else:
        r_codes.append("http_error")

    # Канал в наблюдении — тот, которым реально делали измерение (здесь curl).
    observation = {
        "domain": host, "channel": "curl", "ok": ok, "http_status": status,
        "latency_ms": latency_ms, "bytes_read": len(body), "has_schema_org": has_schema,
        "reason_codes": r_codes,
    }

    next_step = None
    if not ok:
        if err_code in ("waf_block", "captcha") or status in (403, 429):
            next_step = {"action": "try_browser_channel", "detail": "Открыть страницу через легитимный локальный браузер (без обхода капчи автоматически) или выбрать другой источник."}
        else:
            next_step = {"action": "try_alternative_source", "detail": err_msg or "Страница недоступна этой ступенью."}

    return {
        "ok": ok, "content": content_md if ok else "",
        "passport": passport, "passport_sha256": passport_digest(passport),
        "facts": {"http_status": status, "latency_ms": latency_ms, "bytes": len(body), "has_schema_org": bool(has_schema)},
        "error": ({"code": err_code or "http_error", "message": err_msg} if not ok else None),
        "next_step": next_step,
        "observation": observation,
    }


def search_query(query: str, max_chars: int = 12000, timeout_s: float = 15.0, http_get=None) -> dict:
    """Один поисковый запрос к открытому HTML-интерфейсу DuckDuckGo (при блокировке — честный отказ)."""
    from urllib.parse import quote_plus
    u = f"https://html.duckduckgo.com/html/?q={quote_plus(query)}"
    try:
        if http_get is not None:
            r = http_get(u, timeout_s, DEFAULT_MAX_BYTES, USER_AGENT)
            st, b = int(r.get("status") or 0), (r.get("body") or b"")
        else:
            req = Request(u, headers={"User-Agent": USER_AGENT, "Accept-Encoding": "identity"})
            with urlopen(req, timeout=timeout_s) as resp:
                st, b = int(resp.status), resp.read(DEFAULT_MAX_BYTES)
    except Exception as e:
        return {"ok": False, "content": "", "passport": None, "error": {"code": "search_unreachable", "message": type(e).__name__}, "next_step": None}
    txt = b.decode("utf-8", errors="replace") if st == 200 else ""
    links = []
    for l in re.findall(r'class="result__a"[^>]*href="([^"]+)"', txt):
        if l.startswith("//"):
            l = "https:" + l
        if l.startswith("http") and l not in links:
            links.append(l)
    ok = len(links) >= 3
    passport = make_passport(
        source_url=u,
        criteria={"search_links_found": make_criterion("verified" if ok else "missing", value=len(links) if ok else None)},
        collector="aurum-navi-client", extra_facts={"http_status": st},
    )
    return {"ok": ok, "content": "\n".join(links)[:max_chars] if ok else "", "passport": passport,
            "error": None if ok else {"code": "search_blocked_or_empty", "message": f"HTTP {st}, ссылок {len(links)}"}, "next_step": None}


def build_response(mode: str, query: str, expect: dict | None = None, need: str = "", max_chars: int = 12000, **kwargs) -> dict:
    """Адаптер под интерфейс `AurumMCPTools` (поля совпадают с JSON-CLI ядра)."""
    if mode == "fetch":
        r = fetch_measured(query, expect=expect or {}, timeout_s=20.0)
        r["content"] = (r["content"] or "")[:max_chars]
        r.pop("observation", None)
        return r
    if mode == "search":
        return search_query(query, max_chars=max_chars)
    raise ValueError(f"unknown mode {mode!r}")
