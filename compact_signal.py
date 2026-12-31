#!/usr/bin/env python3
"""Компактная строка статистики подписчика и словарь кодов Aurum Navi (словарь версии 1).

Формат строки: <домен>=step:q:code:ms:kb:ai:flags
Пример: cian.ru=2:14:1:1850:42:38:1
"""
import re

DICT_VERSION = 1

STEP_CODES = {1: "curl", 2: "webbridge", 3: "engine_b", 4: "browser_yandex", 5: "official_api", 6: "curl_bing", 7: "curl_ddg"}
STEP_TO_CODE = {v: k for k, v in STEP_CODES.items()}

CODE_NAMES = {
    0: "ok", 1: "captcha", 2: "waf_block", 3: "http_403", 4: "http_404", 5: "http_429", 6: "http_5xx",
    7: "js_required", 8: "empty_or_stub", 9: "timeout", 10: "network_error", 11: "login_redirect",
    12: "relevant_mismatch", 13: "form_filter_ok", 14: "form_filter_fail", 15: "human_needed", 16: "polite_refused",
}
CODE_TO_NUM = {v: k for k, v in CODE_NAMES.items()}

FLAG_BITS = {
    1: "auth_session",        # проверка с активной сессией кабинета (сами куки не передаются)
    2: "from_server_rules",   # применён маршрут из серверных правил
    4: "verified_card",       # исход подтверждён в карточке, а не только HTTP 200
    8: "after_retry_after",   # шаг выполнен после соблюдения срока Retry-After
}

CATEGORY_CODES = {
    1: "marketplace", 2: "realty", 3: "classifieds", 4: "finance_bank", 5: "gov_service",
    6: "transport_travel", 7: "food_delivery", 8: "reference", 9: "media_news",
    10: "community_forum", 11: "dev_docs", 12: "hosting_domain",
}

_NUM_RE = re.compile(r"^[0-9]{1,7}$")
POS_NAMES = ("step", "q", "code", "ms", "kb", "ai", "flags")
LIMITS = {
    "step": (1, max(STEP_CODES.keys())),
    "q": (0, 100000),
    "code": (0, max(CODE_NAMES.keys())),
    "ms": (0, 300000),
    "kb": (0, 51200),
    "ai": (0, 100),
    "flags": (0, 15),
}


def normalize_domain_key(raw):
    """Приводит домен (включая кириллический сайт.рф) к каноническому ASCII/punycode-ключу реестра."""
    s = str(raw or "").strip().lower()
    s = re.sub(r"^[a-z]+://", "", s)
    if "@" in s.split("/")[0]:
        s = s.split("@", 1)[1]
    s = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].split(":", 1)[0].strip(".")
    if s.startswith("www."):
        s = s[4:]
    if not s:
        raise ValueError("пустой домен")
    try:
        ascii_dom = s.encode("idna").decode("ascii").lower()
    except UnicodeError as e:
        raise ValueError("домен не кодируется в punycode") from e
    if ascii_dom.replace(".", "").isdigit():
        raise ValueError("домен не должен быть IP-адресом")
    labels = ascii_dom.split(".")
    if len(labels) < 2 or any(not l or len(l) > 63 for l in labels):
        raise ValueError("некорректная структура домена")
    if len(ascii_dom) > 190 or not re.match(r"^[a-z0-9.-]+$", ascii_dom):
        raise ValueError("недопустимый домен")
    return ascii_dom


def compute_ai_score(code_num, relevant_ok, text_share, has_structure, human_help):
    """Детерминированный индекс ИИ-френдли 0..100 (кодом, без вызова модели)."""
    score = 0
    if code_num in (0, 13):
        score += 30
    if relevant_ok:
        score += 25
    if text_share is None:
        score += 15 if has_structure else 8
    elif text_share >= 0.20:
        score += 20
    elif text_share >= 0.05:
        score += 10
    if has_structure:
        score += 15
    if not human_help:
        score += 10
    return max(0, min(100, score))


def encode_signal(domain, step, q, code, ms, byte_count, ai, flags=0):
    dom = normalize_domain_key(domain)
    step_code = STEP_TO_CODE[step] if isinstance(step, str) else int(step)
    code_num = CODE_TO_NUM[code] if isinstance(code, str) else int(code)
    fields = {
        "step": step_code, "q": int(q), "code": code_num,
        "ms": int(round(int(ms), -1)) if int(ms) >= 100 else int(ms),
        "kb": max(0, int(byte_count) // 1024), "ai": int(ai), "flags": int(flags),
    }
    parts = []
    for name in POS_NAMES:
        v = fields[name]
        lo, hi = LIMITS[name]
        if not (lo <= v <= hi):
            raise ValueError(f"{name} вне диапазона [{lo},{hi}]: {v}")
        parts.append(str(v))
    return dom + "=" + ":".join(parts)


def decode_signal(line):
    if not isinstance(line, str) or line.count("=") != 1:
        raise ValueError("строка должна содержать ровно один '='")
    dom_part, nums_part = line.split("=", 1)
    if any(c in line for c in (" ", "\t", "\n", "\r")):
        raise ValueError("пробелы или переносы в строке не допускаются")
    dom = normalize_domain_key(dom_part)
    nums = nums_part.split(":")
    if len(nums) != len(POS_NAMES):
        raise ValueError(f"ожидается {len(POS_NAMES)} чисел через ':', получено {len(nums)}")
    values = {}
    for name, token in zip(POS_NAMES, nums):
        if not _NUM_RE.match(token):
            raise ValueError(f"{name}: ожидается число, получено {token!r}")
        v = int(token)
        lo, hi = LIMITS[name]
        if not (lo <= v <= hi):
            raise ValueError(f"{name} вне диапазона [{lo},{hi}]")
        values[name] = v
    out = {"domain": dom, "dict_ver": DICT_VERSION}
    out.update(values)
    return out


def explain_signal(line, rule_ver=None, ticket=None):
    d = decode_signal(line)
    return {
        "raw_line": line,
        "domain": d["domain"],
        "step": STEP_CODES[d["step"]],
        "requests_in_window": d["q"],
        "outcome": CODE_NAMES[d["code"]],
        "duration_ms": d["ms"],
        "size_kb": d["kb"],
        "ai_friendliness": d["ai"],
        "flags": [label for bit, label in FLAG_BITS.items() if d["flags"] & bit],
        "rule_ver": rule_ver,
        "ticket_present": bool(ticket),
    }


# ── Единый контур измерений и маршрутизации (клиент, расширение, MCP, сервер) ──

CANONICAL_CHANNELS = ("curl", "engine_b", "browser_local", "session_owner", "official_api")

_TEST_HOSTS = {"localhost", "example.com", "example.org", "example.net"}
_WAF_BODY_TOKENS = (
    "just a moment", "checking your browser", "cf-chl-", "attention required",
    "access to this page has been denied", "cian_waf_block", "enable javascript and cookies to continue",
)
_CAPTCHA_BODY_TOKENS = (
    "g-recaptcha", "h-captcha", "cf-turnstile", "подтвердите, что вы не робот",
    "verify you are not a robot", "smart-token",
)
_GEO_BODY_TOKENS = ("not available in your country", "unavailable for legal reasons", "не доступен в вашей стране")

_TAG_STRIP_RX = re.compile(r"<(script|style|noscript|template|svg)\b.*?</\1>|<[^>]+>", re.S | re.I)
_PASSWORD_INPUT_RX = re.compile(r'<input[^>]+type=["\']?password', re.I)
_SCRIPT_RX = re.compile(r"<script\b", re.I)


def canonical_channel(raw_tool):
    """Приводит любое старое имя ступени к одному из 5 канонических каналов — одинаково для успеха и отказа."""
    s = str(raw_tool or "").strip().lower()
    if not s:
        return "curl"
    if s in CANONICAL_CHANNELS:
        return s
    if "official_api" in s or s.startswith("api") or "официаль" in s:
        return "official_api"
    if "engine_b" in s or "webbridgeb" in s or "движок_b" in s or "headless" in s:
        return "engine_b"
    if "браузер" in s or "webbridge" in s or "browser" in s or "chrome" in s:
        return "session_owner"
    if "curl" in s or "bing" in s or "duckduckgo" in s or "ddg" in s or "search" in s:
        return "curl"
    return "curl"


def domain_of_target(target):
    """Достаёт чистый домен из адреса (или возвращает '' для поискового запроса — текст запроса не сохраняется)."""
    from urllib.parse import urlsplit
    s = str(target or "").strip()
    if "://" not in s:
        return ""
    try:
        h = (urlsplit(s).hostname or "").lower().rstrip(".")
        if h.startswith("www."):
            h = h[4:]
        return normalize_domain_key(h) if h and not h.replace(".", "").isdigit() else ""
    except Exception:
        return ""


def is_test_target(target, env=None):
    """True для тестовых запусков и служебных/несуществующих доменов, чтобы тесты не портили рейтинг."""
    import os
    env = os.environ if env is None else env
    if str(env.get("AURUM_TEST_RUN") or env.get("WEBTOOLS_TEST_RUN") or "").lower() in ("1", "true", "yes"):
        return True
    d = domain_of_target(target)
    if not d:
        return False
    if d in _TEST_HOSTS or d.endswith((".invalid", ".test", ".localhost")):
        return True
    if d.startswith("net-takogo-saita") or d.endswith(".example"):
        return True
    return False


def visible_text_len(html_text):
    cleaned = _TAG_STRIP_RX.sub(" ", str(html_text or ""))
    return len(" ".join(cleaned.split()))


def classify_http_response(status, text="", headers=None, transport_error="", channel="curl",
                           min_text_chars=120, retry_after_s=None):
    """Единая классификация результата чтения страницы для любого канала.

    Возвращает dict:
      ok — удалось ли получить читаемый текст ЭТИМ каналом;
      http_status — реальный HTTP-код (0, если ответа HTTP не было);
      channel — канал, которым реально измеряли (один из 5 канонических);
      reason_codes — короткие машинные коды без URL и поисковых фраз;
      suggested_channel — куда перейти агенту дальше (403/WAF/капча/вход -> session_owner);
      min_interval_ms — рекомендованная пауза к домену;
      url_level — True, если проблема относится к конкретному адресу страницы или локальной отсрочке,
                  а не к сайту целиком (такие измерения не портят рейтинг домена).
    """
    ch = canonical_channel(channel)
    st = max(0, min(599, int(status or 0)))
    hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    body = str(text or "")
    low = body.lower()
    terr = str(transport_error or "").lower()

    tlen = visible_text_len(body)
    waf_hdr = bool(hdrs.get("cf-mitigated")) or ("cloudflare" in hdrs.get("server", "").lower() and st in (403, 503))
    waf_body = any(t in low for t in _WAF_BODY_TOKENS)
    waf = waf_hdr or waf_body
    captcha = any(t in low for t in _CAPTCHA_BODY_TOKENS)
    login_wall = bool(_PASSWORD_INPUT_RX.search(body)) and tlen < 1500
    scripts_n = len(_SCRIPT_RX.findall(low))

    base = {
        "http_status": st, "channel": ch, "ok": False, "reason_codes": [],
        "suggested_channel": ch, "min_interval_ms": 1200, "url_level": False,
    }

    if st == 0:
        base["min_interval_ms"] = 1500
        if "вежливост" in terr or "cooldown" in terr or "polite" in terr:
            base["reason_codes"] = ["polite_refused"]
            base["url_level"] = True
            base["min_interval_ms"] = max(3000, int(retry_after_s or 3) * 1000)
            base["suggested_channel"] = ch
        elif "timeout" in terr or "timed out" in terr:
            base["reason_codes"] = ["timeout"]
            base["suggested_channel"] = "browser_local" if ch == "curl" else ch
            base["min_interval_ms"] = 5000
        elif "gaierror" in terr or "dns" in terr or "name or service not known" in terr or "nodename" in terr:
            base["reason_codes"] = ["dns_error"]
            base["suggested_channel"] = "browser_local" if ch == "curl" else ch
        elif "ssl" in terr or "certificate" in terr or "tls" in terr:
            base["reason_codes"] = ["tls_error"]
            base["suggested_channel"] = "browser_local" if ch == "curl" else ch
        else:
            base["reason_codes"] = ["network_error"]
            base["suggested_channel"] = "browser_local" if ch == "curl" else ch
        return base

    if 200 <= st < 400:
        if waf:
            base.update({"reason_codes": ["waf_block"], "suggested_channel": "session_owner", "min_interval_ms": 5000})
        elif captcha:
            base.update({"reason_codes": ["captcha"], "suggested_channel": "session_owner", "min_interval_ms": 5000})
        elif login_wall:
            base.update({"reason_codes": ["login_redirect"], "suggested_channel": "session_owner", "min_interval_ms": 2000})
        elif tlen >= min_text_chars or (ch != "curl" and tlen >= 40):
            ok_code = "curl_ok" if ch == "curl" else ("session_owner_ok" if ch == "session_owner" else "ok")
            base.update({"ok": True, "reason_codes": [ok_code], "suggested_channel": ch})
        elif scripts_n >= 3:
            base.update({"reason_codes": ["js_required"], "suggested_channel": "engine_b" if ch == "curl" else ch, "min_interval_ms": 2000})
        else:
            base.update({"reason_codes": ["empty_or_stub"], "suggested_channel": "browser_local" if ch == "curl" else ch, "url_level": True})
        return base

    if st == 403:
        code = "waf_block" if waf else "http_403"
        base.update({"reason_codes": [code], "suggested_channel": "session_owner", "min_interval_ms": 5000})
        return base
    if st == 429:
        ms = max(10000, int(retry_after_s or 0) * 1000)
        base.update({"reason_codes": ["http_429"], "suggested_channel": ch if ch != "curl" else "session_owner", "min_interval_ms": ms})
        return base
    if st == 451 or any(t in low for t in _GEO_BODY_TOKENS):
        base.update({"reason_codes": ["geo_block"], "suggested_channel": "session_owner", "min_interval_ms": 5000})
        return base
    if st in (404, 410):
        # Ненайденная страница — свойство конкретного URL, а не недоверие к сайту целиком.
        code = "http_404" if st == 404 else "http_410"
        base.update({"reason_codes": [code], "suggested_channel": "curl" if ch == "curl" else ch, "url_level": True})
        return base
    if st in (408, 504):
        base.update({"reason_codes": ["timeout"], "suggested_channel": "browser_local", "min_interval_ms": 5000})
        return base
    if st >= 500:
        ms = max(5000, int(retry_after_s or 0) * 1000)
        base.update({"reason_codes": ["http_5xx"], "suggested_channel": "browser_local", "min_interval_ms": ms})
        return base
    base.update({"reason_codes": ["http_%d" % st], "suggested_channel": "browser_local" if ch == "curl" else ch})
    return base


def decode_bing_redirect(href, base_url="https://www.bing.com/"):
    """Раскодирует ссылку-переадресацию Bing (/ck/a?...&u=a1...) в настоящий адрес сайта."""
    from urllib.parse import urljoin, urlsplit, parse_qs
    import base64, html as _html
    try:
        full = urljoin(base_url, _html.unescape(str(href or "")))
        u = urlsplit(full)
        if u.netloc.lower().endswith("bing.com") and u.path.startswith("/ck/"):
            q = parse_qs(u.query or "")
            raw = (q.get("u") or [""])[0]
            if raw.startswith("a1"):
                token = raw[2:]
                pad = "=" * (-len(token) % 4)
                real = base64.urlsafe_b64decode(token + pad).decode("utf-8")
                if real.startswith(("http://", "https://")):
                    return real
        return full
    except Exception:
        return str(href or "")
