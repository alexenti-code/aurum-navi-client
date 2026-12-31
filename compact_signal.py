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
