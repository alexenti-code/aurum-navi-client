#!/usr/bin/env python3
"""Математическая модель Aurum Passport v2 (спецификация 03, версия с PTS_cap, архетипами и статусами).

Все функции чистые и детерминированные: вход — агрегированные метрики за окно, без URL,
поисковых фраз и IP. Статус подписчика и выдача токенов решаются сервером по этим числам.
"""
from __future__ import annotations

import math

# Потолки PTS по типу ключа (спецификация v2 раздел 2).
PTS_CAP_HARDWARE = 100.0
PTS_CAP_SOFTWARE = 35.0

# Уровни сертификата: (имя, минимальный PTS, минимальный стаж в днях).
TIER_THRESHOLDS = (
    ("gold_veteran", 85.0, 180),
    ("established", 60.0, 60),
    ("verified_active", 30.0, 15),
    ("newcomer", 0.0, 0),
)

# Рабочие часы 09:00–20:00 UTC — биты 9..19 включительно.
WORK_HOURS_MASK = sum(1 << h for h in range(9, 20))


def s_age_score(tenure_days: float) -> float:
    d = max(0.0, float(tenure_days))
    return 100.0 * min(1.0, math.log1p(d) / math.log1p(365))


def s_density_score(qualified_days_window: int, tenure_days: int) -> float:
    w = min(90, max(1, int(tenure_days)))
    ratio = float(qualified_days_window) / (0.70 * w)
    return 100.0 * min(1.0, max(0.0, ratio))


def d_diversity_score(unique_domains: int, total_requests: int) -> float:
    """Нормированная мера разнообразия в человеческом коридоре [0.15 .. 0.85].

    Внутри коридора балл равен 1.0; к краям 0 (долбление одного сайта) и 1 (100% уникальных
    доменов без повторов, как при переборе словаря) значение линейно убывает до 0.
    """
    total = max(0, int(total_requests))
    if total == 0:
        return 0.0
    r = max(0.0, min(1.0, float(unique_domains) / total))
    return max(0.0, min(1.0, r / 0.15, (1.0 - r) / 0.15))


def s_liveness_score(hours_mask_30d: int, unique_domains_30d: int, total_requests_30d: int) -> tuple[float, float, float]:
    """Возвращает (S_liveness, H_spread, D_diversity)."""
    pop = int(hours_mask_30d).bit_count()
    h_spread = min(1.0, pop / 10.0)
    d_div = d_diversity_score(unique_domains_30d, total_requests_30d)
    return 100.0 * (0.50 * h_spread + 0.50 * d_div), h_spread, d_div


def compute_pts(
    *,
    tenure_days: int,
    qualified_days_window: int,
    hours_mask_30d: int,
    unique_domains_30d: int,
    total_requests_30d: int,
    m_integrity: float = 1.0,
    hardware_backed: bool = False,
    probation: bool = False,
) -> dict:
    """Полный расчёт PTS по спецификации v2 с жёстким потолком ключа и карантином.

    Карантин (`probation`) уменьшает итоговый PTS на 50% до снятия карантина.
    """
    s_age = s_age_score(tenure_days)
    s_den = s_density_score(qualified_days_window, tenure_days)
    s_liv, h_sp, d_div = s_liveness_score(hours_mask_30d, unique_domains_30d, total_requests_30d)
    m_int = max(0.0, min(1.0, float(m_integrity)))
    raw = (0.40 * s_age + 0.35 * s_den + 0.25 * s_liv) * m_int
    rounded = round(raw, 1)
    cap = PTS_CAP_HARDWARE if hardware_backed else PTS_CAP_SOFTWARE
    pts = min(cap, rounded)
    if probation:
        pts = round(pts * 0.5, 1)
    pts = max(0.0, min(100.0, round(pts, 1)))
    tier = assign_tier(pts, int(tenure_days))
    return {
        "pts": pts,
        "tier": tier,
        "pts_cap": cap,
        "s_age": round(s_age, 2),
        "s_density": round(s_den, 2),
        "s_liveness": round(s_liv, 2),
        "h_spread": round(h_sp, 4),
        "d_diversity": round(d_div, 4),
        "m_integrity": round(m_int, 4),
        "probation": bool(probation),
    }


def assign_tier(pts: float, tenure_days: int) -> str:
    """Присваивает высший уровень, чьи пороги по PTS и стажу выполнены одновременно."""
    for name, min_pts, min_days in TIER_THRESHOLDS:
        if float(pts) >= min_pts and int(tenure_days) >= min_days:
            return name
    return "newcomer"


def longest_sleep_hours_in_day(mask_24bit: int) -> int:
    """Длина самого длинного непрерывного окна неактивности в 24-часовом кольце (часы)."""
    m = int(mask_24bit) & ((1 << 24) - 1)
    if m == 0:
        return 24
    if m == (1 << 24) - 1:
        return 0
    # Склеиваем двойной цикл из 48 часов и ищем максимальную серию нулей.
    best = run = 0
    for i in range(48):
        bit_is_set = (m >> (i % 24)) & 1
        if bit_is_set:
            run = 0
        else:
            run += 1
            if run > best:
                best = run
    return min(24, best)


def classify_archetype(
    *,
    hours_mask_30d: int,
    active_day_masks: list[int],
    active_day_request_counts: list[int],
    distinct_categories_30d: int,
    regular_machine_intervals: bool = False,
) -> str:
    """Классификация вектора поведения за 30 дней (спецификация v2 раздел 3).

    Детерминированный порядок проверок от самого выраженного признака:
    1. automated_agent — активность >=18 часовых слотов суток ИЛИ окно сна меньше 4 часов
       по медиане активных дней ИЛИ явно ровные машинные интервалы.
    2. pro_researcher — концентрация в рабочие часы 09–20 UTC (>=70% активных часовых слотов),
       фокус на 1–2 категориях и отсутствие флагов машинного всплеска.
    3. consumer_explorer — окно сна >=6 часов, медианный объём 3–40 запросов в активный день
       и >=3 категории за 30 дней (а также нейтральное значение по умолчанию для смешанного ритма).
    """
    pop30 = int(hours_mask_30d).bit_count()
    if pop30 >= 18 or regular_machine_intervals:
        return "automated_agent"
    if active_day_masks:
        sleep_runs = sorted(longest_sleep_hours_in_day(m) for m in active_day_masks)
        med_sleep = sleep_runs[len(sleep_runs) // 2]
    else:
        med_sleep = 24
    if med_sleep < 4:
        return "automated_agent"

    if pop30 > 0:
        work_bits = (int(hours_mask_30d) & WORK_HOURS_MASK).bit_count()
        work_share = work_bits / pop30
        if 1 <= int(distinct_categories_30d) <= 2 and work_share >= 0.70:
            return "pro_researcher"

    if active_day_request_counts:
        rc = sorted(int(x) for x in active_day_request_counts)
        med_req = rc[len(rc) // 2]
    else:
        med_req = 0
    if med_sleep >= 6 and 3 <= med_req <= 40 and int(distinct_categories_30d) >= 3:
        return "consumer_explorer"
    return "consumer_explorer"
