"""Lookalike, homoglyph, and Levenshtein typosquatting brand detection."""
from core.constants import POPULAR_BRANDS


def _levenshtein_distance(first: str, second: str) -> int:
    if first == second:
        return 0
    if not first:
        return len(second)
    if not second:
        return len(first)
    if len(first) < len(second):
        first, second = second, first
    previous = list(range(len(second) + 1))
    for i, c1 in enumerate(first, start=1):
        current = [i]
        for j, c2 in enumerate(second, start=1):
            insert_cost = current[j - 1] + 1
            delete_cost = previous[j] + 1
            replace_cost = previous[j - 1] + (0 if c1 == c2 else 1)
            current.append(min(insert_cost, delete_cost, replace_cost))
        previous = current
    return previous[-1]


def _detect_lookalike_brand(sld: str) -> tuple[str, str] | None:
    """Return (matched_brand, match_kind) if sld resembles a popular brand without matching it exactly."""
    candidate = sld.lower()
    if not candidate or candidate in POPULAR_BRANDS:
        return None
    sub_base = candidate.replace("rn", "m").replace("vv", "w")
    variant_l = sub_base.translate(str.maketrans({"0": "o", "1": "l"}))
    variant_i = sub_base.translate(str.maketrans({"0": "o", "1": "i"}))
    for brand in POPULAR_BRANDS:
        if variant_l == brand or variant_i == brand:
            return brand, "homoglyph/digit substitution"
    for brand in POPULAR_BRANDS:
        max_dist = 1 if len(brand) <= 5 else 2
        if abs(len(candidate) - len(brand)) <= max_dist and _levenshtein_distance(candidate, brand) <= max_dist:
            return brand, "typosquatting similarity"
    return None
