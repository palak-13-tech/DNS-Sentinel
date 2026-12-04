"""Domain risk scoring, behavioral heuristics, and classification engine."""
from typing import Any

from config import SUSPICIOUS_TLDS, get_risk_thresholds
from core.domain_parser import parse_domain_components
from core.entropy import calculate_shannon_entropy
from intel.typosquat import _detect_lookalike_brand
from intel.virustotal import _virustotal_reputation


def analyze_domain(
    domain: str,
    query_frequency: int = 0,
    unique_subdomains: int = 0,
) -> dict[str, Any]:
    components = parse_domain_components(domain)
    clean = components["clean_domain"]
    labels = components["labels"]
    sld = components["sld"]
    subdomain_labels = labels[:-2] if len(labels) > 2 else []
    score = 0
    reasons: list[str] = []
    anomaly_reasons: list[str] = []

    reputation = _virustotal_reputation(clean)
    if reputation.get("available") and reputation.get("malicious", 0) > 0:
        impact = min(100, 70 + 10 * (reputation["malicious"] - 1))
        score += impact
        reasons.append(f"VirusTotal reported {reputation['malicious']} malicious detection(s). (+{impact})")
    if reputation.get("available") and reputation.get("suspicious", 0) > 0:
        impact = min(40, 20 + 5 * (reputation["suspicious"] - 1))
        score += impact
        reasons.append(f"VirusTotal reported {reputation['suspicious']} suspicious detection(s). (+{impact})")
    if reputation.get("available") and not reputation.get("malicious", 0) and not reputation.get("suspicious", 0):
        reasons.append("No malicious or suspicious detections were reported in the available VirusTotal result.")
    elif not reputation.get("available"):
        reasons.append(reputation.get("reason", "No external threat-intelligence result is available."))

    tld = components["tld"]
    if any(label.startswith("xn--") for label in labels):
        score += 20
        reasons.append("Domain uses punycode (xn--) encoding, which can be used for IDN homograph spoofing. (+20)")
    lookalike = _detect_lookalike_brand(sld)
    if lookalike is not None:
        brand, match_kind = lookalike
        score += 20
        reasons.append(f"Registered name '{sld}' resembles popular brand '{brand}' ({match_kind}). (+20)")
    if tld in SUSPICIOUS_TLDS:
        score += 8
        reasons.append(f"The .{tld} TLD is on the configured elevated-abuse watchlist; this is a weak signal only. (+8)")
    if len(clean) >= 100:
        score += 8
        reasons.append(f"The fully qualified domain name is unusually long ({len(clean)} characters). (+8)")

    longest_subdomain = max(subdomain_labels, key=len, default="")
    longest_entropy = calculate_shannon_entropy(longest_subdomain)
    long_random_label = len(longest_subdomain) >= 25 and longest_entropy >= 3.5
    if len(longest_subdomain) >= 45:
        score += 20
        anomaly_reasons.append(f"Very long subdomain label ({len(longest_subdomain)} characters). (+20)")
    elif len(longest_subdomain) >= 25:
        score += 10
        reasons.append(f"Long subdomain label ({len(longest_subdomain)} characters). (+10)")
    if long_random_label:
        score += 15
        anomaly_reasons.append(f"Long subdomain label has elevated character entropy ({longest_entropy:.2f} bits/character). (+15)")

    depth = len(subdomain_labels)
    if depth >= 5:
        score += 10
        reasons.append(f"Subdomain depth is unusually high ({depth} labels). (+10)")
    if len(sld) >= 10:
        digit_ratio = sum(character.isdigit() for character in sld) / len(sld)
        if digit_ratio >= 0.5:
            score += 8
            reasons.append(f"The registered-name label contains {digit_ratio:.0%} digits; this is a weak signal only. (+8)")
    if query_frequency >= 30:
        score += 20
        anomaly_reasons.append(f"High observed query frequency ({query_frequency} queries in 60 seconds). (+20)")
    if unique_subdomains >= 20:
        score += 25
        anomaly_reasons.append(f"Many distinct subdomains observed under the same parent ({unique_subdomains} in 120 seconds). (+25)")

    anomaly = bool(
        (long_random_label and (query_frequency >= 10 or unique_subdomains >= 10))
        or (query_frequency >= 30 and unique_subdomains >= 20)
    )
    if anomaly:
        reasons.append("Potential DNS Anomaly / Possible DNS Tunneling (heuristic; not proof of tunneling).")
    reasons.extend(anomaly_reasons)

    score = min(100, score)
    suspicious_at, high_at = get_risk_thresholds()
    if reputation.get("available") and reputation.get("malicious", 0) > 0:
        classification = "HIGH RISK"
    elif reputation.get("available") and reputation.get("suspicious", 0) > 0:
        classification = "SUSPICIOUS"
    elif score >= high_at:
        classification = "HIGH RISK"
    elif score >= suspicious_at:
        classification = "SUSPICIOUS"
    else:
        classification = "SAFE"
    if score == 0:
        reasons.append("No elevated domain-structure or behavioral heuristic signals were observed.")

    return {
        "domain": clean,
        "risk_score": score,
        "classification": classification,
        "reasons": reasons,
        "anomaly": anomaly,
        "entropy": calculate_shannon_entropy(sld),
        "subdomain_depth": depth,
        "query_frequency": query_frequency,
        "unique_subdomains": unique_subdomains,
        "lookalike": lookalike is not None,
        "threat_intelligence": reputation,
    }
