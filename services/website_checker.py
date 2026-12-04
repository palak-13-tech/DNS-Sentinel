"""Website metadata verification service combining DNS, TLS, RDAP, and threat intelligence."""
import concurrent.futures
import ipaddress
import os
from typing import Any

from config import get_risk_thresholds
from core.domain_parser import normalize_website_target, parse_domain_components
from core.risk_engine import analyze_domain
from intel.dns_resolver import _is_non_public_ip, _resolve_dns
from intel.rdap_age import _lookup_rdap_domain_age
from intel.safe_browsing import _google_safe_browsing_reputation
from intel.tls_check import _check_tls_certificate
from intel.urlhaus import _urlhaus_reputation


def check_website(value: str) -> dict[str, Any]:
    """Evaluate a website URL or domain using parallel DNS, TLS, RDAP, and reputation checks without visiting the site."""
    hostname = normalize_website_target(value)
    components = parse_domain_components(hostname)
    registered_domain = f"{components['sld']}.{components['tld']}" if components["tld"] else components["clean_domain"]
    try:
        ipaddress.ip_address(hostname)
        is_ip_literal = True
    except ValueError:
        is_ip_literal = False

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=6)
    try:
        dns_future = executor.submit(_resolve_dns, hostname, 3.0)
        tls_future = executor.submit(_check_tls_certificate, hostname, 3.0)
        rdap_future = executor.submit(_lookup_rdap_domain_age, registered_domain, is_ip_literal, 3.0)
        analysis_future = executor.submit(analyze_domain, hostname)
        gsb_future = executor.submit(_google_safe_browsing_reputation, hostname, 2.5)
        urlhaus_future = executor.submit(_urlhaus_reputation, hostname, 2.5)

        try:
            dns_result = dns_future.result(timeout=3.8)
        except Exception as error:
            dns_result = {
                "resolved": False,
                "status": "timeout",
                "ips": [],
                "is_ip_literal": is_ip_literal,
                "detail": f"DNS lookup timed out/failed ({error.__class__.__name__}).",
            }

        try:
            tls_result = tls_future.result(timeout=3.8)
        except Exception as error:
            tls_result = {
                "status": "unavailable",
                "valid": False,
                "cert_invalid": False,
                "issuer": None,
                "expiry": None,
                "detail": f"TLS check unavailable ({error.__class__.__name__}).",
                "risk_points": 0,
            }

        try:
            rdap_result = rdap_future.result(timeout=3.8)
        except Exception as error:
            rdap_result = {
                "available": False,
                "age_days": None,
                "registration_date": None,
                "detail": f"Domain age unavailable ({error.__class__.__name__}).",
            }

        try:
            analysis = analysis_future.result(timeout=3.8)
        except Exception:
            analysis = {
                "domain": hostname,
                "risk_score": 0,
                "classification": "SAFE",
                "reasons": ["Domain heuristic analysis was unavailable."],
                "threat_intelligence": {"available": False, "reason": "VirusTotal lookup failed."},
            }

        try:
            gsb_result = gsb_future.result(timeout=3.8)
        except Exception as error:
            gsb_result = {
                "name": "Google Safe Browsing",
                "status": "unavailable",
                "malicious": False,
                "detail": f"Lookup failed: {error.__class__.__name__}.",
            } if os.getenv("DNS_SAFE_BROWSING_API_KEY", "").strip() else None

        try:
            urlhaus_result = urlhaus_future.result(timeout=3.8)
        except Exception as error:
            urlhaus_result = {
                "name": "URLhaus",
                "status": "unavailable",
                "malicious": False,
                "detail": f"Lookup failed: {error.__class__.__name__}.",
            } if os.getenv("DNS_URLHAUS_AUTH_KEY", "").strip() else None
    finally:
        executor.shutdown(wait=False)

    if not dns_result["resolved"]:
        tls_result = {
            "status": "unavailable",
            "valid": False,
            "cert_invalid": False,
            "issuer": None,
            "expiry": None,
            "detail": "TLS check skipped because domain did not resolve.",
            "risk_points": 0,
        }

    score = int(analysis.get("risk_score", 0))
    reasons = list(analysis.get("reasons", []))
    vt_info = analysis.get("threat_intelligence", {})
    reputation_sources: list[dict[str, Any]] = []

    if vt_info.get("available"):
        mal = int(vt_info.get("malicious", 0))
        susp = int(vt_info.get("suspicious", 0))
        harmless = int(vt_info.get("harmless", 0))
        undetected = int(vt_info.get("undetected", 0))
        vt_status = "flagged" if (mal > 0 or susp > 0) else "clean"
        vt_parts = [f"malicious={mal}, suspicious={susp}, harmless={harmless}, undetected={undetected}"]
        if vt_info.get("reputation") is not None:
            vt_parts.append(f"reputation={vt_info['reputation']}")
        if vt_info.get("categories"):
            vt_parts.append(f"categories={', '.join(vt_info['categories'][:5])}")
        if vt_info.get("creation_date"):
            vt_parts.append(f"creation_date={vt_info['creation_date']}")
        vt_detail = "; ".join(vt_parts)
        reputation_sources.append({
            "name": "VirusTotal",
            "status": vt_status,
            "malicious": mal > 0,
            "detail": vt_detail,
        })
        extra_meta = []
        if vt_info.get("reputation") is not None:
            extra_meta.append(f"reputation={vt_info['reputation']}")
        if vt_info.get("categories"):
            extra_meta.append(f"categories={', '.join(vt_info['categories'][:5])}")
        if vt_info.get("creation_date"):
            extra_meta.append(f"creation_date={vt_info['creation_date']}")
        if extra_meta:
            reasons.append(f"VirusTotal metadata: {'; '.join(extra_meta)}.")
    else:
        reputation_sources.append({
            "name": "VirusTotal",
            "status": "unavailable",
            "malicious": False,
            "detail": vt_info.get("reason", "VirusTotal lookup is unavailable."),
        })

    for optional_src in (gsb_result, urlhaus_result):
        if optional_src is None:
            continue
        reputation_sources.append(optional_src)
        if optional_src["status"] == "flagged":
            score += 70
            reasons.append(f"{optional_src['name']} flagged this host: {optional_src['detail']} (+70)")
        elif optional_src["status"] == "clean":
            reasons.append(f"{optional_src['name']}: {optional_src['detail']}")
        else:
            reasons.append(f"{optional_src['name']}: {optional_src['detail']}")

    resolved_ips = list(dns_result.get("ips", []))
    reasons.append(dns_result["detail"])
    if dns_result["resolved"]:
        non_public_notes = []
        for ip_addr in resolved_ips:
            flag = _is_non_public_ip(ip_addr)
            if flag:
                non_public_notes.append(f"{ip_addr} ({flag})")
        if non_public_notes:
            score += 30
            reasons.append(
                f"Domain resolves to non-public IP address(es): {', '.join(non_public_notes)} — suspicious for a public website. (+30)"
            )

    if dns_result["resolved"]:
        if tls_result["risk_points"] > 0:
            score += tls_result["risk_points"]
            reasons.append(f"TLS check ({tls_result['status']}): {tls_result['detail']} (+{tls_result['risk_points']})")
        else:
            reasons.append(f"TLS check ({tls_result['status']}): {tls_result['detail']}")

    domain_age_days = rdap_result.get("age_days")
    if rdap_result.get("available") and domain_age_days is not None:
        if domain_age_days < 30:
            score += 25
            reasons.append(f"Domain registered < 30 days ago ({domain_age_days} day(s), {rdap_result['registration_date']}). (+25)")
        elif domain_age_days < 90:
            score += 10
            reasons.append(f"Domain registered < 90 days ago ({domain_age_days} day(s), {rdap_result['registration_date']}). (+10)")
        else:
            reasons.append(rdap_result["detail"])
    else:
        reasons.append(rdap_result["detail"])

    score = min(100, score)
    suspicious_at, high_at = get_risk_thresholds()

    any_malicious = (
        (vt_info.get("available") and vt_info.get("malicious", 0) > 0)
        or any(src.get("malicious") for src in reputation_sources)
    )
    any_suspicious = bool(vt_info.get("available") and vt_info.get("suspicious", 0) > 0) or bool(analysis.get("lookalike"))
    tls_invalid = bool(tls_result.get("cert_invalid"))
    very_new_domain = domain_age_days is not None and domain_age_days < 30
    has_clean_reputation = any(src["status"] == "clean" for src in reputation_sources)
    has_completed_reputation = any(src["status"] in {"clean", "flagged"} for src in reputation_sources)
    age_available = domain_age_days is not None

    if not dns_result["resolved"]:
        verification_status = "DNS FAILED"
    elif not has_completed_reputation or not age_available or tls_result["status"] in {"unavailable", "no HTTPS"}:
        verification_status = "LIMITED"
    else:
        verification_status = "COMPLETE"

    if any_malicious or score >= high_at:
        classification = "HIGH RISK"
    elif any_suspicious or score >= suspicious_at or tls_invalid or very_new_domain:
        classification = "SUSPICIOUS"
    elif dns_result["status"] == "nxdomain":
        classification = "NOT RESOLVABLE"
    elif not dns_result["resolved"]:
        classification = "UNVERIFIED"
    elif has_clean_reputation and tls_result["status"] == "valid" and age_available:
        classification = "LOW RISK"
    else:
        classification = "UNVERIFIED"

    return {
        "domain": hostname,
        "classification": classification,
        "verification_status": verification_status,
        "risk_score": score,
        "reasons": reasons,
        "resolved_ips": resolved_ips,
        "dns_status": dns_result["status"],
        "dns_detail": dns_result["detail"],
        "tls": {
            "status": tls_result["status"],
            "valid": tls_result["valid"],
            "issuer": tls_result["issuer"],
            "expiry": tls_result["expiry"],
            "detail": tls_result["detail"],
        },
        "domain_age_days": domain_age_days,
        "domain_age_detail": rdap_result["detail"],
        "domain_registration_date": rdap_result["registration_date"],
        "reputation_sources": [
            {"name": src["name"], "status": src["status"], "detail": src["detail"]}
            for src in reputation_sources
        ],
    }
