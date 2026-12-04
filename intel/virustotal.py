"""VirusTotal domain and IP reputation lookup with thread-safe in-memory caching."""
import ipaddress
import os
import threading
import time
from datetime import datetime, timezone
from typing import Any

import requests

_VT_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_VT_LOCK = threading.Lock()


def _virustotal_reputation(domain: str) -> dict[str, Any]:
    api_key = os.getenv("DNS_VIRUSTOTAL_API_KEY", "").strip()
    if not api_key:
        return {"available": False, "reason": "VirusTotal lookup is not configured."}

    now = time.monotonic()
    cache_key = domain
    with _VT_LOCK:
        cached = _VT_CACHE.get(cache_key)
        if cached and now - cached[0] < 3600:
            return cached[1]

    try:
        try:
            ipaddress.ip_address(domain)
            indicator_path = f"ip_addresses/{domain}"
        except ValueError:
            indicator_path = f"domains/{domain}"
        response = requests.get(
            f"https://www.virustotal.com/api/v3/{indicator_path}",
            headers={"x-apikey": api_key},
            timeout=2.5,
        )
        if response.status_code == 404:
            result = {"available": False, "reason": "VirusTotal has no report for this domain."}
        else:
            response.raise_for_status()
            attributes = response.json().get("data", {}).get("attributes", {})
            if not isinstance(attributes, dict):
                attributes = {}
            stats = attributes.get("last_analysis_stats")
            if not isinstance(stats, dict) or not stats:
                result = {
                    "available": False,
                    "reason": "VirusTotal returned no completed analysis statistics for this domain.",
                }
            else:
                normalized_stats = {}
                for key in ("malicious", "suspicious", "harmless", "undetected", "timeout", "confirmed-timeout", "failure", "type-unsupported", "unrated"):
                    if key in stats:
                        try:
                            count = int(stats[key])
                        except (TypeError, ValueError) as error:
                            raise ValueError("VirusTotal returned invalid analysis statistics.") from error
                        if count < 0:
                            raise ValueError("VirusTotal returned invalid analysis statistics.")
                        normalized_stats[key] = count
                if not normalized_stats or sum(normalized_stats.values()) == 0:
                    result = {
                        "available": False,
                        "reason": "VirusTotal has no completed engine results for this domain.",
                    }
                else:
                    raw_reputation = attributes.get("reputation")
                    vt_reputation = (
                        int(raw_reputation)
                        if isinstance(raw_reputation, (int, float)) and not isinstance(raw_reputation, bool)
                        else None
                    )
                    raw_categories = attributes.get("categories")
                    vt_categories = (
                        sorted({str(value).strip() for value in raw_categories.values() if str(value).strip()})
                        if isinstance(raw_categories, dict)
                        else []
                    )
                    raw_creation = attributes.get("creation_date")
                    vt_creation_date = None
                    if isinstance(raw_creation, (int, float)) and not isinstance(raw_creation, bool) and raw_creation > 0:
                        try:
                            vt_creation_date = datetime.fromtimestamp(float(raw_creation), tz=timezone.utc).strftime("%Y-%m-%d")
                        except (OverflowError, OSError, ValueError):
                            vt_creation_date = None
                    result = {
                        "available": True,
                        "malicious": normalized_stats.get("malicious", 0),
                        "suspicious": normalized_stats.get("suspicious", 0),
                        "harmless": normalized_stats.get("harmless", 0),
                        "undetected": normalized_stats.get("undetected", 0),
                        "reputation": vt_reputation,
                        "categories": vt_categories,
                        "creation_date": vt_creation_date,
                        "source": "VirusTotal",
                    }
    except (requests.RequestException, ValueError, TypeError, AttributeError) as error:
        result = {"available": False, "reason": f"VirusTotal lookup failed: {error.__class__.__name__}."}

    with _VT_LOCK:
        _VT_CACHE[cache_key] = (now, result)
    return result
