"""Optional URLhaus host reputation lookup."""
import os
from typing import Any

import requests


def _urlhaus_reputation(hostname: str, timeout: float = 2.5) -> dict[str, Any] | None:
    auth_key = os.getenv("DNS_URLHAUS_AUTH_KEY", "").strip()
    if not auth_key:
        return None
    try:
        response = requests.post(
            "https://urlhaus-api.abuse.ch/v1/host/",
            headers={"Auth-Key": auth_key},
            data={"host": hostname},
            timeout=timeout,
        )
        response.raise_for_status()
        data = response.json()
        query_status = data.get("query_status") if isinstance(data, dict) else None
        if query_status == "ok":
            url_count = int(data.get("url_count") or len(data.get("urls") or []))
            if url_count > 0:
                return {
                    "name": "URLhaus",
                    "status": "flagged",
                    "malicious": True,
                    "detail": f"Reported {url_count} malicious URL(s) for this host.",
                }
            return {
                "name": "URLhaus",
                "status": "clean",
                "malicious": False,
                "detail": "No active malicious URLs reported.",
            }
        if query_status == "no_results":
            return {
                "name": "URLhaus",
                "status": "clean",
                "malicious": False,
                "detail": "No malicious URLs found for host.",
            }
        return {
            "name": "URLhaus",
            "status": "unavailable",
            "malicious": False,
            "detail": f"Unexpected URLhaus status: {query_status or 'unknown'}.",
        }
    except (requests.RequestException, ValueError, TypeError) as error:
        return {
            "name": "URLhaus",
            "status": "unavailable",
            "malicious": False,
            "detail": f"Lookup failed: {error.__class__.__name__}.",
        }
