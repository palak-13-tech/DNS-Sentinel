"""Optional Google Safe Browsing v4 threat lookup."""
import os
from typing import Any

import requests


def _google_safe_browsing_reputation(hostname: str, timeout: float = 2.5) -> dict[str, Any] | None:
    api_key = os.getenv("DNS_SAFE_BROWSING_API_KEY", "").strip()
    if not api_key:
        return None
    try:
        response = requests.post(
            f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}",
            json={
                "client": {"clientId": "dns-sentinel", "clientVersion": "1.0"},
                "threatInfo": {
                    "threatTypes": [
                        "MALWARE",
                        "SOCIAL_ENGINEERING",
                        "UNWANTED_SOFTWARE",
                        "POTENTIALLY_HARMFUL_APPLICATION",
                    ],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [
                        {"url": f"https://{hostname}/"},
                        {"url": f"http://{hostname}/"},
                    ],
                },
            },
            timeout=timeout,
        )
        response.raise_for_status()
        data = response.json()
        matches = data.get("matches", []) if isinstance(data, dict) else []
        if matches:
            threat_types = sorted({str(match.get("threatType", "THREAT")) for match in matches if isinstance(match, dict)})
            return {
                "name": "Google Safe Browsing",
                "status": "flagged",
                "malicious": True,
                "detail": f"Matched threat list(s): {', '.join(threat_types)}.",
            }
        return {
            "name": "Google Safe Browsing",
            "status": "clean",
            "malicious": False,
            "detail": "No threats matched.",
        }
    except (requests.RequestException, ValueError, TypeError) as error:
        return {
            "name": "Google Safe Browsing",
            "status": "unavailable",
            "malicious": False,
            "detail": f"Lookup failed: {error.__class__.__name__}.",
        }
