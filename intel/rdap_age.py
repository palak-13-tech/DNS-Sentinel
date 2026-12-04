"""RDAP domain registration age lookup."""
from datetime import datetime, timezone
from typing import Any

import requests


def _lookup_rdap_domain_age(registered_domain: str, is_ip_literal: bool = False, timeout: float = 3.0) -> dict[str, Any]:
    """Look up domain registration age via RDAP without visiting the site."""
    if is_ip_literal or not registered_domain or "." not in registered_domain:
        return {
            "available": False,
            "age_days": None,
            "registration_date": None,
            "detail": "Domain age unavailable (not applicable to IP addresses).",
        }
    try:
        response = requests.get(
            f"https://rdap.org/domain/{registered_domain}",
            headers={"Accept": "application/rdap+json, application/json"},
            timeout=timeout,
        )
        if response.status_code != 200:
            return {
                "available": False,
                "age_days": None,
                "registration_date": None,
                "detail": f"Domain age unavailable (RDAP HTTP {response.status_code}).",
            }
        payload = response.json()
        events = payload.get("events", []) if isinstance(payload, dict) else []
        reg_date_raw = None
        for event in events:
            if isinstance(event, dict) and str(event.get("eventAction", "")).lower() == "registration":
                reg_date_raw = event.get("eventDate")
                if reg_date_raw:
                    break
        if not reg_date_raw:
            return {
                "available": False,
                "age_days": None,
                "registration_date": None,
                "detail": "Domain age unavailable (no registration event in RDAP).",
            }
        reg_dt = datetime.fromisoformat(str(reg_date_raw).replace("Z", "+00:00"))
        if reg_dt.tzinfo is None:
            reg_dt = reg_dt.replace(tzinfo=timezone.utc)
        age_days = max(0, (datetime.now(timezone.utc) - reg_dt.astimezone(timezone.utc)).days)
        reg_date_str = reg_dt.astimezone(timezone.utc).strftime("%Y-%m-%d")
        return {
            "available": True,
            "age_days": age_days,
            "registration_date": reg_date_str,
            "detail": f"Registered on {reg_date_str} ({age_days} days ago).",
        }
    except (requests.RequestException, ValueError, TypeError) as error:
        return {
            "available": False,
            "age_days": None,
            "registration_date": None,
            "detail": f"Domain age unavailable (RDAP lookup failed: {error.__class__.__name__}).",
        }
