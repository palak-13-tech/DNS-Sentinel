"""Timestamp and event-list formatting helpers for UI views."""
from datetime import datetime, timezone
from typing import Any


def format_timestamp(value: str | None) -> str:
    if not value:
        return "--"
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone().strftime("%b %d, %H:%M:%S")
    except ValueError:
        return value


def time_since(value: str | None) -> str:
    if not value:
        return "Awaiting first event"
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        seconds = max(0, int((datetime.now(timezone.utc) - parsed.astimezone(timezone.utc)).total_seconds()))
    except ValueError:
        return "Time unavailable"
    if seconds < 60:
        return f"{seconds}s ago"
    if seconds < 3600:
        return f"{seconds // 60}m ago"
    return f"{seconds // 3600}h ago"


def latest_domain_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    latest = []
    for event in events:
        if event["domain"] not in seen:
            latest.append(event)
            seen.add(event["domain"])
    return latest
