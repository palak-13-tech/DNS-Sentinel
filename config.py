"""Configuration and environment-variable settings for DNS / SENTINEL."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("DNS_MONITOR_DB", str(BASE_DIR / "dns_security.db")))
PASSWORD_HASH_ITERATIONS = 600_000
SUSPICIOUS_TLDS = {
    value.strip().lower().lstrip(".")
    for value in os.getenv("DNS_SUSPICIOUS_TLDS", "xyz,top,click,work,icu,tk,ml,ga,cf,gq,ru").split(",")
    if value.strip()
}


def get_risk_thresholds() -> tuple[int, int]:
    """Return validated (suspicious_threshold, high_threshold) from environment variables."""
    try:
        suspicious_at = int(os.getenv("DNS_RISK_SUSPICIOUS_THRESHOLD", "30"))
        high_at = int(os.getenv("DNS_RISK_HIGH_THRESHOLD", "70"))
    except ValueError:
        return 30, 70
    if not 0 <= suspicious_at < high_at <= 100:
        return 30, 70
    return suspicious_at, high_at
