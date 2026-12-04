"""Repository functions for security alerts."""
import json
from typing import Any

from database.connection import get_db_connection


def get_alerts(limit: int = 100) -> list[dict[str, Any]]:
    with get_db_connection() as connection:
        rows = connection.execute(
            """SELECT a.*, q.domain, q.risk_score, q.risk_reasons, q.query_type,
                      q.source_ip, q.destination_ip
               FROM alerts a JOIN dns_queries q ON q.id = a.query_id
               ORDER BY a.id DESC LIMIT ?""",
            (max(1, min(limit, 1000)),),
        ).fetchall()
    alerts = [dict(row) for row in rows]
    for alert in alerts:
        alert["risk_reasons"] = json.loads(alert["risk_reasons"])
    return alerts
