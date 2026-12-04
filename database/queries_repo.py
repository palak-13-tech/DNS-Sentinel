"""Repository functions for captured DNS queries and dashboard statistics."""
import json
from typing import Any

from database.connection import get_db_connection


def record_observation(
    *,
    timestamp: str,
    source_ip: str,
    destination_ip: str,
    domain: str,
    query_type: str,
    risk_score: int,
    status: str,
    reasons: list[str],
    anomaly: bool,
    event_key: str,
) -> int | None:
    with get_db_connection() as connection:
        cursor = connection.execute(
            """
            INSERT OR IGNORE INTO dns_queries (
                timestamp, source_ip, destination_ip, domain, query_type, response,
                status, risk_score, risk_reasons, is_anomaly, observation_source, event_key
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp, source_ip, destination_ip, domain, query_type,
                "Awaiting matching DNS response", status, risk_score,
                json.dumps(reasons), int(anomaly), "local_packet_capture", event_key,
            ),
        )
        if cursor.rowcount == 0:
            return None
        query_id = int(cursor.lastrowid)
        if status in ("SUSPICIOUS", "HIGH RISK") or anomaly:
            severity = "HIGH" if status == "HIGH RISK" else "MEDIUM"
            title = "Potential DNS Anomaly / Possible DNS Tunneling" if anomaly else f"{status.title()} DNS domain observed"
            connection.execute(
                """INSERT OR IGNORE INTO alerts (query_id, timestamp, severity, title, description)
                   VALUES (?, ?, ?, ?, ?)""",
                (query_id, timestamp, severity, title, "; ".join(reasons)),
            )
        return query_id


def complete_response(event_key: str, response: str) -> None:
    with get_db_connection() as connection:
        connection.execute("UPDATE dns_queries SET response = ? WHERE event_key = ?", (response, event_key))


def get_dashboard_stats() -> dict[str, int]:
    with get_db_connection() as connection:
        total = connection.execute("SELECT COUNT(*) FROM dns_queries").fetchone()[0]
        domains = connection.execute(
            """SELECT domain, status FROM dns_queries q
               WHERE id = (SELECT MAX(id) FROM dns_queries WHERE domain = q.domain)"""
        ).fetchall()
        counts = {"SAFE": 0, "SUSPICIOUS": 0, "HIGH RISK": 0}
        for row in domains:
            if row["status"] in counts:
                counts[row["status"]] += 1
        return {
            "total_queries": total,
            "unique_domains": len(domains),
            "safe_domains": counts["SAFE"],
            "suspicious_domains": counts["SUSPICIOUS"],
            "high_risk_domains": counts["HIGH RISK"],
        }


def get_queries(
    status: str = "All",
    recent_only: bool = False,
    limit: int = 100,
    search: str = "",
    anomalies_only: bool = False,
    domain_filter: str | None = None,
) -> list[dict[str, Any]]:
    conditions = []
    parameters: list[Any] = []
    if status != "All":
        conditions.append("status = ?")
        parameters.append(status)
    if recent_only:
        conditions.append("timestamp >= strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now', '-5 minutes')")
    if search.strip():
        conditions.append("(domain LIKE ? OR source_ip LIKE ? OR query_type LIKE ?)")
        search_term = f"%{search.strip()}%"
        parameters.extend((search_term, search_term, search_term))
    if anomalies_only:
        conditions.append("is_anomaly = 1")
    if domain_filter is not None:
        conditions.append("domain = ?")
        parameters.append(domain_filter)
    where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    with get_db_connection() as connection:
        rows = connection.execute(
            f"SELECT * FROM dns_queries {where} ORDER BY id DESC LIMIT ?",
            (*parameters, max(1, min(limit, 1000))),
        ).fetchall()
    items = [dict(row) for row in rows]
    for item in items:
        item["risk_reasons"] = "; ".join(json.loads(item["risk_reasons"]))
    return items


def get_domain_names() -> list[str]:
    with get_db_connection() as connection:
        rows = connection.execute("SELECT DISTINCT domain FROM dns_queries ORDER BY domain").fetchall()
    return [row["domain"] for row in rows]


def get_domain_profile(domain: str) -> dict[str, Any] | None:
    with get_db_connection() as connection:
        aggregate = connection.execute(
            """SELECT COUNT(*) AS query_count, MIN(timestamp) AS first_observed,
                      MAX(timestamp) AS last_observed,
                      SUM(CASE WHEN julianday(timestamp) >= julianday('now', '-60 seconds') THEN 1 ELSE 0 END) AS queries_last_minute
               FROM dns_queries WHERE domain = ?""",
            (domain,),
        ).fetchone()
        if not aggregate or not aggregate["query_count"]:
            return None
        latest = connection.execute(
            "SELECT * FROM dns_queries WHERE domain = ? ORDER BY id DESC LIMIT 1", (domain,)
        ).fetchone()
        query_types = connection.execute(
            "SELECT DISTINCT query_type FROM dns_queries WHERE domain = ? ORDER BY query_type", (domain,)
        ).fetchall()
    profile = dict(aggregate)
    profile.update(dict(latest))
    profile["query_types"] = [row["query_type"] for row in query_types]
    profile["risk_reasons"] = json.loads(profile["risk_reasons"])
    return profile


def clear_observations() -> int:
    with get_db_connection() as connection:
        count = connection.execute("SELECT COUNT(*) FROM dns_queries").fetchone()[0]
        connection.execute("DELETE FROM alerts")
        connection.execute("DELETE FROM dns_queries")
    return count
