"""SQLite schema initialization and legacy migration."""
from database.connection import get_db_connection


def init_db() -> int:
    """Create the real-observation schema and discard unprovenanced legacy demo rows once."""
    with get_db_connection() as connection:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        legacy_rows = 0
        has_legacy_schema = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'dns_queries'"
        ).fetchone()
        if version == 0 and has_legacy_schema:
            legacy_rows = connection.execute("SELECT COUNT(*) FROM dns_queries").fetchone()[0]
            for table in ("alerts", "threat_intel", "blocked_domains", "dns_queries"):
                connection.execute(f"DROP TABLE IF EXISTS {table}")

        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS dns_queries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                destination_ip TEXT NOT NULL,
                domain TEXT NOT NULL,
                query_type TEXT NOT NULL,
                response TEXT NOT NULL,
                status TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_reasons TEXT NOT NULL,
                is_anomaly INTEGER NOT NULL DEFAULT 0,
                observation_source TEXT NOT NULL,
                event_key TEXT NOT NULL UNIQUE
            );
            CREATE INDEX IF NOT EXISTS idx_dns_queries_timestamp ON dns_queries(timestamp);
            CREATE INDEX IF NOT EXISTS idx_dns_queries_domain ON dns_queries(domain);
            CREATE INDEX IF NOT EXISTS idx_dns_queries_status ON dns_queries(status);
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                query_id INTEGER NOT NULL UNIQUE REFERENCES dns_queries(id) ON DELETE CASCADE,
                timestamp TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            PRAGMA user_version = 1;
            """
        )
    return legacy_rows
