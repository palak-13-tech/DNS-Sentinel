"""Repository functions for user account records."""
import sqlite3

from database.connection import get_db_connection


def insert_user(username: str, password_salt_hex: str, password_hash: str) -> None:
    try:
        with get_db_connection() as connection:
            connection.execute(
                "INSERT INTO users (username, password_salt, password_hash) VALUES (?, ?, ?)",
                (username, password_salt_hex, password_hash),
            )
    except sqlite3.IntegrityError as error:
        raise ValueError("That username is already registered.") from error


def get_user_auth_record(username: str) -> tuple[str, str] | None:
    with get_db_connection() as connection:
        user = connection.execute(
            "SELECT password_salt, password_hash FROM users WHERE username = ? COLLATE NOCASE",
            (username,),
        ).fetchone()
    if not user:
        return None
    return str(user["password_salt"]), str(user["password_hash"])
