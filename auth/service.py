"""User creation and PBKDF2-HMAC password verification."""
import hashlib
import hmac
import re
import secrets

from config import PASSWORD_HASH_ITERATIONS
from database.users_repo import get_user_auth_record, insert_user


def create_user(username: str, password: str) -> str:
    clean_username = username.strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", clean_username):
        raise ValueError("Username must be 3-32 characters and use only letters, numbers, dots, underscores, or hyphens.")
    if not 8 <= len(password) <= 128:
        raise ValueError("Password must be between 8 and 128 characters.")

    salt = secrets.token_bytes(16)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PASSWORD_HASH_ITERATIONS
    ).hex()
    insert_user(clean_username, salt.hex(), password_hash)
    return clean_username


def authenticate_user(username: str, password: str) -> bool:
    if len(password) > 128:
        return False
    user = get_user_auth_record(username.strip())
    salt = bytes.fromhex(user[0]) if user else bytes(16)
    expected_hash = user[1] if user else "0" * 64
    actual_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PASSWORD_HASH_ITERATIONS
    ).hex()
    return bool(user) and hmac.compare_digest(actual_hash, expected_hash)
