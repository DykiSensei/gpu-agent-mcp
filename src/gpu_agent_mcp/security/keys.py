"""API key generation (256-bit random) and constant-time HMAC verification."""

from __future__ import annotations

import hashlib
import hmac
import secrets

KEY_PREFIX = "gpu_"


def generate_api_key() -> tuple[str, str]:
    """Generate (public_key_id, plaintext_api_key) with >= 256 bits of entropy."""
    key_id = f"kid_{secrets.token_hex(6)}"
    secret_part = secrets.token_urlsafe(32)  # 256 bits
    plaintext = f"{KEY_PREFIX}{key_id}.{secret_part}"
    return key_id, plaintext


def parse_key_id(raw_key: str) -> str | None:
    if not raw_key or not raw_key.startswith(KEY_PREFIX) or "." not in raw_key:
        return None
    body = raw_key[len(KEY_PREFIX) :]
    key_id, secret_part = body.split(".", 1)
    if not key_id.startswith("kid_") or len(key_id) != 16 or len(secret_part) < 32:
        return None
    return key_id


def hash_api_key(raw_key: str, hmac_secret: str) -> str:
    return hmac.new(
        hmac_secret.encode("utf-8"),
        raw_key.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_api_key(raw_key: str, stored_hash: str, hmac_secret: str) -> bool:
    computed = hash_api_key(raw_key, hmac_secret)
    return hmac.compare_digest(computed, stored_hash)
