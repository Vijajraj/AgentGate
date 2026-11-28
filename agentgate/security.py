"""Cryptographic helpers: API key hashing, envelope encryption, signed approval tokens."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time


def hash_secret(value: str) -> str:
    """Return hex SHA-256 digest of a secret value."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def generate_api_key(prefix: str = "ag_live_") -> tuple[str, str, str]:
    """Generate (raw_key, key_prefix, key_hash)."""
    raw = f"{prefix}{secrets.token_urlsafe(24)}"
    return raw, raw[:12], hash_secret(raw)


def _derive_keys(master_key: str, nonce: bytes) -> tuple[bytes, bytes]:
    enc_key = hashlib.sha256(master_key.encode("utf-8") + b":enc:" + nonce).digest()
    mac_key = hashlib.sha256(master_key.encode("utf-8") + b":mac:" + nonce).digest()
    return enc_key, mac_key


def encrypt_secret(plaintext: str, master_key: str) -> bytes:
    """Encrypt and authenticate a secret string using a 16-byte nonce + HMAC-SHA256."""
    nonce = secrets.token_bytes(16)
    enc_key, mac_key = _derive_keys(master_key, nonce)
    data = plaintext.encode("utf-8")
    keystream = b""
    counter = 0
    while len(keystream) < len(data):
        keystream += hashlib.sha256(enc_key + counter.to_bytes(4, "big")).digest()
        counter += 1
    ciphertext = bytes(a ^ b for a, b in zip(data, keystream[: len(data)]))
    tag = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
    return nonce + tag + ciphertext


def decrypt_secret(blob: bytes, master_key: str) -> str:
    """Verify MAC and decrypt a secret blob."""
    if len(blob) < 48:
        raise ValueError("Invalid encrypted secret blob")
    nonce = blob[:16]
    tag = blob[16:48]
    ciphertext = blob[48:]
    enc_key, mac_key = _derive_keys(master_key, nonce)
    expected_tag = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("Secret authentication failed")
    keystream = b""
    counter = 0
    while len(keystream) < len(ciphertext):
        keystream += hashlib.sha256(enc_key + counter.to_bytes(4, "big")).digest()
        counter += 1
    plaintext = bytes(a ^ b for a, b in zip(ciphertext, keystream[: len(ciphertext)]))
    return plaintext.decode("utf-8")


def sign_approval_token(approval_id: str, secret: str, ttl_s: int = 900) -> str:
    """Create a URL-safe HMAC-signed approval token with expiry."""
    payload = {"aid": approval_id, "exp": int(time.time()) + ttl_s, "jti": secrets.token_hex(8)}
    body = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii")
    sig = hmac.new(secret.encode("utf-8"), body.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def verify_approval_token(token: str, secret: str) -> str | None:
    """Verify signature and expiry; return approval_id or None."""
    try:
        body, sig = token.split(".", 1)
    except ValueError:
        return None
    expected = hmac.new(secret.encode("utf-8"), body.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        padded = body + "=" * (-len(body) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        if int(payload["exp"]) < int(time.time()):
            return None
        return str(payload["aid"])
    except Exception:
        return None
