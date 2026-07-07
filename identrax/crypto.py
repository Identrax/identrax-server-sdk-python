"""Cryptographic helpers mirroring the platform exactly — pinned to
api-spec/examples/crypto_vectors.json by the test suite."""
from __future__ import annotations

import base64
import hashlib
import hmac as _hmac
import time
from typing import Optional

from . import _ed25519


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def nin_hash(nin: str) -> str:
    """The platform's stored/lookup form of a NIN."""
    return sha256_hex(nin.strip().encode())


def _b64url_decode(value: str) -> bytes:
    padded = value + "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(padded)


def ed25519_verify(public_key_b64url: str, message: str, signature_b64url: str) -> bool:
    try:
        return _ed25519.verify(
            _b64url_decode(public_key_b64url),
            message.encode(),
            _b64url_decode(signature_b64url),
        )
    except Exception:
        return False


def verify_webhook_signature(
    secret: str,
    header: str,
    body: str,
    now_unix: Optional[int] = None,
    tolerance_secs: int = 300,
) -> bool:
    """Validate an X-Webhook-Signature header (`t=<ts>,v1=<hex>`):
    HMAC-SHA256 over "{t}.{body}", timestamp-bounded against replay."""
    now = int(time.time()) if now_unix is None else now_unix
    timestamp: Optional[int] = None
    signature: Optional[str] = None
    for part in header.split(","):
        key, _, value = part.partition("=")
        if key == "t":
            try:
                timestamp = int(value)
            except ValueError:
                return False
        elif key == "v1":
            signature = value
    if timestamp is None or signature is None:
        return False
    if abs(now - timestamp) > tolerance_secs:
        return False
    expected = _hmac.new(
        secret.encode(), f"{timestamp}.{body}".encode(), hashlib.sha256
    ).hexdigest()
    return _hmac.compare_digest(expected, signature)
