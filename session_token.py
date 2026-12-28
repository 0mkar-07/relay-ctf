"""Stateless AES-256-GCM session tokens for Relay Vercel serverless endpoints."""

import base64
import hashlib
import json
import os
import warnings
from typing import Any, Dict

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_DEV_FALLBACK_SEED = b"relay-local-dev-only-key-do-not-use-in-production"
_KEY_CACHE: bytes | None = None
_NONCE_LEN = 12


class InvalidTokenError(Exception):
    """Raised when a session token is missing, malformed, or fails authentication."""


def _decode_secret_key(raw: str) -> bytes:
    """Decode a 32-byte key from hex (64 chars) or base64/base64url."""
    s = raw.strip()
    if len(s) == 64:
        try:
            key = bytes.fromhex(s)
            if len(key) == 32:
                return key
        except ValueError:
            pass

    padded = s + ("=" * ((4 - len(s) % 4) % 4))
    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            key = decoder(padded.encode("ascii"))
            if len(key) == 32:
                return key
        except Exception:
            pass

    raise ValueError("SESSION_SECRET must decode to exactly 32 bytes (64 hex chars or base64/base64url)")


def get_key() -> bytes:
    """Load and cache the 256-bit AES-GCM key from SESSION_SECRET."""
    global _KEY_CACHE
    env_val = os.environ.get("SESSION_SECRET", "").strip()
    if env_val:
        return _decode_secret_key(env_val)

    # On Vercel deployments, refuse to fall back to a dev secret.
    if os.environ.get("VERCEL") or os.environ.get("VERCEL_ENV"):
        raise RuntimeError("SESSION_SECRET environment variable must be set on Vercel")

    if _KEY_CACHE is None:
        warnings.warn(
            "SESSION_SECRET not set; using local development fallback key.",
            RuntimeWarning,
            stacklevel=2,
        )
        _KEY_CACHE = hashlib.sha256(_DEV_FALLBACK_SEED).digest()
    return _KEY_CACHE


def seal_state(state: Dict[str, Any]) -> str:
    """Encrypt and authenticate state dict into an opaque base64url token."""
    key = get_key()
    nonce = os.urandom(_NONCE_LEN)
    plaintext = json.dumps(state, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    return base64.urlsafe_b64encode(nonce + ciphertext).rstrip(b"=").decode("ascii")


def open_state(token: str) -> Dict[str, Any]:
    """Decrypt and authenticate an opaque base64url token back into a state dict."""
    if not isinstance(token, str) or not token:
        raise InvalidTokenError("Missing token")
    try:
        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        blob = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise InvalidTokenError("Malformed token encoding") from exc

    if len(blob) < _NONCE_LEN + 16:
        raise InvalidTokenError("Token too short")

    nonce = blob[:_NONCE_LEN]
    ciphertext = blob[_NONCE_LEN:]
    try:
        plaintext = AESGCM(get_key()).decrypt(nonce, ciphertext, None)
    except InvalidTag as exc:
        raise InvalidTokenError("Token authentication failed") from exc

    try:
        data = json.loads(plaintext.decode("utf-8"))
    except Exception as exc:
        raise InvalidTokenError("Malformed token payload") from exc

    if not isinstance(data, dict):
        raise InvalidTokenError("Token payload must be an object")
    return data
