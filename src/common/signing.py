"""Cryptographic signing, anti-rollback, and integrity verification helpers (P-19, RGX-S3)."""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from pathlib import Path
from typing import Any


class SigningError(ValueError):
    """Raised when signature, validity window, checksum, or anti-rollback checks fail."""


def _canonical_json(payload: dict[str, Any]) -> bytes:
    clean = {k: v for k, v in payload.items() if k != "signature"}
    return json.dumps(clean, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_payload(payload: dict[str, Any], secret: str | bytes) -> dict[str, Any]:
    """Attach an HMAC-SHA256 signature over canonical JSON content."""
    key = secret.encode("utf-8") if isinstance(secret, str) else secret
    signed = dict(payload)
    signed["signature"] = hmac.new(key, _canonical_json(payload), hashlib.sha256).hexdigest()
    return signed


def verify_payload_signature(payload: dict[str, Any], secret: str | bytes) -> None:
    """Verify HMAC-SHA256 signature on a signed JSON payload."""
    sig = payload.get("signature")
    if not isinstance(sig, str) or not sig:
        raise SigningError("Missing cryptographic signature on artifact/policy")
    key = secret.encode("utf-8") if isinstance(secret, str) else secret
    expected = hmac.new(key, _canonical_json(payload), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        raise SigningError("Cryptographic signature verification failed")


def verify_policy_bundle(
    policy: dict[str, Any],
    secret: str | bytes,
    min_anti_rollback_counter: int = 0,
    now_ts: float | None = None,
) -> int:
    """Verify signed policy signature, validity window, and monotonic anti-rollback counter."""
    verify_payload_signature(policy, secret)
    now = time.time() if now_ts is None else float(now_ts)

    not_before = policy.get("valid_from_ts")
    not_after = policy.get("valid_until_ts")
    if not_before is not None and now < float(not_before):
        raise SigningError("Policy is not yet valid")
    if not_after is not None and now > float(not_after):
        raise SigningError("Signed policy has expired")

    counter = int(policy.get("anti_rollback_counter", 0))
    if counter <= 0:
        raise SigningError("Policy must declare a positive anti_rollback_counter")
    if counter < min_anti_rollback_counter:
        raise SigningError(
            f"Policy rollback rejected: counter {counter} < accepted {min_anti_rollback_counter}"
        )
    return counter


def sign_checksum_manifest(checksum_file: Path, secret: str | bytes) -> dict[str, Any]:
    """Create a signed descriptor covering checksums.sha256 contents."""
    raw = checksum_file.read_bytes()
    manifest_sha256 = hashlib.sha256(raw).hexdigest()
    payload = {
        "manifest": checksum_file.name,
        "manifest_sha256": manifest_sha256,
        "signed_at_ts": round(time.time(), 3),
    }
    return sign_payload(payload, secret)


def verify_checksum_manifest_signature(
    checksum_file: Path, sig_file: Path, secret: str | bytes
) -> None:
    """Verify checksums.sha256 against its signed JSON companion file."""
    if not sig_file.exists():
        raise SigningError(f"Missing signature manifest: {sig_file}")
    payload = json.loads(sig_file.read_text(encoding="utf-8"))
    verify_payload_signature(payload, secret)
    actual = hashlib.sha256(checksum_file.read_bytes()).hexdigest()
    if not hmac.compare_digest(actual, str(payload.get("manifest_sha256", ""))):
        raise SigningError("checksums.sha256 digest does not match signed manifest")


def load_or_create_signing_key(key_path: Path) -> str:
    """Load an existing hex signing key from disk or provision a fresh 256-bit key."""
    if key_path.exists():
        secret = key_path.read_text(encoding="utf-8").strip()
        if not secret:
            raise SigningError(f"Signing key file is empty: {key_path}")
        return secret
    key_path.parent.mkdir(parents=True, exist_ok=True)
    secret = secrets.token_hex(32)
    key_path.write_text(secret + "\n", encoding="utf-8")
    return secret
