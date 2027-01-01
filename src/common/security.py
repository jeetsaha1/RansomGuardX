"""Authentication, RBAC, MFA, and local-caller verification (P-09, RGX-S1, RGX-S2)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Any

from src.common.db import Database


VALID_ROLES = {"Analyst", "Responder", "Administrator", "Read-only Auditor"}
RESPONSE_ROLES = {"Responder", "Administrator"}
ADMIN_ROLES = {"Administrator"}


def hash_password(password: str, salt: str | None = None) -> str:
    salt_val = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt_val.encode("utf-8"), 100_000
    ).hex()
    return f"pbkdf2_sha256${salt_val}${digest}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, salt_val, expected = stored_hash.split("$", 2)
    except ValueError:
        return False
    if scheme != "pbkdf2_sha256":
        return False
    candidate = hash_password(password, salt=salt_val)
    return hmac.compare_digest(candidate, stored_hash)


class SecurityError(PermissionError):
    """Raised on authentication, authorization, MFA, or device-identity failure."""


class SecurityManager:
    """Manages local/API caller tokens, RBAC roles, MFA verification, and endpoint auth."""

    def __init__(self, db: Database, secret: str | None = None) -> None:
        self.db = db
        self.secret = (
            secret
            or os.getenv("RANSOMGUARD_AUTH_SECRET")
            or secrets.token_hex(32)
        ).encode("utf-8")

    def create_user(
        self,
        username: str,
        role: str,
        password: str,
        mfa_secret: str | None = None,
    ) -> dict[str, Any]:
        if role not in VALID_ROLES:
            raise ValueError(f"Unsupported role: {role!r}")
        pw_hash = hash_password(password)
        self.db.upsert_user(username, role, pw_hash, mfa_secret=mfa_secret, active=True)
        return {"username": username, "role": role, "has_mfa": bool(mfa_secret)}

    def authenticate_user(
        self,
        username: str,
        password: str,
        mfa_code: str | None = None,
    ) -> dict[str, Any]:
        user = self.db.get_user(username)
        if not user or not user.get("active"):
            raise SecurityError("Invalid username or inactive account")
        if not verify_password(password, user["password_hash"]):
            raise SecurityError("Invalid credentials")
        mfa_secret = user.get("mfa_secret")
        mfa_verified = False
        if mfa_secret:
            if not mfa_code or not hmac.compare_digest(str(mfa_code), str(mfa_secret)):
                raise SecurityError("Valid MFA verification code required")
            mfa_verified = True
        return {
            "username": user["username"],
            "role": user["role"],
            "mfa_verified": mfa_verified,
        }

    def issue_token(
        self,
        username: str,
        role: str,
        *,
        mfa_verified: bool = False,
        ttl_seconds: int = 3600,
    ) -> str:
        if role not in VALID_ROLES:
            raise ValueError(f"Unsupported role: {role!r}")
        payload = {
            "sub": username,
            "role": role,
            "mfa": bool(mfa_verified),
            "exp": int(time.time()) + max(1, int(ttl_seconds)),
            "jti": secrets.token_hex(8),
        }
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        b64 = base64.urlsafe_b64encode(raw).decode("ascii")
        sig = hmac.new(self.secret, b64.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{b64}.{sig}"

    def verify_token(self, token: str | None) -> dict[str, Any]:
        if not token or "." not in token:
            raise SecurityError("Authentication token required")
        b64, sig = token.rsplit(".", 1)
        expected = hmac.new(self.secret, b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            raise SecurityError("Invalid authentication token")
        try:
            payload = json.loads(base64.urlsafe_b64decode(b64.encode("ascii")).decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise SecurityError("Malformed authentication token") from exc
        if int(payload.get("exp", 0)) < int(time.time()):
            raise SecurityError("Authentication token expired")
        role = payload.get("role")
        if role not in VALID_ROLES:
            raise SecurityError("Invalid role claim in token")
        return {
            "username": str(payload["sub"]),
            "role": str(role),
            "mfa_verified": bool(payload.get("mfa", False)),
        }

    def authorize_request(
        self,
        authorization_header: str | None,
        x_api_token: str | None = None,
        allowed_roles: set[str] | None = None,
        require_mfa: bool = False,
    ) -> dict[str, Any]:
        token = x_api_token
        if authorization_header and authorization_header.lower().startswith("bearer "):
            token = authorization_header[7:].strip()
        actor = self.verify_token(token)
        if allowed_roles and actor["role"] not in allowed_roles:
            raise SecurityError(
                f"Role {actor['role']!r} is not authorized for this operation"
            )
        if require_mfa and not actor["mfa_verified"]:
            raise SecurityError("MFA verification is required for this privileged operation")
        return actor

    @staticmethod
    def hash_device_secret(secret: str) -> str:
        return hashlib.sha256(secret.encode("utf-8")).hexdigest()

    def verify_endpoint_credentials(self, endpoint_id: str, device_secret: str) -> dict[str, Any]:
        endpoint = self.db.get_endpoint(endpoint_id)
        if not endpoint or endpoint.get("status") != "ENROLLED":
            raise SecurityError(f"Endpoint {endpoint_id!r} is not enrolled or has been revoked")
        candidate = self.hash_device_secret(device_secret)
        if not hmac.compare_digest(candidate, str(endpoint["device_secret_hash"])):
            raise SecurityError("Invalid endpoint credential")
        return endpoint
