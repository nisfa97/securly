"""Authentication, rate limiting, SSRF protection, and scope enforcement."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import secrets
import socket
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from math import ceil
from threading import Lock
from urllib.parse import urlparse


class SecurityPolicyError(ValueError):
    """Raised when a request or AI tool call violates backend security policy."""


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    salt_hex = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt_hex.encode("utf-8"),
        200_000,
    ).hex()
    return digest, salt_hex


def verify_password(password: str, expected_hash: str, salt: str) -> bool:
    actual_hash, _ = hash_password(password, salt)
    return hmac.compare_digest(actual_hash, expected_hash)


def create_access_token(user_id: str, secret_key: str, ttl_seconds: int = 86400) -> str:
    payload = {
        "sub": user_id,
        "exp": int(time.time()) + ttl_seconds,
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(
        secret_key.encode("utf-8"), b64.encode("ascii"), hashlib.sha256
    ).hexdigest()
    return f"{b64}.{sig}"


def verify_access_token(token: str, secret_key: str) -> str | None:
    if "." not in token:
        return None
    b64, sig = token.split(".", 1)
    expected_sig = hmac.new(
        secret_key.encode("utf-8"), b64.encode("ascii"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return None
    padded = b64 + "=" * (-len(b64) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
    except Exception:
        return None
    if int(payload.get("exp", 0)) < int(time.time()):
        return None
    sub = payload.get("sub")
    return str(sub) if sub else None


class RateLimiter:
    """In-memory sliding-window rate limiter per user/key."""

    def __init__(self, max_requests: int, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def record_request(self, key: str) -> int | None:
        """Record an allowed request or return the seconds until a retry."""
        with self._lock:
            now = time.monotonic()
            bucket = self._hits[key]
            cutoff = now - self.window_seconds
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                return ceil(bucket[0] - cutoff) if bucket else self.window_seconds
            bucket.append(now)
            return None


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
    )


def validate_public_http_url(url: str, *, resolve_dns: bool = True) -> str:
    """Validates that a URL is public HTTP/HTTPS and does not target internal networks."""
    candidate = url.strip()
    parsed = urlparse(candidate)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise SecurityPolicyError("Only http and https URLs are permitted.")
    if not parsed.hostname:
        raise SecurityPolicyError("URL must include a valid hostname.")

    host = parsed.hostname.lower().rstrip(".")
    if host in {"localhost", "metadata.google.internal"} or host.endswith(
        (".local", ".internal", ".localhost")
    ):
        raise SecurityPolicyError(
            f"Blocked internal/reserved hostname: {host}"
        )

    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if _is_forbidden_ip(ip_obj):
            raise SecurityPolicyError(
                f"Blocked non-public IP address: {host}"
            )
        return candidate

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, None)
            for info in infos:
                addr_str = info[4][0].split("%")[0]
                resolved_ip = ipaddress.ip_address(addr_str)
                if _is_forbidden_ip(resolved_ip):
                    raise SecurityPolicyError(
                        f"Hostname {host} resolved to non-public IP {addr_str}."
                    )
        except socket.gaierror:
            # Unresolvable domains may still be queried safely via sandbox API
            pass

    return candidate


@dataclass(frozen=True)
class ApprovedScope:
    """Exact scope explicitly authorized by the user's consent record."""

    approved_url: str | None = None
    approved_file_sha256: str | None = None
    approved_file_name: str | None = None


ALLOWED_TOOLS = frozenset({"scan_approved_url", "scan_approved_file"})


def authorize_tool_call(
    *,
    tool_name: str,
    arguments: dict,
    scope: ApprovedScope,
) -> None:
    """Validates AI tool invocations against the user's approved scope."""
    if tool_name not in ALLOWED_TOOLS:
        raise SecurityPolicyError(f"Unauthorized tool invocation: {tool_name}")

    if tool_name == "scan_approved_url":
        requested_url = str(arguments.get("url", "")).strip()
        if not scope.approved_url or requested_url != scope.approved_url:
            raise SecurityPolicyError(
                "AI attempted to scan a URL outside the user's approved scope."
            )
        validate_public_http_url(requested_url)

    elif tool_name == "scan_approved_file":
        requested_sha = str(arguments.get("sha256", "")).strip().lower()
        if not scope.approved_file_sha256:
            raise SecurityPolicyError(
                "AI attempted to scan a file when no file was approved."
            )
        if requested_sha and requested_sha != scope.approved_file_sha256.lower():
            raise SecurityPolicyError(
                "AI attempted to scan a file hash outside the user's approved scope."
            )
