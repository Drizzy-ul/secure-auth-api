"""Rate limiting infrastructure using SlowAPI with anti-spoofing IP resolution."""

import ipaddress
from fastapi import Request
from slowapi import Limiter
from slowapi.util import get_remote_address

from app.config import settings


def _is_valid_ip(value: str) -> bool:
    """Return True if value is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def get_client_ip(request: Request) -> str:
    """
    Extract client IP address safely.
    Only trusts X-Forwarded-For when TRUST_PROXY_HEADERS is explicitly enabled
    and (if TRUSTED_PROXIES is configured) the immediate peer is a trusted proxy,
    preventing attacker X-Forwarded-For spoofing to bypass rate limits or forge audit logs.
    """
    peer_ip = get_remote_address(request) or "127.0.0.1"

    if settings.TRUST_PROXY_HEADERS:
        trusted_proxies = settings.TRUSTED_PROXIES
        if not trusted_proxies or peer_ip in trusted_proxies:
            forwarded = request.headers.get("X-Forwarded-For")
            if forwarded:
                candidate = forwarded.split(",")[0].strip()
                if _is_valid_ip(candidate):
                    return candidate

    return peer_ip if _is_valid_ip(peer_ip) else "127.0.0.1"


# Global sliding-window rate limiter instance
limiter = Limiter(
    key_func=get_client_ip,
    default_limits=[settings.RATE_LIMIT_DEFAULT],
    strategy="moving-window",
    headers_enabled=True,
)
