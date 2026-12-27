"""Tests for token tampering, rate limiting, IP spoofing defense, config validation, and headers."""

from httpx import AsyncClient
from pydantic import ValidationError
import pytest

from app.config import Settings
from app.core.rate_limit import limiter
from app.core.security import hash_password, verify_password


@pytest.mark.asyncio
async def test_tampered_jwt_token_rejection(client: AsyncClient, regular_user):
    """Test that forged or tampered JWT tokens are strictly rejected."""
    fake_token = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    headers = {"Authorization": f"Bearer {fake_token}"}
    res = await client.get("/api/v1/users/me", headers=headers)
    assert res.status_code == 401
    assert "Invalid token" in res.json()["detail"] or "Could not validate credentials" in res.json()["detail"]


@pytest.mark.asyncio
async def test_wrong_token_type_misuse(client: AsyncClient, regular_user):
    """Test that presenting a refresh token as an access token in the Authorization header is rejected."""
    login_res = await client.post(
        "/api/v1/auth/login",
        json={"email": "regular.user@example.com", "password": "Secur3P@ssw0rd!"},
    )
    refresh_token = login_res.json()["refresh_token"]

    headers = {"Authorization": f"Bearer {refresh_token}"}
    res = await client.get("/api/v1/users/me", headers=headers)
    assert res.status_code == 401
    assert "Invalid token type" in res.json()["detail"]


@pytest.mark.asyncio
async def test_security_response_headers(client: AsyncClient):
    """Verify presence of OWASP security headers on HTTP responses."""
    response = await client.get("/health")
    assert response.status_code == 200
    headers = response.headers

    assert headers.get("X-Content-Type-Options") == "nosniff"
    assert headers.get("X-Frame-Options") == "DENY"
    assert headers.get("X-XSS-Protection") == "1; mode=block"
    assert "Strict-Transport-Security" in headers
    assert "Content-Security-Policy" in headers
    assert "Permissions-Policy" in headers
    assert "Cache-Control" in headers


@pytest.mark.asyncio
async def test_sliding_window_rate_limiting_and_xff_anti_spoofing(client: AsyncClient):
    """
    Verify that:
    1. Sliding-window rate limiting triggers 429 Too Many Requests after 5/min on /auth/login.
    2. Spoofing a different X-Forwarded-For IP on each request does NOT bypass rate limiting
       when TRUST_PROXY_HEADERS is False.
    """
    limiter.reset()
    limiter.enabled = True
    try:
        for i in range(5):
            res = await client.post(
                "/api/v1/auth/login",
                json={"email": f"probe{i}@example.com", "password": "WrongPassword1!"},
                headers={"X-Forwarded-For": f"203.0.113.{i + 10}"},
            )
            assert res.status_code == 401

        # 6th request with yet another spoofed X-Forwarded-For IP MUST be blocked with 429!
        blocked = await client.post(
            "/api/v1/auth/login",
            json={"email": "probe6@example.com", "password": "WrongPassword1!"},
            headers={"X-Forwarded-For": "198.51.100.99"},
        )
        assert blocked.status_code == 429
    finally:
        limiter.enabled = False
        limiter.reset()


def test_config_cors_json_parsing_and_production_secret_guard():
    """Verify JSON array CORS_ORIGINS parsing and fail-closed production SECRET_KEY validation."""
    cfg = Settings(
        ENVIRONMENT="development",
        SECRET_KEY="a-valid-custom-secret-key-with-at-least-32-bytes!",
        CORS_ORIGINS='["https://app.example.com", "https://admin.example.com"]',
    )
    assert cfg.CORS_ORIGINS == ["https://app.example.com", "https://admin.example.com"]

    # Production MUST reject default/placeholder secrets
    with pytest.raises(ValidationError):
        Settings(
            ENVIRONMENT="production",
            SECRET_KEY="replace-this-with-a-random-secret-key-at-least-32-chars-long",
        )

    # Short keys (<32 bytes) MUST be rejected in any environment
    with pytest.raises(ValidationError):
        Settings(
            ENVIRONMENT="development",
            SECRET_KEY="too-short-secret",
        )


def test_password_hashing_and_verification():
    """Verify SHA-256 + bcrypt hashing generates unique salts and validates timing-safely."""
    pwd = "Secur3P@ssw0rd!"
    hash1 = hash_password(pwd)
    hash2 = hash_password(pwd)

    assert hash1 != hash2  # Different salts
    assert verify_password(pwd, hash1) is True
    assert verify_password(pwd, hash2) is True
    assert verify_password("WrongPassword!", hash1) is False
