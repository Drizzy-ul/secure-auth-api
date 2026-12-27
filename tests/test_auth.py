"""Tests for user registration, authentication, lockout, session revocation, and token rotation."""

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_register_success(client: AsyncClient):
    """Test successful user registration with compliant password."""
    response = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "newuser@example.com",
            "password": "StrongPassword123!",
            "full_name": "New User",
        },
    )
    assert response.status_code == 201
    data = response.json()
    assert data["email"] == "newuser@example.com"
    assert data["full_name"] == "New User"
    assert data["role"] == "user"
    assert "password" not in data
    assert "hashed_password" not in data


@pytest.mark.asyncio
async def test_register_long_password_over_72_bytes(client: AsyncClient):
    """Verify passwords exceeding 72 UTF-8 bytes (up to 128 chars) hash and verify without crashing or truncating."""
    long_password = ("A" * 50) + ("b" * 45) + "12345!@#"  # 103 characters (>72 bytes)
    reg_res = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "longpass@example.com",
            "password": long_password,
            "full_name": "Long Password User",
        },
    )
    assert reg_res.status_code == 201

    # Full password succeeds
    login_ok = await client.post(
        "/api/v1/auth/login",
        json={"email": "longpass@example.com", "password": long_password},
    )
    assert login_ok.status_code == 200

    # Differing only after byte 72 MUST fail (proving no 72-byte silent truncation!)
    truncated_variant = long_password[:-1] + "$"
    login_bad = await client.post(
        "/api/v1/auth/login",
        json={"email": "longpass@example.com", "password": truncated_variant},
    )
    assert login_bad.status_code == 401


@pytest.mark.asyncio
async def test_register_duplicate_email(client: AsyncClient):
    """Test rejection of duplicate email registration."""
    payload = {
        "email": "duplicate@example.com",
        "password": "StrongPassword123!",
        "full_name": "First Instance",
    }
    res1 = await client.post("/api/v1/auth/register", json=payload)
    assert res1.status_code == 201

    res2 = await client.post("/api/v1/auth/register", json=payload)
    assert res2.status_code == 409
    assert "already exists" in res2.json()["detail"]


@pytest.mark.asyncio
async def test_register_weak_passwords(client: AsyncClient):
    """Test validation errors for passwords not meeting NIST/Security+ standards."""
    weak_passwords = [
        ("short1!", "at least 8 characters"),
        ("nouppercase123!", "uppercase letter"),
        ("NOLOWERCASE123!", "lowercase letter"),
        ("NoNumbersHere!", "digit"),
        ("NoSpecialCharacters123", "special character"),
    ]

    for pwd, _ in weak_passwords:
        res = await client.post(
            "/api/v1/auth/register",
            json={
                "email": f"test_{pwd[:4]}@example.com",
                "password": pwd,
            },
        )
        assert res.status_code == 422


@pytest.mark.asyncio
async def test_login_success(client: AsyncClient, regular_user):
    """Test successful standard login without MFA."""
    response = await client.post(
        "/api/v1/auth/login",
        json={
            "email": "regular.user@example.com",
            "password": "Secur3P@ssw0rd!",
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert "access_token" in data
    assert "refresh_token" in data
    assert data["token_type"] == "bearer"
    assert data["role"] == "user"


@pytest.mark.asyncio
async def test_login_bad_credentials(client: AsyncClient, regular_user):
    """Test login failure with invalid password or non-existent user."""
    res1 = await client.post(
        "/api/v1/auth/login",
        json={
            "email": "regular.user@example.com",
            "password": "WrongPassword123!",
        },
    )
    assert res1.status_code == 401

    res2 = await client.post(
        "/api/v1/auth/login",
        json={
            "email": "ghost@example.com",
            "password": "Secur3P@ssw0rd!",
        },
    )
    assert res2.status_code == 401


@pytest.mark.asyncio
async def test_account_lockout_on_brute_force(client: AsyncClient, regular_user):
    """Test that 5 consecutive failed logins lock the account (423 Locked), blocking even valid credentials."""
    for _ in range(5):
        res = await client.post(
            "/api/v1/auth/login",
            json={"email": "regular.user@example.com", "password": "WrongPassword123!"},
        )
        assert res.status_code == 401

    # 6th attempt even with VALID password must be rejected with 423 Locked
    locked_res = await client.post(
        "/api/v1/auth/login",
        json={"email": "regular.user@example.com", "password": "Secur3P@ssw0rd!"},
    )
    assert locked_res.status_code == 423
    assert "temporarily locked" in locked_res.json()["detail"]


@pytest.mark.asyncio
async def test_refresh_token_rotation_and_replay_defense(client: AsyncClient, regular_user):
    """
    Test refresh token rotation and replay attack mitigation:
    1. Login to obtain Refresh Token R1.
    2. Use R1 to rotate and obtain R2 (R1 is now invalidated).
    3. Reusing R1 must be detected as a replay attack and revoke the token family!
    """
    login_res = await client.post(
        "/api/v1/auth/login",
        json={
            "email": "regular.user@example.com",
            "password": "Secur3P@ssw0rd!",
        },
    )
    r1 = login_res.json()["refresh_token"]

    rotate_res = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": r1},
    )
    assert rotate_res.status_code == 200
    r2 = rotate_res.json()["refresh_token"]
    assert r1 != r2

    replay_res = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": r1},
    )
    assert replay_res.status_code == 401
    assert "Token reuse detected" in replay_res.json()["detail"]

    r2_res = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": r2},
    )
    assert r2_res.status_code == 401


@pytest.mark.asyncio
async def test_password_change_invalidates_access_and_refresh_tokens(client: AsyncClient, regular_user):
    """Verify password change rejects identical password and immediately revokes active access & refresh tokens."""
    login_res = await client.post(
        "/api/v1/auth/login",
        json={"email": "regular.user@example.com", "password": "Secur3P@ssw0rd!"},
    )
    access_token = login_res.json()["access_token"]
    refresh_token = login_res.json()["refresh_token"]
    headers = {"Authorization": f"Bearer {access_token}"}

    # Reject identical password
    same_pwd_res = await client.post(
        "/api/v1/users/me/change-password",
        json={"current_password": "Secur3P@ssw0rd!", "new_password": "Secur3P@ssw0rd!"},
        headers=headers,
    )
    assert same_pwd_res.status_code == 400

    # Valid password change
    change_res = await client.post(
        "/api/v1/users/me/change-password",
        json={"current_password": "Secur3P@ssw0rd!", "new_password": "UpdatedP@ssw0rd99!"},
        headers=headers,
    )
    assert change_res.status_code == 200

    # Prior access token MUST immediately fail due to token_version increment
    me_res = await client.get("/api/v1/users/me", headers=headers)
    assert me_res.status_code == 401

    # Prior refresh token MUST also fail
    refresh_res = await client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_token})
    assert refresh_res.status_code == 401


@pytest.mark.asyncio
async def test_logout_and_logout_all(client: AsyncClient, regular_user):
    """Test single-session logout and global logout-all invalidating access tokens."""
    login1 = await client.post(
        "/api/v1/auth/login",
        json={"email": "regular.user@example.com", "password": "Secur3P@ssw0rd!"},
    )
    refresh1 = login1.json()["refresh_token"]

    logout_res = await client.post("/api/v1/auth/logout", json={"refresh_token": refresh1})
    assert logout_res.status_code == 200

    post_logout_refresh = await client.post("/api/v1/auth/refresh", json={"refresh_token": refresh1})
    assert post_logout_refresh.status_code == 401

    # Now test /logout-all invalidating active access tokens across devices
    login2 = await client.post(
        "/api/v1/auth/login",
        json={"email": "regular.user@example.com", "password": "Secur3P@ssw0rd!"},
    )
    access2 = login2.json()["access_token"]
    refresh2 = login2.json()["refresh_token"]
    headers2 = {"Authorization": f"Bearer {access2}"}

    logout_all_res = await client.post("/api/v1/auth/logout-all", headers=headers2)
    assert logout_all_res.status_code == 200

    assert (await client.get("/api/v1/users/me", headers=headers2)).status_code == 401
    assert (await client.post("/api/v1/auth/refresh", json={"refresh_token": refresh2})).status_code == 401
