"""Tests for Multi-Factor Authentication (TOTP, replay protection, challenge security, and recovery codes)."""

import pyotp
import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_mfa_lifecycle(client: AsyncClient, regular_user):
    """
    Complete end-to-end MFA lifecycle:
    1. Authenticate to obtain access token.
    2. Initiate MFA setup -> receive staged secret + QR codes.
    3. Try enabling MFA with invalid code -> rejected.
    4. Enable MFA with valid TOTP -> receive backup codes.
    5. Verify /mfa/setup cannot overwrite active MFA while enabled.
    6. Log in -> receives MFA challenge response instead of direct access token.
    7. Complete MFA challenge with TOTP code -> receive access & refresh tokens.
    8. Verify consumed MFA challenge token cannot be replayed.
    9. Verify same-window TOTP code cannot be replayed on a second login (RFC 6238 §5.2).
    10. Log in again and use single-use backup recovery code.
    11. Verify used backup code cannot be used again.
    12. Disable MFA.
    """
    # 1. Login to get session
    login_res = await client.post(
        "/api/v1/auth/login",
        json={"email": "regular.user@example.com", "password": "Secur3P@ssw0rd!"},
    )
    access_token = login_res.json()["access_token"]
    headers = {"Authorization": f"Bearer {access_token}"}

    # 2. Setup MFA
    setup_res = await client.post("/api/v1/mfa/setup", headers=headers)
    assert setup_res.status_code == 200
    setup_data = setup_res.json()
    secret = setup_data["secret"]
    assert "otpauth://" in setup_data["provisioning_uri"]
    assert "data:image/png;base64," in setup_data["qr_code_png_base64"]
    assert "<svg" in setup_data["qr_code_svg"]

    # 3. Invalid code rejection
    bad_enable = await client.post(
        "/api/v1/mfa/enable",
        json={"code": "000000"},
        headers=headers,
    )
    assert bad_enable.status_code == 400

    # 4. Valid enable
    totp = pyotp.TOTP(secret)
    valid_code = totp.now()
    enable_res = await client.post(
        "/api/v1/mfa/enable",
        json={"code": valid_code},
        headers=headers,
    )
    assert enable_res.status_code == 200
    backup_codes = enable_res.json()["backup_codes"]
    assert len(backup_codes) == 10
    assert len(set(backup_codes)) == 10  # All 10 codes strictly unique
    assert "-" in backup_codes[0]

    # 5. Attempting /mfa/setup or /mfa/enable again while MFA is active MUST be rejected (400)
    overwrite_attempt = await client.post("/api/v1/mfa/setup", headers=headers)
    assert overwrite_attempt.status_code == 400
    assert "already enabled" in overwrite_attempt.json()["detail"]

    # 6. Subsequent Login gives MFA Challenge
    mfa_login_res = await client.post(
        "/api/v1/auth/login",
        json={"email": "regular.user@example.com", "password": "Secur3P@ssw0rd!"},
    )
    assert mfa_login_res.status_code == 200
    challenge = mfa_login_res.json()
    assert challenge.get("mfa_required") is True
    mfa_token = challenge["mfa_token"]

    # 7. Verify MFA Challenge with TOTP
    used_totp_code = totp.now()
    totp_verify = await client.post(
        "/api/v1/auth/login/mfa",
        json={"mfa_token": mfa_token, "code": used_totp_code},
    )
    assert totp_verify.status_code == 200
    session_tokens = totp_verify.json()
    assert "access_token" in session_tokens

    # 8. Replaying the already-consumed mfa_token MUST fail even with a valid backup code
    mfa_token_replay = await client.post(
        "/api/v1/auth/login/mfa",
        json={"mfa_token": mfa_token, "code": backup_codes[1]},
    )
    assert mfa_token_replay.status_code == 401

    # 9. Replaying the exact same 6-digit TOTP code on a brand-new challenge in the same 30s window MUST fail (RFC 6238 §5.2)
    login_for_totp_replay = await client.post(
        "/api/v1/auth/login",
        json={"email": "regular.user@example.com", "password": "Secur3P@ssw0rd!"},
    )
    mfa_token_totp_replay = login_for_totp_replay.json()["mfa_token"]
    totp_replay_res = await client.post(
        "/api/v1/auth/login/mfa",
        json={"mfa_token": mfa_token_totp_replay, "code": used_totp_code},
    )
    assert totp_replay_res.status_code == 401

    # 10. Login with Backup Code
    login_for_backup = await client.post(
        "/api/v1/auth/login",
        json={"email": "regular.user@example.com", "password": "Secur3P@ssw0rd!"},
    )
    mfa_token_2 = login_for_backup.json()["mfa_token"]

    test_backup_code = backup_codes[0]
    backup_verify = await client.post(
        "/api/v1/auth/login/mfa",
        json={"mfa_token": mfa_token_2, "code": test_backup_code},
    )
    assert backup_verify.status_code == 200

    # 11. Verify consumed backup code cannot be reused
    login_for_backup_reuse = await client.post(
        "/api/v1/auth/login",
        json={"email": "regular.user@example.com", "password": "Secur3P@ssw0rd!"},
    )
    mfa_token_3 = login_for_backup_reuse.json()["mfa_token"]

    backup_reuse_verify = await client.post(
        "/api/v1/auth/login/mfa",
        json={"mfa_token": mfa_token_3, "code": test_backup_code},
    )
    assert backup_reuse_verify.status_code == 401

    # 12. Disable MFA
    current_session = backup_verify.json()["access_token"]
    current_headers = {"Authorization": f"Bearer {current_session}"}

    disable_res = await client.post(
        "/api/v1/mfa/disable",
        json={"code": totp.now()},
        headers=current_headers,
    )
    assert disable_res.status_code == 200

    # Next login should be direct without MFA
    direct_login = await client.post(
        "/api/v1/auth/login",
        json={"email": "regular.user@example.com", "password": "Secur3P@ssw0rd!"},
    )
    assert direct_login.status_code == 200
    assert "access_token" in direct_login.json()
    assert direct_login.json().get("mfa_required") is None


@pytest.mark.asyncio
async def test_mfa_challenge_burned_after_max_failed_attempts(client: AsyncClient, regular_user):
    """Verify an MFA challenge token is permanently burned after 5 failed code guesses."""
    login_res = await client.post(
        "/api/v1/auth/login",
        json={"email": "regular.user@example.com", "password": "Secur3P@ssw0rd!"},
    )
    headers = {"Authorization": f"Bearer {login_res.json()['access_token']}"}

    setup_res = await client.post("/api/v1/mfa/setup", headers=headers)
    secret = setup_res.json()["secret"]
    totp = pyotp.TOTP(secret)

    enable_res = await client.post(
        "/api/v1/mfa/enable",
        json={"code": totp.now()},
        headers=headers,
    )
    backup_codes = enable_res.json()["backup_codes"]

    challenge_res = await client.post(
        "/api/v1/auth/login",
        json={"email": "regular.user@example.com", "password": "Secur3P@ssw0rd!"},
    )
    mfa_token = challenge_res.json()["mfa_token"]

    # Submit 5 wrong codes
    for _ in range(5):
        bad_res = await client.post(
            "/api/v1/auth/login/mfa",
            json={"mfa_token": mfa_token, "code": "000000"},
        )
        assert bad_res.status_code == 401

    # 6th attempt with a VALID unused backup code MUST still fail because the challenge was burned!
    burned_res = await client.post(
        "/api/v1/auth/login/mfa",
        json={"mfa_token": mfa_token, "code": backup_codes[0]},
    )
    assert burned_res.status_code == 401
    assert "already used" in burned_res.json()["detail"]
