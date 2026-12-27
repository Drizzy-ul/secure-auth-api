"""MFA business logic: TOTP generation, validation, activation, and recovery codes."""

from typing import List, Optional, Tuple
from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import flag_modified

from app.core.mfa import (
    generate_backup_codes,
    generate_qr_code_png_base64,
    generate_qr_code_svg,
    generate_totp_secret,
    get_totp_uri,
    hash_backup_code,
    verify_backup_code,
    verify_totp_code,
    verify_totp_code_with_timestep,
)
from app.models.user import User
from app.schemas.mfa import MFASetupResponse
from app.services.audit_service import log_security_event


async def initiate_mfa_setup(
    db: AsyncSession,
    user: User,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> MFASetupResponse:
    """
    Begin the MFA onboarding flow.
    Rejects setup if MFA is already active (preventing active secret overwrite without MFA verification).
    Stages the candidate TOTP secret in mfa_pending_secret until confirmed via /mfa/enable.
    """
    if user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="MFA is already enabled on this account. Disable MFA first before enrolling a new device.",
        )

    secret = generate_totp_secret()
    uri = get_totp_uri(secret, user.email)
    qr_png = generate_qr_code_png_base64(uri)
    qr_svg = generate_qr_code_svg(uri)

    user.mfa_pending_secret = secret
    await db.commit()
    await db.refresh(user)

    await log_security_event(
        db,
        event_type="MFA_SETUP_INITIATED",
        user_id=user.id,
        user_email=user.email,
        ip_address=ip_address,
        user_agent=user_agent,
        status="SUCCESS",
    )

    return MFASetupResponse(
        secret=secret,
        provisioning_uri=uri,
        qr_code_png_base64=qr_png,
        qr_code_svg=qr_svg,
    )


async def confirm_and_enable_mfa(
    db: AsyncSession,
    user: User,
    totp_code: str,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> List[str]:
    """
    Verify the initial TOTP code against mfa_pending_secret to ensure the user synced their authenticator.
    Promotes the pending secret to active mfa_secret, enables MFA, and generates 10 hashed backup codes.
    """
    if user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="MFA is already enabled on this account.",
        )

    pending_secret = user.mfa_pending_secret
    if not pending_secret:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="MFA setup has not been initiated. Call /mfa/setup first.",
        )

    if not verify_totp_code(pending_secret, totp_code):
        await log_security_event(
            db,
            event_type="MFA_ENABLE_FAILED",
            user_id=user.id,
            user_email=user.email,
            ip_address=ip_address,
            user_agent=user_agent,
            status="FAILURE",
            details={"reason": "Invalid verification code during setup"},
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid authentication code. Please check the time on your device and try again.",
        )

    raw_backup_codes = generate_backup_codes()
    hashed_codes = [hash_backup_code(code) for code in raw_backup_codes]

    user.mfa_secret = pending_secret
    user.mfa_pending_secret = None
    user.mfa_enabled = True
    user.last_totp_timestep = None
    user.backup_codes = hashed_codes
    flag_modified(user, "backup_codes")
    await db.commit()
    await db.refresh(user)

    await log_security_event(
        db,
        event_type="MFA_ENABLED",
        user_id=user.id,
        user_email=user.email,
        ip_address=ip_address,
        user_agent=user_agent,
        status="SUCCESS",
        details={"backup_codes_generated": len(raw_backup_codes)},
    )

    return raw_backup_codes


async def disable_mfa(
    db: AsyncSession,
    user: User,
    code: str,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> None:
    """Deactivate MFA on account after verifying TOTP or a backup code."""
    if not user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="MFA is not currently enabled for this account.",
        )

    is_valid, method = await verify_user_mfa(db, user, code, enforce_totp_replay=False, auto_commit=False)
    if not is_valid:
        await log_security_event(
            db,
            event_type="MFA_DISABLE_FAILED",
            user_id=user.id,
            user_email=user.email,
            ip_address=ip_address,
            user_agent=user_agent,
            status="FAILURE",
            details={"reason": "Invalid verification code during disable request"},
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid authentication code.",
        )

    user.mfa_enabled = False
    user.mfa_secret = None
    user.mfa_pending_secret = None
    user.last_totp_timestep = None
    user.backup_codes = []
    flag_modified(user, "backup_codes")
    await db.commit()
    await db.refresh(user)

    await log_security_event(
        db,
        event_type="MFA_DISABLED",
        user_id=user.id,
        user_email=user.email,
        ip_address=ip_address,
        user_agent=user_agent,
        status="WARNING",
        details={"verified_via": method},
    )


async def regenerate_backup_codes(
    db: AsyncSession,
    user: User,
    totp_code: str,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> List[str]:
    """Regenerate a new set of 10 backup codes after validating active TOTP."""
    if not user.mfa_enabled or not user.mfa_secret:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="MFA is not enabled on this account.",
        )

    if not verify_totp_code(user.mfa_secret, totp_code):
        await log_security_event(
            db,
            event_type="MFA_BACKUP_CODES_REGENERATE_FAILED",
            user_id=user.id,
            user_email=user.email,
            ip_address=ip_address,
            user_agent=user_agent,
            status="FAILURE",
            details={"reason": "Invalid TOTP code"},
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid TOTP authentication code.",
        )

    raw_backup_codes = generate_backup_codes()
    hashed_codes = [hash_backup_code(code) for code in raw_backup_codes]

    user.backup_codes = hashed_codes
    flag_modified(user, "backup_codes")
    await db.commit()
    await db.refresh(user)

    await log_security_event(
        db,
        event_type="MFA_BACKUP_CODES_REGENERATED",
        user_id=user.id,
        user_email=user.email,
        ip_address=ip_address,
        user_agent=user_agent,
        status="SUCCESS",
    )

    return raw_backup_codes


async def verify_user_mfa(
    db: AsyncSession,
    user: User,
    code: str,
    enforce_totp_replay: bool = False,
    auto_commit: bool = True,
) -> Tuple[bool, str]:
    """
    Verify an MFA code against user's active TOTP secret or backup recovery codes.
    - Requires user.mfa_enabled to be True.
    - When enforce_totp_replay is True, rejects any TOTP code from an already-used time-step (RFC 6238 §5.2).
    - If a backup code is matched, it is immediately invalidated and removed (single-use).
    Returns (is_valid, method) where method is 'totp', 'backup_code', or 'none'.
    """
    if not user.mfa_enabled or not user.mfa_secret:
        return False, "none"

    cleaned_code = code.strip()

    # 1. Test TOTP verification
    is_totp_valid, matched_timestep = verify_totp_code_with_timestep(
        secret=user.mfa_secret,
        code=cleaned_code,
        last_used_timestep=user.last_totp_timestep if enforce_totp_replay else None,
    )
    if is_totp_valid:
        if enforce_totp_replay and matched_timestep is not None:
            user.last_totp_timestep = matched_timestep
            if auto_commit:
                await db.commit()
        return True, "totp"

    # 2. Test Backup Codes
    if user.backup_codes:
        for idx, hashed_code in enumerate(user.backup_codes):
            if verify_backup_code(cleaned_code, hashed_code):
                updated_backup_codes = list(user.backup_codes)
                updated_backup_codes.pop(idx)
                user.backup_codes = updated_backup_codes
                flag_modified(user, "backup_codes")
                if auto_commit:
                    await db.commit()
                return True, "backup_code"

    return False, "none"
