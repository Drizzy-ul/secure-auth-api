"""Authentication service managing registration, login, lockout, MFA challenges, token issuance, and rotation."""

from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple, Union
import uuid
from fastapi import HTTPException, status
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.rbac import Role, get_role_permissions
from app.core.security import (
    TOKEN_TYPE_MFA_PENDING,
    TOKEN_TYPE_REFRESH,
    create_access_token,
    create_mfa_pending_token,
    create_refresh_token,
    decode_token,
    hash_password,
    hash_token,
    verify_dummy_password,
    verify_password,
    verify_token_hash,
)
from app.models.token import MFAChallenge, RefreshToken
from app.models.user import User
from app.schemas.auth import (
    MFAPendingResponse,
    TokenResponse,
    UserRegisterRequest,
)
from app.services.audit_service import log_security_event
from app.services.mfa_service import verify_user_mfa


def _ensure_utc(dt: datetime) -> datetime:
    """Normalize naive datetimes (e.g. from SQLite) to UTC-aware datetimes."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


async def register_user(
    db: AsyncSession,
    register_data: UserRegisterRequest,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> User:
    """Register a new user account with validated credentials and atomic duplicate-email handling."""
    email_clean = register_data.email.lower().strip()

    existing = await db.execute(select(User).where(User.email == email_clean))
    if existing.scalar_one_or_none():
        await log_security_event(
            db,
            event_type="REGISTER_FAILED_DUPLICATE_EMAIL",
            user_email=email_clean,
            ip_address=ip_address,
            user_agent=user_agent,
            status="WARNING",
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email address already exists.",
        )

    user = User(
        email=email_clean,
        hashed_password=hash_password(register_data.password),
        full_name=register_data.full_name,
        role=Role.USER.value,
        is_active=True,
        is_verified=False,
        mfa_enabled=False,
    )
    db.add(user)
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        await log_security_event(
            db,
            event_type="REGISTER_FAILED_DUPLICATE_EMAIL",
            user_email=email_clean,
            ip_address=ip_address,
            user_agent=user_agent,
            status="WARNING",
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email address already exists.",
        )

    await db.refresh(user)

    await log_security_event(
        db,
        event_type="USER_REGISTERED",
        user_id=user.id,
        user_email=user.email,
        ip_address=ip_address,
        user_agent=user_agent,
        status="SUCCESS",
    )
    return user


async def create_user_tokens(
    db: AsyncSession,
    user: User,
    family_id: Optional[str] = None,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
    auto_commit: bool = True,
) -> TokenResponse:
    """
    Issue a new Access Token and single-use Refresh Token bound to user.token_version.
    Stores the SHA-256 hashed refresh token with family tracking.
    """
    permissions = get_role_permissions(user.role)
    access_token = create_access_token(
        subject=user.id,
        role=user.role,
        permissions=permissions,
        token_version=user.token_version,
    )

    token_family = family_id or str(uuid.uuid4())
    raw_refresh_token, jti = create_refresh_token(
        subject=user.id,
        token_version=user.token_version,
    )

    expires_at = datetime.now(timezone.utc) + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)

    token_entity = RefreshToken(
        user_id=user.id,
        token_hash=hash_token(raw_refresh_token),
        jti=jti,
        family_id=token_family,
        is_revoked=False,
        expires_at=expires_at,
    )
    db.add(token_entity)
    if auto_commit:
        await db.commit()

    return TokenResponse(
        access_token=access_token,
        refresh_token=raw_refresh_token,
        token_type="bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        role=user.role,
        permissions=permissions,
    )


async def authenticate_user(
    db: AsyncSession,
    email: str,
    password: str,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> Tuple[User, bool, Union[TokenResponse, MFAPendingResponse]]:
    """
    Authenticate primary credentials with constant-time anti-enumeration and brute-force account lockout.
    If MFA is enabled, returns (user, True, MFAPendingResponse) with a stateful single-use challenge token.
    Otherwise returns (user, False, TokenResponse).
    """
    email_clean = email.lower().strip()
    now = datetime.now(timezone.utc)
    result = await db.execute(select(User).where(User.email == email_clean))
    user = result.scalar_one_or_none()

    if user is None:
        # Constant-time dummy bcrypt check prevents timing-based email enumeration
        verify_dummy_password(password)
        await log_security_event(
            db,
            event_type="LOGIN_FAILED_BAD_CREDENTIALS",
            user_email=email_clean,
            ip_address=ip_address,
            user_agent=user_agent,
            status="FAILURE",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Check active brute-force account lockout window
    if user.locked_until is not None:
        locked_until_utc = _ensure_utc(user.locked_until)
        if locked_until_utc > now:
            verify_dummy_password(password)
            await log_security_event(
                db,
                event_type="LOGIN_FAILED_ACCOUNT_LOCKED",
                user_id=user.id,
                user_email=user.email,
                ip_address=ip_address,
                user_agent=user_agent,
                status="WARNING",
                details={"locked_until": locked_until_utc.isoformat()},
            )
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail="Account is temporarily locked due to multiple failed login attempts. Please try again later.",
            )
        else:
            user.locked_until = None
            user.failed_login_attempts = 0

    if not verify_password(password, user.hashed_password):
        user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
        if user.failed_login_attempts >= settings.MAX_FAILED_LOGIN_ATTEMPTS:
            user.locked_until = now + timedelta(minutes=settings.ACCOUNT_LOCKOUT_MINUTES)
            await db.commit()
            await log_security_event(
                db,
                event_type="ACCOUNT_LOCKED_BRUTE_FORCE",
                user_id=user.id,
                user_email=user.email,
                ip_address=ip_address,
                user_agent=user_agent,
                status="WARNING",
                details={
                    "failed_attempts": user.failed_login_attempts,
                    "lockout_minutes": settings.ACCOUNT_LOCKOUT_MINUTES,
                },
            )
        else:
            await db.commit()
            await log_security_event(
                db,
                event_type="LOGIN_FAILED_BAD_CREDENTIALS",
                user_id=user.id,
                user_email=user.email,
                ip_address=ip_address,
                user_agent=user_agent,
                status="FAILURE",
                details={"failed_attempts": user.failed_login_attempts},
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_active:
        await log_security_event(
            db,
            event_type="LOGIN_FAILED_INACTIVE_ACCOUNT",
            user_id=user.id,
            user_email=user.email,
            ip_address=ip_address,
            user_agent=user_agent,
            status="WARNING",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This user account has been deactivated.",
        )

    # Reset failed login counter upon valid primary credential authentication
    user.failed_login_attempts = 0
    user.locked_until = None

    # Check Multi-Factor Authentication requirement
    if user.mfa_enabled:
        mfa_token, challenge_jti = create_mfa_pending_token(
            subject=user.id,
            token_version=user.token_version,
        )
        challenge_entity = MFAChallenge(
            user_id=user.id,
            jti=challenge_jti,
            token_hash=hash_token(mfa_token),
            failed_attempts=0,
            is_consumed=False,
            expires_at=now + timedelta(minutes=settings.MFA_TOKEN_EXPIRE_MINUTES),
        )
        db.add(challenge_entity)
        await db.commit()

        await log_security_event(
            db,
            event_type="MFA_CHALLENGE_ISSUED",
            user_id=user.id,
            user_email=user.email,
            ip_address=ip_address,
            user_agent=user_agent,
            status="SUCCESS",
        )
        return user, True, MFAPendingResponse(mfa_token=mfa_token)

    # Standard Login Success
    user.last_login = now
    tokens = await create_user_tokens(
        db,
        user,
        ip_address=ip_address,
        user_agent=user_agent,
        auto_commit=False,
    )
    await db.commit()

    await log_security_event(
        db,
        event_type="LOGIN_SUCCESS",
        user_id=user.id,
        user_email=user.email,
        ip_address=ip_address,
        user_agent=user_agent,
        status="SUCCESS",
        details={"mfa_used": False},
    )
    return user, False, tokens


async def verify_mfa_login(
    db: AsyncSession,
    mfa_token: str,
    code: str,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> TokenResponse:
    """
    Validate the second factor (TOTP code or backup code) using the stateful, single-use MFA challenge token.
    - Enforces single-use consumption and max failed attempt threshold on MFAChallenge.
    - Enforces RFC 6238 TOTP replay defense so the same TOTP window cannot be reused across logins.
    """
    try:
        payload = decode_token(mfa_token, expected_type=TOKEN_TYPE_MFA_PENDING)
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(e),
            headers={"WWW-Authenticate": "Bearer"},
        )

    user_id = payload.get("sub")
    challenge_jti = payload.get("jti")
    token_tv = payload.get("tv", 0)
    now = datetime.now(timezone.utc)

    # Validate stateful MFA challenge record
    challenge_res = await db.execute(
        select(MFAChallenge).where(MFAChallenge.jti == challenge_jti)
    )
    challenge = challenge_res.scalar_one_or_none()
    if (
        challenge is None
        or challenge.user_id != user_id
        or not verify_token_hash(mfa_token, challenge.token_hash)
        or challenge.is_consumed
        or _ensure_utc(challenge.expires_at) < now
        or challenge.failed_attempts >= settings.MAX_MFA_CHALLENGE_ATTEMPTS
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid, expired, or already used MFA challenge token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()

    if not user or not user.is_active or not user.mfa_enabled or user.token_version != token_tv:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User unavailable, MFA not active, or challenge invalidated.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    is_valid, method = await verify_user_mfa(
        db,
        user,
        code,
        enforce_totp_replay=True,
        auto_commit=False,
    )
    if not is_valid:
        challenge.failed_attempts += 1
        if challenge.failed_attempts >= settings.MAX_MFA_CHALLENGE_ATTEMPTS:
            challenge.is_consumed = True
        await db.commit()

        await log_security_event(
            db,
            event_type="MFA_LOGIN_FAILED",
            user_id=user.id,
            user_email=user.email,
            ip_address=ip_address,
            user_agent=user_agent,
            status="FAILURE",
            details={
                "reason": "Invalid or replayed TOTP / backup code",
                "failed_attempts": challenge.failed_attempts,
                "challenge_burned": challenge.is_consumed,
            },
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid two-factor authentication code.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Atomically consume the MFA challenge to prevent concurrent race replay
    consume_res = await db.execute(
        update(MFAChallenge)
        .where(MFAChallenge.id == challenge.id, MFAChallenge.is_consumed.is_(False))
        .values(is_consumed=True)
    )
    if consume_res.rowcount != 1:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="MFA challenge token has already been used.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user.last_login = now
    tokens = await create_user_tokens(
        db,
        user,
        ip_address=ip_address,
        user_agent=user_agent,
        auto_commit=False,
    )
    await db.commit()

    await log_security_event(
        db,
        event_type="MFA_LOGIN_SUCCESS",
        user_id=user.id,
        user_email=user.email,
        ip_address=ip_address,
        user_agent=user_agent,
        status="SUCCESS",
        details={"verification_method": method},
    )
    return tokens


async def _revoke_token_family_on_replay(
    db: AsyncSession,
    family_id: str,
    user_id: Optional[str],
    token_jti: Optional[str],
    ip_address: Optional[str],
    user_agent: Optional[str],
) -> None:
    """Revoke every refresh token in a compromised token family and record an audit warning."""
    await db.execute(
        update(RefreshToken)
        .where(RefreshToken.family_id == family_id)
        .values(is_revoked=True)
    )
    await db.commit()

    await log_security_event(
        db,
        event_type="SUSPICIOUS_TOKEN_REPLAY_DETECTED",
        user_id=user_id,
        ip_address=ip_address,
        user_agent=user_agent,
        status="WARNING",
        details={
            "jti": token_jti,
            "family_id": family_id,
            "action": "All sessions in family revoked",
        },
    )


async def refresh_token_pair(
    db: AsyncSession,
    refresh_token_str: str,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> TokenResponse:
    """
    Perform Atomic Refresh Token Rotation:
    - Decodes token and verifies signature and token_version.
    - Verifies SHA-256 database hash in constant time.
    - Atomically revokes old token (catching concurrent race replays) and triggers Family Revocation on reuse.
    - Issues fresh token pair preserving the family chain.
    """
    try:
        payload = decode_token(refresh_token_str, expected_type=TOKEN_TYPE_REFRESH)
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(e),
            headers={"WWW-Authenticate": "Bearer"},
        )

    token_jti = payload.get("jti")
    user_id = payload.get("sub")
    token_tv = payload.get("tv", 0)

    result = await db.execute(select(RefreshToken).where(RefreshToken.jti == token_jti))
    token_record = result.scalar_one_or_none()

    if (
        not token_record
        or token_record.user_id != user_id
        or not verify_token_hash(refresh_token_str, token_record.token_hash)
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # REPLAY ATTACK DETECTION
    if token_record.is_revoked:
        await _revoke_token_family_on_replay(
            db=db,
            family_id=token_record.family_id,
            user_id=user_id,
            token_jti=token_jti,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Security alert: Token reuse detected. All active sessions in this sequence have been revoked.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Verify expiration against database stored timestamp
    now = datetime.now(timezone.utc)
    if _ensure_utc(token_record.expires_at) < now:
        token_record.is_revoked = True
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token has expired. Please log in again.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Fetch user and verify account state & token_version
    user_res = await db.execute(select(User).where(User.id == user_id))
    user = user_res.scalar_one_or_none()
    if not user or not user.is_active or user.token_version != token_tv:
        token_record.is_revoked = True
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User session invalidated or account inactive.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Atomic conditional consumption to eliminate concurrent rotation TOCTOU race conditions
    consume_res = await db.execute(
        update(RefreshToken)
        .where(RefreshToken.id == token_record.id, RefreshToken.is_revoked.is_(False))
        .values(is_revoked=True)
    )
    if consume_res.rowcount != 1:
        await _revoke_token_family_on_replay(
            db=db,
            family_id=token_record.family_id,
            user_id=user_id,
            token_jti=token_jti,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Security alert: Token reuse detected. All active sessions in this sequence have been revoked.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Rotate into a new token pair maintaining the same family_id
    new_tokens = await create_user_tokens(
        db,
        user=user,
        family_id=token_record.family_id,
        ip_address=ip_address,
        user_agent=user_agent,
        auto_commit=True,
    )

    await log_security_event(
        db,
        event_type="TOKEN_ROTATED",
        user_id=user.id,
        user_email=user.email,
        ip_address=ip_address,
        user_agent=user_agent,
        status="SUCCESS",
        details={"family_id": token_record.family_id},
    )

    return new_tokens


async def revoke_refresh_token(
    db: AsyncSession,
    refresh_token_str: str,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> None:
    """Logout / revoke an active refresh token safely without swallowing database errors."""
    try:
        payload = decode_token(refresh_token_str, expected_type=TOKEN_TYPE_REFRESH)
    except ValueError:
        # Avoid leaking token validation details during logout
        return

    token_jti = payload.get("jti")
    user_id = payload.get("sub")

    result = await db.execute(select(RefreshToken).where(RefreshToken.jti == token_jti))
    token_record = result.scalar_one_or_none()
    if (
        token_record
        and not token_record.is_revoked
        and token_record.user_id == user_id
        and verify_token_hash(refresh_token_str, token_record.token_hash)
    ):
        token_record.is_revoked = True
        await db.commit()

        await log_security_event(
            db,
            event_type="USER_LOGOUT",
            user_id=user_id,
            ip_address=ip_address,
            user_agent=user_agent,
            status="SUCCESS",
            details={"jti": token_jti},
        )


async def revoke_all_user_sessions(
    db: AsyncSession,
    user: User,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> None:
    """
    Revoke all active refresh tokens, pending MFA challenges, and increment token_version
    to immediately invalidate all issued access tokens across all devices.
    """
    user.token_version = (user.token_version or 0) + 1

    await db.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == user.id, RefreshToken.is_revoked.is_(False))
        .values(is_revoked=True)
    )
    await db.execute(
        update(MFAChallenge)
        .where(MFAChallenge.user_id == user.id, MFAChallenge.is_consumed.is_(False))
        .values(is_consumed=True)
    )
    await db.commit()

    await log_security_event(
        db,
        event_type="USER_LOGOUT_ALL_SESSIONS",
        user_id=user.id,
        user_email=user.email,
        ip_address=ip_address,
        user_agent=user_agent,
        status="SUCCESS",
        details={"new_token_version": user.token_version},
    )
