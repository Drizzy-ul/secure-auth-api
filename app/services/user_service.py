"""User management service."""

from typing import List, Optional, Tuple
from fastapi import HTTPException, status
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.rbac import ROLE_HIERARCHY, Role
from app.core.security import hash_password, verify_password
from app.models.token import MFAChallenge, RefreshToken
from app.models.user import User
from app.services.audit_service import log_security_event


async def _invalidate_user_tokens(db: AsyncSession, user: User) -> None:
    """Increment user's token_version and revoke all active refresh tokens and MFA challenges."""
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


async def get_user_by_id(db: AsyncSession, user_id: str) -> Optional[User]:
    """Fetch user by primary key ID."""
    result = await db.execute(select(User).where(User.id == user_id))
    return result.scalar_one_or_none()


async def get_user_by_email(db: AsyncSession, email: str) -> Optional[User]:
    """Fetch user by lowercase email."""
    result = await db.execute(select(User).where(User.email == email.lower().strip()))
    return result.scalar_one_or_none()


async def list_users(
    db: AsyncSession,
    skip: int = 0,
    limit: int = 50,
) -> Tuple[List[User], int]:
    """Retrieve users list with total count."""
    count_query = select(func.count(User.id))
    total_count = await db.scalar(count_query) or 0

    query = select(User).order_by(User.created_at.desc()).offset(skip).limit(limit)
    result = await db.execute(query)
    users = result.scalars().all()

    return list(users), total_count


async def update_user_profile(
    db: AsyncSession,
    user: User,
    full_name: Optional[str] = None,
) -> User:
    """Update profile information for the current user."""
    if full_name is not None:
        user.full_name = full_name
    await db.commit()
    await db.refresh(user)
    return user


async def update_user_role(
    db: AsyncSession,
    target_user: User,
    new_role: Role,
    actor_user: User,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> User:
    """
    Update a user's role while enforcing Least Privilege rules:
    - Actors cannot modify their own role (prevents accidental self-demotion / orphaned superadmin).
    - Non-superadmin actors cannot promote anyone to a rank equal to or higher than their own.
    - Non-superadmin actors cannot modify the role of someone with equal or higher rank.
    - Invalidates target user's active tokens so stale role/permission JWT claims cannot be used.
    """
    if target_user.id == actor_user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You cannot modify your own role.",
        )

    actor_role = Role(actor_user.role)
    target_current_role = Role(target_user.role)

    actor_rank = ROLE_HIERARCHY.get(actor_role, 0)
    target_rank = ROLE_HIERARCHY.get(target_current_role, 0)
    new_role_rank = ROLE_HIERARCHY.get(new_role, 0)

    if actor_role != Role.SUPERADMIN:
        if new_role_rank >= actor_rank:
            await log_security_event(
                db,
                event_type="UNAUTHORIZED_ROLE_ESCALATION_ATTEMPT",
                user_id=actor_user.id,
                user_email=actor_user.email,
                ip_address=ip_address,
                user_agent=user_agent,
                status="WARNING",
                details={
                    "target_user_id": target_user.id,
                    "attempted_role": new_role.value,
                },
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You cannot grant a role equal to or higher than your own tier.",
            )

        if target_rank >= actor_rank:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You cannot modify the role of an equal or higher-ranked user.",
            )

    old_role_str = target_user.role
    if old_role_str != new_role.value:
        target_user.role = new_role.value
        await _invalidate_user_tokens(db, target_user)
        await db.commit()
        await db.refresh(target_user)

    await log_security_event(
        db,
        event_type="ROLE_CHANGED",
        user_id=actor_user.id,
        user_email=actor_user.email,
        ip_address=ip_address,
        user_agent=user_agent,
        status="SUCCESS",
        details={
            "target_user_id": target_user.id,
            "target_user_email": target_user.email,
            "old_role": old_role_str,
            "new_role": new_role.value,
        },
    )
    return target_user


async def update_user_status(
    db: AsyncSession,
    target_user: User,
    is_active: bool,
    actor_user: User,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> User:
    """
    Activate or deactivate a user account under Least Privilege controls.
    Revokes all active sessions immediately when an account is deactivated.
    """
    if target_user.id == actor_user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You cannot modify your own account active status.",
        )

    actor_role = Role(actor_user.role)
    target_role = Role(target_user.role)
    if actor_role != Role.SUPERADMIN and ROLE_HIERARCHY.get(target_role, 0) >= ROLE_HIERARCHY.get(actor_role, 0):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You cannot change the status of an equal or higher-ranked user.",
        )

    target_user.is_active = is_active
    if is_active:
        target_user.failed_login_attempts = 0
        target_user.locked_until = None
    else:
        await _invalidate_user_tokens(db, target_user)

    await db.commit()
    await db.refresh(target_user)

    await log_security_event(
        db,
        event_type="USER_STATUS_CHANGED",
        user_id=actor_user.id,
        user_email=actor_user.email,
        ip_address=ip_address,
        user_agent=user_agent,
        status="SUCCESS",
        details={
            "target_user_id": target_user.id,
            "target_user_email": target_user.email,
            "is_active": is_active,
        },
    )
    return target_user


async def delete_user(
    db: AsyncSession,
    target_user: User,
    actor_user: User,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> None:
    """Permanently delete a user account (requires user:delete / SUPERADMIN)."""
    if target_user.id == actor_user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You cannot delete your own account.",
        )

    deleted_id = target_user.id
    deleted_email = target_user.email
    deleted_role = target_user.role

    await db.delete(target_user)
    await db.commit()

    await log_security_event(
        db,
        event_type="USER_DELETED",
        user_id=actor_user.id,
        user_email=actor_user.email,
        ip_address=ip_address,
        user_agent=user_agent,
        status="WARNING",
        details={
            "deleted_user_id": deleted_id,
            "deleted_user_email": deleted_email,
            "deleted_user_role": deleted_role,
        },
    )


async def change_user_password(
    db: AsyncSession,
    user: User,
    current_password: str,
    new_password: str,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> None:
    """
    Safely update user password, reject identical passwords, and immediately invalidate
    all issued access tokens, refresh tokens, and pending MFA challenges.
    """
    if not verify_password(current_password, user.hashed_password):
        await log_security_event(
            db,
            event_type="PASSWORD_CHANGE_FAILED",
            user_id=user.id,
            user_email=user.email,
            ip_address=ip_address,
            user_agent=user_agent,
            status="FAILURE",
            details={"reason": "Incorrect current password"},
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect.",
        )

    if current_password == new_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must be different from the current password.",
        )

    user.hashed_password = hash_password(new_password)
    await _invalidate_user_tokens(db, user)
    await db.commit()

    await log_security_event(
        db,
        event_type="PASSWORD_CHANGED",
        user_id=user.id,
        user_email=user.email,
        ip_address=ip_address,
        user_agent=user_agent,
        status="SUCCESS",
        details={"sessions_revoked": True, "new_token_version": user.token_version},
    )
