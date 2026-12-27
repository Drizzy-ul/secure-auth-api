"""Tests for Role-Based Access Control (RBAC) and Least Privilege enforcement."""

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_user_permission_boundaries(client: AsyncClient, regular_user, admin_user):
    """Test standard user vs admin permission boundaries and pagination bounds."""
    res_user = await client.post(
        "/api/v1/auth/login",
        json={"email": "regular.user@example.com", "password": "Secur3P@ssw0rd!"},
    )
    user_token = res_user.json()["access_token"]
    user_headers = {"Authorization": f"Bearer {user_token}"}

    # Regular user attempting to list all users -> Forbidden (403)
    list_res_user = await client.get("/api/v1/users/", headers=user_headers)
    assert list_res_user.status_code == 403
    assert "user:read_all" in list_res_user.json()["detail"]

    # Regular user attempting BOLA/IDOR access to admin's profile -> Forbidden (403)
    bola_res = await client.get(f"/api/v1/users/{admin_user.id}", headers=user_headers)
    assert bola_res.status_code == 403

    # Regular user attempting to access audit logs -> Forbidden (403)
    audit_res_user = await client.get("/api/v1/admin/audit-logs", headers=user_headers)
    assert audit_res_user.status_code == 403
    assert "audit:read" in audit_res_user.json()["detail"]

    # Obtain access token for admin user
    res_admin = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin.user@example.com", "password": "AdminP@ssw0rd!"},
    )
    admin_token = res_admin.json()["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    # Admin user listing all users -> Allowed (200)
    list_res_admin = await client.get("/api/v1/users/", headers=admin_headers)
    assert list_res_admin.status_code == 200
    assert "items" in list_res_admin.json()

    # Unbounded / negative pagination parameters must be rejected (422)
    assert (await client.get("/api/v1/users/?skip=-5", headers=admin_headers)).status_code == 422
    assert (await client.get("/api/v1/users/?limit=1000", headers=admin_headers)).status_code == 422

    # Admin user accessing audit logs -> Allowed (200)
    audit_res_admin = await client.get("/api/v1/admin/audit-logs", headers=admin_headers)
    assert audit_res_admin.status_code == 200
    assert "items" in audit_res_admin.json()


@pytest.mark.asyncio
async def test_least_privilege_role_escalation_and_self_demotion_prevention(
    client: AsyncClient, regular_user, admin_user
):
    """
    Test that:
    1. An Admin cannot promote a user to Superadmin (a rank higher than Admin).
    2. An Admin cannot modify their own role (self-demotion prevention).
    3. Valid role change invalidates the target user's previously issued access token.
    """
    res_user = await client.post(
        "/api/v1/auth/login",
        json={"email": "regular.user@example.com", "password": "Secur3P@ssw0rd!"},
    )
    old_user_headers = {"Authorization": f"Bearer {res_user.json()['access_token']}"}

    res_admin = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin.user@example.com", "password": "AdminP@ssw0rd!"},
    )
    admin_headers = {"Authorization": f"Bearer {res_admin.json()['access_token']}"}

    # 1. Admin attempting to promote regular_user to superadmin -> 403
    promote_res = await client.patch(
        f"/api/v1/users/{regular_user.id}/role",
        json={"role": "superadmin"},
        headers=admin_headers,
    )
    assert promote_res.status_code == 403
    assert "equal to or higher than your own tier" in promote_res.json()["detail"]

    # 2. Admin attempting to change their own role -> 400
    self_mod_res = await client.patch(
        f"/api/v1/users/{admin_user.id}/role",
        json={"role": "user"},
        headers=admin_headers,
    )
    assert self_mod_res.status_code == 400

    # 3. Admin promoting regular_user to moderator -> 200, and old_user_headers is immediately invalidated
    valid_promote = await client.patch(
        f"/api/v1/users/{regular_user.id}/role",
        json={"role": "moderator"},
        headers=admin_headers,
    )
    assert valid_promote.status_code == 200
    assert valid_promote.json()["role"] == "moderator"

    stale_me_res = await client.get("/api/v1/users/me", headers=old_user_headers)
    assert stale_me_res.status_code == 401


@pytest.mark.asyncio
async def test_user_status_deactivation_and_superadmin_deletion(
    client: AsyncClient, regular_user, admin_user, superadmin_user
):
    """Test user deactivation ('user:write_all') and deletion ('user:delete')."""
    res_user = await client.post(
        "/api/v1/auth/login",
        json={"email": "regular.user@example.com", "password": "Secur3P@ssw0rd!"},
    )
    user_headers = {"Authorization": f"Bearer {res_user.json()['access_token']}"}

    res_admin = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin.user@example.com", "password": "AdminP@ssw0rd!"},
    )
    admin_headers = {"Authorization": f"Bearer {res_admin.json()['access_token']}"}

    res_super = await client.post(
        "/api/v1/auth/login",
        json={"email": "superadmin.user@example.com", "password": "SuperAdminP@ssw0rd!"},
    )
    super_headers = {"Authorization": f"Bearer {res_super.json()['access_token']}"}

    # Admin deactivates regular_user -> 200, immediately revoking regular_user's active access token
    deactivate_res = await client.patch(
        f"/api/v1/users/{regular_user.id}/status",
        json={"is_active": False},
        headers=admin_headers,
    )
    assert deactivate_res.status_code == 200
    assert deactivate_res.json()["is_active"] is False

    assert (await client.get("/api/v1/users/me", headers=user_headers)).status_code == 401

    # Admin attempting to delete user -> Forbidden (403, lacks 'user:delete')
    admin_del_res = await client.delete(f"/api/v1/users/{regular_user.id}", headers=admin_headers)
    assert admin_del_res.status_code == 403

    # Superadmin deleting regular_user -> Allowed (200)
    super_del_res = await client.delete(f"/api/v1/users/{regular_user.id}", headers=super_headers)
    assert super_del_res.status_code == 200

    # Deleted user no longer exists (404)
    assert (await client.get(f"/api/v1/users/{regular_user.id}", headers=super_headers)).status_code == 404
