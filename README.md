<div align="center">

# 🔒 SecureAuth Backend API

### Enterprise-Grade Authentication & Authorization Engine with MFA, RBAC & OWASP Top 10 Hardening

[![Live API Docs](https://img.shields.io/badge/Live%20API%20Docs-Render-46E3B7.svg?logo=render&logoColor=white)](https://secure-auth-api-r4ro.onrender.com/api/v1/docs)
[![CI Status](https://github.com/Drizzy-ul/secure-auth-api/actions/workflows/ci.yml/badge.svg)](https://github.com/Drizzy-ul/secure-auth-api/actions)
[![Python Version](https://img.shields.io/badge/python-3.10%2B-blue.svg?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688.svg?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://opensource.org/licenses/MIT)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED.svg?logo=docker&logoColor=white)](https://github.com/Drizzy-ul/secure-auth-api)
[![OWASP Top 10](https://img.shields.io/badge/OWASP-Top%2010%20Compliant-orange.svg)](https://owasp.org/www-project-top-ten/)
[![Security: RBAC + MFA](https://img.shields.io/badge/Security-RBAC%20%7C%20TOTP%20MFA-red.svg)](#key-security-features)

<p align="center">
  A production-grade, reusable backend API built with <b>Python</b>, <b>FastAPI</b>, <b>SQLAlchemy (Async)</b>, <b>PyJWT</b>, and <b>PyOTP</b>. Designed strictly according to <b>Security+</b> principles and <b>OWASP Top 10</b> mitigations.
</p>

</div>

---

## Live Deployment

- **Interactive API Docs (Swagger):** https://secure-auth-api-r4ro.onrender.com/api/v1/docs
- **ReDoc Reference:** https://secure-auth-api-r4ro.onrender.com/api/v1/redoc
- **Health Check:** https://secure-auth-api-r4ro.onrender.com/health

> *Note: Hosted on Render's free tier — if the service has been idle, the first request may take ~30 seconds to wake.*

---

## Key Security Features

- **Password Security**:
  - NIST/Security+ password complexity enforcement with DoS-resistant length caps (`8..128` chars).
  - SHA-256 pre-hashing + `bcrypt` (work factor 12) preserving full entropy up to 128 characters without 72-byte truncation.
  - Constant-time dummy bcrypt verification on non-existent accounts to block timing-based email enumeration.
  - Account brute-force lockout after consecutive failed login attempts (`423 Locked`).
- **Multi-Factor Authentication (MFA)**:
  - RFC 6238 TOTP authenticator app integration (Google Authenticator, Microsoft Authenticator, 1Password, Authy) with same-window OTP replay protection (§5.2).
  - Staged `mfa_pending_secret` onboarding preventing unverified overwrite of active MFA secrets.
  - Scalable vector SVG and base64 PNG QR code generation.
  - 10 unique single-use emergency recovery backup codes stored as bcrypt hashes.
  - Stateful, single-use `mfa_pending` challenge tokens with strict per-challenge attempt caps.
- **Role-Based Access Control (RBAC)**:
  - Granular permissions mapped to roles (`USER`, `MODERATOR`, `ADMIN`, `SUPERADMIN`) following the Principle of Least Privilege.
  - Declarative route guards (`RequirePermission`, `RequireRole`) and BOLA/IDOR ownership validation.
  - Hierarchical role escalation and self-demotion protection.
- **Cryptographic Tokens & Session Security**:
  - Short-lived signed PyJWT Access Tokens (15 mins) bound to monotonic `token_version` for instant revocation on password change, role modification, account deactivation, or global logout.
  - Atomic single-use Refresh Token Rotation with constant-time SHA-256 database hash verification.
  - Automatic **Family Revocation** upon refresh token reuse or concurrent replay detection.
- **Rate-Limiting**: True sliding-window (`moving-window`) per-IP and per-endpoint rate limiting via SlowAPI with anti-spoofing `X-Forwarded-For` trust controls.
- **OWASP Top 10 Protections**:
  - **A01: Broken Access Control**: Contextual authorization dependencies, ownership checks, token claim & version validation.
  - **A02: Cryptographic Failures**: Fail-closed production secret key validation, SHA-256 + bcrypt hashing, constant-time digest comparisons.
  - **A03: Injection**: 100% Parameterized queries via SQLAlchemy ORM; strict Pydantic v2 input bounds and HTML escaping.
  - **A05: Security Misconfiguration**: Hardened HTTP response headers (`HSTS`, `CSP`, `Permissions-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`) and safe CORS credential rules.
  - **A09: Security Logging**: Immutable database audit log capturing authentication events, lockouts, MFA lifecycle, role/status changes, and replay anomalies.

---

## Tech Stack

- **Language**: Python 3.10+ / 3.14
- **Framework**: FastAPI (Pydantic v2, Starlette)
- **Database**: PostgreSQL (via `asyncpg`) for production; automatic SQLite Async (`aiosqlite`) fallback for local dev & testing
- **ORM**: SQLAlchemy 2.0 (Async Engine)
- **Tokens & Crypto**: PyJWT, bcrypt, hashlib, hmac
- **MFA**: PyOTP, qrcode, Pillow
- **Rate Limiting**: SlowAPI / Limits (`moving-window`)
- **Testing**: Pytest, Pytest-Asyncio, HTTPX

---

## Directory Structure

```text
secure_auth_api/
├── .env.example                         # Environment configuration template
├── Dockerfile                           # Multi-stage hardened non-root container image
├── docker-compose.yml                   # Local FastAPI + PostgreSQL stack
├── README.md                            # Documentation & security specs
├── requirements.txt                     # Project dependencies
├── app/
│   ├── main.py                          # FastAPI app entry point & security middleware
│   ├── config.py                        # Pydantic BaseSettings & fail-closed validation
│   ├── core/
│   │   ├── security.py                  # Cryptography, SHA-256+bcrypt, PyJWT token handlers
│   │   ├── mfa.py                       # PyOTP TOTP, timestep replay checks, QR & backup codes
│   │   ├── rbac.py                      # Roles, permissions & policy matrix
│   │   └── rate_limit.py                # SlowAPI sliding-window limiter & IP resolution
│   ├── db/
│   │   ├── session.py                   # Async engine, FK pragmas & session dependency
│   │   └── base.py                      # SQLAlchemy Base & timestamp mixins
│   ├── models/
│   │   ├── user.py                      # User model with MFA, lockout & token_version
│   │   ├── token.py                     # RefreshToken & single-use MFAChallenge entities
│   │   └── audit_log.py                 # Security audit trail model
│   ├── schemas/
│   │   ├── auth.py                      # Login, Register, Token & MFA challenge DTOs
│   │   ├── user.py                      # Profile, status & role DTOs
│   │   ├── mfa.py                       # MFA setup, enable, disable DTOs
│   │   └── audit.py                     # Audit log query DTOs
│   ├── services/
│   │   ├── auth_service.py              # Auth logic, lockout, atomic rotation & replay defense
│   │   ├── mfa_service.py               # Staged MFA orchestration & backup recovery
│   │   ├── user_service.py              # User management, status, deletion & role hierarchy
│   │   └── audit_service.py             # Event recording service
│   └── api/
│       ├── deps.py                      # FastAPI HTTPBearer auth & RBAC guards
│       └── v1/
│           ├── api.py                   # Router aggregator
│           └── endpoints/
│               ├── auth.py              # Authentication & session revocation endpoints
│               ├── mfa.py               # MFA management endpoints
│               ├── users.py             # User profile & administration endpoints
│               └── admin.py             # Security & audit log endpoints
└── tests/
    ├── conftest.py                      # Async test database fixtures
    ├── test_auth.py                     # Auth, lockout, password length & token rotation tests
    ├── test_mfa.py                      # 2FA, challenge single-use, TOTP replay & backup tests
    ├── test_rbac.py                     # RBAC permissions, status, deletion & escalation tests
    └── test_security.py                 # JWT tampering, rate limiting, IP spoofing & header tests
```

---

## Quick Start

### 🐳 Run with Docker & Docker Compose

Run the entire API with a containerized PostgreSQL database:

```bash
# Start FastAPI and PostgreSQL in detached mode
docker compose up -d --build

# View container logs
docker compose logs -f app

# Run healthcheck
curl http://localhost:8000/health
```

API docs will be available immediately at `http://localhost:8000/api/v1/docs`.

### 1. Local Installation

```bash
# Clone or navigate to the directory
cd secure_auth_api

# Install dependencies
pip install -r requirements.txt
```

### 2. Configuration

Copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

### 3. Run Development Server

```bash
uvicorn app.main:app --reload --port 8000
```

Interactive API documentation will be available at:
- **Swagger UI**: [http://localhost:8000/api/v1/docs](http://localhost:8000/api/v1/docs)
- **ReDoc**: [http://localhost:8000/api/v1/redoc](http://localhost:8000/api/v1/redoc)

---

## Running Automated Tests

Run the full pytest suite:

```bash
python -m pytest tests/ -v
```

---

## API Endpoint Reference

### Authentication (`/api/v1/auth`)

| Method | Endpoint | Description | Rate Limit |
|---|---|---|---|
| `POST` | `/register` | Register new user account | 5/min |
| `POST` | `/login` | Authenticate credentials (returns tokens or MFA challenge) | 5/min |
| `POST` | `/login/mfa` | Complete single-use MFA login challenge using TOTP or backup code | 5/min |
| `POST` | `/refresh` | Atomically rotate single-use refresh token | 100/min |
| `POST` | `/logout` | Revoke active refresh token session | 100/min |
| `POST` | `/logout-all` | Revoke all refresh tokens & invalidate active access tokens across devices | 10/min |

### Multi-Factor Authentication (`/api/v1/mfa`)

| Method | Endpoint | Description | Permission |
|---|---|---|---|
| `POST` | `/setup` | Generate staged TOTP secret & QR codes | `mfa:manage_self` |
| `POST` | `/enable` | Confirm initial TOTP & receive 10 emergency backup codes | `mfa:manage_self` |
| `POST` | `/disable` | Deactivate MFA with valid code | `mfa:manage_self` |
| `POST` | `/backup-codes/regenerate` | Regenerate new set of 10 recovery codes | `mfa:manage_self` |

### User Management (`/api/v1/users`)

| Method | Endpoint | Description | Permission |
|---|---|---|---|
| `GET` | `/me` | Get current user profile | `user:read_self` |
| `PATCH` | `/me` | Update current user profile | `user:update_self` |
| `POST` | `/me/change-password` | Change password & immediately invalidate all sessions (5/min) | `user:update_self` |
| `GET` | `/` | List all users (Bounded pagination) | `user:read_all` |
| `GET` | `/{user_id}` | Get user by ID | Own profile (`user:read_self`) OR `user:read_all` |
| `PATCH` | `/{user_id}/role` | Modify user role (Least Privilege enforced) | `user:change_role` |
| `PATCH` | `/{user_id}/status` | Activate or deactivate user account | `user:write_all` |
| `DELETE` | `/{user_id}` | Permanently delete user account | `user:delete` |

### Administration & Audit (`/api/v1/admin`)

| Method | Endpoint | Description | Permission |
|---|---|---|---|
| `GET` | `/audit-logs` | Query security audit log trail | `audit:read` |
| `GET` | `/roles-permissions` | Inspect RBAC matrix | `audit:read` |
| `GET` | `/system-status` | Overview of security parameters | `system:admin` |
