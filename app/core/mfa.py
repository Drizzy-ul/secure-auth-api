"""Multi-Factor Authentication (MFA) with TOTP and hashed emergency backup codes."""

import base64
from datetime import datetime, timezone
import hmac
import io
import secrets
import string
from typing import List, Optional, Tuple

import bcrypt
import pyotp
import qrcode
import qrcode.image.svg

from app.config import settings

MAX_MFA_CODE_LENGTH = 32


def generate_totp_secret() -> str:
    """Generate a random base32 encoded TOTP secret key (160 bits)."""
    return pyotp.random_base32()


def get_totp_uri(secret: str, account_name: str, issuer_name: Optional[str] = None) -> str:
    """Generate the standard otpauth:// URI for authenticator applications."""
    issuer = issuer_name or settings.MFA_ISSUER_NAME
    totp = pyotp.TOTP(secret)
    return totp.provisioning_uri(name=account_name, issuer_name=issuer)


def generate_qr_code_png_base64(provisioning_uri: str) -> str:
    """Generate a high-contrast PNG QR Code as a base64 Data URL."""
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=10,
        border=4,
    )
    qr.add_data(provisioning_uri)
    qr.make(fit=True)

    img = qr.make_image(fill_color="black", back_color="white")
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    b64_str = base64.b64encode(buffer.getvalue()).decode("utf-8")
    return f"data:image/png;base64,{b64_str}"


def generate_qr_code_svg(provisioning_uri: str) -> str:
    """Generate a lightweight, scalable SVG representation of the QR code."""
    qr = qrcode.QRCode(
        image_factory=qrcode.image.svg.SvgPathImage,
        box_size=10,
        border=4,
    )
    qr.add_data(provisioning_uri)
    qr.make(fit=True)

    img = qr.make_image()
    buffer = io.BytesIO()
    img.save(buffer)
    return buffer.getvalue().decode("utf-8")


def verify_totp_code_with_timestep(
    secret: str,
    code: str,
    last_used_timestep: Optional[int] = None,
    valid_window: int = 1,
) -> Tuple[bool, Optional[int]]:
    """
    Verify a 6-digit TOTP code against the secret key and return (is_valid, matched_timestep).
    Enforces RFC 6238 Section 5.2 one-time use when last_used_timestep is provided:
    a TOTP code from an already-consumed or older time-step is strictly rejected.
    """
    if not secret or not code or len(code) > MAX_MFA_CODE_LENGTH:
        return False, None

    cleaned_code = code.strip().replace(" ", "").replace("-", "")
    if not cleaned_code.isdigit() or len(cleaned_code) != 6:
        return False, None

    totp = pyotp.TOTP(secret)
    now = datetime.now(timezone.utc)
    current_timestep = int(now.timestamp()) // totp.interval

    matched_timestep: Optional[int] = None
    for offset in range(-valid_window, valid_window + 1):
        candidate = totp.at(now, counter_offset=offset)
        if hmac.compare_digest(candidate, cleaned_code):
            matched_timestep = current_timestep + offset

    if matched_timestep is None:
        return False, None

    if last_used_timestep is not None and matched_timestep <= last_used_timestep:
        return False, None

    return True, matched_timestep


def verify_totp_code(secret: str, code: str, valid_window: int = 1) -> bool:
    """
    Verify a 6-digit TOTP code against the secret key.
    valid_window=1 allows ±30 seconds clock drift tolerance.
    """
    is_valid, _ = verify_totp_code_with_timestep(
        secret=secret,
        code=code,
        last_used_timestep=None,
        valid_window=valid_window,
    )
    return is_valid


def _normalize_backup_code(code: str) -> str:
    """Normalize backup recovery code input to canonical XXXX-XXXX uppercase format."""
    cleaned = code.strip().upper().replace(" ", "")
    if len(cleaned) == 8 and "-" not in cleaned:
        cleaned = f"{cleaned[:4]}-{cleaned[4:]}"
    return cleaned


def generate_backup_codes(count: Optional[int] = None) -> List[str]:
    """
    Generate unique single-use cryptographically random emergency recovery codes.
    Format: XXXX-XXXX (8 uppercase unambiguous alphanumeric characters separated by hyphen).
    """
    total = count or settings.MFA_BACKUP_CODE_COUNT
    charset = string.ascii_uppercase + string.digits
    unambiguous_charset = "".join(c for c in charset if c not in ("0", "O", "1", "I"))

    codes: List[str] = []
    seen = set()
    while len(codes) < total:
        part1 = "".join(secrets.choice(unambiguous_charset) for _ in range(4))
        part2 = "".join(secrets.choice(unambiguous_charset) for _ in range(4))
        candidate = f"{part1}-{part2}"
        if candidate not in seen:
            seen.add(candidate)
            codes.append(candidate)
    return codes


def hash_backup_code(code: str) -> str:
    """Hash a backup recovery code using bcrypt before persisting in the database."""
    cleaned = _normalize_backup_code(code)
    salt = bcrypt.gensalt(rounds=10)
    return bcrypt.hashpw(cleaned.encode("utf-8"), salt).decode("utf-8")


def verify_backup_code(plain_code: str, hashed_code: str) -> bool:
    """Verify an entered backup code against a stored hash in constant time."""
    if not plain_code or len(plain_code) > MAX_MFA_CODE_LENGTH or not hashed_code:
        return False
    try:
        cleaned = _normalize_backup_code(plain_code)
        return bcrypt.checkpw(cleaned.encode("utf-8"), hashed_code.encode("utf-8"))
    except Exception:
        return False
