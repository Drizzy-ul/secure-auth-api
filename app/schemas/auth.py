"""Authentication request and response schemas."""

from typing import List, Optional, Union
from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.core.security import MAX_PASSWORD_LENGTH, validate_password_strength


class UserRegisterRequest(BaseModel):
    """Registration request payload with password complexity and length enforcement."""
    email: EmailStr = Field(..., max_length=255)
    password: str = Field(..., min_length=8, max_length=MAX_PASSWORD_LENGTH)
    full_name: Optional[str] = Field(default=None, max_length=255)

    @field_validator("password")
    @classmethod
    def validate_password(cls, v: str) -> str:
        is_valid, error_msg = validate_password_strength(v)
        if not is_valid:
            raise ValueError(error_msg)
        return v

    @field_validator("full_name")
    @classmethod
    def clean_full_name(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        stripped = v.strip()
        return stripped or None


class UserLoginRequest(BaseModel):
    """Primary credential login request with length cap to prevent hashing DoS."""
    email: EmailStr = Field(..., max_length=255)
    password: str = Field(..., min_length=1, max_length=MAX_PASSWORD_LENGTH)


class TokenResponse(BaseModel):
    """Successful authentication token response."""
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    role: str
    permissions: List[str]

    model_config = ConfigDict(from_attributes=True)


class MFAPendingResponse(BaseModel):
    """Response returned when password is valid but MFA code is required."""
    mfa_required: bool = True
    mfa_token: str
    message: str = "Two-factor authentication required. Please verify TOTP or backup code."


class MFALoginRequest(BaseModel):
    """MFA challenge submission request."""
    mfa_token: str = Field(..., min_length=16, max_length=4096)
    code: str = Field(..., min_length=6, max_length=32)


class RefreshTokenRequest(BaseModel):
    """Token refresh request."""
    refresh_token: str = Field(..., min_length=16, max_length=4096)


class PasswordChangeRequest(BaseModel):
    """Password update request."""
    current_password: str = Field(..., min_length=1, max_length=MAX_PASSWORD_LENGTH)
    new_password: str = Field(..., min_length=8, max_length=MAX_PASSWORD_LENGTH)

    @field_validator("new_password")
    @classmethod
    def validate_new_password(cls, v: str) -> str:
        is_valid, error_msg = validate_password_strength(v)
        if not is_valid:
            raise ValueError(error_msg)
        return v


LoginResponse = Union[TokenResponse, MFAPendingResponse]
