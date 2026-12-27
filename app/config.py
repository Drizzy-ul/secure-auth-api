"""Application configuration settings."""

import json
from typing import List, Union
from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_INSECURE_DEFAULT_SECRETS = {
    "super-secret-cryptographic-key-change-in-production-min-32-chars-long!",
    "replace-this-with-a-random-secret-key-at-least-32-chars-long",
    "insecure_change_me_in_production_jwt_secret_key_32chars",
    "local-docker-compose-dev-secret-key-min-32-bytes-long!",
}


def _parse_string_list(v: Union[str, List[str]]) -> List[str]:
    """Parse either a JSON array string, a comma-separated string, or a Python list."""
    if isinstance(v, list):
        return [str(item).strip() for item in v if str(item).strip()]
    if isinstance(v, str):
        raw = v.strip()
        if not raw:
            return []
        if raw.startswith("["):
            parsed = json.loads(raw)
            if not isinstance(parsed, list):
                raise ValueError("Expected a JSON list of strings.")
            return [str(item).strip() for item in parsed if str(item).strip()]
        return [item.strip() for item in raw.split(",") if item.strip()]
    return []


class Settings(BaseSettings):
    PROJECT_NAME: str = "SecureAuth API"
    VERSION: str = "1.0.0"
    API_V1_STR: str = "/api/v1"

    # Environment & Docs
    ENVIRONMENT: str = "development"
    DEBUG: bool = False
    ENABLE_DOCS: bool = True

    # Security & Cryptography
    SECRET_KEY: str = "dev-only-cryptographic-secret-key-change-in-prod-min-32-bytes!"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    MFA_TOKEN_EXPIRE_MINUTES: int = 5

    # Account Brute-Force Lockout Policy
    MAX_FAILED_LOGIN_ATTEMPTS: int = 5
    ACCOUNT_LOCKOUT_MINUTES: int = 15
    MAX_MFA_CHALLENGE_ATTEMPTS: int = 5

    # MFA Settings
    MFA_ISSUER_NAME: str = "SecureAuth"
    MFA_BACKUP_CODE_COUNT: int = 10

    # Database
    DATABASE_URL: str = "sqlite+aiosqlite:///./secure_auth.db"

    # Reverse Proxy / Client IP Extraction
    TRUST_PROXY_HEADERS: bool = False
    TRUSTED_PROXIES: Union[List[str], str] = []

    # CORS
    CORS_ORIGINS: Union[List[str], str] = [
        "http://localhost:3000",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ]

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def assemble_cors_origins(cls, v: Union[str, List[str]]) -> List[str]:
        parsed = _parse_string_list(v)
        return parsed or ["http://localhost:3000"]

    @field_validator("TRUSTED_PROXIES", mode="before")
    @classmethod
    def assemble_trusted_proxies(cls, v: Union[str, List[str]]) -> List[str]:
        return _parse_string_list(v)

    @model_validator(mode="after")
    def validate_security_settings(self) -> "Settings":
        if len(self.SECRET_KEY.encode("utf-8")) < 32:
            raise ValueError("SECRET_KEY must be at least 32 bytes long for HMAC-SHA256 security.")
        if self.ENVIRONMENT.lower() == "production":
            if self.SECRET_KEY in _INSECURE_DEFAULT_SECRETS or self.SECRET_KEY.startswith("dev-only-"):
                raise ValueError(
                    "CRITICAL: Production environment requires a unique, non-default SECRET_KEY."
                )
            self.DEBUG = False
        return self

    # Rate Limiting (SlowAPI format)
    RATE_LIMIT_DEFAULT: str = "100/minute"
    RATE_LIMIT_LOGIN: str = "5/minute"
    RATE_LIMIT_MFA_LOGIN: str = "5/minute"
    RATE_LIMIT_REGISTER: str = "5/minute"
    RATE_LIMIT_PASSWORD_CHANGE: str = "5/minute"
    RATE_LIMIT_MFA: str = "10/minute"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )


settings = Settings()
