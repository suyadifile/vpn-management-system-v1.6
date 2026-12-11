import base64
from urllib.parse import urlsplit
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import model_validator

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
    app_env: str = "development"
    database_url: str = "sqlite:///./dev.db"
    jwt_secret: str = "INSECURE-DEVELOPMENT-ONLY-CHANGE-ME-32-CHARS"
    jwt_issuer: str = "vpn-management-system"
    jwt_ttl_minutes: int = 10
    refresh_token_ttl_days: int = 14
    mfa_encryption_key: str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="  # development-only 32-byte key
    mfa_issuer: str = "VPN Management System"
    webauthn_rp_id: str = "localhost"
    webauthn_rp_name: str = "VPN Management System"
    webauthn_origin: str = "http://localhost:8000"
    webauthn_challenge_ttl_seconds: int = 300
    mfa_step_up_ttl_minutes: int = 5
    mfa_max_failed_attempts: int = 5
    mfa_lockout_minutes: int = 15
    login_max_failed_attempts: int = 10
    login_window_minutes: int = 15
    login_block_minutes: int = 15
    bootstrap_enabled: bool = True
    enrollment_token_ttl_minutes: int = 15

    @model_validator(mode="after")
    def enforce_production_secrets(self):
        if self.app_env == "production":
            if len(self.jwt_secret) < 32 or self.jwt_secret.startswith("INSECURE-"):
                raise ValueError("Production requires a strong JWT_SECRET (>=32 characters)")
            origin = urlsplit(self.webauthn_origin)
            rp_id = self.webauthn_rp_id.lower().strip().rstrip(".")
            origin_host = (origin.hostname or "").lower().rstrip(".")
            if (not rp_id or rp_id == "localhost" or "." not in rp_id or not self.webauthn_rp_name or origin.scheme != "https" or
                    not origin_host or not (origin_host == rp_id or origin_host.endswith("." + rp_id)) or
                    origin.path not in ("", "/") or origin.query or origin.fragment or origin.username or origin.password):
                raise ValueError("Production requires a valid HTTPS WEBAUTHN_ORIGIN within WEBAUTHN_RP_ID")
            if self.database_url.startswith("sqlite"):
                raise ValueError("Production requires PostgreSQL; SQLite is development-only")
            if self.mfa_encryption_key == "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=":
                raise ValueError("Production requires a unique MFA_ENCRYPTION_KEY")
            try:
                mfa_key = base64.urlsafe_b64decode(self.mfa_encryption_key.encode("ascii"))
            except Exception as exc:
                raise ValueError("MFA_ENCRYPTION_KEY must be URL-safe base64") from exc
            if len(mfa_key) != 32:
                raise ValueError("MFA_ENCRYPTION_KEY must decode to exactly 32 bytes")
        if not 60 <= self.webauthn_challenge_ttl_seconds <= 600:
            raise ValueError("WEBAUTHN_CHALLENGE_TTL_SECONDS must be between 60 and 600")
        return self

settings = Settings()
