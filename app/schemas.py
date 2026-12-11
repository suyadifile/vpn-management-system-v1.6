from pydantic import BaseModel, EmailStr, Field, ConfigDict
from datetime import datetime

class BootstrapIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=14, max_length=256)

class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)

class TokenOut(BaseModel):
    access_token: str
    refresh_token: str | None = None
    token_type: str = "bearer"
    expires_in: int

class RefreshIn(BaseModel):
    refresh_token: str = Field(min_length=40, max_length=200)

class NodeCreate(BaseModel):
    label: str = Field(min_length=2, max_length=120)
    provider: str = Field(min_length=1, max_length=120)
    region: str = Field(min_length=1, max_length=120)
    endpoint: str = Field(min_length=3, max_length=255)
    os_arch: str = Field(min_length=3, max_length=80)
    max_accounts: int = Field(gt=0, le=1000000)

class NodeOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    label: str
    provider: str
    region: str
    endpoint: str
    os_arch: str
    max_accounts: int
    status: str

class EnrollmentConsumeIn(BaseModel):
    token: str = Field(min_length=40, max_length=200)

class EnrollmentConsumeOut(BaseModel):
    accepted: bool
    node_id: int
    state: str
    detail: str


class TotpConfirmIn(BaseModel):
    code: str = Field(pattern=r"^\d{6}$")

class MfaVerifyIn(BaseModel):
    code: str = Field(min_length=6, max_length=32)


class LoginOut(BaseModel):
    mfa_required: bool = False
    challenge_token: str | None = None
    access_token: str | None = None
    refresh_token: str | None = None
    token_type: str = "bearer"
    expires_in: int | None = None

class LoginMfaVerifyIn(BaseModel):
    challenge_token: str = Field(min_length=40, max_length=2000)
    code: str = Field(min_length=6, max_length=32)


class MfaManageIn(BaseModel):
    password: str = Field(min_length=1, max_length=256)
    code: str = Field(min_length=6, max_length=32)


class WebAuthnRegisterOptionsIn(BaseModel):
    password: str = Field(min_length=1, max_length=256)
    label: str = Field(default="Passkey", min_length=1, max_length=80)

class WebAuthnRegisterVerifyIn(BaseModel):
    challenge_id: str = Field(min_length=20, max_length=64)
    credential: dict

class WebAuthnLoginOptionsIn(BaseModel):
    challenge_token: str = Field(min_length=40, max_length=2000)

class WebAuthnLoginVerifyIn(BaseModel):
    challenge_token: str = Field(min_length=40, max_length=2000)
    challenge_id: str = Field(min_length=20, max_length=64)
    credential: dict


class WebAuthnCredentialRevokeIn(BaseModel):
    password: str = Field(min_length=1, max_length=256)
