from datetime import datetime, timedelta, timezone
from uuid import UUID
import secrets, jwt
from fastapi import FastAPI, Depends, HTTPException, Request, Header
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pathlib import Path
from sqlalchemy import select, func
from sqlalchemy.orm import Session
from app.db import get_db
from app.config import settings
from app.models import User, Role, ServerNode, NodeStatus, EnrollmentToken, EnrollmentStatus, AuthSession, ConsumedRefreshToken, MfaFactor, MfaRecoveryCode, MfaLoginChallenge, LoginThrottleBucket, WebAuthnCredential, WebAuthnChallenge
from app.schemas import BootstrapIn, LoginIn, TokenOut, RefreshIn, NodeCreate, NodeOut, EnrollmentConsumeIn, EnrollmentConsumeOut, TotpConfirmIn, MfaVerifyIn, LoginOut, LoginMfaVerifyIn, MfaManageIn, WebAuthnRegisterOptionsIn, WebAuthnRegisterVerifyIn, WebAuthnLoginOptionsIn, WebAuthnLoginVerifyIn, WebAuthnCredentialRevokeIn
from app.security import hash_password, verify_password, new_enrollment_token, token_digest, new_refresh_token, decode_access_token, issue_access_token, new_totp_secret, encrypt_mfa_secret, decrypt_mfa_secret, verify_totp, new_recovery_code, login_bucket_digest
from app.auth_sessions import create_access_session
from app.dependencies import current_user, require_roles, require_mfa_step_up, bearer
from app.audit import record
from app.rbac import ensure_default_rbac, assign_role

app = FastAPI(title="VPN Management System API", version="0.11.0", description="V1.6 implementation foundation")
_STATIC_DIR = Path(__file__).resolve().parent / "static"
app.mount("/static", StaticFiles(directory=_STATIC_DIR), name="static")

@app.get("/webauthn-demo", include_in_schema=False)
def webauthn_demo():
    """Development/staging browser harness; production UI should be integrated into the admin frontend."""
    return FileResponse(_STATIC_DIR / "webauthn-demo.html", headers={
        "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        "X-Content-Type-Options": "nosniff",
    })

# Argon2 work for unknown accounts reduces username-enumeration timing differences.
_DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(32))

def _as_utc(value):
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)

def _mfa_locked(row, now):
    until = _as_utc(getattr(row, "locked_until", None))
    return until is not None and until > now

def _mfa_failure(row, now):
    row.failed_attempts = int(row.failed_attempts or 0) + 1
    if row.failed_attempts >= settings.mfa_max_failed_attempts:
        row.locked_until = now + timedelta(minutes=settings.mfa_lockout_minutes)

def _mfa_success(row):
    row.failed_attempts = 0
    row.locked_until = None

def _validate_mfa_management(db, user, payload):
    """High-risk MFA changes require password + a fresh, non-replayed TOTP."""
    if not verify_password(user.password_hash, payload.password):
        raise HTTPException(401, "Reauthentication failed")
    stmt = select(MfaFactor).where(MfaFactor.user_id == user.uuid_id,
        MfaFactor.factor_type == "TOTP", MfaFactor.status == "ACTIVE").order_by(MfaFactor.created_at.desc())
    if db.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update()
    factor = db.scalar(stmt)
    now = datetime.now(timezone.utc)
    if not factor or _mfa_locked(factor, now):
        raise HTTPException(423 if factor else 409, "MFA factor is locked or unavailable" if factor else "No active TOTP factor")
    counter = None
    if payload.code.isdigit() and len(payload.code) == 6 and factor.secret_ciphertext:
        counter = verify_totp(decrypt_mfa_secret(factor.secret_ciphertext), payload.code)
    last_counter = int((factor.public_metadata or {}).get("last_counter", -1))
    if counter is None or counter <= last_counter:
        _mfa_failure(factor, now)
        record(db, user.id, "MFA_MANAGEMENT_REAUTH_FAILED", "MfaFactor", factor.id)
        db.commit()
        raise HTTPException(401, "Invalid or already-used MFA code")
    metadata = dict(factor.public_metadata or {})
    metadata["last_counter"] = counter
    factor.public_metadata = metadata
    factor.last_used_at = now
    _mfa_success(factor)
    return factor, now

def _login_bucket_keys(email: str, client_ip: str | None) -> list[str]:
    keys = [login_bucket_digest("email", email)]
    if client_ip:
        keys.append(login_bucket_digest("ip", client_ip))
    return sorted(set(keys))

def _lock_login_buckets(db: Session, keys: list[str]) -> None:
    # PostgreSQL advisory locks serialize first-row creation as well as updates.
    if db.bind.dialect.name == "postgresql":
        from sqlalchemy import text
        for key in keys:
            lock_id = int(key[:16], 16)
            if lock_id >= 2**63:
                lock_id -= 2**64
            db.execute(text("SELECT pg_advisory_xact_lock(:lock_id)"), {"lock_id": lock_id})

def _login_is_throttled(db: Session, keys: list[str], now: datetime) -> bool:
    _lock_login_buckets(db, keys)
    blocked = False
    window = timedelta(minutes=settings.login_window_minutes)
    for key in keys:
        row = db.get(LoginThrottleBucket, key)
        if row is None:
            row = LoginThrottleBucket(bucket_key=key, failed_attempts=0, window_started_at=now, updated_at=now)
            db.add(row)
            db.flush()
        until = _as_utc(row.blocked_until)
        if until and until > now:
            blocked = True
    if blocked:
        db.rollback()
    return blocked

def _record_login_failure(db: Session, keys: list[str], now: datetime) -> None:
    _lock_login_buckets(db, keys)
    window = timedelta(minutes=settings.login_window_minutes)
    for key in keys:
        row = db.get(LoginThrottleBucket, key)
        if row is None:
            row = LoginThrottleBucket(bucket_key=key, failed_attempts=0, window_started_at=now, updated_at=now)
            db.add(row)
            db.flush()
        started = _as_utc(row.window_started_at)
        if started is None or started + window <= now:
            row.failed_attempts = 0
            row.window_started_at = now
            row.blocked_until = None
        row.failed_attempts += 1
        row.updated_at = now
        if row.failed_attempts >= settings.login_max_failed_attempts:
            row.blocked_until = now + timedelta(minutes=settings.login_block_minutes)
    db.commit()

def _clear_login_throttle(db: Session, keys: list[str], now: datetime) -> None:
    _lock_login_buckets(db, keys)
    for key in keys:
        row = db.get(LoginThrottleBucket, key)
        if row is not None:
            row.failed_attempts = 0
            row.window_started_at = now
            row.blocked_until = None
            row.updated_at = now
    db.commit()

@app.get("/health/live")
def live():
    return {"status": "alive"}

@app.get("/health/ready")
def ready(db: Session = Depends(get_db)):
    db.execute(select(func.count()).select_from(User)).scalar_one()
    return {"status": "ready", "database": "reachable"}

@app.get("/v1/setup/status")
def setup_status(db: Session = Depends(get_db)):
    count = db.scalar(select(func.count()).select_from(User)) or 0
    return {"initialized": count > 0, "bootstrap_enabled": settings.bootstrap_enabled and count == 0}

@app.post("/v1/setup/first-admin", response_model=TokenOut)
def first_admin(payload: BootstrapIn, db: Session = Depends(get_db)):
    if not settings.bootstrap_enabled:
        raise HTTPException(403, "Bootstrap is disabled")
    # A table-row lock cannot protect an empty users table. Use a transaction-scoped
    # advisory lock so concurrent first-run requests cannot create two Super Admins.
    if db.bind.dialect.name == "postgresql":
        db.execute(__import__("sqlalchemy").text("SELECT pg_advisory_xact_lock(731946201)"))
    if (db.scalar(select(func.count()).select_from(User)) or 0) != 0:
        raise HTTPException(409, "Initial administrator already exists")
    user = User(email=payload.email.lower(), password_hash=hash_password(payload.password),
                role=Role.SUPER_ADMIN, is_active=True)
    db.add(user)
    db.flush()
    ensure_default_rbac(db)
    assign_role(db, user, "SUPER_ADMIN")
    record(db, user.id, "BOOTSTRAP_SUPER_ADMIN_CREATED", "User", user.id)
    access_token, refresh_token = create_access_session(db, user)
    db.commit()
    return TokenOut(access_token=access_token, refresh_token=refresh_token, expires_in=settings.jwt_ttl_minutes * 60)

@app.post("/v1/auth/login", response_model=LoginOut)
def login(payload: LoginIn, request: Request, db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc)
    email = payload.email.lower()
    client_ip = request.client.host if request.client else None
    keys = _login_bucket_keys(email, client_ip)
    if _login_is_throttled(db, keys, now):
        raise HTTPException(429, "Too many login attempts. Try again later.", headers={"Retry-After": str(settings.login_block_minutes * 60)})

    user = db.scalar(select(User).where(User.email == email))
    # Always execute Argon2 verification to reduce account-enumeration timing differences.
    password_ok = verify_password(user.password_hash if user else _DUMMY_PASSWORD_HASH, payload.password)
    if not user or not password_ok or not user.is_active or user.status != "ACTIVE":
        _record_login_failure(db, keys, now)
        raise HTTPException(401, "Invalid email or password")

    _clear_login_throttle(db, keys, now)
    active_factor = db.scalar(select(MfaFactor).where(MfaFactor.user_id == user.uuid_id,
                                        MfaFactor.factor_type == "TOTP", MfaFactor.status == "ACTIVE"))
    active_passkey = db.scalar(select(WebAuthnCredential.id).where(
        WebAuthnCredential.user_uuid_id == user.uuid_id, WebAuthnCredential.revoked_at.is_(None)).limit(1))
    if active_factor is not None or active_passkey is not None:
        challenge_id = secrets.token_urlsafe(32)
        challenge = jwt.encode({"sub": str(user.id), "jti": challenge_id, "scope": "mfa_login",
                                "iss": settings.jwt_issuer, "iat": now,
                                "exp": now + timedelta(minutes=5)}, settings.jwt_secret, algorithm="HS256")
        db.add(MfaLoginChallenge(jti=challenge_id, user_uuid_id=user.uuid_id,
                                 expires_at=now + timedelta(minutes=5)))
        record(db, user.id, "AUTH_LOGIN_MFA_CHALLENGE_ISSUED", "User", user.id)
        db.commit()
        return LoginOut(mfa_required=True, challenge_token=challenge, expires_in=300)
    record(db, user.id, "AUTH_LOGIN", "User", user.id)
    access_token, refresh_token = create_access_session(db, user)
    db.commit()
    return LoginOut(access_token=access_token, refresh_token=refresh_token, expires_in=settings.jwt_ttl_minutes * 60)


def _webauthn_dependency_error(exc: Exception):
    if "not installed" in str(exc):
        raise HTTPException(503, "WebAuthn service dependency is unavailable")
    raise HTTPException(400, "WebAuthn ceremony could not be verified")


def _webauthn_challenge_row(db: Session, challenge_id: str, purpose: str, user_uuid_id):
    stmt = select(WebAuthnChallenge).where(
        WebAuthnChallenge.challenge_id == challenge_id,
        WebAuthnChallenge.purpose == purpose,
        WebAuthnChallenge.user_uuid_id == user_uuid_id,
    )
    if db.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update()
    row = db.scalar(stmt)
    now = datetime.now(timezone.utc)
    if not row or row.used_at is not None:
        raise HTTPException(401, "WebAuthn challenge is invalid or already used")
    expiry = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=timezone.utc)
    if expiry <= now:
        raise HTTPException(401, "WebAuthn challenge expired")
    return row, now


def _assert_fresh_stepup(step_up_token: str | None, user: User, db: Session):
    if not step_up_token:
        raise HTTPException(403, "Recent MFA verification required")
    try:
        claims = jwt.decode(step_up_token, settings.jwt_secret, algorithms=["HS256"],
            issuer=settings.jwt_issuer, options={"require": ["exp", "iat", "iss", "sub", "scope", "sid"]})
        if claims.get("scope") != "mfa_step_up" or int(claims["sub"]) != user.id:
            raise ValueError("invalid step-up subject")
        session = db.scalar(select(AuthSession).where(AuthSession.jti == claims["sid"]))
        expiry = session.expires_at if session and session.expires_at.tzinfo else (session.expires_at.replace(tzinfo=timezone.utc) if session else None)
        if not session or session.user_id != user.id or session.revoked_at is not None or expiry <= datetime.now(timezone.utc):
            raise ValueError("invalid step-up session")
    except Exception:
        raise HTTPException(403, "Recent MFA verification required")


@app.post("/v1/auth/mfa/webauthn/register/options")
def webauthn_register_options(payload: WebAuthnRegisterOptionsIn, db: Session = Depends(get_db),
                              creds = Depends(bearer),
                              step_up_token: str | None = Header(default=None, alias="X-MFA-Step-Up"),
                              user: User = Depends(current_user)):
    if not verify_password(user.password_hash, payload.password):
        raise HTTPException(401, "Reauthentication failed")
    active_totp = db.scalar(select(MfaFactor.id).where(MfaFactor.user_id == user.uuid_id,
        MfaFactor.factor_type == "TOTP", MfaFactor.status == "ACTIVE").limit(1))
    active_passkey = db.scalar(select(WebAuthnCredential.id).where(
        WebAuthnCredential.user_uuid_id == user.uuid_id, WebAuthnCredential.revoked_at.is_(None)).limit(1))
    if active_totp or active_passkey:
        _assert_fresh_stepup(step_up_token, user, db)
    existing = db.scalars(select(WebAuthnCredential).where(
        WebAuthnCredential.user_uuid_id == user.uuid_id, WebAuthnCredential.revoked_at.is_(None))).all()
    try:
        from app.webauthn_service import registration_options
        options, challenge_bytes = registration_options(
            user_id=user.uuid_id.bytes, user_name=user.email, user_display_name=user.email,
            exclude_credentials=[row.credential_id for row in existing])
    except Exception as exc:
        _webauthn_dependency_error(exc)
    challenge_id = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    current_claims = decode_access_token(creds.credentials)
    db.add(WebAuthnChallenge(challenge_id=challenge_id, user_uuid_id=user.uuid_id,
        purpose="REGISTER", challenge=challenge_bytes, session_jti=current_claims["jti"], label=payload.label,
        expires_at=now + timedelta(seconds=settings.webauthn_challenge_ttl_seconds)))
    record(db, user.id, "WEBAUTHN_REGISTRATION_OPTIONS_ISSUED", "User", user.id)
    db.commit()
    return {"challenge_id": challenge_id, "publicKey": options,
            "expires_in": settings.webauthn_challenge_ttl_seconds}


@app.post("/v1/auth/mfa/webauthn/register/verify")
def webauthn_register_verify(payload: WebAuthnRegisterVerifyIn, db: Session = Depends(get_db),
                             creds = Depends(bearer), user: User = Depends(current_user)):
    row, now = _webauthn_challenge_row(db, payload.challenge_id, "REGISTER", user.uuid_id)
    current_claims = decode_access_token(creds.credentials)
    if row.session_jti != current_claims.get("jti"):
        raise HTTPException(401, "WebAuthn registration challenge is bound to another session")
    try:
        from app.webauthn_service import verify_registration
        verified = verify_registration(credential=payload.credential, challenge=row.challenge)
    except Exception as exc:
        row.used_at = now
        record(db, user.id, "WEBAUTHN_REGISTRATION_FAILED", "User", user.id)
        db.commit()
        _webauthn_dependency_error(exc)
    credential_id = bytes(verified.credential_id)
    if not credential_id or len(credential_id) > 1024:
        row.used_at = now
        db.commit()
        raise HTTPException(400, "Invalid WebAuthn credential identifier")
    if db.scalar(select(WebAuthnCredential.id).where(WebAuthnCredential.credential_id == credential_id)):
        row.used_at = now
        db.commit()
        raise HTTPException(409, "This passkey is already registered")
    response = payload.credential.get("response") or {}
    transports = response.get("transports") or []
    if not isinstance(transports, list) or any(not isinstance(item, str) for item in transports):
        transports = []
    device_type = getattr(verified.credential_device_type, "value", str(verified.credential_device_type))
    db.add(WebAuthnCredential(user_uuid_id=user.uuid_id, credential_id=credential_id,
        credential_public_key=bytes(verified.credential_public_key), sign_count=int(verified.sign_count),
        transports=transports, device_type=device_type,
        backed_up=bool(verified.credential_backed_up), label=row.label or "Passkey"))
    row.used_at = now
    record(db, user.id, "WEBAUTHN_CREDENTIAL_REGISTERED", "User", user.id)
    db.commit()
    return {"registered": True, "credential_id": __import__("app.webauthn_service", fromlist=["b64url_encode"]).b64url_encode(credential_id)}


def _decode_mfa_login_challenge(challenge_token: str, db: Session):
    try:
        claims = jwt.decode(challenge_token, settings.jwt_secret, algorithms=["HS256"],
            issuer=settings.jwt_issuer, options={"require": ["exp", "iat", "iss", "sub", "jti", "scope"]})
        if claims.get("scope") != "mfa_login":
            raise ValueError("wrong scope")
        user_id = int(claims["sub"])
    except Exception:
        raise HTTPException(401, "Invalid or expired MFA login challenge")
    stmt = select(MfaLoginChallenge).where(MfaLoginChallenge.jti == claims["jti"])
    if db.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update()
    login_challenge = db.scalar(stmt)
    now = datetime.now(timezone.utc)
    if not login_challenge or login_challenge.used_at is not None:
        raise HTTPException(401, "MFA login challenge already used or invalid")
    expiry = login_challenge.expires_at if login_challenge.expires_at.tzinfo else login_challenge.expires_at.replace(tzinfo=timezone.utc)
    if expiry <= now:
        raise HTTPException(401, "MFA login challenge expired")
    user = db.scalar(select(User).where(User.id == user_id, User.uuid_id == login_challenge.user_uuid_id))
    if not user or not user.is_active or user.status != "ACTIVE":
        raise HTTPException(401, "Inactive account")
    if _mfa_locked(login_challenge, now):
        raise HTTPException(423, "MFA verification temporarily locked")
    return claims, login_challenge, user, now


@app.post("/v1/auth/mfa/webauthn/step-up/options")
def webauthn_stepup_options(request: Request, db: Session = Depends(get_db), creds = Depends(bearer), user: User = Depends(current_user)):
    throttle_keys = _login_bucket_keys(user.email, request.client.host if request.client else None)
    now = datetime.now(timezone.utc)
    if _login_is_throttled(db, throttle_keys, now):
        raise HTTPException(429, "Too many MFA attempts. Try again later.")
    credentials = db.scalars(select(WebAuthnCredential).where(
        WebAuthnCredential.user_uuid_id == user.uuid_id, WebAuthnCredential.revoked_at.is_(None))).all()
    if not credentials:
        raise HTTPException(409, "No active passkey is registered")
    try:
        from app.webauthn_service import authentication_options
        options, challenge_bytes = authentication_options(
            credentials=[(row.credential_id, row.transports or []) for row in credentials])
    except Exception as exc:
        _webauthn_dependency_error(exc)
    challenge_id = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    current_claims = decode_access_token(creds.credentials)
    db.add(WebAuthnChallenge(challenge_id=challenge_id, user_uuid_id=user.uuid_id,
        purpose="STEP_UP", challenge=challenge_bytes, session_jti=current_claims["jti"],
        expires_at=now + timedelta(seconds=settings.webauthn_challenge_ttl_seconds)))
    db.commit()
    return {"challenge_id": challenge_id, "publicKey": options,
            "expires_in": settings.webauthn_challenge_ttl_seconds}


@app.post("/v1/auth/mfa/webauthn/step-up/verify")
def webauthn_stepup_verify(payload: WebAuthnRegisterVerifyIn, request: Request, db: Session = Depends(get_db),
                           creds = Depends(bearer), user: User = Depends(current_user)):
    throttle_keys = _login_bucket_keys(user.email, request.client.host if request.client else None)
    challenge_row, now = _webauthn_challenge_row(db, payload.challenge_id, "STEP_UP", user.uuid_id)
    current_claims = decode_access_token(creds.credentials)
    if challenge_row.session_jti != current_claims.get("jti"):
        raise HTTPException(401, "WebAuthn step-up challenge is bound to another session")
    try:
        from app.webauthn_service import b64url_decode, verify_authentication
        raw_id = payload.credential.get("rawId") or payload.credential.get("id")
        credential_id = b64url_decode(raw_id)
        stmt = select(WebAuthnCredential).where(WebAuthnCredential.user_uuid_id == user.uuid_id,
            WebAuthnCredential.credential_id == credential_id, WebAuthnCredential.revoked_at.is_(None))
        if db.bind.dialect.name == "postgresql":
            stmt = stmt.with_for_update()
        credential_row = db.scalar(stmt)
        if not credential_row:
            raise ValueError("Unknown credential")
        verified = verify_authentication(credential=payload.credential, challenge=challenge_row.challenge,
            credential_public_key=credential_row.credential_public_key, sign_count=credential_row.sign_count)
        if bytes(verified.credential_id) != credential_row.credential_id:
            raise ValueError("Credential ID mismatch")
    except Exception as exc:
        challenge_row.used_at = now
        _record_login_failure(db, throttle_keys, now)
        record(db, user.id, "WEBAUTHN_STEP_UP_FAILED", "User", user.id)
        db.commit()
        _webauthn_dependency_error(exc)
    claims = decode_access_token(creds.credentials)
    credential_row.sign_count = int(verified.new_sign_count)
    credential_row.last_used_at = now
    challenge_row.used_at = now
    stepup = jwt.encode({"sub": str(user.id), "sid": claims["jti"], "scope": "mfa_step_up",
        "iss": settings.jwt_issuer, "iat": now,
        "exp": now + timedelta(minutes=settings.mfa_step_up_ttl_minutes)}, settings.jwt_secret, algorithm="HS256")
    _clear_login_throttle(db, throttle_keys, now)
    record(db, user.id, "WEBAUTHN_STEP_UP_SUCCEEDED", "User", user.id)
    db.commit()
    return {"verified": True, "method": "WEBAUTHN", "step_up_token": stepup,
            "expires_in": settings.mfa_step_up_ttl_minutes * 60}


@app.get("/v1/auth/mfa/webauthn/credentials")
def webauthn_list_credentials(db: Session = Depends(get_db), user: User = Depends(current_user)):
    rows = db.scalars(select(WebAuthnCredential).where(
        WebAuthnCredential.user_uuid_id == user.uuid_id, WebAuthnCredential.revoked_at.is_(None)
    ).order_by(WebAuthnCredential.created_at.desc())).all()
    return {"credentials": [{"id": str(row.id), "label": row.label,
        "created_at": row.created_at.isoformat(),
        "last_used_at": row.last_used_at.isoformat() if row.last_used_at else None,
        "device_type": row.device_type, "backed_up": row.backed_up} for row in rows]}


@app.delete("/v1/auth/mfa/webauthn/credentials/{credential_uuid}")
def webauthn_revoke_credential(credential_uuid: UUID, payload: WebAuthnCredentialRevokeIn,
                               step_up_token: str | None = Header(default=None, alias="X-MFA-Step-Up"),
                               db: Session = Depends(get_db), user: User = Depends(current_user)):
    if not verify_password(user.password_hash, payload.password):
        raise HTTPException(401, "Reauthentication failed")
    _assert_fresh_stepup(step_up_token, user, db)
    target = db.scalar(select(WebAuthnCredential).where(
        WebAuthnCredential.id == credential_uuid, WebAuthnCredential.user_uuid_id == user.uuid_id,
        WebAuthnCredential.revoked_at.is_(None)))
    if not target:
        raise HTTPException(404, "Passkey not found")
    other_passkey = db.scalar(select(WebAuthnCredential.id).where(
        WebAuthnCredential.user_uuid_id == user.uuid_id, WebAuthnCredential.id != target.id,
        WebAuthnCredential.revoked_at.is_(None)).limit(1))
    active_totp = db.scalar(select(MfaFactor.id).where(MfaFactor.user_id == user.uuid_id,
        MfaFactor.factor_type == "TOTP", MfaFactor.status == "ACTIVE").limit(1))
    if not other_passkey and not active_totp:
        raise HTTPException(409, "Cannot revoke the last active MFA factor; enroll an alternative factor first")
    now = datetime.now(timezone.utc)
    target.revoked_at = now
    sessions = db.scalars(select(AuthSession).where(AuthSession.user_uuid_id == user.uuid_id,
        AuthSession.revoked_at.is_(None))).all()
    for session in sessions:
        session.revoked_at = now
        session.revoked_reason = "WEBAUTHN_CREDENTIAL_REVOKED"
        session.current_refresh_hash = None
    record(db, user.id, "WEBAUTHN_CREDENTIAL_REVOKED", "WebAuthnCredential", target.id)
    db.commit()
    return {"revoked": True, "sessions_revoked": len(sessions)}


@app.post("/v1/auth/mfa/webauthn/login/options")
def webauthn_login_options(payload: WebAuthnLoginOptionsIn, request: Request, db: Session = Depends(get_db)):
    _claims, login_challenge, user, now = _decode_mfa_login_challenge(payload.challenge_token, db)
    throttle_keys = _login_bucket_keys(user.email, request.client.host if request.client else None)
    if _login_is_throttled(db, throttle_keys, now):
        raise HTTPException(429, "Too many MFA attempts. Try again later.")
    credentials = db.scalars(select(WebAuthnCredential).where(
        WebAuthnCredential.user_uuid_id == user.uuid_id, WebAuthnCredential.revoked_at.is_(None))).all()
    if not credentials:
        raise HTTPException(409, "No active passkey is registered")
    try:
        from app.webauthn_service import authentication_options
        options, challenge_bytes = authentication_options(
            credentials=[(row.credential_id, row.transports or []) for row in credentials])
    except Exception as exc:
        _webauthn_dependency_error(exc)
    challenge_id = secrets.token_urlsafe(32)
    db.add(WebAuthnChallenge(challenge_id=challenge_id, user_uuid_id=user.uuid_id,
        purpose="LOGIN", challenge=challenge_bytes, parent_challenge_jti=_claims["jti"],
        expires_at=now + timedelta(seconds=settings.webauthn_challenge_ttl_seconds)))
    db.commit()
    return {"challenge_id": challenge_id, "publicKey": options,
            "expires_in": settings.webauthn_challenge_ttl_seconds}


@app.post("/v1/auth/mfa/webauthn/login/verify", response_model=TokenOut)
def webauthn_login_verify(payload: WebAuthnLoginVerifyIn, request: Request, db: Session = Depends(get_db)):
    _claims, login_challenge, user, now = _decode_mfa_login_challenge(payload.challenge_token, db)
    throttle_keys = _login_bucket_keys(user.email, request.client.host if request.client else None)
    if _login_is_throttled(db, throttle_keys, now):
        raise HTTPException(429, "Too many MFA attempts. Try again later.")
    challenge_row, now = _webauthn_challenge_row(db, payload.challenge_id, "LOGIN", user.uuid_id)
    if challenge_row.parent_challenge_jti != _claims["jti"]:
        raise HTTPException(401, "WebAuthn challenge is bound to another login ceremony")
    try:
        from app.webauthn_service import b64url_decode, verify_authentication
        raw_id = payload.credential.get("rawId") or payload.credential.get("id")
        credential_id = b64url_decode(raw_id)
        credential_stmt = select(WebAuthnCredential).where(
            WebAuthnCredential.user_uuid_id == user.uuid_id,
            WebAuthnCredential.credential_id == credential_id,
            WebAuthnCredential.revoked_at.is_(None))
        if db.bind.dialect.name == "postgresql":
            credential_stmt = credential_stmt.with_for_update()
        credential_row = db.scalar(credential_stmt)
        if credential_row is None:
            raise ValueError("Unknown credential")
        verified = verify_authentication(credential=payload.credential, challenge=challenge_row.challenge,
            credential_public_key=credential_row.credential_public_key, sign_count=credential_row.sign_count)
        if bytes(verified.credential_id) != credential_row.credential_id:
            raise ValueError("Credential ID mismatch")
    except Exception as exc:
        challenge_row.used_at = now
        _mfa_failure(login_challenge, now)
        _record_login_failure(db, throttle_keys, now)
        record(db, user.id, "AUTH_LOGIN_WEBAUTHN_FAILED", "User", user.id)
        db.commit()
        _webauthn_dependency_error(exc)
    credential_row.sign_count = int(verified.new_sign_count)
    credential_row.last_used_at = now
    challenge_row.used_at = now
    login_challenge.used_at = now
    _mfa_success(login_challenge)
    _clear_login_throttle(db, throttle_keys, now)
    record(db, user.id, "AUTH_LOGIN_WEBAUTHN_SUCCEEDED", "User", user.id)
    access_token, refresh_token = create_access_session(db, user)
    db.commit()
    return TokenOut(access_token=access_token, refresh_token=refresh_token,
        expires_in=settings.jwt_ttl_minutes * 60)


@app.post("/v1/auth/refresh", response_model=TokenOut)
def refresh_session(payload: RefreshIn, db: Session = Depends(get_db)):
    digest = token_digest(payload.refresh_token)
    stmt = select(AuthSession).where(AuthSession.current_refresh_hash == digest)
    if db.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update()
    session = db.scalar(stmt)
    now = datetime.now(timezone.utc)
    if session is None:
        # A previously consumed token is proof of refresh-token reuse. Revoke the whole family.
        used = db.get(ConsumedRefreshToken, digest)
        if used is not None:
            family = db.scalar(select(AuthSession).where(AuthSession.uuid_id == used.session_uuid_id))
            if family is not None and family.revoked_at is None:
                family.revoked_at = now
                family.revoked_reason = "REFRESH_REUSE_DETECTED"
                family.current_refresh_hash = None
                record(db, family.user_id, "AUTH_REFRESH_REUSE_DETECTED", "AuthSession", family.id)
                db.commit()
        raise HTTPException(401, "Invalid, expired or reused refresh token")
    refresh_exp = session.refresh_expires_at
    if refresh_exp is None or (refresh_exp.replace(tzinfo=timezone.utc) if refresh_exp.tzinfo is None else refresh_exp) <= now or session.revoked_at is not None:
        raise HTTPException(401, "Refresh session expired or revoked")
    user = db.get(User, session.user_id)
    if not user or not user.is_active or user.status != "ACTIVE":
        session.revoked_at = now
        session.revoked_reason = "ACCOUNT_INACTIVE"
        session.current_refresh_hash = None
        db.commit()
        raise HTTPException(401, "Inactive account")
    db.add(ConsumedRefreshToken(token_hash=digest, session_uuid_id=session.uuid_id, consumed_at=now))
    refresh_token = new_refresh_token()
    session.current_refresh_hash = token_digest(refresh_token)
    session.jti = __import__("secrets").token_urlsafe(32)
    session.expires_at = now + timedelta(minutes=settings.jwt_ttl_minutes)
    db.flush()
    access_token = issue_access_token(user.id, user.role.value, session.jti, session.expires_at)
    record(db, user.id, "AUTH_REFRESH_ROTATED", "AuthSession", session.id)
    db.commit()
    return TokenOut(access_token=access_token, refresh_token=refresh_token, expires_in=settings.jwt_ttl_minutes * 60)

@app.post("/v1/auth/logout")
def logout(db: Session = Depends(get_db),
           creds = Depends(bearer),
           user: User = Depends(current_user)):
    claims = decode_access_token(creds.credentials)
    session = db.scalar(select(AuthSession).where(AuthSession.jti == claims["jti"]))
    if session and session.revoked_at is None:
        session.revoked_at = datetime.now(timezone.utc)
        session.revoked_reason = "USER_LOGOUT"
        session.current_refresh_hash = None
        record(db, user.id, "AUTH_LOGOUT", "AuthSession", session.id)
        db.commit()
    return {"revoked": True}

@app.post("/v1/auth/logout-all")
def logout_all(db: Session = Depends(get_db), user: User = Depends(current_user)):
    now = datetime.now(timezone.utc)
    rows = db.scalars(select(AuthSession).where(AuthSession.user_uuid_id == user.uuid_id, AuthSession.revoked_at.is_(None))).all()
    for row in rows:
        row.revoked_at = now
        row.revoked_reason = "USER_LOGOUT_ALL"
        row.current_refresh_hash = None
    record(db, user.id, "AUTH_LOGOUT_ALL", "User", user.uuid_id)
    db.commit()
    return {"revoked_sessions": len(rows)}



@app.post("/v1/auth/mfa/login/verify", response_model=TokenOut)
def login_mfa_verify(payload: LoginMfaVerifyIn, db: Session = Depends(get_db)):
    try:
        claims = jwt.decode(payload.challenge_token, settings.jwt_secret, algorithms=["HS256"],
                            issuer=settings.jwt_issuer, options={"require": ["exp", "iat", "iss", "sub", "jti", "scope"]})
        if claims.get("scope") != "mfa_login":
            raise ValueError("wrong scope")
        user_id = int(claims["sub"])
    except Exception:
        raise HTTPException(401, "Invalid or expired MFA login challenge")
    stmt = select(MfaLoginChallenge).where(MfaLoginChallenge.jti == claims["jti"])
    if db.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update()
    challenge = db.scalar(stmt)
    now = datetime.now(timezone.utc)
    if not challenge or challenge.used_at is not None:
        raise HTTPException(401, "MFA login challenge already used or invalid")
    expiry = challenge.expires_at if challenge.expires_at.tzinfo else challenge.expires_at.replace(tzinfo=timezone.utc)
    if expiry <= now:
        raise HTTPException(401, "MFA login challenge expired")
    user = db.scalar(select(User).where(User.id == user_id, User.uuid_id == challenge.user_uuid_id))
    if not user or not user.is_active or user.status != "ACTIVE":
        raise HTTPException(401, "Inactive account")
    factor_stmt = select(MfaFactor).where(MfaFactor.user_id == user.uuid_id, MfaFactor.factor_type == "TOTP", MfaFactor.status == "ACTIVE")
    if db.bind.dialect.name == "postgresql":
        factor_stmt = factor_stmt.with_for_update()
    factor = db.scalar(factor_stmt.order_by(MfaFactor.created_at.desc()))
    if not factor:
        raise HTTPException(401, "Active MFA factor not found")
    if _mfa_locked(challenge, now) or _mfa_locked(factor, now):
        raise HTTPException(423, "MFA verification temporarily locked")
    method = None
    if payload.code.isdigit() and len(payload.code) == 6 and factor.secret_ciphertext:
        secret = decrypt_mfa_secret(factor.secret_ciphertext)
        counter = verify_totp(secret, payload.code)
        last_counter = int((factor.public_metadata or {}).get("last_counter", -1))
        if counter is not None and counter > last_counter:
            metadata = dict(factor.public_metadata or {})
            metadata["last_counter"] = counter
            factor.public_metadata = metadata
            factor.last_used_at = now
            method = "TOTP"
    if method is None:
        recovery_stmt = select(MfaRecoveryCode).where(MfaRecoveryCode.factor_id == factor.id,
            MfaRecoveryCode.code_hash == token_digest(payload.code), MfaRecoveryCode.used_at.is_(None))
        if db.bind.dialect.name == "postgresql":
            recovery_stmt = recovery_stmt.with_for_update()
        recovery = db.scalar(recovery_stmt)
        if recovery is not None:
            recovery.used_at = now
            factor.last_used_at = now
            method = "RECOVERY_CODE"
    if method is None:
        _mfa_failure(challenge, now)
        _mfa_failure(factor, now)
        record(db, user.id, "AUTH_LOGIN_MFA_FAILED", "User", user.id)
        db.commit()
        raise HTTPException(401, "Invalid or already-used MFA code")
    _mfa_success(challenge)
    _mfa_success(factor)
    challenge.used_at = now
    record(db, user.id, "AUTH_LOGIN_MFA_SUCCEEDED", "User", user.id, reason=method)
    access_token, refresh_token = create_access_session(db, user)
    db.commit()
    return TokenOut(access_token=access_token, refresh_token=refresh_token, expires_in=settings.jwt_ttl_minutes * 60)

@app.post("/v1/auth/mfa/totp/setup")
def totp_setup(db: Session = Depends(get_db), user: User = Depends(current_user)):
    # One active or pending TOTP factor per account; setup can be restarted while pending.
    existing = db.scalars(select(MfaFactor).where(MfaFactor.user_id == user.uuid_id,
                                                 MfaFactor.factor_type == "TOTP",
                                                 MfaFactor.status.in_(["PENDING", "ACTIVE"]))).all()
    if any(row.status == "ACTIVE" for row in existing):
        raise HTTPException(409, "An active TOTP factor already exists")
    for row in existing:
        db.delete(row)
    secret = new_totp_secret()
    factor = MfaFactor(user_id=user.uuid_id, factor_type="TOTP",
                       public_metadata={"issuer": settings.mfa_issuer, "account": user.email, "last_counter": -1},
                       secret_ciphertext=encrypt_mfa_secret(secret), status="PENDING")
    db.add(factor)
    record(db, user.id, "MFA_TOTP_SETUP_STARTED", "MfaFactor", factor.id)
    db.commit()
    label = f"{settings.mfa_issuer}:{user.email}"
    from urllib.parse import quote
    uri = f"otpauth://totp/{quote(label)}?secret={secret}&issuer={quote(settings.mfa_issuer)}&algorithm=SHA1&digits=6&period=30"
    return {"factor_id": str(factor.id), "secret": secret, "otpauth_uri": uri,
            "algorithm": "SHA1", "digits": 6, "period_seconds": 30,
            "warning": "Secret shown once. Store only in your authenticator; never send it to support."}

@app.post("/v1/auth/mfa/totp/confirm")
def totp_confirm(payload: TotpConfirmIn, db: Session = Depends(get_db), user: User = Depends(current_user)):
    stmt = select(MfaFactor).where(MfaFactor.user_id == user.uuid_id, MfaFactor.factor_type == "TOTP", MfaFactor.status == "PENDING")
    if db.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update()
    factor = db.scalar(stmt.order_by(MfaFactor.created_at.desc()))
    if not factor or not factor.secret_ciphertext:
        raise HTTPException(404, "Pending TOTP setup not found")
    if _mfa_locked(factor, datetime.now(timezone.utc)):
        raise HTTPException(423, "TOTP setup temporarily locked")
    secret = decrypt_mfa_secret(factor.secret_ciphertext)
    counter = verify_totp(secret, payload.code)
    if counter is None:
        _mfa_failure(factor, datetime.now(timezone.utc))
        record(db, user.id, "MFA_TOTP_CONFIRM_FAILED", "MfaFactor", factor.id)
        db.commit()
        raise HTTPException(400, "Invalid TOTP code")
    _mfa_success(factor)
    factor.status = "ACTIVE"
    factor.last_used_at = datetime.now(timezone.utc)
    metadata = dict(factor.public_metadata or {})
    metadata["last_counter"] = counter
    factor.public_metadata = metadata
    recovery_codes = []
    for _ in range(10):
        raw = new_recovery_code()
        recovery_codes.append(raw)
        db.add(MfaRecoveryCode(factor_id=factor.id, code_hash=token_digest(raw)))
    record(db, user.id, "MFA_TOTP_ACTIVATED", "MfaFactor", factor.id)
    db.commit()
    return {"enabled": True, "recovery_codes": recovery_codes,
            "warning": "Recovery codes are shown once. Save them offline; each code works once."}

@app.post("/v1/auth/mfa/verify")
def mfa_verify(payload: MfaVerifyIn, db: Session = Depends(get_db),
               creds = Depends(bearer), user: User = Depends(current_user)):
    factor_stmt = select(MfaFactor).where(MfaFactor.user_id == user.uuid_id, MfaFactor.factor_type == "TOTP", MfaFactor.status == "ACTIVE")
    if db.bind.dialect.name == "postgresql":
        factor_stmt = factor_stmt.with_for_update()
    factor = db.scalar(factor_stmt.order_by(MfaFactor.created_at.desc()))
    if not factor:
        raise HTTPException(404, "No active TOTP factor")
    now = datetime.now(timezone.utc)
    if _mfa_locked(factor, now):
        raise HTTPException(423, "MFA verification temporarily locked")
    verified_by = None
    if payload.code.isdigit() and len(payload.code) == 6:
        secret = decrypt_mfa_secret(factor.secret_ciphertext)
        counter = verify_totp(secret, payload.code)
        last_counter = int((factor.public_metadata or {}).get("last_counter", -1))
        if counter is not None and counter > last_counter:
            metadata = dict(factor.public_metadata or {})
            metadata["last_counter"] = counter
            factor.public_metadata = metadata
            factor.last_used_at = now
            verified_by = "TOTP"
    if verified_by is None:
        recovery_stmt = select(MfaRecoveryCode).where(MfaRecoveryCode.factor_id == factor.id,
                                                            MfaRecoveryCode.code_hash == token_digest(payload.code),
                                                            MfaRecoveryCode.used_at.is_(None))
        if db.bind.dialect.name == "postgresql":
            recovery_stmt = recovery_stmt.with_for_update()
        recovery = db.scalar(recovery_stmt)
        if recovery is not None:
            recovery.used_at = now
            verified_by = "RECOVERY_CODE"
            factor.last_used_at = now
    if verified_by is None:
        _mfa_failure(factor, now)
        record(db, user.id, "MFA_VERIFICATION_FAILED", "MfaFactor", factor.id)
        db.commit()
        raise HTTPException(401, "Invalid, expired or already-used MFA code")
    _mfa_success(factor)
    access_claims = decode_access_token(creds.credentials)
    stepup = jwt.encode({"sub": str(user.id), "sid": access_claims["jti"], "scope": "mfa_step_up",
                          "iss": settings.jwt_issuer, "iat": now,
                          "exp": now + timedelta(minutes=settings.mfa_step_up_ttl_minutes)},
                         settings.jwt_secret, algorithm="HS256")
    record(db, user.id, "MFA_STEP_UP_VERIFIED", "MfaFactor", factor.id, reason=verified_by)
    db.commit()
    return {"verified": True, "method": verified_by, "step_up_token": stepup,
            "expires_in": settings.mfa_step_up_ttl_minutes * 60}

@app.post("/v1/auth/mfa/recovery-codes/regenerate")
def regenerate_recovery_codes(payload: MfaManageIn, db: Session = Depends(get_db), user: User = Depends(current_user)):
    factor, now = _validate_mfa_management(db, user, payload)
    db.query(MfaRecoveryCode).filter(MfaRecoveryCode.factor_id == factor.id).delete(synchronize_session=False)
    codes = []
    for _ in range(10):
        raw = new_recovery_code()
        codes.append(raw)
        db.add(MfaRecoveryCode(factor_id=factor.id, code_hash=token_digest(raw)))
    record(db, user.id, "MFA_RECOVERY_CODES_REGENERATED", "MfaFactor", factor.id)
    db.commit()
    return {"recovery_codes": codes, "warning": "Previous recovery codes are invalid. New codes are shown once; store offline."}

@app.post("/v1/auth/mfa/totp/disable")
def disable_totp(payload: MfaManageIn, db: Session = Depends(get_db), user: User = Depends(current_user), creds = Depends(bearer)):
    factor, now = _validate_mfa_management(db, user, payload)
    factor.status = "DISABLED"
    db.query(MfaRecoveryCode).filter(MfaRecoveryCode.factor_id == factor.id).delete(synchronize_session=False)
    sessions = db.scalars(select(AuthSession).where(AuthSession.user_uuid_id == user.uuid_id, AuthSession.revoked_at.is_(None))).all()
    for session in sessions:
        session.revoked_at = now
        session.revoked_reason = "MFA_FACTOR_DISABLED"
        session.current_refresh_hash = None
    record(db, user.id, "MFA_TOTP_DISABLED", "MfaFactor", factor.id)
    db.commit()
    return {"disabled": True, "revoked_sessions": len(sessions), "reauthentication_required": True}

@app.post("/v1/nodes", response_model=NodeOut)
def create_node(payload: NodeCreate, db: Session = Depends(get_db),
                user: User = Depends(require_roles(Role.SUPER_ADMIN, Role.INFRASTRUCTURE_ADMIN)),
                _mfa: User = Depends(require_mfa_step_up)):
    node = ServerNode(**payload.model_dump(), status=NodeStatus.PENDING_ENROLLMENT)
    db.add(node)
    db.flush()
    record(db, user.id, "NODE_CREATED", "ServerNode", node.id)
    db.commit()
    db.refresh(node)
    return NodeOut(id=node.id, label=node.label, provider=node.provider, region=node.region,
                   endpoint=node.endpoint, os_arch=node.os_arch, max_accounts=node.max_accounts,
                   status=node.status.value)

@app.get("/v1/nodes", response_model=list[NodeOut])
def list_nodes(db: Session = Depends(get_db),
               user: User = Depends(require_roles(Role.SUPER_ADMIN, Role.INFRASTRUCTURE_ADMIN, Role.OPERATIONS_ADMIN, Role.AUDITOR))):
    rows = db.scalars(select(ServerNode).order_by(ServerNode.id)).all()
    return [NodeOut(id=n.id, label=n.label, provider=n.provider, region=n.region,
                    endpoint=n.endpoint, os_arch=n.os_arch, max_accounts=n.max_accounts,
                    status=n.status.value) for n in rows]

@app.post("/v1/nodes/{node_id}/enrollment-token")
def issue_enrollment(node_id: int, db: Session = Depends(get_db),
                     user: User = Depends(require_roles(Role.SUPER_ADMIN, Role.INFRASTRUCTURE_ADMIN)),
                     _mfa: User = Depends(require_mfa_step_up)):
    node = db.get(ServerNode, node_id)
    if not node or node.status != NodeStatus.PENDING_ENROLLMENT:
        raise HTTPException(404, "Pending node not found")
    raw = new_enrollment_token()
    expires = datetime.now(timezone.utc) + timedelta(minutes=settings.enrollment_token_ttl_minutes)
    row = EnrollmentToken(node_id=node.id, token_hash=token_digest(raw), node_uuid_id=node.uuid_id,
                          status=EnrollmentStatus.UNUSED, expires_at=expires, created_by=user.id,
                          created_by_uuid_id=user.uuid_id)
    db.add(row)
    db.flush()
    record(db, user.id, "NODE_ENROLLMENT_TOKEN_ISSUED", "ServerNode", node.id)
    db.commit()
    # Raw token is returned once. It is never persisted or logged.
    return {"token": raw, "expires_at": expires.isoformat(), "warning": "Copy once. Do not paste into tickets or logs."}

@app.post("/v1/enrollment/consume", response_model=EnrollmentConsumeOut)
def consume_enrollment(payload: EnrollmentConsumeIn, db: Session = Depends(get_db)):
    digest = token_digest(payload.token)
    stmt = select(EnrollmentToken).where(EnrollmentToken.token_hash == digest)
    if db.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update()
    row = db.scalar(stmt)
    now = datetime.now(timezone.utc)
    if not row or row.status != EnrollmentStatus.UNUSED:
        raise HTTPException(401, "Invalid, consumed or revoked enrollment token")
    # Normalize SQLite's naive timestamps during local development.
    exp = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=timezone.utc)
    if exp <= now:
        row.status = EnrollmentStatus.EXPIRED
        db.commit()
        raise HTTPException(410, "Enrollment token expired")
    node = db.get(ServerNode, row.node_id)
    if not node or node.status != NodeStatus.PENDING_ENROLLMENT:
        raise HTTPException(409, "Node is not awaiting enrollment")
    row.status = EnrollmentStatus.CONSUMED
    row.consumed_at = now
    node.status = NodeStatus.PENDING_VERIFICATION
    node.agent_status = "PENDING_CERTIFICATE"
    record(db, None, "NODE_ENROLLMENT_TOKEN_CONSUMED", "ServerNode", node.id)
    db.commit()
    return EnrollmentConsumeOut(accepted=True, node_id=node.id, state="PENDING_VERIFICATION",
                                detail="Token accepted. mTLS certificate issuance is not implemented in this build.")

@app.post("/v1/nodes/{node_id}/enrollment-token/revoke")
def revoke_enrollment(node_id: int, db: Session = Depends(get_db),
                      user: User = Depends(require_roles(Role.SUPER_ADMIN, Role.INFRASTRUCTURE_ADMIN)),
                      _mfa: User = Depends(require_mfa_step_up)):
    rows = db.scalars(select(EnrollmentToken).where(
        EnrollmentToken.node_id == node_id, EnrollmentToken.status == EnrollmentStatus.UNUSED)).all()
    for row in rows:
        row.status = EnrollmentStatus.REVOKED
    record(db, user.id, "NODE_ENROLLMENT_TOKENS_REVOKED", "ServerNode", node_id)
    db.commit()
    return {"revoked": len(rows)}
