from fastapi import Depends, HTTPException, Header
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from app.db import get_db
from datetime import datetime, timezone
from app.models import User, Role, AuthSession
from app.rbac import user_has_any_role, user_has_permission
from app.security import decode_access_token
from app.config import settings
import jwt

bearer = HTTPBearer(auto_error=False)

def current_user(creds: HTTPAuthorizationCredentials | None = Depends(bearer),
                 db: Session = Depends(get_db)) -> User:
    if not creds:
        raise HTTPException(401, "Authentication required")
    try:
        claims = decode_access_token(creds.credentials)
        session = db.query(AuthSession).filter(AuthSession.jti == claims["jti"]).one_or_none()
        user = db.get(User, int(claims["sub"]))
    except Exception:
        raise HTTPException(401, "Invalid or expired session")
    if not user or not user.is_active or user.status != "ACTIVE":
        raise HTTPException(401, "Inactive account")
    if not session or session.user_id != user.id:
        raise HTTPException(401, "Session is not active")
    expiry = session.expires_at
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    if session.revoked_at is not None or expiry <= datetime.now(timezone.utc):
        raise HTTPException(401, "Session is revoked or expired")
    return user

def require_roles(*roles: Role):
    role_codes = tuple(role.value for role in roles)
    def dependency(user: User = Depends(current_user), db: Session = Depends(get_db)):
        if not user_has_any_role(db, user, role_codes):
            raise HTTPException(403, "Insufficient permission")
        return user
    return dependency


def require_permission(permission_code: str):
    def dependency(user: User = Depends(current_user), db: Session = Depends(get_db)):
        if not user_has_permission(db, user, permission_code):
            raise HTTPException(403, "Insufficient permission")
        return user
    return dependency


def require_mfa_step_up(step_up_token: str | None = Header(default=None, alias="X-MFA-Step-Up"),
                        user: User = Depends(current_user), db: Session = Depends(get_db)) -> User:
    if not step_up_token:
        raise HTTPException(403, "Recent MFA verification required")
    try:
        claims = jwt.decode(step_up_token, settings.jwt_secret, algorithms=["HS256"],
                            issuer=settings.jwt_issuer, options={"require": ["exp", "iat", "iss", "sub", "scope", "sid"]})
        if claims.get("scope") != "mfa_step_up" or int(claims["sub"]) != user.id:
            raise ValueError("wrong scope or subject")
        session = db.scalar(__import__("sqlalchemy").select(AuthSession).where(AuthSession.jti == claims["sid"]))
        expiry = session.expires_at if session and session.expires_at.tzinfo else (session.expires_at.replace(tzinfo=timezone.utc) if session else None)
        if not session or session.user_id != user.id or session.revoked_at is not None or expiry <= datetime.now(timezone.utc):
            raise ValueError("session revoked")
    except Exception:
        raise HTTPException(403, "Recent MFA verification required")
    return user
