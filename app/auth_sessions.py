from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session
from app.config import settings
from app.models import AuthSession, User
from app.security import issue_access_token, new_refresh_token, token_digest

def create_access_session(db: Session, user: User) -> tuple[str, str]:
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=settings.jwt_ttl_minutes)
    refresh_expires_at = now + timedelta(days=settings.refresh_token_ttl_days)
    jti = __import__("secrets").token_urlsafe(32)
    refresh_token = new_refresh_token()
    row = AuthSession(jti=jti, user_id=user.id, user_uuid_id=user.uuid_id,
                      expires_at=expires_at, current_refresh_hash=token_digest(refresh_token),
                      refresh_expires_at=refresh_expires_at)
    db.add(row)
    db.flush()
    return issue_access_token(user.id, user.role.value, jti, expires_at), refresh_token
