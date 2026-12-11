from sqlalchemy.orm import Session
from app.models import AuditEvent, User

def record(db: Session, actor_id: int | None, action: str, target_type: str,
           target_id: str, reason: str | None = None, result: str = "SUCCESS"):
    actor = db.get(User, actor_id) if actor_id is not None else None
    db.add(AuditEvent(actor_user_id=actor_id, actor_uuid_id=actor.uuid_id if actor else None,
                      action=action, target_type=target_type, target_id=str(target_id),
                      reason=reason, result=result))
