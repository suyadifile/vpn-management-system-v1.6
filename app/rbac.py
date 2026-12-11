"""Normalized RBAC helpers. Database assignments are the authorization source of truth."""
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.models import Permission, RolePermission, RoleRecord, UserRole, User

ROLE_PERMISSIONS = {
    "SUPER_ADMIN": ["users.read", "users.manage", "roles.manage", "nodes.read", "nodes.manage", "enrollment.manage", "audit.read", "settings.manage"],
    "INFRASTRUCTURE_ADMIN": ["nodes.read", "nodes.manage", "enrollment.manage", "audit.read"],
    "OPERATIONS_ADMIN": ["nodes.read", "accounts.read", "accounts.manage", "orders.read", "audit.read"],
    "FINANCE_ADMIN": ["customers.read", "orders.read", "payments.read", "payments.manage", "audit.read"],
    "SUPPORT": ["customers.read", "accounts.read", "orders.read"],
    "AUDITOR": ["nodes.read", "customers.read", "accounts.read", "orders.read", "payments.read", "audit.read"],
    "CUSTOMER": ["customer.profile.read", "customer.accounts.read", "customer.orders.read"],
}
PERMISSIONS = {
    "users.read": "Read operator and user accounts", "users.manage": "Manage user accounts",
    "roles.manage": "Assign roles and manage authorization", "nodes.read": "Read managed Nodes",
    "nodes.manage": "Create and manage Nodes", "enrollment.manage": "Issue and revoke Node enrollment",
    "audit.read": "Read audit events", "settings.manage": "Manage installation settings",
    "accounts.read": "Read VPN accounts", "accounts.manage": "Manage VPN accounts",
    "orders.read": "Read orders", "payments.read": "Read payment records",
    "payments.manage": "Manage payment operations", "customers.read": "Read customer profiles",
    "customer.profile.read": "Read own customer profile", "customer.accounts.read": "Read own VPN accounts",
    "customer.orders.read": "Read own orders",
}


def ensure_default_rbac(db: Session) -> None:
    """Idempotent seed for first-run/dev. Production seed is also in Alembic migration."""
    roles = {}
    for code in ROLE_PERMISSIONS:
        role = db.scalar(select(RoleRecord).where(RoleRecord.code == code))
        if role is None:
            role = RoleRecord(code=code, name=code.replace("_", " ").title(), is_system=True)
            db.add(role)
            db.flush()
        roles[code] = role
    permissions = {}
    for code, description in PERMISSIONS.items():
        permission = db.scalar(select(Permission).where(Permission.code == code))
        if permission is None:
            permission = Permission(code=code, description=description)
            db.add(permission)
            db.flush()
        permissions[code] = permission
    for role_code, permission_codes in ROLE_PERMISSIONS.items():
        for permission_code in permission_codes:
            exists = db.scalar(select(RolePermission).where(
                RolePermission.role_id == roles[role_code].id,
                RolePermission.permission_id == permissions[permission_code].id,
            ))
            if exists is None:
                db.add(RolePermission(role_id=roles[role_code].id,
                                      permission_id=permissions[permission_code].id))
    db.flush()


def assign_role(db: Session, user: User, role_code: str, assigned_by: User | None = None) -> None:
    ensure_default_rbac(db)
    role = db.scalar(select(RoleRecord).where(RoleRecord.code == role_code))
    existing = db.get(UserRole, (user.uuid_id, role.id))
    if existing is None:
        db.add(UserRole(user_id=user.uuid_id, role_id=role.id,
                        assigned_by=assigned_by.uuid_id if assigned_by else None))
        db.flush()


def user_has_any_role(db: Session, user: User, role_codes: tuple[str, ...]) -> bool:
    if not role_codes:
        return False
    stmt = select(UserRole.user_id).join(RoleRecord, RoleRecord.id == UserRole.role_id).where(
        UserRole.user_id == user.uuid_id, RoleRecord.code.in_(role_codes)
    ).limit(1)
    return db.scalar(stmt) is not None


def user_has_permission(db: Session, user: User, permission_code: str) -> bool:
    stmt = select(Permission.id).join(RolePermission, RolePermission.permission_id == Permission.id).join(
        UserRole, UserRole.role_id == RolePermission.role_id
    ).where(UserRole.user_id == user.uuid_id, Permission.code == permission_code).limit(1)
    return db.scalar(stmt) is not None
