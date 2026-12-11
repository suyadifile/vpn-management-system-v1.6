"""add UUID shadow identities and normalized RBAC

Revision ID: 4b2c7d9e1a60
Revises: 78341ffc3a00
"""
from typing import Sequence, Union
import uuid
from alembic import op
import sqlalchemy as sa

revision: str = '4b2c7d9e1a60'
down_revision: Union[str, None] = '78341ffc3a00'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

ROLE_MATRIX = {
    "SUPER_ADMIN": ["users.read", "users.manage", "roles.manage", "nodes.read", "nodes.manage", "enrollment.manage", "audit.read", "settings.manage"],
    "INFRASTRUCTURE_ADMIN": ["nodes.read", "nodes.manage", "enrollment.manage", "audit.read"],
    "OPERATIONS_ADMIN": ["nodes.read", "accounts.read", "accounts.manage", "orders.read", "audit.read"],
    "FINANCE_ADMIN": ["customers.read", "orders.read", "payments.read", "payments.manage", "audit.read"],
    "SUPPORT": ["customers.read", "accounts.read", "orders.read"],
    "AUDITOR": ["nodes.read", "customers.read", "accounts.read", "orders.read", "payments.read", "audit.read"],
    "CUSTOMER": ["customer.profile.read", "customer.accounts.read", "customer.orders.read"],
}
PERMISSION_DESCRIPTIONS = {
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


def _add_uuid_column(table: str, column: str = "uuid_id", nullable: bool = True):
    op.add_column(table, sa.Column(column, sa.Uuid(as_uuid=True), nullable=nullable))


def _backfill(table: str, source_id: str = "id", target: str = "uuid_id") -> dict:
    bind = op.get_bind()
    rows = bind.execute(sa.text(f"SELECT {source_id} FROM {table}")).fetchall()
    mapping = {}
    for (legacy_id,) in rows:
        value = uuid.uuid4()
        bind.execute(sa.text(f"UPDATE {table} SET {target} = :value WHERE {source_id} = :legacy_id"),
                     {"value": value.hex, "legacy_id": legacy_id})
        mapping[legacy_id] = value
    return mapping


def _set_fk_uuid(table: str, legacy_col: str, uuid_col: str, mapping: dict, nullable: bool = False):
    bind = op.get_bind()
    rows = bind.execute(sa.text(f"SELECT id, {legacy_col} FROM {table}")).fetchall()
    for row_id, legacy_value in rows:
        if legacy_value is None and nullable:
            continue
        bind.execute(sa.text(f"UPDATE {table} SET {uuid_col} = :value WHERE id = :row_id"),
                     {"value": mapping[legacy_value].hex, "row_id": row_id})


def upgrade() -> None:
    bind = op.get_bind()
    for table in ("users", "server_nodes", "auth_sessions", "enrollment_tokens", "audit_events", "capacity_reservations"):
        _add_uuid_column(table)
    op.add_column("users", sa.Column("status", sa.String(16), nullable=True))
    user_map = _backfill("users")
    node_map = _backfill("server_nodes")
    _backfill("auth_sessions")
    _backfill("enrollment_tokens")
    _backfill("audit_events")
    _backfill("capacity_reservations")

    _add_uuid_column("auth_sessions", "user_uuid_id")
    _set_fk_uuid("auth_sessions", "user_id", "user_uuid_id", user_map)
    _add_uuid_column("enrollment_tokens", "node_uuid_id")
    _add_uuid_column("enrollment_tokens", "created_by_uuid_id")
    _set_fk_uuid("enrollment_tokens", "node_id", "node_uuid_id", node_map)
    _set_fk_uuid("enrollment_tokens", "created_by", "created_by_uuid_id", user_map)
    _add_uuid_column("audit_events", "actor_uuid_id")
    _set_fk_uuid("audit_events", "actor_user_id", "actor_uuid_id", user_map, nullable=True)
    _add_uuid_column("capacity_reservations", "node_uuid_id")
    _set_fk_uuid("capacity_reservations", "node_id", "node_uuid_id", node_map)

    # Make shadow identities unique and index the new relationship columns.
    for table in ("users", "server_nodes", "auth_sessions", "enrollment_tokens", "audit_events", "capacity_reservations"):
        op.create_index(f"ix_{table}_uuid_id", table, ["uuid_id"], unique=True)
    # Complete the UUID shadow relationship graph after all identifiers have been backfilled.
    with op.batch_alter_table("auth_sessions") as batch:
        batch.alter_column("user_uuid_id", existing_type=sa.Uuid(as_uuid=True), nullable=False)
        batch.create_foreign_key("fk_auth_sessions_user_uuid", "users", ["user_uuid_id"], ["uuid_id"])
    with op.batch_alter_table("enrollment_tokens") as batch:
        batch.alter_column("node_uuid_id", existing_type=sa.Uuid(as_uuid=True), nullable=False)
        batch.alter_column("created_by_uuid_id", existing_type=sa.Uuid(as_uuid=True), nullable=False)
        batch.create_foreign_key("fk_enrollment_tokens_node_uuid", "server_nodes", ["node_uuid_id"], ["uuid_id"])
        batch.create_foreign_key("fk_enrollment_tokens_creator_uuid", "users", ["created_by_uuid_id"], ["uuid_id"])
    with op.batch_alter_table("audit_events") as batch:
        batch.create_foreign_key("fk_audit_events_actor_uuid", "users", ["actor_uuid_id"], ["uuid_id"])
    with op.batch_alter_table("capacity_reservations") as batch:
        batch.alter_column("node_uuid_id", existing_type=sa.Uuid(as_uuid=True), nullable=False)
        batch.create_foreign_key("fk_capacity_reservations_node_uuid", "server_nodes", ["node_uuid_id"], ["uuid_id"])
    for table in ("users", "server_nodes", "auth_sessions", "enrollment_tokens", "audit_events", "capacity_reservations"):
        with op.batch_alter_table(table) as batch:
            batch.alter_column("uuid_id", existing_type=sa.Uuid(as_uuid=True), nullable=False)
    op.create_index("ix_auth_sessions_user_uuid_id", "auth_sessions", ["user_uuid_id"])
    op.create_index("ix_enrollment_tokens_node_uuid_id", "enrollment_tokens", ["node_uuid_id"])
    op.create_index("ix_enrollment_tokens_created_by_uuid_id", "enrollment_tokens", ["created_by_uuid_id"])
    op.create_index("ix_audit_events_actor_uuid_id", "audit_events", ["actor_uuid_id"])
    op.create_index("ix_capacity_reservations_node_uuid_id", "capacity_reservations", ["node_uuid_id"])

    # UUID foreign keys remain additive; integer keys stay authoritative during this compatibility window.
    op.create_table("roles",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("code", sa.String(80), nullable=False, unique=True),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("is_system", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table("permissions",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("code", sa.String(120), nullable=False, unique=True),
        sa.Column("description", sa.Text(), nullable=False),
    )
    op.create_table("user_roles",
        sa.Column("user_id", sa.Uuid(as_uuid=True), sa.ForeignKey("users.uuid_id", ondelete="CASCADE"), primary_key=True),
        sa.Column("role_id", sa.Uuid(as_uuid=True), sa.ForeignKey("roles.id", ondelete="RESTRICT"), primary_key=True),
        sa.Column("assigned_by", sa.Uuid(as_uuid=True), sa.ForeignKey("users.uuid_id", ondelete="SET NULL"), nullable=True),
        sa.Column("assigned_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table("role_permissions",
        sa.Column("role_id", sa.Uuid(as_uuid=True), sa.ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("permission_id", sa.Uuid(as_uuid=True), sa.ForeignKey("permissions.id", ondelete="CASCADE"), primary_key=True),
    )
    op.create_table("mfa_factors",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("user_id", sa.Uuid(as_uuid=True), sa.ForeignKey("users.uuid_id", ondelete="CASCADE"), nullable=False),
        sa.Column("factor_type", sa.String(24), nullable=False),
        sa.Column("public_metadata", sa.JSON(), nullable=False),
        sa.Column("secret_ciphertext", sa.LargeBinary(), nullable=True),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_mfa_factors_user_id", "mfa_factors", ["user_id"])

    now = sa.func.now()
    role_ids = {}
    permission_ids = {}
    for code, codes in ROLE_MATRIX.items():
        rid = uuid.uuid4()
        role_ids[code] = rid
        bind.execute(sa.text("INSERT INTO roles (id, code, name, is_system, created_at) VALUES (:id, :code, :name, :is_system, CURRENT_TIMESTAMP)"),
                     {"id": rid.hex, "code": code, "name": code.replace("_", " ").title(), "is_system": True})
    for code, description in PERMISSION_DESCRIPTIONS.items():
        pid = uuid.uuid4()
        permission_ids[code] = pid
        bind.execute(sa.text("INSERT INTO permissions (id, code, description) VALUES (:id, :code, :description)"),
                     {"id": pid.hex, "code": code, "description": description})
    for role_code, permission_codes in ROLE_MATRIX.items():
        for permission_code in permission_codes:
            bind.execute(sa.text("INSERT INTO role_permissions (role_id, permission_id) VALUES (:rid, :pid)"),
                         {"rid": role_ids[role_code].hex, "pid": permission_ids[permission_code].hex})

    # Map each legacy enum role to normalized user_roles. Existing account state is preserved.
    rows = bind.execute(sa.text("SELECT id, uuid_id, role, is_active FROM users")).fetchall()
    for legacy_id, user_uuid, legacy_role, is_active in rows:
        code = legacy_role.split(".")[-1]
        if code not in role_ids:
            code = "CUSTOMER"
        bind.execute(sa.text("INSERT INTO user_roles (user_id, role_id, assigned_by, assigned_at) VALUES (:uid, :rid, NULL, CURRENT_TIMESTAMP)"),
                     {"uid": user_uuid, "rid": role_ids[code].hex})
        status = "ACTIVE" if is_active else "DISABLED"
        bind.execute(sa.text("UPDATE users SET status = :status WHERE id = :id"), {"status": status, "id": legacy_id})

    # Account state is carried forward from the legacy boolean field.
    bind.execute(sa.text("UPDATE users SET status = CASE WHEN is_active THEN 'ACTIVE' ELSE 'DISABLED' END"))
    with op.batch_alter_table("users") as batch:
        batch.alter_column("status", existing_type=sa.String(16), nullable=False)
    op.create_index("ix_users_status", "users", ["status"])


def downgrade() -> None:
    # Deliberately preserve shadow UUID columns and account status; dropping them would destroy
    # identity mappings and status changes made after upgrade. Only normalized RBAC is reversible.
    op.drop_index("ix_mfa_factors_user_id", table_name="mfa_factors")
    op.drop_table("mfa_factors")
    op.drop_table("role_permissions")
    op.drop_table("user_roles")
    op.drop_table("permissions")
    op.drop_table("roles")
