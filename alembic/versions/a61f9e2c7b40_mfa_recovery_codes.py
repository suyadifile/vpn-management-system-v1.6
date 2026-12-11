"""add one-time MFA recovery codes"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = "a61f9e2c7b40"
down_revision: Union[str, None] = "9d7a6c4e2b10"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

def upgrade() -> None:
    op.create_table(
        "mfa_recovery_codes",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("factor_id", sa.Uuid(as_uuid=True), sa.ForeignKey("mfa_factors.id", ondelete="CASCADE"), nullable=False),
        sa.Column("code_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_mfa_recovery_codes_factor_id", "mfa_recovery_codes", ["factor_id"])
    op.create_table(
        "mfa_login_challenges",
        sa.Column("jti", sa.String(64), primary_key=True),
        sa.Column("user_uuid_id", sa.Uuid(as_uuid=True), sa.ForeignKey("users.uuid_id", ondelete="CASCADE"), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_mfa_login_challenges_user_uuid_id", "mfa_login_challenges", ["user_uuid_id"])

def downgrade() -> None:
    op.drop_index("ix_mfa_login_challenges_user_uuid_id", table_name="mfa_login_challenges")
    op.drop_table("mfa_login_challenges")
    op.drop_index("ix_mfa_recovery_codes_factor_id", table_name="mfa_recovery_codes")
    op.drop_table("mfa_recovery_codes")
