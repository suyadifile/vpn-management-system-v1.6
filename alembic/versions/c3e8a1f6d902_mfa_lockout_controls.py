"""add persistent MFA lockout counters"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = "c3e8a1f6d902"
down_revision: Union[str, None] = "a61f9e2c7b40"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

def upgrade() -> None:
    op.add_column("mfa_factors", sa.Column("failed_attempts", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("mfa_factors", sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True))
    op.add_column("mfa_login_challenges", sa.Column("failed_attempts", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("mfa_login_challenges", sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True))

def downgrade() -> None:
    op.drop_column("mfa_login_challenges", "locked_until")
    op.drop_column("mfa_login_challenges", "failed_attempts")
    op.drop_column("mfa_factors", "locked_until")
    op.drop_column("mfa_factors", "failed_attempts")
