"""persist login throttling buckets"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = "d1e5a9b7c304"
down_revision: Union[str, None] = "c3e8a1f6d902"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

def upgrade() -> None:
    op.create_table(
        "login_throttle_buckets",
        sa.Column("bucket_key", sa.String(length=64), primary_key=True),
        sa.Column("failed_attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("window_started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("blocked_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )

def downgrade() -> None:
    op.drop_table("login_throttle_buckets")
