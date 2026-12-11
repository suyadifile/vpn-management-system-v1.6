"""Add WebAuthn credentials and one-time ceremony challenges.

Revision ID: e7a4c9b2d610
Revises: d1e5a9b7c304
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "e7a4c9b2d610"
down_revision = "d1e5a9b7c304"
branch_labels = None
depends_on = None


def _uuid_type():
    return sa.Uuid(as_uuid=True)


def upgrade():
    op.create_table(
        "webauthn_credentials",
        sa.Column("id", _uuid_type(), primary_key=True, nullable=False),
        sa.Column("user_uuid_id", _uuid_type(), sa.ForeignKey("users.uuid_id", ondelete="CASCADE"), nullable=False),
        sa.Column("credential_id", sa.LargeBinary(), nullable=False),
        sa.Column("credential_public_key", sa.LargeBinary(), nullable=False),
        sa.Column("sign_count", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("transports", sa.JSON(), nullable=False),
        sa.Column("device_type", sa.String(length=32), nullable=True),
        sa.Column("backed_up", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column("label", sa.String(length=80), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("credential_id", name="uq_webauthn_credential_id"),
    )
    op.create_index("ix_webauthn_credentials_user_uuid_id", "webauthn_credentials", ["user_uuid_id"])
    op.create_table(
        "webauthn_challenges",
        sa.Column("challenge_id", sa.String(length=64), primary_key=True, nullable=False),
        sa.Column("user_uuid_id", _uuid_type(), sa.ForeignKey("users.uuid_id", ondelete="CASCADE"), nullable=False),
        sa.Column("purpose", sa.String(length=24), nullable=False),
        sa.Column("challenge", sa.LargeBinary(), nullable=False),
        sa.Column("session_jti", sa.String(length=64), nullable=True),
        sa.Column("parent_challenge_jti", sa.String(length=64), nullable=True),
        sa.Column("label", sa.String(length=80), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_webauthn_challenges_user_uuid_id", "webauthn_challenges", ["user_uuid_id"])
    op.create_index("ix_webauthn_challenges_session_jti", "webauthn_challenges", ["session_jti"])
    op.create_index("ix_webauthn_challenges_parent_challenge_jti", "webauthn_challenges", ["parent_challenge_jti"])


def downgrade():
    op.drop_index("ix_webauthn_challenges_parent_challenge_jti", table_name="webauthn_challenges")
    op.drop_index("ix_webauthn_challenges_session_jti", table_name="webauthn_challenges")
    op.drop_index("ix_webauthn_challenges_user_uuid_id", table_name="webauthn_challenges")
    op.drop_table("webauthn_challenges")
    op.drop_index("ix_webauthn_credentials_user_uuid_id", table_name="webauthn_credentials")
    op.drop_table("webauthn_credentials")
