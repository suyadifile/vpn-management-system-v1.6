"""add refresh token rotation and reuse detection"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = '9d7a6c4e2b10'
down_revision: Union[str, None] = '4b2c7d9e1a60'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

def upgrade() -> None:
    op.add_column('auth_sessions', sa.Column('current_refresh_hash', sa.String(64), nullable=True))
    op.add_column('auth_sessions', sa.Column('refresh_expires_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('auth_sessions', sa.Column('revoked_reason', sa.String(40), nullable=True))
    op.create_index('ix_auth_sessions_current_refresh_hash', 'auth_sessions', ['current_refresh_hash'], unique=True)
    op.create_table('consumed_refresh_tokens',
        sa.Column('token_hash', sa.String(64), primary_key=True),
        sa.Column('session_uuid_id', sa.Uuid(as_uuid=True), sa.ForeignKey('auth_sessions.uuid_id', ondelete='CASCADE'), nullable=False),
        sa.Column('consumed_at', sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index('ix_consumed_refresh_tokens_session_uuid_id', 'consumed_refresh_tokens', ['session_uuid_id'])

def downgrade() -> None:
    op.drop_index('ix_consumed_refresh_tokens_session_uuid_id', table_name='consumed_refresh_tokens')
    op.drop_table('consumed_refresh_tokens')
    op.drop_index('ix_auth_sessions_current_refresh_hash', table_name='auth_sessions')
    op.drop_column('auth_sessions', 'revoked_reason')
    op.drop_column('auth_sessions', 'refresh_expires_at')
    op.drop_column('auth_sessions', 'current_refresh_hash')
