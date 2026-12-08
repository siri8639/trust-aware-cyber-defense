"""Collection provenance: network_events.record_offset (position of the record in its
uploaded file) and network_events.event_metadata (normalized network fields kept
after raw_data is cleared by retention). Phase 3.2.

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-06 12:42:37.513866

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = '0003'
down_revision: Union[str, Sequence[str], None] = '0002'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column('network_events', sa.Column('record_offset', sa.BigInteger(), nullable=True))
    op.add_column('network_events', sa.Column('event_metadata', postgresql.JSONB(astext_type=sa.Text()), server_default='{}', nullable=False))


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column('network_events', 'event_metadata')
    op.drop_column('network_events', 'record_offset')
