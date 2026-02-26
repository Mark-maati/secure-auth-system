"""add pending_totp_secret column and widen totp_secret for encryption

Revision ID: 003
Revises: 002
Create Date: 2026-02-26 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "003"
down_revision: Union[str, None] = "002"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Widen totp_secret to hold Fernet-encrypted ciphertext
    op.alter_column(
        "users", "totp_secret",
        existing_type=sa.String(255),
        type_=sa.String(500),
        existing_nullable=True,
    )
    # Add pending_totp_secret for server-side 2FA setup flow
    op.add_column("users", sa.Column("pending_totp_secret", sa.String(500), nullable=True))


def downgrade() -> None:
    op.drop_column("users", "pending_totp_secret")
    op.alter_column(
        "users", "totp_secret",
        existing_type=sa.String(500),
        type_=sa.String(255),
        existing_nullable=True,
    )
