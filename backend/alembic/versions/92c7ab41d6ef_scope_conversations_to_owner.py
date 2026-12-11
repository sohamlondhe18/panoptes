"""scope conversations to their authenticated owner

Revision ID: 92c7ab41d6ef
Revises: c187943b73a2
Create Date: 2026-12-05
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "92c7ab41d6ef"
down_revision: Union[str, None] = "c187943b73a2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("conversations") as batch_op:
        batch_op.add_column(sa.Column("owner_id", sa.String(length=36), nullable=True))
        batch_op.create_foreign_key(
            "fk_conversations_owner_id_users",
            "users",
            ["owner_id"],
            ["id"],
            ondelete="SET NULL",
        )
        batch_op.drop_index("ix_conversations_external_session_id")
        batch_op.create_index("ix_conversations_external_session_id", ["external_session_id"], unique=False)
        batch_op.create_index("ix_conversations_owner_id", ["owner_id"], unique=False)
        batch_op.create_unique_constraint(
            "uq_conversations_owner_external_session", ["owner_id", "external_session_id"]
        )

    # Recover ownership when a conversation has a recorded authenticated scan.
    op.execute(
        "UPDATE conversations SET owner_id = ("
        "SELECT user_id FROM scans WHERE scans.conversation_id = conversations.id "
        "AND scans.user_id IS NOT NULL ORDER BY scans.created_at LIMIT 1) "
        "WHERE EXISTS (SELECT 1 FROM scans WHERE scans.conversation_id = conversations.id "
        "AND scans.user_id IS NOT NULL)"
    )


def downgrade() -> None:
    with op.batch_alter_table("conversations") as batch_op:
        batch_op.drop_constraint("uq_conversations_owner_external_session", type_="unique")
        batch_op.drop_index("ix_conversations_owner_id")
        batch_op.drop_index("ix_conversations_external_session_id")
        batch_op.create_index("ix_conversations_external_session_id", ["external_session_id"], unique=True)
        batch_op.drop_constraint("fk_conversations_owner_id_users", type_="foreignkey")
        batch_op.drop_column("owner_id")
