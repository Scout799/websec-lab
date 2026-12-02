"""Link local test transactions and grants to their audit run."""

import sqlalchemy as sa
from alembic import op

revision = "0003_audit_run_ids"
down_revision = "0002_confirm_tokens"
branch_labels = None
depends_on = None


def upgrade() -> None:
    for table in ("transfers", "authorization_grants"):
        op.add_column(table, sa.Column("audit_run_id", sa.String(32), nullable=True))
        op.create_index(f"ix_{table}_audit_run_id", table, ["audit_run_id"])


def downgrade() -> None:
    for table in ("authorization_grants", "transfers"):
        op.drop_index(f"ix_{table}_audit_run_id", table_name=table)
        with op.batch_alter_table(table) as batch:
            batch.drop_column("audit_run_id")
