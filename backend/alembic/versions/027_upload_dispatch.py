"""Durable dispatch marker for newly accepted uploads."""

import sqlalchemy as sa
from alembic import op

revision = "027"
down_revision = "026"


def upgrade():
    op.add_column(
        "ingestion_jobs",
        sa.Column("dispatch_attempts", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "ingestion_jobs", sa.Column("dispatch_due_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.create_index(
        "upload_dispatch_due",
        "ingestion_jobs",
        ["organization_id", "dispatch_due_at", "id"],
        postgresql_where=sa.text(
            "status = 'queued' AND stored_path IS NOT NULL AND dispatch_due_at IS NOT NULL"
        ),
    )


def downgrade():
    # The migration role is subject to FORCE RLS. Never discard a pending receipt.
    op.execute("""
        DO $$
        DECLARE o record;
        BEGIN
            FOR o IN SELECT id FROM organizations LOOP
                PERFORM set_config('app.current_organization_id', o.id::text, true);
                IF EXISTS (
                    SELECT 1 FROM ingestion_jobs
                    WHERE status = 'queued' AND dispatch_due_at IS NOT NULL
                ) THEN
                    RAISE EXCEPTION 'Drain pending upload dispatch before downgrade';
                END IF;
            END LOOP;
            PERFORM set_config('app.current_organization_id', '', true);
        END $$;
    """)
    op.drop_index("upload_dispatch_due", table_name="ingestion_jobs")
    op.drop_column("ingestion_jobs", "dispatch_due_at")
    op.drop_column("ingestion_jobs", "dispatch_attempts")
