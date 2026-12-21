"""Bounded upload and event scans."""
from alembic import op

revision = "025"
down_revision = "024"


def upgrade():
    op.execute("CREATE INDEX event_seek ON security_events (organization_id,event_time,id)")
    op.execute("CREATE INDEX upload_state ON ingestion_jobs "
               "(organization_id,status,completed_at,id) WHERE stored_path IS NOT NULL")


def downgrade():
    op.drop_index("upload_state")
    op.drop_index("event_seek")
