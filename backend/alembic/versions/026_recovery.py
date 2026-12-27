"""Organization sharing and audited two-person recovery requests."""
from alembic import op

revision = "026"
down_revision = "025"


def upgrade():
    op.execute("ALTER TABLE saved_event_searches ADD COLUMN shared boolean NOT NULL DEFAULT false")
    op.execute("""
        CREATE TABLE recovery_jobs (
          organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
          id uuid NOT NULL, requester uuid NOT NULL, approver uuid,
          operation text NOT NULL CHECK (operation IN ('backup','restore')),
          backup_id uuid, requested_at timestamptz NOT NULL DEFAULT now(), approved_at timestamptz,
          PRIMARY KEY (organization_id,id),
          CHECK ((operation='restore') = (backup_id IS NOT NULL)),
          CHECK (requester <> approver),
          CHECK ((approver IS NULL) = (approved_at IS NULL))
        )
    """)
    op.execute("ALTER TABLE recovery_jobs ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE recovery_jobs FORCE ROW LEVEL SECURITY")
    match = "organization_id = NULLIF(current_setting('app.current_organization_id', true), '')::uuid"
    op.execute(f"CREATE POLICY tenant_isolation ON recovery_jobs USING ({match}) WITH CHECK ({match})")


def downgrade():
    # Fail closed even for roles normally subject to RLS.
    op.execute("LOCK TABLE recovery_jobs, saved_event_searches IN ACCESS EXCLUSIVE MODE")
    op.execute("ALTER TABLE recovery_jobs DISABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE saved_event_searches DISABLE ROW LEVEL SECURITY")
    op.execute("""
      DO $$ BEGIN
        IF EXISTS (SELECT FROM recovery_jobs) OR EXISTS (SELECT FROM saved_event_searches WHERE shared)
        THEN RAISE EXCEPTION 'Preserve recovery requests and sharing metadata before downgrade';
        END IF;
      END $$;
    """)
    op.execute("ALTER TABLE saved_event_searches ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE saved_event_searches DROP COLUMN shared")
    op.drop_table("recovery_jobs")
