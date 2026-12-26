"""Tenant-isolated cold event rows."""
from alembic import op

revision = "024"
down_revision = "023"


def upgrade():
    op.execute("""
        CREATE TABLE event_archive (
            LIKE security_events,
            PRIMARY KEY (organization_id,id),
            FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE,
            FOREIGN KEY (data_source_id) REFERENCES data_sources(id) ON DELETE SET NULL,
            FOREIGN KEY (ingestion_job_id) REFERENCES ingestion_jobs(id) ON DELETE SET NULL
        ) PARTITION BY HASH (organization_id)
    """)
    for shard in range(8):
        table = f"event_archive_p{shard}"
        op.execute(f"CREATE TABLE {table} PARTITION OF event_archive "
                   f"FOR VALUES WITH (MODULUS 8, REMAINDER {shard})")
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute("CREATE INDEX archive_age ON event_archive (organization_id,ingested_at,id)")
    op.execute("ALTER TABLE event_archive ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE event_archive FORCE ROW LEVEL SECURITY")
    match = "organization_id = NULLIF(current_setting('app.current_organization_id', true), '')::uuid"
    op.execute(f"CREATE POLICY tenant_isolation ON event_archive USING ({match}) WITH CHECK ({match})")


def downgrade():
    # Do not silently drop cold events during a rollback. The migration owner
    # must inspect all tenants, not only the current RLS context. The lock and
    # policy change are transactional: on refusal FORCE RLS stays unchanged.
    op.execute("LOCK TABLE event_archive IN ACCESS EXCLUSIVE MODE")
    op.execute("ALTER TABLE event_archive NO FORCE ROW LEVEL SECURITY")
    op.execute("SET LOCAL row_security = off")
    op.execute("""
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM event_archive LIMIT 1) THEN
                RAISE EXCEPTION 'Archive is not empty; restore or export it before downgrade';
            END IF;
        END $$
    """)
    op.drop_table("event_archive")
    op.execute("SET LOCAL row_security = on")
