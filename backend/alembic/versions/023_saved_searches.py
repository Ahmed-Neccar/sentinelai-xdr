"""Private, tenant-scoped event search definitions."""
from alembic import op

revision = "023"
down_revision = "022"


def upgrade():
    op.execute("""
        CREATE TABLE saved_event_searches (
            id uuid PRIMARY KEY,
            organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            owner_id uuid NOT NULL,
            name varchar(100) NOT NULL,
            criteria text NOT NULL,
            FOREIGN KEY (organization_id, owner_id)
                REFERENCES users(organization_id, id) ON DELETE CASCADE
        )
    """)
    op.execute("CREATE INDEX search_owner ON saved_event_searches (organization_id, owner_id)")
    op.execute("ALTER TABLE saved_event_searches ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE saved_event_searches FORCE ROW LEVEL SECURITY")
    match = "organization_id = NULLIF(current_setting('app.current_organization_id', true), '')::uuid"
    op.execute(f"CREATE POLICY tenant_isolation ON saved_event_searches USING ({match}) WITH CHECK ({match})")


def downgrade():
    op.drop_table("saved_event_searches")
