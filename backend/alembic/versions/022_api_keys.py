"""Tenant identity API keys."""
from alembic import op

revision = "022"
down_revision = "021"


def upgrade():
    op.execute("""
        CREATE TABLE tenant_api_keys (
            id uuid PRIMARY KEY,
            organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            digest varchar(64) NOT NULL,
            expires_at bigint NOT NULL,
            revoked boolean NOT NULL DEFAULT false
        )
    """)
    op.execute("CREATE INDEX key_org ON tenant_api_keys (organization_id)")
    op.execute("ALTER TABLE tenant_api_keys ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE tenant_api_keys FORCE ROW LEVEL SECURITY")
    match = "organization_id = NULLIF(current_setting('app.current_organization_id', true), '')::uuid"
    op.execute(f"CREATE POLICY tenant_isolation ON tenant_api_keys USING ({match}) WITH CHECK ({match})")


def downgrade():
    op.drop_table("tenant_api_keys")
