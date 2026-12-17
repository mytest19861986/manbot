"""Harden tenants RLS and app role privileges

Revision ID: 0002_tenants_rls_hardening
Revises: 0001_rls_baseline
Create Date: 2026-12-17
"""
import os
import re
from alembic import op
from sqlalchemy import text

revision = "0002_tenants_rls_hardening"
down_revision = "0001_rls_baseline"
branch_labels = None
depends_on = None


def upgrade() -> None:
    app_user = os.environ["APP_DB_USER"]
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", app_user):
        raise ValueError("Invalid APP_DB_USER identifier")

    conn = op.get_bind()
    role_row = conn.execute(
        text(
            "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb "
            "FROM pg_roles WHERE rolname = :r"
        ),
        {"r": app_user},
    ).fetchone()
    if role_row is None:
        raise RuntimeError(f"Expected role {app_user} does not exist")
    if any(role_row):
        raise RuntimeError(f"Role {app_user} has forbidden elevated privileges: {role_row}")

    op.execute(f'REVOKE INSERT, UPDATE, DELETE ON tenants FROM "{app_user}";')
    op.execute("ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE tenants FORCE ROW LEVEL SECURITY;")
    op.execute(
        """
        CREATE POLICY tenant_isolation_tenants ON tenants
        FOR SELECT
        USING (id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
        """
    )


def downgrade() -> None:
    app_user = os.environ["APP_DB_USER"]
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", app_user):
        raise ValueError("Invalid APP_DB_USER identifier")
    op.execute("DROP POLICY IF EXISTS tenant_isolation_tenants ON tenants;")
    op.execute("ALTER TABLE tenants NO FORCE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE tenants DISABLE ROW LEVEL SECURITY;")
    op.execute(f'GRANT SELECT, INSERT, UPDATE, DELETE ON tenants TO "{app_user}";')
