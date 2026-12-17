"""Initial RLS baseline

Revision ID: 0001_rls_baseline
Revises:
Create Date: 2026-12-17
"""
import os
import re
from alembic import op
import sqlalchemy as sa
from sqlalchemy import text
from psycopg import sql

revision = "0001_rls_baseline"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    app_user = os.environ["APP_DB_USER"]
    app_pw = os.environ["APP_DB_PASSWORD"]
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", app_user):
        raise ValueError("Invalid APP_DB_USER identifier")
    if not app_pw:
        raise ValueError("APP_DB_PASSWORD must be non-empty")

    conn = op.get_bind()
    exists = conn.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": app_user}).scalar()
    if not exists:
        raw_conn = conn.connection.dbapi_connection
        stmt = sql.SQL(
            "CREATE ROLE {} LOGIN PASSWORD {} NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS"
        ).format(sql.Identifier(app_user), sql.Literal(app_pw))
        with raw_conn.cursor() as cur:
            cur.execute(stmt)

    op.create_table(
        "tenants",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="ACTIVE"),
    )
    op.create_table(
        "workspaces",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("tenant_id", sa.Uuid(), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(64), nullable=False, server_default="default"),
        sa.UniqueConstraint("tenant_id", name="uq_workspaces_default_tenant"),
    )

    raw_conn = conn.connection.dbapi_connection
    with raw_conn.cursor() as cur:
        cur.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(sql.Identifier(app_user)))
        cur.execute(sql.SQL("GRANT SELECT, INSERT, UPDATE, DELETE ON tenants, workspaces TO {}").format(sql.Identifier(app_user)))

    op.execute("ALTER TABLE workspaces ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE workspaces FORCE ROW LEVEL SECURITY;")
    op.execute(
        """
        CREATE POLICY tenant_isolation_workspaces ON workspaces
        USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
        """
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS tenant_isolation_workspaces ON workspaces;")
    op.drop_table("workspaces")
    op.drop_table("tenants")
