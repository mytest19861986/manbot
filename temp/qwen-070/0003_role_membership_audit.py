"""Verify role membership, ownership and PUBLIC privileges

Revision ID: 0003_role_membership_audit
Revises: 0002_tenants_rls_hardening
Create Date: 2026-12-17
"""
import os
import re
from alembic import op
from sqlalchemy import text

revision = "0003_role_membership_audit"
down_revision = "0002_tenants_rls_hardening"
branch_labels = None
depends_on = None


def upgrade() -> None:
    app_user = os.environ["APP_DB_USER"]
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", app_user):
        raise ValueError("Invalid APP_DB_USER identifier")

    conn = op.get_bind()
    memberships = conn.execute(
        text(
            "SELECT r.rolname FROM pg_auth_members m "
            "JOIN pg_roles r ON r.oid = m.roleid "
            "JOIN pg_roles u ON u.oid = m.member "
            "WHERE u.rolname = :u"
        ),
        {"u": app_user},
    ).fetchall()
    if memberships:
        raise RuntimeError(f"Forbidden role membership for {app_user}: {[m[0] for m in memberships]}")

    owned = conn.execute(
        text(
            "SELECT c.relname FROM pg_class c "
            "JOIN pg_roles r ON r.oid = c.relowner "
            "WHERE c.relname IN ('tenants','workspaces') AND r.rolname = :u"
        ),
        {"u": app_user},
    ).fetchall()
    if owned:
        raise RuntimeError(f"App role must not own tables: {[o[0] for o in owned]}")

    op.execute("REVOKE ALL ON tenants, workspaces FROM PUBLIC;")


def downgrade() -> None:
    pass
