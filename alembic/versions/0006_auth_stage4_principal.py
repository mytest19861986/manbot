"""Stage 4 SECURITY DEFINER principal resolution function.

Revision ID: 0006_auth_stage4_principal
Revises: 0005_auth_stage3_functions
Create Date: 2026-12-18
"""

from alembic import op

revision = "0006_auth_stage4_principal"
down_revision = "0005_auth_stage3_functions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE FUNCTION auth.resolve_principal(p_session_id UUID, p_tenant_id UUID)
        RETURNS TABLE (
            session_id UUID,
            tenant_id UUID,
            membership_id UUID,
            user_id UUID,
            snapshot_version BIGINT,
            live_version BIGINT,
            membership_status TEXT,
            user_status TEXT,
            permissions TEXT[]
        )
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = pg_catalog, pg_temp
        AS $$
            SELECT
                s.id,
                s.tenant_id,
                s.membership_id,
                m.user_id,
                s.snapshot_version,
                m.permission_version,
                m.status,
                u.status,
                COALESCE(
                    ARRAY_AGG(DISTINCT rp.permission) FILTER (WHERE rp.permission IS NOT NULL),
                    ARRAY[]::TEXT[]
                )
            FROM auth.sessions s
            JOIN auth.memberships m
              ON m.tenant_id = s.tenant_id AND m.id = s.membership_id
            JOIN auth.users u
              ON u.id = m.user_id
            LEFT JOIN auth.membership_roles mr
              ON mr.tenant_id = m.tenant_id AND mr.membership_id = m.id AND mr.active = true
            LEFT JOIN auth.role_permissions rp
              ON rp.tenant_id = mr.tenant_id AND rp.role_id = mr.role_id
            WHERE s.id = p_session_id AND s.tenant_id = p_tenant_id
            GROUP BY s.id, s.tenant_id, s.membership_id, m.user_id,
                     s.snapshot_version, m.permission_version, m.status, u.status;
        $$;
        ALTER FUNCTION auth.resolve_principal(UUID, UUID) OWNER TO manbot_auth_owner;
        REVOKE ALL ON FUNCTION auth.resolve_principal(UUID, UUID) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION auth.resolve_principal(UUID, UUID) TO manbot_app;
        """
    )


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS auth.resolve_principal(UUID, UUID);")
