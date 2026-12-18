"""Stage 3 SECURITY DEFINER auth/RBAC/audit functions.

Revision ID: 0005_auth_stage3_functions
Revises: 0004_auth_rbac_isolation
Create Date: 2026-12-18
"""

from alembic import op

revision = "0005_auth_stage3_functions"
down_revision = "0004_auth_rbac_isolation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        ALTER ROLE manbot_auth_owner BYPASSRLS;
        CREATE FUNCTION auth.create_session(
            p_session_id UUID,
            p_tenant_id UUID,
            p_membership_id UUID,
            p_token_digest BYTEA,
            p_snapshot_version BIGINT
        ) RETURNS VOID
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = pg_catalog, pg_temp
        AS $$
            INSERT INTO auth.sessions (id, tenant_id, membership_id, token_digest, snapshot_version)
            VALUES (p_session_id, p_tenant_id, p_membership_id, p_token_digest, p_snapshot_version);
        $$;
        ALTER FUNCTION auth.create_session(UUID, UUID, UUID, BYTEA, BIGINT) OWNER TO manbot_auth_owner;
        REVOKE ALL ON FUNCTION auth.create_session(UUID, UUID, UUID, BYTEA, BIGINT) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION auth.create_session(UUID, UUID, UUID, BYTEA, BIGINT) TO manbot_app;

        CREATE FUNCTION auth.touch_session(p_session_id UUID, p_tenant_id UUID)
        RETURNS VOID
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = pg_catalog, pg_temp
        AS $$
            UPDATE auth.sessions
            SET last_seen_at = now()
            WHERE id = p_session_id AND tenant_id = p_tenant_id AND revoked = false;
        $$;
        ALTER FUNCTION auth.touch_session(UUID, UUID) OWNER TO manbot_auth_owner;
        REVOKE ALL ON FUNCTION auth.touch_session(UUID, UUID) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION auth.touch_session(UUID, UUID) TO manbot_app;

        CREATE FUNCTION auth.revoke_session(p_session_id UUID, p_tenant_id UUID)
        RETURNS BOOLEAN
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, pg_temp
        AS $$
        BEGIN
            UPDATE auth.sessions
            SET revoked = true
            WHERE id = p_session_id AND tenant_id = p_tenant_id AND revoked = false;
            RETURN FOUND;
        END;
        $$;
        ALTER FUNCTION auth.revoke_session(UUID, UUID) OWNER TO manbot_auth_owner;
        REVOKE ALL ON FUNCTION auth.revoke_session(UUID, UUID) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION auth.revoke_session(UUID, UUID) TO manbot_app;

        CREATE FUNCTION auth.assign_membership_role(
            p_id UUID,
            p_tenant_id UUID,
            p_membership_id UUID,
            p_role_id UUID
        ) RETURNS BIGINT
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, pg_temp
        AS $$
        DECLARE
            v_ver BIGINT;
            v_inserted INT;
        BEGIN
            SELECT permission_version INTO v_ver
            FROM auth.memberships
            WHERE tenant_id = p_tenant_id AND id = p_membership_id
            FOR UPDATE;

            INSERT INTO auth.membership_roles (id, tenant_id, membership_id, role_id, active)
            VALUES (p_id, p_tenant_id, p_membership_id, p_role_id, true)
            ON CONFLICT (tenant_id, membership_id, role_id) WHERE active = true DO NOTHING;

            GET DIAGNOSTICS v_inserted = ROW_COUNT;
            IF v_inserted > 0 THEN
                UPDATE auth.memberships
                SET permission_version = permission_version + 1
                WHERE tenant_id = p_tenant_id AND id = p_membership_id
                RETURNING permission_version INTO v_ver;
            END IF;
            RETURN v_ver;
        END;
        $$;
        ALTER FUNCTION auth.assign_membership_role(UUID, UUID, UUID, UUID) OWNER TO manbot_auth_owner;
        REVOKE ALL ON FUNCTION auth.assign_membership_role(UUID, UUID, UUID, UUID) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION auth.assign_membership_role(UUID, UUID, UUID, UUID) TO manbot_app;

        CREATE FUNCTION auth.revoke_membership_role(
            p_tenant_id UUID,
            p_membership_id UUID,
            p_role_id UUID
        ) RETURNS BOOLEAN
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, pg_temp
        AS $$
        DECLARE
            v_updated INT;
        BEGIN
            PERFORM 1 FROM auth.memberships
            WHERE tenant_id = p_tenant_id AND id = p_membership_id
            FOR UPDATE;

            UPDATE auth.membership_roles
            SET active = false
            WHERE tenant_id = p_tenant_id
              AND membership_id = p_membership_id
              AND role_id = p_role_id
              AND active = true;

            GET DIAGNOSTICS v_updated = ROW_COUNT;
            IF v_updated > 0 THEN
                UPDATE auth.memberships
                SET permission_version = permission_version + 1
                WHERE tenant_id = p_tenant_id AND id = p_membership_id;
                RETURN true;
            END IF;
            RETURN false;
        END;
        $$;
        ALTER FUNCTION auth.revoke_membership_role(UUID, UUID, UUID) OWNER TO manbot_auth_owner;
        REVOKE ALL ON FUNCTION auth.revoke_membership_role(UUID, UUID, UUID) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION auth.revoke_membership_role(UUID, UUID, UUID) TO manbot_app;

        CREATE FUNCTION auth.record_audit_event(
            p_id UUID,
            p_tenant_id UUID,
            p_actor_membership_id UUID,
            p_action TEXT,
            p_outcome TEXT,
            p_detail TEXT
        ) RETURNS VOID
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = pg_catalog, pg_temp
        AS $$
            INSERT INTO auth.audit_events (id, tenant_id, actor_membership_id, action, outcome, detail)
            VALUES (p_id, p_tenant_id, p_actor_membership_id, p_action, p_outcome, p_detail);
        $$;
        ALTER FUNCTION auth.record_audit_event(UUID, UUID, UUID, TEXT, TEXT, TEXT) OWNER TO manbot_auth_owner;
        REVOKE ALL ON FUNCTION auth.record_audit_event(UUID, UUID, UUID, TEXT, TEXT, TEXT) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION auth.record_audit_event(UUID, UUID, UUID, TEXT, TEXT, TEXT) TO manbot_app;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP FUNCTION IF EXISTS auth.record_audit_event(UUID, UUID, UUID, TEXT, TEXT, TEXT);
        DROP FUNCTION IF EXISTS auth.revoke_membership_role(UUID, UUID, UUID);
        DROP FUNCTION IF EXISTS auth.assign_membership_role(UUID, UUID, UUID, UUID);
        DROP FUNCTION IF EXISTS auth.revoke_session(UUID, UUID);
        DROP FUNCTION IF EXISTS auth.touch_session(UUID, UUID);
        DROP FUNCTION IF EXISTS auth.create_session(UUID, UUID, UUID, BYTEA, BIGINT);
        """
    )
