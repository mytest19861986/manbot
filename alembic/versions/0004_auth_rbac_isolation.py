"""Auth schema, RBAC, permission versioning, and PostgreSQL isolation.

Revision ID: 0004_auth_rbac_isolation
Revises: 0003_role_membership_audit
Create Date: 2026-12-18
"""

from alembic import op

revision = "0004_auth_rbac_isolation"
down_revision = "0003_role_membership_audit"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'manbot_auth_owner') THEN
                CREATE ROLE manbot_auth_owner NOLOGIN;
            END IF;
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'manbot_auth_lookup') THEN
                CREATE ROLE manbot_auth_lookup NOLOGIN;
            END IF;
        END
        $$;

        CREATE SCHEMA auth AUTHORIZATION manbot_auth_owner;
        REVOKE ALL ON SCHEMA auth FROM PUBLIC;
        GRANT USAGE ON SCHEMA auth TO manbot_app;

        CREATE TABLE auth.users (
            id UUID PRIMARY KEY,
            email TEXT UNIQUE NOT NULL,
            status TEXT NOT NULL DEFAULT 'ACTIVE'
                CHECK (status IN ('ACTIVE', 'SUSPENDED', 'RETENTION_HOLD')),
            created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        );
        ALTER TABLE auth.users OWNER TO manbot_auth_owner;

        CREATE TABLE auth.memberships (
            id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL REFERENCES public.tenants(id),
            user_id UUID NOT NULL REFERENCES auth.users(id),
            status TEXT NOT NULL DEFAULT 'ACTIVE'
                CHECK (status IN ('ACTIVE', 'SUSPENDED', 'RETENTION_HOLD')),
            permission_version BIGINT NOT NULL DEFAULT 1,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            UNIQUE (tenant_id, id),
            UNIQUE (tenant_id, user_id)
        );
        ALTER TABLE auth.memberships OWNER TO manbot_auth_owner;

        CREATE TABLE auth.roles (
            id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL REFERENCES public.tenants(id),
            name TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            UNIQUE (tenant_id, id),
            UNIQUE (tenant_id, name)
        );
        ALTER TABLE auth.roles OWNER TO manbot_auth_owner;

        CREATE TABLE auth.role_permissions (
            tenant_id UUID NOT NULL,
            role_id UUID NOT NULL,
            permission TEXT NOT NULL,
            PRIMARY KEY (tenant_id, role_id, permission),
            FOREIGN KEY (tenant_id, role_id)
                REFERENCES auth.roles(tenant_id, id) ON DELETE CASCADE
        );
        ALTER TABLE auth.role_permissions OWNER TO manbot_auth_owner;

        CREATE TABLE auth.membership_roles (
            id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL,
            membership_id UUID NOT NULL,
            role_id UUID NOT NULL,
            active BOOLEAN NOT NULL DEFAULT true,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            FOREIGN KEY (tenant_id, membership_id)
                REFERENCES auth.memberships(tenant_id, id) ON DELETE CASCADE,
            FOREIGN KEY (tenant_id, role_id)
                REFERENCES auth.roles(tenant_id, id) ON DELETE CASCADE
        );
        ALTER TABLE auth.membership_roles OWNER TO manbot_auth_owner;

        CREATE UNIQUE INDEX uq_active_membership_role
            ON auth.membership_roles (tenant_id, membership_id, role_id)
            WHERE active = true;

        CREATE TABLE auth.sessions (
            id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL,
            membership_id UUID NOT NULL,
            token_digest BYTEA NOT NULL UNIQUE
                CHECK (octet_length(token_digest) = 32),
            snapshot_version BIGINT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            revoked BOOLEAN NOT NULL DEFAULT false,
            FOREIGN KEY (tenant_id, membership_id)
                REFERENCES auth.memberships(tenant_id, id) ON DELETE CASCADE
        );
        ALTER TABLE auth.sessions OWNER TO manbot_auth_owner;

        CREATE TABLE auth.audit_events (
            id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL REFERENCES public.tenants(id),
            actor_membership_id UUID NULL,
            action TEXT NOT NULL,
            outcome TEXT NOT NULL CHECK (outcome IN ('ALLOWED', 'DENIED')),
            detail TEXT NOT NULL DEFAULT '',
            created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        );
        ALTER TABLE auth.audit_events OWNER TO manbot_auth_owner;

        REVOKE ALL ON ALL TABLES IN SCHEMA auth FROM PUBLIC, manbot_app;

        ALTER TABLE auth.memberships ENABLE ROW LEVEL SECURITY;
        ALTER TABLE auth.memberships FORCE ROW LEVEL SECURITY;
        ALTER TABLE auth.roles ENABLE ROW LEVEL SECURITY;
        ALTER TABLE auth.roles FORCE ROW LEVEL SECURITY;
        ALTER TABLE auth.role_permissions ENABLE ROW LEVEL SECURITY;
        ALTER TABLE auth.role_permissions FORCE ROW LEVEL SECURITY;
        ALTER TABLE auth.membership_roles ENABLE ROW LEVEL SECURITY;
        ALTER TABLE auth.membership_roles FORCE ROW LEVEL SECURITY;
        ALTER TABLE auth.sessions ENABLE ROW LEVEL SECURITY;
        ALTER TABLE auth.sessions FORCE ROW LEVEL SECURITY;
        ALTER TABLE auth.audit_events ENABLE ROW LEVEL SECURITY;
        ALTER TABLE auth.audit_events FORCE ROW LEVEL SECURITY;

        CREATE FUNCTION auth.current_tenant_uuid() RETURNS UUID
        LANGUAGE sql STABLE
        SET search_path = pg_catalog, pg_temp
        AS $$
            SELECT CASE
                WHEN NULLIF(pg_catalog.current_setting('app.current_tenant_id', true), '')
                     ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                THEN pg_catalog.current_setting('app.current_tenant_id', true)::uuid
                ELSE NULL
            END;
        $$;
        ALTER FUNCTION auth.current_tenant_uuid() OWNER TO manbot_auth_owner;

        CREATE POLICY p_tenant_memberships ON auth.memberships
            USING (tenant_id = auth.current_tenant_uuid())
            WITH CHECK (tenant_id = auth.current_tenant_uuid());
        CREATE POLICY p_tenant_roles ON auth.roles
            USING (tenant_id = auth.current_tenant_uuid())
            WITH CHECK (tenant_id = auth.current_tenant_uuid());
        CREATE POLICY p_tenant_role_permissions ON auth.role_permissions
            USING (tenant_id = auth.current_tenant_uuid())
            WITH CHECK (tenant_id = auth.current_tenant_uuid());
        CREATE POLICY p_tenant_membership_roles ON auth.membership_roles
            USING (tenant_id = auth.current_tenant_uuid())
            WITH CHECK (tenant_id = auth.current_tenant_uuid());
        CREATE POLICY p_tenant_sessions ON auth.sessions
            USING (tenant_id = auth.current_tenant_uuid())
            WITH CHECK (tenant_id = auth.current_tenant_uuid());
        CREATE POLICY p_tenant_audit_events ON auth.audit_events
            USING (tenant_id = auth.current_tenant_uuid())
            WITH CHECK (tenant_id = auth.current_tenant_uuid());

        CREATE FUNCTION auth.lookup_session_by_digest(p_digest BYTEA)
        RETURNS TABLE (
            session_id UUID,
            tenant_id UUID,
            membership_id UUID,
            user_id UUID,
            snapshot_version BIGINT,
            live_version BIGINT,
            membership_status TEXT,
            user_status TEXT,
            created_at TIMESTAMPTZ,
            last_seen_at TIMESTAMPTZ,
            revoked BOOLEAN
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
                s.created_at,
                s.last_seen_at,
                s.revoked
            FROM auth.sessions s
            JOIN auth.memberships m
              ON m.tenant_id = s.tenant_id AND m.id = s.membership_id
            JOIN auth.users u
              ON u.id = m.user_id
            WHERE s.token_digest = p_digest;
        $$;
        ALTER FUNCTION auth.lookup_session_by_digest(BYTEA) OWNER TO manbot_auth_owner;
        REVOKE ALL ON FUNCTION auth.lookup_session_by_digest(BYTEA) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION auth.lookup_session_by_digest(BYTEA) TO manbot_app;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP SCHEMA IF EXISTS auth CASCADE;
        DROP ROLE IF EXISTS manbot_auth_lookup;
        DROP ROLE IF EXISTS manbot_auth_owner;
        """
    )
