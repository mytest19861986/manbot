"""Phase 2 M2 domain schema (bots, channels, assignments, idempotency, outbox) with FORCE RLS.

Revision ID: 0007_phase2_domain_schema
Revises: 0006_auth_stage4_principal
Create Date: 2026-12-18
"""

from alembic import op

revision = "0007_phase2_domain_schema"
down_revision = "0006_auth_stage4_principal"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE public.bots (
            id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL REFERENCES public.tenants(id),
            name TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'PAUSED', 'ARCHIVED')),
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            UNIQUE (tenant_id, id)
        );

        CREATE TABLE public.channels (
            id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL REFERENCES public.tenants(id),
            kind TEXT NOT NULL,
            name TEXT NOT NULL,
            kms_key_version INT NOT NULL DEFAULT 1,
            encrypted_secret BYTEA NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            UNIQUE (tenant_id, id)
        );

        CREATE TABLE public.bot_channel_assignments (
            id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL REFERENCES public.tenants(id),
            bot_id UUID NOT NULL,
            channel_id UUID NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            FOREIGN KEY (tenant_id, bot_id) REFERENCES public.bots(tenant_id, id) ON DELETE CASCADE,
            FOREIGN KEY (tenant_id, channel_id) REFERENCES public.channels(tenant_id, id) ON DELETE CASCADE,
            UNIQUE (tenant_id, bot_id, channel_id)
        );

        CREATE TABLE public.idempotency_keys (
            id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL REFERENCES public.tenants(id),
            idempotency_key TEXT NOT NULL,
            response_status INT NOT NULL,
            response_body TEXT NOT NULL DEFAULT '',
            expires_at TIMESTAMPTZ NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            UNIQUE (tenant_id, idempotency_key)
        );

        CREATE TABLE public.outbox_events (
            id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL REFERENCES public.tenants(id),
            event_type TEXT NOT NULL,
            payload TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'DELIVERED', 'DEAD_LETTER')),
            attempts INT NOT NULL DEFAULT 0,
            next_retry_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        );

        GRANT SELECT, INSERT, UPDATE, DELETE ON
            public.bots,
            public.channels,
            public.bot_channel_assignments,
            public.idempotency_keys,
            public.outbox_events
        TO manbot_app;

        ALTER TABLE public.bots ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.bots FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.channels ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.channels FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.bot_channel_assignments ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.bot_channel_assignments FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.idempotency_keys ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.idempotency_keys FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.outbox_events ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.outbox_events FORCE ROW LEVEL SECURITY;

        CREATE POLICY p_tenant_bots ON public.bots
            USING (tenant_id = auth.current_tenant_uuid())
            WITH CHECK (tenant_id = auth.current_tenant_uuid());
        CREATE POLICY p_tenant_channels ON public.channels
            USING (tenant_id = auth.current_tenant_uuid())
            WITH CHECK (tenant_id = auth.current_tenant_uuid());
        CREATE POLICY p_tenant_assignments ON public.bot_channel_assignments
            USING (tenant_id = auth.current_tenant_uuid())
            WITH CHECK (tenant_id = auth.current_tenant_uuid());
        CREATE POLICY p_tenant_idempotency ON public.idempotency_keys
            USING (tenant_id = auth.current_tenant_uuid())
            WITH CHECK (tenant_id = auth.current_tenant_uuid());
        CREATE POLICY p_tenant_outbox ON public.outbox_events
            USING (tenant_id = auth.current_tenant_uuid())
            WITH CHECK (tenant_id = auth.current_tenant_uuid());
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP TABLE IF EXISTS public.outbox_events;
        DROP TABLE IF EXISTS public.idempotency_keys;
        DROP TABLE IF EXISTS public.bot_channel_assignments;
        DROP TABLE IF EXISTS public.channels;
        DROP TABLE IF EXISTS public.bots;
        """
    )
