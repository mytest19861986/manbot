from datetime import datetime, timezone
import os
import threading
import uuid
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, text

from manbot.api.app import create_app
from manbot.auth.pg_store import (
    AuditFailureError,
    PostgresRBACStore,
    PostgresSessionStore,
    record_audit_fail_closed,
)
from manbot.auth.rbac import Principal
from manbot.auth.service import AuthService, SessionRecord
from manbot.auth.tokens import generate_opaque_token
from manbot.db.session import create_app_engine


@pytest.fixture(scope="module")
def stage3_engines():
    admin_eng = create_engine(os.environ["DATABASE_URL_ADMIN"])
    app_eng = create_app_engine(os.environ["DATABASE_URL_APP"])
    yield admin_eng, app_eng
    app_eng.dispose()
    admin_eng.dispose()


def _seed_tenant_user_membership_role(admin_eng):
    t_id = uuid.uuid4()
    u_id = uuid.uuid4()
    m_id = uuid.uuid4()
    r_id = uuid.uuid4()
    with admin_eng.begin() as conn:
        conn.execute(
            text("INSERT INTO public.tenants (id, name) VALUES (:id, :name)"),
            {"id": str(t_id), "name": f"t-{t_id.hex[:8]}"},
        )
        conn.execute(
            text("INSERT INTO auth.users (id, email) VALUES (:id, :email)"),
            {"id": str(u_id), "email": f"{u_id.hex[:8]}@example.com"},
        )
        conn.execute(
            text(
                "INSERT INTO auth.memberships (id, tenant_id, user_id) VALUES (:id, :tid, :uid)"
            ),
            {"id": str(m_id), "tid": str(t_id), "uid": str(u_id)},
        )
        conn.execute(
            text("INSERT INTO auth.roles (id, tenant_id, name) VALUES (:id, :tid, :name)"),
            {"id": str(r_id), "tid": str(t_id), "name": f"role-{r_id.hex[:8]}"},
        )
    return t_id, u_id, m_id, r_id


def test_pg_session_lifecycle_and_idempotent_revocation(stage3_engines, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("AUTH_IDLE_TIMEOUT_SECONDS", "300")
    monkeypatch.setenv("AUTH_ABSOLUTE_TTL_SECONDS", "3600")
    admin_eng, app_eng = stage3_engines
    t_id, u_id, m_id, _ = _seed_tenant_user_membership_role(admin_eng)

    pg_store = PostgresSessionStore(app_eng)
    token, digest = generate_opaque_token()
    now = datetime.now(timezone.utc)
    rec = SessionRecord(
        session_id=uuid.uuid4(),
        user_id=u_id,
        tenant_id=t_id,
        token_digest=digest,
        created_at=now,
        last_seen_at=now,
    )
    pg_store.save(rec, membership_id=m_id, snapshot_version=1)

    svc = AuthService(pg_store)
    authed = svc.authenticate_bearer(token)
    assert authed.session_id == rec.session_id

    # Idempotent revocation: first True, second False, next auth 401
    assert pg_store.revoke(rec.session_id, t_id) is True
    assert pg_store.revoke(rec.session_id, t_id) is False

    app = create_app(svc)
    client = TestClient(app)
    assert client.get("/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_two_connection_concurrency_rbac_and_permission_version(stage3_engines):
    admin_eng, app_eng = stage3_engines
    t_id, _, m_id, r1_id = _seed_tenant_user_membership_role(admin_eng)
    r2_id = uuid.uuid4()
    with admin_eng.begin() as conn:
        conn.execute(
            text("INSERT INTO auth.roles (id, tenant_id, name) VALUES (:id, :tid, :name)"),
            {"id": str(r2_id), "tid": str(t_id), "name": f"role-{r2_id.hex[:8]}"},
        )

    rbac_store = PostgresRBACStore(app_eng)
    errors = []

    def worker(role_id):
        try:
            rbac_store.assign_role(t_id, m_id, role_id)
        except Exception as exc:
            errors.append(exc)

    th1 = threading.Thread(target=worker, args=(r1_id,))
    th2 = threading.Thread(target=worker, args=(r2_id,))
    th1.start()
    th2.start()
    th1.join()
    th2.join()
    assert not errors

    with admin_eng.connect() as conn:
        ver = conn.execute(
            text("SELECT permission_version FROM auth.memberships WHERE id = :mid"),
            {"mid": str(m_id)},
        ).scalar_one()
    assert ver == 3  # initial 1 + 2 atomic increments

    assert rbac_store.revoke_role(t_id, m_id, r1_id) is True
    assert rbac_store.revoke_role(t_id, m_id, r1_id) is False


def test_fail_closed_audit_raises_on_failure(stage3_engines):
    _, app_eng = stage3_engines
    with pytest.raises(AuditFailureError):
        # Non-existent tenant_id violates FK -> audit fails -> fail-closed
        record_audit_fail_closed(
            app_eng,
            tenant_id=uuid.uuid4(),
            actor_membership_id=None,
            action="role:assign",
            outcome="DENIED",
            detail="test",
        )


def test_http_idempotent_revocation_and_cross_tenant_404(stage3_engines, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("AUTH_IDLE_TIMEOUT_SECONDS", "300")
    monkeypatch.setenv("AUTH_ABSOLUTE_TTL_SECONDS", "3600")
    admin_eng, app_eng = stage3_engines
    t_id, u_id, m_id, r_id = _seed_tenant_user_membership_role(admin_eng)

    pg_store = PostgresSessionStore(app_eng)
    pg_rbac = PostgresRBACStore(app_eng)
    svc = AuthService(pg_store)
    token, digest = generate_opaque_token()
    now = datetime.now(timezone.utc)
    rec = SessionRecord(
        session_id=uuid.uuid4(),
        user_id=u_id,
        tenant_id=t_id,
        token_digest=digest,
        created_at=now,
        last_seen_at=now,
    )
    pg_store.save(rec, membership_id=m_id, snapshot_version=1)

    app = create_app(svc)
    app.state.pg_session_store = pg_store
    app.state.pg_rbac_store = pg_rbac
    app.state.principal_resolver = lambda s: Principal(
        session_id=s.session_id,
        tenant_id=s.tenant_id,
        membership_id=m_id,
        user_id=u_id,
        snapshot_version=1,
        live_version=1,
        membership_status="ACTIVE",
        user_status="ACTIVE",
        permissions=frozenset({"sessions:revoke", "roles:revoke"}),
    )
    client = TestClient(app)

    # Cross-tenant -> 404
    assert (
        client.post(
            f"/tenants/{uuid.uuid4()}/memberships/{m_id}/roles/{r_id}/revoke",
            headers={"Authorization": f"Bearer {token}"},
        ).status_code
        == 404
    )

    # Idempotent role revocation -> 200 twice
    url = f"/tenants/{t_id}/memberships/{m_id}/roles/{r_id}/revoke"
    assert client.post(url, headers={"Authorization": f"Bearer {token}"}).status_code == 200
    assert client.post(url, headers={"Authorization": f"Bearer {token}"}).status_code == 200
