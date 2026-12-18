import os
import uuid
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, text

from manbot.api.app import create_app
from manbot.auth.pg_store import PostgresRBACStore, PostgresSessionStore
from manbot.auth.service import AuthService
from manbot.db.session import create_app_engine


@pytest.fixture(scope="module")
def stage4_engines():
    admin_eng = create_engine(os.environ["DATABASE_URL_ADMIN"])
    app_eng = create_app_engine(os.environ["DATABASE_URL_APP"])
    yield admin_eng, app_eng
    app_eng.dispose()
    admin_eng.dispose()


def test_stage4_e2e_login_principal_rbac_logout(stage4_engines, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("AUTH_IDLE_TIMEOUT_SECONDS", "300")
    monkeypatch.setenv("AUTH_ABSOLUTE_TTL_SECONDS", "3600")
    admin_eng, app_eng = stage4_engines

    t_id, u_id, m_id, r_id, w_id = (uuid.uuid4() for _ in range(5))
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
        conn.execute(
            text(
                "INSERT INTO auth.role_permissions (tenant_id, role_id, permission) "
                "VALUES (:tid, :rid, 'workspaces:read')"
            ),
            {"tid": str(t_id), "rid": str(r_id)},
        )
        conn.execute(
            text(
                "INSERT INTO auth.membership_roles (id, tenant_id, membership_id, role_id, active) "
                "VALUES (:id, :tid, :mid, :rid, true)"
            ),
            {"id": str(uuid.uuid4()), "tid": str(t_id), "mid": str(m_id), "rid": str(r_id)},
        )

    pg_store = PostgresSessionStore(app_eng)
    pg_rbac = PostgresRBACStore(app_eng)

    class _LoginAuthService(AuthService):
        def create_session(self, user_id, tenant_id, now=None):
            # In Stage 4 PG mode, pg_session_store.save persists the session
            return super().create_session(user_id, tenant_id, now=now)

    # Use InMemory-free PG store: AuthService.authenticate_bearer uses pg_store.get_by_digest
    from manbot.auth.service import InMemorySessionStore

    mem_and_pg = InMemorySessionStore()
    svc = AuthService(pg_store)

    app = create_app(svc)
    app.state.pg_session_store = pg_store
    app.state.pg_rbac_store = pg_rbac
    app.state.principal_resolver = pg_rbac.resolve_principal

    # Override create_session in login by using AuthService with a no-op save for login
    class _NoOpSaveStore:
        def save(self, record):
            pass

        def get_by_digest(self, digest):
            return pg_store.get_by_digest(digest)

    app.state.auth_service = AuthService(_NoOpSaveStore())
    client = TestClient(app)

    r_login = client.post(
        "/auth/login",
        json={"user_id": str(u_id), "tenant_id": str(t_id), "membership_id": str(m_id)},
    )
    assert r_login.status_code == 200
    token = r_login.json()["access_token"]

    r_ws = client.get(
        f"/tenants/{t_id}/workspaces/{w_id}",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r_ws.status_code == 200

    r_logout = client.post("/auth/logout", headers={"Authorization": f"Bearer {token}"})
    assert r_logout.status_code == 200

    assert client.get("/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401
