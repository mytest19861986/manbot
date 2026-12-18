import os
import uuid
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import sessionmaker

from manbot.api.app import create_app
from manbot.auth.rbac import Principal, RBACError, check_delegation_subset, run_with_bounded_retry
from manbot.auth.service import AuthService, InMemorySessionStore
from manbot.db.session import create_app_engine, tenant_session


@pytest.fixture(scope="module")
def pg_engines():
    admin_eng = create_engine(os.environ["DATABASE_URL_ADMIN"])
    app_eng = create_app_engine(os.environ["DATABASE_URL_APP"])
    yield admin_eng, app_eng
    app_eng.dispose()
    admin_eng.dispose()


def test_pg_auth_acl_nologin_and_security_definer(pg_engines):
    admin_eng, app_eng = pg_engines
    with admin_eng.connect() as conn:
        nologin = conn.execute(
            text("SELECT rolcanlogin FROM pg_roles WHERE rolname = 'manbot_auth_owner'")
        ).scalar_one()
        assert nologin is False

        secdef = conn.execute(
            text(
                "SELECT prosecdef, proconfig FROM pg_proc p "
                "JOIN pg_namespace n ON n.oid = p.pronamespace "
                "WHERE n.nspname = 'auth' AND p.proname = 'lookup_session_by_digest'"
            )
        ).one()
        assert secdef[0] is True
        assert "search_path=pg_catalog, pg_temp" in (secdef[1] or [])

    with app_eng.connect() as conn:
        with pytest.raises(ProgrammingError):
            conn.execute(text("SELECT * FROM auth.sessions"))


def test_tc_m16_01_read_stale_permission_version_returns_403(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("AUTH_IDLE_TIMEOUT_SECONDS", "300")
    monkeypatch.setenv("AUTH_ABSOLUTE_TTL_SECONDS", "3600")
    svc = AuthService(InMemorySessionStore())
    app = create_app(svc)

    t_id = uuid.uuid4()
    w_id = uuid.uuid4()
    m_id = uuid.uuid4()
    u_id = uuid.uuid4()
    live_ver = {"v": 1}

    def resolver(session):
        return Principal(
            session_id=session.session_id,
            tenant_id=session.tenant_id,
            membership_id=m_id,
            user_id=u_id,
            snapshot_version=1,
            live_version=live_ver["v"],
            membership_status="ACTIVE",
            user_status="ACTIVE",
            permissions=frozenset({"workspaces:read"}),
        )

    app.state.principal_resolver = resolver
    client = TestClient(app)
    token, _ = svc.create_session(u_id, t_id)

    assert (
        client.get(
            f"/tenants/{t_id}/workspaces/{w_id}",
            headers={"Authorization": f"Bearer {token}"},
        ).status_code
        == 200
    )

    live_ver["v"] = 2
    assert (
        client.get(
            f"/tenants/{t_id}/workspaces/{w_id}",
            headers={"Authorization": f"Bearer {token}"},
        ).status_code
        == 403
    )


def test_tc_ten_10_http_forged_header_ignored_and_cross_tenant_404(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("AUTH_IDLE_TIMEOUT_SECONDS", "300")
    monkeypatch.setenv("AUTH_ABSOLUTE_TTL_SECONDS", "3600")
    svc = AuthService(InMemorySessionStore())
    app = create_app(svc)

    t_a = uuid.uuid4()
    t_b = uuid.uuid4()
    w_id = uuid.uuid4()
    u_id = uuid.uuid4()

    app.state.principal_resolver = lambda s: Principal(
        session_id=s.session_id,
        tenant_id=s.tenant_id,
        membership_id=uuid.uuid4(),
        user_id=u_id,
        snapshot_version=1,
        live_version=1,
        membership_status="ACTIVE",
        user_status="ACTIVE",
        permissions=frozenset({"workspaces:read"}),
    )
    client = TestClient(app)
    token, _ = svc.create_session(u_id, t_a)

    # Forged X-Tenant-ID header for Tenant B is ignored on Tenant A route -> 200
    r_ok = client.get(
        f"/tenants/{t_a}/workspaces/{w_id}",
        headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": str(t_b)},
    )
    assert r_ok.status_code == 200

    # Cross-tenant route -> 404
    r_cross = client.get(
        f"/tenants/{t_b}/workspaces/{w_id}",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r_cross.status_code == 404


def test_delegation_subset_and_self_escalation_forbidden():
    actor_id = uuid.uuid4()
    target_id = uuid.uuid4()
    actor_perms = frozenset({"workspaces:read"})
    elevated = frozenset({"workspaces:read", "roles:assign"})

    check_delegation_subset(actor_perms, frozenset({"workspaces:read"}), actor_id, target_id)

    with pytest.raises(RBACError) as exc1:
        check_delegation_subset(actor_perms, elevated, actor_id, target_id)
    assert exc1.value.status_code == 403

    with pytest.raises(RBACError) as exc2:
        check_delegation_subset(actor_perms, elevated, actor_id, actor_id)
    assert exc2.value.status_code == 403


def test_tc_ten_10_pool_aba_and_bounded_retry(pg_engines):
    _, app_eng = pg_engines
    SessionLocal = sessionmaker(bind=app_eng, expire_on_commit=False)
    t_a, t_b = uuid.uuid4(), uuid.uuid4()

    with tenant_session(SessionLocal, t_a) as s1:
        pid1 = s1.execute(text("SELECT pg_backend_pid()")).scalar_one()

    with pytest.raises(RuntimeError):
        with tenant_session(SessionLocal, t_b) as s2:
            pid2 = s2.execute(text("SELECT pg_backend_pid()")).scalar_one()
            assert pid2 == pid1
            raise RuntimeError("Simulated mid-TX exception")

    with tenant_session(SessionLocal, t_a) as s3:
        pid3 = s3.execute(text("SELECT pg_backend_pid()")).scalar_one()
        guc = s3.execute(text("SELECT current_setting('app.current_tenant_id', true)")).scalar_one()
        assert pid3 == pid1
        assert guc == str(t_a)

    attempts = {"n": 0}

    def flaky():
        attempts["n"] += 1
        if attempts["n"] < 2:
            from psycopg.errors import SerializationFailure
            raise SerializationFailure("retry")
        return "ok"

    assert run_with_bounded_retry(flaky, max_attempts=3) == "ok"
    assert attempts["n"] == 2
