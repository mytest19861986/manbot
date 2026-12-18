import os
import uuid
import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import sessionmaker
from manbot.db.base import Tenant, Workspace
from manbot.db.session import create_app_engine, tenant_session


@pytest.fixture(scope="module")
def db_engines():
    admin_eng = create_engine(os.environ["DATABASE_URL_ADMIN"])
    app_eng = create_app_engine(os.environ["DATABASE_URL_APP"])
    yield admin_eng, app_eng
    admin_eng.dispose()
    app_eng.dispose()


@pytest.fixture()
def two_tenants(db_engines):
    admin_eng, _ = db_engines
    t_a, t_b = uuid.uuid4(), uuid.uuid4()
    w_a, w_b = uuid.uuid4(), uuid.uuid4()
    with admin_eng.begin() as conn:
        conn.execute(
            text("INSERT INTO tenants (id, name, status) VALUES (:a, 'A', 'ACTIVE'), (:b, 'B', 'ACTIVE')"),
            {"a": t_a, "b": t_b},
        )
        conn.execute(
            text("INSERT INTO workspaces (id, tenant_id, name) VALUES (:wa, :a, 'default'), (:wb, :b, 'default')"),
            {"wa": w_a, "a": t_a, "wb": w_b, "b": t_b},
        )
    try:
        yield t_a, t_b, w_a, w_b
    finally:
        with admin_eng.begin() as conn:
            conn.execute(text("DELETE FROM tenants WHERE id IN (:a, :b)"), {"a": t_a, "b": t_b})


def test_missing_context_fails_closed(db_engines):
    _, app_eng = db_engines
    AppSession = sessionmaker(bind=app_eng)
    with pytest.raises(ValueError, match="fail-closed"):
        with tenant_session(AppSession, None):
            pass


def test_tenants_rls_and_mutations_denied_42501(db_engines, two_tenants):
    admin_eng, app_eng = db_engines
    t_a, t_b, _, _ = two_tenants
    AppSession = sessionmaker(bind=app_eng)

    with tenant_session(AppSession, t_a) as s:
        assert [t.id for t in s.scalars(select(Tenant)).all()] == [t_a]
    with tenant_session(AppSession, t_b) as s:
        assert [t.id for t in s.scalars(select(Tenant)).all()] == [t_b]

    for stmt, params in [
        ("INSERT INTO tenants (id, name, status) VALUES (:id, 'X', 'ACTIVE')", {"id": uuid.uuid4()}),
        ("UPDATE tenants SET name='Hacked' WHERE id=:b", {"b": t_b}),
        ("DELETE FROM tenants WHERE id=:b", {"b": t_b}),
    ]:
        with pytest.raises(ProgrammingError) as exc:
            with tenant_session(AppSession, t_a) as s:
                s.execute(text(stmt), params)
        assert exc.value.orig.sqlstate == "42501"

    with admin_eng.begin() as conn:
        assert conn.execute(text("SELECT name FROM tenants WHERE id=:b"), {"b": t_b}).scalar() == "B"


def test_workspaces_positive_crud_and_cross_tenant_denied(db_engines, two_tenants):
    admin_eng, app_eng = db_engines
    t_a, t_b, w_a, w_b = two_tenants
    AppSession = sessionmaker(bind=app_eng)

    # Positive: Both tenants see exactly their own workspace.
    with tenant_session(AppSession, t_b) as s:
        assert [w.id for w in s.scalars(select(Workspace)).all()] == [w_b]
    with tenant_session(AppSession, t_a) as s:
        assert [w.id for w in s.scalars(select(Workspace)).all()] == [w_a]
        assert s.execute(text("UPDATE workspaces SET name='updated_a' WHERE id=:wa"), {"wa": w_a}).rowcount == 1
        assert s.execute(text("DELETE FROM workspaces WHERE id=:wa"), {"wa": w_a}).rowcount == 1
        assert s.execute(text("INSERT INTO workspaces (id, tenant_id, name) VALUES (:id, :a, 'recreated_a')"), {"id": w_a, "a": t_a}).rowcount == 1
    with admin_eng.begin() as conn:
        assert conn.execute(text("SELECT name FROM workspaces WHERE id=:wa"), {"wa": w_a}).scalar_one() == "recreated_a"

    # Negative: Cross-tenant UPDATE/DELETE on existing w_b row -> 0 rows, data unchanged
    with tenant_session(AppSession, t_a) as s:
        assert s.execute(text("UPDATE workspaces SET name='hacked' WHERE id=:wb"), {"wb": w_b}).rowcount == 0
        assert s.execute(text("DELETE FROM workspaces WHERE id=:wb"), {"wb": w_b}).rowcount == 0
    with admin_eng.begin() as conn:
        assert conn.execute(text("SELECT name FROM workspaces WHERE id=:wb"), {"wb": w_b}).scalar() == "default"

    # Negative: Cross-tenant INSERT (remove w_b first so no unique collision) -> 42501
    with admin_eng.begin() as conn:
        conn.execute(text("DELETE FROM workspaces WHERE id=:wb"), {"wb": w_b})
    with pytest.raises(ProgrammingError) as exc_ins:
        with tenant_session(AppSession, t_a) as s:
            s.execute(text("INSERT INTO workspaces (id, tenant_id, name) VALUES (:id, :b, 'forged')"), {"id": uuid.uuid4(), "b": t_b})
    assert exc_ins.value.orig.sqlstate == "42501"

    # Negative: Change own workspace tenant_id to Tenant B -> 42501
    with pytest.raises(ProgrammingError) as exc_upd:
        with tenant_session(AppSession, t_a) as s:
            s.execute(text("UPDATE workspaces SET tenant_id=:b WHERE id=:wa"), {"b": t_b, "wa": w_a})
    assert exc_upd.value.orig.sqlstate == "42501"


def test_pool_reuse_commit_and_rollback_pg_backend_pid(db_engines, two_tenants):
    admin_eng, app_eng = db_engines
    t_a, t_b, w_a, _ = two_tenants
    AppSession = sessionmaker(bind=app_eng)

    with tenant_session(AppSession, t_a) as s:
        pid_commit = s.execute(text("SELECT pg_backend_pid()")).scalar()

    with AppSession() as s:
        assert s.execute(text("SELECT pg_backend_pid()")).scalar() == pid_commit
        assert len(s.scalars(select(Tenant)).all()) == 0
        assert len(s.scalars(select(Workspace)).all()) == 0

    with pytest.raises(RuntimeError):
        with tenant_session(AppSession, t_a) as s:
            pid_rb = s.execute(text("SELECT pg_backend_pid()")).scalar()
            s.execute(text("UPDATE workspaces SET name='should_rollback' WHERE id=:wa"), {"wa": w_a})
            raise RuntimeError("force rollback")
    assert pid_rb == pid_commit

    with admin_eng.begin() as conn:
        assert conn.execute(text("SELECT name FROM workspaces WHERE id=:wa"), {"wa": w_a}).scalar() == "default"

    with AppSession() as s:
        assert s.execute(text("SELECT pg_backend_pid()")).scalar() == pid_commit
        assert len(s.scalars(select(Tenant)).all()) == 0
        assert len(s.scalars(select(Workspace)).all()) == 0


def test_pool_reuse_a_b_a_isolation(db_engines, two_tenants):
    _, app_eng = db_engines
    t_a, t_b, w_a, w_b = two_tenants
    AppSession = sessionmaker(bind=app_eng)
    pids = []
    for tenant_id, workspace_id in [(t_a, w_a), (t_b, w_b), (t_a, w_a)]:
        with tenant_session(AppSession, tenant_id) as s:
            pids.append(s.execute(text("SELECT pg_backend_pid()")).scalar_one())
            assert [t.id for t in s.scalars(select(Tenant)).all()] == [tenant_id]
            assert [w.id for w in s.scalars(select(Workspace)).all()] == [workspace_id]
        with AppSession() as s:
            assert s.execute(text("SELECT pg_backend_pid()")).scalar_one() == pids[-1]
            assert s.scalars(select(Tenant)).all() == []
            assert s.scalars(select(Workspace)).all() == []
    assert len(set(pids)) == 1


def test_role_membership_and_set_role_denied(db_engines):
    _, app_eng = db_engines
    AppSession = sessionmaker(bind=app_eng)
    with AppSession() as s:
        is_priv = s.execute(text("SELECT rolbypassrls OR rolsuper OR rolcreaterole OR rolcreatedb FROM pg_roles WHERE rolname = current_user")).scalar()
        assert is_priv is False
        with pytest.raises(ProgrammingError) as exc:
            s.execute(text("SET ROLE manbot_admin"))
        assert exc.value.orig.sqlstate == "42501"
