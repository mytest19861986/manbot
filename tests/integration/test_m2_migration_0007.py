import os
import uuid
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError, ProgrammingError
from sqlalchemy.orm import sessionmaker

from manbot.db.session import create_app_engine, tenant_session


@pytest.fixture(scope="module")
def m2_engines():
    admin_eng = create_engine(os.environ["DATABASE_URL_ADMIN"])
    app_eng = create_app_engine(os.environ["DATABASE_URL_APP"])
    yield admin_eng, app_eng
    app_eng.dispose()
    admin_eng.dispose()


def test_0007_force_rls_enabled_on_all_phase2_tables(m2_engines):
    admin_eng, _ = m2_engines
    tables = ("bots", "channels", "bot_channel_assignments", "idempotency_keys", "outbox_events")
    with admin_eng.connect() as conn:
        for tbl in tables:
            row = conn.execute(
                text(
                    "SELECT relrowsecurity, relforcerowsecurity "
                    "FROM pg_class WHERE relname = :t AND relnamespace = 'public'::regnamespace"
                ),
                {"t": tbl},
            ).one()
            assert row[0] is True and row[1] is True, f"FORCE RLS missing on {tbl}"


def test_0007_pool_aba_and_null_guc_fails_closed(m2_engines):
    admin_eng, app_eng = m2_engines
    t_a, t_b = uuid.uuid4(), uuid.uuid4()
    b_a = uuid.uuid4()
    with admin_eng.begin() as conn:
        conn.execute(
            text("INSERT INTO public.tenants (id, name) VALUES (:id, :n)"),
            {"id": str(t_a), "n": f"ta-{t_a.hex[:6]}"},
        )
        conn.execute(
            text("INSERT INTO public.tenants (id, name) VALUES (:id, :n)"),
            {"id": str(t_b), "n": f"tb-{t_b.hex[:6]}"},
        )

    SessionLocal = sessionmaker(bind=app_eng, expire_on_commit=False)
    with tenant_session(SessionLocal, t_a) as s1:
        s1.execute(
            text("INSERT INTO public.bots (id, tenant_id, name) VALUES (:id, :tid, 'bot-a')"),
            {"id": str(b_a), "tid": str(t_a)},
        )

    with pytest.raises(RuntimeError):
        with tenant_session(SessionLocal, t_b) as s2:
            assert s2.execute(text("SELECT count(*) FROM public.bots")).scalar_one() == 0
            raise RuntimeError("mid-request exception")

    # Without tenant_session (NULL GUC), INSERT fails closed under RLS
    with app_eng.begin() as conn:
        with pytest.raises(ProgrammingError):
            conn.execute(
                text("INSERT INTO public.bots (id, tenant_id, name) VALUES (:id, :tid, 'bad')"),
                {"id": str(uuid.uuid4()), "tid": str(t_a)},
            )
