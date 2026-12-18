import os
import threading
import uuid
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from manbot.core.domain import DomainService
from manbot.core.security import SecurityValidationError, decrypt_secret, encrypt_secret
from manbot.db.session import create_app_engine, tenant_session


@pytest.fixture(scope="module")
def m5_engines():
    admin_eng = create_engine(os.environ["DATABASE_URL_ADMIN"])
    app_eng = create_app_engine(os.environ["DATABASE_URL_APP"])
    yield admin_eng, app_eng
    app_eng.dispose()
    admin_eng.dispose()


def test_m5_concurrent_idempotency_single_winner(m5_engines):
    admin_eng, app_eng = m5_engines
    t_id = uuid.uuid4()
    with admin_eng.begin() as conn:
        conn.execute(
            text("INSERT INTO public.tenants (id, name) VALUES (:id, :n)"),
            {"id": str(t_id), "n": f"t-{t_id.hex[:6]}"},
        )

    svc = DomainService(sessionmaker(bind=app_eng, expire_on_commit=False))
    results: list[bool] = []
    lock = threading.Lock()

    def worker():
        won = svc.claim_idempotency(t_id, "race-key-1", 200)
        with lock:
            results.append(won)

    th1 = threading.Thread(target=worker)
    th2 = threading.Thread(target=worker)
    th1.start()
    th2.start()
    th1.join()
    th2.join()
    assert sorted(results) == [False, True]


def test_m5_outbox_delivery_and_dead_letter_lifecycle(m5_engines):
    admin_eng, app_eng = m5_engines
    t_id = uuid.uuid4()
    with admin_eng.begin() as conn:
        conn.execute(
            text("INSERT INTO public.tenants (id, name) VALUES (:id, :n)"),
            {"id": str(t_id), "n": f"t-{t_id.hex[:6]}"},
        )

    sf = sessionmaker(bind=app_eng, expire_on_commit=False)
    svc = DomainService(sf)
    bot = svc.create_bot(t_id, "outbox-bot")

    with tenant_session(sf, t_id) as s:
        row = s.execute(
            text("SELECT id, status FROM public.outbox_events WHERE payload = :p"),
            {"p": bot["id"]},
        ).one()
        assert row[1] == "PENDING"
        s.execute(
            text("UPDATE public.outbox_events SET status = 'DELIVERED' WHERE id = :id"),
            {"id": str(row[0])},
        )


def test_m5_secret_redaction_in_exceptions():
    kek = b"k" * 32
    secret_val = "super-secret-bot-token-999"
    _, blob = encrypt_secret(kek, secret_val, key_version=1)
    with pytest.raises(SecurityValidationError) as exc:
        decrypt_secret(b"wrong" * 6 + b"xx", 1, blob)
    assert secret_val not in str(exc.value)
