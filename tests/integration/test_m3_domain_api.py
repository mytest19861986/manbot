import os
import uuid
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from manbot.api.app import create_app
from manbot.auth.rbac import Principal
from manbot.auth.service import AuthService, InMemorySessionStore
from manbot.core.domain import DomainService
from manbot.db.session import create_app_engine


@pytest.fixture(scope="module")
def m3_engines():
    admin_eng = create_engine(os.environ["DATABASE_URL_ADMIN"])
    app_eng = create_app_engine(os.environ["DATABASE_URL_APP"])
    yield admin_eng, app_eng
    app_eng.dispose()
    admin_eng.dispose()


def test_m3_domain_api_rbac_isolation_and_idempotency(m3_engines, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("AUTH_IDLE_TIMEOUT_SECONDS", "1800")
    monkeypatch.setenv("AUTH_ABSOLUTE_TTL_SECONDS", "28800")
    admin_eng, app_eng = m3_engines

    t_a, t_b = uuid.uuid4(), uuid.uuid4()
    with admin_eng.begin() as conn:
        conn.execute(
            text("INSERT INTO public.tenants (id, name) VALUES (:id, :n)"),
            {"id": str(t_a), "n": f"ta-{t_a.hex[:6]}"},
        )
        conn.execute(
            text("INSERT INTO public.tenants (id, name) VALUES (:id, :n)"),
            {"id": str(t_b), "n": f"tb-{t_b.hex[:6]}"},
        )

    svc = AuthService(InMemorySessionStore())
    app = create_app(svc)
    SessionLocal = sessionmaker(bind=app_eng, expire_on_commit=False)
    domain_svc = DomainService(SessionLocal)
    app.state.domain_service = domain_svc

    u_id = uuid.uuid4()
    live_ver = {"v": 1}
    perms = {"v": frozenset({"bots:create", "bots:read", "channels:create", "assignments:create"})}
    app.state.principal_resolver = lambda s: Principal(
        session_id=s.session_id,
        tenant_id=s.tenant_id,
        membership_id=uuid.uuid4(),
        user_id=u_id,
        snapshot_version=1,
        live_version=live_ver["v"],
        membership_status="ACTIVE",
        user_status="ACTIVE",
        permissions=perms["v"],
    )
    client = TestClient(app)
    token, _ = svc.create_session(u_id, t_a)
    hdr = {"Authorization": f"Bearer {token}"}

    # 1. Create bot, channel, assignment
    r_bot = client.post(f"/tenants/{t_a}/bots", json={"name": "support-bot"}, headers=hdr)
    assert r_bot.status_code == 200
    bot_id = r_bot.json()["id"]

    r_ch = client.post(
        f"/tenants/{t_a}/channels", json={"kind": "telegram", "name": "tg-main"}, headers=hdr
    )
    assert r_ch.status_code == 200
    ch_id = r_ch.json()["id"]

    r_asg = client.post(
        f"/tenants/{t_a}/assignments",
        json={"bot_id": bot_id, "channel_id": ch_id},
        headers=hdr,
    )
    assert r_asg.status_code == 200

    # 2. List bots
    r_list = client.get(f"/tenants/{t_a}/bots", headers=hdr)
    assert r_list.status_code == 200
    assert any(b["id"] == bot_id for b in r_list.json()["items"])

    # 3. Cross-tenant -> 404
    assert client.get(f"/tenants/{t_b}/bots", headers=hdr).status_code == 404
    assert client.post(f"/tenants/{t_b}/bots", json={"name": "x"}, headers=hdr).status_code == 404

    # 4. Stale permission_version -> 403 on GET
    live_ver["v"] = 2
    assert client.get(f"/tenants/{t_a}/bots", headers=hdr).status_code == 403

    # 5. Idempotency claim: first True, duplicate False
    assert domain_svc.claim_idempotency(t_a, "idem-key-1", 200) is True
    assert domain_svc.claim_idempotency(t_a, "idem-key-1", 200) is False
