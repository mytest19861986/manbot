import base64
from datetime import datetime, timedelta, timezone
import hashlib
import uuid

from fastapi.testclient import TestClient
import pytest

from manbot.api.app import create_app
from manbot.auth.config import AuthConfigError, load_auth_ttl_config
from manbot.auth.service import AuthService, AuthenticationError, InMemorySessionStore
from manbot.auth.tokens import generate_opaque_token


def _decode_b64url(token: str) -> bytes:
    padded = token + "=" * (-len(token) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def test_token_generation_is_256_bits_and_digest_is_sha256():
    token, digest = generate_opaque_token()
    raw = _decode_b64url(token)
    assert len(raw) == 32
    assert len(digest) == 32
    assert digest == hashlib.sha256(raw).digest()


def test_raw_token_not_persisted_in_store(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("AUTH_IDLE_TIMEOUT_SECONDS", "300")
    monkeypatch.setenv("AUTH_ABSOLUTE_TTL_SECONDS", "3600")
    store = InMemorySessionStore()
    svc = AuthService(store)
    token, record = svc.create_session(uuid.uuid4(), uuid.uuid4())
    assert token not in repr(record)
    assert token not in repr(store._by_digest)
    assert len(record.token_digest) == 32


@pytest.mark.parametrize("missing_var", ["AUTH_IDLE_TIMEOUT_SECONDS", "AUTH_ABSOLUTE_TTL_SECONDS"])
def test_missing_ttl_fails_closed(monkeypatch: pytest.MonkeyPatch, missing_var: str):
    monkeypatch.setenv("AUTH_IDLE_TIMEOUT_SECONDS", "300")
    monkeypatch.setenv("AUTH_ABSOLUTE_TTL_SECONDS", "3600")
    monkeypatch.delenv(missing_var, raising=False)
    with pytest.raises(AuthConfigError):
        load_auth_ttl_config()
    svc = AuthService(InMemorySessionStore())
    with pytest.raises(AuthConfigError):
        svc.create_session(uuid.uuid4(), uuid.uuid4())


@pytest.mark.parametrize("bad_val", ["0", "-10", "abc", ""])
def test_invalid_ttl_fails_closed(monkeypatch: pytest.MonkeyPatch, bad_val: str):
    monkeypatch.setenv("AUTH_IDLE_TIMEOUT_SECONDS", bad_val)
    monkeypatch.setenv("AUTH_ABSOLUTE_TTL_SECONDS", "3600")
    with pytest.raises(AuthConfigError):
        load_auth_ttl_config()


def test_expired_session_idle_and_absolute_independent(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("AUTH_IDLE_TIMEOUT_SECONDS", "60")
    monkeypatch.setenv("AUTH_ABSOLUTE_TTL_SECONDS", "300")
    svc = AuthService(InMemorySessionStore())
    t0 = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    token, _ = svc.create_session(uuid.uuid4(), uuid.uuid4(), now=t0)

    # Idle timeout exceeded
    with pytest.raises(AuthenticationError):
        svc.authenticate_bearer(token, now=t0 + timedelta(seconds=61))

    # Absolute TTL exceeded even with activity
    token2, _ = svc.create_session(uuid.uuid4(), uuid.uuid4(), now=t0)
    for step in (50, 100, 150, 200, 250):
        svc.authenticate_bearer(token2, now=t0 + timedelta(seconds=step))
    with pytest.raises(AuthenticationError):
        svc.authenticate_bearer(token2, now=t0 + timedelta(seconds=301))


def test_http_health_and_auth_me_401_and_200(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("AUTH_IDLE_TIMEOUT_SECONDS", "300")
    monkeypatch.setenv("AUTH_ABSOLUTE_TTL_SECONDS", "3600")
    svc = AuthService(InMemorySessionStore())
    app = create_app(svc)
    client = TestClient(app)

    r_health = client.get("/health")
    assert r_health.status_code == 200
    assert r_health.json() == {"status": "ok"}

    assert client.get("/auth/me").status_code == 401
    assert client.get("/auth/me", headers={"Authorization": "Bearer invalid"}).status_code == 401

    uid, tid = uuid.uuid4(), uuid.uuid4()
    token, _ = svc.create_session(uid, tid)
    r_me = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert r_me.status_code == 200
    assert r_me.json() == {"user_id": str(uid), "tenant_id": str(tid)}
