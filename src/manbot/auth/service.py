from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Protocol
import uuid

from manbot.auth.config import AuthConfigError, load_auth_ttl_config
from manbot.auth.tokens import (
    TokenFormatError,
    constant_time_digest_eq,
    generate_opaque_token,
    parse_and_hash_bearer_token,
)


class AuthenticationError(Exception):
    """Raised when bearer authentication fails (401)."""


@dataclass
class SessionRecord:
    session_id: uuid.UUID
    user_id: uuid.UUID
    tenant_id: uuid.UUID
    token_digest: bytes
    created_at: datetime
    last_seen_at: datetime
    revoked: bool = False


class SessionStore(Protocol):
    def save(self, record: SessionRecord) -> None: ...
    def get_by_digest(self, token_digest: bytes) -> SessionRecord | None: ...


class InMemorySessionStore:
    def __init__(self) -> None:
        self._by_digest: dict[bytes, SessionRecord] = {}

    def save(self, record: SessionRecord) -> None:
        self._by_digest[record.token_digest] = record

    def get_by_digest(self, token_digest: bytes) -> SessionRecord | None:
        return self._by_digest.get(token_digest)


class AuthService:
    def __init__(self, store: SessionStore) -> None:
        self._store = store

    def create_session(
        self,
        user_id: uuid.UUID,
        tenant_id: uuid.UUID,
        now: datetime | None = None,
    ) -> tuple[str, SessionRecord]:
        load_auth_ttl_config()
        ts = now or datetime.now(timezone.utc)
        raw_token, digest = generate_opaque_token()
        record = SessionRecord(
            session_id=uuid.uuid4(),
            user_id=user_id,
            tenant_id=tenant_id,
            token_digest=digest,
            created_at=ts,
            last_seen_at=ts,
            revoked=False,
        )
        self._store.save(record)
        return raw_token, record

    def authenticate_bearer(
        self,
        token: str,
        now: datetime | None = None,
    ) -> SessionRecord:
        try:
            ttl = load_auth_ttl_config()
        except AuthConfigError as exc:
            raise AuthenticationError("Authentication configuration unavailable") from exc

        try:
            digest = parse_and_hash_bearer_token(token)
        except TokenFormatError as exc:
            raise AuthenticationError("Invalid bearer token") from exc

        record = self._store.get_by_digest(digest)
        if record is None or not constant_time_digest_eq(record.token_digest, digest):
            raise AuthenticationError("Invalid bearer token")

        if record.revoked:
            raise AuthenticationError("Session revoked")

        ts = now or datetime.now(timezone.utc)
        if ts - record.created_at >= timedelta(seconds=ttl.absolute_ttl_seconds):
            raise AuthenticationError("Session absolute TTL expired")
        if ts - record.last_seen_at >= timedelta(seconds=ttl.idle_timeout_seconds):
            raise AuthenticationError("Session idle timeout expired")

        record.last_seen_at = ts
        return record
