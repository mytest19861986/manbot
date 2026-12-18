import uuid
from sqlalchemy import text
from sqlalchemy.engine import Engine

from manbot.auth.rbac import Principal, run_with_bounded_retry
from manbot.auth.service import SessionRecord


class AuditFailureError(RuntimeError):
    """Raised when fail-closed audit persistence fails."""


def record_audit_fail_closed(
    engine: Engine,
    tenant_id: uuid.UUID,
    actor_membership_id: uuid.UUID | None,
    action: str,
    outcome: str,
    detail: str = "",
) -> None:
    """Persist an audit event in a separate short transaction; fail closed on any error."""
    try:
        with engine.begin() as conn:
            conn.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": str(tenant_id)},
            )
            conn.execute(
                text(
                    "SELECT auth.record_audit_event(:id, :tid, :actor, :action, :outcome, :detail)"
                ),
                {
                    "id": str(uuid.uuid4()),
                    "tid": str(tenant_id),
                    "actor": str(actor_membership_id) if actor_membership_id else None,
                    "action": action,
                    "outcome": outcome,
                    "detail": detail,
                },
            )
    except Exception as exc:
        raise AuditFailureError("Fail-closed: audit persistence failed") from exc


class PostgresSessionStore:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def save(self, record: SessionRecord, membership_id: uuid.UUID, snapshot_version: int = 1) -> None:
        with self._engine.begin() as conn:
            conn.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": str(record.tenant_id)},
            )
            conn.execute(
                text(
                    "SELECT auth.create_session(:sid, :tid, :mid, :digest, :ver)"
                ),
                {
                    "sid": str(record.session_id),
                    "tid": str(record.tenant_id),
                    "mid": str(membership_id),
                    "digest": record.token_digest,
                    "ver": snapshot_version,
                },
            )

    def get_by_digest(self, token_digest: bytes) -> SessionRecord | None:
        with self._engine.connect() as conn:
            row = conn.execute(
                text("SELECT * FROM auth.lookup_session_by_digest(:digest)"),
                {"digest": token_digest},
            ).mappings().first()
        if row is None:
            return None
        return SessionRecord(
            session_id=row["session_id"],
            user_id=row["user_id"],
            tenant_id=row["tenant_id"],
            token_digest=token_digest,
            created_at=row["created_at"],
            last_seen_at=row["last_seen_at"],
            revoked=row["revoked"],
        )

    def revoke(self, session_id: uuid.UUID, tenant_id: uuid.UUID) -> bool:
        def _op() -> bool:
            with self._engine.begin() as conn:
                conn.execute(
                    text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                    {"tid": str(tenant_id)},
                )
                res = conn.execute(
                    text("SELECT auth.revoke_session(:sid, :tid)"),
                    {"sid": str(session_id), "tid": str(tenant_id)},
                ).scalar_one()
                return bool(res)

        return run_with_bounded_retry(_op, max_attempts=3)

    def resolve_principal(self, session_record: SessionRecord) -> Principal:
        with self._engine.connect() as conn:
            conn.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": str(session_record.tenant_id)},
            )
            row = conn.execute(
                text("SELECT * FROM auth.resolve_principal(:sid, :tid)"),
                {
                    "sid": str(session_record.session_id),
                    "tid": str(session_record.tenant_id),
                },
            ).mappings().one()
        return Principal(
            session_id=row["session_id"],
            tenant_id=row["tenant_id"],
            membership_id=row["membership_id"],
            user_id=row["user_id"],
            snapshot_version=row["snapshot_version"],
            live_version=row["live_version"],
            membership_status=row["membership_status"],
            user_status=row["user_status"],
            permissions=frozenset(row["permissions"] or []),
        )


class PostgresRBACStore:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def assign_role(
        self, tenant_id: uuid.UUID, membership_id: uuid.UUID, role_id: uuid.UUID
    ) -> int:
        def _op() -> int:
            with self._engine.begin() as conn:
                conn.execute(
                    text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                    {"tid": str(tenant_id)},
                )
                ver = conn.execute(
                    text("SELECT auth.assign_membership_role(:id, :tid, :mid, :rid)"),
                    {
                        "id": str(uuid.uuid4()),
                        "tid": str(tenant_id),
                        "mid": str(membership_id),
                        "rid": str(role_id),
                    },
                ).scalar_one()
                return int(ver)

        return run_with_bounded_retry(_op, max_attempts=3)

    def resolve_principal(self, session_record: SessionRecord) -> Principal:
        with self._engine.connect() as conn:
            conn.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": str(session_record.tenant_id)},
            )
            row = conn.execute(
                text("SELECT * FROM auth.resolve_principal(:sid, :tid)"),
                {
                    "sid": str(session_record.session_id),
                    "tid": str(session_record.tenant_id),
                },
            ).mappings().one()
        return Principal(
            session_id=row["session_id"],
            tenant_id=row["tenant_id"],
            membership_id=row["membership_id"],
            user_id=row["user_id"],
            snapshot_version=row["snapshot_version"],
            live_version=row["live_version"],
            membership_status=row["membership_status"],
            user_status=row["user_status"],
            permissions=frozenset(row["permissions"] or []),
        )

    def revoke_role(
        self, tenant_id: uuid.UUID, membership_id: uuid.UUID, role_id: uuid.UUID
    ) -> bool:
        def _op() -> bool:
            with self._engine.begin() as conn:
                conn.execute(
                    text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                    {"tid": str(tenant_id)},
                )
                res = conn.execute(
                    text("SELECT auth.revoke_membership_role(:tid, :mid, :rid)"),
                    {
                        "tid": str(tenant_id),
                        "mid": str(membership_id),
                        "rid": str(role_id),
                    },
                ).scalar_one()
                return bool(res)

        return run_with_bounded_retry(_op, max_attempts=3)

    def resolve_principal(self, session_record: SessionRecord) -> Principal:
        with self._engine.connect() as conn:
            conn.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": str(session_record.tenant_id)},
            )
            row = conn.execute(
                text("SELECT * FROM auth.resolve_principal(:sid, :tid)"),
                {
                    "sid": str(session_record.session_id),
                    "tid": str(session_record.tenant_id),
                },
            ).mappings().one()
        return Principal(
            session_id=row["session_id"],
            tenant_id=row["tenant_id"],
            membership_id=row["membership_id"],
            user_id=row["user_id"],
            snapshot_version=row["snapshot_version"],
            live_version=row["live_version"],
            membership_status=row["membership_status"],
            user_status=row["user_status"],
            permissions=frozenset(row["permissions"] or []),
        )
