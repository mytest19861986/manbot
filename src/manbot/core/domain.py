import uuid
from datetime import datetime, timedelta, timezone
from sqlalchemy import text
from sqlalchemy.orm import sessionmaker

from manbot.db.session import tenant_session

API_MAX_PAGE_SIZE = 100
IDEMPOTENCY_KEY_TTL_SECONDS = 86400


class DomainService:
    def __init__(self, session_factory: sessionmaker) -> None:
        self._sf = session_factory

    def create_bot(self, tenant_id: uuid.UUID, name: str) -> dict[str, str]:
        bot_id = uuid.uuid4()
        with tenant_session(self._sf, tenant_id) as s:
            s.execute(
                text("INSERT INTO public.bots (id, tenant_id, name) VALUES (:id, :tid, :n)"),
                {"id": str(bot_id), "tid": str(tenant_id), "n": name},
            )
            s.execute(
                text(
                    "INSERT INTO public.outbox_events (id, tenant_id, event_type, payload) "
                    "VALUES (:id, :tid, 'bot.created', :p)"
                ),
                {"id": str(uuid.uuid4()), "tid": str(tenant_id), "p": str(bot_id)},
            )
        return {"id": str(bot_id), "tenant_id": str(tenant_id), "name": name}

    def list_bots(self, tenant_id: uuid.UUID, limit: int = 50) -> list[dict[str, str]]:
        capped = max(1, min(limit, API_MAX_PAGE_SIZE))
        with tenant_session(self._sf, tenant_id) as s:
            rows = s.execute(
                text("SELECT id, name, status FROM public.bots ORDER BY created_at ASC LIMIT :lim"),
                {"lim": capped},
            ).mappings().all()
        return [{"id": str(r["id"]), "name": r["name"], "status": r["status"]} for r in rows]

    def create_channel(self, tenant_id: uuid.UUID, kind: str, name: str) -> dict[str, str]:
        ch_id = uuid.uuid4()
        with tenant_session(self._sf, tenant_id) as s:
            s.execute(
                text(
                    "INSERT INTO public.channels (id, tenant_id, kind, name) "
                    "VALUES (:id, :tid, :k, :n)"
                ),
                {"id": str(ch_id), "tid": str(tenant_id), "k": kind, "n": name},
            )
        return {"id": str(ch_id), "tenant_id": str(tenant_id), "kind": kind, "name": name}

    def assign_bot_channel(
        self, tenant_id: uuid.UUID, bot_id: uuid.UUID, channel_id: uuid.UUID
    ) -> dict[str, str]:
        a_id = uuid.uuid4()
        with tenant_session(self._sf, tenant_id) as s:
            s.execute(
                text(
                    "INSERT INTO public.bot_channel_assignments (id, tenant_id, bot_id, channel_id) "
                    "VALUES (:id, :tid, :bid, :cid)"
                ),
                {
                    "id": str(a_id),
                    "tid": str(tenant_id),
                    "bid": str(bot_id),
                    "cid": str(channel_id),
                },
            )
        return {"id": str(a_id), "bot_id": str(bot_id), "channel_id": str(channel_id)}

    def claim_idempotency(self, tenant_id: uuid.UUID, key: str, status_code: int) -> bool:
        expires = datetime.now(timezone.utc) + timedelta(seconds=IDEMPOTENCY_KEY_TTL_SECONDS)
        with tenant_session(self._sf, tenant_id) as s:
            res = s.execute(
                text(
                    "INSERT INTO public.idempotency_keys "
                    "(id, tenant_id, idempotency_key, response_status, expires_at) "
                    "VALUES (:id, :tid, :k, :st, :exp) "
                    "ON CONFLICT (tenant_id, idempotency_key) DO NOTHING"
                ),
                {
                    "id": str(uuid.uuid4()),
                    "tid": str(tenant_id),
                    "k": key,
                    "st": status_code,
                    "exp": expires,
                },
            )
            return res.rowcount == 1
