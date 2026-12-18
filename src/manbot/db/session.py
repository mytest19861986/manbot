import uuid
from contextlib import contextmanager
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker


def create_app_engine(database_url: str):
    engine = create_engine(database_url, pool_pre_ping=True, pool_size=5, max_overflow=5)

    @event.listens_for(engine, "checkin")
    def _reset_tenant_on_checkin(dbapi_conn, connection_record):
        if dbapi_conn is not None:
            dbapi_conn.rollback()

    return engine


@contextmanager
def tenant_session(session_factory: sessionmaker, tenant_id: uuid.UUID | None):
    if tenant_id is None:
        raise ValueError("Missing server-derived tenant_id: fail-closed.")
    with session_factory() as session:
        with session.begin():
            session.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": str(tenant_id)},
            )
            yield session
