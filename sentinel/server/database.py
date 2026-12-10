"""Database configuration for the optional organizational service."""
import os

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker


def server_database_url() -> str:
    value = os.environ.get("SENTINEL_SERVER_DATABASE_URL", "").strip()
    if not value:
        raise RuntimeError("Set SENTINEL_SERVER_DATABASE_URL for the organization server")
    return value


def create_server_engine(database_url: str | None = None, *, allow_sqlite_for_tests=False):
    database_url = database_url or server_database_url()
    backend = make_url(database_url).get_backend_name()
    if backend != "postgresql" and not (allow_sqlite_for_tests and backend == "sqlite"):
        raise ValueError("Organization server requires PostgreSQL")
    return create_engine(database_url, pool_pre_ping=True)


def set_rls_context(
    session: Session, *, user_id: str | None, organization_id: str | None
) -> None:
    """Set transaction-local PostgreSQL RLS scope after authenticating the principal."""
    if not session.in_transaction():
        raise RuntimeError("RLS context must be set inside an active transaction")
    if session.get_bind().dialect.name != "postgresql":
        return
    session.execute(
        text("SELECT set_config('app.user_id', :user_id, true)"),
        {"user_id": user_id or ""},
    )
    session.execute(
        text("SELECT set_config('app.organization_id', :organization_id, true)"),
        {"organization_id": organization_id or ""},
    )


def create_session_factory(engine):
    return sessionmaker(bind=engine, expire_on_commit=False)
