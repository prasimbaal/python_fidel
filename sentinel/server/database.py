"""Database configuration for the optional organizational service."""
import os

from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError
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
    engine = create_engine(database_url, pool_pre_ping=True)
    if backend == "postgresql":
        _verify_rls_role(engine, require_bypass=False)
    return engine


def set_rls_context(
    session: Session, *, user_id: str | None, organization_id: str | None
) -> None:
    """Set transaction-local PostgreSQL user and organization scope."""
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
    session.execute(
        text("SELECT set_config('app.session_token_hash', '', true)")
    )
    session.execute(
        text("SELECT set_config('app.invitation_token_hash', '', true)")
    )
    session.execute(text("SELECT set_config('app.login_email', '', true)"))
    session.execute(
        text("SELECT set_config('app.device_enrollment_token_hash', '', true)")
    )
    session.execute(
        text("SELECT set_config('app.device_credential_hash', '', true)")
    )


def set_session_lookup_context(session: Session, token_hash: str) -> None:
    _set_lookup_context(session, "app.session_token_hash", token_hash)


def set_invitation_lookup_context(session: Session, token_hash: str) -> None:
    _set_lookup_context(session, "app.invitation_token_hash", token_hash)


def set_login_lookup_context(session: Session, email: str) -> None:
    _set_lookup_context(session, "app.login_email", email)


def set_device_enrollment_lookup_context(session: Session, token_hash: str) -> None:
    _set_lookup_context(session, "app.device_enrollment_token_hash", token_hash)


def set_device_credential_lookup_context(session: Session, token_hash: str) -> None:
    _set_lookup_context(session, "app.device_credential_hash", token_hash)


def clear_login_lookup_context(session: Session) -> None:
    _set_lookup_context(session, "app.login_email", "")


def _set_lookup_context(session: Session, setting: str, value: str) -> None:
    if not session.in_transaction():
        raise RuntimeError("Lookup context must be set inside an active transaction")
    if session.get_bind().dialect.name != "postgresql":
        return
    if setting not in {
        "app.session_token_hash",
        "app.invitation_token_hash",
        "app.login_email",
        "app.device_enrollment_token_hash",
        "app.device_credential_hash",
    }:
        raise ValueError("Unsupported lookup context")
    session.execute(
        text(f"SELECT set_config('{setting}', :value, true)"),
        {"value": value},
    )


def create_bootstrap_engine():
    database_url = os.environ.get(
        "SENTINEL_SERVER_BOOTSTRAP_DATABASE_URL", ""
    ).strip()
    if not database_url:
        raise RuntimeError(
            "Set SENTINEL_SERVER_BOOTSTRAP_DATABASE_URL for initial owner setup"
        )
    if make_url(database_url).get_backend_name() != "postgresql":
        raise ValueError("Initial owner bootstrap requires PostgreSQL")
    engine = create_engine(database_url, pool_pre_ping=True)
    _verify_rls_role(engine, require_bypass=True)
    return engine


def _verify_rls_role(engine, *, require_bypass: bool) -> None:
    try:
        with engine.connect() as connection:
            row = connection.execute(
                text(
                    "SELECT rolsuper OR rolbypassrls "
                    "FROM pg_roles WHERE rolname = current_user"
                )
            ).scalar_one_or_none()
    except SQLAlchemyError:
        engine.dispose()
        raise
    if row is None or bool(row) != require_bypass:
        engine.dispose()
        if require_bypass:
            raise RuntimeError("Bootstrap database role must have BYPASSRLS")
        raise RuntimeError("Organization application role must not bypass RLS")


def create_session_factory(engine):
    return sessionmaker(bind=engine, expire_on_commit=False)
