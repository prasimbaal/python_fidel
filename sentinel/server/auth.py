"""User password authentication and revocable opaque sessions."""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from sqlalchemy import case, delete
from sqlalchemy.dialects.postgresql import insert as postgres_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from .database import (
    clear_login_lookup_context,
    set_rls_context,
    set_login_lookup_context,
    set_session_lookup_context,
)
from .models import LoginAttempt, User, UserSession, utc_now

PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 256
SESSION_LIFETIME = timedelta(hours=12)
LOGIN_WINDOW = timedelta(minutes=15)
LOGIN_LOCKOUT = timedelta(minutes=15)
LOGIN_ATTEMPT_RETENTION = timedelta(days=1)
MAX_LOGIN_FAILURES = 5

_password_hasher = PasswordHasher()
_dummy_password_hash = _password_hasher.hash(secrets.token_urlsafe(32))


@dataclass(frozen=True)
class Principal:
    user_id: str
    email: str
    session_id: str


@dataclass(frozen=True)
class IssuedSession:
    access_token: str
    expires_at: datetime
    principal: Principal


def normalize_email(email: str) -> str:
    normalized = email.strip().casefold()
    if len(normalized) > 254 or normalized.count("@") != 1:
        raise ValueError("A valid email address is required")
    local, domain = normalized.split("@")
    if not local or not domain or "." not in domain:
        raise ValueError("A valid email address is required")
    return normalized


def hash_password(password: str) -> str:
    _validate_password(password)
    return _password_hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _password_hasher.verify(password_hash, password)
    except VerificationError:
        return False


def authenticate_password(
    session: Session,
    email: str,
    password: str,
    *,
    source_key: str = "local",
    now: datetime | None = None,
) -> IssuedSession | None:
    normalized_email = normalize_email(email)
    if not source_key or len(source_key) > 64:
        raise ValueError("Invalid authentication source key")
    current_time = _as_utc(now) if now else utc_now()
    session.execute(
        delete(LoginAttempt).where(
            LoginAttempt.window_started_at
            < current_time - LOGIN_ATTEMPT_RETENTION
        ).execution_options(synchronize_session=False)
    )
    email_key = hash_token(normalized_email)
    attempt = session.get(
        LoginAttempt, (email_key, source_key), populate_existing=True
    )
    locked_until = _as_utc(attempt.locked_until) if attempt else None
    if locked_until and locked_until > current_time:
        verify_password(_dummy_password_hash, _safe_password(password))
        return None

    set_login_lookup_context(session, normalized_email)
    user = session.query(User).filter_by(email_normalized=normalized_email).one_or_none()
    clear_login_lookup_context(session)
    if user is None:
        verify_password(_dummy_password_hash, _safe_password(password))
        _record_failure(session, email_key, source_key, current_time)
        return None

    valid_password = verify_password(user.password_hash, _safe_password(password))
    if not valid_password or user.status != "active" or not _password_length_valid(password):
        _record_failure(session, email_key, source_key, current_time)
        return None

    if _password_hasher.check_needs_rehash(user.password_hash):
        user.password_hash = _password_hasher.hash(password)
    if attempt:
        session.delete(attempt)
    return issue_session(session, user, now=current_time)


def authenticate_token(
    session: Session, access_token: str, *, now: datetime | None = None
) -> Principal | None:
    if not access_token or len(access_token) > 128:
        return None
    current_time = _as_utc(now) if now else utc_now()
    token_hash = hash_token(access_token)
    set_session_lookup_context(session, token_hash)
    user_session = (
        session.query(UserSession).filter_by(token_hash=token_hash).one_or_none()
    )
    if user_session is None or user_session.revoked_at is not None:
        return None
    if _as_utc(user_session.expires_at) <= current_time:
        return None

    set_rls_context(
        session, user_id=user_session.user_id, organization_id=None
    )
    user = session.get(User, user_session.user_id)
    if user is None or user.status != "active":
        return None
    user_session.last_used_at = current_time
    return Principal(user.id, user.email, user_session.id)


def issue_session(
    session: Session, user: User, *, now: datetime | None = None
) -> IssuedSession:
    current_time = _as_utc(now) if now else utc_now()
    access_token = secrets.token_urlsafe(32)
    expires_at = current_time + SESSION_LIFETIME
    set_rls_context(session, user_id=user.id, organization_id=None)
    user_session = UserSession(
        user_id=user.id,
        token_hash=hash_token(access_token),
        created_at=current_time,
        expires_at=expires_at,
    )
    user.last_login_at = current_time
    session.add(user_session)
    session.flush()
    return IssuedSession(
        access_token,
        expires_at,
        Principal(user.id, user.email, user_session.id),
    )


def revoke_session(session: Session, principal: Principal, *, now=None) -> None:
    set_rls_context(session, user_id=principal.user_id, organization_id=None)
    session.query(UserSession).filter_by(
        id=principal.session_id,
        user_id=principal.user_id,
        revoked_at=None,
    ).update({"revoked_at": now or utc_now()}, synchronize_session=False)


def revoke_all_sessions(session: Session, user_id: str, *, now=None) -> None:
    set_rls_context(session, user_id=user_id, organization_id=None)
    session.query(UserSession).filter_by(
        user_id=user_id, revoked_at=None
    ).update({"revoked_at": now or utc_now()}, synchronize_session=False)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _record_failure(
    session: Session, email_key: str, source_key: str, now: datetime
) -> None:
    dialect = session.get_bind().dialect.name
    if dialect == "postgresql":
        insert = postgres_insert
    elif dialect == "sqlite":
        insert = sqlite_insert
    else:
        raise RuntimeError(f"Unsupported login-attempt database: {dialect}")

    statement = insert(LoginAttempt).values(
        email_key=email_key,
        source_key=source_key,
        window_started_at=now,
        failed_attempts=1,
        locked_until=None,
    )
    expired_window = LoginAttempt.window_started_at <= now - LOGIN_WINDOW
    next_failure_count = case(
        (expired_window, 1),
        else_=LoginAttempt.failed_attempts + 1,
    )
    statement = statement.on_conflict_do_update(
        index_elements=[LoginAttempt.email_key, LoginAttempt.source_key],
        set_={
            "window_started_at": case(
                (expired_window, now),
                else_=LoginAttempt.window_started_at,
            ),
            "failed_attempts": next_failure_count,
            "locked_until": case(
                (next_failure_count >= MAX_LOGIN_FAILURES, now + LOGIN_LOCKOUT),
                else_=None,
            ),
        },
    )
    session.execute(statement)


def _validate_password(password: str) -> None:
    if not _password_length_valid(password):
        raise ValueError(
            f"Password must be between {PASSWORD_MIN_LENGTH} and "
            f"{PASSWORD_MAX_LENGTH} characters"
        )


def _password_length_valid(password: str) -> bool:
    return (
        isinstance(password, str)
        and PASSWORD_MIN_LENGTH <= len(password) <= PASSWORD_MAX_LENGTH
    )


def _safe_password(password: str) -> str:
    if not isinstance(password, str):
        return ""
    return password[:PASSWORD_MAX_LENGTH]


def _as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)
