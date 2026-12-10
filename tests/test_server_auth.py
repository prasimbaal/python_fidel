import asyncio
import json
import unittest
from datetime import datetime, timedelta, timezone

try:
    from sqlalchemy import create_engine, event, select
    from sqlalchemy.pool import StaticPool
    from sqlalchemy.orm import Session, sessionmaker
    from sentinel.server.api import _listener_requires_tls, create_app
    from sentinel.server.auth import (
        authenticate_password,
        authenticate_token,
        hash_token,
        revoke_session,
    )
    from sentinel.server.models import (
        Base, Invitation, LoginAttempt, User, UserSession,
    )
    from sentinel.server.permissions import PermissionDenied
    from sentinel.server.services import (
        InvalidInvitation,
        ResourceConflict,
        ResourceNotFound,
        accept_invitation,
        change_member_role,
        create_initial_owner,
        get_my_organizations,
        invite_member,
        list_members,
        revoke_member,
    )
    HAS_SERVER_DEPS = True
except ModuleNotFoundError as error:
    if error.name not in {"sqlalchemy", "argon2", "fastapi"}:
        raise
    HAS_SERVER_DEPS = False


@unittest.skipUnless(HAS_SERVER_DEPS, "organization-server extra not installed")
class OrganizationAuthTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://")
        self.addCleanup(self.engine.dispose)
        event.listen(
            self.engine,
            "connect",
            lambda connection, _: connection.execute("PRAGMA foreign_keys=ON"),
        )
        Base.metadata.create_all(self.engine)
        self.session = Session(self.engine, expire_on_commit=False)
        self.addCleanup(self.session.close)
        with self.session.begin():
            self.organization_id = create_initial_owner(
                self.session,
                organization_name="Example Organization",
                email="Owner@Example.test",
                password="a-strong-owner-password",
            )
        with self.session.begin():
            self.owner = self.session.scalar(
                select(User).where(User.email_normalized == "owner@example.test")
            )
        with self.session.begin():
            self.owner_session = authenticate_password(
                self.session, "OWNER@example.test", "a-strong-owner-password"
            )

    def test_password_auth_uses_argon2_and_persists_only_session_hash(self):
        self.assertIsNotNone(self.owner_session)
        with self.session.begin():
            stored_session = self.session.get(
                UserSession,
                self.owner_session.principal.session_id,
            )
            self.assertEqual(stored_session.token_hash, hash_token(self.owner_session.access_token))
            self.assertNotEqual(stored_session.token_hash, self.owner_session.access_token)
            self.assertTrue(self.owner.password_hash.startswith("$argon2id$"))

    def test_invalid_passwords_trigger_persistent_lockout(self):
        now = datetime.now(timezone.utc)
        for _ in range(5):
            with self.session.begin():
                result = authenticate_password(
                    self.session,
                    "owner@example.test",
                    "incorrect-password",
                    now=now,
                )
                self.assertIsNone(result)
        with self.session.begin():
            attempt = self.session.get(
                LoginAttempt,
                (hash_token("owner@example.test"), "local"),
                populate_existing=True,
            )
            self.assertEqual(attempt.failed_attempts, 5)
            self.assertGreater(
                attempt.locked_until.replace(tzinfo=timezone.utc), now
            )
            result = authenticate_password(
                self.session,
                "owner@example.test",
                "a-strong-owner-password",
                now=now + timedelta(minutes=1),
            )
            self.assertIsNone(result)
        with self.session.begin():
            other_source = authenticate_password(
                self.session,
                "owner@example.test",
                "a-strong-owner-password",
                source_key="different-source",
                now=now + timedelta(minutes=1),
            )
            self.assertIsNotNone(other_source)
        with self.session.begin():
            unlocked = authenticate_password(
                self.session,
                "owner@example.test",
                "a-strong-owner-password",
                now=now + timedelta(minutes=16),
            )
            self.assertIsNotNone(unlocked)

    def test_expired_and_revoked_bearer_sessions_are_rejected(self):
        with self.session.begin():
            principal = authenticate_token(
                self.session,
                self.owner_session.access_token,
                now=self.owner_session.expires_at + timedelta(seconds=1),
            )
            self.assertIsNone(principal)
        with self.session.begin():
            principal = authenticate_token(
                self.session, self.owner_session.access_token
            )
            self.assertIsNotNone(principal)
            revoke_session(self.session, principal)
        with self.session.begin():
            self.assertIsNone(
                authenticate_token(self.session, self.owner_session.access_token)
            )

    def test_invitation_is_hashed_single_use_and_assigns_membership(self):
        with self.session.begin():
            invitation = invite_member(
                self.session,
                self.owner_session.principal,
                self.organization_id,
                email="analyst@example.test",
                role="analyst",
            )
        with self.session.begin():
            stored = self.session.get(Invitation, invitation.invitation_id)
            self.assertEqual(stored.token_hash, hash_token(invitation.token))
            self.assertNotEqual(stored.token_hash, invitation.token)
            accepted = accept_invitation(
                self.session,
                invitation.token,
                password="a-strong-analyst-password",
            )
        self.assertEqual(accepted.principal.email, "analyst@example.test")
        with self.session.begin():
            member_page = list_members(
                self.session,
                self.owner_session.principal,
                self.organization_id,
                limit=1,
                offset=1,
            )
            self.assertEqual(len(member_page), 1)
        with self.session.begin():
            organizations = get_my_organizations(self.session, accepted.principal)
            self.assertEqual(len(organizations), 1)
            self.assertEqual(organizations[0].role, "analyst")
        with self.assertRaises(InvalidInvitation):
            with self.session.begin():
                accept_invitation(
                    self.session,
                    invitation.token,
                    password="a-strong-analyst-password",
                )
        with self.assertRaises(PermissionDenied):
            with self.session.begin():
                invite_member(
                    self.session,
                    accepted.principal,
                    self.organization_id,
                    email="other@example.test",
                    role="user",
                )
        with self.session.begin():
            change_member_role(
                self.session,
                self.owner_session.principal,
                self.organization_id,
                accepted.principal.user_id,
                role="owner",
            )
        with self.session.begin():
            revoke_member(
                self.session,
                self.owner_session.principal,
                self.organization_id,
                accepted.principal.user_id,
            )
        with self.session.begin():
            renewed_invitation = invite_member(
                self.session,
                self.owner_session.principal,
                self.organization_id,
                email="analyst@example.test",
                role="analyst",
            )
        with self.session.begin():
            renewed_session = accept_invitation(
                self.session,
                renewed_invitation.token,
                password="a-strong-analyst-password",
            )
        with self.session.begin():
            organizations = get_my_organizations(
                self.session, renewed_session.principal
            )
            self.assertEqual(organizations[0].role, "analyst")

    def test_last_active_owner_cannot_be_revoked_and_nonmember_cannot_read(self):
        with self.assertRaises(ResourceConflict):
            with self.session.begin():
                revoke_member(
                    self.session,
                    self.owner_session.principal,
                    self.organization_id,
                    self.owner.id,
                )
        with self.assertRaises(ResourceConflict):
            with self.session.begin():
                change_member_role(
                    self.session,
                    self.owner_session.principal,
                    self.organization_id,
                    self.owner.id,
                    role="admin",
                )
        with self.assertRaises(ResourceNotFound):
            with self.session.begin():
                invite_member(
                    self.session,
                    self.owner_session.principal,
                    "unrelated-organization",
                    email="other@example.test",
                    role="user",
                )

    def test_api_exposes_auth_contract_and_remote_binds_require_tls(self):
        app = create_app(sessionmaker(bind=self.engine, expire_on_commit=False))
        paths = app.openapi()["paths"]
        self.assertIn("/v1/auth/login", paths)
        self.assertIn("/v1/auth/logout", paths)
        self.assertIn("/v1/organizations/{organization_id}/members", paths)
        self.assertFalse(_listener_requires_tls("127.0.0.1"))
        self.assertTrue(_listener_requires_tls("localhost"))
        self.assertTrue(_listener_requires_tls("0.0.0.0"))

    def test_api_login_me_logout_and_request_body_limit(self):
        api_engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        self.addCleanup(api_engine.dispose)
        event.listen(
            api_engine,
            "connect",
            lambda connection, _: connection.execute("PRAGMA foreign_keys=ON"),
        )
        Base.metadata.create_all(api_engine)
        with Session(api_engine) as api_session, api_session.begin():
            create_initial_owner(
                api_session,
                organization_name="API Test",
                email="api-owner@example.test",
                password="a-strong-api-owner-password",
            )

        app = create_app(sessionmaker(bind=api_engine, expire_on_commit=False))
        login = asyncio.run(_asgi_request(
            app,
            method="POST",
            path="/v1/auth/login",
            body=json.dumps({
                "email": "api-owner@example.test",
                "password": "a-strong-api-owner-password",
            }).encode(),
        ))
        self.assertEqual(login["status"], 200)
        token = json.loads(login["body"])["access_token"]

        profile = asyncio.run(_asgi_request(
            app,
            method="GET",
            path="/v1/me",
            headers={"authorization": f"Bearer {token}"},
        ))
        self.assertEqual(profile["status"], 200)
        self.assertEqual(
            json.loads(profile["body"])["email"], "api-owner@example.test"
        )

        logout = asyncio.run(_asgi_request(
            app,
            method="POST",
            path="/v1/auth/logout",
            headers={"authorization": f"Bearer {token}"},
        ))
        self.assertEqual(logout["status"], 204)
        profile_after_logout = asyncio.run(_asgi_request(
            app,
            method="GET",
            path="/v1/me",
            headers={"authorization": f"Bearer {token}"},
        ))
        self.assertEqual(profile_after_logout["status"], 401)

        oversized = asyncio.run(_asgi_request(
            app,
            method="POST",
            path="/v1/auth/login",
            body=b"x" * (1_048_577),
        ))
        self.assertEqual(oversized["status"], 413)


async def _asgi_request(app, *, method, path, body=b"", headers=None):
    raw_path = path.encode("ascii")
    request_headers = [
        (name.lower().encode("ascii"), value.encode("latin-1"))
        for name, value in (headers or {}).items()
    ]
    if body:
        request_headers.append((b"content-length", str(len(body)).encode("ascii")))
    if method in {"POST", "PATCH"} and body:
        request_headers.append((b"content-type", b"application/json"))
    messages = [{"type": "http.request", "body": body, "more_body": False}]
    response_messages = []

    async def receive():
        if messages:
            return messages.pop(0)
        return {"type": "http.disconnect"}

    async def send(message):
        response_messages.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": raw_path,
        "query_string": b"",
        "headers": request_headers,
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 80),
    }
    await app(scope, receive, send)
    status = next(
        message["status"]
        for message in response_messages
        if message["type"] == "http.response.start"
    )
    response_body = b"".join(
        message.get("body", b"")
        for message in response_messages
        if message["type"] == "http.response.body"
    )
    return {"status": status, "body": response_body}


if __name__ == "__main__":
    unittest.main()
