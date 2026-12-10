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
    from sentinel.server.devices import (
        authenticate_device_token,
        ingest_device_events,
    )
    from sentinel.server.models import (
        Base, Device, DeviceEnrollment, Invitation, LoginAttempt, SecurityEvent,
        Organization, User, UserSession,
    )
    from sentinel.server.permissions import PermissionDenied
    from sentinel.server.services import (
        InvalidInvitation,
        InvalidDeviceEnrollment,
        ResourceConflict,
        ResourceNotFound,
        accept_invitation,
        change_member_role,
        consume_device_enrollment,
        create_initial_owner,
        create_device_enrollment,
        get_my_organizations,
        invite_member,
        list_devices,
        list_members,
        revoke_device,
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

    def test_device_enrollment_credentials_and_event_ingestion_are_idempotent(self):
        with self.session.begin():
            enrollment = create_device_enrollment(
                self.session,
                self.owner_session.principal,
                self.organization_id,
            )
        with self.session.begin():
            stored_enrollment = self.session.get(
                DeviceEnrollment, enrollment.enrollment_id
            )
            self.assertEqual(stored_enrollment.token_hash, hash_token(enrollment.token))
            self.assertNotEqual(stored_enrollment.token_hash, enrollment.token)
            device = consume_device_enrollment(
                self.session,
                enrollment.token,
                name="Endpoint 01",
                operating_system="Windows",
                application_version="0.3.0",
            )
        with self.session.begin():
            stored_device = self.session.get(Device, device.device_id)
            self.assertEqual(
                stored_device.credential_hash, hash_token(device.credential)
            )
            self.assertNotEqual(
                stored_device.credential_hash, device.credential
            )
            principal = authenticate_device_token(
                self.session, device.credential
            )
            self.assertEqual(principal.device_id, device.device_id)
            event = {
                "event_id": "a" * 64,
                "kind": "proxy",
                "subject": "example.test",
                "source": "sentinel.proxy",
                "observed_at": datetime.now(timezone.utc),
                "data": {
                    "http": True,
                    "cleartext_auth": False,
                    "http_host": "example.test",
                    "encrypted": False,
                },
            }
            result = ingest_device_events(self.session, principal, [event, event])
            self.assertEqual(result.accepted, 1)
            self.assertEqual(result.duplicates, 1)
        with self.session.begin():
            stored_events = self.session.scalars(
                select(SecurityEvent).where(
                    SecurityEvent.device_id == device.device_id
                )
            ).all()
            self.assertEqual(len(stored_events), 1)
            self.assertEqual(stored_events[0].payload["kind"], "proxy")
            self.assertEqual(
                stored_events[0].payload["data"]["http_host"], "example.test"
            )
            self.assertEqual(
                len(list_devices(
                    self.session,
                    self.owner_session.principal,
                    self.organization_id,
                )),
                1,
            )
            organization = self.session.get(Organization, self.organization_id)
            organization.status = "suspended"
        with self.session.begin():
            self.assertIsNone(
                authenticate_device_token(self.session, device.credential)
            )
        with self.session.begin():
            organization = self.session.get(Organization, self.organization_id)
            organization.status = "active"
        with self.session.begin():
            revoke_device(
                self.session,
                self.owner_session.principal,
                self.organization_id,
                device.device_id,
            )
        with self.session.begin():
            self.assertIsNone(
                authenticate_device_token(self.session, device.credential)
            )
        with self.assertRaises(InvalidDeviceEnrollment):
            with self.session.begin():
                consume_device_enrollment(
                    self.session,
                    enrollment.token,
                    name="Endpoint 01",
                    operating_system="Windows",
                    application_version="0.3.0",
                )

    def test_device_enrollment_is_expiring_authorized_and_payload_privacy_bounded(self):
        now = datetime.now(timezone.utc)
        with self.session.begin():
            enrollment = create_device_enrollment(
                self.session,
                self.owner_session.principal,
                self.organization_id,
                now=now,
            )
        with self.assertRaises(InvalidDeviceEnrollment):
            with self.session.begin():
                consume_device_enrollment(
                    self.session,
                    enrollment.token,
                    name="Endpoint 01",
                    operating_system="Windows",
                    application_version="0.3.0",
                    now=now + timedelta(minutes=31),
                )
        with self.session.begin():
            invitation = invite_member(
                self.session,
                self.owner_session.principal,
                self.organization_id,
                email="analyst@example.test",
                role="analyst",
            )
        with self.session.begin():
            analyst = accept_invitation(
                self.session,
                invitation.token,
                password="a-strong-analyst-password",
            )
        with self.assertRaises(PermissionDenied):
            with self.session.begin():
                create_device_enrollment(
                    self.session,
                    analyst.principal,
                    self.organization_id,
                )
        with self.session.begin():
            device = consume_device_enrollment(
                self.session,
                enrollment.token,
                name="Endpoint 01",
                operating_system="Windows",
                application_version="0.3.0",
            )
        with self.session.begin():
            principal = authenticate_device_token(
                self.session, device.credential
            )
            event = {
                "event_id": "b" * 64,
                "kind": "process",
                "subject": "pid:123",
                "source": "psutil.process_iter",
                "observed_at": now,
                "data": {"command_line": "sensitive argument"},
            }
            with self.assertRaisesRegex(ValueError, "unsupported or sensitive"):
                ingest_device_events(self.session, principal, [event])
            oversized_event = {
                **event,
                "event_id": "d" * 64,
                "data": {
                    "name": "n" * 4096,
                    "path": "p" * 4096,
                    "parent_name": "p" * 4096,
                },
            }
            with self.assertRaisesRegex(ValueError, "size limit"):
                ingest_device_events(
                    self.session, principal, [oversized_event]
                )
            with self.assertRaisesRegex(ValueError, "between 1 and 100"):
                ingest_device_events(
                    self.session, principal, [event] * 101
                )

    def test_api_exposes_auth_contract_and_remote_binds_require_tls(self):
        app = create_app(sessionmaker(bind=self.engine, expire_on_commit=False))
        paths = app.openapi()["paths"]
        self.assertIn("/v1/auth/login", paths)
        self.assertIn("/v1/auth/logout", paths)
        self.assertIn("/v1/organizations/{organization_id}/members", paths)
        self.assertIn("/v1/organizations/{organization_id}/devices/enrollments", paths)
        self.assertIn("/v1/devices/enroll", paths)
        self.assertIn("/v1/devices/events", paths)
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

    def test_api_device_enrollment_ingestion_and_revocation(self):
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
            organization_id = create_initial_owner(
                api_session,
                organization_name="Device API Test",
                email="device-owner@example.test",
                password="a-strong-device-owner-password",
            )
        app = create_app(sessionmaker(bind=api_engine, expire_on_commit=False))
        login = asyncio.run(_asgi_request(
            app,
            method="POST",
            path="/v1/auth/login",
            body=json.dumps({
                "email": "device-owner@example.test",
                "password": "a-strong-device-owner-password",
            }).encode(),
        ))
        user_token = json.loads(login["body"])["access_token"]
        enrollment_response = asyncio.run(_asgi_request(
            app,
            method="POST",
            path=f"/v1/organizations/{organization_id}/devices/enrollments",
            headers={"authorization": f"Bearer {user_token}"},
        ))
        self.assertEqual(enrollment_response["status"], 201)
        enrollment_token = json.loads(enrollment_response["body"])["token"]
        enrolled = asyncio.run(_asgi_request(
            app,
            method="POST",
            path="/v1/devices/enroll",
            body=json.dumps({
                "token": enrollment_token,
                "name": "Endpoint 01",
                "operating_system": "Windows",
                "application_version": "0.3.0",
            }).encode(),
        ))
        self.assertEqual(enrolled["status"], 201)
        enrollment_body = json.loads(enrolled["body"])
        device_id = enrollment_body["device_id"]
        device_token = enrollment_body["device_credential"]
        event_payload = {
            "events": [{
                "event_id": "c" * 64,
                "kind": "proxy",
                "subject": "example.test",
                "source": "sentinel.proxy",
                "observed_at": datetime.now(timezone.utc).isoformat(),
                "data": {
                    "http": True,
                    "cleartext_auth": False,
                    "http_host": "example.test",
                    "encrypted": False,
                },
            }]
        }
        event_response = asyncio.run(_asgi_request(
            app,
            method="POST",
            path="/v1/devices/events",
            headers={"authorization": f"Bearer {device_token}"},
            body=json.dumps(event_payload).encode(),
        ))
        self.assertEqual(event_response["status"], 202)
        self.assertEqual(json.loads(event_response["body"]), {"accepted": 1, "duplicates": 0})
        duplicate_response = asyncio.run(_asgi_request(
            app,
            method="POST",
            path="/v1/devices/events",
            headers={"authorization": f"Bearer {device_token}"},
            body=json.dumps(event_payload).encode(),
        ))
        self.assertEqual(
            json.loads(duplicate_response["body"]),
            {"accepted": 0, "duplicates": 1},
        )
        invalid_payload = json.loads(json.dumps(event_payload))
        invalid_payload["events"][0]["data"]["command_line"] = "private argument"
        rejected = asyncio.run(_asgi_request(
            app,
            method="POST",
            path="/v1/devices/events",
            headers={"authorization": f"Bearer {device_token}"},
            body=json.dumps(invalid_payload).encode(),
        ))
        self.assertEqual(rejected["status"], 422)
        with Session(api_engine) as api_session:
            stored_device = api_session.get(Device, device_id)
            stored_events = api_session.scalars(select(SecurityEvent)).all()
            self.assertEqual(stored_device.credential_hash, hash_token(device_token))
            self.assertEqual(len(stored_events), 1)

        device_list = asyncio.run(_asgi_request(
            app,
            method="GET",
            path=f"/v1/organizations/{organization_id}/devices",
            headers={"authorization": f"Bearer {user_token}"},
        ))
        self.assertEqual(device_list["status"], 200)
        self.assertNotIn("credential_hash", device_list["body"].decode())
        revoked = asyncio.run(_asgi_request(
            app,
            method="DELETE",
            path=f"/v1/organizations/{organization_id}/devices/{device_id}",
            headers={"authorization": f"Bearer {user_token}"},
        ))
        self.assertEqual(revoked["status"], 204)
        heartbeat = asyncio.run(_asgi_request(
            app,
            method="POST",
            path="/v1/devices/heartbeat",
            headers={"authorization": f"Bearer {device_token}"},
        ))
        self.assertEqual(heartbeat["status"], 401)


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
