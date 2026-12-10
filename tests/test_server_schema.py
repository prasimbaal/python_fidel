from importlib import import_module
import unittest

try:
    from sqlalchemy import create_engine, event
    from sqlalchemy.exc import IntegrityError
    from sqlalchemy.orm import Session
    from sentinel.server.database import create_server_engine, set_rls_context
    from sentinel.server.models import (
        Base, Device, Membership, Organization, SecurityEvent, User,
    )
    HAS_SERVER_DEPS = True
except ModuleNotFoundError as error:
    if error.name != "sqlalchemy":
        raise
    HAS_SERVER_DEPS = False


@unittest.skipUnless(HAS_SERVER_DEPS, "organization-server extra not installed")
class OrganizationSchemaTests(unittest.TestCase):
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
        self.organization = Organization(name="Example", status="active")
        self.user = User(
            email="owner@example.test", email_normalized="owner@example.test",
            password_hash="argon2id-test-hash",
        )
        self.session.add_all([self.organization, self.user])
        self.session.commit()

    def test_membership_is_unique_per_organization_and_user(self):
        self.session.add(Membership(
            organization_id=self.organization.id, user_id=self.user.id, role="owner",
        ))
        self.session.commit()
        self.session.add(Membership(
            organization_id=self.organization.id, user_id=self.user.id, role="analyst",
        ))
        with self.assertRaises(IntegrityError):
            self.session.commit()
        self.session.rollback()

    def test_role_and_status_constraints_reject_invalid_values(self):
        membership = Membership(
            organization_id=self.organization.id, user_id=self.user.id, role="superuser",
        )
        self.session.add(membership)
        with self.assertRaises(IntegrityError):
            self.session.commit()
        self.session.rollback()

    def test_device_event_cannot_cross_organization_boundary(self):
        other_organization = Organization(name="Other", status="active")
        device = Device(
            organization_id=self.organization.id,
            name="Endpoint",
            operating_system="Windows",
            application_version="0.2.0",
            credential_hash="a" * 64,
        )
        self.session.add_all([other_organization, device])
        self.session.commit()
        self.session.add(SecurityEvent(
            organization_id=other_organization.id,
            device_id=device.id,
            event_id="event-1",
            source="test",
            observed_at=self.organization.created_at,
            payload={},
        ))
        with self.assertRaises(IntegrityError):
            self.session.commit()
        self.session.rollback()

    def test_server_engine_rejects_sqlite_outside_test_mode(self):
        with self.assertRaisesRegex(ValueError, "requires PostgreSQL"):
            create_server_engine("sqlite://")
        engine = create_server_engine("sqlite://", allow_sqlite_for_tests=True)
        engine.dispose()

    def test_rls_context_requires_transaction_and_is_a_sqlite_test_noop(self):
        with self.assertRaisesRegex(RuntimeError, "active transaction"):
            set_rls_context(
                self.session, user_id=self.user.id,
                organization_id=self.organization.id,
            )
        with self.session.begin():
            set_rls_context(
                self.session, user_id=self.user.id,
                organization_id=self.organization.id,
            )

    def test_schema_migrations_refuse_destructive_downgrades(self):
        revisions = (
            "0001_organizational_schema",
            "0002_auth_lookup_context",
            "0003_device_lookup_context",
        )
        for revision in revisions:
            try:
                migration = import_module(
                    f"sentinel.server.migrations.versions.{revision}"
                )
            except ModuleNotFoundError as error:
                if error.name == "alembic":
                    self.skipTest("Alembic is not installed")
                raise
            with self.subTest(revision=revision):
                with self.assertRaisesRegex(RuntimeError, "forward-only"):
                    migration.downgrade()


if __name__ == "__main__":
    unittest.main()
