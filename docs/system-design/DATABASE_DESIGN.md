# Database design

## Current Personal Edition database (implemented)

`sentinel/tenants.py` owns a local SQLite database. The current schema contains `tenants`, `findings`, `sessions`, and `metadata`; findings/settings/history are selected by tenant ID. Phase 3 investigation context is stored in the existing finding JSON payload. Existing data remains local and no schema migration is required for Phase 3.

## Organization Edition database foundation (implemented; incomplete)

`sentinel/server/models.py` defines the organization ORM schema; revisions 0001-0003 define the PostgreSQL schema and exact authentication lookup policies. The migrations have been rendered offline to SQL, but have not been applied to a live PostgreSQL instance. The optional `organization-server` extra contains SQLAlchemy, Alembic, Psycopg, FastAPI, Uvicorn, and Argon2.

Initial tables:

- `organizations`: canonical tenant ID, name, status, timestamps, JSON configuration/version.
- `users`: globally unique normalized email, Argon2id password hash, status and timestamps.
- `memberships`: organization/user foreign keys, role, status; unique `(organization_id, user_id)`.
- `user_sessions`: user ID, hash of opaque token, expiry, revocation and creation times.
- `login_attempts`: pseudonymous email/source keys, bounded failure window and lock expiry; rows older than 24 hours are pruned on login requests.
- `invitations`: organization, normalized email, role, token hash, expiry, one-time consumption state.
- `devices`: organization, device metadata, status, credential hash, rotation and last-seen timestamps.
- `device_enrollments`: organization, one-time credential hash, expiry, creator, consumed timestamp.
- `security_events`: organization and device IDs, stable event ID, event timestamp, source, JSON payload; unique `(device_id, event_id)`.
- `central_findings`: organization/device ownership, stable finding key and JSON payload.
- `audit_events`: organization, actor, action, target, result, timestamp and request correlation ID; append-only.
- `organization_policies`: organization, version, validated policy JSON and effective timestamps.

`organization_id` is the tenant boundary. A separate server-side `tenants` table is intentionally omitted to avoid duplicating the organization identity. Revision 0003 adds SELECT-only RLS lookup policies for exact device enrollment-token and device-credential hashes; organization writes still require the transaction-local organization scope.

## Isolation, indexes, and migration policy

Every organization-owned row has an `organization_id` and foreign key. `security_events` and `central_findings` also use composite `(organization_id, device_id)` foreign keys, preventing a record from naming a device in another organization. PostgreSQL RLS is enabled and forced by the migrations. User and invitation/session lookups require transaction-local exact-email/token scope; membership reads are limited to the caller's memberships; writes require the selected organization. `set_rls_context` clears lookup scopes and refuses calls outside a transaction. Server startup verifies that its role does not have `BYPASSRLS`; one-time owner bootstrap separately requires a `BYPASSRLS` role. These rules still require live PostgreSQL integration tests with the intended roles.

Organization-owned records use restrictive foreign keys rather than cascade deletion; membership, device, user, and organization lifecycle should be represented by status/revocation. The audit trigger rejects row updates and deletes. It does not by itself protect against privileged `TRUNCATE`, so production grants must deny that operation to the application role. Organization migrations are forward-only and reject downgrade attempts to avoid dropping data. Migrations must preserve all existing local SQLite records; the server database is separate and does not auto-import personal data. Backups and restore procedures must include schema/version checks. Use forward-compatible expand/contract migrations for future changes.

The API/service layer implements user authentication, membership RBAC, invitation handling, device enrollment/revocation, heartbeat, and bounded/idempotent event ingestion, with a 1 MiB request-body cap. Personal SQLite is unchanged. A durable local outbox, PostgreSQL integration tests, and application-role GRANT provisioning remain outstanding.
