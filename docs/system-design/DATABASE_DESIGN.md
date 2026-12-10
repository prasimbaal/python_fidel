# Database design

## Current Personal Edition database (implemented)

`sentinel/tenants.py` owns a local SQLite database. The current schema contains `tenants`, `findings`, `sessions`, and `metadata`; findings/settings/history are selected by tenant ID. Phase 3 investigation context is stored in the existing finding JSON payload. Existing data remains local and no schema migration is required for Phase 3.

## Organization Edition database foundation (implemented; incomplete)

`sentinel/server/models.py` defines the organization ORM schema; `sentinel/server/migrations/versions/0001_organizational_schema.py` defines the initial PostgreSQL migration. `sentinel/server/database.py` requires PostgreSQL except when tests explicitly opt into SQLite. The migration has been rendered offline to SQL, but has not been applied to a live PostgreSQL instance. The current optional `organization-server` package extra contains only SQLAlchemy, Alembic, and Psycopg; FastAPI, Uvicorn, and Argon2 dependencies should be added with their implementation bundle.

Initial tables:

- `organizations`: canonical tenant ID, name, status, timestamps, JSON configuration/version.
- `users`: globally unique normalized email, Argon2id password hash, status and timestamps.
- `memberships`: organization/user foreign keys, role, status; unique `(organization_id, user_id)`.
- `user_sessions`: user ID, hash of opaque token, expiry, revocation and creation times.
- `invitations`: organization, normalized email, role, token hash, expiry, one-time consumption state.
- `devices`: organization, device metadata, status, credential hash, rotation and last-seen timestamps.
- `device_enrollments`: organization, one-time credential hash, expiry, creator, consumed timestamp.
- `security_events`: organization and device IDs, stable event ID, event timestamp, source, JSON payload; unique `(device_id, event_id)`.
- `central_findings`: organization/device ownership, stable finding key and JSON payload.
- `audit_events`: organization, actor, action, target, result, timestamp and request correlation ID; append-only.
- `organization_policies`: organization, version, validated policy JSON and effective timestamps.

`organization_id` is the tenant boundary. A separate server-side `tenants` table is intentionally omitted to avoid duplicating the organization identity.

## Isolation, indexes, and migration policy

Every organization-owned row has an `organization_id` and foreign key. `security_events` and `central_findings` also use composite `(organization_id, device_id)` foreign keys, preventing a record from naming a device in another organization. PostgreSQL RLS is enabled and forced by the migration, including a narrowly scoped membership read policy; writes are limited by the active organization context. `set_rls_context` uses transaction-local PostgreSQL settings and refuses calls outside a transaction. The application connection role must not own protected tables or have `BYPASSRLS`; migrations use a separate privileged role. These rules still require live PostgreSQL integration tests with the intended roles.

Organization-owned records use restrictive foreign keys rather than cascade deletion; membership, device, user, and organization lifecycle should be represented by status/revocation. The audit trigger rejects row updates and deletes. It does not by itself protect against privileged `TRUNCATE`, so production grants must deny that operation to the application role. Migrations must preserve all existing local SQLite records; the server database is separate and does not auto-import personal data. Backups and restore procedures must include schema/version checks. Rollback may reverse schema changes only when it preserves records; otherwise use forward-compatible expand/contract migrations.

The initial schema does not yet have API/service validation, authentication, permission checks, ingestion limits, or PostgreSQL integration tests.
