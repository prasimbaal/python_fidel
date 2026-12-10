# Database design

## Current Personal Edition database (implemented)

`sentinel/tenants.py` owns a local SQLite database. The current schema contains `tenants`, `findings`, `sessions`, and `metadata`; findings/settings/history are selected by tenant ID. Phase 3 investigation context is stored in the existing finding JSON payload. Existing data remains local and no schema migration is required for Phase 3.

## Organization Edition database (planned)

Use PostgreSQL through SQLAlchemy 2 and versioned Alembic migrations. The server must require an explicit PostgreSQL connection URL and must not silently use Personal Edition SQLite.

Initial tables:

- `organizations`: canonical tenant ID, name, status, timestamps, JSON configuration/version.
- `users`: globally unique normalized email, Argon2id password hash, status and timestamps.
- `memberships`: organization/user foreign keys, role, status; unique `(organization_id, user_id)`.
- `user_sessions`: user ID, hash of opaque token, expiry, revocation and creation times.
- `invitations`: organization, normalized email, role, token hash, expiry, one-time consumption state.
- `devices`: organization, device metadata, status, credential hash, rotation and last-seen timestamps.
- `device_enrollments`: organization, one-time credential hash, expiry, creator, consumed timestamp.
- `events`: organization and device IDs, stable event ID, event timestamp, source, bounded JSON payload; unique `(device_id, event_id)`.
- `findings`: organization/device ownership, stable finding key and bounded payload.
- `audit_events`: organization, actor, action, target, result, timestamp and request correlation ID; append-only.
- `organization_policies`: organization, version, validated policy JSON and effective timestamps.

`organization_id` is the tenant boundary. A separate server-side `tenants` table is intentionally omitted to avoid duplicating the organization identity.

## Isolation, indexes, and migration policy

Every organization-owned row has a non-null `organization_id` and foreign key. Services always query/update through a verified organization scope. PostgreSQL RLS provides a second enforcement layer using transaction-local organization context. The application connection role must not own protected tables or have `BYPASSRLS`; migrations use a separate privileged role. Index `(organization_id, created_at)`/event-time and unique idempotency keys.

Migrations must preserve all existing local SQLite records; the server database is separate and does not auto-import personal data. Backups and restore procedures must include schema/version checks. Rollback may reverse schema changes only when it preserves records; otherwise use forward-compatible expand/contract migrations.

No Organization Edition tables or migrations are implemented yet.
