# Organization API design

## Status

The optional FastAPI organization backend is partially implemented. It provides user authentication, membership administration, device enrollment/revocation, heartbeat, and event ingestion. Durable desktop synchronization remains planned.

## Proposed API boundaries

- Implemented: `POST /v1/auth/login`, `POST /v1/auth/logout`, `POST /v1/auth/revoke-sessions`
- Implemented: `GET /v1/me`, `GET /v1/me/organizations`
- Implemented: `POST /v1/organizations/{org_id}/invitations`, `POST /v1/invitations/accept`
- Implemented: `GET /v1/organizations/{org_id}/members`, `PATCH` and `DELETE /v1/organizations/{org_id}/members/{user_id}`
- Implemented: `POST /v1/organizations/{organization_id}/devices/enrollments`
- Implemented: `POST /v1/devices/enroll`, `POST /v1/devices/heartbeat`, `POST /v1/devices/events`
- Implemented: `GET /v1/organizations/{organization_id}/devices`, `DELETE /v1/organizations/{organization_id}/devices/{device_id}`
- Planned: tenant-scoped event/finding/policy/audit read endpoints with explicit permissions and pagination.

User endpoints use short-lived, opaque bearer sessions; device endpoints use a distinct revocable device credential. Enrollment tokens expire after 30 minutes and are single-use. Only hashes are persisted; the raw enrollment/device tokens are returned once. Credentials are never accepted in query parameters or logged. The `v1` event request accepts 1-100 normalized observations with 64-character event hashes and timezone-aware observation times. Per-kind scalar allowlists reject unknown/sensitive fields, including command-line arguments; each event payload is limited to 8 KiB. The response reports accepted and duplicate counts, and event ownership derives from the authenticated device rather than request data.

The service layer owns membership/role decisions, owner protections, device enrollment, and device revocation. API handlers validate transport data, resolve user/device principals independently, call services, and map expected errors. Login throttling is persisted using hashed account/source keys; bodies are capped at 1 MiB. User sessions, invitation tokens, device enrollment tokens, and device credentials are opaque and stored only as hashes. Server startup defaults to loopback; a remote listener requires explicit TLS certificate and key. Forwarded headers are not trusted.

Invitation creation returns the one-time token to the authorized administrator in the response; no email-delivery service exists yet. The administrator must deliver it through an approved channel. Member listings expose user IDs and roles, not other members' email addresses.

Member listing uses `limit` (default 100, maximum 500) and `offset` (maximum 1,000,000) pagination.

## Running the optional server

Install the extra, configure PostgreSQL and distinct database roles, apply migrations using the migration role, and bootstrap the first owner with a `BYPASSRLS` bootstrap role:

```powershell
python -m pip install -e ".[organization-server]"
$env:SENTINEL_SERVER_DATABASE_URL = "postgresql+psycopg://migration-role@localhost/sentinel"
python -m alembic upgrade head
$env:SENTINEL_SERVER_BOOTSTRAP_DATABASE_URL = "postgresql+psycopg://bootstrap-role@localhost/sentinel"
python -m sentinel.server.bootstrap
$env:SENTINEL_SERVER_DATABASE_URL = "postgresql+psycopg://app-role@localhost/sentinel"
python -m sentinel.server
```

The app role must not have `BYPASSRLS`; the migration and bootstrap roles are privileged and must not be used by the running API. The listener defaults to `127.0.0.1:8765`. Remote binding requires `SENTINEL_SERVER_HOST`, `SENTINEL_SERVER_TLS_CERT`, and `SENTINEL_SERVER_TLS_KEY`. The Personal Edition remains `python -m sentinel` and does not need PostgreSQL.

Migrations were rendered offline and service/API tests use isolated SQLite. No migration has been applied to PostgreSQL; the server must not be treated as production-ready until role grants, RLS, TLS, backups, and cross-tenant integration behavior are verified against PostgreSQL. The desktop does not yet create a durable outbox or automatically call these device endpoints.
