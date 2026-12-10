# Security design

## Implemented local controls

- Personal Edition uses the current user's local files and SQLite database.
- Persistent local inspection requires an explicit tenant ID; findings and sessions are queried by that ID.
- Phase 3 correlation context is tenant-checked before association.
- The desktop and proxy defaults remain local/loopback-oriented.

These controls do not establish remote organizational authentication or isolation. A user who can access the same Windows account/database can access local profile data.

## Organization Edition persistence controls (partially implemented)

- `sentinel/server/database.py` rejects non-PostgreSQL server URLs; SQLite is allowed only through an explicit test-only option.
- The initial Alembic migration enables and forces PostgreSQL RLS on organization-owned tables. Memberships have an additional self-membership read path, while writes still require the active organization scope.
- Security events and central findings have composite organization/device foreign keys, preventing cross-organization device references at the database layer.
- Audit rows have a database trigger rejecting update and delete operations. Application-role grants still need to exclude `TRUNCATE`.
- `set_rls_context` requires an active transaction and uses transaction-local settings. It is not authentication by itself; the API establishes the IDs only after validating a user session and membership.

## Organization Edition identity controls (implemented; PostgreSQL unverified)

- Passwords use Argon2id with a 12-character minimum; passwords are never returned or logged.
- Sessions use random bearer tokens with 12-hour expiry; only SHA-256 token hashes are persisted. Individual and all-session revocation are implemented.
- Five failed attempts within 15 minutes create a 15-minute throttle keyed by pseudonymous account and direct-client-address hashes. Rows older than 24 hours are pruned when a login request runs. Forwarded-IP headers are not trusted.
- Invitations use random hashed tokens, expire after 24 hours, are consumed once, and require the existing password when adding an existing account.
- Role checks execute in services. Owner cannot be invited; only owners can change another owner's membership; an organization cannot lose its last active owner.
- The API exposes only organization membership/profile metadata. User rows use RLS login/self scope; membership listing does not return other users' email addresses or password hashes.
- User/session/invitation lookup contexts are transaction-local and narrowed to an exact user email or token hash. Normal app startup refuses a PostgreSQL role with `BYPASSRLS`; initial-owner bootstrap uses a distinct connection that must have `BYPASSRLS`.
- API request bodies are limited to 1 MiB. `python -m sentinel.server` binds to `127.0.0.1` by default; a non-loopback bind requires both TLS certificate and private key. No forwarded-protocol or forwarded-address header is trusted.
- Privileged membership/bootstrap operations append audit rows without credential material. Audit row updates/deletes are blocked by a database trigger.
- Device enrollment tokens expire after 30 minutes and are single-use; device credentials are independent, revocable, opaque bearers stored only as SHA-256 hashes. Device identity lookup is limited to the exact credential hash, and organization ownership comes from the device row.
- Device batches are limited to 100 events and payloads to 8 KiB per event. Per-kind scalar allowlists reject unknown fields, including command-line arguments; a `(device_id, event_id)` unique key prevents duplicate persistence.
- Personal dependencies and behavior remain independent of the optional server extra.

## Organization Edition controls (planned)

- Durable endpoint-local outbox, retry/backoff, retention limits, and desktop enrollment/synchronization UI.
- Administrative application-role grants, rate-limit deployment guidance, PostgreSQL integration tests, and TLS deployment verification.

## Deployment assumptions and open verification

Production deployment needs secret-managed database credentials, least-privilege app/migration/bootstrap roles, TLS lifecycle, backups, monitoring, and security review. The schema migration was rendered offline only; it has not been applied or tested against PostgreSQL. Do not claim production readiness before testing RLS with the actual roles, verifying grants (including no `TRUNCATE`), TLS deployment, token revocation, and cross-tenant access cases.
