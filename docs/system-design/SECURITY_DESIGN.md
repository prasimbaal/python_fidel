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
- `set_rls_context` requires an active transaction and uses transaction-local settings. It is not authentication: no request or service currently establishes the IDs from a verified principal.

## Organization Edition controls (planned)

- Argon2id password hashing; never store or log plaintext passwords.
- Opaque random access tokens; store only cryptographic hashes, with expiry and revocation.
- Separate user sessions from per-device credentials. Enrollment tokens are short-lived, single-use, hashed at rest, and exchanged for a per-device credential.
- Explicit permission checks in service/repository code; hiding UI controls is not authorization.
- Tenant scope comes from authenticated membership/device identity. URL/body tenant IDs are validated against that scope.
- PostgreSQL RLS protects every organization-owned table as defense in depth.
- Audit events append within the transaction for privileged changes and exclude secrets.
- Bound HTTP body sizes, batch sizes, queue sizes, and retries; ingestion is idempotent.
- API binds to `127.0.0.1` by default. Remote bind requires TLS certificate/key configuration. No forwarded-protocol header is trusted by default.
- Personal dependencies and behavior remain independent of the optional server extra.

## Deployment assumptions and open verification

Production deployment needs secret-managed database credentials, a dedicated non-owner application DB role, TLS lifecycle, backups, log redaction, rate limiting, monitoring, and security review. The schema migration was rendered offline only; it has not been applied or tested against PostgreSQL. Do not claim production readiness before testing RLS with the actual application role, verifying grants (including no `TRUNCATE`), TLS deployment, token revocation, and cross-tenant access cases. The global users table currently has no RLS; later authentication work must ensure ordinary request paths cannot expose password hashes.
