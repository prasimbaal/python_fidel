# Security design

## Implemented local controls

- Personal Edition uses the current user's local files and SQLite database.
- Persistent local inspection requires an explicit tenant ID; findings and sessions are queried by that ID.
- Phase 3 correlation context is tenant-checked before association.
- The desktop and proxy defaults remain local/loopback-oriented.

These controls do not establish remote organizational authentication or isolation. A user who can access the same Windows account/database can access local profile data.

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

Production deployment needs secret-managed database credentials, a dedicated non-owner application DB role, TLS lifecycle, backups, log redaction, rate limiting, monitoring, and security review. Do not claim production readiness before testing PostgreSQL RLS with the actual application role, TLS deployment, token revocation, and cross-tenant access cases.
