# Iteration 4: Phase 4 organizational multi-tenancy

**Status:** Design, persistence, authentication/RBAC, and server-side device enrollment/ingestion bundles implemented; Phase 4 remains in progress
**Current branch:** `feature/phase4-organizational-tenancy`
**Database changes:** PostgreSQL revisions 0001-0003 defined; not applied to a database. Personal SQLite is unchanged.
**Dependencies added:** Optional SQLAlchemy, Alembic, Psycopg, FastAPI, Uvicorn, and Argon2 server extra; desktop dependencies unchanged.

## Existing architecture reviewed

Phase 3 is present on `main` and its full test suite passed before this phase. The desktop currently keeps process, packet, proxy, rule, correlation, and finding logic in the shared `sentinel` package. `InspectionService` owns a tenant-scoped `CorrelationService`; `Observation`/`Finding` and investigation context are shared contracts.

Before the persistence foundation, `sentinel/tenants.py` was only a local SQLite repository: its `tenants` rows were local organization profiles, while findings, settings, and sessions used tenant IDs in scoped queries. It had no authenticated user, authorization principal, server API, organization membership, remote device identity, or server-enforced isolation. `sentinel/ui/profiles.py` and `sentinel/ui/window.py` expose local tenant selection and management; this UI is not a security boundary. `sentinel/__main__.py` starts the local desktop and current collectors. The Personal Edition remains unchanged by the current server foundation.

## Accepted design

- Preserve the current desktop and SQLite repository as the **Personal Edition** path.
- Add an optional organizational backend in a separate `sentinel.server` package. Personal installs must not import or require server packages.
- Use FastAPI for HTTP, SQLAlchemy 2 for persistence, Alembic for versioned migrations, and PostgreSQL for deployed organizational data. SQLite may be used for isolated service tests only; server startup must not silently fall back to it.
- Model one organization as one tenant security boundary. The server's `organization_id` is the canonical tenant ID; do not add a second, duplicative `Tenant` entity.
- Enforce membership and permission checks in services and repositories, with PostgreSQL Row-Level Security as defense in depth. Tenant IDs from URL/body are selectors only; authorization must derive scope from an authenticated principal and membership.
- Store passwords with Argon2id. Use revocable, expiring opaque access tokens; persist only token hashes. Keep user accounts separate from per-organization memberships and roles.
- Bind the API to loopback by default. An explicit non-loopback bind requires both a TLS certificate and private key. Do not treat a reverse-proxy header as proof of HTTPS unless a trusted-proxy policy is explicitly configured.
- Keep endpoint collection/local inspection operational offline. Remote enrollment, synchronization, and server-side behavior are optional additions, never requirements for personal use.

## Implementation bundles

1. **Persistence foundation — implemented in this iteration.** Organizational schema, migration foundation, membership/role model, and tenant-scoped database context.
2. **Authentication/RBAC — implemented in this iteration.** Session lifecycle, invitations, service-level role enforcement, owner protections, and audit records.
3. **Server device enrollment and ingestion — implemented in this iteration.** Separate device credentials, enrollment/revocation, heartbeat, bounded allowlisted event batches, and idempotent persistence.
4. Durable endpoint-local outbox, optional desktop organization integration, PostgreSQL end-to-end security tests, deployment/run documentation, and final architecture updates.

Each bundle must be independently tested and committed with directly related documentation. The initial design-only commit added no runtime code, migration, or dependency; the current persistence implementation and its incomplete status are recorded below. PostgreSQL RLS and production TLS behavior remain unverified until integration tests run against a real PostgreSQL service and TLS deployment.

## Files changed in the design iteration

- `docs/architecture/ARCHITECTURE.md` — current Personal path and planned optional Organization backend.
- `docs/architecture/COMPONENTS.md` — existing components versus planned server components.
- `docs/architecture/DATA_FLOW.md` — current local flow and planned authenticated remote flow.
- `docs/system-design/DATABASE_DESIGN.md` — current SQLite schema and planned PostgreSQL entities/isolation.
- `docs/system-design/SECURITY_DESIGN.md` — security boundaries, defaults, and planned controls.
- `docs/system-design/MULTITENANCY.md` — one-organization/one-tenant decision and isolation requirements.
- `docs/system-design/API_DESIGN.md` — planned API boundaries and authentication contracts.
- `docs/system-design/AI_DESIGN.md` — current deferred AI status and privacy boundary.
- `docs/adr/ADR-0001-organizational-backend.md` — backend, persistence, and tenant-boundary decision.
- `docs/adr/ADR-0002-device-enrollment-ingestion.md` — separate device identity, bounded event ingestion, and retry semantics.

## Persistence foundation implementation status

Implemented in the current branch:

- Optional `organization-server` dependencies and explicit server package registration.
- SQLAlchemy organization/user/membership/session/invitation/device/event/finding/policy/audit models.
- PostgreSQL-only engine configuration for non-test use and a transaction-local RLS context helper.
- An initial Alembic migration with organization RLS policies, restrictive deletion relationships, same-organization device foreign keys, and an append-only audit-row trigger.
- SQLite schema tests for basic constraints, database mode, transaction context, and cross-organization device-reference rejection.

The persistence foundation introduced in the first bundle is recorded above. The authentication/RBAC bundle adds:

- Argon2id password hashing, exact-email-scoped user lookups, 12-hour opaque sessions, logout/revoke-all, and per-account/source failed-login throttling.
- A one-time interactive bootstrap command that requires a distinct PostgreSQL `BYPASSRLS` role; the running API rejects roles with `BYPASSRLS`.
- Service-level role permissions, membership invitations/acceptance, last-owner protection, audit writes, and bounded HTTP routes.
- Migration 0002 adds lookup RLS policies and the login-throttle table. The user API does not expose other members' emails or stored password hashes.
- SQLite service/API tests for authentication, token revocation, invitations, role denial, owner protection, request-size limits, and TLS bind policy.

The authentication/device API suite passes (10 tests), the schema suite passes (6 tests), and the full regression suite passes (88 tests). Offline rendering of Alembic revisions 0001-0003 succeeds; a regression test verifies all three revisions reject destructive downgrades. Pylance reports no diagnostics in the changed Python source and test files. No live PostgreSQL migration or RLS integration test has been run. The durable local outbox and desktop integration are not implemented. This is not Phase 4 completion or production readiness.

The schema foundation, auth/RBAC, and server device API are separate bundles. The next bundle should implement the durable endpoint-local outbox and optional desktop synchronization without changing Personal Edition defaults.

## Files changed in the persistence foundation bundle

- `pyproject.toml` — optional server dependency extra and package registrations; Personal dependencies remain unchanged.
- `alembic.ini` — Alembic configuration for the server migration directory.
- `sentinel/server/__init__.py` — optional server package entry.
- `sentinel/server/database.py` — explicit PostgreSQL engine requirement and transaction-local RLS context.
- `sentinel/server/models.py` — organization persistence contracts and constraints.
- `sentinel/server/migrations/__init__.py`, `sentinel/server/migrations/versions/__init__.py` — migration package markers.
- `sentinel/server/migrations/env.py` — Alembic runtime and model metadata wiring.
- `sentinel/server/migrations/versions/0001_organizational_schema.py` — initial PostgreSQL schema, RLS, referential integrity, and audit trigger.
- `tests/test_server_schema.py` — focused schema and tenant ownership tests.
- Architecture/system-design docs listed above — implementation status and verified boundaries.

## Files changed in the authentication/RBAC bundle

- `pyproject.toml` — adds optional FastAPI, Uvicorn, and Argon2 dependencies.
- `sentinel/server/auth.py` — password verification, pseudonymous login throttling, opaque session issue/lookup/revocation.
- `sentinel/server/permissions.py` — role/permission mapping.
- `sentinel/server/services.py` — initial owner bootstrap, organization access, invitations, member roles, last-owner checks, and audit rows.
- `sentinel/server/api.py`, `sentinel/server/__main__.py` — bounded HTTP API and loopback/TLS-aware server runner.
- `sentinel/server/bootstrap.py` — privileged one-time interactive owner setup.
- `sentinel/server/database.py` — exact lookup contexts and database-role enforcement.
- `sentinel/server/models.py`, `sentinel/server/migrations/versions/0002_auth_lookup_context.py` — login-throttle persistence and authentication-related RLS.
- `tests/test_server_auth.py`, `tests/test_server_schema.py` — focused auth, invitation, owner, API, RLS-context, schema, and non-destructive migration tests.
- API, architecture, security, database, tenancy, ADR, and iteration documentation — actual route/security status and operating instructions.

## Files changed in the device-enrollment and ingestion bundle

- `sentinel/server/services.py` — user-authorized enrollment issuance, one-time consumption, device listing/revocation, and audit events.
- `sentinel/server/devices.py` — independent device-token authentication, heartbeat timestamps, strict per-kind event allowlists, payload bounds, and idempotent event insertion.
- `sentinel/server/api.py` — enrollment, device management, heartbeat, and event batch routes with separate user/device principals.
- `sentinel/server/database.py`, `sentinel/server/migrations/versions/0003_device_lookup_context.py` — transaction-local exact-token RLS lookup contexts; no tables or existing records are changed.
- `tests/test_server_auth.py`, `tests/test_server_schema.py` — token hashing, authorization, expiry, revocation, event idempotency/privacy/size, and forward-only migration coverage.
- `docs/adr/ADR-0002-device-enrollment-ingestion.md` and the architecture/API/database/security/tenancy documents — implemented device flow, trust boundaries, limits, and remaining offline-client work.
