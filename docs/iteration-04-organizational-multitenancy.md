# Iteration 4: Phase 4 organizational multi-tenancy

**Status:** Architecture assessed; design documented; implementation not started
**Current branch:** `feature/phase4-organizational-tenancy`
**Database changes:** None
**Dependencies added:** None

## Existing architecture reviewed

Phase 3 is present on `main` and its full test suite passed before this phase. The desktop currently keeps process, packet, proxy, rule, correlation, and finding logic in the shared `sentinel` package. `InspectionService` owns a tenant-scoped `CorrelationService`; `Observation`/`Finding` and investigation context are shared contracts.

`sentinel/tenants.py` is a local SQLite repository. Its `tenants` rows are local organization profiles, while findings, settings, and sessions use tenant IDs in scoped queries. It has no authenticated user, authorization principal, server API, organization membership, remote device identity, or server-enforced isolation. `sentinel/ui/profiles.py` and `sentinel/ui/window.py` expose local tenant selection and management; this UI is not a security boundary. `sentinel/__main__.py` starts the local desktop and current collectors. The dependency manifest has only desktop/collector dependencies. Existing tests cover local profile scoping and Phase 3 context isolation, not remote authentication or PostgreSQL isolation.

## Accepted design

- Preserve the current desktop and SQLite repository as the **Personal Edition** path.
- Add an optional organizational backend in a separate `sentinel.server` package. Personal installs must not import or require server packages.
- Use FastAPI for HTTP, SQLAlchemy 2 for persistence, Alembic for versioned migrations, and PostgreSQL for deployed organizational data. SQLite may be used for isolated service tests only; server startup must not silently fall back to it.
- Model one organization as one tenant security boundary. The server's `organization_id` is the canonical tenant ID; do not add a second, duplicative `Tenant` entity.
- Enforce membership and permission checks in services and repositories, with PostgreSQL Row-Level Security as defense in depth. Tenant IDs from URL/body are selectors only; authorization must derive scope from an authenticated principal and membership.
- Store passwords with Argon2id. Use revocable, expiring opaque access tokens; persist only token hashes. Keep user accounts separate from per-organization memberships and roles.
- Bind the API to loopback by default. An explicit non-loopback bind requires both a TLS certificate and private key. Do not treat a reverse-proxy header as proof of HTTPS unless a trusted-proxy policy is explicitly configured.
- Keep endpoint collection/local inspection operational offline. Remote enrollment, synchronization, and server-side behavior are optional additions, never requirements for personal use.

## Planned implementation bundles

1. Organizational schema, migration foundation, membership/role model, and tenant-scoped data-access boundary.
2. Authentication/session lifecycle, service-level RBAC, owner protections, and audit records.
3. One-time device enrollment, revocable device identity, bounded/idempotent ingestion, and offline-safe local queue.
4. Optional desktop organization integration, end-to-end security tests, deployment/run documentation, and final architecture updates.

Each bundle must be independently tested and committed with directly related documentation. No Phase 4 runtime code, migration, or dependency has been added in this design iteration. PostgreSQL RLS and production TLS behavior remain unverified until integration tests run against a real PostgreSQL service and TLS deployment.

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

## Phase 4 completion status

This is a design record, not a claim that organizational accounts, authentication, RBAC, PostgreSQL, enrollment, centralized ingestion, or audit logging have been implemented. Those features remain planned until source code and tests demonstrate them.
