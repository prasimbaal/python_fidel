# ADR-0001: Separate organizational backend and tenant boundary

**Date:** 2026-12-11
**Status:** Accepted for Phase 4 implementation

## Context and problem

The existing product is a local PyQt6 desktop with SQLite organization profiles. The local tenant ID scopes queries for one Windows user but provides no authenticated membership, remote device identity, or server-enforced isolation. Organization Edition requires multi-user, multi-device centralized operations while preserving offline Personal Edition.

## Decision

Keep the current Personal Edition and its SQLite repository unchanged. Add a separately packaged optional FastAPI backend using SQLAlchemy 2 and versioned Alembic migrations against PostgreSQL. One organization is one tenant; `organization_id` is the canonical security key. Enforce scope in service/repository code and PostgreSQL RLS. Use Argon2id for passwords and expiring/revocable opaque tokens whose hashes alone are stored. The API binds to loopback by default; remote binds require explicit TLS certificate and key configuration.

## Alternatives considered

- Extend local SQLite profiles into the remote multi-user service: rejected because SQLite/local selection does not provide suitable shared deployment, concurrency, or server-side tenant isolation.
- Make the current desktop depend on a hosted backend: rejected because Personal Edition must remain local-first and work offline.
- Use a separate `Tenant` table plus `Organization`: rejected because the requested domain maps one organization to one security boundary; duplicating identifiers invites inconsistent ownership.
- Use JWTs without server state: rejected for the initial desktop/server architecture because immediate logout, device/session revocation, and rotation need explicit server-side state.

## Technical justification

An optional server extra isolates backend packages from personal installs. PostgreSQL supports transaction-scoped RLS and concurrent server workloads. SQLAlchemy/Alembic provide explicit schema and migration boundaries. A single organization ID simplifies foreign-key ownership and authorization checks. Opaque server-backed tokens allow revocation without introducing custom cryptographic token formats.

## Security implications

RLS is defense in depth, not a substitute for service authorization. The deployed application DB role must not own protected tables or bypass RLS. Authentication credentials, device credentials, and enrollment tokens must be hashed and excluded from logs. Remote HTTP without TLS is disallowed by startup configuration. PostgreSQL isolation, TLS deployment, rate limits, and threat-model testing remain required before production use.

## Performance implications

PostgreSQL and RLS add network/database cost relative to local SQLite. Tenant-keyed indexes, bounded ingestion batches, pagination, idempotency constraints, and asynchronous endpoint outbox processing are required. The personal local path incurs no server/network cost.

## Compatibility and migration implications

The current local SQLite file and personal mode remain operational and are not migrated automatically. Organizational data uses a separate PostgreSQL database and explicit Alembic revisions. The server package is optional. The implementation now includes schema revisions, user/membership APIs, device enrollment, and bounded event ingestion; local outbox and desktop integration remain planned, and PostgreSQL runtime behavior is unverified. Revisit this ADR if implementation changes the accepted trust boundary or persistence decision.
