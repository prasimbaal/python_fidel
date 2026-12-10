# ADR-0002: One-time device enrollment and idempotent event ingestion

**Date:** 2026-12-11
**Status:** Accepted for Phase 4 implementation

## Context and problem

The Organization Edition has authenticated users and organization memberships, but endpoints need a distinct identity to upload observations without retaining a user password or reusing an interactive user session. The database already has device, enrollment, and security-event tables, but no enrollment or ingestion API. Event uploads must remain bounded, organization-owned, retry-safe, and must not persist process command-line arguments.

## Decision

Organization members with `devices.manage` may create a 30-minute, one-time enrollment. The API returns its opaque random token once and stores only its SHA-256 hash. Enrollment creates a device with an independent opaque bearer credential; only its hash is stored, and the raw credential is returned once. Device requests resolve an exact credential hash through a transaction-local RLS lookup, then derive organization and device IDs from the active device row.

Devices submit version-1 batches of at most 100 normalized observations. The API accepts only known event kinds and per-kind scalar field allowlists, rejecting unknown or sensitive fields such as command-line arguments. Each event carries a stable 64-character SHA-256 identifier. A unique `(device_id, event_id)` key and conflict-safe insertion make retries idempotent. Batch and event payload sizes are bounded; the server records observation and receipt timestamps separately.

The endpoint-local durable outbox and desktop synchronization are separate future work. Personal Edition remains local and does not send data automatically.

## Alternatives considered

- Reuse user access tokens for endpoint uploads: rejected because user and device lifecycles, revocation, and permissions are distinct.
- Use stateless device JWTs: rejected because revocation must take effect immediately and the existing device row provides an authoritative status and organization binding.
- Accept arbitrary JSON event payloads: rejected because unknown fields could persist secrets, command lines, or unexpectedly large data.
- Update duplicates on retry: rejected because event IDs are immutable evidence identifiers; first accepted payload remains authoritative.

## Technical justification

Hashed opaque credentials fit the existing revocation-oriented identity model. Exact-token RLS lookup permits authentication before the organization is known, after which the server scopes the transaction from the device record. Existing composite foreign keys bind each event to a device in the same organization. `ON CONFLICT DO NOTHING` and the unique event key provide deterministic retry behavior without a destructive schema change.

## Security implications

Enrollment and device credentials are never stored or logged in raw form. Enrollment is short-lived and single-use; device credentials are revocable. User authorization gates enrollment and management, while device authorization gates heartbeat and event ingestion. Strict event allowlists exclude command-line fields; the API does not accept a client-supplied organization ID for device uploads. The listener remains loopback by default and requires TLS for non-loopback binds. PostgreSQL RLS, database grants, and live cross-tenant behavior remain unverified until tested against PostgreSQL.

## Performance implications

Batch size is limited to 100 events, each payload to 8 KiB, and the request body to 1 MiB. The unique event index supports idempotent inserts. The synchronous database write is bounded; durable offline queuing, retry scheduling, retention, and backpressure remain endpoint-side work.

## Compatibility and migration implications

Revision 0003 adds narrowly scoped SELECT policies for exact enrollment-token and device-credential lookups. Existing tables and Personal Edition SQLite data are unchanged. The migration is forward-only. The server endpoints can be tested with isolated SQLite, but production PostgreSQL RLS and grants still require integration validation. Local outbox and desktop integration will be implemented in a later bundle.
