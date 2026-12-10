# Data flows

## Current local flow (implemented)

```mermaid
sequenceDiagram
  participant W as Collector worker
  participant C as Collector
  participant S as InspectionService
  participant K as CorrelationService
  participant R as RuleEngine
  participant T as Local TenantRepository
  W->>C: sample host or capture traffic
  C-->>W: Observation(s)
  W->>S: ingest observations
  S->>K: deterministic correlation
  K-->>S: observation, context, delayed updates
  S->>R: evaluate rules
  R-->>S: findings
  S->>T: persist finding under local tenant ID
```

The local tenant ID is selected by the desktop and scopes local SQLite queries. It does not authenticate a remote user or protect a shared server.

## Organization persistence and user access (partially implemented)

The server-side user flow is implemented as follows:

1. Alembic creates the PostgreSQL organization schema, row-level policies, and audit mutation trigger.
2. The operator uses the separate `SENTINEL_SERVER_BOOTSTRAP_DATABASE_URL` to create the first owner through the interactive bootstrap command.
3. Login verifies an Argon2id password, limits failed attempts by account/source, and returns a random bearer token while persisting only its hash.
4. Each authenticated request resolves the token hash under a narrowly scoped RLS lookup, then sets user/organization scope inside the request transaction.
5. Membership and role checks run in the service layer. Invitations are stored hashed, expire, are consumed once, and create an audit row in the same transaction.

The lookup contexts only expose the exact session, invitation, or login identity being verified. The API also caps request bodies at 1 MiB and its runner binds to loopback unless both TLS files are configured for a remote bind. PostgreSQL execution and RLS behavior remain unverified against a live server.

## Organization device flow (server implemented; desktop outbox planned)

1. A user with `devices.manage` creates a short-lived, single-use enrollment; only its token hash is stored.
2. The endpoint exchanges that token for a per-device bearer credential; only the credential hash is stored and the organization/device identity comes from the enrollment row.
3. Device requests resolve the exact credential under a transaction-local RLS lookup, then set organization scope from the active device record.
4. An enrolled endpoint submits up to 100 typed observations with stable event IDs. Strict per-kind allowlists reject unknown/sensitive fields, including command-line arguments.
5. The server inserts events under the device's organization. A unique device/event key makes retries idempotent; `observed_at` and server `received_at` are preserved.
6. User-authorized enrollment and revocation actions append audit rows. Device heartbeat updates the device's `last_seen_at`.

The server enrollment and ingestion APIs are implemented. The desktop does not yet create a durable outbox or send these requests; local offline queueing and GUI configuration remain planned. PostgreSQL RLS behavior remains unverified against a live server.
