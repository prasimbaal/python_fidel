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

## Intended Organization flow (planned)

1. An authenticated user requests an action. The service validates the opaque session and loads current memberships.
2. Authorization derives organization scope from the membership, not from an untrusted request body or URL.
3. The service opens a scoped database transaction; PostgreSQL RLS independently filters organization-owned rows.
4. An endpoint enrolls with a short-lived, single-use credential. The server returns a per-device revocable credential once.
5. The endpoint processes telemetry locally and queues only bounded, necessary event/finding data.
6. It submits batches over TLS with device authentication and stable event IDs. Server ingestion is organization-scoped and idempotent.
7. Administrative changes append audit records in the same transaction as the change.

The device enrollment, ingestion, outbox, and desktop connections in this flow are still design targets and are not implemented.
