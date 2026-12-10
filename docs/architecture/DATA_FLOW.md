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

## Organization persistence foundation (implemented)

The current server-side flow is limited to schema setup and scoped database transactions:

1. Alembic loads `sentinel.server.models.Base` and creates the PostgreSQL organization schema.
2. The initial migration enables and forces RLS on organization-owned tables and installs the audit mutation trigger.
3. A caller must begin a SQLAlchemy transaction before `set_rls_context` records user and organization scope; PostgreSQL settings are transaction-local.

This does not yet authenticate a caller or authorize that caller to choose those IDs. No route or service currently invokes the helper, so the server package is not ready to accept requests.

## Intended Organization flow (planned)

1. An authenticated user requests an action. The service validates the opaque session and loads current memberships.
2. Authorization derives organization scope from the membership, not from an untrusted request body or URL.
3. The service opens a scoped database transaction; PostgreSQL RLS independently filters organization-owned rows.
4. An endpoint enrolls with a short-lived, single-use credential. The server returns a per-device revocable credential once.
5. The endpoint processes telemetry locally and queues only bounded, necessary event/finding data.
6. It submits batches over TLS with device authentication and stable event IDs. Server ingestion is organization-scoped and idempotent.
7. Administrative changes append audit records in the same transaction as the change.

This flow is a design target. It is not currently connected to the desktop.
