# Sentinel Desk architecture

## Implemented Personal Edition

The existing PyQt6 desktop runs collectors and deterministic analysis locally. Personal settings and history remain in the local SQLite database. Phase 3 correlation remains in-process and bounded. The desktop does not require a login server or cloud service.

```mermaid
flowchart LR
  UI[PyQt6 desktop] --> W[Collector workers]
  W --> C[Process, packet, binary, proxy collectors]
  C --> O[Observation contracts]
  O --> S[InspectionService]
  S --> R[Deterministic rules]
  S --> X[CorrelationService]
  R --> F[FindingStore]
  X --> F
  F --> L[(Local SQLite tenant history)]
```

## Organization Edition foundation (implemented; incomplete)

The optional `sentinel.server` package now contains organization persistence models, PostgreSQL-only engine configuration, transaction-local RLS context setup, and an Alembic schema/RLS migration. These are a persistence foundation only: there is no HTTP API, authentication flow, authorization service, device enrollment, event ingestion, or desktop connection yet.

The following diagram is the target trust boundary for later bundles, not a claim that those integrations already work.

```mermaid
flowchart LR
  subgraph Endpoint["Endpoint trust boundary"]
    UI[Sentinel Desk] --> C[Collectors]
    C --> S[Local InspectionService]
    S --> Q[(Bounded local outbox)]
  end
  Q -->|HTTPS + device credential| API[FastAPI service]
  subgraph Server["Organization service boundary"]
    API --> AUTH[Authentication and authorization]
    AUTH --> APP[Organization services]
    APP --> DB[(PostgreSQL)]
    DB --> RLS[Organization-scoped RLS]
  end
  ADMIN[Organization administrator] -->|HTTPS + user session| API
```

Personal Edition continues without importing the optional server dependencies or requiring a network account.

## Decisions and status

One organization is one tenant boundary; its organization ID is the canonical `organization_id`. The existing local SQLite `tenants` table remains a Personal Edition profile store and is not promoted into an authenticated server identity system. The server migration defines PostgreSQL RLS and same-organization device foreign keys, but these controls have not yet been exercised against a live PostgreSQL server. See [ADR-0001](../adr/ADR-0001-organizational-backend.md) and [the Phase 4 design record](../iteration-04-organizational-multitenancy.md).
