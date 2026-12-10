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

## Organization Edition backend (partially implemented)

The optional `sentinel.server` package now contains organization persistence models, PostgreSQL-only engine configuration, transaction-local RLS context setup, an HTTP API, Argon2id user authentication, opaque revocable user/device credentials, membership roles, device enrollment/revocation, bounded event ingestion, and Alembic schema/RLS migrations. It is not connected to the desktop; local outbox and automatic synchronization are not implemented.

The diagram distinguishes the implemented user/auth path from the future endpoint path.

```mermaid
flowchart LR
  subgraph Endpoint["Endpoint trust boundary"]
    UI[Sentinel Desk] --> C[Collectors]
    C --> S[Local InspectionService]
    S -. not connected .-> Q[(Planned bounded local outbox)]
  end
  Q -. planned HTTPS .-> API[FastAPI service]
  subgraph Server["Organization service boundary"]
    API --> AUTH[User authentication]
    AUTH --> APP[Membership and RBAC services]
    API --> DEV[Device enrollment and event ingestion]
    DEV --> APP
    APP --> DB[(PostgreSQL)]
    DB --> RLS[Organization-scoped RLS]
  end
  ADMIN[Organization administrator] -->|Bearer session; TLS for remote bind| API
```

The user and device API paths are implemented as an optional service. Device ingestion is available to enrolled clients, but this desktop does not yet create a local outbox or upload observations. Personal Edition continues without importing the optional server dependencies or requiring a network account.

## Decisions and status

One organization is one tenant boundary; its organization ID is the canonical `organization_id`. The existing local SQLite `tenants` table remains a Personal Edition profile store and is not promoted into an authenticated server identity system. The server migration defines PostgreSQL RLS and same-organization device foreign keys, but these controls have not yet been exercised against a live PostgreSQL server. See [ADR-0001](../adr/ADR-0001-organizational-backend.md) and [the Phase 4 design record](../iteration-04-organizational-multitenancy.md).
