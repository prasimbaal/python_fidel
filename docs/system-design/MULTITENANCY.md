# Multi-tenancy

## Personal Edition (implemented)

The local SQLite `tenants` entries are profiles chosen by one local desktop user. The ID scopes local findings, sessions, and settings, but there are no authenticated users, memberships, roles, or server-side tenant boundary.

## Organization Edition foundation (partially implemented)

The ORM/migrations define `organizations` as the canonical server tenant and add `organization_id` to organization-owned rows. Memberships are unique per organization/user. Security events and central findings reference `(organization_id, device_id)` as a composite foreign key, so a device cannot be cross-linked across organizations. PostgreSQL RLS is enabled/forced on organization-owned tables and users. Session, invitation, and login lookup scopes are exact and transaction-local; membership reads may be scoped to the current user, while membership writes require the active organization setting. The app role is rejected if it can bypass RLS.

User authentication, membership validation, role/permission checks, invitation handling, owner protections, and the API's use of scoped transactions are implemented. The first owner is created through a separate interactive bootstrap command using a database role with `BYPASSRLS`; that command is not exposed over HTTP. The API does not expose a caller-supplied organization ID as authorization. Device enrollment, revocation, heartbeat, and event ingestion are implemented; device organization scope is resolved from the active credential row. The migrations have not been applied to live PostgreSQL, so real RLS behavior remains unverified.

## Organization Edition isolation and client integration (in progress)

One organization maps directly to one tenant. `organization_id` is the canonical tenant key; there is no duplicate `Tenant` entity. Users may join multiple organizations through separately scoped memberships and have a role per membership. Endpoints are registered to exactly one active organization at a time.

Authorization derives active organization scope from a valid user session plus membership, or from a valid device credential plus its registered device row. A request-provided organization ID can select context but never grants access. Services enforce membership and permissions on implemented user/device management routes; database transactions set a local RLS scope. RLS policies are defined for organizations, memberships, invitations, devices, events, findings, policies, and audit events, with narrowly defined user/device credential lookups.

Personal SQLite tables are not shared with the server and must not be automatically migrated or uploaded. Offline endpoints keep working locally. The server ingestion contract is bounded and idempotent, but the desktop outbox and synchronization are not yet implemented.

Cross-tenant reads, mutations, exports, background work, and event ingestion require explicit adversarial tests. SQLite tests cover service/API ownership and schema constraints, but PostgreSQL RLS integration tests must run against PostgreSQL before release.
