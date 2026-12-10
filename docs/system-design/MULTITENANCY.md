# Multi-tenancy

## Personal Edition (implemented)

The local SQLite `tenants` entries are profiles chosen by one local desktop user. The ID scopes local findings, sessions, and settings, but there are no authenticated users, memberships, roles, or server-side tenant boundary.

## Organization Edition foundation (partially implemented)

The ORM/migration define `organizations` as the canonical server tenant and add `organization_id` to organization-owned rows. Memberships are unique per organization/user. Security events and central findings reference `(organization_id, device_id)` as a composite foreign key, so a device cannot be cross-linked across organizations. PostgreSQL RLS is enabled/forced for the organization-owned tables; membership reads may also be scoped to the current user, but membership writes still require the active organization setting. The database helper can set user/organization scope transaction-locally.

Authentication, membership validation, role/permission checks, API routes, and service use of this helper are not yet implemented. Therefore this schema does not yet provide an end-to-end tenant security boundary. The migration has not been applied to live PostgreSQL, and real RLS behavior remains unverified.

## Organization Edition target (planned)

One organization maps directly to one tenant. `organization_id` is the canonical tenant key; there is no duplicate `Tenant` entity. Users may join multiple organizations through separately scoped memberships and have a role per membership. Endpoints are registered to exactly one active organization at a time.

Authorization derives active organization scope from a valid user session plus membership, or from a valid device credential plus its registered device row. A request-provided organization ID can select context but never grants access. Services enforce membership and permissions on every read/write; database transactions set a local RLS scope. RLS policies are required on organizations, memberships, invitations, devices, events, findings, policies, and audit events, with narrowly defined authenticated membership lookup.

Personal SQLite tables are not shared with the server and must not be automatically migrated or uploaded. Offline endpoints keep working locally. Server synchronization will be optional and bounded.

Cross-tenant reads, mutations, exports, device operations, background work, and event ingestion require explicit adversarial tests. PostgreSQL RLS integration tests must run against PostgreSQL before release.
