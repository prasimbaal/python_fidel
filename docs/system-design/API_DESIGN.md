# Organization API design

## Status

The current application has no HTTP organization backend. The API below is planned, not implemented.

## Proposed API boundaries

- `POST /v1/auth/login`, `POST /v1/auth/logout`, `POST /v1/auth/revoke-sessions`
- `GET /v1/me`, `GET /v1/me/organizations`
- `POST /v1/organizations/{org_id}/invitations`, `POST /v1/invitations/accept`
- `GET/PATCH /v1/organizations/{org_id}` and `GET/POST /v1/organizations/{org_id}/members`
- `POST /v1/organizations/{org_id}/devices/enrollments`
- `POST /v1/devices/enroll`, `POST /v1/devices/heartbeat`, `POST /v1/devices/events`
- Tenant-scoped event/finding/device/policy/audit read endpoints with explicit permissions and pagination.

User endpoints use short-lived, opaque bearer sessions; device endpoints use a distinct device credential. Credentials are never accepted in query parameters or logged. Request schemas are versioned and size-bounded. Event batches have a maximum count and idempotency keys; response indicates accepted and duplicate records without revealing other organizations' records.

The service layer owns business rules and authorization. API handlers only validate transport data, obtain principals, call services, and map errors. Server startup defaults to loopback; a remote listener requires explicit TLS certificate and key. No API routes currently exist.
