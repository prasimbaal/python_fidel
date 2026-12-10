"""HTTP API for organization authentication and membership administration."""
from datetime import datetime, timezone
from ipaddress import ip_address
import hashlib
import os
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from starlette.types import ASGIApp, Message, Receive, Scope, Send
from sqlalchemy.orm import Session

from .auth import (
    IssuedSession,
    Principal,
    authenticate_password,
    authenticate_token,
    normalize_email,
    revoke_all_sessions,
    revoke_session,
)
from .database import create_server_engine, create_session_factory
from .devices import (
    DevicePrincipal,
    InvalidDeviceCredential,
    authenticate_device_token,
    ingest_device_events,
    validate_event_data,
)
from .permissions import PermissionDenied
from .services import (
    InvalidDeviceEnrollment,
    InvalidInvitation,
    ResourceConflict,
    ResourceNotFound,
    ServiceError,
    accept_invitation,
    change_member_role,
    consume_device_enrollment,
    create_device_enrollment,
    get_my_organizations,
    invite_member,
    list_devices,
    list_members,
    revoke_device,
    revoke_member,
)

MAX_REQUEST_BODY_BYTES = 1_048_576
bearer_scheme = HTTPBearer(auto_error=False)


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)

    @field_validator("email")
    @classmethod
    def normalize_email_field(cls, value: str) -> str:
        return normalize_email(value)


class InvitationAcceptanceRequest(BaseModel):
    token: str = Field(min_length=32, max_length=128)
    password: str = Field(min_length=12, max_length=256)


class InvitationRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    role: str = Field(min_length=1, max_length=16)

    @field_validator("email")
    @classmethod
    def normalize_email_field(cls, value: str) -> str:
        return normalize_email(value)


class RoleChangeRequest(BaseModel):
    role: str = Field(min_length=1, max_length=16)


class DeviceEnrollmentAcceptanceRequest(BaseModel):
    token: str = Field(min_length=32, max_length=128)
    name: str = Field(min_length=1, max_length=160)
    operating_system: str = Field(min_length=1, max_length=80)
    application_version: str = Field(min_length=1, max_length=40)

    @field_validator("name", "operating_system", "application_version")
    @classmethod
    def normalize_device_metadata(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized or any(ord(character) < 32 for character in normalized):
            raise ValueError("Device metadata must contain printable text")
        return normalized


class DeviceEventRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(pattern=r"^[0-9a-f]{64}$")
    kind: Literal["process", "connection", "packet", "proxy", "binary"]
    subject: str = Field(min_length=1, max_length=512)
    source: str = Field(min_length=1, max_length=80)
    observed_at: datetime
    data: dict[str, Any]

    @field_validator("subject", "source")
    @classmethod
    def normalize_event_text(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized or any(ord(character) < 32 for character in normalized):
            raise ValueError("Event text must contain printable text")
        return normalized

    @field_validator("observed_at")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Event timestamp must include a timezone")
        return value

    @model_validator(mode="after")
    def validate_safe_data(self):
        validate_event_data(self.kind, self.data)
        return self


class DeviceEventBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    events: list[DeviceEventRequest] = Field(min_length=1, max_length=100)


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_at: datetime
    user_id: str
    email: str


class InvitationResponse(BaseModel):
    invitation_id: str
    token: str
    expires_at: datetime


class DeviceEnrollmentResponse(BaseModel):
    enrollment_id: str
    token: str
    expires_at: datetime


class DeviceCredentialResponse(BaseModel):
    device_id: str
    organization_id: str
    device_credential: str


class BodyLimitMiddleware:
    def __init__(self, app: ASGIApp, max_body_bytes: int):
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(
        self, scope: Scope, receive: Receive, send: Send
    ) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        content_length = next(
            (
                value.decode("latin-1")
                for name, value in scope.get("headers", [])
                if name.lower() == b"content-length"
            ),
            None,
        )
        if content_length is not None:
            try:
                declared_length = int(content_length)
            except ValueError:
                declared_length = -1
            if declared_length > self.max_body_bytes:
                await JSONResponse(
                    {"detail": "Request body is too large"}, status_code=413
                )(scope, receive, send)
                return

        received_bytes = 0

        async def limited_receive() -> Message:
            nonlocal received_bytes
            message = await receive()
            if message["type"] == "http.request":
                received_bytes += len(message.get("body", b""))
                if received_bytes > self.max_body_bytes:
                    raise BodyLimitExceeded
            return message

        try:
            await self.app(scope, limited_receive, send)
        except BodyLimitExceeded:
            await JSONResponse(
                {"detail": "Request body is too large"}, status_code=413
            )(scope, receive, send)


class BodyLimitExceeded(Exception):
    pass


def create_app(session_factory=None) -> FastAPI:
    app = FastAPI(title="Sentinel Organization API", version="1")
    app.add_middleware(BodyLimitMiddleware, max_body_bytes=MAX_REQUEST_BODY_BYTES)
    if session_factory is None:
        engine = create_server_engine()
        app.state.engine = engine
        app.state.session_factory = create_session_factory(engine)
    else:
        app.state.engine = None
        app.state.session_factory = session_factory

    @app.exception_handler(PermissionDenied)
    async def permission_error_handler(_request: Request, _error: PermissionDenied):
        return JSONResponse(
            status_code=403,
            content={"detail": "The organization role does not allow this action"},
        )

    @app.exception_handler(ResourceNotFound)
    async def not_found_handler(_request: Request, _error: ResourceNotFound):
        return JSONResponse(status_code=404, content={"detail": "Resource not found"})

    @app.exception_handler(ResourceConflict)
    async def conflict_handler(_request: Request, _error: ResourceConflict):
        return JSONResponse(status_code=409, content={"detail": "Operation conflicts with current state"})

    @app.exception_handler(InvalidInvitation)
    async def invitation_error_handler(_request: Request, _error: InvalidInvitation):
        return JSONResponse(status_code=400, content={"detail": "Invitation is invalid or expired"})

    @app.exception_handler(InvalidDeviceEnrollment)
    async def device_enrollment_error_handler(
        _request: Request, _error: InvalidDeviceEnrollment
    ):
        return JSONResponse(
            status_code=400,
            content={"detail": "Device enrollment or credential is invalid"},
        )

    @app.exception_handler(InvalidDeviceCredential)
    async def device_credential_error_handler(
        _request: Request, _error: InvalidDeviceCredential
    ):
        return JSONResponse(
            status_code=401,
            content={"detail": "Device authentication required"},
            headers={"WWW-Authenticate": "Bearer"},
        )

    @app.exception_handler(ServiceError)
    async def service_error_handler(_request: Request, _error: ServiceError):
        return JSONResponse(status_code=400, content={"detail": "Organization operation failed"})

    @app.exception_handler(ValueError)
    async def invalid_input_handler(_request: Request, error: ValueError):
        return JSONResponse(status_code=422, content={"detail": str(error)})

    def get_session(request: Request):
        session: Session = request.app.state.session_factory()
        session.begin()
        try:
            yield session
            if session.in_transaction():
                session.commit()
        finally:
            if session.in_transaction():
                session.rollback()
            session.close()

    def get_principal(
        credentials: Annotated[
            HTTPAuthorizationCredentials | None, Depends(bearer_scheme)
        ],
        session: Annotated[Session, Depends(get_session)],
    ) -> Principal:
        if credentials is None or credentials.scheme.casefold() != "bearer":
            raise HTTPException(
                status_code=401,
                detail="Authentication required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        principal = authenticate_token(session, credentials.credentials)
        if principal is None:
            raise HTTPException(
                status_code=401,
                detail="Authentication required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return principal

    def get_device_principal(
        credentials: Annotated[
            HTTPAuthorizationCredentials | None, Depends(bearer_scheme)
        ],
        session: Annotated[Session, Depends(get_session)],
    ) -> DevicePrincipal:
        if credentials is None or credentials.scheme.casefold() != "bearer":
            raise HTTPException(
                status_code=401,
                detail="Device authentication required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        principal = authenticate_device_token(session, credentials.credentials)
        if principal is None:
            raise HTTPException(
                status_code=401,
                detail="Device authentication required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return principal

    @app.post("/v1/auth/login", response_model=AuthResponse)
    def login(
        payload: LoginRequest,
        request: Request,
        session: Annotated[Session, Depends(get_session)],
    ):
        client_host = request.client.host if request.client else "unknown"
        source_key = hashlib.sha256(client_host.encode("utf-8")).hexdigest()
        issued = authenticate_password(
            session,
            payload.email,
            payload.password,
            source_key=source_key,
        )
        if issued is None:
            if session.in_transaction():
                session.commit()
            raise HTTPException(
                status_code=401,
                detail="Email or password is incorrect",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return _auth_response(issued)

    @app.post("/v1/auth/logout", status_code=204)
    def logout(
        principal: Annotated[Principal, Depends(get_principal)],
        session: Annotated[Session, Depends(get_session)],
    ):
        revoke_session(session, principal)
        return Response(status_code=204)

    @app.post("/v1/auth/revoke-sessions", status_code=204)
    def logout_all(
        principal: Annotated[Principal, Depends(get_principal)],
        session: Annotated[Session, Depends(get_session)],
    ):
        revoke_all_sessions(session, principal.user_id)
        return Response(status_code=204)

    @app.get("/v1/me")
    def get_me(principal: Annotated[Principal, Depends(get_principal)]):
        return {"user_id": principal.user_id, "email": principal.email}

    @app.get("/v1/me/organizations")
    def get_organizations(
        principal: Annotated[Principal, Depends(get_principal)],
        session: Annotated[Session, Depends(get_session)],
    ):
        return [
            {
                "organization_id": organization.organization_id,
                "name": organization.name,
                "role": organization.role,
            }
            for organization in get_my_organizations(session, principal)
        ]

    @app.post(
        "/v1/organizations/{organization_id}/invitations",
        response_model=InvitationResponse,
        status_code=201,
    )
    def create_invitation(
        organization_id: str,
        payload: InvitationRequest,
        principal: Annotated[Principal, Depends(get_principal)],
        session: Annotated[Session, Depends(get_session)],
    ):
        invitation = invite_member(
            session,
            principal,
            organization_id,
            email=payload.email,
            role=payload.role,
        )
        return {
            "invitation_id": invitation.invitation_id,
            "token": invitation.token,
            "expires_at": invitation.expires_at,
        }

    @app.post("/v1/invitations/accept", response_model=AuthResponse)
    def accept_org_invitation(
        payload: InvitationAcceptanceRequest,
        session: Annotated[Session, Depends(get_session)],
    ):
        try:
            issued = accept_invitation(
                session, payload.token, password=payload.password
            )
        except (InvalidInvitation, ResourceConflict):
            if session.in_transaction():
                session.rollback()
            raise
        return _auth_response(issued)

    @app.get("/v1/organizations/{organization_id}/members")
    def get_members(
        organization_id: str,
        principal: Annotated[Principal, Depends(get_principal)],
        session: Annotated[Session, Depends(get_session)],
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0, le=1_000_000),
    ):
        return [
            {
                "user_id": member.user_id,
                "role": member.role,
                "status": member.status,
                "created_at": member.created_at,
            }
            for member in list_members(
                session,
                principal,
                organization_id,
                limit=limit,
                offset=offset,
            )
        ]

    @app.patch("/v1/organizations/{organization_id}/members/{user_id}", status_code=204)
    def update_member(
        organization_id: str,
        user_id: str,
        payload: RoleChangeRequest,
        principal: Annotated[Principal, Depends(get_principal)],
        session: Annotated[Session, Depends(get_session)],
    ):
        change_member_role(
            session, principal, organization_id, user_id, role=payload.role
        )
        return Response(status_code=204)

    @app.delete("/v1/organizations/{organization_id}/members/{user_id}", status_code=204)
    def delete_member(
        organization_id: str,
        user_id: str,
        principal: Annotated[Principal, Depends(get_principal)],
        session: Annotated[Session, Depends(get_session)],
    ):
        revoke_member(session, principal, organization_id, user_id)
        return Response(status_code=204)

    @app.post(
        "/v1/organizations/{organization_id}/devices/enrollments",
        response_model=DeviceEnrollmentResponse,
        status_code=201,
    )
    def create_device_enrollment_route(
        organization_id: str,
        principal: Annotated[Principal, Depends(get_principal)],
        session: Annotated[Session, Depends(get_session)],
    ):
        enrollment = create_device_enrollment(
            session, principal, organization_id
        )
        return {
            "enrollment_id": enrollment.enrollment_id,
            "token": enrollment.token,
            "expires_at": enrollment.expires_at,
        }

    @app.post(
        "/v1/devices/enroll",
        response_model=DeviceCredentialResponse,
        status_code=201,
    )
    def accept_device_enrollment(
        payload: DeviceEnrollmentAcceptanceRequest,
        session: Annotated[Session, Depends(get_session)],
    ):
        device = consume_device_enrollment(
            session,
            payload.token,
            name=payload.name,
            operating_system=payload.operating_system,
            application_version=payload.application_version,
        )
        return {
            "device_id": device.device_id,
            "organization_id": device.organization_id,
            "device_credential": device.credential,
        }

    @app.get("/v1/organizations/{organization_id}/devices")
    def get_devices(
        organization_id: str,
        principal: Annotated[Principal, Depends(get_principal)],
        session: Annotated[Session, Depends(get_session)],
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0, le=1_000_000),
    ):
        return [
            {
                "device_id": device.device_id,
                "name": device.name,
                "operating_system": device.operating_system,
                "application_version": device.application_version,
                "status": device.status,
                "created_at": device.created_at,
                "last_seen_at": device.last_seen_at,
            }
            for device in list_devices(
                session,
                principal,
                organization_id,
                limit=limit,
                offset=offset,
            )
        ]

    @app.delete(
        "/v1/organizations/{organization_id}/devices/{device_id}",
        status_code=204,
    )
    def delete_device(
        organization_id: str,
        device_id: str,
        principal: Annotated[Principal, Depends(get_principal)],
        session: Annotated[Session, Depends(get_session)],
    ):
        revoke_device(session, principal, organization_id, device_id)
        return Response(status_code=204)

    @app.post("/v1/devices/heartbeat")
    def device_heartbeat(
        principal: Annotated[DevicePrincipal, Depends(get_device_principal)],
    ):
        return {
            "device_id": principal.device_id,
            "server_time": datetime.now(timezone.utc),
        }

    @app.post("/v1/devices/events", status_code=202)
    def ingest_events(
        payload: DeviceEventBatch,
        principal: Annotated[DevicePrincipal, Depends(get_device_principal)],
        session: Annotated[Session, Depends(get_session)],
    ):
        result = ingest_device_events(
            session,
            principal,
            [event.model_dump() for event in payload.events],
        )
        return {"accepted": result.accepted, "duplicates": result.duplicates}

    return app


def _auth_response(issued: IssuedSession) -> AuthResponse:
    return AuthResponse(
        access_token=issued.access_token,
        expires_at=issued.expires_at,
        user_id=issued.principal.user_id,
        email=issued.principal.email,
    )


def _listener_requires_tls(host: str) -> bool:
    try:
        return not ip_address(host).is_loopback
    except ValueError:
        return True


def main() -> None:
    import uvicorn

    host = os.environ.get("SENTINEL_SERVER_HOST", "127.0.0.1").strip()
    port_value = os.environ.get("SENTINEL_SERVER_PORT", "8765")
    try:
        port = int(port_value)
    except ValueError as error:
        raise ValueError("SENTINEL_SERVER_PORT must be an integer") from error
    if not 1 <= port <= 65535:
        raise ValueError("SENTINEL_SERVER_PORT must be between 1 and 65535")

    certificate = os.environ.get("SENTINEL_SERVER_TLS_CERT", "").strip()
    private_key = os.environ.get("SENTINEL_SERVER_TLS_KEY", "").strip()
    if bool(certificate) != bool(private_key):
        raise RuntimeError("Both TLS certificate and private key must be configured")
    if _listener_requires_tls(host) and not (certificate and private_key):
        raise RuntimeError("Non-loopback organization API binds require TLS")

    uvicorn.run(
        create_app(),
        host=host,
        port=port,
        ssl_certfile=certificate or None,
        ssl_keyfile=private_key or None,
    )
