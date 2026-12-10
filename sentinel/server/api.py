"""HTTP API for organization authentication and membership administration."""
from datetime import datetime
from ipaddress import ip_address
import hashlib
import os
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field, field_validator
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
from .permissions import PermissionDenied
from .services import (
    InvalidInvitation,
    ResourceConflict,
    ResourceNotFound,
    ServiceError,
    accept_invitation,
    change_member_role,
    get_my_organizations,
    invite_member,
    list_members,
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
