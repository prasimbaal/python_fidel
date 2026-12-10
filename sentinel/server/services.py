"""Organization business rules and authorization."""
from dataclasses import dataclass
from datetime import datetime, timedelta
import secrets

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from .auth import (
    IssuedSession,
    Principal,
    hash_password,
    hash_token,
    issue_session,
    normalize_email,
    verify_password,
)
from .database import (
    set_device_enrollment_lookup_context,
    set_invitation_lookup_context,
    set_login_lookup_context,
    set_rls_context,
)
from .models import (
    AuditEvent,
    Device,
    DeviceEnrollment,
    Invitation,
    Membership,
    Organization,
    User,
    new_id,
    utc_now,
)
from .permissions import PermissionDenied, require_permission

INVITATION_LIFETIME = timedelta(days=1)
DEVICE_ENROLLMENT_LIFETIME = timedelta(minutes=30)
MEMBER_ROLES = frozenset({"admin", "analyst", "operator", "auditor", "user"})


class ServiceError(Exception):
    """Base class for expected organization service failures."""


class ResourceNotFound(ServiceError):
    pass


class ResourceConflict(ServiceError):
    pass


class InvalidInvitation(ServiceError):
    pass


class InvalidDeviceEnrollment(ServiceError):
    pass


@dataclass(frozen=True)
class OrganizationSummary:
    organization_id: str
    name: str
    role: str


@dataclass(frozen=True)
class InvitationResult:
    invitation_id: str
    token: str
    expires_at: datetime


@dataclass(frozen=True)
class MemberSummary:
    user_id: str
    role: str
    status: str
    created_at: datetime


@dataclass(frozen=True)
class DeviceEnrollmentResult:
    enrollment_id: str
    token: str
    expires_at: datetime


@dataclass(frozen=True)
class DeviceCredentialResult:
    device_id: str
    organization_id: str
    credential: str


@dataclass(frozen=True)
class DeviceSummary:
    device_id: str
    name: str
    operating_system: str
    application_version: str
    status: str
    created_at: datetime
    last_seen_at: datetime | None


def create_initial_owner(
    session: Session, *, organization_name: str, email: str, password: str
) -> str:
    """Create the first organization and owner only in an empty identity store."""
    if session.get_bind().dialect.name == "postgresql":
        session.execute(
            text("SELECT pg_advisory_xact_lock(hashtext(:key))"),
            {"key": "sentinel-initial-owner-bootstrap"},
        )
    if session.scalar(select(User.id).limit(1)) is not None:
        raise ResourceConflict("Initial owner has already been created")

    name = organization_name.strip()
    if not name or len(name) > 120:
        raise ValueError("Organization name must contain 1 to 120 characters")
    normalized_email = normalize_email(email)
    organization_id = new_id()
    user_id = new_id()
    now = utc_now()
    organization = Organization(
        id=organization_id,
        name=name,
        status="active",
        created_at=now,
    )
    user = User(
        id=user_id,
        email=normalized_email,
        email_normalized=normalized_email,
        password_hash=hash_password(password),
        status="active",
        created_at=now,
    )
    set_rls_context(session, user_id=user_id, organization_id=organization_id)
    session.add_all([organization, user])
    session.flush()
    membership = Membership(
        organization_id=organization_id,
        user_id=user_id,
        role="owner",
        status="active",
        created_at=now,
    )
    session.add(membership)
    _write_audit(
        session,
        organization_id=organization_id,
        actor_user_id=user_id,
        action="organization.bootstrap",
        target_type="organization",
        target_id=organization_id,
        detail={},
        now=now,
    )
    return organization_id


def get_my_organizations(
    session: Session, principal: Principal
) -> list[OrganizationSummary]:
    set_rls_context(
        session, user_id=principal.user_id, organization_id=None
    )
    rows = session.execute(
        select(Organization, Membership.role)
        .join(Membership, Membership.organization_id == Organization.id)
        .where(
            Membership.user_id == principal.user_id,
            Membership.status == "active",
            Organization.status == "active",
        )
        .order_by(Organization.name)
    ).all()
    return [
        OrganizationSummary(organization.id, organization.name, role)
        for organization, role in rows
    ]


def invite_member(
    session: Session,
    principal: Principal,
    organization_id: str,
    *,
    email: str,
    role: str,
    now: datetime | None = None,
) -> InvitationResult:
    _membership, _ = _require_organization(
        session,
        principal,
        organization_id,
        permission="members.invite",
        lock=True,
    )
    if role not in MEMBER_ROLES:
        raise ValueError("Invitations cannot assign this role")
    normalized_email = normalize_email(email)
    current_time = _as_utc(now) if now else utc_now()
    token = secrets.token_urlsafe(32)
    invitation = Invitation(
        id=new_id(),
        organization_id=organization_id,
        email_normalized=normalized_email,
        role=role,
        token_hash=hash_token(token),
        created_by=principal.user_id,
        created_at=current_time,
        expires_at=current_time + INVITATION_LIFETIME,
    )
    session.add(invitation)
    _write_audit(
        session,
        organization_id=organization_id,
        actor_user_id=principal.user_id,
        action="membership.invite",
        target_type="invitation",
        target_id=invitation.id,
        detail={"role": role},
        now=current_time,
    )
    return InvitationResult(invitation.id, token, invitation.expires_at)


def accept_invitation(
    session: Session,
    token: str,
    *,
    password: str,
    now: datetime | None = None,
) -> IssuedSession:
    if not token or len(token) > 128:
        raise InvalidInvitation("Invitation is invalid or expired")
    current_time = _as_utc(now) if now else utc_now()
    token_hash = hash_token(token)
    set_invitation_lookup_context(session, token_hash)
    invitation = session.scalar(
        select(Invitation)
        .where(Invitation.token_hash == token_hash)
        .with_for_update()
    )
    if (
        invitation is None
        or invitation.consumed_at is not None
        or _as_utc(invitation.expires_at) <= current_time
    ):
        raise InvalidInvitation("Invitation is invalid or expired")

    _lock_user_identity(session, invitation.email_normalized)
    set_login_lookup_context(session, invitation.email_normalized)
    user = session.scalar(
        select(User).where(User.email_normalized == invitation.email_normalized)
    )
    if user is None:
        user = User(
            id=new_id(),
            email=invitation.email_normalized,
            email_normalized=invitation.email_normalized,
            password_hash=hash_password(password),
            status="active",
            created_at=current_time,
        )
        set_rls_context(
            session,
            user_id=user.id,
            organization_id=invitation.organization_id,
        )
        session.add(user)
        session.flush()
    elif (
        user.status != "active"
        or not verify_password(user.password_hash, password)
    ):
        raise InvalidInvitation("Invitation is invalid or expired")
    else:
        set_rls_context(
            session,
            user_id=user.id,
            organization_id=invitation.organization_id,
        )

    _lock_organization_for_write(session, invitation.organization_id)
    organization = session.scalar(
        select(Organization)
        .where(Organization.id == invitation.organization_id)
        .with_for_update()
    )
    if organization is None or organization.status != "active":
        raise InvalidInvitation("Invitation is invalid or expired")

    existing_membership = session.scalar(
        select(Membership).where(
            Membership.organization_id == invitation.organization_id,
            Membership.user_id == user.id,
        )
    )
    if existing_membership is not None and existing_membership.status == "active":
        raise ResourceConflict("A membership already exists for this user")

    if existing_membership is None:
        membership = Membership(
            id=new_id(),
            organization_id=invitation.organization_id,
            user_id=user.id,
            role=invitation.role,
            status="active",
            created_at=current_time,
        )
        session.add(membership)
    else:
        existing_membership.role = invitation.role
        existing_membership.status = "active"
        membership = existing_membership
    invitation.consumed_at = current_time
    session.flush()
    _write_audit(
        session,
        organization_id=invitation.organization_id,
        actor_user_id=user.id,
        action="membership.accept_invitation",
        target_type="membership",
        target_id=membership.id,
        detail={"role": membership.role},
        now=current_time,
    )
    session.flush()
    return issue_session(session, user, now=current_time)


def create_device_enrollment(
    session: Session,
    principal: Principal,
    organization_id: str,
    *,
    now: datetime | None = None,
) -> DeviceEnrollmentResult:
    _require_organization(
        session,
        principal,
        organization_id,
        permission="devices.manage",
        lock=True,
    )
    current_time = _as_utc(now) if now else utc_now()
    token = secrets.token_urlsafe(32)
    enrollment = DeviceEnrollment(
        id=new_id(),
        organization_id=organization_id,
        token_hash=hash_token(token),
        created_by=principal.user_id,
        created_at=current_time,
        expires_at=current_time + DEVICE_ENROLLMENT_LIFETIME,
    )
    session.add(enrollment)
    _write_audit(
        session,
        organization_id=organization_id,
        actor_user_id=principal.user_id,
        action="device.enrollment.create",
        target_type="device_enrollment",
        target_id=enrollment.id,
        detail={},
        now=current_time,
    )
    return DeviceEnrollmentResult(enrollment.id, token, enrollment.expires_at)


def consume_device_enrollment(
    session: Session,
    token: str,
    *,
    name: str,
    operating_system: str,
    application_version: str,
    now: datetime | None = None,
) -> DeviceCredentialResult:
    if not token or len(token) > 128:
        raise InvalidDeviceEnrollment("Device enrollment is invalid or expired")
    name = _required_text(name, "Device name", 160)
    operating_system = _required_text(operating_system, "Operating system", 80)
    application_version = _required_text(
        application_version, "Application version", 40
    )
    current_time = _as_utc(now) if now else utc_now()
    token_hash = hash_token(token)
    set_device_enrollment_lookup_context(session, token_hash)
    enrollment = session.scalar(
        select(DeviceEnrollment)
        .where(DeviceEnrollment.token_hash == token_hash)
        .with_for_update()
    )
    if (
        enrollment is None
        or enrollment.consumed_at is not None
        or enrollment.revoked_at is not None
        or _as_utc(enrollment.expires_at) <= current_time
    ):
        raise InvalidDeviceEnrollment("Device enrollment is invalid or expired")

    set_rls_context(
        session, user_id=None, organization_id=enrollment.organization_id
    )
    organization = session.scalar(
        select(Organization)
        .where(Organization.id == enrollment.organization_id)
        .with_for_update(read=True)
    )
    if organization is None or organization.status != "active":
        raise InvalidDeviceEnrollment("Device enrollment is invalid or expired")

    credential = secrets.token_urlsafe(32)
    device = Device(
        id=new_id(),
        organization_id=enrollment.organization_id,
        name=name,
        operating_system=operating_system,
        application_version=application_version,
        status="active",
        credential_hash=hash_token(credential),
        created_at=current_time,
    )
    enrollment.consumed_at = current_time
    session.add(device)
    session.flush()
    _write_audit(
        session,
        organization_id=enrollment.organization_id,
        actor_user_id=enrollment.created_by,
        action="device.enroll",
        target_type="device",
        target_id=device.id,
        detail={},
        now=current_time,
    )
    return DeviceCredentialResult(
        device.id, enrollment.organization_id, credential
    )


def list_devices(
    session: Session,
    principal: Principal,
    organization_id: str,
    *,
    limit: int = 100,
    offset: int = 0,
) -> list[DeviceSummary]:
    if not 1 <= limit <= 500 or not 0 <= offset <= 1_000_000:
        raise ValueError("Invalid device page")
    _require_organization(
        session, principal, organization_id, permission="devices.manage"
    )
    devices = session.scalars(
        select(Device)
        .where(Device.organization_id == organization_id)
        .order_by(Device.name, Device.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return [
        DeviceSummary(
            device.id,
            device.name,
            device.operating_system,
            device.application_version,
            device.status,
            device.created_at,
            device.last_seen_at,
        )
        for device in devices
    ]


def revoke_device(
    session: Session,
    principal: Principal,
    organization_id: str,
    device_id: str,
    *,
    now: datetime | None = None,
) -> None:
    _require_organization(
        session,
        principal,
        organization_id,
        permission="devices.manage",
        lock=True,
    )
    device = session.scalar(
        select(Device)
        .where(
            Device.id == device_id,
            Device.organization_id == organization_id,
        )
        .with_for_update()
    )
    if device is None:
        raise ResourceNotFound("Device not found")
    if device.status == "revoked":
        return
    if device.status != "active":
        raise ResourceConflict("Device cannot be revoked from its current state")
    current_time = _as_utc(now) if now else utc_now()
    device.status = "revoked"
    device.revoked_at = current_time
    _write_audit(
        session,
        organization_id=organization_id,
        actor_user_id=principal.user_id,
        action="device.revoke",
        target_type="device",
        target_id=device.id,
        detail={},
        now=current_time,
    )


def list_members(
    session: Session,
    principal: Principal,
    organization_id: str,
    *,
    limit: int = 100,
    offset: int = 0,
) -> list[MemberSummary]:
    if not 1 <= limit <= 500 or not 0 <= offset <= 1_000_000:
        raise ValueError("Invalid member page")
    _require_organization(
        session, principal, organization_id, permission="members.read"
    )
    rows = session.scalars(
        select(Membership)
        .where(Membership.organization_id == organization_id)
        .order_by(Membership.user_id)
        .limit(limit)
        .offset(offset)
    ).all()
    return [
        MemberSummary(
            membership.user_id,
            membership.role,
            membership.status,
            membership.created_at,
        )
        for membership in rows
    ]


def change_member_role(
    session: Session,
    principal: Principal,
    organization_id: str,
    user_id: str,
    *,
    role: str,
    now: datetime | None = None,
) -> None:
    actor_membership, _organization = _require_organization(
        session,
        principal,
        organization_id,
        permission="members.manage",
        lock=True,
    )
    if role not in MEMBER_ROLES and role != "owner":
        raise ValueError("The requested role cannot be assigned")
    if role == "owner" and actor_membership.role != "owner":
        raise PermissionDenied("Only an owner can grant the owner role")
    target = _get_membership(session, organization_id, user_id, lock=True)
    if target.status != "active":
        raise ResourceConflict("Revoked members must accept a new invitation")
    if target.role == role:
        return
    if target.role == "owner" and target.status == "active":
        if actor_membership.role != "owner":
            raise PermissionDenied("Only an owner can change another owner's role")
        _ensure_another_owner(session, organization_id)
    target.role = role
    _write_audit(
        session,
        organization_id=organization_id,
        actor_user_id=principal.user_id,
        action="membership.change_role",
        target_type="membership",
        target_id=target.id,
        detail={"role": role},
        now=_as_utc(now) if now else utc_now(),
    )


def revoke_member(
    session: Session,
    principal: Principal,
    organization_id: str,
    user_id: str,
    *,
    now: datetime | None = None,
) -> None:
    actor_membership, _organization = _require_organization(
        session,
        principal,
        organization_id,
        permission="members.manage",
        lock=True,
    )
    target = _get_membership(session, organization_id, user_id, lock=True)
    if target.role == "owner" and target.status == "active":
        if actor_membership.role != "owner":
            raise PermissionDenied("Only an owner can revoke another owner's membership")
        _ensure_another_owner(session, organization_id)
    target.status = "revoked"
    _write_audit(
        session,
        organization_id=organization_id,
        actor_user_id=principal.user_id,
        action="membership.revoke",
        target_type="membership",
        target_id=target.id,
        detail={},
        now=_as_utc(now) if now else utc_now(),
    )


def _require_organization(
    session: Session,
    principal: Principal,
    organization_id: str,
    *,
    permission: str,
    lock: bool = False,
) -> tuple[Membership, Organization]:
    set_rls_context(
        session, user_id=principal.user_id, organization_id=None
    )
    if lock:
        _lock_organization_for_write(session, organization_id)
    membership = session.scalar(
        select(Membership)
        .where(
            Membership.organization_id == organization_id,
            Membership.user_id == principal.user_id,
            Membership.status == "active",
        )
        .with_for_update(read=True)
    )
    if membership is None:
        raise ResourceNotFound("Organization not found")
    require_permission(membership.role, permission)
    set_rls_context(
        session, user_id=principal.user_id, organization_id=organization_id
    )
    organization_statement = select(Organization).where(
        Organization.id == organization_id
    )
    if lock:
        organization_statement = organization_statement.with_for_update(read=True)
    organization = session.scalar(organization_statement)
    if organization is None or organization.status != "active":
        raise ResourceNotFound("Organization not found")
    return membership, organization


def _lock_organization_for_write(session: Session, organization_id: str) -> None:
    if session.get_bind().dialect.name == "postgresql":
        session.execute(
            text("SELECT pg_advisory_xact_lock(hashtext(:organization_id))"),
            {"organization_id": organization_id},
        )


def _lock_user_identity(session: Session, email: str) -> None:
    if session.get_bind().dialect.name == "postgresql":
        session.execute(
            text("SELECT pg_advisory_xact_lock(hashtext(:email))"),
            {"email": f"sentinel-user:{email}"},
        )


def _get_membership(
    session: Session, organization_id: str, user_id: str, *, lock: bool
) -> Membership:
    statement = select(Membership).where(
        Membership.organization_id == organization_id,
        Membership.user_id == user_id,
    )
    if lock:
        statement = statement.with_for_update()
    membership = session.scalar(statement)
    if membership is None:
        raise ResourceNotFound("Member not found")
    return membership


def _ensure_another_owner(
    session: Session, organization_id: str
) -> None:
    active_owners = session.scalars(
        select(Membership.id)
        .where(
            Membership.organization_id == organization_id,
            Membership.role == "owner",
            Membership.status == "active",
        )
        .with_for_update()
    ).all()
    if len(active_owners) <= 1:
        raise ResourceConflict("An organization must retain at least one active owner")


def _write_audit(
    session: Session,
    *,
    organization_id: str,
    actor_user_id: str,
    action: str,
    target_type: str,
    target_id: str | None,
    detail: dict,
    now: datetime,
) -> None:
    session.add(AuditEvent(
        id=new_id(),
        organization_id=organization_id,
        actor_user_id=actor_user_id,
        action=action,
        target_type=target_type,
        target_id=target_id,
        result="success",
        detail=detail,
        created_at=now,
    ))


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=utc_now().tzinfo)
    return value.astimezone(utc_now().tzinfo)


def _required_text(value: str, label: str, maximum: int) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be text")
    normalized = value.strip()
    if (
        not normalized
        or len(normalized) > maximum
        or any(ord(character) < 32 for character in normalized)
    ):
        raise ValueError(f"{label} must contain 1 to {maximum} printable characters")
    return normalized
