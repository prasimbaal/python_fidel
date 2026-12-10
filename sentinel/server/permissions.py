"""Role-to-permission policy for organization services."""

ROLE_PERMISSIONS = {
    "owner": frozenset({
        "organization.read", "members.read", "members.invite", "members.manage",
        "findings.read", "events.read", "devices.manage", "policies.manage",
        "audit.read",
    }),
    "admin": frozenset({
        "organization.read", "members.read", "members.invite", "members.manage",
        "findings.read", "events.read", "devices.manage", "policies.manage",
        "audit.read",
    }),
    "analyst": frozenset({
        "organization.read", "members.read", "findings.read", "events.read",
    }),
    "operator": frozenset({
        "organization.read", "members.read", "findings.read", "events.read",
        "devices.manage",
    }),
    "auditor": frozenset({
        "organization.read", "members.read", "findings.read", "events.read",
        "audit.read",
    }),
    "user": frozenset({"organization.read", "findings.read"}),
}


class PermissionDenied(PermissionError):
    """The authenticated member lacks the permission for an action."""


def require_permission(role: str, permission: str) -> None:
    if permission not in ROLE_PERMISSIONS.get(role, frozenset()):
        raise PermissionDenied("The organization role does not allow this action")
