"""Device authentication and bounded, idempotent event ingestion."""
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import math
import re
from typing import Any

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from .auth import hash_token
from .database import set_device_credential_lookup_context, set_rls_context
from .models import Device, Organization, SecurityEvent, new_id, utc_now

MAX_EVENT_BATCH_SIZE = 100
MAX_EVENT_PAYLOAD_BYTES = 8192
EVENT_DATA_FIELDS = {
    "process": frozenset({
        "pid", "created", "process_identity", "parent_pid", "parent_created",
        "parent_process_identity", "name", "path", "cpu_percent", "cpu_ready",
        "high_cpu_samples", "rss_mb", "access_limited", "memory_known",
        "parent_name", "encoded_shell", "office_child_shell",
        "system_name_wrong_path", "user_writable_location",
    }),
    "connection": frozenset({
        "pid", "process_identity", "attribution_source", "protocol", "status",
        "local_ip", "local_port", "remote_ip", "remote_port",
    }),
    "packet": frozenset({
        "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "size_bytes",
        "tcp_flags", "dns_query", "dns_long_label", "syn_unique_ports",
        "http", "cleartext_auth", "http_host", "process_identity",
        "attribution_method", "attribution_source", "attribution_confidence",
    }),
    "proxy": frozenset({
        "http", "cleartext_auth", "http_host", "encrypted",
    }),
    "binary": frozenset({
        "path", "name", "size_bytes", "sha256", "is_pe", "signature",
        "signer", "signature_note", "system_name_wrong_path",
        "user_writable_location",
    }),
}
_EVENT_ID = re.compile(r"[0-9a-f]{64}\Z")
_EVENT_FIELDS = frozenset({
    "event_id", "kind", "subject", "source", "observed_at", "data",
})


@dataclass(frozen=True)
class DevicePrincipal:
    organization_id: str
    device_id: str


@dataclass(frozen=True)
class IngestResult:
    accepted: int
    duplicates: int


class InvalidDeviceCredential(Exception):
    pass


def validate_event_data(kind: str, data: Mapping[str, Any]) -> None:
    allowed_fields = EVENT_DATA_FIELDS.get(kind)
    if allowed_fields is None or not isinstance(data, Mapping):
        raise ValueError("Unsupported event kind or payload")
    if set(data) - allowed_fields:
        raise ValueError("Event contains unsupported or sensitive fields")
    try:
        encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError) as error:
        raise ValueError("Event payload must contain JSON scalar values") from error
    if len(encoded.encode("utf-8")) > MAX_EVENT_PAYLOAD_BYTES:
        raise ValueError("Event payload exceeds the size limit")
    for value in data.values():
        if isinstance(value, bool) or value is None:
            continue
        if isinstance(value, str):
            if len(value) > 4096:
                raise ValueError("Event payload value exceeds the size limit")
            continue
        if isinstance(value, int):
            if abs(value) > 2**63 - 1:
                raise ValueError("Event payload integer exceeds the supported range")
            continue
        if isinstance(value, float) and math.isfinite(value):
            continue
        raise ValueError("Event payload must contain JSON scalar values")


def authenticate_device_token(
    session: Session, credential: str, *, now: datetime | None = None
) -> DevicePrincipal | None:
    if not isinstance(credential, str) or not credential or len(credential) > 128:
        return None
    credential_hash = hash_token(credential)
    set_device_credential_lookup_context(session, credential_hash)
    device = session.scalar(
        select(Device)
        .where(
            Device.credential_hash == credential_hash,
            Device.status == "active",
        )
    )
    if device is None:
        return None
    set_rls_context(
        session, user_id=None, organization_id=device.organization_id
    )
    organization = session.scalar(
        select(Organization)
        .where(
            Organization.id == device.organization_id,
            Organization.status == "active",
        )
        .with_for_update(read=True)
    )
    if organization is None:
        return None
    device = session.scalar(
        select(Device)
        .where(
            Device.id == device.id,
            Device.organization_id == organization.id,
            Device.credential_hash == credential_hash,
            Device.status == "active",
        )
        .with_for_update()
    )
    if device is None:
        return None
    current_time = now or utc_now()
    if current_time.tzinfo is None or current_time.utcoffset() is None:
        raise ValueError("Device timestamps must include a timezone")
    device.last_seen_at = current_time.astimezone(timezone.utc)
    return DevicePrincipal(device.organization_id, device.id)


def ingest_device_events(
    session: Session,
    principal: DevicePrincipal,
    events: Sequence[Mapping[str, Any]],
    *,
    now: datetime | None = None,
) -> IngestResult:
    if not 1 <= len(events) <= MAX_EVENT_BATCH_SIZE:
        raise ValueError("Event batches must contain between 1 and 100 events")

    records = []
    current_time = now or utc_now()
    if current_time.tzinfo is None or current_time.utcoffset() is None:
        raise ValueError("Device timestamps must include a timezone")
    current_time = current_time.astimezone(timezone.utc)
    for event in events:
        if not isinstance(event, Mapping) or set(event) != _EVENT_FIELDS:
            raise ValueError("Event has an invalid shape")
        event_id = event["event_id"]
        kind = event["kind"]
        subject = event["subject"]
        source = event["source"]
        observed_at = event["observed_at"]
        data = event["data"]
        if not isinstance(event_id, str) or not _EVENT_ID.fullmatch(event_id):
            raise ValueError("Event ID must be a SHA-256 hexadecimal digest")
        if not isinstance(kind, str) or kind not in EVENT_DATA_FIELDS:
            raise ValueError("Unsupported event kind")
        if (
            not isinstance(subject, str)
            or not subject.strip()
            or len(subject) > 512
            or any(ord(character) < 32 for character in subject)
        ):
            raise ValueError("Event subject must contain 1 to 512 characters")
        if (
            not isinstance(source, str)
            or not source.strip()
            or len(source) > 80
            or any(ord(character) < 32 for character in source)
        ):
            raise ValueError("Event source must contain 1 to 80 characters")
        if (
            not isinstance(observed_at, datetime)
            or observed_at.tzinfo is None
            or observed_at.utcoffset() is None
        ):
            raise ValueError("Event timestamp must include a timezone")
        validate_event_data(kind, data)
        if kind == "process" and data.get("process_identity") != subject:
            raise ValueError("Process subject must match its stable identity")
        records.append({
            "id": new_id(),
            "organization_id": principal.organization_id,
            "device_id": principal.device_id,
            "event_id": event_id,
            "source": source,
            "observed_at": observed_at.astimezone(timezone.utc),
            "received_at": current_time,
            "payload": {
                "kind": kind,
                "subject": subject,
                "data": dict(data),
            },
        })

    set_rls_context(
        session, user_id=None, organization_id=principal.organization_id
    )
    device = session.scalar(
        select(Device)
        .where(
            Device.id == principal.device_id,
            Device.organization_id == principal.organization_id,
            Device.status == "active",
        )
        .with_for_update()
    )
    if device is None:
        raise InvalidDeviceCredential("Device credential is invalid or revoked")

    dialect = session.get_bind().dialect.name
    if dialect == "postgresql":
        insert = postgresql_insert
    elif dialect == "sqlite":
        insert = sqlite_insert
    else:
        raise RuntimeError("Device event ingestion requires PostgreSQL")
    statement = (
        insert(SecurityEvent)
        .values(records)
        .on_conflict_do_nothing(
            index_elements=[SecurityEvent.device_id, SecurityEvent.event_id]
        )
        .returning(SecurityEvent.event_id)
    )
    accepted = len(session.scalars(statement).all())
    return IngestResult(accepted, len(records) - accepted)
