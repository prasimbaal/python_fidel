"""Bounded deterministic process and network event correlation."""
from collections import OrderedDict, deque
from datetime import datetime, timezone
from dataclasses import dataclass, replace
import hashlib
import ipaddress

from .models import EvidenceReference, InvestigationContext, Observation

CORRELATION_WINDOW_SECONDS = 30
MAX_TRACKED_PROCESSES = 4096
MAX_CONTEXT_EVIDENCE = 256
MAX_EVENTS_PER_PROCESS = 32
MAX_TRACKED_PROCESS_EVENTS = 8192
MAX_ANCESTRY_DEPTH = 32
MAX_TRACKED_CONNECTIONS = 8192


def _event_time(observation):
    try:
        value = datetime.fromisoformat(observation.timestamp.replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError):
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _within_window(first, second, window_seconds):
    first_time, second_time = _event_time(first), _event_time(second)
    return bool(first_time and second_time
                and abs((first_time - second_time).total_seconds()) <= window_seconds)


def _port(value):
    if isinstance(value, bool):
        return None
    try:
        value = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return value if 0 <= value <= 65535 else None


def _ip(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        return ipaddress.ip_address(value.split("%", 1)[0]).compressed
    except ValueError:
        return value.casefold()


def _packet_tuple(observation):
    data = observation.data
    protocol = data.get("protocol")
    if protocol not in {"TCP", "UDP"}:
        return None
    source_port, destination_port = _port(data.get("src_port")), _port(data.get("dst_port"))
    source_ip, destination_ip = _ip(data.get("src_ip")), _ip(data.get("dst_ip"))
    if None in (source_port, destination_port, source_ip, destination_ip):
        return None
    return (protocol, source_ip, source_port, destination_ip, destination_port)


def _connection_tuple(observation):
    data = observation.data
    protocol = data.get("protocol")
    if protocol not in {"TCP", "UDP"}:
        return None
    local_port, remote_port = _port(data.get("local_port")), _port(data.get("remote_port"))
    local_ip, remote_ip = _ip(data.get("local_ip")), _ip(data.get("remote_ip"))
    if None in (local_port, remote_port, local_ip, remote_ip) or not remote_ip or remote_port == 0:
        return None
    return (protocol, local_ip, local_port, remote_ip, remote_port)


def _is_exact_tuple_match(packet, connection):
    packet_key, connection_key = _packet_tuple(packet), _connection_tuple(connection)
    if packet_key is None or connection_key is None:
        return False
    protocol, local_ip, local_port, remote_ip, remote_port = connection_key
    return packet_key in {
        (protocol, local_ip, local_port, remote_ip, remote_port),
        (protocol, remote_ip, remote_port, local_ip, local_port),
    }


def _evidence_summary(observation):
    fields = {
        "process": (
            "pid", "created", "process_identity", "parent_pid",
            "parent_created", "parent_process_identity", "name", "parent_name",
        ),
        "connection": (
            "pid", "process_identity", "protocol", "status", "local_ip",
            "local_port", "remote_ip", "remote_port", "attribution_source",
        ),
        "packet": (
            "protocol", "src_ip", "src_port", "dst_ip", "dst_port",
            "dns_query", "http_host", "cleartext_auth", "dns_long_label",
            "tcp_flags", "size_bytes", "attribution_method",
        ),
        "proxy": ("http_host", "cleartext_auth", "http", "encrypted"),
        "binary": ("name", "sha256", "size_bytes", "is_pe", "signature", "signer"),
    }
    return {key: observation.data[key] for key in fields.get(observation.kind, ())
            if key in observation.data}


@dataclass(frozen=True)
class CorrelationUpdate:
    observation_id: str
    observation: Observation
    context: InvestigationContext


class CorrelationService:
    """Correlate only explicit process identities and exact network socket tuples."""

    def __init__(self, tenant_id=None, window_seconds=CORRELATION_WINDOW_SECONDS):
        if (isinstance(window_seconds, bool) or not isinstance(window_seconds, int)
                or not 1 <= window_seconds <= 300):
            raise ValueError("Correlation window must be between 1 and 300 seconds")
        self.tenant_id = tenant_id
        self.window_seconds = window_seconds
        self._events_by_process = OrderedDict()
        self._process_event_order = deque()
        self._processes = OrderedDict()
        self._connections = deque()
        self._connections_by_tuple = {}
        self._unattributed_packets = deque(maxlen=MAX_TRACKED_CONNECTIONS)
        self._context_created = OrderedDict()

    def correlate(self, observation: Observation):
        if not isinstance(observation, Observation):
            raise TypeError("Correlation requires an Observation")
        updates = []
        process_identity = observation.data.get("process_identity")
        if observation.kind == "packet":
            process_identity = None
            match = self._find_socket_owner(observation)
            if match:
                process_identity = match
                data = dict(observation.data)
                data.update(process_identity=match,
                            attribution_method="exact_socket_tuple",
                            attribution_source="psutil.net_connections",
                            attribution_confidence="direct")
                observation = replace(observation, data=data)
            else:
                self._unattributed_packets.append(observation)

        if observation.kind == "process" and isinstance(process_identity, str) and process_identity:
            self._processes[process_identity] = observation
            self._processes.move_to_end(process_identity)
            while len(self._processes) > MAX_TRACKED_PROCESSES:
                self._processes.popitem(last=False)

        if isinstance(process_identity, str) and process_identity:
            self._remember_process_event(observation, process_identity)
        if observation.kind == "connection":
            self._remember_connection(observation)
            updates = self._resolve_pending_packets()
        context = self._context(observation, process_identity)
        return observation, context, updates

    def _remember_process_event(self, observation, process_identity):
        if not isinstance(process_identity, str) or not process_identity:
            return
        process_events = self._events_by_process.setdefault(
            process_identity, deque(maxlen=MAX_EVENTS_PER_PROCESS))
        process_events.append(observation)
        self._process_event_order.append((process_identity, observation.observation_id))
        if len(self._process_event_order) > MAX_TRACKED_PROCESS_EVENTS:
            expired_identity, expired_id = self._process_event_order.popleft()
            expired_events = self._events_by_process.get(expired_identity)
            if expired_events:
                for index, event in enumerate(expired_events):
                    if event.observation_id == expired_id:
                        del expired_events[index]
                        break
                if not expired_events:
                    del self._events_by_process[expired_identity]
        self._events_by_process.move_to_end(process_identity)
        while len(self._events_by_process) > MAX_TRACKED_PROCESSES:
            self._events_by_process.popitem(last=False)

    def _remember_connection(self, observation):
        self._connections.append(observation)
        key = _connection_tuple(observation)
        if key is not None:
            self._connections_by_tuple.setdefault(key, deque()).append(observation)
        if len(self._connections) > MAX_TRACKED_CONNECTIONS:
            expired = self._connections.popleft()
            expired_key = _connection_tuple(expired)
            if expired_key is not None:
                bucket = self._connections_by_tuple.get(expired_key)
                if bucket:
                    bucket.popleft()
                    if not bucket:
                        del self._connections_by_tuple[expired_key]

    def _resolve_pending_packets(self):
        updates = []
        pending = []
        for packet in self._unattributed_packets:
            current_connection = self._connections[-1]
            if not _within_window(packet, current_connection, self.window_seconds):
                continue
            if not _is_exact_tuple_match(packet, current_connection):
                pending.append(packet)
                continue
            identity = self._find_socket_owner(packet)
            if not identity:
                pending.append(packet)
                continue
            original_id = packet.observation_id
            data = dict(packet.data)
            data.update(process_identity=identity,
                        attribution_method="exact_socket_tuple",
                        attribution_source="psutil.net_connections",
                        attribution_confidence="direct")
            enriched = replace(packet, data=data)
            self._remember_process_event(enriched, identity)
            updates.append(CorrelationUpdate(
                observation_id=original_id,
                observation=enriched,
                context=self._context(enriched, identity),
            ))
        self._unattributed_packets = deque(pending, maxlen=MAX_TRACKED_CONNECTIONS)
        return updates

    def _find_socket_owner(self, packet):
        candidates = set()
        packet_key = _packet_tuple(packet)
        if packet_key is None:
            return None
        protocol, source_ip, source_port, destination_ip, destination_port = packet_key
        keys = (
            (protocol, source_ip, source_port, destination_ip, destination_port),
            (protocol, destination_ip, destination_port, source_ip, source_port),
        )
        connections = (
            connection
            for key in keys
            for connection in self._connections_by_tuple.get(key, ())
        )
        for connection in connections:
            if not _within_window(packet, connection, self.window_seconds):
                continue
            identity = connection.data.get("process_identity")
            if isinstance(identity, str) and identity:
                candidates.add(identity)
                if len(candidates) > 1:
                    return None
            else:
                return None
        return next(iter(candidates)) if candidates else None

    def _ancestry(self, process_identity):
        result = []
        seen = {process_identity}
        current = process_identity
        for _ in range(MAX_ANCESTRY_DEPTH):
            observation = self._processes.get(current)
            if observation is None:
                break
            parent = observation.data.get("parent_process_identity")
            if not isinstance(parent, str) or not parent or parent in seen:
                break
            result.append(parent)
            seen.add(parent)
            current = parent
        return result

    def _context(self, observation, process_identity):
        timestamp = _event_time(observation)
        evidence = OrderedDict()
        related_events = self._events_by_process.get(process_identity, ()) if process_identity else ()
        for related in related_events:
            if _within_window(observation, related, self.window_seconds):
                evidence[related.observation_id] = EvidenceReference(
                    related.observation_id, related.kind, related.subject,
                    related.timestamp, related.source,
                    "primary" if related.observation_id == observation.observation_id else "same_process",
                    _evidence_summary(related),
                )
        if observation.observation_id not in evidence:
            evidence[observation.observation_id] = EvidenceReference(
                observation.observation_id, observation.kind, observation.subject,
                observation.timestamp, observation.source, "primary",
                _evidence_summary(observation),
            )

        ancestry = self._ancestry(process_identity) if process_identity else []
        for ancestor in ancestry:
            parent_observation = self._processes.get(ancestor)
            if (parent_observation is None or timestamp is None
                    or not _within_window(observation, parent_observation, self.window_seconds)):
                continue
            evidence[parent_observation.observation_id] = EvidenceReference(
                parent_observation.observation_id, parent_observation.kind,
                parent_observation.subject, parent_observation.timestamp,
                parent_observation.source, "process_ancestor",
                _evidence_summary(parent_observation),
            )
        while len(evidence) > MAX_CONTEXT_EVIDENCE:
            evidence.popitem(last=False)

        anchor = process_identity or observation.observation_id
        context_key = f"{self.tenant_id or 'personal'}\0{anchor}"
        context_id = hashlib.sha256(context_key.encode("utf-8")).hexdigest()[:32]
        created_at = self._context_created.get(context_id, observation.timestamp)
        self._context_created[context_id] = created_at
        self._context_created.move_to_end(context_id)
        while len(self._context_created) > MAX_TRACKED_PROCESSES:
            self._context_created.popitem(last=False)
        return InvestigationContext(
            context_id=context_id,
            tenant_id=self.tenant_id,
            process_identity=process_identity if isinstance(process_identity, str) else None,
            ancestry=ancestry,
            evidence=list(evidence.values()),
            window_seconds=self.window_seconds,
            created_at=created_at,
            updated_at=observation.timestamp,
        )
