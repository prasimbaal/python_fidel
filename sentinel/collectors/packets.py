"""Passive Scapy adapter; raw payload bytes never leave the decoder."""
from collections import OrderedDict, deque
from datetime import datetime, timezone
import re
import time
from ..models import Observation, utc_now


def http_metadata(payload: bytes) -> dict:
    header = payload[:8192].split(b"\r\n\r\n", 1)[0]
    is_http = bool(re.match(rb"(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT)\s|HTTP/1\.[01] ", header))
    if not is_http:
        return {"http": False, "cleartext_auth": False, "http_host": ""}
    # Do not retain URL queries, cookies, authorization values, or body contents.
    host = re.search(rb"\r\nHost:\s*([^\r\n]+)", header, re.I)
    return dict(http=True, cleartext_auth=bool(re.search(rb"\r\n(?:Proxy-)?Authorization:\s*(?:Basic|Bearer)\s", header, re.I)),
                http_host=host.group(1).decode("ascii", "replace")[:253] if host else "")


class PacketDecoder:
    def __init__(self):
        self.syns = OrderedDict()
        self.last_clock = 0.0

    def decode(self, packet, clock=None):
        from scapy.layers.inet import IP, TCP, UDP, ICMP
        from scapy.layers.inet6 import IPv6
        from scapy.layers.dns import DNS
        from scapy.packet import Raw
        ip = packet.getlayer(IP) or packet.getlayer(IPv6)
        if ip is None:
            return None
        transport = packet.getlayer(TCP) or packet.getlayer(UDP)
        protocol = "TCP" if packet.haslayer(TCP) else "UDP" if packet.haslayer(UDP) else "ICMP" if packet.haslayer(ICMP) else "IP"
        src, dst = str(ip.src), str(ip.dst)
        sport, dport = (int(transport.sport), int(transport.dport)) if transport else (0, 0)
        flags = str(packet[TCP].flags) if packet.haslayer(TCP) else ""
        # PCAP imports use capture time; live capture uses monotonic time.
        now = time.monotonic() if clock is None else float(clock)
        if now < self.last_clock:
            self.syns.clear()
        self.last_clock = now
        while self.syns and next(iter(self.syns.values()))[0] < now - 10:
            self.syns.popitem(last=False)
        unique = 0
        if protocol == "TCP" and "S" in flags and "A" not in flags:
            key = (src, dst)
            _, history = self.syns.pop(key, (now, deque(maxlen=512)))
            while history and history[0][0] < now - 10:
                history.popleft()
            history.append((now, dport))
            self.syns[key] = (now, history)
            unique = len({p for _, p in history})
            while len(self.syns) > 2048:
                self.syns.popitem(last=False)
        dns = packet.getlayer(DNS)
        domain = ""
        if dns is not None and dns.qr == 0 and dns.qd:
            domain = bytes(dns.qd[0].qname).decode("ascii", "replace").rstrip(".")[:253]
        payload = bytes(packet[Raw].load)[:8192] if packet.haslayer(Raw) else b""
        data = dict(src_ip=src, dst_ip=dst, src_port=sport, dst_port=dport,
                    protocol=protocol, size_bytes=len(packet), tcp_flags=flags,
                    dns_query=domain.lower(), dns_long_label=any(len(label) >= 55 for label in domain.split(".")),
                    syn_unique_ports=unique, **http_metadata(payload))
        timestamp = utc_now()
        source = "scapy.packet_capture"
        if clock is not None:
            source = "scapy.pcap"
            try:
                timestamp = datetime.fromtimestamp(float(clock), timezone.utc).isoformat()
            except (OverflowError, OSError, TypeError, ValueError):
                timestamp = "invalid-pcap-timestamp"
        return Observation("packet", f"{src}:{sport} → {dst}:{dport}/{protocol}",
                           data, timestamp, source)


def interfaces() -> list[tuple[str, str]]:
    from scapy.all import conf
    return [(str(interface.network_name), str(interface.description or interface.name)) for interface in conf.ifaces.values()]


class PacketCapture:
    def __init__(self, on_observation):
        self.on_observation = on_observation
        self.decoder = PacketDecoder()
        self.sniffer = None

    def start(self, interface="", bpf="ip or ip6"):
        from scapy.all import AsyncSniffer
        if self.sniffer is not None:
            raise RuntimeError("Capture is already started")
        def receive(packet):
            observation = self.decoder.decode(packet)
            if observation:
                self.on_observation(observation)
        self.sniffer = AsyncSniffer(iface=interface or None, filter=bpf, prn=receive, store=False)
        self.sniffer.start()

    def check(self):
        if self.sniffer and getattr(self.sniffer, "exception", None):
            raise RuntimeError(str(self.sniffer.exception))

    def stop(self):
        if self.sniffer:
            if self.sniffer.running:
                self.sniffer.stop(join=True)
            else:
                self.sniffer.join()
            self.sniffer = None


def read_pcap(path, on_observation, cancel=lambda: False, limit=100000):
    from scapy.utils import PcapReader
    decoder = PacketDecoder()
    count = 0
    with PcapReader(str(path)) as reader:
        for packet in reader:
            if cancel() or count >= limit:
                break
            observation = decoder.decode(packet, clock=float(packet.time))
            if observation:
                on_observation(observation)
            count += 1
    return count
