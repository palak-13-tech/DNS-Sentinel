"""Scapy-based real-time DNS packet capture and correlation monitor."""
import hashlib
import ipaddress
import os
import queue
import threading
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any

import streamlit as st

from core.constants import DNS_TYPE_MAP, RCODE_MAP
from core.domain_parser import parse_domain_components
from core.risk_engine import analyze_domain
from database.queries_repo import complete_response, record_observation

try:
    from scapy.all import DNS, DNSQR, DNSRR, IP, IPv6, TCP, UDP, conf, sniff

    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False


class DnsRealtimeMonitor:
    def __init__(self, interface: str | None = None):
        configured_interface = interface or os.getenv("DNS_CAPTURE_INTERFACE")
        if configured_interface:
            self.interface = configured_interface
        elif HAS_SCAPY:
            try:
                self.interface = conf.route.route("0.0.0.0")[0]
            except Exception:
                self.interface = conf.iface
        else:
            self.interface = None
        self.is_running = False
        self.last_error: str | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._lock = threading.RLock()
        self._packet_queue: queue.Queue[Any] = queue.Queue(maxsize=5000)
        self.dropped_packet_count = 0
        self._pending: dict[tuple[Any, ...], tuple[str, float]] = {}
        self._recent_packets: dict[tuple[Any, ...], float] = {}
        self._domain_times: dict[str, deque[float]] = defaultdict(deque)
        self._parent_domains: dict[str, deque[tuple[str, float]]] = defaultdict(deque)

    def start(self) -> None:
        with self._lock:
            if self.is_running:
                return
            if not HAS_SCAPY:
                self.last_error = "Scapy is not installed. Install project requirements, then retry capture."
                return
            self.last_error = None
            self._stop_event.clear()
            self.is_running = True
            threading.Thread(target=self._processing_loop, daemon=True, name="DNS-packet-analysis").start()
            self._thread = threading.Thread(target=self._capture_loop, daemon=True, name="DNS-packet-capture")
            self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        with self._lock:
            self.is_running = False

    def _enqueue_packet(self, packet: Any) -> None:
        try:
            self._packet_queue.put_nowait(packet)
        except queue.Full:
            self.dropped_packet_count += 1

    def _processing_loop(self) -> None:
        while not self._stop_event.is_set() or not self._packet_queue.empty():
            try:
                packet = self._packet_queue.get(timeout=0.2)
            except queue.Empty:
                continue
            try:
                self._handle_packet(packet)
            except Exception as error:
                self.last_error = f"DNS packet processing failed: {error}"
            finally:
                self._packet_queue.task_done()

    def _capture_loop(self) -> None:
        try:
            while not self._stop_event.is_set():
                sniff(
                    iface=self.interface,
                    filter="udp port 53 or tcp port 53",
                    prn=self._enqueue_packet,
                    store=False,
                    timeout=1,
                )
        except Exception as error:
            self.last_error = f"Packet capture failed: {error}. On Windows, install Npcap and run the app with capture permissions."
        finally:
            self.is_running = False
            self._stop_event.set()

    def _handle_packet(self, packet: Any) -> None:
        if not HAS_SCAPY or not packet.haslayer(DNS) or not packet.haslayer(DNSQR):
            return
        dns = packet[DNS]
        question = packet[DNSQR]
        qname = question.qname.decode("ascii", errors="ignore").rstrip(".").lower()
        if not qname or not self._is_domain_name(qname):
            return
        source_ip, destination_ip = self._addresses(packet)
        if not source_ip or not destination_ip:
            return
        transport = packet[UDP] if packet.haslayer(UDP) else packet[TCP] if packet.haslayer(TCP) else None
        if transport is None:
            return
        query_type = DNS_TYPE_MAP.get(int(question.qtype), f"TYPE{int(question.qtype)}")
        dns_id = int(dns.id)
        if int(dns.qr) == 0:
            self._record_query(packet, qname, query_type, source_ip, destination_ip, transport, dns_id)
        else:
            self._record_response(packet, qname, source_ip, destination_ip, transport, dns_id, dns)

    @staticmethod
    def _is_domain_name(value: str) -> bool:
        if len(value) > 253:
            return False
        try:
            ipaddress.ip_address(value)
            return False
        except ValueError:
            return all(label and len(label) <= 63 for label in value.split("."))

    @staticmethod
    def _addresses(packet: Any) -> tuple[str | None, str | None]:
        if packet.haslayer(IP):
            return packet[IP].src, packet[IP].dst
        if packet.haslayer(IPv6):
            return packet[IPv6].src, packet[IPv6].dst
        return None, None

    def _record_query(
        self,
        packet: Any,
        domain: str,
        query_type: str,
        source_ip: str,
        destination_ip: str,
        transport: Any,
        dns_id: int,
    ) -> None:
        now = float(packet.time)
        packet_key = (source_ip, destination_ip, domain, query_type, dns_id)
        with self._lock:
            self._expire_tracking(now)
            if now - self._recent_packets.get(packet_key, 0.0) < 0.75:
                return
            self._recent_packets[packet_key] = now
            domain_times = self._domain_times[domain]
            domain_times.append(now)
            while domain_times and now - domain_times[0] > 60:
                domain_times.popleft()
            components = parse_domain_components(domain)
            parent = f"{components['sld']}.{components['tld']}" if components["tld"] else components["sld"]
            parent_events = self._parent_domains[parent]
            parent_events.append((domain, now))
            while parent_events and now - parent_events[0][1] > 120:
                parent_events.popleft()
            unique_subdomains = len({name for name, _ in parent_events if name != parent})
            frequency = len(domain_times)

        analysis = analyze_domain(domain, frequency, unique_subdomains)
        event_time = datetime.fromtimestamp(now, timezone.utc).isoformat(timespec="milliseconds")
        event_key = hashlib.sha256(
            f"{event_time}|{source_ip}|{destination_ip}|{dns_id}|{domain}|{query_type}".encode()
        ).hexdigest()
        query_id = record_observation(
            timestamp=event_time,
            source_ip=source_ip,
            destination_ip=destination_ip,
            domain=domain,
            query_type=query_type,
            risk_score=analysis["risk_score"],
            status=analysis["classification"],
            reasons=analysis["reasons"],
            anomaly=analysis["anomaly"],
            event_key=event_key,
        )
        if query_id is not None:
            source_port = int(transport.sport)
            destination_port = int(transport.dport)
            pending_key = (dns_id, source_ip, source_port, destination_ip, destination_port, domain)
            with self._lock:
                self._pending[pending_key] = (event_key, now)

    def _record_response(
        self,
        packet: Any,
        domain: str,
        source_ip: str,
        destination_ip: str,
        transport: Any,
        dns_id: int,
        dns: Any,
    ) -> None:
        response_key = (
            dns_id, destination_ip, int(transport.dport), source_ip, int(transport.sport), domain,
        )
        with self._lock:
            pending = self._pending.pop(response_key, None)
        if not pending:
            return
        event_key, _ = pending
        rcode = int(dns.rcode)
        records = [
            answer.rdata.decode("utf-8", errors="replace")
            if isinstance(answer.rdata, bytes)
            else str(answer.rdata)
            for answer in (dns.an or [])
            if isinstance(answer, DNSRR)
        ]
        response = RCODE_MAP.get(rcode, f"RCODE{rcode}")
        if records:
            response = f"{response}: {', '.join(records)}"
        complete_response(event_key, response)

    def _expire_tracking(self, now: float) -> None:
        self._recent_packets = {
            key: timestamp for key, timestamp in self._recent_packets.items() if now - timestamp <= 2
        }
        self._pending = {
            key: pending for key, pending in self._pending.items() if now - pending[1] <= 10
        }

    def clear_session_tracking(self) -> None:
        with self._lock:
            self._pending.clear()
            self._recent_packets.clear()
            self._domain_times.clear()
            self._parent_domains.clear()


@st.cache_resource
def get_global_monitor() -> DnsRealtimeMonitor:
    return DnsRealtimeMonitor()
