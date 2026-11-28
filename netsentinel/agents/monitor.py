"""Agent 1: Network Monitoring Agent.

Captures packets with Scapy (Npcap on Windows), converts them to structured
NetworkEvents and persists them in batches. Only header metadata is recorded;
payloads are never stored, and encrypted content is not (and cannot be) inspected.
"""
from __future__ import annotations

import queue
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from typing import Callable, Optional

from scapy.all import AsyncSniffer
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP

from netsentinel.agents.base import BaseAgent
from netsentinel.config import Settings
from netsentinel.db.database import Database
from netsentinel.schemas import NetworkEvent


def parse_packet(pkt, iface: Optional[str] = None) -> Optional[NetworkEvent]:
    """Convert a Scapy packet to a NetworkEvent; None if not an IP/ARP packet."""
    ts = datetime.fromtimestamp(float(pkt.time), tz=timezone.utc).isoformat(timespec="microseconds")
    length = len(pkt)

    if pkt.haslayer(ARP):
        a = pkt[ARP]
        return NetworkEvent(timestamp=ts, src_ip=a.psrc, dst_ip=a.pdst, protocol="ARP",
                            length=length, iface=iface)

    if pkt.haslayer(IP):
        ip = pkt[IP]
        src, dst, ttl, proto_num = ip.src, ip.dst, int(ip.ttl), ip.proto
    elif pkt.haslayer(IPv6):
        ip = pkt[IPv6]
        src, dst, ttl, proto_num = ip.src, ip.dst, int(ip.hlim), ip.nh
    else:
        return None

    sport = dport = flags = None
    if pkt.haslayer(TCP):
        t = pkt[TCP]
        proto, sport, dport, flags = "TCP", int(t.sport), int(t.dport), str(t.flags)
    elif pkt.haslayer(UDP):
        u = pkt[UDP]
        proto, sport, dport = "UDP", int(u.sport), int(u.dport)
    elif pkt.haslayer(ICMP):
        proto = "ICMP"
    elif proto_num == 58:
        proto = "ICMPv6"
    else:
        proto = "OTHER"

    return NetworkEvent(timestamp=ts, src_ip=src, dst_ip=dst, src_port=sport, dst_port=dport,
                        protocol=proto, tcp_flags=flags, length=length, ttl=ttl, iface=iface)


class MonitoringAgent(BaseAgent):
    name = "monitoring"

    def __init__(self, db: Database, settings: Settings, offline: Optional[str] = None):
        super().__init__(db)
        self.s = settings
        self.offline = offline  # pcap path (used for tests/replay); None = live capture
        self._q: queue.Queue[NetworkEvent] = queue.Queue(maxsize=settings.queue_size)
        self._sniffer: Optional[AsyncSniffer] = None
        self._writer: Optional[threading.Thread] = None
        self._subs: list[Callable[[list[NetworkEvent]], None]] = []
        self._lock = threading.Lock()
        self.stats = {"captured": 0, "stored": 0, "dropped": 0, "bytes": 0, "started_at": None}
        self.protocols: Counter = Counter()

    def subscribe(self, cb: Callable[[list[NetworkEvent]], None]) -> None:
        self._subs.append(cb)

    # ---- capture callback (runs in sniffer thread; must be fast) ----
    def _on_packet(self, pkt) -> None:
        try:
            ev = parse_packet(pkt, self.s.capture_iface)
            if ev is None:
                return
            self._q.put_nowait(ev)
            with self._lock:
                self.stats["captured"] += 1
                self.stats["bytes"] += ev.length
                self.protocols[ev.protocol] += 1
        except queue.Full:
            with self._lock:
                self.stats["dropped"] += 1
        except Exception:
            self.log.exception("packet parse error")

    # ---- DB writer ----
    def _writer_loop(self) -> None:
        batch: list[NetworkEvent] = []
        last = time.monotonic()
        while not (self._stop.is_set() and self._q.empty()):
            try:
                batch.append(self._q.get(timeout=0.2))
            except queue.Empty:
                pass
            due = time.monotonic() - last >= self.s.flush_interval
            if batch and (len(batch) >= self.s.batch_size or due):
                self._flush(batch)
                batch, last = [], time.monotonic()
            elif due:
                last = time.monotonic()
        if batch:
            self._flush(batch)

    def _flush(self, batch: list[NetworkEvent]) -> None:
        try:
            n = self.db.insert_events(batch)
            with self._lock:
                self.stats["stored"] += n
            for cb in self._subs:
                try:
                    cb(batch)
                except Exception:
                    self.log.exception("subscriber failed")
        except Exception:
            self.log.exception("DB write failed; %d events lost", len(batch))
            self.activity("db_write_failed", "ERROR", lost=len(batch))

    # ---- lifecycle ----
    def start(self) -> None:
        self._stop.clear()
        self.stats["started_at"] = time.time()
        self._writer = threading.Thread(target=self._writer_loop, name="ns-writer", daemon=True)
        self._writer.start()
        kw = dict(prn=self._on_packet, store=False)
        if self.offline:
            kw["offline"] = self.offline
        else:
            kw["filter"] = self.s.bpf_filter
            if self.s.capture_iface:
                kw["iface"] = self.s.capture_iface
        self._sniffer = AsyncSniffer(**kw)
        self._sniffer.start()
        self.activity("capture_started", iface=self.s.capture_iface or "default",
                      source=self.offline or "live", bpf=None if self.offline else self.s.bpf_filter)
        self.log.info("capture started (%s)", self.offline or self.s.capture_iface or "default iface")

    def capture_error(self) -> Optional[str]:
        """Error raised inside the sniffer thread (Npcap missing, no Administrator rights, bad interface)."""
        ex = getattr(self._sniffer, "exception", None) if self._sniffer else None
        return f"{type(ex).__name__}: {ex}" if ex else None

    def is_running(self) -> bool:
        return bool(self._sniffer and getattr(self._sniffer, "running", False))

    def wait_offline(self, timeout: float = 30) -> None:
        if self._sniffer and self._sniffer.thread:
            self._sniffer.thread.join(timeout)

    def stop(self) -> None:
        if self._sniffer and self._sniffer.running:
            self._sniffer.stop()
        self._stop.set()
        if self._writer:
            self._writer.join(timeout=10)
        self.activity("capture_stopped", **self.snapshot())
        self.log.info("capture stopped: %s", self.snapshot())

    def snapshot(self) -> dict:
        with self._lock:
            s = dict(self.stats)
            s["protocols"] = dict(self.protocols)
        up = (time.time() - s["started_at"]) if s["started_at"] else 0
        s["uptime_s"] = round(up, 1)
        s["packets_per_s"] = round(s["captured"] / up, 2) if up > 0 else 0.0
        s.pop("started_at")
        return s
