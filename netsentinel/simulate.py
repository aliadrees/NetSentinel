"""Labelled traffic *simulation* used ONLY by tests and the evaluation tool.

It never feeds the live dashboard. Results measured on simulated traffic validate detector logic
and thresholds; they are NOT a claim about accuracy on real-world networks. For real numbers,
capture your own lab traffic and use `python -m netsentinel.tools.evaluate db ...`.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field

from netsentinel.detection.engine import iso
from netsentinel.schemas import NetworkEvent


def _ev(t, src, dst, dport, flags="", proto="TCP", length=60, sport=None, rng=None):
    sport = sport if sport is not None else (rng.randint(32768, 60999) if rng else 40000)
    return NetworkEvent(timestamp=iso(t), src_ip=src, dst_ip=dst, src_port=sport if proto in ("TCP", "UDP") else None,
                        dst_port=dport if proto in ("TCP", "UDP") else None, protocol=proto,
                        tcp_flags=flags if proto == "TCP" else None, length=length, ttl=64)


@dataclass
class Scenario:
    name: str
    attack: bool
    attackers: set = field(default_factory=set)
    events: list = field(default_factory=list)
    start: float = 0.0

    def sorted_events(self):
        return sorted(self.events, key=lambda e: e.timestamp)


# ----------------------------------------------------------------------- attacks
def syn_scan(rng, t0, src, dst, n_ports, rate, flags="S", open_ports=(22, 80, 445), sequential=True):
    ports = list(range(1, n_ports + 1)) if sequential else rng.sample(range(1, 65535), n_ports)
    ev = []
    for i, p in enumerate(ports):
        t = t0 + i / rate
        sp = rng.randint(32768, 60999)
        ev.append(_ev(t, src, dst, p, flags, sport=sp))
        if flags == "S":
            ev.append(_ev(t + 0.0004, dst, src, sp, "SA" if p in open_ports else "RA", sport=p))
    return Scenario(f"{'syn' if flags == 'S' else flags or 'null'}_scan_{n_ports}p@{rate}", True, {src}, ev, t0)


def udp_scan(rng, t0, src, dst, n_ports, rate):
    ev = [_ev(t0 + i / rate, src, dst, 1 + i, proto="UDP", length=42, rng=rng) for i in range(n_ports)]
    return Scenario(f"udp_scan_{n_ports}p@{rate}", True, {src}, ev, t0)


def host_sweep(rng, t0, src, prefix, n_hosts, rate, port=445):
    ev = [_ev(t0 + i / rate, src, f"{prefix}.{10 + i}", port, "S", rng=rng) for i in range(n_hosts)]
    return Scenario(f"host_sweep_{n_hosts}h@{rate}", True, {src}, ev, t0)


def ping_sweep(rng, t0, src, prefix, n_hosts, rate):
    ev = [_ev(t0 + i / rate, src, f"{prefix}.{10 + i}", None, proto="ICMP", length=84) for i in range(n_hosts)]
    return Scenario(f"ping_sweep_{n_hosts}h@{rate}", True, {src}, ev, t0)


def arp_scan(rng, t0, src, prefix, n_hosts, rate):
    ev = [_ev(t0 + i / rate, src, f"{prefix}.{10 + i}", None, proto="ARP", length=42) for i in range(n_hosts)]
    return Scenario(f"arp_scan_{n_hosts}h@{rate}", True, {src}, ev, t0)


def syn_flood(rng, t0, src, dst, rate, dur, port=80):
    ev = [_ev(t0 + i / rate, src, dst, port, "S", rng=rng) for i in range(int(rate * dur))]
    return Scenario(f"syn_flood_{rate}pps", True, {src}, ev, t0)


def udp_flood(rng, t0, src, dst, rate, dur):
    ev = [_ev(t0 + i / rate, src, dst, rng.randint(1, 65535), proto="UDP", length=512, rng=rng)
          for i in range(int(rate * dur))]
    return Scenario(f"udp_flood_{rate}pps", True, {src}, ev, t0)


def slow_scan(rng, t0, src, dst, interval, n_ports):
    ev = [_ev(t0 + i * interval, src, dst, 1 + i, "S", rng=rng) for i in range(n_ports)]
    return Scenario(f"slow_scan_1port/{interval}s", True, {src}, ev, t0)


# ----------------------------------------------------------------------- benign
def _flow(rng, t, client, server, port, n_pkts):
    sp = rng.randint(32768, 60999)
    ev = [_ev(t, client, server, port, "S", sport=sp), _ev(t + 0.02, server, client, sp, "SA", sport=port),
          _ev(t + 0.021, client, server, port, "A", sport=sp)]
    for i in range(n_pkts):
        tt = t + 0.05 + i * rng.uniform(0.01, 0.2)
        ev.append(_ev(tt, server, client, sp, "PA", length=rng.choice([66, 400, 1400, 1500]), sport=port))
        ev.append(_ev(tt + 0.001, client, server, port, "A", length=66, sport=sp))
    return ev


def benign_browsing(rng, t0, client, dur):
    sites = [f"142.250.{rng.randint(1, 250)}.{rng.randint(1, 250)}" for _ in range(8)]
    ev, t = [], t0
    while t < t0 + dur:
        site = rng.choice(sites)
        for _ in range(rng.randint(1, 6)):                      # a page opens several connections
            ev += _flow(rng, t + rng.uniform(0, 0.5), client, site, 443, rng.randint(5, 40))
        ev.append(_ev(t, client, "192.168.1.1", 53, proto="UDP", length=74, rng=rng))
        ev.append(_ev(t + 0.02, "192.168.1.1", client, 40000, proto="UDP", length=120, sport=53))
        t += rng.uniform(1.5, 8)
    return Scenario("browsing", False, set(), ev, t0)


def benign_download(rng, t0, client, server, dur, pps=300):
    ev = []
    for i in range(int(pps * dur)):
        ev.append(_ev(t0 + i / pps, server, client, 50000, "A", length=1500, sport=443))
        if i % 2 == 0:
            ev.append(_ev(t0 + i / pps + 0.0002, client, server, 443, "A", length=66, sport=50000))
    return Scenario(f"download_{pps}pps", False, set(), ev, t0)


def benign_streaming_udp(rng, t0, client, server, dur, pps=350):
    ev = [_ev(t0 + i / pps, server, client, 50001, proto="UDP", length=1200, sport=443) for i in range(int(pps * dur))]
    return Scenario(f"quic_stream_{pps}pps", False, set(), ev, t0)


def benign_p2p(rng, t0, client, dur):
    ev = []
    for i in range(int(dur * 0.8)):                              # many peers, random ports
        peer = f"{rng.randint(11, 200)}.{rng.randint(1, 250)}.{rng.randint(1, 250)}.{rng.randint(1, 250)}"
        ev += _flow(rng, t0 + i * 1.2, client, peer, rng.randint(6881, 6999), rng.randint(2, 10))
    return Scenario("p2p_client", False, set(), ev, t0)


def benign_iot(rng, t0, client, dur):
    ev = [_ev(t0 + i * 5, client, "52.1.1.1", 8883, "PA", length=120, rng=rng) for i in range(int(dur / 5))]
    return Scenario("iot_heartbeat", False, set(), ev, t0)


def benign_lan(rng, t0, client, dur):
    ev = [_ev(t0 + i * 2, client, "224.0.0.251", 5353, proto="UDP", length=90, rng=rng) for i in range(int(dur / 2))]
    ev += [_ev(t0 + i * 7, client, "192.168.1.1", None, proto="ARP", length=42) for i in range(int(dur / 7))]
    return Scenario("lan_discovery", False, set(), ev, t0)


def benign_retry_loop(rng, t0, client, dur):
    """A client retrying a dead service at 2 SYN/s (hard negative: below the conn_rate threshold)."""
    ev = [_ev(t0 + i * 0.5, client, "192.168.1.50", 8080, "S", rng=rng) for i in range(int(dur * 2))]
    return Scenario("retry_loop_2per_s", False, set(), ev, t0)


def build_scenarios(seed: int = 1, n_benign: int = 40, n_attack: int = 40) -> list[Scenario]:
    rng = random.Random(seed)
    out: list[Scenario] = []
    t0 = 1_800_000_000.0
    for i in range(n_benign):
        c = f"192.168.1.{100 + i}"
        kind = i % 7
        if kind == 0:   s = benign_browsing(rng, t0, c, rng.randint(60, 180))
        elif kind == 1: s = benign_download(rng, t0, c, "151.101.1.69", rng.randint(20, 60), rng.choice([150, 300, 450]))
        elif kind == 2: s = benign_streaming_udp(rng, t0, c, "172.217.1.1", rng.randint(20, 60), rng.choice([200, 350, 450]))
        elif kind == 3: s = benign_p2p(rng, t0, c, rng.randint(60, 150))
        elif kind == 4: s = benign_iot(rng, t0, c, 120)
        elif kind == 5: s = benign_lan(rng, t0, c, 120)
        else:           s = benign_retry_loop(rng, t0, c, rng.randint(20, 60))
        out.append(s)
    attackers = [f"10.9.{i // 200}.{i % 200 + 5}" for i in range(n_attack)]
    for i in range(n_attack):
        a, tgt = attackers[i], "192.168.1.20"
        k = i % 10
        if k == 0:   s = syn_scan(rng, t0, a, tgt, rng.choice([25, 100, 1000]), rng.choice([50, 300, 1500]))
        elif k == 1: s = syn_scan(rng, t0, a, tgt, rng.choice([100, 500]), rng.choice([100, 800]), flags=rng.choice(["F", "", "FPU"]), sequential=False)
        elif k == 2: s = udp_scan(rng, t0, a, tgt, rng.choice([50, 200]), rng.choice([50, 400]))
        elif k == 3: s = host_sweep(rng, t0, a, "192.168.1", rng.choice([30, 100, 200]), rng.choice([20, 200]))
        elif k == 4: s = ping_sweep(rng, t0, a, "192.168.1", rng.choice([40, 120]), rng.choice([20, 100]))
        elif k == 5: s = syn_flood(rng, t0, a, tgt, rng.choice([100, 400, 2000]), 15)
        elif k == 6: s = udp_flood(rng, t0, a, tgt, rng.choice([800, 3000]), 12)
        elif k == 7: s = slow_scan(rng, t0, a, tgt, rng.choice([1.0, 2.0]), rng.choice([150, 200]))
        elif k == 8: s = arp_scan(rng, t0, a, "192.168.1", rng.choice([40, 120]), rng.choice([20, 100]))
        else:        s = rng.choice([syn_scan(rng, t0, a, tgt, 10, 5),                      # below threshold
                                     slow_scan(rng, t0, a, tgt, 6.0, 40)])                  # too stealthy
        out.append(s)
    return out


def training_events(seed: int = 99, clients: int = 20, dur: int = 400) -> list:
    """Benign-only traffic for fitting the Isolation Forest baseline."""
    rng = random.Random(seed)
    ev = []
    for i in range(clients):
        c, t0 = f"192.168.2.{10 + i}", 1_790_000_000.0
        for gen in (lambda: benign_browsing(rng, t0, c, dur), lambda: benign_iot(rng, t0, c, dur),
                    lambda: benign_download(rng, t0 + 30, c, "151.101.1.69", 40, rng.choice([100, 250]))):
            ev += gen().events
    return sorted(ev, key=lambda e: e.timestamp)
