"""Detection engine: rule-based detectors + Isolation Forest anomaly detection.

Pure Python/NumPy logic with no I/O, so it can be unit-tested and evaluated offline.
All time handling uses *event* timestamps, so replaying a pcap behaves like live traffic.

Detectors (each yields a score in 0..1):
  port_scan        many distinct ports probed on one host (fast window + slow/stealth window)
  host_sweep       one port probed on many hosts, ICMP ping sweeps, ARP scans
  conn_rate        repeated SYNs to the same host:port (brute force / SYN flood pattern)
  volume           high rate of non-established traffic (UDP/ICMP/SYN floods); plain TCP data
                   flows (ACK set) are ignored so large downloads do not trigger it
  isolation_forest statistical outlier versus the learned baseline of this network
"""
from __future__ import annotations

import ipaddress
import math
import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Callable, Iterable, Optional

PROBE_FLAGS = {"S", "F", "", "FPU"}     # SYN, FIN, NULL and XMAS scan flag sets
FEATURE_NAMES = ["log_packets", "log_bytes", "log_distinct_hosts", "log_distinct_ports",
                 "syn_ratio", "mean_length", "udp_ratio", "icmp_ratio"]
ML_MIN_PACKETS = 5        # ignore near-empty windows
ML_MARGIN = -0.06         # decision_function must be below this to count as anomalous (tuned on simulation, see README)
ML_SCORE_CAP = 0.6        # ML alone is a *suspicion*, never enough for High/Critical
MAX_PER_SRC = 30000       # memory guard per source
EVAL_INTERVAL = 0.25      # event-seconds between rule evaluations of one source (CPU guard)


@dataclass
class Thresholds:
    window_s: float = 10
    portscan_ports: int = 15
    slow_window_s: float = 120
    slow_portscan_ports: int = 40
    sweep_hosts: int = 20
    conn_rate: int = 30
    volume_pps: int = 500
    cooldown_s: float = 60

    @classmethod
    def from_settings(cls, s) -> "Thresholds":
        return cls(window_s=s.window_seconds, portscan_ports=s.portscan_ports,
                   slow_window_s=s.slow_window_seconds, slow_portscan_ports=s.slow_portscan_ports,
                   sweep_hosts=s.sweep_hosts, conn_rate=s.conn_rate, volume_pps=s.volume_pps,
                   cooldown_s=s.detection_cooldown_seconds)

    def as_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass
class Detection:
    src_ip: str
    dst_ip: Optional[str]
    detector: str
    category: str
    score: float
    details: dict = field(default_factory=dict)
    window_start: Optional[str] = None
    window_end: Optional[str] = None
    event_ids: list = field(default_factory=list)
    device_id: Optional[str] = None

    def as_dict(self) -> dict:
        return dict(self.__dict__)


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="microseconds")


@lru_cache(maxsize=8192)
def _special(ip: Optional[str]) -> bool:
    """Multicast / broadcast / unspecified destinations are never counted as scan targets."""
    if not ip:
        return True
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return a.is_multicast or a.is_unspecified or ip == "255.255.255.255"


def _scale(n: float, thr: float, lo: float, hi: float) -> float:
    """lo at the threshold, rising linearly to hi at 10x the threshold."""
    x = (n - thr) / (9.0 * max(thr, 1))
    return lo + (hi - lo) * min(1.0, max(0.0, x))


def _norm(e: Any):
    g = e.get if isinstance(e, dict) else (lambda k, d=None: getattr(e, k, d))
    src = g("src_ip")
    if not src or src in ("0.0.0.0", "::"):
        return None
    ts = g("timestamp")
    t = float(ts) if isinstance(ts, (int, float)) else datetime.fromisoformat(ts).timestamp()
    return src, (t, g("protocol"), g("dst_ip"), g("src_port"), g("dst_port"),
                 g("tcp_flags") or "", int(g("length", 0) or 0), g("event_id"))


# tuple indexes
T, PROTO, DST, SPORT, DPORT, FLAGS, LEN, EID = range(8)


def _is_probe(t) -> bool:
    # TCP reconnaissance probes and UDP probes.
    return (
        (t[PROTO] == "TCP" and t[FLAGS] in PROBE_FLAGS)
        or t[PROTO] == "UDP"
    )


def _is_tcp_syn(t) -> bool:
    # Only an initial TCP SYN, not SYN-ACK or other TCP flags.
    return t[PROTO] == "TCP" and t[FLAGS] == "S"


def _sample_ids(ts: list) -> list:
    ids = [t[EID] for t in ts if t[EID]]
    return ids if len(ids) <= 200 else ids[:150] + ids[-50:]


class _Acc:
    """Per-(source, window) accumulator for ML features."""
    __slots__ = ("n", "bytes", "dsts", "dports", "syn", "udp", "icmp")

    def __init__(self):
        self.n = self.bytes = self.syn = self.udp = self.icmp = 0
        self.dsts: set = set()
        self.dports: set = set()

    def add(self, t) -> None:
        self.n += 1
        self.bytes += t[LEN]
        if t[DST]:
            self.dsts.add(t[DST])
        if t[DPORT] is not None:
            self.dports.add(t[DPORT])
        if t[PROTO] == "TCP" and t[FLAGS] == "S":
            self.syn += 1
        elif t[PROTO] == "UDP":
            self.udp += 1
        elif t[PROTO] in ("ICMP", "ICMPv6"):
            self.icmp += 1

    def vector(self) -> list:
        n = max(self.n, 1)
        return [math.log1p(self.n), math.log1p(self.bytes), math.log1p(len(self.dsts)),
                math.log1p(len(self.dports)), self.syn / n, self.bytes / n, self.udp / n, self.icmp / n]


class DetectionEngine:
    def __init__(self, thresholds: Optional[Thresholds] = None, ml_enabled: bool = True,
                 ml_min_windows: int = 150, contamination: float = 0.01):
        self.th = thresholds or Thresholds()
        self.ml_enabled = ml_enabled
        self.ml_min_windows = ml_min_windows
        self.contamination = contamination
        self.model = None
        self.model_info: dict = {}
        self.on_trained: Optional[Callable[[dict], None]] = None
        self._hist: dict[str, deque] = defaultdict(lambda: deque(maxlen=MAX_PER_SRC))
        self._last: dict[tuple, tuple[float, float]] = {}
        self._acc: dict[tuple, _Acc] = {}
        self._rule_hit: set = set()
        self._slow_checked: dict[str, float] = {}
        self._eval_at: dict[str, float] = {}
        self._dirty: set = set()
        self._clean: list = []

    # ------------------------------------------------------------------ public API
    def process(self, events: Iterable[Any]) -> list[Detection]:
        """Feed a batch of events (NetworkEvent objects or DB rows); return new detections."""
        touched: set = set()
        latest = 0.0
        w = self.th.window_s
        for e in events:
            n = _norm(e)
            if n is None:
                continue
            src, t = n
            self._hist[src].append(t)
            key = (src, int(t[T] // w))
            self._acc.setdefault(key, _Acc()).add(t)
            touched.add(src)
            latest = max(latest, t[T])
        if not touched:
            return []
        out: list[Detection] = []
        for src in touched:
            self._prune(src, latest)
            if latest - self._eval_at.get(src, -1e18) >= EVAL_INTERVAL:
                self._eval_at[src] = latest
                self._dirty.discard(src)
                out += self._rules(src, latest)
            else:
                self._dirty.add(src)                 # evaluated on the next tick/flush at the latest
        out += self._close_buckets(latest)
        return out

    def _eval_dirty(self) -> list[Detection]:
        out: list[Detection] = []
        for src in list(self._dirty):
            d = self._hist.get(src)
            if d:
                self._eval_at[src] = d[-1][T]
                out += self._rules(src, d[-1][T])
        self._dirty.clear()
        return out

    def tick(self, now: Optional[float] = None) -> list[Detection]:
        """Wall-clock housekeeping for live capture: close idle windows, drop silent sources."""
        now = now if now is not None else time.time()
        out = self._eval_dirty() + self._close_buckets(now)
        cut = now - self.th.slow_window_s
        for src in [s for s, d in self._hist.items() if not d or d[-1][T] < cut]:
            del self._hist[src]
            self._slow_checked.pop(src, None)
            self._eval_at.pop(src, None)
        for k in [k for k, (ts, _) in self._last.items() if now - ts > 10 * self.th.cooldown_s]:
            del self._last[k]
        return out

    def flush(self) -> list[Detection]:
        """Close every open ML window (end of a replay / test)."""
        return self._eval_dirty() + self._close_buckets(0.0, final=True)

    def status(self) -> dict:
        return {"ml_enabled": self.ml_enabled, "model_trained": self.model is not None,
                "clean_windows_collected": len(self._clean), "windows_needed": self.ml_min_windows,
                "tracked_sources": len(self._hist), **self.model_info}

    # ------------------------------------------------------------------ rules
    def _prune(self, src: str, latest: float) -> None:
        d = self._hist[src]
        cut = latest - self.th.slow_window_s
        while d and d[0][T] < cut:
            d.popleft()

    def _emit(self, out: list, src: str, det: Detection, now: float, hit_key: tuple) -> None:
        self._rule_hit.add(hit_key)
        key = (src, det.detector, det.category, det.dst_ip)
        last = self._last.get(key)
        if last and now - last[0] < self.th.cooldown_s and det.score < last[1] + 0.1:
            return                                  # duplicate suppression
        self._last[key] = (now, det.score)
        out.append(det)

    def _rules(self, src: str, now: float) -> list[Detection]:
        th = self.th
        out: list[Detection] = []
        d = self._hist[src]
        short = []
        for t in reversed(d):                       # newest first: stop at the window edge (cheap)
            if t[T] < now - th.window_s:
                break
            short.append(t)
        short.reverse()
        hit = (src, int(now // th.window_s))

        # the slow/stealth window scans the whole history, so run it at most once per event-second per source
        windows = [("fast", short, th.portscan_ports, th.window_s)]
        if now - self._slow_checked.get(src, -1e18) >= 1.0:
            self._slow_checked[src] = now
            windows.append(("slow", list(d), th.slow_portscan_ports, th.slow_window_s))

        # ---- separate TCP SYN, UDP and TCP stealth port scans ----
        probe_types = [
            ("TCP SYN", "TCP SYN Port Scan", _is_tcp_syn),
            ("UDP", "UDP Port Scan", lambda t: t[PROTO] == "UDP"),
            ("TCP Stealth", "TCP Stealth Scan",
             lambda t: t[PROTO] == "TCP" and t[FLAGS] in {"F", "", "FPU"}),
        ]

        for probe_name, category, matcher in probe_types:
            for kind, win, thr, wlen in windows:
                by: dict = defaultdict(set)

                for t in win:
                    if matcher(t) and t[DPORT] is not None and not _special(t[DST]):
                        by[t[DST]].add(t[DPORT])

                if not by:
                    continue

                tgt = max(by, key=lambda k: len(by[k]))
                n = len(by[tgt])

                if n < thr:
                    continue

                probes = [
                    t for t in win
                    if matcher(t) and t[DST] == tgt
                ]

                span = max(probes[-1][T] - probes[0][T], 0.001)

                self._emit(out, src, Detection(
                    src, tgt, "port_scan", category,
                    round(_scale(n, thr, 0.5, 1.0), 4),
                    {
                        "kind": kind,
                        "probe_type": probe_name,
                        "target_ip": tgt,
                        "distinct_ports": n,
                        "ports_sample": sorted(by[tgt])[:30],
                        "probe_packets": len(probes),
                        "duration_s": round(span, 3),
                        "rate_pps": round(len(probes) / span, 1),
                        "threshold": thr,
                        "window_s": wlen,
                        "probe_flags": dict(
                            Counter(f"{t[PROTO]}:{t[FLAGS]}" for t in probes)
                        ),
                    },
                    iso(probes[0][T]), iso(probes[-1][T]),
                    _sample_ids(probes)
                ), now, hit)

                break

        # ---- host sweep (one port, many hosts) / ping sweep / ARP scan ----
        byport: dict = defaultdict(set)
        for t in short:
            if _is_probe(t) and t[DPORT] is not None and not _special(t[DST]):
                byport[t[DPORT]].add(t[DST])
        icmp_hosts = {t[DST] for t in short if t[PROTO] == "ICMP" and not _special(t[DST])}
        arp_hosts = {t[DST] for t in short if t[PROTO] == "ARP" and t[DST]}
        sweeps = []
        if byport:
            p = max(byport, key=lambda k: len(byport[k]))
            sweeps.append(("Host Sweep", f"port {p}", len(byport[p]), byport[p]))
        sweeps.append(("Host Sweep", "ICMP echo", len(icmp_hosts), icmp_hosts))
        sweeps.append(("ARP Scan", "ARP who-has", len(arp_hosts), arp_hosts))
        for cat, how, n, hosts in sweeps:
            if n >= th.sweep_hosts:
                evs = [t for t in short if t[DST] in hosts]
                self._emit(out, src, Detection(
                    src, None, "host_sweep", cat, round(_scale(n, th.sweep_hosts, 0.45, 0.95), 4),
                    {"method": how, "distinct_hosts": n, "hosts_sample": sorted(hosts)[:20],
                     "threshold": th.sweep_hosts, "window_s": th.window_s},
                    iso(evs[0][T]), iso(evs[-1][T]), _sample_ids(evs)), now, hit)

        # ---- repeated connection attempts to one host:port ----
        cnt: Counter = Counter((t[DST], t[DPORT]) for t in short
                               if t[PROTO] == "TCP" and t[FLAGS] == "S" and not _special(t[DST]))
        if cnt:
            (dst, dport), n = cnt.most_common(1)[0]
            if n >= th.conn_rate:
                evs = [t for t in short if t[DST] == dst and t[DPORT] == dport and t[FLAGS] == "S"]
                span = max(evs[-1][T] - evs[0][T], 0.001)
                self._emit(out, src, Detection(
                    src, dst, "conn_rate", "Repeated Connection Attempts",
                    round(_scale(n, th.conn_rate, 0.45, 1.0), 4),
                    {"target_ip": dst, "target_port": dport, "syn_count": n, "duration_s": round(span, 3),
                     "rate_per_s": round(n / span, 1), "threshold": th.conn_rate, "window_s": th.window_s},
                    iso(evs[0][T]), iso(evs[-1][T]), _sample_ids(evs)), now, hit)

        # ---- traffic volume (non-established traffic only) ----
        nonest = [t for t in short if not (t[PROTO] == "TCP" and "A" in t[FLAGS])]
        limit = th.volume_pps * th.window_s
        if len(nonest) >= limit:
            top = Counter(t[DST] for t in nonest).most_common(1)[0][0]
            span = max(nonest[-1][T] - nonest[0][T], 0.001)
            self._emit(out, src, Detection(
                src, top, "volume", "Traffic Volume Anomaly",
                round(_scale(len(nonest), limit, 0.3, 0.6), 4),
                {"packets": len(nonest), "bytes": sum(t[LEN] for t in nonest), "rate_pps": round(len(nonest) / span, 1),
                 "top_target": top, "protocols": dict(Counter(t[PROTO] for t in nonest)),
                 "threshold_pps": th.volume_pps, "window_s": th.window_s},
                iso(nonest[0][T]), iso(nonest[-1][T]), _sample_ids(nonest)), now, hit)
        return out

    # ------------------------------------------------------------------ machine learning
    def _close_buckets(self, latest: float, final: bool = False) -> list[Detection]:
        cur = int(latest // self.th.window_s)
        keys = [k for k in self._acc if final or k[1] < cur]
        if not keys:
            return []
        rows = []
        for k in keys:
            acc = self._acc.pop(k)
            hit = k in self._rule_hit
            self._rule_hit.discard(k)
            if acc.n >= ML_MIN_PACKETS:
                rows.append((k, acc, hit))
        out: list[Detection] = []
        if not self.ml_enabled or not rows:
            return out
        if self.model is not None:
            dec = self.model.decision_function([a.vector() for _, a, _ in rows])
            for (k, acc, _), d in zip(rows, dec):
                if d < ML_MARGIN:
                    score = min(ML_SCORE_CAP, 1.0 / (1.0 + math.exp(8.0 * float(d))))
                    w0 = k[1] * self.th.window_s
                    out.append(Detection(
                        k[0], None, "isolation_forest", "Behavioral Anomaly (ML)", round(score, 4),
                        {"decision_function": round(float(d), 4), "packets": acc.n, "bytes": acc.bytes,
                         "distinct_hosts": len(acc.dsts), "distinct_ports": len(acc.dports),
                         "features": dict(zip(FEATURE_NAMES, [round(v, 3) for v in acc.vector()]))},
                        iso(w0), iso(w0 + self.th.window_s), []))
        else:
            # learn only from windows in which no rule fired (keeps attacks out of the baseline)
            self._clean += [a.vector() for _, a, hit in rows if not hit]
            if len(self._clean) >= self.ml_min_windows:
                self.train(self._clean)
        return out

    def train(self, vectors: list) -> None:
        from sklearn.ensemble import IsolationForest
        import numpy as np
        X = np.array(vectors, dtype=float)
        m = IsolationForest(n_estimators=100, contamination=min(0.5, max(0.001, self.contamination)),
                            random_state=42)
        m.fit(X)
        self.model = m
        self.model_info = {"trained_on_windows": int(len(X)), "trained_at": iso(time.time())}
        self._clean = []
        if self.on_trained:
            self.on_trained(self.model_info)

    def save(self, path: str) -> None:
        import os
        import joblib
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        joblib.dump({"model": self.model, "info": self.model_info}, path)

    def load(self, path: str) -> bool:
        import os
        if not os.path.exists(path):
            return False
        import joblib
        blob = joblib.load(path)
        self.model, self.model_info = blob["model"], blob.get("info", {})
        return True
