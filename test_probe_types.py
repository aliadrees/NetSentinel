from netsentinel.detection.engine import DetectionEngine, Thresholds

tests = [
    ("SYN", "TCP", "S"),
    ("FIN", "TCP", "F"),
    ("NULL", "TCP", ""),
    ("XMAS", "TCP", "FPU"),
    ("UDP", "UDP", ""),
]

for name, protocol, flags in tests:
    events = []

    for i in range(15):
        events.append({
            "timestamp": 3000.0 + i * 0.01,
            "src_ip": "192.0.2.30",
            "dst_ip": "198.51.100.30",
            "src_port": 50000,
            "dst_port": 3000 + i,
            "protocol": protocol,
            "tcp_flags": flags,
            "length": 60,
            "event_id": f"{name}-{i}"
        })

    engine = DetectionEngine(
        thresholds=Thresholds(cooldown_s=0),
        ml_enabled=False
    )

    results = engine.process(events)
    scans = [d for d in results if d.detector == "port_scan"]

    print(f"{name}: {'DETECTED' if scans else 'NOT DETECTED'}")
