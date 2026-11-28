from netsentinel.detection.engine import DetectionEngine, Thresholds

def run_test(name, events, expected_detector, expected):
    engine = DetectionEngine(
        thresholds=Thresholds(cooldown_s=0),
        ml_enabled=False
    )

    results = engine.process(events)
    results += engine.tick(now=events[-1]["timestamp"])

    detected = any(d.detector == expected_detector for d in results)

    print(
        f"{name}: "
        f"{'DETECTED' if detected else 'NOT DETECTED'} "
        f"| Expected: {'DETECTED' if expected else 'NOT DETECTED'} "
        f"| {'PASS' if detected == expected else 'FAIL'}"
    )

# Host sweep: same port, different destination hosts
for count in (19, 20):
    events = []
    for i in range(count):
        events.append({
            "timestamp": 4000.0 + i * 0.01,
            "src_ip": "192.0.2.40",
            "dst_ip": f"198.51.100.{i + 1}",
            "src_port": 50000,
            "dst_port": 443,
            "protocol": "TCP",
            "tcp_flags": "S",
            "length": 60,
            "event_id": f"SWEEP-{count}-{i}"
        })

    run_test(
        f"Host sweep ({count} hosts)",
        events, "host_sweep", count >= 20
    )

# Connection rate: repeated SYNs to same host and port
for count in (29, 30):
    events = []
    for i in range(count):
        events.append({
            "timestamp": 5000.0 + i * 0.01,
            "src_ip": "192.0.2.41",
            "dst_ip": "198.51.100.50",
            "src_port": 50000 + i,
            "dst_port": 443,
            "protocol": "TCP",
            "tcp_flags": "S",
            "length": 60,
            "event_id": f"CONN-{count}-{i}"
        })

    run_test(
        f"Connection rate ({count} SYNs)",
        events, "conn_rate", count >= 30
    )

# Traffic volume: UDP packets, all within the 10-second window
events = []
for i in range(5000):
    events.append({
        "timestamp": 6000.0 + i * 0.001,
        "src_ip": "192.0.2.42",
        "dst_ip": "198.51.100.60",
        "src_port": 50000,
        "dst_port": 9000,
        "protocol": "UDP",
        "tcp_flags": "",
        "length": 100,
        "event_id": f"VOLUME-{i}"
    })

run_test("Traffic volume (5000 UDP packets)", events, "volume", True)

