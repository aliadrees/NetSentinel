from netsentinel.detection.engine import DetectionEngine, Thresholds

def make_events(count):
    events = []
    for port in range(1000, 1000 + count):
        events.append({
            "timestamp": 1000.0 + port / 100000,
            "src_ip": "192.0.2.10",
            "dst_ip": "198.51.100.20",
            "src_port": 50000,
            "dst_port": port,
            "protocol": "TCP",
            "tcp_flags": "S",
            "length": 60,
            "event_id": f"TEST-{count}-{port}"
        })
    return events

thresholds = Thresholds()
thresholds.cooldown_s = 0

for count in (14, 15):
    engine = DetectionEngine(thresholds=thresholds, ml_enabled=False)
    results = engine.process(make_events(count))

    scans = [d for d in results if d.detector == "port_scan"]

    print(f"\nPorts tested: {count}")
    print("Port scan detected:", bool(scans))

    for detection in scans:
        print("Detection:", detection.as_dict())

