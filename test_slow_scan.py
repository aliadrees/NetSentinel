from netsentinel.detection.engine import DetectionEngine, Thresholds

events = []

for i, port in enumerate(range(2000, 2040)):
    events.append({
        "timestamp": 2000.0 + i * 2,
        "src_ip": "192.0.2.11",
        "dst_ip": "198.51.100.21",
        "src_port": 50001,
        "dst_port": port,
        "protocol": "TCP",
        "tcp_flags": "S",
        "length": 60,
        "event_id": f"SLOW-TEST-{port}"
    })

engine = DetectionEngine(thresholds=Thresholds(), ml_enabled=False)
results = engine.process(events)

scans = [d for d in results if d.detector == "port_scan"]

print("Total events:", len(events))
print("Time span:", events[-1]["timestamp"] - events[0]["timestamp"], "seconds")
print("Port scan detected:", bool(scans))

for d in scans:
    print("Detection kind:", d.details["kind"])
    print("Distinct ports:", d.details["distinct_ports"])
    print("Threshold:", d.details["threshold"])
    print("Window:", d.details["window_s"], "seconds")
