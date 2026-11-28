from netsentinel.detection.engine import DetectionEngine, Thresholds

engine = DetectionEngine(
    thresholds=Thresholds(),
    ml_enabled=True,
    ml_min_windows=150
)

events = []

# 151 windows: first 150 will close and become training data
for window in range(151):
    for packet in range(5):
        events.append({
            "timestamp": 10000.0 + window * 10 + packet * 0.1,
            "src_ip": "192.0.2.70",
            "dst_ip": "198.51.100.70",
            "src_port": 50000 + packet,
            "dst_port": 443,
            "protocol": "TCP",
            "tcp_flags": "A",
            "length": 60 + window % 80,
            "event_id": f"ML-{window}-{packet}"
        })

print("Total synthetic packets:", len(events))

results = engine.process(events)

print("\nML STATUS:")
print(engine.status())

print("\nModel trained:", engine.model is not None)
print("Training information:", engine.model_info)
print("Remaining clean windows:", len(engine._clean))

