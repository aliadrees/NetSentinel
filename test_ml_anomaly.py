from netsentinel.detection.engine import DetectionEngine, Thresholds

engine = DetectionEngine(
    thresholds=Thresholds(),
    ml_enabled=True,
    ml_min_windows=150
)

src = "192.0.2.70"
normal = []

# Train on 150 clean windows
for w in range(151):
    for p in range(5):
        normal.append({
            "timestamp": 10000.0 + w * 10 + p * 0.1,
            "src_ip": src,
            "dst_ip": "198.51.100.70",
            "src_port": 50000 + p,
            "dst_port": 443,
            "protocol": "TCP",
            "tcp_flags": "A",
            "length": 60 + w % 80,
            "event_id": f"N-{w}-{p}"
        })

engine.process(normal)
print("Model trained:", engine.model is not None)

# Generate stronger unusual traffic
unusual = []

for i in range(1000):
    dst = f"10.{(i // 65536) % 256}.{(i // 256) % 256}.{i % 256}"

    unusual.append({
        "timestamp": 11510.0 + i * 0.001,
        "src_ip": src,
        "dst_ip": dst,
        "src_port": 51000 + i % 1000,
        "dst_port": 1000 + i,
        "protocol": "TCP",
        "tcp_flags": "A",
        "length": 9000,
        "event_id": f"U-{i}"
    })

results = engine.process(unusual)

acc = engine._acc.get((src, 1151))

if acc:
    score = float(engine.model.decision_function([acc.vector()])[0])
    print("Unusual packets:", acc.n)
    print("Feature vector:", acc.vector())
    print("Anomaly score:", round(score, 4))
    print("Threshold:", -0.06)
    print("Below threshold:", score < -0.06)

results += engine.flush()

ml = [d for d in results if d.detector == "isolation_forest"]

print("ML detections:", len(ml))
for d in ml:
    print(d)

