from netsentinel.detection.engine import DetectionEngine, Thresholds

print("Engine imported successfully")
print("Thresholds:", Thresholds())
print("Test engine:", DetectionEngine(ml_enabled=False).status())
