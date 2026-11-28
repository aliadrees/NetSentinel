from netsentinel.config import Settings

s = Settings()

print("Fast window:", s.window_seconds)
print("Fast ports:", s.portscan_ports)
print("Slow window:", s.slow_window_seconds)
print("Slow ports:", s.slow_portscan_ports)
print("Host sweep:", s.sweep_hosts)
print("Cooldown:", s.detection_cooldown_seconds)
