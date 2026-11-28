"""Live capture smoke test (run as Administrator on Windows with Npcap installed):
    python -m netsentinel.tools.capture_demo --seconds 15
"""
import argparse
import time

from netsentinel.agents.monitor import MonitoringAgent
from netsentinel.config import get_settings
from netsentinel.db.database import Database
from netsentinel.logging_setup import setup_logging

ap = argparse.ArgumentParser()
ap.add_argument("--seconds", type=int, default=15)
args = ap.parse_args()

s = get_settings()
setup_logging(s.log_level, s.log_file)
db = Database(s.db_path)
agent = MonitoringAgent(db, s)
agent.start()
try:
    time.sleep(args.seconds)
finally:
    agent.stop()
print("stats:", agent.snapshot())
for e in db.recent_events(5):
    print(e["timestamp"], e["src_ip"], "->", e["dst_ip"], e["protocol"], e["dst_port"], e["tcp_flags"])
