import logging
import threading

from netsentinel.db.database import Database


class BaseAgent:
    """Common lifecycle + activity logging for all agents."""
    name = "base"

    def __init__(self, db: Database):
        self.db = db
        self.log = logging.getLogger(f"agent.{self.name}")
        self._stop = threading.Event()

    def activity(self, action: str, level: str = "INFO", incident_id=None, **details) -> None:
        try:
            self.db.log_activity(self.name, action, level, incident_id, details or None)
        except Exception:  # never let telemetry crash an agent
            self.log.exception("failed to record activity")

    def start(self) -> None: raise NotImplementedError
    def stop(self) -> None: raise NotImplementedError
