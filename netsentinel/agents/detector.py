"""Agent 2: Threat Detection Agent. Consumes events from the Monitoring Agent, runs the
DetectionEngine, persists threat scores and forwards detections to subscribers."""
from __future__ import annotations

import queue
import threading
from typing import Callable, Optional

from netsentinel.agents.base import BaseAgent
from netsentinel.config import Settings
from netsentinel.db.database import Database
from netsentinel.detection.engine import Detection, DetectionEngine, Thresholds


class ThreatDetectionAgent(BaseAgent):
    name = "threat_detection"

    def __init__(self, db: Database, settings: Settings, engine: Optional[DetectionEngine] = None):
        super().__init__(db)
        self.s = settings
        self.engine = engine or DetectionEngine(Thresholds.from_settings(settings), settings.ml_enabled,
                                                settings.ml_min_windows, settings.ml_contamination)
        self.engine.on_trained = self._on_trained
        self._q: queue.Queue = queue.Queue(maxsize=500)
        self._subs: list[Callable[[Detection], None]] = []
        self._thread: Optional[threading.Thread] = None
        self.stats = {"batches": 0, "events_analyzed": 0, "detections": 0, "dropped_batches": 0}

    def subscribe(self, cb: Callable[[Detection], None]) -> None:
        self._subs.append(cb)

    def enqueue(self, batch: list, device_id: Optional[str] = None) -> None:
        try:
            self._q.put_nowait((batch, device_id))
        except queue.Full:
            self.stats["dropped_batches"] += 1

    def apply_thresholds(self) -> None:
        self.engine.th = Thresholds.from_settings(self.s)

    def _on_trained(self, info: dict) -> None:
        try:
            self.engine.save(self.s.model_path)
        except Exception:
            self.log.exception("could not save model")
        self.activity("model_trained", **info)
        self.log.info("Isolation Forest trained: %s", info)

    # core step (also called directly by tests)
    def handle_batch(self, batch: list, device_id: Optional[str] = None) -> list[Detection]:
        dets = self.engine.process(batch)
        for detection in dets:
            detection.device_id = device_id
        self.stats["batches"] += 1
        self.stats["events_analyzed"] += len(batch)
        self._publish(dets)
        return dets

    def _publish(self, dets: list[Detection]) -> None:
        for d in dets:
            self.stats["detections"] += 1
            try:
                self.db.insert_threat_score(d.as_dict())
            except Exception:
                self.log.exception("could not store threat score")
            self.activity("threat_detected", src_ip=d.src_ip, detector=d.detector, category=d.category,
                          score=d.score)
            for cb in self._subs:
                try:
                    cb(d)
                except Exception:
                    self.log.exception("detection subscriber failed")

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                item = self._q.get(timeout=1.0)
                if isinstance(item, tuple) and len(item) == 2:
                    batch, device_id = item
                else:
                    batch, device_id = item, None
                self.handle_batch(batch, device_id=device_id)
            except queue.Empty:
                try:
                    self._publish(self.engine.tick())
                except Exception:
                    self.log.exception("tick failed")
            except Exception:
                self.log.exception("detection error")
                self.activity("detection_error", "ERROR")

    def start(self) -> None:
        self._stop.clear()
        loaded = False
        if self.s.ml_enabled:
            try:
                loaded = self.engine.load(self.s.model_path)
            except Exception:
                self.log.exception("could not load model; will retrain")
        self._thread = threading.Thread(target=self._loop, name="ns-detect", daemon=True)
        self._thread.start()
        self.activity("detector_started", model_loaded=loaded, thresholds=self.engine.th.as_dict())

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        self.activity("detector_stopped", **self.stats)

    def snapshot(self) -> dict:
        return {**self.stats, **self.engine.status(), "queue": self._q.qsize()}
