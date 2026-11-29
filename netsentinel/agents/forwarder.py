from __future__ import annotations

import logging
import os
import queue
import threading
import time
from typing import Optional

import requests

from netsentinel.schemas import NetworkEvent

log = logging.getLogger("netsentinel.forwarder")


class RailwayEventForwarder:
    """Background, bounded-queue HTTPS forwarder for Windows packet metadata."""

    def __init__(
        self,
        base_url: Optional[str] = None,
        token: Optional[str] = None,
        batch_size: int = 100,
        queue_size: int = 5000,
        timeout: float = 8.0,
        retries: int = 3,
    ):
        self.base_url = (
            base_url or os.getenv(
                "NS_AGENT_URL",
                "https://netsentinel-api-production.up.railway.app"
            )
        ).rstrip("/")
        self.token = token if token is not None else os.getenv("NS_AGENT_TOKEN", "")
        self.batch_size = max(1, min(int(batch_size), 200))
        self.timeout = max(1.0, float(timeout))
        self.retries = max(1, int(retries))
        self._queue: queue.Queue[NetworkEvent] = queue.Queue(
            maxsize=max(100, int(queue_size))
        )
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._session = requests.Session()
        self.stats = {"queued": 0, "sent": 0, "dropped": 0, "failed_batches": 0}

    def submit(self, events: list[NetworkEvent]) -> None:
        """Called by monitor subscriber; never performs network I/O."""
        for event in events:
            try:
                self._queue.put_nowait(event)
                self.stats["queued"] += 1
            except queue.Full:
                self.stats["dropped"] += 1

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        if not self.token:
            log.warning("Railway forwarding disabled: NS_AGENT_TOKEN is not configured")
            return
        if not self.base_url.lower().startswith("https://"):
            raise ValueError("Agent endpoint must use HTTPS")
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, name="ns-railway-forwarder", daemon=True
        )
        self._thread.start()
        log.info("Railway event forwarder started")

    def _send(self, batch: list[NetworkEvent]) -> bool:
        payload = {"events": [event.model_dump(mode="json") for event in batch]}
        url = f"{self.base_url}/api/agent/events"

        for attempt in range(self.retries):
            try:
                response = self._session.post(
                    url,
                    json=payload,
                    headers={"X-Agent-Token": self.token},
                    timeout=self.timeout,
                )
                if response.status_code == 200:
                    self.stats["sent"] += len(batch)
                    return True

                if response.status_code in (400, 401, 403, 404, 422):
                    log.error(
                        "Railway rejected event batch (HTTP %s); check agent configuration",
                        response.status_code,
                    )
                    break

                log.warning("Railway returned HTTP %s", response.status_code)

            except requests.RequestException as exc:
                log.warning("Railway delivery attempt failed: %s", type(exc).__name__)

            if attempt + 1 < self.retries:
                self._stop.wait(min(2 ** attempt, 8))

        self.stats["failed_batches"] += 1
        return False

    def _run(self) -> None:
        batch: list[NetworkEvent] = []
        last_flush = time.monotonic()

        while not self._stop.is_set() or not self._queue.empty():
            try:
                batch.append(self._queue.get(timeout=0.2))
            except queue.Empty:
                pass

            due = time.monotonic() - last_flush >= 1.0
            if batch and (len(batch) >= self.batch_size or due or self._stop.is_set()):
                self._send(batch)
                for _ in batch:
                    self._queue.task_done()
                batch = []
                last_flush = time.monotonic()

        if batch:
            self._send(batch)
            for _ in batch:
                self._queue.task_done()

        self._session.close()
        log.info("Railway forwarder stopped: %s", self.stats)

    def stop(self, timeout: float = 15.0) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=timeout)
            if self._thread.is_alive():
                log.warning("Forwarder still has pending events after shutdown timeout")
