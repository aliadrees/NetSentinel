"""Webcam access. The camera is opened ONLY when a flow explicitly asks for it (after an explicit consent click for
enrollment, or after the USB key verified for login) and is released when the flow ends."""
from __future__ import annotations

import logging
import os
import threading
import time
from typing import Callable, Optional

log = logging.getLogger("camera")


class CameraError(Exception):
    pass


class CameraNotFound(CameraError):
    pass


class CameraDisconnected(CameraError):
    pass


def _default_factory(index: int):
    import cv2
    cap = cv2.VideoCapture(index, cv2.CAP_DSHOW) if os.name == "nt" else cv2.VideoCapture(index)
    return cap


class CameraService:
    def __init__(self, index: int = 0, factory: Optional[Callable] = None, stall_seconds: float = 3.0):
        self.index, self.factory, self.stall_seconds = index, factory or _default_factory, stall_seconds
        self._lock = threading.Lock()
        self._cap = None
        self._owner: Optional[str] = None
        self._last_ok = 0.0
        self._preview: Optional[bytes] = None

    @property
    def owner(self) -> Optional[str]:
        return self._owner

    def open(self, owner: str) -> None:
        with self._lock:
            if self._cap is not None and self._owner != owner:
                raise CameraError("camera is in use by another authentication step")
            if self._cap is not None:
                return
            cap = self.factory(self.index)
            if cap is None or not cap.isOpened():
                if cap is not None:
                    cap.release()
                raise CameraNotFound("no webcam found, or camera access is blocked (Windows: Settings > Privacy & "
                                     "security > Camera > allow desktop apps)")
            self._cap, self._owner, self._last_ok, self._preview = cap, owner, time.time(), None

    def read(self):
        """Return one BGR frame, or raise CameraDisconnected if frames stop arriving."""
        with self._lock:
            cap = self._cap
        if cap is None:
            raise CameraDisconnected("camera is not open")
        ok, frame = cap.read()
        if not ok or frame is None:
            if time.time() - self._last_ok > self.stall_seconds:
                raise CameraDisconnected("camera stopped delivering frames (unplugged or taken by another program)")
            time.sleep(0.05)
            return None
        self._last_ok = time.time()
        return frame

    def publish(self, frame) -> None:
        """Store a (possibly annotated) frame as the JPEG preview served to the browser."""
        try:
            import cv2
            ok, buf = cv2.imencode(".jpg", frame, [cv2.IMWRITE_JPEG_QUALITY, 70])
            if ok:
                self._preview = buf.tobytes()
        except Exception:
            pass

    def latest_jpeg(self) -> Optional[bytes]:
        return self._preview

    def close(self, owner: Optional[str] = None) -> None:
        with self._lock:
            if owner is not None and self._owner != owner:
                return
            if self._cap is not None:
                try:
                    self._cap.release()
                except Exception:
                    pass
            self._cap, self._owner, self._preview = None, None, None

    def is_open(self) -> bool:
        return self._cap is not None
