"""Face detection and recognition with OpenCV's YuNet (detector) + SFace (recognizer).

Licensing: the OpenCV Zoo YuNet detector is MIT-licensed and the SFace recognizer is Apache-2.0.
We avoid bundling InsightFace buffalo pretrained packs because their model weights are restricted to
non-commercial research use. Verify the exact model-file licences before redistribution.
Only 128-d embeddings are kept (encrypted); raw face images are never written to disk or to the database.
"""
from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass
from typing import Optional, Protocol

import numpy as np

log = logging.getLogger("face")
DETECTOR_FILE = "face_detection_yunet_2023mar.onnx"
RECOGNIZER_FILE = "face_recognition_sface_2021dec.onnx"
MODEL_NAME = "yunet-2023mar+sface-2021dec"
DEFAULT_THRESHOLD = 0.363          # OpenCV's documented cosine threshold for SFace; tune for your camera


class FaceModelsMissing(Exception):
    pass


@dataclass
class Face:
    box: tuple            # x, y, w, h
    score: float
    landmarks: np.ndarray  # 5x2
    raw: Optional[np.ndarray] = None   # YuNet row needed by SFace alignment


class FaceEngineProtocol(Protocol):
    model_name: str
    def detect(self, frame: np.ndarray) -> list[Face]: ...
    def embed(self, frame: np.ndarray, face: Face) -> np.ndarray: ...


class FaceEngine:
    model_name = MODEL_NAME

    def __init__(self, model_dir: str, score_threshold: float = 0.75):
        import cv2
        det, rec = os.path.join(model_dir, DETECTOR_FILE), os.path.join(model_dir, RECOGNIZER_FILE)
        missing = [p for p in (det, rec) if not os.path.isfile(p)]
        if missing:
            raise FaceModelsMissing("face models not found: " + ", ".join(os.path.basename(m) for m in missing) +
                                    " - run: python -m netsentinel.tools.fetch_face_models")
        self._cv2 = cv2
        self._det = cv2.FaceDetectorYN.create(det, "", (320, 320), score_threshold, 0.3, 5000)
        self._rec = cv2.FaceRecognizerSF.create(rec, "")

    def detect(self, frame: np.ndarray) -> list[Face]:
        h, w = frame.shape[:2]
        self._det.setInputSize((w, h))
        _, rows = self._det.detect(frame)
        faces = []
        for r in (rows if rows is not None else []):
            faces.append(Face((int(r[0]), int(r[1]), int(r[2]), int(r[3])), float(r[14]),
                              np.array(r[4:14], dtype=np.float32).reshape(5, 2), np.array(r, dtype=np.float32)))
        faces.sort(key=lambda f: f.box[2] * f.box[3], reverse=True)
        return faces

    def embed(self, frame: np.ndarray, face: Face) -> np.ndarray:
        aligned = self._rec.alignCrop(frame, face.raw)
        feat = np.asarray(self._rec.feature(aligned), dtype=np.float32).ravel()
        return feat / (np.linalg.norm(feat) + 1e-9)


def enhance_frame(frame: np.ndarray) -> np.ndarray:
    """Apply conservative luminance-only CLAHE for genuinely low-light / low-contrast frames."""
    try:
        import cv2
        yuv = cv2.cvtColor(frame, cv2.COLOR_BGR2YCrCb)
        y = yuv[:, :, 0]
        if float(y.mean()) >= 105.0 and float(y.std()) >= 38.0:
            return frame
        clahe = cv2.createCLAHE(clipLimit=1.8, tileGridSize=(8, 8))
        yuv[:, :, 0] = clahe.apply(y)
        return cv2.cvtColor(yuv, cv2.COLOR_YCrCb2BGR)
    except Exception:
        # Enhancement is optional; never turn a camera failure into an authentication success.
        return frame


def models_available(model_dir: str) -> bool:
    return all(os.path.isfile(os.path.join(model_dir, f)) for f in (DETECTOR_FILE, RECOGNIZER_FILE))


def cosine(a: np.ndarray, b: np.ndarray) -> float:
    return float(np.dot(a, b) / (np.linalg.norm(a) * np.linalg.norm(b) + 1e-9))


def best_match(embedding: np.ndarray, templates: list[np.ndarray]) -> float:
    return max((cosine(embedding, t) for t in templates), default=-1.0)


def pack_templates(embs: list[np.ndarray]) -> bytes:
    arr = np.stack([np.asarray(e, dtype=np.float32) for e in embs])
    return json.dumps({"shape": list(arr.shape)}).encode() + b"\n" + arr.tobytes()


def unpack_templates(data: bytes) -> list[np.ndarray]:
    head, _, body = data.partition(b"\n")
    shape = json.loads(head)["shape"]
    arr = np.frombuffer(body, dtype=np.float32).reshape(shape)
    return [arr[i].copy() for i in range(arr.shape[0])]


def guidance(face: Face, shape: tuple) -> Optional[str]:
    """Human guidance for positioning, or None when the face is well placed."""
    h, w = shape[:2]
    x, y, fw, fh = face.box
    ratio = fw / float(w)
    cx, cy = (x + fw / 2) / w, (y + fh / 2) / h
    if ratio < 0.16:
        return "Move closer to the camera"
    if ratio > 0.55:
        return "Move back a little"
    if abs(cx - 0.5) > 0.18 or abs(cy - 0.5) > 0.2:
        return "Centre your face in the frame"
    return None
