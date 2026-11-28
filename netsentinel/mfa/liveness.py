"""Basic, heuristic liveness checks. READ THIS BEFORE RELYING ON IT.

These checks (sharpness, screen-pixel/moire peaks, glare, non-rigid landmark motion and a RANDOM head-turn challenge)
raise the cost of a casual printed-photo or phone-screen replay. They are NOT certified presentation-attack
detection: they do not stop a good video replay that follows the challenge, a 3D mask or a deepfake, and the numeric
defaults are uncalibrated guesses that you must tune on your own webcam (python -m netsentinel.tools.mfa face-test).
Blink detection alone would be even weaker, which is why it is not used. The USB key is the strong factor.
"""
from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np

# Defaults (tune per camera). Conservative on purpose: when unsure we fail closed and the admin can use recovery.
MOIRE_PEAK_MAX = 14.0        # FFT peakiness of the face crop; screens' pixel grids create isolated spectral peaks
GLARE_MAX = 0.06             # fraction of near-saturated pixels (screen glare / glossy print)
SHARPNESS_MIN = 12.0         # Laplacian variance; a flat, blurry crop is rejected
NONRIGID_MIN = 0.004         # normalised landmark-geometry jitter over time; a rigid held photo barely changes
YAW_CHALLENGE = 0.30         # nose offset / eye distance required to count as "turned"


@dataclass
class LivenessResult:
    passed: bool
    reasons: list[str] = field(default_factory=list)
    metrics: dict = field(default_factory=dict)


def sharpness(gray: np.ndarray) -> float:
    import cv2
    return float(cv2.Laplacian(gray, cv2.CV_64F).var())


def moire_peak(gray: np.ndarray) -> float:
    import cv2
    g = cv2.resize(gray, (128, 128), interpolation=cv2.INTER_AREA).astype(np.float32)
    g -= g.mean()
    g *= np.outer(np.hanning(128), np.hanning(128)).astype(np.float32)
    mag = np.abs(np.fft.fftshift(np.fft.fft2(g)))
    yy, xx = np.indices(mag.shape)
    r = np.hypot(yy - 64, xx - 64)
    band = mag[(r >= 22) & (r <= 63)]
    return float(band.max() / (np.median(band) + 1e-6))


def glare_fraction(gray: np.ndarray) -> float:
    return float((gray >= 250).mean())


def frame_metrics(face_bgr: np.ndarray) -> dict:
    import cv2
    gray = cv2.cvtColor(face_bgr, cv2.COLOR_BGR2GRAY)
    return {"sharpness": sharpness(gray), "moire": moire_peak(gray), "glare": glare_fraction(gray)}


def yaw_ratio(landmarks: np.ndarray) -> float:
    """landmarks: 5x2 (image-left eye, image-right eye, nose, mouth corners). 0 = frontal; > 0 when the nose moves
    toward image-right (subject turns to THEIR left on an un-mirrored camera)."""
    e0, e1, nose = landmarks[0], landmarks[1], landmarks[2]
    return float((nose[0] - (e0[0] + e1[0]) / 2.0) / max(float(e1[0] - e0[0]), 1.0))


def nonrigid_score(history: list[np.ndarray]) -> float:
    """Std-dev of landmark geometry after removing translation and scale. Real faces keep moving slightly."""
    if len(history) < 5:
        return 0.0
    norm = []
    for lm in history:
        d = max(float(lm[1][0] - lm[0][0]), 1.0)
        norm.append(((lm - lm[2]) / d).ravel())
    return float(np.std(np.array(norm), axis=0).mean())


def challenge_done(yaws: list[float], direction: str) -> bool:
    if len(yaws) < 3:
        return False
    return (max(yaws) >= YAW_CHALLENGE) if direction == "left" else (min(yaws) <= -YAW_CHALLENGE)


def evaluate(per_frame: list[dict], landmark_history: list[np.ndarray], challenge_ok: bool,
             require_challenge: bool = True) -> LivenessResult:
    reasons: list[str] = []
    if not per_frame:
        return LivenessResult(False, ["no usable frames"], {})
    med = {k: float(np.median([m[k] for m in per_frame])) for k in ("sharpness", "moire", "glare")}
    nr = nonrigid_score(landmark_history)
    med["nonrigid"] = nr
    if med["sharpness"] < SHARPNESS_MIN:
        reasons.append("image too flat/blurry")
    if med["moire"] > MOIRE_PEAK_MAX:
        reasons.append("screen-like pixel pattern")
    if med["glare"] > GLARE_MAX:
        reasons.append("strong glare (screen or glossy print)")
    if nr < NONRIGID_MIN:
        reasons.append("face is unnaturally rigid")
    if require_challenge and not challenge_ok:
        reasons.append("head-turn challenge not completed")
    return LivenessResult(not reasons, reasons, med)
