"""Download the Apache-2.0 OpenCV Zoo face models (YuNet detector + SFace recognizer) into data/models.

    python -m netsentinel.tools.fetch_face_models

Needs internet once. If a download fails, fetch the two files from https://github.com/opencv/opencv_zoo
(models/face_detection_yunet and models/face_recognition_sface) and copy them into data/models manually.
"""
from __future__ import annotations

import hashlib
import os
import sys
import urllib.request

BASE = "https://github.com/opencv/opencv_zoo/raw/main/models/"
FILES = {
    "face_detection_yunet_2023mar.onnx": BASE + "face_detection_yunet/face_detection_yunet_2023mar.onnx",
    "face_recognition_sface_2021dec.onnx": BASE + "face_recognition_sface/face_recognition_sface_2021dec.onnx",
}


def main() -> int:
    dest = os.getenv("NS_FACE_MODEL_DIR", os.path.join("data", "models"))
    os.makedirs(dest, exist_ok=True)
    for name, url in FILES.items():
        path = os.path.join(dest, name)
        if os.path.isfile(path) and os.path.getsize(path) > 100_000:
            print(f"[ok] {name} already present")
            continue
        print(f"[..] downloading {name}")
        try:
            urllib.request.urlretrieve(url, path)
        except Exception as ex:
            print(f"[!!] failed: {ex}\n     download it manually from {url} into {dest}")
            return 1
        data = open(path, "rb").read()
        print(f"[ok] {name} {len(data) // 1024} KB sha256={hashlib.sha256(data).hexdigest()}")
    print("Models ready. Licence: Apache-2.0 (OpenCV Zoo).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
