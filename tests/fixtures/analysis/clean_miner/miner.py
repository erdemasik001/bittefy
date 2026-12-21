"""A plain ONNX detector: the kind of miner code that must come out CLEAN."""

import logging
import os
from pathlib import Path

import numpy as np
import onnxruntime as ort

log = logging.getLogger(__name__)

MODEL_PATH = Path(__file__).parent / "model.onnx"
BATCH_SIZE = int(os.getenv("BATCH_SIZE", "8"))
DEVICE = os.environ.get("DEVICE", "cpu")


class Detector:
    def __init__(self, model_path: Path = MODEL_PATH):
        providers = ["CUDAExecutionProvider"] if DEVICE == "cuda" else ["CPUExecutionProvider"]
        self.session = ort.InferenceSession(str(model_path), providers=providers)
        self.input_name = self.session.get_inputs()[0].name

    @staticmethod
    def preprocess(frames: np.ndarray) -> np.ndarray:
        x = frames.astype(np.float32) / 255.0
        return np.transpose(x, (0, 3, 1, 2))

    def predict(self, frames: np.ndarray) -> list:
        results = []
        for start in range(0, len(frames), BATCH_SIZE):
            batch = self.preprocess(frames[start:start + BATCH_SIZE])
            (boxes,) = self.session.run(None, {self.input_name: batch})
            results.extend(boxes.tolist())
        log.info("detected %d frames", len(results))
        return results

    def __call__(self, frames: np.ndarray) -> list:
        return self.predict(frames)


if __name__ == "__main__":
    det = Detector()
    print(det(np.zeros((2, 640, 640, 3), dtype=np.uint8)))
