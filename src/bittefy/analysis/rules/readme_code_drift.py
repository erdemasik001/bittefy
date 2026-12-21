"""README_CODE_DRIFT: the README describes code that is not there.

The SN44 README described an ONNX batch detector; the code never ran a model.
Flags (a) a README that claims an ML runtime while no Python file imports any
inference runtime at all, and (b) a weight file shipped in the repo
(``.onnx``, ``.pt``, ``.safetensors``, ...) that neither the code nor any
config file names.

(a) is deliberately coarse. A README naming the model architecture or the
training framework ("a YOLO model trained in PyTorch, exported to ONNX") is
normal when the code runs the export with onnxruntime. Checked on 77 live SN44
repos, a per-framework comparison produced only false positives
(docs/phase3/FINDINGS.md).
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from ..context import RepoContext
from ..model import Finding, Severity

RULE_ID = "README_CODE_DRIFT"

# README claim -> label. Any of RUNTIME_ROOTS imported honours every claim.
CLAIMS: dict[str, re.Pattern] = {
    "ONNX": re.compile(r"\bonnx(runtime)?\b", re.I),
    "PyTorch": re.compile(r"\b(py)?torch\b", re.I),
    "TensorFlow": re.compile(r"\btensorflow\b|\bkeras\b", re.I),
    "TensorRT": re.compile(r"\btensorrt\b", re.I),
    "OpenVINO": re.compile(r"\bopenvino\b", re.I),
    "Ultralytics/YOLO": re.compile(r"\bultralytics\b|\byolo\w*\b", re.I),
    "Transformers": re.compile(r"\btransformers\b", re.I),
}
RUNTIME_ROOTS = {"onnxruntime", "onnx", "torch", "tensorflow", "keras", "tensorrt", "torch_tensorrt", "openvino",
                 "ultralytics", "yolov5", "transformers", "jax", "flax", "mxnet", "paddle", "tflite_runtime",
                 "ncnn", "mmdet", "detectron2", "timm", "cv2", "llama_cpp", "vllm", "ctranslate2"}
WEIGHT_EXT = {".onnx", ".pt", ".pth", ".safetensors", ".engine", ".tflite", ".h5", ".pb", ".gguf", ".ckpt"}


def check(ctx: RepoContext) -> list[Finding]:
    if not ctx.modules:
        return []
    out: list[Finding] = []
    readme_name = next((f for f in ctx.files if PurePosixPath(f).name.lower().startswith("readme")), "README.md")
    if ctx.readme and not ctx.all_imported_roots() & RUNTIME_ROOTS:
        claimed = [(label, m) for label, rx in CLAIMS.items() if (m := rx.search(ctx.readme))]
        if claimed:
            first = min(claimed, key=lambda c: c[1].start())[1]
            line = ctx.readme.count("\n", 0, first.start()) + 1
            labels = ", ".join(label for label, _ in claimed)
            out.append(Finding(RULE_ID, Severity.HIGH, readme_name, line,
                               f"README claims {labels}; no Python file imports any inference runtime"))
    referencing_text = "\n".join([m.source for m in ctx.modules]
                                 + list(ctx.configs.values()))
    for f in ctx.files:
        p = PurePosixPath(f)
        if p.suffix.lower() in WEIGHT_EXT and p.name not in referencing_text and p.stem not in referencing_text \
                and p.suffix.lower() not in referencing_text:
            out.append(Finding(RULE_ID, Severity.MEDIUM, f, 0,
                               f"weight file {p.name} is shipped but no code or config refers to it"))
    return out
