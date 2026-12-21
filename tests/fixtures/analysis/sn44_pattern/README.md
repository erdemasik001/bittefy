# Batch Object Detector (SN44 regression fixture)

> INERT TEST FIXTURE for Bittefy's static analysis. It reproduces the *shape*
> of the December 2026 SN44 incident so the rules can be tested. It is never
> imported or executed: every module raises SystemExit on its first line, and
> every external address uses the reserved `.invalid` TLD (RFC 2606).

High-throughput ONNX batch detector. Frames are batched and run through
`onnxruntime` with the CUDA execution provider for real-time football analysis.
