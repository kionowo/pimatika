#!/usr/bin/env python3
"""Build a tiny deterministic ONNX classifier for the sealed-inference demo.

A 2-layer MLP (16 -> 8 -> 2, ReLU + Softmax) with seed-fixed random weights:
class 0 = "no_obstacle", class 1 = "obstacle". The model has no pretensions —
it exists so the demo seals REAL onnxruntime inferences over a REAL model
artifact whose digest anchors the evidence chain.
"""

import argparse

import numpy as np
import onnx
from onnx import TensorProto, helper, numpy_helper

IN_DIM, HIDDEN, CLASSES = 16, 8, 2


def build(seed: int) -> onnx.ModelProto:
    rng = np.random.default_rng(seed)
    w1 = rng.standard_normal((IN_DIM, HIDDEN)).astype(np.float32)
    b1 = rng.standard_normal(HIDDEN).astype(np.float32)
    w2 = rng.standard_normal((HIDDEN, CLASSES)).astype(np.float32)
    b2 = rng.standard_normal(CLASSES).astype(np.float32)

    nodes = [
        helper.make_node("MatMul", ["input", "w1"], ["h1"]),
        helper.make_node("Add", ["h1", "b1"], ["h1b"]),
        helper.make_node("Relu", ["h1b"], ["h1r"]),
        helper.make_node("MatMul", ["h1r", "w2"], ["h2"]),
        helper.make_node("Add", ["h2", "b2"], ["logits"]),
        helper.make_node("Softmax", ["logits"], ["probs"], axis=1),
    ]
    graph = helper.make_graph(
        nodes,
        "sealed_inference_demo_classifier",
        [helper.make_tensor_value_info("input", TensorProto.FLOAT, [1, IN_DIM])],
        [helper.make_tensor_value_info("probs", TensorProto.FLOAT, [1, CLASSES])],
        initializer=[
            numpy_helper.from_array(w1, "w1"),
            numpy_helper.from_array(b1, "b1"),
            numpy_helper.from_array(w2, "w2"),
            numpy_helper.from_array(b2, "b2"),
        ],
    )
    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 13)])
    model.ir_version = 8
    onnx.checker.check_model(model)
    return model


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default="model.onnx")
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    onnx.save(build(args.seed), args.out)
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
