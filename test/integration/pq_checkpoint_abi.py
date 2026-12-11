#!/usr/bin/env python3
"""Verify one captured live checkpoint transition through the persisted C ABI."""

import argparse
import ctypes as ct
import json
from pathlib import Path


class Material(ct.Structure):
    _fields_ = [("kind", ct.c_uint32), ("data", ct.c_void_p), ("size", ct.c_size_t)]


def read_evidence(root: Path, label: str, reject: bool):
    capture_label = "reopened-client-mixed" if reject else label
    capture = json.loads((root / f"{capture_label}.json").read_bytes())
    material = root / f"{label}-material"
    paths = [(1, material / "masterchain-info.tl"), (4, material / "config.tl")]
    paths += [(2, path) for path in sorted(material.glob("chain-*.tl"))]
    paths += [(3, path) for path in sorted(material.glob("descent-*.tl"))]
    return capture, [(kind, path.read_bytes()) for kind, path in paths]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--label", required=True)
    parser.add_argument("--initialize", action="store_true")
    parser.add_argument("--reject", action="store_true")
    args = parser.parse_args()
    root = args.evidence
    state = root / "upgrade-abi-state"
    checkpoint = state / "checkpoint.json"
    original = checkpoint.read_bytes() if checkpoint.exists() else None
    capture, material = read_evidence(root, args.label, args.reject)
    keepalive = [ct.create_string_buffer(data) for _, data in material]
    parts = (Material * len(material))(
        *[
            Material(kind, ct.cast(buffer, ct.c_void_p), len(data))
            for (kind, data), buffer in zip(material, keepalive, strict=True)
        ]
    )
    verify = ct.CDLL(str(args.library)).tos_proof_verify_live_persisted
    verify.restype = ct.c_int
    verify.argtypes = [
        ct.c_char_p,
        ct.c_int,
        ct.c_char_p,
        ct.c_size_t,
        ct.c_char_p,
        ct.c_size_t,
        ct.c_int64,
        ct.POINTER(Material),
        ct.c_size_t,
        ct.c_void_p,
        ct.c_size_t,
        ct.POINTER(ct.c_size_t),
    ]
    anchor, request = (
        (root / "anchor.json").read_bytes(),
        (root / "upgrade-live-request.json").read_bytes(),
    )
    output = ct.create_string_buffer(1 << 20)
    used = ct.c_size_t()
    status = verify(
        str(state).encode(),
        args.initialize,
        anchor,
        len(anchor),
        request,
        len(request),
        capture["live"]["now"],
        parts,
        len(parts),
        output,
        len(output),
        ct.byref(used),
    )
    if args.reject:
        assert status == -2 and used.value == 0, f"expected invalid-proof status, got {status}"
        assert original is not None and checkpoint.read_bytes() == original
        print(json.dumps({"status": "refused", "checkpoint_preserved": True}))
    else:
        assert status == 0, f"persisted ABI refused {args.label}: {status}"
        result = json.loads(output.raw[: used.value])
        for key in ("anchor", "target", "chain", "config_params", "live"):
            assert result[key] == capture[key], f"CLI and persisted ABI differ in {key}"
        assert (
            json.loads(checkpoint.read_bytes())["head"]["root_hash"]
            == result["target"]["root_hash"]
        )
        print(json.dumps(result))


if __name__ == "__main__":
    main()
