#!/usr/bin/env python3
# Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later
"""Contexts for BLS_G1_MULTIEXP and BLS_G2_MULTIEXP with the point at infinity and other edge operands.

    vm_bls_multiexp.py contexts <contexts.jsonl>

Every context runs one MULTIEXP instruction at global version 16 and at 17. Version 17 drops the point at
infinity before a batch of fewer than 32 operands is formed; version 16 keeps the result it always gave.
The operands are subgroup points, the point at infinity, a decodable point outside the prime-order
subgroup, an invalid encoding, and on G1 a point of order 3. Expected effects come only from the C++
reference (create); the same fixtures then compare any other VM.
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path
from typing import Any

VERSIONS = (16, 17)
GAS = 1_000_000

G1_MULTIEXP = bytes.fromhex("f93014")
G2_MULTIEXP = bytes.fromhex("f93024")

# BLS_MAP_TO_G1 and BLS_MAP_TO_G2 of the first inputs used in crypto/test/fift/bls_ops.fif.
A1 = "b1902667aa48b8acfe31802ace1774abad7d0328be2224f5d239b9f8b82172d5077dd56f779db47666d94405bf740d6c"
A2 = "89ef5c34bcac2d6fa14a5a3c42ba8589f936bdb022512cf303f64158d1dd2c93e38d60d1a4cf6ec19c35194c7d95d762"
B1 = (
    "8daf02bb3b3dca16883b251cb1a2eda65d10a29de23d06908a0e3c383b16a525242725a24900c973f1990d4a50de9805"
    "00c0ede436577136c4c4e810e8308e1894b17a3ec112084cb3b6768e2d52b09da007f2071ec650776e0e0d27e2627e94"
)
B2 = (
    "b68e0d73934fae567104d78eda19a64a3376387743a6514ef5963359e13483095d340502c5eeb722c2c892b2b115c018"
    "09e6778bc43df1037ae2c5597b990d49d7cca17cb28e113272dfb20f8ab18a7d02bfd9502400ce24d5d04689eb310900"
)
INF1 = "c0" + "00" * 47
INF2 = "c0" + "00" * 95
# x >= p: not a valid encoding.
BAD1 = "9f" + "ff" * 47
BAD2 = "9f" + "ff" * 95
# (4, y) on G1 and (2 + 0i, y) on G2: decodable, outside the prime-order subgroup.
Q1 = "80" + "00" * 46 + "04"
Q2 = "80" + "00" * 94 + "02"
# (0, 2): order 3, rejected by deserialization.
O3 = "80" + "00" * 47

BIG = (1 << 200) + 12345


def boc(data: bytes) -> str:
    """A bag of cells with one root cell of whole bytes and no references."""
    body = bytes([0, 2 * len(data)]) + data
    header = bytes.fromhex("b5ee9c72") + bytes([1, 1, 1, 1, 0, len(body), 0])
    return base64.b64encode(header + body).decode("ascii")


def point(hex_bytes: str) -> dict[str, Any]:
    return {"type": "slice", "boc": boc(bytes.fromhex(hex_bytes))}


def integer(v: int) -> dict[str, Any]:
    return {"type": "int", "value": str(v)}


def g1_cases() -> list[tuple[str, list[tuple[str, int]]]]:
    return [
        ("inf-middle", [(A1, 111), (A2, 222), (INF1, 5), (A1, -333)]),
        ("inf-first", [(INF1, 7), (A1, 111), (A2, 222)]),
        ("inf-only", [(INF1, 3), (INF1, 4)]),
        ("shrinks-to-one", [(A1, 5), (INF1, 1)]),
        ("shrinks-to-one-outside-subgroup", [(Q1, BIG), (INF1, 1)]),
        ("outside-subgroup-batch", [(Q1, BIG), (A1, 0)]),
        ("one-operand-outside-subgroup", [(Q1, BIG)]),
        ("one-operand-invalid-zero-scalar", [(BAD1, 0)]),
        ("invalid-with-inf", [(BAD1, 0), (INF1, 1)]),
        ("invalid-in-batch", [(A1, 1), (BAD1, 1), (INF1, 1)]),
        ("order3-rejected", [(A1, 1), (O3, 1)]),
        ("size-31", [(A1, 1)] * 15 + [(INF1, 9)] + [(A1, 1)] * 15),
        ("size-32", [(A1, 1)] * 15 + [(INF1, 9), (A2, 0)] + [(A1, 1)] * 15),
    ]


def g2_cases() -> list[tuple[str, list[tuple[str, int]]]]:
    return [
        ("inf-middle", [(B1, 111), (INF2, 5), (B2, 222)]),
        ("inf-only", [(INF2, 5), (INF2, 1)]),
        ("shrinks-to-one", [(B1, 5), (INF2, 1)]),
        ("shrinks-to-one-outside-subgroup", [(Q2, BIG), (INF2, 1)]),
        ("outside-subgroup-batch", [(Q2, BIG), (B1, 0)]),
        ("one-operand-outside-subgroup", [(Q2, BIG)]),
        ("one-operand-invalid-zero-scalar", [(BAD2, 0)]),
        ("invalid-with-inf", [(BAD2, 0), (INF2, 1)]),
        ("invalid-in-batch", [(B1, 1), (BAD2, 1), (INF2, 1)]),
    ]


def contexts() -> list[dict[str, Any]]:
    out = []
    for group, code, cases in (("g1", G1_MULTIEXP, g1_cases()), ("g2", G2_MULTIEXP, g2_cases())):
        for name, terms in cases:
            stack: list[dict[str, Any]] = []
            for p, s in terms:
                stack += [point(p), integer(s)]
            stack.append(integer(len(terms)))
            for version in VERSIONS:
                out.append(
                    {
                        "fixture_id": f"{group}-{name}-v{version}",
                        "context": {
                            "code": boc(code),
                            "global_version": version,
                            "gas": {"limit": GAS, "max": GAS},
                            "stack": stack,
                        },
                    }
                )
    return out


def main(argv: list[str]) -> int:
    if len(argv) != 3 or argv[1] != "contexts":
        print(__doc__, file=sys.stderr)
        return 2
    with Path(argv[2]).open("w", encoding="utf-8") as f:
        for entry in contexts():
            f.write(json.dumps(entry, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
