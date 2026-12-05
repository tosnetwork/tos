"""Build the WASM getter input from the shared ML-DSA-87 conformance vector."""

import base64
import json
import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TESTS / "auth-extensions"))
from cells import Cell, from_boc, make_dict  # noqa: E402


def b64(cell):
    return base64.b64encode(cell.boc()).decode()


def config(version):
    return b64(
        make_dict(
            {
                0: Cell().ref(Cell().uint(0, 256)),
                8: Cell().ref(Cell().uint(0xC4, 8).uint(version, 32).uint(0, 64)),
            },
            32,
        )
    )


def main():
    vector = (TESTS / "rescue-fee-gate" / "mldsa87-valid.tsv").read_text().strip().split("\t")
    assert vector[:5] == ["mldsa87-live-stake", "17", "1000000", "V", "int:5"]
    # DROP the getter id, PUSHREF the four operands, then execute
    # 5 PUSHINT, PQCHECKSIG_SUITE, and 42 THROWIFNOT.
    code = Cell().raw(bytes.fromhex("308888888875f93102f2aa"))
    for operand in vector[5:]:
        code.ref(from_boc(bytes.fromhex(operand)))
    print(
        json.dumps(
            {
                "params": {
                    "code": b64(code),
                    "data": b64(Cell()),
                    "verbosity": 0,
                    "address": "0:" + "00" * 32,
                    "unixtime": 1,
                    "balance": "0",
                    "rand_seed": "00" * 32,
                    "gas_limit": vector[2],
                    "debug_enabled": False,
                },
                "stack": b64(Cell().uint(0, 24)),
                "versions": {"16": config(16), "17": config(17)},
            }
        )
    )


if __name__ == "__main__":
    main()
