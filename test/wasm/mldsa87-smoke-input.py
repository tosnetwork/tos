"""Build the WASM getter input from the shared ML-DSA conformance vectors."""

import base64
import json
import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TESTS / "auth-extensions"))
sys.path.insert(0, str(TESTS / "rescue-fee-gate"))
from cells import Cell, from_boc, make_dict  # noqa: E402
from mldsa65_parity import valid_operands  # noqa: E402
from suite_scenarios import chain  # noqa: E402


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
    suite = int(sys.argv[1]) if len(sys.argv) > 1 else 5
    if suite == 5:
        vector = (TESTS / "rescue-fee-gate" / "mldsa87-valid.tsv").read_text().strip().split("\t")
        assert vector[:5] == ["mldsa87-live-stake", "17", "1000000", "V", "int:5"]
        operands = [from_boc(bytes.fromhex(operand)) for operand in vector[5:]]
    elif suite == 6:
        operands = [chain(data) for data in valid_operands()]
    else:
        raise ValueError(f"unsupported smoke test suite {suite}")
    # DROP the getter id, PUSHREF the four operands, PUSHINT the suite,
    # then execute PQCHECKSIG_SUITE and 42 THROWIFNOT.
    code = Cell().raw(bytes.fromhex(f"3088888888{0x70 + suite:02x}f93102f2aa"))
    for operand in operands:
        code.ref(operand)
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
                    "gas_limit": "1000000",
                    "debug_enabled": False,
                },
                "stack": b64(Cell().uint(0, 24)),
                "versions": {"16": config(16), "17": config(17)},
            }
        )
    )


if __name__ == "__main__":
    main()
