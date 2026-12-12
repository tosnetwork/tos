"""Generate suite 5 scenarios for C++ and Rust TVM from a fixed independent vector."""

import argparse
from pathlib import Path

from suite_scenarios import AND, boc, call, program

HERE = Path(__file__).resolve().parent


def valid_operands():
    public, signature = (
        bytes.fromhex(line)
        for line in (HERE / "mldsa65-vector.txt").read_text().splitlines()
        if not line.startswith("#")
    )
    return b"ML-DSA-65 validator VM", b"tos.validator.vm.v1", signature, public


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    message, context, signature, public = valid_operands()
    changed_signature = bytes([signature[0] ^ 1]) + signature[1:]

    def row(
        name,
        expected,
        *,
        version=17,
        suite=5,
        gas=1_000_000,
        msg=message,
        ctx=context,
        sig=signature,
        key=public,
    ):
        operands = (boc(data) for data in (msg, ctx, sig, key))
        return "\t".join(
            [f"mldsa65-{name}", str(version), str(gas), expected, f"int:{suite}", *operands]
        )

    rows = [
        row("valid", "V"),
        row("old-suite-label", "E9", suite=6),
        row("before-v17", "E5", version=16),
        row("changed-signature", "I", sig=changed_signature),
        row("changed-context", "I", ctx=context[:-1] + b"2"),
        row("short-key", "E9", key=public[:-1]),
        row("short-signature", "E9", sig=signature[:-1]),
        row("oversized-context", "E9", ctx=bytes(256)),
        row("oversized-message", "E9", msg=bytes(8193)),
        row("one-byte-message", "I", msg=b"a"),
        row("two-byte-message", "I", msg=b"ab"),
        row("out-of-gas-at-base", "E-14", gas=1000),
        row("out-of-gas-reading-key", "E-14", gas=8_300),
    ]
    verify = call((message, context, signature, public), 5)
    repeated = program(*verify, *verify, AND).boc().hex()
    rows += [
        "\t".join(["mldsa65-two-calls", "17", "1000000", "V", *(["skip"] * 5), repeated]),
        "\t".join(["mldsa65-two-calls-low-gas", "17", "20000", "E-14", *(["skip"] * 5), repeated]),
    ]
    args.output.write_text("\n".join(rows) + "\n")


if __name__ == "__main__":
    main()
