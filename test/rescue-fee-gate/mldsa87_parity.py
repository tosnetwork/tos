"""Extend the VM corpus with version 17 signature and gas checks."""

import argparse
from pathlib import Path

from suite_scenarios import boc

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    valid = (HERE / "mldsa87-valid.tsv").read_text().rstrip("\n")
    pre_activation = valid.split("\t")
    pre_activation[:4] = ["mldsa87-valid-before-v17", "16", pre_activation[2], "E5"]
    legacy_label = valid.split("\t")
    legacy_label[0] = "mldsa87-old-suite-label"
    legacy_label[3:5] = ["E9", "int:5"]
    rows = [valid, "\t".join(legacy_label)]
    key = bytes(2592)
    signature = bytes(4627)

    def add(
        name,
        expected,
        *,
        gas=1_000_000,
        message=b"a",
        context=b"",
        sig=signature,
        public=key,
    ):
        encoded = [boc(operand) for operand in (message, context, sig, public)]
        row = [f"mldsa87-{name}", "17", str(gas), expected, "int:6", *encoded]
        rows.append("\t".join(row))

    add("short-key", "E9", public=key[:-1])
    add("short-signature", "E9", sig=signature[:-1])
    add("oversized-context", "E9", context=bytes(256))
    add("oversized-message", "E9", message=bytes(8193))
    # The encoded cells have the same shape. The frozen gas difference is one.
    add("one-byte-message", "I")
    add("two-byte-message", "I", message=b"ab")
    add("out-of-gas-reading-key", "E-14", gas=12_300)
    rows.append("\t".join(pre_activation))
    legacy = (HERE / "suite-scenarios.tsv").read_text()
    # Suite 3 rerun at version 17 must charge the version 17 base gas, 4,500 above version 16.
    for line in legacy.splitlines():
        row = line.split("\t")
        if row[0] in {"s3-valid", "s3-bitflip", "p-two-calls", "p-child-isolated-then-parent"}:
            row[0] += "-v17"
            row[1] = "17"
            rows.append("\t".join(row))
    args.output.write_text(legacy + "\n".join(rows) + "\n")


if __name__ == "__main__":
    main()
