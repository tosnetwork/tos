#!/usr/bin/env python3
# Copyright (c) 2026, TOS Blockchain Teams
# SPDX-License-Identifier: LGPL-2.0-or-later
"""Compares the proved transfer rules, the C++ node and the Rust node on every case.

  replay.py --rules BIN --emulator LIB --reference-cli BIN --executor BIN [--write]
  replay.py --partial [--rules BIN] [--emulator LIB --reference-cli BIN] [--executor BIN]

Each node runs each case on its own output. Every field of every step must equal what the Lean
rules compute, both nodes must produce the same transaction and account, and money must add up at
each step. results.json keeps the outcome (--write replaces it); --partial holds the sides that
are present to that file, for a checkout where not all of them are built.

Each run also shows that the comparison can fail: with the receiver's expected balance one unit
off it must report that case, step and field, and nothing else.
"""

import argparse
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

import ledger  # pyright: ignore[reportImplicitRelativeImport]
from ledger import (  # pyright: ignore[reportImplicitRelativeImport]
    Client,
    Emulator,
    Executor,
    Json,
    load,
)

CASES = Path(__file__).with_name("cases.json")
RESULTS = Path(__file__).with_name("results.json")
RULE_FIELDS = (
    "outcome", "self", "balance", "owed", "import_fee", "rent_fee", "gas_fee",
    "send_fee", "fees", "action", "bounce", "out", "total",
)  # fmt: skip
# What the wallet throws for a sequence number that is not its own.
WRONG_SEQNO = 33
OBSERVED_FIELDS = ("rent", "compute")
HASH_FIELDS = ("transaction_hash", "account_hash", "shard_account_hash", "out_hash")

# The path each case must take: what the contract did in each transaction, the action of the first
# one, the bounce, and whether rent stayed unpaid.
EXPECTED_SHAPE = {
    "delivered": (("done", "done"), "sent", "none", False),
    "to-self": (("done", "done"), "sent", "none", False),
    "unfunded-ignored": (("done",), "ignored", "none", False),
    "unfunded-aborted": (("done",), "no_funds", "none", False),
    "failed-and-bounced": (("done", "failed", "done"), "sent", "sent", False),
    "absent-and-bounced": (("done", "skipped", "done"), "sent", "sent", False),
    "failed-and-kept": (("done", "failed"), "sent", "none", False),
    "absent-and-kept": (("done", "skipped"), "sent", "none", False),
    "too-small-to-bounce": (("done", "failed"), "sent", "no_funds", False),
    "indebted-and-bounced": (("done", "failed", "done"), "sent", "sent", True),
    "fees-from-value": (("done", "done"), "sent", "none", False),
    "fees-from-value-ignoring": (("done", "done"), "sent", "none", False),
    "value-below-fees": (("done",), "ignored", "none", False),
    "value-below-fine": (("done",), "no_funds", "none", False),
    "wrong-sequence-number": (("exit",), "refused", "none", False),
    "sender-without-code": (("exit",), "refused", "none", False),
    "sender-too-poor": (("exit",), "refused", "none", False),
}
CHAINS = {name: 4 if name in ("delivered", "failed-and-bounced") else 2 for name in EXPECTED_SHAPE}


def words(values: list[int]) -> str:
    return " ".join(map(str, values))


def expectation_input(case: Json, config: str) -> str:
    """The case for the Lean calculator: prices, balances, sizes and what the machine did."""
    lines = [
        f"prices {chain} {words(ledger.prices(load(config), bool(chain)))}" for chain in (0, 1)
    ]
    lines.append("start")
    for name, shard in case["accounts"].items():
        chain = int(case["addresses"][name].startswith("-1:"))
        lines.append(f"account {name} {chain} {ledger.balance_of(shard)}")
    send = case["send"]
    for step, seen in enumerate(case["observed"]):
        compute = seen["compute"]
        if step:
            # A bounced message has its body in its root cell, which is not charged for.
            lines.append(f"deliver {words(seen['rent'])} {compute} 0 0")
            continue
        if compute.startswith("exit"):
            # The node says only that it refused. The rules must find by themselves that the
            # import cannot be paid for: they are told of a contract that would accept.
            if not ledger.has_code(case["accounts"]["sender"]):
                compute = "skipped"
            else:
                compute = "refused" if compute == f"exit {WRONG_SEQNO}" else "done 0"
        elif compute.startswith("done"):
            flags = [int(send["bounce"]), send["mode"] & 1, (send["mode"] >> 1) & 1]
            compute = f"send {compute.split()[1]} {send['to']} {send['value']} {words(flags)} {words(send['size'])}"
        size = ledger.size_below_root(load(case["external"]))
        lines.append(f"external sender {words(list(size))} {words(seen['rent'])} {compute}")
    return "\n".join(lines) + "\n"


def expect(rules: str, cases: list[Json], config: str) -> dict[str, list[Json]]:
    expected: dict[str, list[Json]] = {}
    for case in cases:
        done = subprocess.run(
            [rules],
            input=expectation_input(case, config),
            text=True,
            capture_output=True,
            check=True,
        )
        steps = [json.loads(line) for line in done.stdout.splitlines()]
        if len(steps) != len(case["observed"]):
            sys.exit(f"{case['id']}: the rules computed {len(steps)} steps")
        expected[case["id"]] = steps
    return expected


def run_client(client: Client, cases: list[Json], config: str) -> dict[str, list[Json]]:
    results: dict[str, list[Json]] = {}
    for case in cases:
        steps: list[Json] = []

        def keep(_step: int, entry: Json, raw: Json, steps: list[Json] = steps) -> None:
            steps.append(entry | {k: raw.get(k) for k in HASH_FIELDS if k in raw})

        ledger.run_path(client, case, config, keep)
        results[case["id"]] = steps
    return results


def compare(
    cases: list[Json], expected: dict[str, list[Json]], actual: dict[str, dict[str, list[Json]]]
) -> list[str]:
    found: list[str] = []
    for case in cases:
        name = case["id"]
        want = expected[name]
        for client, results in actual.items():
            got = results[name]
            if len(got) != len(want):
                found.append(f"{name}: {client} made {len(got)} steps, the rules {len(want)}")
                continue
            for step, (w, g) in enumerate(zip(want, got, strict=True)):
                fields = RULE_FIELDS if w["outcome"] == "accepted" else ("outcome", "self", "total")
                for field in fields:
                    if field not in w or field not in g or w[field] != g[field]:
                        found.append(
                            f"{name} step {step} {field}: rules {w.get(field)}, {client} {g.get(field)}"
                        )
                for field in OBSERVED_FIELDS:
                    if case["observed"][step][field] != g[field]:
                        found.append(
                            f"{name} step {step} {field}: recorded {case['observed'][step][field]}, "
                            + f"{client} {g[field]}"
                        )
    return found


def with_hashes(rules: dict[str, list[Json]], run: dict[str, list[Json]]) -> dict[str, list[Json]]:
    """What the rules computed, with the hashes of a run that `compare` has accepted."""
    return {
        name: [
            r | {k: g[k] for k in HASH_FIELDS if k in g}
            for r, g in zip(steps, run[name], strict=True)
        ]
        for name, steps in rules.items()
    }


def without_hashes(results: dict[str, list[Json]]) -> dict[str, list[Json]]:
    return {
        n: [{k: v for k, v in s.items() if k not in HASH_FIELDS} for s in r]
        for n, r in results.items()
    }


def shape(case: Json, steps: list[Json]) -> tuple[tuple[str, ...], str, str, bool]:
    ran = tuple(seen["compute"].split()[0] for seen in case["observed"])
    action = steps[0]["action"] if steps[0]["outcome"] == "accepted" else "refused"
    bounces = [s["bounce"] for s in steps if s.get("bounce", "none") != "none"]
    return ran, action, bounces[0] if bounces else "none", any(s.get("owed", 0) for s in steps)


def main() -> None:
    args = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    for name in ("--rules", "--emulator", "--reference-cli", "--executor"):
        args.add_argument(name)
    args.add_argument("--partial", action="store_true")
    args.add_argument("--write", action="store_true")
    given = args.parse_args()
    if bool(given.emulator) != bool(given.reference_cli):
        args.error("--emulator and --reference-cli go together")
    if given.partial:
        if given.write or not (given.rules or given.emulator or given.executor):
            args.error("--partial compares at least one side and writes nothing")
    elif not (given.rules and given.emulator and given.executor):
        args.error("the rules and both nodes are required without --partial")

    document = ledger.read(CASES)
    config, cases = document["config"], document["cases"]
    present = Counter(case["id"].split("/")[0] for case in cases)
    if present != CHAINS or len({case["id"] for case in cases}) != len(cases):
        sys.exit(f"these cases are expected: {CHAINS}, present are {dict(present)}")
    frozen: dict[str, list[Json]] = {} if given.write else ledger.read(RESULTS)
    rules = expect(given.rules, cases, config) if given.rules else without_hashes(frozen)
    for case in cases:
        taken = shape(case, rules[case["id"]])
        if taken != EXPECTED_SHAPE[case["id"].split("/")[0]]:
            sys.exit(f"{case['id']} does not take its path: {taken}")

    clients: list[Client] = []
    if given.emulator:
        clients.append(Emulator(given.emulator, given.reference_cli))
    if given.executor:
        clients.append(Executor(given.executor))
    actual = {client.name: run_client(client, cases, config) for client in clients}
    differences = compare(cases, rules, actual)
    if not differences and given.write:
        frozen = with_hashes(rules, actual["cpp"])
        RESULTS.write_text(json.dumps(frozen, indent=1) + "\n")
    if not differences and without_hashes(frozen) != rules:
        differences.append("results.json is not what the rules compute")
    if not differences:
        for client, run in actual.items():
            for name, steps in with_hashes(rules, run).items():
                for step, (kept, got) in enumerate(zip(frozen[name], steps, strict=True)):
                    for field in HASH_FIELDS:
                        missing = got["outcome"] == "accepted" and field not in got
                        if missing or kept.get(field) != got.get(field):
                            differences.append(
                                f"{name} step {step} {field}: kept {kept.get(field)}, {client} {got.get(field)}"
                            )
    if differences:
        sys.exit(
            "\n".join(differences) + f"\nTRANSFER_REPLAY_FAILED: {len(differences)} differences"
        )
    sides = (["rules"] if given.rules else []) + list(actual)
    count = sum(len(steps) for steps in rules.values())
    print(f"transfer replay: {len(cases)} cases, {count} transactions; agree: {', '.join(sides)}")

    if actual:
        wrong = json.loads(json.dumps(rules))
        wrong["delivered/basechain"][1]["balance"] += 1
        reported = compare(cases, wrong, actual)
        at = "delivered/basechain step 1 balance:"
        if len(reported) != len(actual) or not all(r.startswith(at) for r in reported):
            sys.exit(f"TRANSFER_REPLAY_FAILED: one unit too many was not reported: {reported}")
        print(f"control: one unit too many is refused ({reported[0]})")


if __name__ == "__main__":
    main()
