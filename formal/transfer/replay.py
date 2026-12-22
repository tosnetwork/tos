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
off it must report that case, step and field, and nothing else. --control expects that wrong
balance, so the run itself must fail. When a run fails, --keep DIR keeps what each node was asked
and answered, unread, up to that point.
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path

import ledger  # pyright: ignore[reportImplicitRelativeImport]
import paths  # pyright: ignore[reportImplicitRelativeImport]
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
HASH_FIELDS = ("transaction_hash", "account_hash", "shard_account_hash", "out_hash")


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
        if compute == "refused":
            # Refused for want of code or of money: the rules must find that by themselves. They
            # are told that nothing ran, or of a contract that would accept.
            given = {"refused 0": "skipped", "refused import": "done 0"}
            compute = given.get(seen["phases"], compute)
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


def run_client(
    client: Client, cases: list[Json], config: str, history: list[Json]
) -> dict[str, list[Json]]:
    results: dict[str, list[Json]] = {}
    for case in cases:
        steps: list[Json] = []

        def keep(_step: int, entry: Json, raw: Json, steps: list[Json] = steps) -> None:
            steps.append(entry | {k: raw.get(k) for k in HASH_FIELDS if k in raw})

        ledger.run_path(client, case, config, keep, history)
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
                for field in ledger.OBSERVED:
                    if case["observed"][step][field] != g.get(field):
                        found.append(
                            f"{name} step {step} {field}: recorded {case['observed'][step][field]}, "
                            + f"{client} {g.get(field)}"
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


def compare_frozen(rules: dict[str, list[Json]], frozen: dict[str, list[Json]]) -> list[str]:
    if rules.keys() != frozen.keys():
        return [f"results.json has other cases: {sorted(rules.keys() ^ frozen.keys())}"]
    found: list[str] = []
    for name, steps in rules.items():
        if len(steps) != len(frozen[name]):
            found.append(
                f"{name}: results.json has {len(frozen[name])} steps, the rules {len(steps)}"
            )
            continue
        for step, (want, kept) in enumerate(zip(steps, frozen[name], strict=True)):
            for field in sorted(want.keys() | kept.keys()):
                if field not in want or field not in kept or want[field] != kept[field]:
                    found.append(
                        f"{name} step {step} {field}: rules {want.get(field)}, results.json {kept.get(field)}"
                    )
    return found


def compare_hashes(
    rules: dict[str, list[Json]],
    frozen: dict[str, list[Json]],
    actual: dict[str, dict[str, list[Json]]],
) -> list[str]:
    found: list[str] = []
    for client, run in actual.items():
        for name, steps in with_hashes(rules, run).items():
            for step, (kept, got) in enumerate(zip(frozen[name], steps, strict=True)):
                for field in HASH_FIELDS:
                    missing = got["outcome"] == "accepted" and field not in got
                    if missing or kept.get(field) != got.get(field):
                        found.append(
                            f"{name} step {step} {field}: kept {kept.get(field)}, {client} {got.get(field)}"
                        )
    return found


def keep_failure(directory: str, histories: dict[str, list[Json]], why: str) -> None:
    """What every node was asked and what it answered, up to the failure."""
    Path(directory).mkdir(parents=True, exist_ok=True)
    (Path(directory) / "failure.txt").write_text(why + "\n")
    for client, history in histories.items():
        lines = "".join(json.dumps(asked) + "\n" for asked in history)
        (Path(directory) / f"{client}.jsonl").write_text(lines)


def check_controls(
    cases: list[Json], rules: dict[str, list[Json]], actual: dict[str, dict[str, list[Json]]]
) -> None:
    """The comparison can fail."""
    reported = compare(cases, one_too_many(rules), actual)
    at = "delivered/basechain step 1 balance:"
    if len(reported) != len(actual) or not all(r.startswith(at) for r in reported):
        raise RuntimeError(f"one unit too many was not reported: {reported}")
    print(f"control: one unit too many is refused ({reported[0]})")
    for broken in ({"outcome": "error"}, {"outcome": "rejected"}, {"outcome": "unknown"}):
        try:
            ledger.record(broken, "sender", {})
        except RuntimeError:
            continue
        raise RuntimeError(f"{broken} was taken for a refusal")
    print("control: an error inside a node is not taken for a refusal")


def one_too_many(rules: dict[str, list[Json]]) -> dict[str, list[Json]]:
    wrong = json.loads(json.dumps(rules))
    wrong["delivered/basechain"][1]["balance"] += 1
    return wrong


def replay(given: argparse.Namespace, histories: dict[str, list[Json]]) -> None:
    document = ledger.read(CASES)
    config, cases = document["config"], document["cases"]
    paths.check_document(document)
    frozen: dict[str, list[Json]] = {} if given.write else ledger.read(RESULTS)
    rules = expect(given.rules, cases, config) if given.rules else without_hashes(frozen)

    clients: list[Client] = []
    if given.emulator:
        clients.append(Emulator(given.emulator, given.reference_cli))
    if given.executor:
        clients.append(Executor(given.executor))
    actual: dict[str, dict[str, list[Json]]] = {}
    for client in clients:
        histories[client.name] = []
        actual[client.name] = run_client(client, cases, config, histories[client.name])
    wanted = one_too_many(rules) if given.control else rules
    differences = compare(cases, wanted, actual)
    if not differences:
        if given.write:
            frozen = with_hashes(rules, actual["cpp"])
        differences = compare_frozen(wanted, without_hashes(frozen))
        if not differences:
            differences = compare_hashes(rules, frozen, actual)
    if differences:
        raise RuntimeError("\n".join([*differences, f"{len(differences)} differences"]))
    tried = paths.check_controls(document)
    print(f"control: no case can stand for another one ({tried} tried)")
    if actual:
        check_controls(cases, rules, actual)
    if given.write:
        RESULTS.write_text(json.dumps(frozen, indent=1) + "\n")
    sides = (["rules"] if given.rules else []) + list(actual)
    steps = [s for case in rules.values() for s in case]
    refused = sum(s["outcome"] == "refused" for s in steps)
    print(
        f"transfer replay: {len(cases)} cases, {len(steps) - refused} transactions and "
        + f"{refused} refusals; agree: {', '.join(sides)}"
    )


def main() -> None:
    args = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    for name in ("--rules", "--emulator", "--reference-cli", "--executor"):
        args.add_argument(name)
    args.add_argument("--partial", action="store_true")
    args.add_argument("--write", action="store_true")
    args.add_argument("--control", action="store_true")
    args.add_argument("--keep")
    given = args.parse_args()
    if bool(given.emulator) != bool(given.reference_cli):
        args.error("--emulator and --reference-cli go together")
    if given.partial:
        if given.write or not (given.rules or given.emulator or given.executor):
            args.error("--partial compares at least one side and writes nothing")
    elif not (given.rules and given.emulator and given.executor):
        args.error("the rules and both nodes are required without --partial")

    histories: dict[str, list[Json]] = {}
    try:
        replay(given, histories)
    except Exception as failure:
        why = f"{failure or type(failure).__name__}\nTRANSFER_REPLAY_FAILED"
        if given.keep:
            keep_failure(given.keep, histories, why)
        sys.exit(why)


if __name__ == "__main__":
    main()
