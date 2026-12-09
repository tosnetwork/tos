#!/usr/bin/env python3
"""Mutation check for the deployment-time auction start of the .tos contracts.

Each mutation removes or alters one start-time behaviour in a scratch copy of
this directory. The check passes only if the unmodified sources are green and
every mutation turns at least one test red: a behaviour whose removal no test
notices is not covered.

Needs `func`, `fift` and `node` like run-tests.sh (TOS_SRC / TOS_BUILD select
the tree and the build directory). Nothing in the working tree is modified.

Exit codes: 0 = every mutation was caught; 1 = a mutation survived, or the
unmodified sources fail; 2 = a mutation no longer applies to the sources (the
mutation list must be updated with the contract).
"""

import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOS_SRC = os.environ.get("TOS_SRC") or os.path.abspath(os.path.join(HERE, "..", "..", ".."))
TOS_BUILD = os.environ.get("TOS_BUILD") or os.path.join(TOS_SRC, "build")
ENV = dict(os.environ)
ENV["PATH"] = os.path.join(TOS_BUILD, "crypto") + os.pathsep + ENV.get("PATH", "")
ENV["FIFTPATH"] = os.path.join(TOS_SRC, "crypto", "fift", "lib")

TESTS = [
    "collection",
    "collection-start-time",
    "collection-start-time-invalid",
    "item",
    "item-already-init",
    "item-start-time",
    "item-bid",
    "item-bid-prolong",
    "item-transfer",
    "item-loss",
    "item-fill-up",
    "item-edit-record",
    "item-delete-record",
    "item-finish-auction-change-content",
    "item-config",
    "item-get",
]
C, I, U = "func/nft-collection.fc", "func/nft-item.fc", "func/dns-utils.fc"
MUTATIONS = [
    (
        "collection: no launch gate (199 removed)",
        C,
        "throw_unless(199, now_time > auction_start_time);",
        "",
    ),
    (
        "collection: launch gate off by one (>=)",
        C,
        "throw_unless(199, now_time > auction_start_time);",
        "throw_unless(199, now_time >= auction_start_time);",
    ),
    (
        "collection: range check removed (198)",
        C,
        "throw_unless(198, (auction_start_time >= min_auction_start_time) & (auction_start_time <= max_auction_start_time));",
        "",
    ),
    (
        "collection: lower bound exclusive",
        C,
        "(auction_start_time >= min_auction_start_time)",
        "(auction_start_time > min_auction_start_time)",
    ),
    (
        "collection: upper bound exclusive",
        C,
        "(auction_start_time <= max_auction_start_time)",
        "(auction_start_time < max_auction_start_time)",
    ),
    ("collection: range check only on registration", C, None, None),
    (
        "collection: trailing storage accepted (end_parse removed)",
        C,
        "ds.end_parse(); ;; nothing else may follow the three storage fields",
        "",
    ),
    (
        "collection: price ignores stored start (fixed constant)",
        C,
        "get_min_price(len, now_time, auction_start_time);",
        "get_min_price(len, now_time, 1798761600);",
    ),
    (
        "collection: tells the item a fixed start",
        C,
        ".store_uint(auction_start_time, 64) ;; the Item keeps",
        ".store_uint(1798761600, 64) ;; the Item keeps",
    ),
    (
        "collection: tells the item now() as start",
        C,
        ".store_uint(auction_start_time, 64) ;; the Item keeps",
        ".store_uint(now_time, 64) ;; the Item keeps",
    ),
    (
        "collection: start omitted from the deploy message",
        C,
        "                .store_uint(auction_start_time, 64) ;; the Item keeps the start time of the Collection that minted it\n",
        "",
    ),
    (
        "collection: getter returns a constant",
        C,
        "    return auction_start_time;\n}",
        "    return 1798761600;\n}",
    ),
    (
        "item: sender check removed (405)",
        I,
        "throw_unless(405, equal_slices(collection_address, sender_address));",
        "",
    ),
    (
        "item: first-auction duration from a fixed start",
        I,
        "int seconds = now() - auction_start_time;",
        "int seconds = now() - 1798761600;",
    ),
    (
        "item: ignores the start in the message (stores 0)",
        I,
        "pack_auction(from_address, msg_value, auction_end_time), now(), auction_start_time);",
        "pack_auction(from_address, msg_value, auction_end_time), now(), 0);",
    ),
    (
        "item: release price from a fixed start",
        I,
        "get_min_price(domain.begin_parse().slice_bits(), now(), auction_start_time);",
        "get_min_price(domain.begin_parse().slice_bits(), now(), 1798761600);",
    ),
    (
        "item: release price from last_fill_up_time",
        I,
        "get_min_price(domain.begin_parse().slice_bits(), now(), auction_start_time);",
        "get_min_price(domain.begin_parse().slice_bits(), now(), last_fill_up_time);",
    ),
    (
        "item: release drops the stored start",
        I,
        "store_data(index, collection_address, owner_address, content, domain, auction, now(), auction_start_time);\n        return ();\n    }\n    if (op == op::get_static_data())",
        "store_data(index, collection_address, owner_address, content, domain, auction, now(), 0);\n        return ();\n    }\n    if (op == op::get_static_data())",
    ),
    ("item: duplicate registration overwrites the start", I, None, None),
    (
        "item: bid drops the stored start",
        I,
        "pack_auction(max_bid_address, max_bid_amount, auction_end_time), now(), auction_start_time);\n        }",
        "pack_auction(max_bid_address, max_bid_amount, auction_end_time), now(), 0);\n        }",
    ),
    (
        "item: transfer drops the stored start",
        I,
        "store_data(index, collection_address, new_owner_address, content, domain, auction, now(), auction_start_time);",
        "store_data(index, collection_address, new_owner_address, content, domain, auction, now(), 0);",
    ),
    (
        "item: auction finish drops the stored start",
        I,
        "store_data(index, collection_address, owner_address, content, domain, auction, last_fill_up_time, auction_start_time);",
        "store_data(index, collection_address, owner_address, content, domain, auction, last_fill_up_time, 0);",
    ),
    (
        "item: record change drops the stored start",
        I,
        "content = begin_cell().store_uint(0, 8).store_dict(keyvalue_map).end_cell();\n\n        store_data(index, collection_address, owner_address, content, domain, auction, now(), auction_start_time);",
        "content = begin_cell().store_uint(0, 8).store_dict(keyvalue_map).end_cell();\n\n        store_data(index, collection_address, owner_address, content, domain, auction, now(), 0);",
    ),
    (
        "item: owner fill-up drops the stored start",
        I,
        ";; if owner send bid right after auction he can restore it by transfer resonse message\n            store_data(index, collection_address, owner_address, content, domain, auction, now(), auction_start_time);",
        ";; if owner send bid right after auction he can restore it by transfer resonse message\n            store_data(index, collection_address, owner_address, content, domain, auction, now(), 0);",
    ),
    (
        "item: edit_content drops the stored start",
        I,
        "in_msg_body~load_ref(), domain, auction, now(), auction_start_time);",
        "in_msg_body~load_ref(), domain, auction, now(), 0);",
    ),
    (
        "item: getter returns last_fill_up_time",
        I,
        "    return auction_start_time;\n}",
        "    return last_fill_up_time;\n}",
    ),
    (
        "utils: price ignores its start argument",
        U,
        "int seconds = now_time - auction_start_time;",
        "int seconds = now_time - 1798761600;",
    ),
]
SPECIAL = {
    "collection: range check only on registration": lambda s: s.replace(
        "    throw_unless(198, (auction_start_time >= min_auction_start_time) & (auction_start_time <= max_auction_start_time));\n\n    if (op == 0) { ;; deploy new nft\n        int now_time = now();\n",
        "\n    if (op == 0) { ;; deploy new nft\n        throw_unless(198, (auction_start_time >= min_auction_start_time) & (auction_start_time <= max_auction_start_time));\n        int now_time = now();\n",
    ),
    "item: duplicate registration overwrites the start": lambda s: s.replace(
        "        slice from_address = in_msg_body~load_msg_addr();\n        send_msg(from_address, 0, 0, cur_lt(), null(), 64);",
        "        slice from_address = in_msg_body~load_msg_addr();\n        store_data(index, collection_address, owner_address, content, domain, auction, last_fill_up_time, in_msg_body~load_uint(64));\n        send_msg(from_address, 0, 0, cur_lt(), null(), 64);",
    ),
}


def run_tests(root):
    """Names of the tests that fail against the sources under `root`."""
    red = []
    for test in TESTS:
        result = subprocess.run(
            ["node", f"test/{test}.js"], cwd=root, env=ENV, capture_output=True, text=True
        )
        if result.returncode != 0 or "All tests passed" not in result.stdout:
            red.append(test)
    return red


def main():
    for tool in ("func", "fift", "node"):
        if shutil.which(tool, path=ENV["PATH"]) is None:
            print(f"FAIL: {tool} not found (set TOS_BUILD or PATH)", file=sys.stderr)
            return 1
    with tempfile.TemporaryDirectory() as scratch:
        ignore = shutil.ignore_patterns("node_modules", "compiled.fif", "test.fif")
        base = os.path.join(scratch, "base")
        shutil.copytree(HERE, base, ignore=ignore)
        red = run_tests(base)
        if red:
            print("FAIL: the unmodified sources are red: " + ", ".join(red), file=sys.stderr)
            return 1
        print(f"baseline: {len(TESTS)} tests green")
        survivors = 0
        for index, (name, path, old, new) in enumerate(MUTATIONS):
            root = os.path.join(scratch, f"mutation-{index}")
            shutil.copytree(HERE, root, ignore=ignore)
            target = os.path.join(root, path)
            with open(target, encoding="utf-8") as handle:
                source = handle.read()
            if name in SPECIAL:
                mutated = SPECIAL[name](source)
            else:
                if source.count(old) != 1:
                    print(f"FAIL: mutation no longer applies: {name}", file=sys.stderr)
                    return 2
                mutated = source.replace(old, new)
            if mutated == source:
                print(f"FAIL: mutation no longer applies: {name}", file=sys.stderr)
                return 2
            with open(target, "w", encoding="utf-8") as handle:
                handle.write(mutated)
            red = run_tests(root)
            shutil.rmtree(root)
            if not red:
                survivors += 1
            print(("KILLED   " if red else "SURVIVED ") + name + " | red: " + ", ".join(red))
        print(f"{len(MUTATIONS)} mutations, {survivors} survived")
        return 1 if survivors else 0


if __name__ == "__main__":
    sys.exit(main())
