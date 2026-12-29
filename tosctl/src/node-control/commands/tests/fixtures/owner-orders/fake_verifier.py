#!/usr/bin/env python3
"""A stand-in for tos-proof-verify, for tests of the owner orders. It answers from the
JSON files a test writes beside its anchor and authenticates nothing. It is never installed.

world.json is the newest block; world-SEQNO.json is an earlier one. With --save-material it
writes its answer to the new directory, and with --material it answers from there only, as
the real verifier does with real proofs.
"""

import hashlib
import json
import os
import sys


def refuse(reason):
    print(json.dumps({"status": "refused", "reason": reason}))
    sys.exit(1)


def main():
    assert sys.argv[1] == "verify"
    options = dict(zip(sys.argv[2::2], sys.argv[3::2]))
    request_bytes = open(options["--request"], "rb").read()
    request = json.loads(request_bytes)
    anchor = json.load(open(options["--anchor"]))
    home = os.path.dirname(options["--anchor"])
    with open(os.path.join(home, "verifier.log"), "a") as log:
        log.write(json.dumps({"account": request["account"], "options": options}) + "\n")

    if "--material" in options:
        path = os.path.join(options["--material"], "answer.tl")
        if os.path.isdir(options["--material"]):
            for name in sorted(os.listdir(options["--material"])):
                if name != "answer.tl":
                    refuse("material directory has an unexpected entry " + name)
    elif request["mode"] == "live":
        path = os.path.join(home, "world.json")
    else:
        path = os.path.join(home, "world-%d.json" % request["target"]["seqno"])
    try:
        world = json.load(open(path))
    except OSError:
        refuse("no proof material")
    block = world["target"]
    if request["mode"] == "historical" and any(
        block[key] != value for key, value in request["target"].items()
    ):
        refuse("the material is for another block")
    account = world["accounts"].get(request["account"])
    if account is None:
        # As the real verifier answers for an address that has no account in the block:
        # proven absence, without state, balance or status.
        account = {"absent": True}
    if "--save-material" in options:
        os.mkdir(options["--save-material"], 0o700)
        kept = dict(world, accounts={request["account"]: account})
        with open(os.path.join(options["--save-material"], "answer.tl"), "w") as output:
            json.dump(kept, output)

    ids = {key: block[key] for key in ("workchain", "shard", "seqno", "root_hash", "file_hash")}
    basechain = not request["account"].startswith("-1:")
    answer = {
        "status": "verified",
        "interface": "tos-proof-verify/1",
        "mode": request["mode"],
        "anchor": anchor,
        "target": block,
        "request_sha256": hashlib.sha256(request_bytes).hexdigest(),
        "config_params": [
            world["config"][str(index)] for index in request.get("config_params", [])
        ],
        "account": dict(
            account,
            address=request["account"],
            exists=True,
            gen_utime=block["gen_utime"] - (world["shard_age"] if basechain else 0),
            shard_block=dict(ids, workchain=0) if basechain else ids,
        ),
    }
    if account.get("absent"):
        answer["account"] = {
            "address": request["account"],
            "exists": False,
            "gen_utime": answer["account"]["gen_utime"],
            "shard_block": answer["account"]["shard_block"],
            "last_trans_lt": 0,
            "last_trans_hash": "00" * 32,
        }
    if request["mode"] == "live":
        answer["live"] = {
            "now": world["now"],
            "age_seconds": world["now"] - block["gen_utime"],
            "max_age_seconds": request["max_age_seconds"],
        }
    print(json.dumps(answer))


main()
