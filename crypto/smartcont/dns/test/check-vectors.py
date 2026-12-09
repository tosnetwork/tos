#!/usr/bin/env python3
"""Regenerate the cross-language vectors and compare them with the committed corpus.

Runs deploy/gen-vectors.fif for the start time the committed corpus names and
requires every generated field to equal the committed one, in
domains/packages/protocol/test/vectors.json and in the release block of
test/testdata/tip-1-dns-v1.json. Needs `fift` on PATH and FIFTPATH set, as for
gen-vectors.fif itself. Exit 0 = identical, 1 = a mismatch, 2 = could not run.
"""

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
VECTORS = os.path.join(REPO, "domains", "packages", "protocol", "test", "vectors.json")
TIP1 = os.path.join(REPO, "test", "testdata", "tip-1-dns-v1.json")

# generated field -> field of the tip-1 release block
TIP1_RELEASE_FIELDS = {
    "auction_start_time": "auction_start_time",
    "collection_content_url": "collection_content_url",
    "root_code_hash": "root_code_hash",
    "collection_code_hash": "collection_code_hash",
    "item_code_hash": "item_code_hash",
    "root_address": "root_address",
    "collection_address": "collection_address",
}


def main():
    with open(VECTORS, encoding="utf-8") as handle:
        committed = json.load(handle)
    with open(TIP1, encoding="utf-8") as handle:
        release = json.load(handle)["release"]
    start = committed.get("auction_start_time")
    if not isinstance(start, int) or isinstance(start, bool) or start <= 0:
        print("FAIL: the committed vectors name no auction_start_time", file=sys.stderr)
        return 2
    result = subprocess.run(
        ["fift", "-s", "deploy/gen-vectors.fif", str(start)],
        cwd=HERE,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        print("FAIL: gen-vectors.fif exited with " + str(result.returncode), file=sys.stderr)
        print(result.stderr[-2000:], file=sys.stderr)
        return 2
    try:
        generated = json.loads(result.stdout)
    except ValueError as error:
        print(f"FAIL: gen-vectors.fif did not print JSON: {error}", file=sys.stderr)
        return 2
    if not generated:
        print("FAIL: gen-vectors.fif printed no fields", file=sys.stderr)
        return 2

    mismatches = []
    for key, value in generated.items():
        if key not in committed:
            mismatches.append(f"vectors.json lacks {key} (generated {value!r})")
        elif committed[key] != value:
            mismatches.append(
                f"vectors.json {key}: committed {committed[key]!r}, generated {value!r}"
            )
    for key, release_key in TIP1_RELEASE_FIELDS.items():
        if key not in generated:
            mismatches.append(f"gen-vectors.fif no longer prints {key}")
        elif release.get(release_key) != generated[key]:
            mismatches.append(
                f"tip-1-dns-v1.json release.{release_key}: committed "
                f"{release.get(release_key)!r}, generated {generated[key]!r}"
            )
    if mismatches:
        for line in mismatches:
            print("MISMATCH " + line, file=sys.stderr)
        return 1
    print(
        f"OK   {len(generated)} generated fields equal the committed vectors (start time {start})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
