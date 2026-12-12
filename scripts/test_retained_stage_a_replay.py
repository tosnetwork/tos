"""Exercise refusal paths on the three-round receipt produced in the branch CI job."""

import json
import runpy
from pathlib import Path
from unittest.mock import patch

import pytest
from pytosiq_core import Builder, Cell

ROOT = Path(__file__).resolve().parents[1]
VERIFY = runpy.run_path(str(ROOT / "scripts/verify-retained-v17-replay.py"))["verify_stage_a"]
ARCHIVE = ROOT / "build/retained-stage-a"


@pytest.mark.parametrize(
    "mutation,reason",
    [
        ("duplicate", "seat query ID mismatch"),
        ("amount", "wrong Stage A order amount"),
        ("effective", "wrong effective stake"),
        ("roster", "Stage A seats differ from CP34"),
    ],
)
def test_reject_changed_election_archive(mutation, reason):
    read = Path.read_bytes

    def modified(path):
        if path.name == "report.json":
            report = json.loads(read(path))
            if mutation == "duplicate":
                for name in ("pq_candidate_accepted", "pq_candidate_elector_input_observed"):
                    events = {
                        row["validator"]: row
                        for row in report["events"]
                        if row["event"] == name and row["round"] == 1
                    }
                    events[2].update(events[1], validator=2)
            elif mutation == "effective":
                row = next(
                    row for row in report["events"] if row["event"] == "pq_candidate_accepted"
                )
                row["effective_stake"] += 1
            elif mutation == "roster":
                pairs = report["first_config34"]["validator_adnl_pairs"]
                pairs.append(pairs[0])
            return json.dumps(report).encode()
        if mutation == "duplicate" and path.name.startswith("pq-round-1-validator-2-"):
            return read(path.with_name(path.name.replace("validator-2-", "validator-1-")))
        if mutation == "amount" and path.name == "pq-round-1-validator-1-pool-order.boc":
            body = Cell.one_from_boc(read(path)).begin_parse()
            header, value = body.load_uint(96), body.load_coins()
            return (
                Builder()
                .store_uint(header, 96)
                .store_coins(value + 1)
                .store_slice(body)
                .end_cell()
                .to_boc()
            )
        return read(path)

    with patch.object(Path, "read_bytes", modified), pytest.raises(AssertionError, match=reason):
        VERIFY(ARCHIVE, None, None)
