import pytest
from pq_v16_rolling_binary_compat import require_same_configuration, require_stopped_seat_quorum


@pytest.mark.parametrize("index", [8, 34])
def test_rolling_rehearsal_rejects_change_to_one_proven_configuration_cell(index):
    initial = {8: "08" * 32, 34: "34" * 32}
    phase = {**initial, index: "ff" * 32}

    with pytest.raises(RuntimeError, match=f"ConfigParam {index} changed"):
        require_same_configuration(initial, phase)

    require_same_configuration(initial, initial.copy())


def test_outage_quorum_must_exclude_the_stopped_seat():
    members = dict.fromkeys("abcd")
    require_stopped_seat_quorum({"signers": dict.fromkeys("abc")}, members, "d")

    with pytest.raises(RuntimeError, match="exactly the three continuing seats"):
        require_stopped_seat_quorum({"signers": dict.fromkeys("abd")}, members, "d")
