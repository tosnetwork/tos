"""Checks for public artifact binding in the Apple wallet payment rehearsal."""

import zipfile

import pytest
from quantum_macos_payment_packets import (
    extract_checked,
    fresh,
    make_packet,
    read_packet,
    relayable,
    run_binding,
    select_artifact,
)


@pytest.fixture
def run():
    return run_binding("tosnetwork/tos", 170, 2, "a" * 40)


def test_same_run_packet_round_trips(tmp_path, run):
    (tmp_path / "wallet.json").write_text("public identity\n")
    original = make_packet(tmp_path, run, "apple-identity", {"version": 17})
    assert read_packet(tmp_path, run, "apple-identity") == original


@pytest.mark.parametrize("field", ["repository", "run_id", "run_attempt", "revision"])
def test_other_run_fails(tmp_path, run, field):
    make_packet(tmp_path, run, "apple-identity", {})
    with pytest.raises(ValueError, match="another run"):
        read_packet(tmp_path, {**run, field: "wrong"}, "apple-identity")


def test_other_phase_fails(tmp_path, run):
    make_packet(tmp_path, run, "tip-proof-1", {})
    with pytest.raises(ValueError, match="another phase"):
        read_packet(tmp_path, run, "tip-proof-2")


@pytest.mark.parametrize("changed", ["modified", "extra", "symlink"])
def test_modified_inventory_fails(tmp_path, run, changed):
    path = tmp_path / "material" / "account.tl"
    path.parent.mkdir()
    path.write_bytes(b"proof bytes")
    make_packet(tmp_path, run, "tip-proof-1", {})
    if changed == "modified":
        path.write_bytes(b"wrong bytes")
    elif changed == "extra":
        (tmp_path / "extra").touch()
    else:
        path.unlink()
        path.symlink_to(tmp_path / "packet.json")
    with pytest.raises(ValueError, match="inventory|regular"):
        read_packet(tmp_path, run, "tip-proof-1")


def test_freshness_and_expiry_bounds():
    fresh(gen_utime=100, now=140, limit=40)
    with pytest.raises(ValueError, match="freshness"):
        fresh(gen_utime=100, now=141, limit=40)
    with pytest.raises(ValueError, match="freshness"):
        fresh(gen_utime=101, now=100, limit=40)
    relayable(gen_utime=100, expiry=220, now=210)
    with pytest.raises(ValueError, match="relay deadline"):
        relayable(gen_utime=100, expiry=220, now=211)
    with pytest.raises(ValueError, match="signed expiry"):
        relayable(gen_utime=100, expiry=221, now=200)


def test_immutable_metadata_is_selected_in_expected_run(run):
    row = {
        "name": "apple-paid-170-2-apple-identity",
        "expired": False,
        "id": 42,
        "digest": "sha256:" + "b" * 64,
        "workflow_run": {"id": run["run_id"], "head_sha": run["revision"]},
    }
    assert select_artifact([row], run, row["name"]) == row
    assert select_artifact([{**row, "expired": True}], run, row["name"]) is None
    for bad in [
        {**row, "digest": None},
        {**row, "workflow_run": {**row["workflow_run"], "head_sha": "c" * 40}},
        {**row, "workflow_run": {**row["workflow_run"], "id": run["run_id"] - 1}},
    ]:
        with pytest.raises(ValueError, match="matching run, checkout or digest"):
            select_artifact([bad], run, row["name"])
    with pytest.raises(ValueError, match="duplicate rehearsal artifact"):
        select_artifact([row, row], run, row["name"])


@pytest.mark.parametrize("name", ["packet.json", "material/account.tl", "../unexpected"])
def test_extracts_only_safe_relative_artifact_members(tmp_path, name):
    archive = tmp_path / "artifact.zip"
    out = tmp_path / "out"
    out.mkdir()
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr(name, b"public data")
    if name.startswith(".."):
        with pytest.raises(ValueError, match="unsafe"):
            extract_checked(archive, out)
        assert not (tmp_path / "unexpected").exists()
    else:
        extract_checked(archive, out)
        assert (out / name).read_bytes() == b"public data"
