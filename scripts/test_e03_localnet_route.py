"""Narrow retry controls for the E03 fresh-basechain read boundary."""

import importlib.util
import json
from pathlib import Path

import pytest


def load_localnet():
    path = Path(__file__).with_name("localnet-jsonrpc.py")
    spec = importlib.util.spec_from_file_location("e03_localnet", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_verifier():
    path = Path(__file__).with_name("verify-e03-localnet-route.py")
    spec = importlib.util.spec_from_file_location("e03_verifier", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_seed(monkeypatch):
    path = Path(__file__).with_name("toscan-dev-seed.py")
    monkeypatch.syspath_prepend(str(path.parent))
    spec = importlib.util.spec_from_file_location("e03_seed", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_explorer_config_uses_local_genesis_and_lite_proof_verifier(monkeypatch, tmp_path):
    path = Path(__file__).with_name("toscan-explorer-e2e.py")
    spec = importlib.util.spec_from_file_location("e03_explorer", path)
    explorer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(explorer)
    config = tmp_path / "tosctl-explorer.json"
    verifier = tmp_path / "tos-proof-verify"
    genesis = tmp_path / "localnet" / "state" / "zerostate.boc"
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        if command[1:3] == ["config", "generate"]:
            config.write_text("{}")
        else:
            kwargs["stdout"].write('{"schema_version":1}\n')

    monkeypatch.setattr(explorer.subprocess, "run", run)
    monkeypatch.setattr(explorer, "DEFAULT_PROOF_VERIFIER", verifier, raising=False)
    explorer.generate_explorer_config(
        tmp_path / "tosctl", config, "http://127.0.0.1:19451", "127.0.0.1:19453"
    )
    assert calls[-1] == [str(verifier), "anchor", "--zerostate", str(genesis)]
    proof = json.loads(config.read_text())["proof_verifier"]
    assert proof["executable"] == str(verifier)
    assert proof["anchor_file"] == str(tmp_path / "proof-anchor.json")
    assert Path(proof["anchor_file"]).read_text() == '{"schema_version":1}\n'
    assert proof["liteserver_config"] == str(tmp_path / "localnet" / "lite-client.json")


def test_pool_creation_names_owner_and_validator_wallets_only(monkeypatch):
    seed = load_seed(monkeypatch)
    calls = []
    created = False

    class Address:
        def __init__(self, value):
            self.value = value

        def to_str(self, is_user_friendly=False):
            return self.value

    monkeypatch.setattr(seed, "Address", Address)
    seeder = object.__new__(seed.Seeder)

    def run(*arguments):
        nonlocal created
        calls.append(arguments)
        created = True

    seeder.run = run
    seeder.config_data = lambda: {
        "pools": {"toscan-staking": {"address": "0:" + "11" * 32}} if created else {}
    }
    seeder.fund = lambda *_: None
    seeder.address_active = lambda *_: True
    seeder.rpc_call = lambda *_args, **_kwargs: ["already deposited"]
    seeder.ensure_nominator_pool("atlas-owner", "nova-provider")
    create = calls[0]
    assert create[:5] == ("pool", "nominator", "create", "-n", "toscan-staking")
    assert create[create.index("--owner") + 1] == "atlas-owner"
    assert create[create.index("--validator") + 1] == "nova-provider"
    assert not any(argument.startswith("--controller") for argument in create)


def rpc_error(localnet, message):
    """The error answer a node gives for a failed read: HTTP 200, error object."""
    return localnet.JsonRpcError(
        "getAddressInformation",
        {
            "code": -32603,
            "message": message,
            "data": {"schema_version": 1, "reason": "UPSTREAM_UNAVAILABLE", "retryable": True},
        },
    )


def test_wallet_balance_evidence_skips_retained_http_errors():
    verifier = load_verifier()
    rows = [
        {
            "status": status,
            "request_body": json.dumps(
                {"method": "getAddressInformation", "params": {"address": "wallet"}}
            ),
            "response_body": json.dumps(response),
        }
        for status, response in [
            (500, {"error": "missing block"}),
            (
                200,
                {
                    "jsonrpc": "2.0",
                    "id": "getAddressInformation",
                    "error": {
                        "code": -32603,
                        "message": "missing block",
                        "data": {
                            "schema_version": 1,
                            "reason": "UPSTREAM_UNAVAILABLE",
                            "retryable": True,
                        },
                    },
                },
            ),
            (200, {"result": {"balance": "0"}}),
            (200, {"result": {"balance": "4999999000"}}),
        ]
    ]
    assert verifier.wallet_balances(rows, "wallet") == [0, 4999999000]


@pytest.mark.asyncio
async def test_missing_fresh_basechain_block_is_retried(monkeypatch):
    localnet = load_localnet()
    calls = []

    def balance(*_, **__):
        calls.append(1)
        if len(calls) == 1:
            raise rpc_error(
                localnet,
                "getAccountState: cannot load block (0,8000000000000000,0):abc : not in db",
            )
        return 0

    monkeypatch.setattr(localnet, "rpc_balance_nano", balance)
    assert await localnet.wait_initial_balance_readable("unused", "wallet") == 0
    assert len(calls) == 2


@pytest.mark.asyncio
async def test_unrelated_json_rpc_error_is_not_retried(monkeypatch):
    localnet = load_localnet()
    calls = []

    def balance(*_, **__):
        calls.append(1)
        raise rpc_error(localnet, "getAccountState: malformed account proof")

    monkeypatch.setattr(localnet, "rpc_balance_nano", balance)
    with pytest.raises(localnet.JsonRpcError):
        await localnet.wait_initial_balance_readable("unused", "wallet")
    assert len(calls) == 1


@pytest.mark.asyncio
async def test_missing_block_has_a_deadline(monkeypatch):
    localnet = load_localnet()
    monkeypatch.setattr(
        localnet,
        "rpc_balance_nano",
        lambda *_, **__: (_ for _ in ()).throw(
            rpc_error(localnet, "cannot load block (0,8000000000000000,0):abc : not in db")
        ),
    )
    with pytest.raises(TimeoutError, match="not readable"):
        await localnet.wait_initial_balance_readable("unused", "wallet", timeout=0.001)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "block",
    [
        "(0,8000000000000000,1)",
        "(-1,8000000000000000,0)",
    ],
)
async def test_other_missing_blocks_fail_immediately(monkeypatch, block):
    localnet = load_localnet()
    calls = []

    def balance(*_, **__):
        calls.append(1)
        raise rpc_error(localnet, f"getAccountState: cannot load block {block}:abc : not in db")

    monkeypatch.setattr(localnet, "rpc_balance_nano", balance)
    with pytest.raises(localnet.JsonRpcError):
        await localnet.wait_initial_balance_readable("unused", "wallet")
    assert len(calls) == 1
