"""Generate routed diagnostic endpoint configuration without launching a node."""

from __future__ import annotations

import asyncio
import json
from ipaddress import IPv4Address
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from tosapi import tos_api
from tostester import network
from tostester.process_backend import LocalProcessBackend, RemoteCommandBackend


def as_ipv4(value: int) -> IPv4Address:
    return IPv4Address(value & 0xFFFF_FFFF)


@pytest.mark.parametrize("topology", ["local", "command-only", "routed"])
def test_generated_endpoints_use_the_selected_topology(tmp_path, monkeypatch, topology):
    commands = {"dht-0": ["/bin/false"], "node-1": ["/bin/false"]}
    addresses = {"dht-0": "10.47.0.3", "node-1": "10.47.0.2"}
    inventory: dict[str, object] = {"commands": commands}
    if topology == "routed":
        inventory["node_ipv4"] = addresses
    backend = (
        LocalProcessBackend()
        if topology == "local"
        else RemoteCommandBackend.from_inventory(inventory)
    )
    dht_ip = IPv4Address(addresses["dht-0"] if topology == "routed" else "127.0.0.1")
    node_ip = IPv4Address(addresses["node-1"] if topology == "routed" else "127.0.0.1")
    install = SimpleNamespace(toslibjson=object(), key_helper_exe="/bin/false")
    monkeypatch.setattr(network, "ToslibEventLoop", lambda *_: object())
    monkeypatch.setattr(network, "EngineConsoleClient", lambda _, __, config: config)

    def sign_dht_address(args, **_):
        addresses = tos_api.Adnl_addressList.from_json(args[-1])
        return SimpleNamespace(
            stdout=tos_api.Dht_node(
                id=tos_api.Pub_ed25519(key=bytes(32)),
                addr_list=addresses,
                version=0,
                signature=bytes(64),
            )
            .to_json()
            .encode()
        )

    monkeypatch.setattr(network.subprocess, "run", sign_dht_address)
    cluster = network.Network(install, tmp_path, process_backend=backend)
    monkeypatch.setattr(
        cluster,
        "_get_or_generate_zerostate",
        lambda: SimpleNamespace(as_validator_config=lambda: None),
    )
    dht = cluster.create_dht_node()
    node = cluster.create_full_node()
    node.announce_to(dht)

    signed_dht = json.loads(dht.signed_address.to_json())["addr_list"]["addrs"][0]
    dht_adnl = json.loads(dht._local_config.to_json())["addrs"][0]
    node_adnl = json.loads(node._local_config.to_json())["addrs"][0]
    lite = json.loads(node.liteserver_config.to_json())["liteservers"][0]
    assert as_ipv4(signed_dht["ip"]) == dht_ip
    assert as_ipv4(dht_adnl["ip"]) == dht_ip
    assert as_ipv4(node_adnl["ip"]) == node_ip
    assert as_ipv4(lite["ip"]) == node_ip
    assert node.engine_console.address == f"{node_ip}:{node.transport_ports[2]}"
    assert dht.process_id is None and node.process_id is None


def test_network_launch_passes_only_explicit_remote_environment(tmp_path, monkeypatch):
    class CapturedLaunch(Exception):
        pass

    backend = RemoteCommandBackend({"node-0": ["/bin/false"]})
    spawn = AsyncMock(side_effect=CapturedLaunch)
    monkeypatch.setattr(backend, "spawn", spawn)
    monkeypatch.setenv("TOS_N6_CONTROLLER_SENTINEL", "controller-only")
    monkeypatch.setattr(network, "ToslibEventLoop", lambda *_: object())
    install = SimpleNamespace(toslibjson=object())
    cluster = network.Network(install, tmp_path, process_backend=backend)
    node = cluster.create_full_node()
    options = network.StartOptions(env={"TOS_N6_NODE_SENTINEL": "explicit"})
    with pytest.raises(CapturedLaunch):
        asyncio.run(node._run("/bin/false", node._local_config, None, options))

    assert spawn.await_args.args[4] == {
        "TOS_N6_NODE_SENTINEL": "explicit",
        "TOS_SYNCHRONOUS_STDERR": "1",
    }
