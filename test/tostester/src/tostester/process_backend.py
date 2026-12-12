"""Process launch backends for multi-process integration networks.

The remote backend deliberately speaks only a command protocol. Provisioning,
host selection and transport (SSH, a scheduler, or a cloud agent) remain the
caller's concern and are not dependencies of consensus tests.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import secrets
import time
from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence
from contextlib import suppress
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Literal

from .n6_clock import linux_monotonic_identity

NON_ROUTABLE_ZERO_NETWORK = IPv4Network("0.0.0.0/8")


class ProcessBackend(ABC):
    def base_environment(self) -> dict[str, str]:
        return os.environ.copy()

    def ipv4_address(self, node_name: str) -> IPv4Address:
        return IPv4Address("127.0.0.1")

    @abstractmethod
    async def spawn(
        self,
        node_name: str,
        executable: Path | str,
        args: Sequence[str | Path],
        cwd: Path,
        env: Mapping[str, str],
        capture_stdout: bool = False,
    ) -> asyncio.subprocess.Process:
        pass

    @abstractmethod
    def manifest(self) -> dict[str, object]:
        pass


class LocalProcessBackend(ProcessBackend):
    async def spawn(
        self,
        node_name: str,
        executable: Path | str,
        args: Sequence[str | Path],
        cwd: Path,
        env: Mapping[str, str],
        capture_stdout: bool = False,
        *,
        stderr: int = asyncio.subprocess.PIPE,
    ) -> asyncio.subprocess.Process:
        del node_name
        return await asyncio.create_subprocess_exec(
            executable,
            *args,
            cwd=cwd,
            env=env,
            stdout=asyncio.subprocess.PIPE if capture_stdout else None,
            stderr=stderr,
        )

    def manifest(self) -> dict[str, object]:
        return {"kind": "local-process"}


class RemoteCommandBackend(ProcessBackend):
    """Launch through a caller-supplied command, without prescribing SSH.

    Each inventory value is an argv prefix that eventually invokes
    ``python -m tostester.remote_process`` on the selected host. The remote
    filesystem is expected to expose the paths in the launch specification;
    staging those files belongs to deployment tooling, not this test library.
    A routed inventory also supplies a reachable IPv4 address for every command
    node. A command-only inventory retains the loopback diagnostic topology.
    """

    def __init__(
        self,
        commands: Mapping[str, Sequence[str]],
        network_profile: str | None = None,
        *,
        node_ipv4: Mapping[str, str] | None = None,
    ):
        self._commands = {name: tuple(command) for name, command in commands.items()}
        self._network_profile = network_profile
        self.inventory_sha256: str | None = None
        if not self._commands or any(not command for command in self._commands.values()):
            raise ValueError("remote-command inventory must contain non-empty commands")
        self._node_ipv4: dict[str, IPv4Address] | None = None
        if node_ipv4 is not None:
            if not isinstance(node_ipv4, Mapping) or node_ipv4.keys() != self._commands.keys():
                raise ValueError("routed inventory IPv4 entries must match the command nodes")
            self._node_ipv4 = {}
            for node_name, value in node_ipv4.items():
                try:
                    address = IPv4Address(value) if isinstance(value, str) else None
                except ValueError as error:
                    raise ValueError(
                        f"node {node_name} requires a routable unicast IPv4 address"
                    ) from error
                if address is None or (
                    address.is_loopback
                    or address in NON_ROUTABLE_ZERO_NETWORK
                    or address.is_link_local
                    or address.is_multicast
                    or address.is_reserved
                ):
                    raise ValueError(f"node {node_name} requires a routable unicast IPv4 address")
                self._node_ipv4[node_name] = address

    @classmethod
    def from_inventory_bytes(cls, raw_inventory: bytes) -> RemoteCommandBackend:
        inventory = json.loads(raw_inventory)
        if not isinstance(inventory, dict):
            raise ValueError("remote-command inventory must be a JSON object")
        backend = cls.from_inventory(inventory)
        backend.inventory_sha256 = hashlib.sha256(raw_inventory).hexdigest()
        return backend

    @classmethod
    def from_inventory(cls, inventory: Mapping[str, object]) -> RemoteCommandBackend:
        raw_commands = inventory.get("commands")
        if not isinstance(raw_commands, Mapping):
            raise ValueError("remote-command inventory commands must be an object")
        commands: dict[str, tuple[str, ...]] = {}
        for name, command in raw_commands.items():
            if not isinstance(name, str) or not isinstance(command, (list, tuple)):
                raise ValueError("every command must have a node name and a non-empty argv array")
            argv = tuple(arg for arg in command if isinstance(arg, str))
            if not argv or len(argv) != len(command):
                raise ValueError(f"node {name} must have a non-empty argv array of strings")
            commands[name] = argv

        profile = inventory.get("network_profile")
        if profile is not None and not isinstance(profile, str):
            raise ValueError("remote-command network_profile must be a string")
        if "node_ipv4" not in inventory:
            return cls(commands, profile)
        raw_addresses = inventory["node_ipv4"]
        if not isinstance(raw_addresses, Mapping):
            raise ValueError("node_ipv4 must be an address object")
        addresses: dict[str, str] = {}
        for name, address in raw_addresses.items():
            if not isinstance(name, str) or not isinstance(address, str):
                raise ValueError("node_ipv4 must map node names to IPv4 strings")
            addresses[name] = address
        return cls(commands, profile, node_ipv4=addresses)

    def base_environment(self) -> dict[str, str]:
        # The remote launcher inherits its own host environment.
        return {}

    def ipv4_address(self, node_name: str) -> IPv4Address:
        if self._node_ipv4 is None:
            return super().ipv4_address(node_name)
        try:
            return self._node_ipv4[node_name]
        except KeyError as error:
            raise ValueError(f"routed inventory has no IPv4 address for {node_name}") from error

    async def spawn(
        self,
        node_name: str,
        executable: Path | str,
        args: Sequence[str | Path],
        cwd: Path,
        env: Mapping[str, str],
        capture_stdout: bool = False,
    ) -> asyncio.subprocess.Process:
        specification = {
            "node_name": node_name,
            "executable": os.fspath(executable),
            "args": [os.fspath(arg) for arg in args],
            "cwd": os.fspath(cwd),
            "env": dict(env),
        }
        return await self._launch(node_name, specification, capture_stdout)

    async def _launch(
        self, node_name: str, specification: Mapping[str, object], capture_stdout: bool
    ) -> asyncio.subprocess.Process:
        try:
            prefix = self._commands[node_name]
        except KeyError as error:
            raise ValueError(f"remote-command inventory has no entry for {node_name}") from error
        encoded = base64.urlsafe_b64encode(
            json.dumps(specification, separators=(",", ":")).encode()
        ).decode()
        return await asyncio.create_subprocess_exec(
            *prefix,
            "--spec-base64",
            encoded,
            stdout=asyncio.subprocess.PIPE if capture_stdout else None,
            stderr=asyncio.subprocess.PIPE,
        )

    async def probe_clock(
        self, node_name: str, run_id: str, *, phase: Literal["before", "after"]
    ) -> dict[str, object]:
        """Record the remote transport's raw request/reply clock landmarks."""
        if not run_id or not node_name:
            raise ValueError("N6 clock probes require a run and node identity")
        request = {
            "operation": "clock_probe",
            "run_id": run_id,
            "node_name": node_name,
            "nonce": secrets.token_hex(16),
            "phase": phase,
        }
        controller_clock = linux_monotonic_identity()
        controller_sent_ns = time.monotonic_ns()
        process = await self._launch(node_name, request, True)
        try:
            stdout, _ = await asyncio.wait_for(process.communicate(), 15)
            controller_received_ns = time.monotonic_ns()
        except (TimeoutError, asyncio.CancelledError):
            if process.returncode is None:
                with suppress(ProcessLookupError):
                    process.kill()
                await process.wait()
            raise
        if process.returncode != 0:
            raise ValueError(f"{node_name}: remote clock probe exited {process.returncode}")
        try:
            response = json.loads(stdout)
        except (ValueError, UnicodeError) as error:
            raise ValueError(f"{node_name}: malformed remote clock response") from error
        if not isinstance(response, dict) or any(
            response.get(key) != value for key, value in request.items()
        ):
            raise ValueError(f"{node_name}: remote clock response does not match its request")
        clock = response.get("clock")
        received, sent = response.get("received_ns"), response.get("sent_ns")
        if (
            not isinstance(clock, dict)
            or clock.keys() != controller_clock.keys()
            or not isinstance(clock["boot_id"], str)
            or not clock["boot_id"]
            or type(clock["time_namespace_device"]) is not int
            or clock["time_namespace_device"] < 0
            or type(clock["time_namespace_inode"]) is not int
            or clock["time_namespace_inode"] <= 0
            or type(received) is not int
            or type(sent) is not int
            or not 0 <= received <= sent
            or controller_clock != linux_monotonic_identity()
        ):
            raise ValueError(f"{node_name}: invalid remote clock identity or timestamps")
        return {
            "request": request,
            "response": response,
            "controller_clock": controller_clock,
            "controller_sent_ns": controller_sent_ns,
            "controller_received_ns": controller_received_ns,
        }

    def manifest(self) -> dict[str, object]:
        result: dict[str, object] = {
            "kind": "remote-command",
            "nodes": sorted(self._commands),
            "provisioning": "external",
        }
        if self._node_ipv4 is not None:
            result["node_ipv4"] = {name: str(address) for name, address in self._node_ipv4.items()}
        if self._network_profile is not None:
            result["network_profile"] = self._network_profile
        if self.inventory_sha256 is not None:
            result["inventory_sha256"] = self.inventory_sha256
        return result
