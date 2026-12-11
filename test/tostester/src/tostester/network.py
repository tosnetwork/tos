import asyncio
import functools
import logging
import os
import re
import shlex
import signal
import subprocess
import types
from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import IntEnum, auto
from ipaddress import IPv4Address
from pathlib import Path
from typing import Literal, final, override

from tosapi import tos_api

from tl import TLObject
from toslib import EngineConsoleClient, ToslibClient, ToslibError, ToslibEventLoop

from .install import Install
from .key import Key
from .log_streamer import LogStreamer
from .pq_initial_validator import CONSENSUS_SUITE_LENGTHS, MLDSA44
from .process_backend import LocalProcessBackend, ProcessBackend
from .zerostate import NetworkConfig, PqInitialValidator, Zerostate, create_zerostate

l = logging.getLogger(__name__)

# How long a stopped node's log pipe is drained after the process exited.
LOG_DRAIN_SECONDS = 10.0
# How long a node may take to exit after SIGTERM before it is killed.
STOP_SECONDS = 30.0


def _retryable_startup_lite_error(error: BaseException) -> bool:
    """Only known 500-class transport and unsynced-node startup responses."""
    return (
        isinstance(error, ToslibError)
        and error.result.code == 500
        and error.result.message in {
            "LITE_SERVER_NETWORKtimeout for adnl query query",
            "LITE_SERVER_NETWORK",
            "LITE_SERVER_NETWORKconn not ready",
            "LITE_SERVER_NOTREADY: node not synced",
        }
    )


@dataclass
class _IPv4AddressAndPort:
    ip: IPv4Address
    port: int

    @property
    def address(self):
        return f"{str(self.ip)}:{self.port}"


class _Status(IntEnum):
    INITED = auto()
    ZEROSTATE_GENERATED = auto()
    CLOSED = auto()


def _write_model(file: Path, model: TLObject):
    _ = file.write_text(model.to_json())


type DebugType = None | Literal["rr"]


@dataclass(frozen=True)
class StartOptions:
    install: Install | None = None
    debug: DebugType = None
    env: Mapping[str, str] = types.MappingProxyType({})
    args: Sequence[str] = ()
    threads: int = 0
    verbosity: int = 3


def _get_install_and_options(
    options: StartOptions | None, install: Install, additional_args: list[str]
) -> tuple[StartOptions, Install]:
    if options is None:
        options = StartOptions()

    if options.install is not None:
        install = options.install

    return (
        StartOptions(
            install=install,
            debug=options.debug,
            env=options.env,
            args=additional_args + list(options.args),
            threads=options.threads,
            verbosity=options.verbosity,
        ),
        install,
    )


@final
class Network:
    class Node(ABC):
        def __init__(
            self,
            network: "Network",
            name: str,
        ):
            self._network: Network = network
            self.name: str = name

            self._directory: Path = self._network._directory / (
                "node" + str(self._network._node_idx)
            )
            self._network._node_idx += 1

            self._keyring: Path = self._directory / "keyring"
            self._keyring.mkdir(parents=True)
            self._keyring.chmod(0o700)

            self._static_nodes: list["DHTNode"] = []

            self.__process: asyncio.subprocess.Process | None = None
            self.__process_watcher: asyncio.Task[int] | None = None
            self.__log_streamer: LogStreamer | None = None

        def _new_network_address(self) -> _IPv4AddressAndPort:
            self._network._port += 1
            return _IPv4AddressAndPort(
                self._network.process_backend.ipv4_address(self.name),
                self._network._port,
            )

        def _new_keyring_key(self) -> tuple[Key, Path]:
            key = Key()
            path = key.add_to_keyring(self._keyring)
            return key, path

        def _ensure_no_zerostate_yet(self):
            assert self._network._status < _Status.ZEROSTATE_GENERATED

        def _get_or_generate_zerostate(self):
            return self._network._get_or_generate_zerostate()

        @property
        def _toslib(self):
            return self._network._toslib

        @property
        def _toslib_event_loop(self):
            return self._network._event_loop

        @property
        def log_path(self):
            return self._directory / "log"

        @property
        def session_log_path(self):
            return self._directory / "session-logs"

        async def _run(
            self,
            executable: Path,
            local_config: tos_api.Engine_validator_config,
            validator_config: tos_api.Validator_config_global | None,
            start_options: StartOptions,
        ):
            async def process_watcher() -> int:
                assert self.__process is not None
                return_code = await self.__process.wait()
                if return_code < 0:
                    signal_name = signal.Signals(-return_code).name
                    l.info(f"Node '{self.name}' terminated by signal {signal_name}")
                else:
                    l.info(f"Node '{self.name}' exited with code {return_code}")
                return return_code

            assert self._network._status < _Status.CLOSED

            global_config_file = self._directory / "config.global.json"
            _write_model(
                global_config_file,
                tos_api.Config_global(
                    dht=tos_api.Dht_config_global(
                        static_nodes=tos_api.Dht_nodes(
                            nodes=[node.signed_address for node in self._static_nodes]
                        ),
                        k=3,
                        a=3,
                    ),
                    validator=validator_config,
                ),
            )

            local_config_file = self._directory / "config.json"
            extra = local_config.extraconfig
            # A PQ validator persists custody changes here through its control API.
            # Use the bootstrap configuration only when the database has no config.
            if extra is None or extra.pq_consensus is None or not local_config_file.exists():
                _write_model(local_config_file, local_config)

            l.info(f"Running {self.name} and saving its raw log to {self.log_path}")

            cmd_flags = [
                "--global-config",
                global_config_file,
                "--local-config",
                local_config_file,
                "--db",
                ".",
                "-v" + str(start_options.verbosity),
            ]
            if start_options.threads != 0:
                cmd_flags += ["--threads", str(start_options.threads)]
            cmd_flags += list(start_options.args)

            backend = self._network.process_backend
            process_env = backend.base_environment()
            process_env.update(start_options.env)
            if not self._network._direct_node_logs:
                # Streamed evidence collectors depend on a complete sequence of
                # native log records, including conflicting or duplicate markers.
                process_env.setdefault("TOS_SYNCHRONOUS_STDERR", "1")

            command: Path | str = executable
            if start_options.debug == "rr":
                l.info(f"Recording {self.name} with rr")
                command = "rr"
                cmd_flags = ["record", str(executable), *cmd_flags]

            launch = (self.name, command, cmd_flags, self._directory, process_env)
            if self._network._direct_node_logs:
                if not isinstance(backend, LocalProcessBackend):
                    raise ValueError("direct node logs require a local process backend")
                # The child keeps its own fd. Raw bytes are visible to readers even
                # while the event loop is busy, and no parent-side drain is needed.
                with self.log_path.open("wb") as raw_log:
                    self.__process = await backend.spawn(*launch, stderr=raw_log.fileno())
            else:
                self.__process = await backend.spawn(*launch)
                assert self.__process.stderr is not None
                self.__log_streamer = LogStreamer(
                    open(self.log_path, "wb"), self.name, self.__process.stderr,
                )
            self.__process_watcher = asyncio.create_task(process_watcher())

        def announce_to(self, dht: "DHTNode"):
            self._static_nodes.append(dht)

        @property
        def directory(self) -> Path:
            return self._directory

        @property
        def process_id(self) -> int | None:
            return None if self.__process is None else self.__process.pid

        @property
        def log_stream_fd_binding(self) -> dict[str, int]:
            if self._network._direct_node_logs:
                raise RuntimeError("node stderr is written directly to its raw log")
            if self.__log_streamer is None:
                raise RuntimeError("validator raw log streamer is not running")
            return self.__log_streamer.fd_binding()

        @abstractmethod
        async def run(self, options: StartOptions | None = None):
            pass

        async def _reaped(self, timeout: float) -> int:
            """The process's exit code once the child itself has been reaped.

            `Process.wait()` resolves only after the log pipe reached end of
            file as well, which a descendant that inherited the pipe can hold
            off forever; the return code is known as soon as the child exits."""
            assert self.__process is not None
            deadline = asyncio.get_running_loop().time() + timeout
            while self.__process.returncode is None:
                if asyncio.get_running_loop().time() >= deadline:
                    raise TimeoutError(f"node '{self.name}' did not exit within {timeout:.0f} s")
                await asyncio.sleep(0.05)
            return self.__process.returncode

        async def wait(self, timeout: float) -> int:
            """Wait for the node to exit on its own and return its exit code.

            A node that ends by itself (a refusal, a fatal error) must be given
            that chance before it is terminated: terminating it inside its own
            failure handler can leave a helper child behind. The code is
            negative when a signal ended the process."""
            if self.__process is None:
                raise RuntimeError(f"node '{self.name}' is not running")
            return await self._reaped(timeout)

        async def stop(self):
            if self.__process:
                assert self.__process_watcher is not None

                if self.__process.returncode is None:
                    l.info(f"Killing node '{self.name}'")
                    try:
                        self.__process.terminate()
                    except ProcessLookupError:
                        # Terminate might still fail if Python internally has already finished
                        # waiting for the child process but didn't yet resume the watcher.
                        pass
                    try:
                        await self._reaped(STOP_SECONDS)
                    except TimeoutError:
                        l.warning(f"Node '{self.name}' ignored SIGTERM for {STOP_SECONDS:.0f} s")
                        self.__process.kill()
                        await self._reaped(STOP_SECONDS)

                # The process is gone; only a descendant that inherited the pipe
                # can still hold the log open, and it must not hold the test.
                # Cutting the pipe also lets the process watcher finish.
                if self.__log_streamer is not None:
                    if not await self.__log_streamer.aclose(timeout=LOG_DRAIN_SECONDS):
                        l.warning(f"Node '{self.name}' left a process holding its log pipe")
                await self.__process_watcher

                self.__process = None
                self.__process_watcher = None
                self.__log_streamer = None

    def __init__(
        self,
        install: Install,
        directory: Path,
        event_loop: asyncio.AbstractEventLoop | None = None,
        *,
        base_port: int = 2000,
        genesis_install: Install | None = None,
        process_backend: ProcessBackend | None = None,
        direct_node_logs: bool = False,
    ):
        self._install = install
        self._genesis_install = genesis_install if genesis_install is not None else install
        self._directory = directory.absolute()
        self._port = base_port
        self._node_idx = 0
        self._status = _Status.INITED
        self._process_backend = process_backend or LocalProcessBackend()
        self._direct_node_logs = direct_node_logs

        self._toslib = install.toslibjson
        self._event_loop = ToslibEventLoop(self._toslib, event_loop)

        self.__nodes: list[Network.Node] = []
        self.__full_nodes: list[FullNode] = []
        self.__network_config: NetworkConfig = NetworkConfig()
        self.__zerostate: Zerostate | None = None

    @property
    def zerostate(self) -> Zerostate:
        assert self.__zerostate is not None
        return self.__zerostate

    @property
    def config(self):
        assert self._status < _Status.ZEROSTATE_GENERATED
        return self.__network_config

    @property
    def install(self):
        return self._install

    @property
    def process_backend(self) -> ProcessBackend:
        return self._process_backend

    def create_dht_node(self) -> "DHTNode":
        assert self._status < _Status.CLOSED

        node = DHTNode(self, f"dht-{len(self.__nodes)}")
        self.__nodes.append(node)
        return node

    def create_full_node(self, validator_key: Key | None = None) -> "FullNode":
        assert self._status < _Status.CLOSED

        node = FullNode(self, f"node-{len(self.__nodes)}", validator_key)
        self.__nodes.append(node)
        self.__full_nodes.append(node)
        return node

    def _get_or_generate_zerostate(self) -> Zerostate:
        if self.__zerostate is not None:
            return self.__zerostate

        assert self._status == _Status.INITED

        state_dir = self._directory / "state"
        state_dir.mkdir()

        self.__zerostate = create_zerostate(
            self._genesis_install,
            state_dir,
            self.__network_config,
            [
                node.validator_key
                for node in self.__full_nodes
                if node.is_initial_validator and node.pq_initial_validator is None
            ],
            [
                node.pq_initial_validator
                for node in self.__full_nodes
                if node.is_initial_validator and node.pq_initial_validator is not None
            ],
            [
                node.pq_initial_validator
                for node in self.__full_nodes
                if node.in_bootstrap_next_set and node.pq_initial_validator is not None
            ],
        )
        self._status = _Status.ZEROSTATE_GENERATED
        return self.__zerostate

    async def aclose(self):
        assert self._status < _Status.CLOSED
        self._status = _Status.CLOSED

        for node in self.__nodes:
            await node.stop()

        self._event_loop.close()

    async def __aenter__(self):
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: types.TracebackType | None,
    ) -> bool | None:
        await asyncio.shield(self.aclose())

    async def wait_mc_block(self, seqno: int):
        client = await self.__full_nodes[0].toslib_client()

        while True:
            try:
                mc_info = await client.get_masterchain_info()
            except ToslibError as e:
                # FIXME: We should really let node notify us that it is ready.
                if _retryable_startup_lite_error(e):
                    await asyncio.sleep(0.2)
                    continue
                raise

            assert mc_info.last is not None

            if mc_info.last.seqno >= seqno:
                break
            else:
                await asyncio.sleep(0.2)

    async def wait_block(self, workchain: int, shard: int, seqno: int):
        client = await self.__full_nodes[0].toslib_client()

        while True:
            try:
                return await client.lookup_block(workchain=workchain, shard=shard, seqno=seqno)
            except ToslibError as e:
                try:
                    if e.result.code == 500 and (
                        "LITE_SERVER_UNKNOWN:" in e.result.message
                        or "LITE_SERVER_NOTREADY:" in e.result.message
                    ):
                        await asyncio.sleep(0.2)
                        continue
                except Exception:
                    pass
                raise


def _ip_to_tl(ip: IPv4Address) -> int:
    result = int(ip)
    if result >= 2**31:
        result -= 2**32
    return result


@final
class DHTNode(Network.Node):
    def __init__(self, network: "Network", name: str):
        super().__init__(network, name)

        self._addr = self._new_network_address()

        key, pk_file = self._new_keyring_key()

        address_list_to_sign = tos_api.Adnl_addressList(
            addrs=[
                tos_api.Adnl_address_udp(ip=_ip_to_tl(self._addr.ip), port=self._addr.port),
            ]
        )
        signed_address = subprocess.run(
            (
                self._network.install.key_helper_exe,
                "-m",
                "dht",
                "-k",
                pk_file,
                "-a",
                address_list_to_sign.to_json(),
            ),
            check=True,
            stdout=subprocess.PIPE,
        ).stdout
        self._signed_address = tos_api.Dht_node.from_json(signed_address.decode())

        self._local_config = tos_api.Engine_validator_config(
            addrs=[
                tos_api.Engine_addr(
                    ip=_ip_to_tl(self._addr.ip),
                    port=self._addr.port,
                    categories=[0],
                )
            ],
            adnl=[tos_api.Engine_adnl(id=key.id, category=0)],
            dht=[tos_api.Engine_dht(id=key.id)],
        )

    @property
    def signed_address(self):
        return self._signed_address

    @override
    async def run(self, options: StartOptions | None = None):
        options, install = _get_install_and_options(options, self._network.install, [])
        await self._run(
            install.dht_server_exe,
            self._local_config,
            None,
            options,
        )


@final
class FullNode(Network.Node):
    def __init__(self, network: "Network", name: str, validator_key: Key | None = None):
        super().__init__(network, name)

        KEY_EXPIRATION = (1 << 31) - 1

        self._addr = self._new_network_address()
        self._liteserver_addr = self._new_network_address()
        self._engine_console_addr = self._new_network_address()

        self._fullnode_key, _ = self._new_keyring_key()
        if validator_key is None:
            self._validator_key, _ = self._new_keyring_key()
        else:
            self._validator_key = validator_key
            _ = self._validator_key.add_to_keyring(self._keyring)
        self._liteserver_key, _ = self._new_keyring_key()
        self._engine_console_server_key, _ = self._new_keyring_key()
        self._engine_console_client_key = Key()

        self._local_config = tos_api.Engine_validator_config(
            addrs=[
                tos_api.Engine_addr(
                    ip=_ip_to_tl(self._addr.ip),
                    port=self._addr.port,
                    categories=[0],
                )
            ],
            adnl=[
                tos_api.Engine_adnl(id=self._fullnode_key.id, category=0),
                tos_api.Engine_adnl(id=self._validator_key.id, category=0),
            ],
            dht=[
                tos_api.Engine_dht(id=self._fullnode_key.id),
            ],
            validators=[
                tos_api.Engine_validator(
                    id=self._validator_key.id,
                    temp_keys=[
                        tos_api.Engine_validatorTempKey(
                            key=self._validator_key.id,
                            expire_at=KEY_EXPIRATION,
                        )
                    ],
                    adnl_addrs=[
                        tos_api.Engine_validatorAdnlAddress(
                            id=self._validator_key.id,
                            expire_at=KEY_EXPIRATION,
                        )
                    ],
                    expire_at=KEY_EXPIRATION,
                )
            ],
            fullnode=self._fullnode_key.id,
            liteservers=[
                tos_api.Engine_liteServer(
                    id=self._liteserver_key.id,
                    # FIXME: IP?
                    port=self._liteserver_addr.port,
                )
            ],
            control=[
                tos_api.Engine_controlInterface(
                    id=self._engine_console_server_key.id,
                    # FIXME: IP?
                    port=self._engine_console_addr.port,
                    allowed=[
                        tos_api.Engine_controlProcess(
                            id=self._engine_console_client_key.id,
                            permissions=15,
                        )
                    ],
                )
            ],
        )

        self._is_initial_validator = False
        self._in_bootstrap_next_set = False
        self._pq_initial_validator: PqInitialValidator | None = None
        # Every genesis PQ validator gets a complete signing ledger before its first start
        # (the genesis ceremony); a drill of the chain without it turns this off.
        self._genesis_ceremony = True

        self._client: ToslibClient | None = None
        self._engine_console: EngineConsoleClient | None = None
        self._blockchain_explorer: asyncio.Task[None] | None = None
        self._static_populated = False

    def make_initial_validator(self):
        self._ensure_no_zerostate_yet()
        self._is_initial_validator = True

    def make_initial_pq_validator(self, validator_id: bytes, seed: bytes, *, algorithm_id: int = MLDSA44):
        self._provision_pq_validator(validator_id, seed, algorithm_id=algorithm_id)
        self._is_initial_validator = True

    def make_noninitial_pq_validator(
        self, validator_id: bytes, seed: bytes, *, algorithm_id: int = MLDSA44
    ):
        """Custody a future candidate without putting it in the Genesis set."""
        if self._is_initial_validator:
            raise ValueError("an initial validator cannot become a noninitial PQ candidate")
        self._provision_pq_validator(validator_id, seed, algorithm_id=algorithm_id)

    def make_next_set_pq_validator(
        self, validator_id: bytes, seed: bytes, *, algorithm_id: int = MLDSA44
    ):
        """TEST-ONLY: custody a validator of the preloaded next set (ConfigParam 36).

        It is not a genesis validator and has no genesis ceremony; the chain rotates to the
        next set at `bootstrap_next_validator_set_since`.
        """
        self.make_noninitial_pq_validator(validator_id, seed, algorithm_id=algorithm_id)
        self._in_bootstrap_next_set = True

    def _provision_pq_validator(self, validator_id: bytes, seed: bytes, *, algorithm_id: int):
        self._ensure_no_zerostate_yet()
        if len(validator_id) != 32 or len(seed) != 32:
            raise ValueError("post-quantum validator id and seed must each be 32 bytes")
        lengths = CONSENSUS_SUITE_LENGTHS.get(algorithm_id)
        if lengths is None:
            raise ValueError("unknown post-quantum consensus suite")
        public_bytes, _ = lengths
        # Import takes the same serialized seed used by the production backup tool.
        encoded_seed = seed if algorithm_id == MLDSA44 else b"TOSPQ\x01" + algorithm_id.to_bytes(2, "little") + seed
        # The production loader refuses a consensus seed in a group-writable directory.
        # Test worktrees commonly use umask 0002, so make this validator's directory
        # owner-only before asking the production provisioning tool to place the seed.
        self._directory.chmod(0o700)
        key_file = (self._directory / "pq-consensus.seed").resolve()
        result = subprocess.run(
            [str(self._network.install.pq_consensus_key_exe), "import", str(key_file)],
            input=encoded_seed.hex() + "\n",
            text=True,
            capture_output=True,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"failed to provision post-quantum validator key: {result.stderr.strip()}"
            )
        key_id_match = re.search(r"^key_id\s+([0-9a-f]{64})$", result.stdout, re.MULTILINE)
        public_match = re.search(rf"^public\s+([0-9a-f]{{{2 * public_bytes}}})$", result.stdout, re.MULTILINE)
        if key_id_match is None or public_match is None:
            raise RuntimeError("post-quantum key tool did not report the key identity")
        self._pq_initial_validator = PqInitialValidator(
            validator_id=validator_id,
            key_id=bytes.fromhex(key_id_match.group(1)),
            public_key=bytes.fromhex(public_match.group(1)),
            adnl_id=self._validator_key.id,
            algorithm_id=algorithm_id,
        )
        self._local_config.extraconfig = tos_api.Engine_validator_extraConfig(
            state_serializer_enabled=True,
            pq_consensus=tos_api.Engine_validator_pqConsensus(
                validator_id=validator_id,
                consensus_key_file=str(key_file),
            ),
        )

    def without_genesis_ceremony(self):
        """Start this genesis validator without a signing ledger: its history is unknown."""
        self._genesis_ceremony = False

    def run_genesis_ceremony(self) -> None:
        """Create this genesis validator's signing ledger as one that has never signed.

        Runs `tos-pq-consensus-key init-signing-ledger --genesis-ceremony` on the stopped
        node, once, before its first start. A validator without a signing ledger signs
        nothing until a fence block, which a new chain whose validators all wait never
        produces. A ledger already there (a drill made it, or the node has run) is kept.
        """
        held = self._pq_initial_validator
        if held is None or not self._is_initial_validator:
            raise RuntimeError("the genesis ceremony is for a genesis PQ validator")
        if (self._directory / "consensus" / "signing-ledger" / "ledger").exists():
            return
        zerostate = self._get_or_generate_zerostate()
        result = subprocess.run(
            [
                str(self._network.install.pq_consensus_key_exe),
                "init-signing-ledger",
                "--genesis-ceremony",
                str(self._directory),
                held.validator_id.hex(),
                zerostate.masterchain.root_hash.hex(),
                zerostate.masterchain.file_hash.hex(),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(f"genesis ceremony failed: {result.stderr.strip()}")

    @property
    def is_initial_validator(self):
        return self._is_initial_validator

    @property
    def in_bootstrap_next_set(self):
        return self._in_bootstrap_next_set

    @property
    def pq_initial_validator(self):
        return self._pq_initial_validator

    @property
    def validator_key(self):
        return self._validator_key

    @property
    def adnl_identity(self) -> bytes:
        return self._validator_key.id

    @property
    def transport_ports(self) -> tuple[int, int, int]:
        return (self._addr.port, self._liteserver_addr.port, self._engine_console_addr.port)

    @override
    async def run(self, options: StartOptions | None = None):
        zerostate = self._get_or_generate_zerostate()

        if not self._static_populated:
            static_dir = self._directory / "static"
            static_dir.mkdir()
            for state in (zerostate.masterchain, zerostate.shardchain):
                (static_dir / state.file_hash.hex().upper()).symlink_to(state.file)
            self._static_populated = True
            if (
                self._genesis_ceremony
                and self._is_initial_validator
                and self._pq_initial_validator is not None
            ):
                self.run_genesis_ceremony()

        options, install = _get_install_and_options(
            options,
            self._network.install,
            [
                "--initial-sync-delay",
                "5",
                "--session-logs",
                str(self.session_log_path),
                "--quic-flood-control",
                "-1",
            ],
        )

        await self._run(
            install.validator_engine_exe,
            self._local_config,
            zerostate.as_validator_config(),
            options,
        )

    @property
    def _liteserver_config(self):
        return tos_api.Liteclient_config_global(
            liteservers=[
                tos_api.Liteserver_desc(
                    id=self._liteserver_key.public_key,
                    ip=_ip_to_tl(self._liteserver_addr.ip),
                    port=self._liteserver_addr.port,
                ),
            ],
            validator=self._get_or_generate_zerostate().as_validator_config(),
        )

    @property
    def liteserver_config(self):
        return self._liteserver_config

    async def toslib_client(self) -> ToslibClient:
        if self._client:
            return self._client

        self._client = ToslibClient(self._liteserver_config, self._toslib)
        await self._client.init()

        return self._client

    @property
    def engine_console(self) -> EngineConsoleClient:
        if self._engine_console is None:
            self._engine_console = EngineConsoleClient(
                self._toslib,
                self._toslib_event_loop,
                tos_api.EngineConsoleClient_config(
                    address=self._engine_console_addr.address,
                    server_public_key=self._engine_console_server_key.public_key,
                    client_private_key=self._engine_console_client_key.private_key,
                ),
            )
        return self._engine_console

    @functools.cached_property
    def engine_console_cmd(self) -> str:
        server_pub = self._directory / "engine_console_server.pub"
        _ = self._engine_console_server_key.write_pub_key_file(server_pub)
        client_pk = self._directory / "engine_console_client.key"
        _ = self._engine_console_client_key.write_pk_key_file(client_pk)

        return shlex.join(
            [
                str(self._network.install.validator_engine_console_exe),
                "-a",
                self._engine_console_addr.address,
                "-k",
                str(client_pk),
                "-p",
                str(server_pub),
            ]
        )

    def enable_blockchain_explorer(self):
        if self._blockchain_explorer is not None:
            return

        address = self._new_network_address()
        config_file = self._directory / "explorer_config.json"
        _write_model(config_file, self._liteserver_config)

        async def explorer():
            cmd = [
                str(self._network.install.blockchain_explorer_exe),
                "-C",
                str(config_file),
                # FIXME: IP?
                "-H",
                str(address.port),
            ]
            l.info(
                f"Running blockchain explorer using node '{self.name}' on http://{address.address}/last"
            )
            process = await asyncio.create_subprocess_exec(
                *cmd,
                cwd=self._directory,
            )
            try:
                _ = await process.wait()
            except asyncio.CancelledError:
                try:
                    process.terminate()
                except ProcessLookupError:
                    pass
                _ = await asyncio.shield(process.wait())
                raise

        self._blockchain_explorer = asyncio.create_task(explorer())

    @override
    async def stop(self):
        if self._client:
            client = self._client
            self._client = None
            await client.aclose()
        if self._engine_console:
            console = self._engine_console
            self._engine_console = None
            console.close()
        if self._blockchain_explorer:
            _ = self._blockchain_explorer.cancel()
            try:
                await self._blockchain_explorer
            except asyncio.CancelledError:
                pass
            self._blockchain_explorer = None
        await super().stop()
