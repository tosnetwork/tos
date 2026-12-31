#!/usr/bin/env python3
"""Run the validator registry through its life on a local network of four validators.

Every validator is a single-nominator pool with an owner and an operator. The owners write
through the production scripts, the operators through `tosctl registry set-address`, the validators
decide on the relays through `tosctl registry relay`, and every statement about the registry is
read from the nodes themselves. No relay runs here: its entry is a name and an address.
"""

import argparse
import asyncio
import base64
import fcntl
import hashlib
import json
import os
import re
import socket
import subprocess
import time
from collections import Counter
from pathlib import Path
from typing import override

import nacl.signing
from contract import WalletV1, WalletV1Blueprint
from contract.contract import Provider
from contract.wallet_v1 import WalletState
from pq_mixed_election_rehearsal import (
    CONFIG,
    ELECTOR,
    ROOT,
    TOS,
    current_head,
    decode_validator_set,
    eventually,
    proposal,
    read_parameter,
    transfer,
)
from pytosiq_core import (
    Address,
    Cell,
    CurrencyCollection,
    HashMap,
    StateInit,
    Transaction,
    WalletMessage,
    begin_cell,
)
from tosapi import tos_api
from toslib.client import ToslibClient
from toslib.toslibjson import ToslibError
from tostester.install import Install, run_fift
from tostester.network import FullNode, Network, StartOptions
from tostester.pq_election_fixture import build_production_pool_stake_order, make_pool_fixture
from tostester.pq_initial_validator import MLDSA44, make_deterministic_pq_initial_validator
from tostester.private_dir import make_private_dir

STAKE = 11_000 * TOS
# For eight elections: no pool takes a stake back.
POOL_FUNDS = 90_000 * TOS
QUIC_PORT_OFFSET = 1000
NOT_ALLOWED = 110
GLOBAL_ID = -879845
# What tosctl gives an imported wallet.
SUBWALLET = 42
# The seconds for which the wallet accepts a message of tosctl. Those of the driver live shorter.
LIFETIME = 120
# The transport identity of a relay that does not run.
RELAY = hashlib.sha256(b"a relay that does not run").hexdigest()
VECTORS = json.loads((ROOT / "crypto/smartcont/validator-registry-vectors.json").read_text())


def endpoint(ip, port):
    return f"{socket.inet_ntoa((ip % 2**32).to_bytes(4))}:{port}" if port else "none"


def relays_of(answer):
    """The relays that a node reads in the registry: the address of each, and whether it can use it."""
    return {
        bytes(relay.adnl_id).hex(): (endpoint(relay.ip, relay.port), relay.usable)
        for relay in answer.relays
    }


def parameter_46(registry):
    """The version tag and the address."""
    return begin_cell().store_uint(1, 8).store_bytes(registry.hash_part).end_cell()


class Deployment:
    """Any contract, for the faucet to deploy."""

    def __init__(self, state_init: StateInit):
        self.state_init: StateInit = state_init
        self.address: Address = Address((-1, state_init.serialize().hash))

    def materialize(self, _provider: Provider) -> None:
        return None


class WalletV3(WalletV1):
    """The operators' wallet. The command needs one whose messages expire, and the first
    version has none."""

    subwallet: int = SUBWALLET
    # The messages of the driver itself, such as the stakes.
    sent: int = 0

    @override
    async def send(self, message: WalletMessage, seqno: int | None = None):
        self.sent += 1
        return await super().send(message, seqno)

    @override
    def _parse_state(self, state: Cell) -> WalletState:
        data = state.begin_parse()
        seqno = data.load_uint(32)
        assert data.load_uint(32) == self.subwallet
        return WalletState(seqno, nacl.signing.VerifyKey(data.load_bytes(32)))

    @override
    def sign(self, message: WalletMessage, seqno: int) -> Cell:
        body = (
            begin_cell()
            .store_int(GLOBAL_ID, 32)
            .store_uint(self.subwallet, 32)
            .store_uint(int(time.time()) + 60, 32)
            .store_uint(seqno, 32)
            .store_cell(message.serialize())
            .end_cell()
        )
        signature = self.key.sign(body.hash).signature
        return begin_cell().store_bytes(signature).store_cell(body).end_cell()


class WalletV3Blueprint:
    def __init__(self, code: Cell):
        self.private_key: nacl.signing.SigningKey = nacl.signing.SigningKey.generate()
        data = (
            begin_cell()
            .store_uint(0, 32)
            .store_uint(SUBWALLET, 32)
            .store_bytes(self.private_key.verify_key.encode())
        )
        self.state_init: StateInit = StateInit(code=code, data=data.end_cell())
        self.address: Address = Address((-1, self.state_init.serialize().hash))

    def materialize(self, provider: Provider) -> WalletV3:
        return WalletV3(provider, self.address, self.private_key)


class Rehearsal:
    def __init__(self, build, tosctl, order_tool, out):
        self.install = Install(build, ROOT)
        self.tosctl = tosctl
        self.order_tool = order_tool
        self.out = out
        self.nodes: list[FullNode] = []
        self.owners: list[WalletV1] = []
        self.operators: list[WalletV3] = []
        self.wallets: list[WalletV3] = []
        self.pools: list[Address] = []
        self.quic_ports: list[int] = []
        self.registry = Address("-1:" + VECTORS["initial_states"][0]["address"])
        self.queries = 1
        self.staked: set[int] = set()
        self.changes = 0
        # What each command cost the wallet that sent it, in nanotos.
        self.costs: list[tuple[str, int]] = []
        # How many commands said that they paid, by the address of the wallet.
        self.claimed: Counter[str] = Counter()
        self.log = (out / "commands.log").open("w")
        self.private = Path()
        self.config = Path()
        self.env: dict[str, str] = {}
        self._client: ToslibClient | None = None
        self._faucet: WalletV1 | None = None
        # Of the relays. It operates no validator, and it also sends what the validators sign.
        self._relay_operator: WalletV3 | None = None
        self._net: Network | None = None

    @property
    def client(self) -> ToslibClient:
        assert self._client is not None
        return self._client

    @property
    def faucet(self) -> WalletV1:
        assert self._faucet is not None
        return self._faucet

    @property
    def relay_operator(self) -> WalletV3:
        assert self._relay_operator is not None
        return self._relay_operator

    @property
    def net(self) -> Network:
        assert self._net is not None
        return self._net

    @property
    def successor(self) -> WalletV3:
        """The operator that takes over a pool."""
        return self.wallets[-1]

    def query(self):
        self.queries += 1
        return self.queries

    def note(self, text):
        print(text, flush=True)
        self.log.write(text + "\n")
        self.log.flush()

    # The production scripts.

    def fift(self, script, *args):
        directory = self.out / "fift"
        directory.mkdir(exist_ok=True)
        command = [self.install.fift_exe]
        for include in self.install.fift_include_dirs:
            command += ["-I", include]
        path = ROOT / "crypto/smartcont" / script
        subprocess.run(
            [*command, "-s", path, *args], cwd=directory, check=True, capture_output=True
        )
        return directory

    def registration(self, seat, operator, address):
        """The body and the complete internal message of a registration."""
        base = f"register-{self.query()}"
        directory = self.fift(
            "validator-registry-register.fif",
            "0",
            f"-1:{self.pools[seat].hash_part.hex()}",
            f"-1:{operator.address.hash_part.hex()}",
            address,
            str(self.queries),
            base,
        )
        body = Cell.one_from_boc((directory / f"{base}.body.boc").read_bytes())
        return body, directory / f"{base}.msg.boc"

    def owner_order(self, seat, operator, address="none"):
        """What the wallet of the owner sends to the pool. New bytes with every call."""
        _, message = self.registration(seat, operator, address)
        directory = self.fift("single-nominator-pool/send-raw-msg.fif", str(message), "64")
        order = Cell.one_from_boc((directory / "send-raw-msg.boc").read_bytes())
        return transfer(self.owners[seat], self.pools[seat], order, TOS // 2)

    async def owner_registers(self, seat, operator, address="none"):
        await self.owners[seat].send(self.owner_order(seat, operator, address))
        await self.until_registered(seat, operator)

    async def until_registered(self, seat, operator):
        async def written():
            row = (await self.rows(self.nodes[0]))[seat]
            return True if row["operator"] == operator.address.hash_part.hex() else None

        await eventually(f"owner {seat + 1} names an operator", written)

    # The operator's command.

    def configure(self, private, rpc_port):
        self.private = private
        self.config = private / "tosctl-config.json"
        self.env = dict(os.environ)
        # A test key for a vault of throw-away wallets.
        self.env["VAULT_URL"] = f"file://{private}/vault.json?master_key={'0' * 63}1"
        subprocess.run(
            [self.tosctl, "config", "generate", "-o", self.config], check=True, capture_output=True
        )
        self.config.chmod(0o600)
        document = json.loads(self.config.read_text())
        document["chain_rpc"] = {
            # The reads of a command take turns between two nodes.
            "urls": [f"http://127.0.0.1:{rpc_port + node}/jsonRPC" for node in range(2)],
            "api_key": None,
        }
        document["master_wallet"] = None
        document["nodes"] = {}
        for seat, node in enumerate(self.nodes):
            document["nodes"][f"node-{seat + 1}"] = {
                "server_address": node._engine_console_addr.address,
                "server_key": {
                    "type_id": 0,
                    "pub_key": base64.b64encode(
                        node._engine_console_server_key.public_key.key
                    ).decode(),
                },
                "client_key": {
                    "type_id": 0,
                    "pvt_key": base64.b64encode(
                        node._engine_console_client_key.private_key.key
                    ).decode(),
                },
                "timeouts": 10,
            }
        self.write_config(document)

    def write_config(self, document):
        self.config.write_text(json.dumps(document, indent=2) + "\n")
        self.config.chmod(0o600)

    async def command(self, *args, fails=None, answer=""):
        """Runs tosctl; `fails` is a text its error must contain, `answer` what it is told when it
        asks."""
        process = await asyncio.create_subprocess_exec(
            self.tosctl,
            *args,
            "-c",
            self.config,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            env=self.env,
        )
        told = process.communicate(answer.encode())
        output = (await asyncio.wait_for(told, 260))[0].decode(errors="replace")
        self.log.write(f"$ tosctl {' '.join(map(str, args))}\n{output}exit {process.returncode}\n")
        self.log.flush()
        if re.search("^Done:", output, re.MULTILINE):
            wallet = re.search(r"^wallet:\s+(\S+)$", output, re.MULTILINE)
            assert wallet, output
            self.claimed[wallet[1]] += 1
        if fails is None:
            assert process.returncode == 0, output
        else:
            assert process.returncode and fails in output, output
        return output

    async def import_operator(self, name, wallet):
        key = self.private / f"{name}.key"
        key.touch(0o600)
        key.write_text(base64.b64encode(wallet.key.encode()).decode())
        await self.command(
            *("wallet", "import", "--name", name, "--private-key-file", key),
            *("--version", "V3R2", "--workchain=-1"),
        )
        listed = json.loads(await self.command("wallet", "ls", "--offline", "--format", "json"))
        address = next(item["address"] for item in listed if item["name"] == name)
        assert Address(address) == wallet.address

    def bind(self, seat, wallet):
        document = json.loads(self.config.read_text())
        document["pools"][f"pool-{seat + 1}"] = {
            "kind": "snp",
            "address": f"-1:{self.pools[seat].hash_part.hex()}",
            "owner": f"-1:{self.owners[seat].address.hash_part.hex()}",
        }
        document["bindings"][f"node-{seat + 1}"] = {
            "wallet": wallet,
            "pool": f"pool-{seat + 1}",
            "enable": False,
            "status": "idle",
        }
        self.write_config(document)

    async def set_address(self, seat, address, *args, fails=None):
        what = ("--clear",) if address is None else ("--address", address)
        node = f"node-{seat + 1}"
        return await self.command(
            "registry", "set-address", "--node", node, *what, "--yes", *args, fails=fails
        )

    def address(self, seat):
        return f"127.0.0.1:{self.quic_ports[seat]}"

    async def paid(self, wallet, what, command):
        """Runs a command of `wallet` and measures what it pays if it says that it is done. That
        it sends no more than this, and nothing if it does not say so, is for `settle`."""
        before = await self.client.raw_get_account_state(wallet.address)
        assert before.last_transaction_id is not None
        since = before.last_transaction_id.lt
        output = await command

        async def steps():
            return [step for step in await self.transactions(wallet.address) if step.lt > since]

        if "Done" not in output:
            self.note(f"cost: {what}: says nothing of a payment")
            return output

        async def returned():
            found = await steps()
            back = [
                step
                for step in found
                if step.in_msg.is_internal and step.in_msg.info.src == self.registry
            ]
            return (found, back) if back else None

        found, back = await eventually(f"{what}: the rest comes back", returned)
        sent = [step for step in found if step.in_msg.is_external]
        assert len(sent) == len(back) == 1, found
        out = sent[0].out_msgs[0].info
        cost = out.value.tomis + out.fwd_fee + sum(step.total_fees.tomis for step in sent + back)
        cost -= back[0].in_msg.info.value.tomis
        after = await self.client.raw_get_account_state(wallet.address)
        assert after.last_transaction_id is not None
        if len(found) == 2 and after.last_transaction_id.lt == found[0].lt:
            assert before.balance - after.balance == cost, (before.balance, after.balance, cost)
        self.costs.append((what, cost))
        self.note(f"cost: {what}: one message, {cost / TOS:.9f} TOS")
        return output

    async def settle(self):
        """After the last command: every wallet has sent what its commands said and what the driver
        sent, and nothing else.

        A message that is not on the chain can still arrive until it expires, and a node can lag.
        So the state that decides is from after the end of every message."""
        expired = int(time.time()) + LIFETIME
        for wallet in [*self.wallets, self.relay_operator]:

            async def late_state(address=wallet.address):
                state = await self.client.raw_get_account_state(address)
                return state if state.sync_utime > expired else None

            address = f"-1:{wallet.address.hash_part.hex()}"
            state = await eventually(
                f"a state of {address} after every message", late_state, LIFETIME + 180
            )
            steps = await self.history(wallet.address, state.last_transaction_id)
            sent = sum(step.in_msg.is_external for step in steps)
            claimed = self.claimed[address]
            assert sent == claimed + wallet.sent, (address, sent, claimed, wallet.sent)
            balance = 0
            for step in steps:
                if step.in_msg.is_internal:
                    balance += step.in_msg.info.value.tomis
                balance -= step.total_fees.tomis
                for message in step.out_msgs:
                    balance -= message.info.value.tomis + message.info.fwd_fee
            assert state.balance == balance, (address, state.balance, balance)
            self.note(
                f"settled: {address} sent {sent} messages, {claimed} by commands that said so and "
                f"{wallet.sent} by the driver; its balance has no other change"
            )

    # The list of relays, on which the validators decide.

    async def propose(self, relay, address):
        """A file that gives the relay this address, or removes it if there is none."""
        self.changes += 1
        path = self.private / f"relay-change-{self.changes}.boc"
        operator = f"-1:{self.relay_operator.address.hash_part.hex()}"
        entry = ("--remove",) if address is None else ("--address", address, "--operator", operator)
        await self.command("registry", "relay", "propose", "--adnl", relay, *entry, "--out", path)
        return path

    async def sign(self, change, seat):
        """The signature of a validator, made by its node after somebody has said yes."""
        path = change.with_name(f"{change.stem}-{seat + 1}.sig")
        output = await self.command(
            *("registry", "relay", "sign", change, "--node", f"node-{seat + 1}", "--out", path),
            answer="y\n",
        )
        assert "Sign this change as a validator?" in output, output
        return path

    async def submit(self, change, signatures, fails=None):
        return await self.command(
            *("registry", "relay", "submit", change, *signatures),
            *("--wallet", "relay-operator", "--yes"),
            fails=fails,
        )

    async def set_relay_address(self, relay, address, wallet="relay-operator", fails=None):
        """By its operator alone, unless another wallet is named."""
        return await self.command(
            *("registry", "set-address", "--wallet", wallet, "--relay", relay),
            *("--address", address, "--yes"),
            fails=fails,
        )

    # What the nodes say.

    async def status(self, node):
        request = tos_api.Engine_validator_getAddressStatusRequest()
        return request.parse_result(await node.engine_console.request(request))

    async def rows(self, node):
        """The row of every pool, by seat, in the state that `node` serves."""
        client = await node.toslib_client()
        data = Cell.one_from_boc((await client.raw_get_account_state(self.registry)).data)
        table = data.begin_parse()
        assert (table.load_uint(8), table.load_uint(32)) == (2, 0)
        count, rows = table.load_uint(16), table.load_dict(256) or {}
        assert count == len(rows) and set(rows) <= {int.from_bytes(p.hash_part) for p in self.pools}
        result = []
        for pool in self.pools:
            row = rows.get(int.from_bytes(pool.hash_part))
            if row is None:
                result.append({"operator": None, "address": "none"})
                continue
            address = endpoint(row.load_uint(32), row.load_uint(16))
            result.append({"operator": row.load_bytes(32).hex(), "address": address})
        return result

    async def everywhere(self, label, check, timeout=90):
        """Waits until every node's answer passes `check`."""

        async def all_pass():
            answers = [await self.status(node) for node in self.nodes]
            return answers if all(map(check, answers)) else None

        return await eventually(label, all_pass, timeout)

    async def same_everywhere(self, label):
        """The four snapshots of one block are the same."""
        shared = ("status", "contract", "balance", "mc_seqno", "dial_only", "not_registered")

        async def same_block():
            answers = [await self.status(node) for node in self.nodes]
            return answers if len({answer.mc_seqno for answer in answers}) == 1 else None

        answers = await eventually(f"{label}: one block", same_block)
        texts = {
            str([relays_of(answer), *(getattr(answer, name) for name in shared)])
            for answer in answers
        }
        assert len(texts) == 1, texts
        assert not any(answer.dial_only for answer in answers), answers
        self.note(f"{label}: four nodes agree at block {answers[0].mc_seqno}")

    async def all_registered(self, label):
        def good(answer):
            return (
                answer.status == "ok"
                and answer.reason == ""
                and not answer.dial_only
                and not answer.not_registered
            )

        await self.everywhere(label, good)
        for node in self.nodes:
            rows = await self.rows(node)
            assert [row["address"] for row in rows] == [self.address(s) for s in range(4)], rows
        await self.same_everywhere(label)

    # The chain.

    async def fund(self, blueprint, amount):
        await self.faucet.deploy(blueprint, CurrencyCollection(tomis=amount))
        address = blueprint.address

        async def active():
            account = await self.client.raw_get_account_state(address)
            return True if account.code else None

        await eventually(f"{address} is active", active)

    async def deploy(self, state_init, amount):
        deployment = Deployment(state_init)
        await self.fund(deployment, amount)
        return deployment.address

    async def transactions(self, address):
        account = await self.client.raw_get_account_state(address)
        assert account.last_transaction_id is not None
        history = await self.client.raw_get_transactions(address, account.last_transaction_id)
        return [
            Transaction.deserialize(Cell.one_from_boc(item.data).begin_parse())
            for item in history.transactions
        ]

    async def history(self, address, last):
        """Every transaction of an account up to `last`, the newest first."""
        steps = []
        while last.lt:
            page = await self.client.raw_get_transactions(address, last)
            assert page.transactions and page.previous_transaction_id is not None
            assert page.transactions[0].transaction_id == last
            for item in page.transactions:
                steps.append(Transaction.deserialize(Cell.one_from_boc(item.data).begin_parse()))
            last = page.previous_transaction_id
        return steps

    async def vote(self, index, value, label):
        current = await read_parameter(self.client, index)
        digest, body = proposal(index, value, current, critical=False)
        await self.faucet.send(transfer(self.faucet, CONFIG, body, 10 * TOS))

        async def pending():
            state = await self.client.raw_get_account_state(CONFIG)
            data = Cell.one_from_boc(state.data).begin_parse()
            data.load_ref()
            status = (data.load_dict(256) or {}).get(int.from_bytes(digest))
            if status is None:
                return None
            assert status.load_uint(8) == 0xCE
            status.load_uint(32)
            status.load_ref()
            status.load_uint(1)
            voters = status.load_dict(16) or {}
            return len(voters), status.load_int(64)

        await eventually(f"{label}: proposal", pending)
        voting = await read_parameter(self.client, 11)
        assert voting is not None
        setup = voting.begin_parse().load_ref().begin_parse()
        assert setup.load_uint(8) == 0x36
        rounds = [setup.load_uint(8) for _ in range(4)]
        self.note(f"{label}: rounds at least {rounds[0]}, at most {rounds[1]}, wins {rounds[2]}")

        async def adopted():
            cell = await read_parameter(self.client, index)
            return True if cell is not None and cell.hash == value.hash else None

        # One after the other, to see that each one counts.
        for count, (node, owner) in enumerate(zip(self.nodes, self.owners, strict=True), 1):
            request = tos_api.Engine_validator_createProposalVoteRequest(
                ("0x" + digest.hex()).encode()
            )
            signed = request.parse_result(await node.engine_console.request(request))
            await owner.send(transfer(owner, CONFIG, Cell.one_from_boc(signed.to_send), TOS))

            async def counted(count=count):
                if await adopted():
                    return "adopted"
                status = await pending()
                return f"{status[1]} missing" if status and status[0] == count else None

            weight = await eventually(f"{label}: vote {count}", counted)
            self.note(f"{label}: vote {count} counted, weight {weight}")
        assert await adopted(), f"{label} is not adopted"

    async def open_election(self):
        account = await self.client.raw_get_account_state(ELECTOR)
        data = Cell.one_from_boc(account.data).begin_parse()
        return data.load_ref().begin_parse().load_uint(32) if data.load_bit() else None

    async def stake(self, seat, election):
        node, operator, pool = self.nodes[seat], self.operators[seat], self.pools[seat]
        request = tos_api.Engine_validator_createPqStakeAuthorizationRequest(
            election_date=election,
            max_factor=0x10000,
            adnl_addr=node.pq_initial_validator.adnl_id,
            src_addr=pool.hash_part,
        )
        signed = request.parse_result(await node.engine_console.request(request))
        order = await asyncio.to_thread(
            build_production_pool_stake_order,
            self.order_tool,
            query_id=self.query(),
            stake_amount=STAKE,
            stake_at=election,
            max_factor=request.max_factor,
            adnl_addr=request.adnl_addr,
            algorithm_id=signed.algorithm_id,
            public_key=signed.public_key,
            signature=signed.signature,
        )
        await operator.send(transfer(operator, pool, order, 2 * TOS))

    async def participants(self):
        """The accounts whose stake the open election holds."""
        account = await self.client.raw_get_account_state(ELECTOR)
        data = Cell.one_from_boc(account.data).begin_parse()
        if not data.load_bit():
            return set()
        election = data.load_ref().begin_parse()
        for _ in range(2):
            election.load_uint(32)
        for _ in range(2):
            election.load_coins()
        members = election.load_dict(256) or {}
        return {int(key).to_bytes(32) for key in members}

    async def stake_all(self, election):
        for seat in range(4):
            await self.stake(seat, election)

        async def accepted():
            held = await self.participants()
            return True if held == {pool.hash_part for pool in self.pools} else None

        await eventually(f"stakes of election {election}", accepted, 100)
        self.staked.add(election)

    async def rotate(self, label):
        """One election without any message to the registry."""

        async def fresh():
            election = await self.open_election()
            return election if election and election not in self.staked else None

        election = await eventually(f"{label}: election opens", fresh, 400)
        await self.stake_all(election)

        async def active():
            cell = await read_parameter(self.client, 34)
            return True if decode_validator_set(cell)["utime_since"] == election else None

        await eventually(f"{label}: set {election} is active", active, 400)
        self.note(f"{label}: the set of election {election} is active")

    async def ready_to_pay(self):
        """The command waits for the stake while an election is open."""
        election = await self.open_election()
        if election and election not in self.staked:
            await self.stake_all(election)

    # The checks.

    async def check_registration(self):
        await self.everywhere("no registry", lambda answer: answer.status == "unset")
        await self.set_address(0, self.address(0), fails="configuration parameter 46 is absent")
        code = self.code("validator-registry")
        assert code.hash.hex() == VECTORS["code_hash"]
        empty = begin_cell().store_uint(2, 8).store_uint(0, 32).store_uint(0, 16).store_uint(0, 2)
        assert await self.deploy(StateInit(code=code, data=empty.end_cell()), 20 * TOS) == (
            self.registry
        )
        value = parameter_46(self.registry)
        await self.vote(46, value, "parameter 46")
        await self.everywhere("an empty registry", lambda answer: answer.reason == "no_row")
        await self.ready_to_pay()
        await self.check_no_row()
        await self.set_address(0, self.address(0), fails="must name")
        for seat in range(4):
            await self.owner_registers(seat, self.operators[seat])
        await self.everywhere("operators named", lambda answer: answer.reason == "no_address")
        for seat in range(4):
            await self.ready_to_pay()
            operator = self.operators[seat]
            once = self.set_address(seat, self.address(seat))
            output = await self.paid(operator, f"address of seat {seat + 1}", once)
            assert "Done" in output and "advertises" not in output, output
            again = self.set_address(seat, self.address(seat))
            output = await self.paid(operator, f"the same again for seat {seat + 1}", again)
            assert "Nothing to do" in output, output
        await self.all_registered("check 1, registered")
        output = await self.set_address(0, self.address(0))
        assert "Nothing to do" in output, output
        await self.show_registry()

    async def check_no_row(self):
        """Without a row there is nothing to clear, and only an elected account opens one."""
        clear = self.set_address(0, None)
        output = await self.paid(self.operators[0], "--clear for a pool without a row", clear)
        assert "Nothing to do" in output, output
        # A wallet that stakes itself has no pool. This one is in no validator set.
        document = json.loads(self.config.read_text())
        binding = document["bindings"]["node-1"]
        binding["wallet"] = "successor"
        del binding["pool"]
        self.write_config(document)
        clear = self.set_address(0, None)
        output = await self.paid(self.successor, "--clear for a wallet without a row", clear)
        assert "Nothing to do" in output, output
        first = self.set_address(0, self.address(0), fails="has no row yet")
        await self.paid(self.successor, "a first row for an account that is not elected", first)
        self.bind(0, "operator-1")

    async def show_registry(self):
        console = await asyncio.create_subprocess_shell(
            f"{self.nodes[0].engine_console_cmd} -c show-registry",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        output = (await console.communicate())[0].decode(errors="replace")
        self.log.write(output)
        assert console.returncode == 0
        return output

    async def begin_relays(self):
        """A change that only two of the four validators have signed: exactly half."""
        change = await self.propose(RELAY, "127.0.0.1:9")
        signatures = [await self.sign(change, seat) for seat in range(2)]
        await self.submit(change, signatures, fails="not enough signatures")
        return change, signatures

    async def check_relays(self, change, signatures):
        """The first signatures are from before two elections, and count in the present set."""

        async def listed(label, wanted):
            await self.everywhere(label, lambda answer: relays_of(answer) == wanted)
            await self.same_everywhere(label)

        await listed("check 7, no relay", {})
        await self.submit(change, signatures, fails="not enough signatures")
        signatures.append(await self.sign(change, 2))
        sender = self.relay_operator
        output = await self.paid(sender, "a relay is added", self.submit(change, signatures))
        assert "Done" in output
        again = self.submit(change, signatures)
        assert "Nothing to do" in await self.paid(sender, "the same relay again", again)
        await listed("check 7, a relay is added", {RELAY: ("127.0.0.1:9", True)})
        assert f"relay={RELAY}" in (await self.show_registry()).lower()

        await self.set_relay_address(
            RELAY, "127.0.0.1:10", wallet="operator-1", fails="may not write this row"
        )
        for wanted in ("Done", "Nothing to do"):
            move = self.set_relay_address(RELAY, "127.0.0.1:10")
            assert wanted in await self.paid(sender, f"address of the relay: {wanted}", move)
        await listed("check 7, its operator moves it", {RELAY: ("127.0.0.1:10", True)})

        removal = await self.propose(RELAY, None)
        half = [await self.sign(removal, seat) for seat in (2, 3)]
        await self.submit(removal, half, fails="not enough signatures")
        enough = [*half, await self.sign(removal, 0)]
        output = await self.paid(sender, "the relay is removed", self.submit(removal, enough))
        assert "Done" in output
        await listed("check 7, it is removed", {})
        await self.submit(change, signatures, fails="has already been carried out")
        self.note("check 7: the signatures of the first file do not bring it back")

    async def check_rotations(self):
        before = (await self.transactions(self.registry))[0].lt
        for turn in (1, 2):
            await self.rotate(f"check 2, rotation {turn}")
            await self.all_registered(f"check 2, after rotation {turn}")
        assert (await self.transactions(self.registry))[0].lt == before

    async def restart(self, seat, options, change=None, pause=0):
        node = self.nodes[seat]
        await node.stop()
        if change is not None:
            path = node._directory / "config.json"
            document = json.loads(path.read_text())
            change(document)
            path.write_text(json.dumps(document))
        head = (await current_head(self.client)).seqno
        await asyncio.sleep(pause)
        await asyncio.wait_for(self.net.wait_mc_block(head + 20), 120)
        await node.run(options)

    async def check_move(self, options):
        seat = 3
        old = self.address(seat)
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = 20_000 + probe.getsockname()[1] % 5_000

        def change(document):
            assert document["addrs"][0]["port"] + QUIC_PORT_OFFSET == self.quic_ports[seat]
            document["addrs"][0]["port"] = port

        await self.restart(seat, options, change)

        async def mismatch():
            try:
                answer = await self.status(self.nodes[seat])
            except Exception:
                # The console of a node that starts is not there yet.
                return None
            return answer if answer.reason == "mismatch" else None

        answer = await eventually("the node sees that its row is old", mismatch, 120)
        assert endpoint(answer.registered_ip, answer.registered_port) == old
        self.quic_ports[seat] = port + QUIC_PORT_OFFSET
        assert endpoint(answer.configured_ip, answer.configured_port) == self.address(seat)
        self.note(f"check 3: mismatch between {old} and {self.address(seat)}")
        await self.ready_to_pay()
        # Another process holds the lock of this account, as a run does that is not finished.
        pool = self.pools[seat].hash_part.hex()
        name = f"{self.config.name}.registry-{pool}.network{GLOBAL_ID}.lock"
        with (self.config.parent / name).open("r+b") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            await self.set_address(seat, self.address(seat), fails="another run of this command")
        # Two runs at once: one pays. The key file admits one process too, so either can stop the
        # other run.
        before = (await self.transactions(self.operators[seat].address))[0].lt
        runs = await asyncio.gather(
            *(self.set_address(seat, self.address(seat)) for _ in range(2)),
            return_exceptions=True,
        )
        done = [run for run in runs if isinstance(run, str) and "Done" in run]
        refused = [run for run in runs if isinstance(run, AssertionError)]
        assert len(done) == len(refused) == 1, runs
        assert any(why in str(refused[0]) for why in ("another run", "Vault is already open")), runs
        paid = [
            step
            for step in await self.transactions(self.operators[seat].address)
            if step.lt > before and step.in_msg.is_external
        ]
        assert len(paid) == 1, paid
        self.note("check 3: of two runs at once one paid")
        await self.all_registered("check 3, moved")

    async def check_other_operator(self):
        seat = 1
        pool, old = self.pools[seat], self.operators[seat]
        # The election comes first: the command refuses while the own pool has not staked.
        election = await eventually("an open election", self.new_election, 400)
        await self.set_address(seat, "127.0.0.1:9", fails="has not staked yet")

        await self.owner_registers(seat, self.successor, self.address(seat))
        assert (await self.rows(self.nodes[2]))[seat]["address"] == self.address(seat)
        await self.set_address(seat, "127.0.0.1:9", fails="may not write this row")
        body, _ = self.registration(seat, old, "127.0.0.1:9")
        await old.send(transfer(old, self.registry, body, TOS // 2))

        async def refused():
            for item in await self.transactions(self.registry):
                if item.in_msg.info.src == old.address and item.in_msg.body.hash == body.hash:
                    return item.description.compute_ph.exit_code
            return None

        assert await eventually("the old operator is refused", refused) == NOT_ALLOWED
        assert (await self.rows(self.nodes[2]))[seat] == {
            "operator": self.successor.address.hash_part.hex(),
            "address": self.address(seat),
        }
        # Until the pool changes, the old operator still stakes for it.
        await self.stake_all(election)
        self.note("check 4: the old operator cannot write the row and still stakes")

        directory = self.fift(
            "single-nominator-pool/change-validator.fif",
            self.successor.address.to_str(),
        )
        order = Cell.one_from_boc((directory / "change-validator.boc").read_bytes())
        owner = self.owners[seat]
        await owner.send(transfer(owner, pool, order, TOS))

        async def changed():
            state = await self.client.raw_get_account_state(pool)
            data = Cell.one_from_boc(state.data).begin_parse()
            data.load_address()
            return True if data.load_address() == self.successor.address else None

        await eventually("the pool has the new operator", changed)
        self.operators[seat] = self.successor
        self.bind(seat, "successor")
        for wanted in ("Done", "Nothing to do"):
            clear = self.set_address(seat, None)
            assert wanted in await self.paid(self.successor, f"--clear: {wanted}", clear)
        await self.everywhere(
            "the row is cleared", lambda answer: pool.hash_part in map(bytes, answer.not_registered)
        )
        assert (await self.status(self.nodes[seat])).reason == "no_address"
        write = self.set_address(seat, self.address(seat))
        assert "Done" in await self.paid(self.successor, "address by the new operator", write)
        await self.all_registered("check 4, the new operator writes the row")
        await self.rotate("check 4, the new operator stakes")
        await self.all_registered("check 4, after its election")

    async def new_election(self):
        election = await self.open_election()
        return election if election and election not in self.staked else None

    async def check_restart(self, options):
        # The node that moved: the others may still dial its old address, so with another one
        # stopped the remaining validators would be too few to make blocks.
        seat = 3
        before = await self.rows(self.nodes[0])
        # A validator counts as in sync until its state is 300 seconds old.
        await self.restart(seat, options, pause=310)
        seen = []

        async def caught_up():
            try:
                answer = await self.status(self.nodes[seat])
            except Exception:
                return None
            if not any(answer.validator_id):
                # The console answers before the engine has said who the node is.
                return None
            if answer.mc_seqno and (not seen or seen[-1] != answer.dial_only):
                seen.append(answer.dial_only)
                self.note(
                    f"check 6: dial_only {answer.dial_only} at block {answer.mc_seqno}, "
                    f"reason {answer.reason or 'none'}"
                )
                assert answer.status == "ok" and not answer.not_registered
                assert answer.reason == ("catching_up" if answer.dial_only else "")
            return True if answer.mc_seqno and not answer.dial_only else None

        await eventually("the node catches up", caught_up, 180)
        assert seen == [True, False], seen

        async def own_rows():
            try:
                return await self.rows(self.nodes[seat])
            except ToslibError:
                # Its lite server follows a moment after the validator.
                return None

        assert await eventually("the node serves its state", own_rows) == before
        await self.all_registered("check 6, restarted")

    async def check_wrong_contract(self):
        message = VECTORS["register"]
        ip, port = message["address"].split(":")
        row = (
            begin_cell()
            .store_bytes(socket.inet_aton(ip))
            .store_uint(int(port), 16)
            .store_bytes(bytes.fromhex(message["operator"]))
        )
        rows = HashMap(256)
        rows.set_int_key(int(message["validator_id"], 16), row.end_cell())
        prefilled = (
            begin_cell()
            .store_uint(2, 8)
            .store_uint(0, 32)
            .store_uint(1, 16)
            .store_dict(rows.serialize())
            .store_bit(0)
            .end_cell()
        )
        assert prefilled.hash.hex() == VECTORS["prefilled_state"]["data_hash"]
        address = await self.deploy(
            StateInit(code=self.code("validator-registry"), data=prefilled), 20 * TOS
        )
        assert address.hash_part.hex() == VECTORS["prefilled_state"]["address"]
        value = parameter_46(address)
        await self.vote(46, value, "a prefilled registry")
        await self.everywhere(
            "a contract with rows from the start",
            lambda answer: answer.status == "wrong_contract" == answer.reason,
        )
        await self.set_address(0, "127.0.0.1:9", fails="is not a validator registry")
        self.note("check 5: wrong_contract on four nodes, and the command refuses")

    def code(self, name):
        directory = self.out / f"{name}-code"
        if not directory.exists():
            directory.mkdir()
            run_fift(
                self.install,
                f'"PQ.fif" include\n"auto/{name}-code.fif" include\n2 boc+>B "code.boc" B>file\n',
                directory,
            )
        return Cell.one_from_boc((directory / "code.boc").read_bytes())

    async def run(self, base_port, rpc_port):
        wallet_code = self.code("wallet3")
        owners = [WalletV1Blueprint(-1) for _ in range(4)]
        operators = [WalletV3Blueprint(wallet_code) for _ in range(5)]
        pool_code = Cell.one_from_boc(
            bytes.fromhex(
                (ROOT / "crypto/smartcont/single-nominator-pool/single-nominator-code.hex")
                .read_text()
                .strip()
            )
        )
        pools = [
            make_pool_fixture(pool_code, owner.address, operator.address)
            for owner, operator in zip(owners, operators, strict=False)
        ]
        self.pools = [pool.address for pool in pools]
        options = StartOptions(threads=1, verbosity=3, args=["--registry-allow-private"])
        async with Network(self.install, self.out / "network", base_port=base_port) as net:
            self._net = net
            config = net.config
            config.global_id = GLOBAL_ID
            config.global_version = 16
            config.shard_validators = 4
            config.auth_network_tag = hashlib.sha256(b"isolated validator registry").digest()
            config.enable_config_voting = True
            config.validator_economics_profile = True
            config.validator_election_stage_a_profile = True
            config.validator_election_stage_a_start_before = 220
            config.bootstrap_validator_set_valid_for = 300
            config.validator_election_experiment_faucet_balance_nanotos = 400_000 * TOS
            dht = net.create_dht_node()
            for seat, pool in enumerate(self.pools):
                node = net.create_full_node()
                make_deterministic_pq_initial_validator(
                    node, seat, validator_id=pool.hash_part, algorithm_id=MLDSA44
                )
                node.announce_to(dht)
                self.nodes.append(node)
                self.quic_ports.append(node.transport_ports[0] + QUIC_PORT_OFFSET)
            await dht.run(StartOptions(threads=1, verbosity=3))
            with_rpc = [
                StartOptions(
                    threads=1,
                    verbosity=3,
                    args=[*options.args, "--json-rpc-address", f"127.0.0.1:{rpc_port + node}"],
                )
                for node in range(2)
            ]
            for node, start in zip(self.nodes, [*with_rpc, options, options], strict=True):
                await node.run(start)
            await asyncio.wait_for(net.wait_mc_block(4), 120)
            self._client = await self.nodes[0].toslib_client()
            self._faucet = net.zerostate.main_wallet(self.client)
            relay_operator = WalletV3Blueprint(wallet_code)
            await self.fund(relay_operator, 100 * TOS)
            self._relay_operator = relay_operator.materialize(self.client)
            for blueprint in owners:
                await self.fund(blueprint, 100 * TOS)
                self.owners.append(blueprint.materialize(self.client))
            for blueprint in operators:
                await self.fund(blueprint, 100 * TOS)
                self.wallets.append(blueprint.materialize(self.client))
            self.operators = self.wallets[:4]
            for pool in pools:
                await self.deploy(pool.state_init, POOL_FUNDS)

            self.configure(make_private_dir("registry-rehearsal"), rpc_port)
            for seat, wallet in enumerate(self.operators):
                await self.import_operator(f"operator-{seat + 1}", wallet)
                self.bind(seat, f"operator-{seat + 1}")
            await self.import_operator("successor", self.successor)
            await self.import_operator("relay-operator", self.relay_operator)

            await self.check_registration()
            first = await self.begin_relays()
            await self.check_rotations()
            await self.check_relays(*first)
            await self.check_move(options)
            await self.check_other_operator()
            await self.check_restart(options)
            # Last, because the parameter must never go back to an earlier registry.
            await self.check_wrong_contract()
            await self.settle()
            total = sum(cost for _, cost in self.costs)
            self.note(f"cost: {len(self.costs)} payments measured, {total / TOS:.9f} TOS")
            self.note(f"cost: {self.claimed.total()} payments in all")
            self.note("REGISTRY_REHEARSAL_OK")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--tosctl", type=Path, required=True)
    parser.add_argument("--stake-order-tool", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--base-port", type=int, default=29940)
    parser.add_argument("--rpc-port", type=int, default=29990)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True)
    asyncio.run(
        Rehearsal(
            args.build.resolve(), args.tosctl.resolve(), args.stake_order_tool.resolve(), out
        ).run(args.base_port, args.rpc_port)
    )


if __name__ == "__main__":
    main()
