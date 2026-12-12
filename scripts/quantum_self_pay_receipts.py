"""Replay public wallet payment material with the archived proof verifier."""

import base64
import hashlib
import json
import re
import subprocess

from pytosiq_core import Address, Cell, MessageAny, Transaction
from pytosiq_core.tlb.config import ConfigParam8, ConfigParam21

TOS = 10**9
V3_CODE = "f51ba3f47d6bf7a6ca8087b281c31b2363361def54ec3c7bb8c01675fe9dc0a3"
BLOCK_FIELDS = ("workchain", "shard", "seqno", "root_hash", "file_hash")
MATERIAL_FILE = re.compile(r"(?:masterchain-info|config|account|chain-\d{4}|descent-\d{4})\.tl")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def file_sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def payment_recipient(number):
    return Address("0:" + f"{0xD6 + number:02x}" * 32)


def check_committed_payment(transaction, receipt_hash, message_hash, recipient):
    require(transaction.hash == receipt_hash, "account proof did not authenticate transaction")
    message = transaction.begin_parse().load_ref().begin_parse().load_maybe_ref()
    require(message is not None and message.hash == message_hash, "different input was committed")
    parsed = Transaction.deserialize(transaction.begin_parse())
    description = parsed.description
    require(not description.aborted, "payment transaction was aborted")
    compute = description.compute_ph
    require(
        compute is not None and compute.type_ == "vm" and compute.success,
        "payment VM execution failed",
    )
    action = description.action
    require(
        action is not None and action.valid and action.success and len(parsed.out_msgs) == 1,
        "payment action phase failed",
    )
    outgoing = parsed.out_msgs[0].info
    require(
        outgoing.dest == recipient and outgoing.value.tomis == TOS,
        "different payment was committed",
    )
    return parsed


def same_block(left, right):
    return all(left[field] == right[field] for field in BLOCK_FIELDS)


def read_json(path):
    return json.loads(path.read_bytes())


def replay_proof(verifier, evidence, label, address, *, config=False):
    request = evidence / f"{label}-request.json"
    material = evidence / f"{label}-material"
    query = read_json(request)
    expected = {"mode": "historical", "target": query["target"], "account": address}
    if config:
        expected["config_params"] = [8, 21]
    require(query == expected, f"{label} used an unexpected proof request")
    require(
        not material.is_symlink()
        and all(
            path.is_file() and not path.is_symlink() and MATERIAL_FILE.fullmatch(path.name)
            for path in material.iterdir()
        ),
        f"{label} has unexpected proof material",
    )
    require(
        (material / "account.tl").is_file() and (not config or (material / "config.tl").is_file()),
        f"{label} lacks raw account or configuration material",
    )
    original = read_json(evidence / f"{label}-result.json")
    run = subprocess.run(
        [
            verifier,
            "verify",
            "--anchor",
            evidence / "anchor.json",
            "--request",
            request,
            "--material",
            material,
        ],
        capture_output=True,
        text=True,
        timeout=45,
        check=False,
    )
    require(run.returncode == 0, f"{label} proof replay refused")
    proven = json.loads(run.stdout)
    require(
        proven == original
        and proven["status"] == "verified"
        and proven["interface"] == "tos-proof-verify/1"
        and proven["request_sha256"] == file_sha256(request)
        and same_block(proven["target"], query["target"])
        and proven["account"]["address"] == address,
        f"{label} proof replay differs from the recorded checkpoint or account",
    )
    return proven


def validate_gas(proof, credit, paid_minimum):
    rows = proof.get("config_params", [])
    require([row["index"] for row in rows] == [8, 21], "missing proven CP8 or CP21")
    cells = []
    for row in rows:
        cell = Cell.one_from_boc(base64.b64decode(row["boc"], validate=True))
        require(cell.hash.hex() == row["cell_hash"], "proven configuration cell hash differs")
        cells.append(cell)
    version = ConfigParam8.deserialize(cells[0].begin_parse()).version
    gas = ConfigParam21.deserialize(cells[1].begin_parse()).other
    require(
        version == 17 and gas.gas_credit == credit and gas.gas_limit >= paid_minimum,
        "authenticated CP8 or CP21 does not match the wallet scenario",
    )
    return {"version": version, "gas_credit": gas.gas_credit, "gas_limit": gas.gas_limit}


def validate_preflight(verifier, evidence, label, wallet, credit, paid_minimum):
    live = read_json(evidence / f"{label}-live-state.json")
    preflight = replay_proof(verifier, evidence, label, wallet, config=True)
    require(
        live["interface"] == "tos-proof-verify-state/1"
        and live["anchor"] == preflight["anchor"]
        and same_block(live["head"], preflight["target"]),
        f"{label} is not the CLI's authenticated checkpoint",
    )
    return preflight, validate_gas(preflight, credit, paid_minimum)


def payment_message(path, wallet, number, role, global_id, namespace):
    root = Cell.one_from_boc(path.read_bytes())
    message = MessageAny.deserialize(root.begin_parse())
    require(message.info.dest == wallet, "signed message targets another wallet")
    require((message.init is not None) == (number == 1), "unexpected signed StateInit")
    if message.init is not None:
        require(
            message.init.serialize().hash == wallet.hash_part
            and message.init.code.hash.hex() == V3_CODE,
            "signed first payment did not deploy the V3 wallet",
        )
    request = message.body.begin_parse().load_ref().begin_parse()
    require(
        request.load_uint(32) == 0x51535033
        and request.load_int(32) == global_id
        and request.load_bytes(32).hex() == namespace
        and request.load_address() == wallet,
        "signed payment request does not bind the wallet domain",
    )
    request.load_bytes(32)
    require(request.load_uint(8) == role, "signed payment used another signing role")
    return root


def transaction_from_archive(path):
    row = read_json(path)
    require(
        set(row) == {"hash", "boc"}
        and re.fullmatch(r"[0-9a-f]{64}", row["hash"])
        and isinstance(row["boc"], str)
        and bool(row["boc"]),
        "missing raw finalized payment transaction",
    )
    tx = Cell.one_from_boc(bytes.fromhex(row["boc"]))
    require(tx.hash.hex() == row["hash"], "archived transaction hash differs")
    return tx


def audit_payments(verifier, evidence, credit, payments, *, rescue):
    identity = read_json(evidence / "identity.json")
    wallet = Address(identity["address"])
    wallet_address = wallet.to_str(is_user_friendly=False)
    require(identity["schema"] == "tos-quantum-self-pay-identity-v3", "wrong wallet identity")
    pin = read_json(evidence / "network-pin.json")
    anchor = read_json(evidence / "anchor.json")
    require(
        pin["global_id"] == identity["global_id"] == -5274165
        and pin["workchain_id"] == wallet.wc == 0
        and identity["namespace"] == "65" * 32
        and pin["zero_state_root_hash"] == "sha256:" + anchor["root_hash"]
        and pin["zero_state_file_hash"] == "sha256:" + anchor["file_hash"],
        "wallet identity or chain pin differs",
    )
    if rescue:
        validate_preflight(verifier, evidence, "primary-refusal", wallet_address, credit, 24_000)
    rows = []
    for number in range(1, payments + 1):
        label = f"payment-{number}"
        role = 2 if rescue or number == 3 else 1
        paid_minimum = 24_000 if role == 2 else 29_000
        tx = transaction_from_archive(evidence / f"{label}-transaction.json")
        preflight, signing_gas = validate_preflight(
            verifier,
            evidence,
            f"{label}-preflight",
            wallet_address,
            credit,
            paid_minimum,
        )
        finalized = replay_proof(verifier, evidence, f"{label}-wallet", wallet_address, config=True)
        finalized_gas = validate_gas(finalized, credit, paid_minimum)
        recipient = payment_recipient(number)
        received = replay_proof(
            verifier,
            evidence,
            f"{label}-recipient",
            recipient.to_str(is_user_friendly=False),
        )
        require(
            same_block(finalized["target"], received["target"])
            and received["account"]["balance"] == str(TOS)
            and preflight["target"]["seqno"] <= finalized["target"]["seqno"],
            f"{label} recipient or checkpoint does not match",
        )
        account = finalized["account"]
        require(
            account["active"]
            and account["code_hash"] == V3_CODE
            and account["last_trans_hash"] != preflight["account"]["last_trans_hash"],
            f"{label} wallet state does not prove a new V3 transaction",
        )
        message = payment_message(
            evidence / f"{label}.boc",
            wallet,
            number,
            role,
            identity["global_id"],
            identity["namespace"],
        )
        ack = read_json(evidence / f"{label}-receipt.json")
        require(
            ack["status"] == "accepted"
            and ack["cell_hash"] == "tvm-cell-sha256:" + message.hash.hex()
            and ack["network_domain"] == pin,
            f"{label} submission receipt differs from the signed BOC",
        )
        parsed = check_committed_payment(
            tx, bytes.fromhex(account["last_trans_hash"]), message.hash, recipient
        )
        require(parsed.lt == account["last_trans_lt"], f"{label} transaction cursor differs")
        rows.append(
            {
                "role": "rescue" if role == 2 else "primary",
                "transaction": tx.hash.hex(),
                "preflight": preflight["target"],
                "preflight_gas": signing_gas,
                "finalized": finalized["target"],
                "finalized_gas": finalized_gas,
            }
        )
    require(len({row["transaction"] for row in rows}) == payments, "repeated finalized payment")
    return rows


def proof_index(evidence):
    files = [
        path
        for pattern in ("*.json", "*.boc", "*-verifier.log")
        for path in evidence.glob(pattern)
        if path.name != "package-receipt.json"
    ]
    for material in evidence.glob("*-material"):
        require(not material.is_symlink() and material.is_dir(), "invalid proof index directory")
        for path in material.iterdir():
            require(MATERIAL_FILE.fullmatch(path.name), "unexpected file in public proof material")
            files.append(path)
    index = {}
    for path in sorted(files):
        require(path.is_file() and not path.is_symlink(), "invalid public proof file")
        index[path.relative_to(evidence).as_posix()] = file_sha256(path)
    return index
