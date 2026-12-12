#!/usr/bin/env python3
"""Verify rolling binary replacement on one isolated v16 ML-DSA-44 chain."""

import argparse
import asyncio
import hashlib
import json
import subprocess
from pathlib import Path

from pq_mixed_election_rehearsal import (
    block_identity,
    committee_members,
    current_head,
    decode_governed_parameter,
    eventually,
    proven_config,
    quorum_threshold,
)
from pytosiq_core.tl.generator import TlGenerator, TlSchemas
from toslib.toslibjson import ToslibError
from tostester.install import Install
from tostester.network import Network, StartOptions, _retryable_startup_lite_error
from tostester.pq_initial_validator import (
    CONSENSUS_SUITE_LENGTHS,
    MLDSA44,
    make_deterministic_pq_initial_validator,
)

from scripts.x02_config34_proof import decode_validator_set

BASELINE = "dbbe385b5d8db79ad3556521f1ff17571505c22b"
CANDIDATE = "4a565ebe99e947a863ee3c850e91e714d2b3f567"
GLOBAL_ID = -839317
SEATS = 4
ROOT = Path(__file__).resolve().parents[2]


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def verifier(install):
    return install.build_dir / "lite-client/proof-verify/tos-proof-verify"


def build_identity(install, revision):
    engine = install.validator_engine_exe
    version = subprocess.check_output([engine, "-V"], text=True, timeout=10)
    require(f"Commit: {revision}," in version, f"wrong binary revision: {version.strip()}")
    return {
        "revision": revision,
        "validator_sha256": digest(engine),
        "verifier_sha256": digest(verifier(install)),
    }


def target_identity(block):
    workchain, shard, seqno, root_hash, file_hash = block_identity(block)
    return {
        "workchain": workchain,
        "shard": f"{shard & ((1 << 64) - 1):016x}",
        "seqno": seqno,
        "root_hash": root_hash,
        "file_hash": file_hash,
    }


def tl_target_matches(block, target):
    return (
        block["workchain"] == target["workchain"]
        and f"{block['shard'] & ((1 << 64) - 1):016x}" == target["shard"]
        and block["seqno"] == target["seqno"]
        and block["root_hash"] == target["root_hash"]
        and block["file_hash"] == target["file_hash"]
    )


def proof_signers(material, target, committee, cohorts, *, require_mixed):
    # Run only on material accepted by both native verifiers. The TL reader
    # attributes those validated signatures to the processes for this phase.
    schemas = TlSchemas(TlGenerator.with_default_schemas().generate().list, auto_deserialize=False)
    matches = []
    for fragment in sorted(material.glob("chain-*.tl")):
        raw = fragment.read_bytes()
        proof, consumed = schemas.deserialize(raw)
        require(
            isinstance(proof, dict)
            and proof.get("@type") == "liteServer.partialBlockProof"
            and consumed == len(raw),
            f"unexpected native chain material {fragment.name}",
        )
        matches.extend(
            (fragment, link["signatures"])
            for link in proof["steps"]
            if link["@type"] == "liteServer.blockLinkForward"
            and tl_target_matches(link["to"], target)
        )
    require(len(matches) == 1, "expected one signed proof link for the exact target")
    fragment, signature_set = matches[0]
    require(
        signature_set["@type"] == "liteServer.signatureSet.simplexPq",
        "expected a Simplex post-quantum certificate",
    )
    weights = {row["controller_id_hex"]: row["weight"] for row in committee["validators"]}
    signers = {}
    for signature in signature_set["signatures"]:
        signer = signature["validator_id"]
        require(signer in weights and signer not in signers, "unknown or repeated signer")
        require(
            signature["algorithm_id"] == MLDSA44
            and len(signature["signature"]) == CONSENSUS_SUITE_LENGTHS[MLDSA44][1],
            "unexpected consensus suite or signature size",
        )
        signers[signer] = {
            "cohort": cohorts[signer],
            "suite": MLDSA44,
            "weight": weights[signer],
            "signature_sha256": hashlib.sha256(signature["signature"]).hexdigest(),
        }
    signed_weight = sum(row["weight"] for row in signers.values())
    threshold = quorum_threshold(sum(weights.values()))
    require(signed_weight >= threshold, "certificate below quorum")
    if require_mixed:
        require(
            {row["cohort"] for row in signers.values()} == {"baseline", "candidate"},
            "balanced committee did not produce a certificate with both binary versions",
        )
    return {
        "fragment": fragment.name,
        "sha256": digest(fragment),
        "signed_weight": signed_weight,
        "quorum_threshold": threshold,
        "signers": signers,
    }


async def verify(install, receipt, label, target, params, material_args, *, absent=None):
    request = receipt / f"{label}-request.json"
    write_json(request, {"mode": "historical", "target": target, "config_params": params})
    process = await asyncio.create_subprocess_exec(
        verifier(install),
        "verify",
        "--anchor",
        receipt.parent.parent / "anchor.json",
        "--request",
        request,
        *material_args,
        "--timeout-seconds",
        "40",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await process.communicate()
    (receipt / f"{label}.json").write_bytes(stdout)
    (receipt / f"{label}.stderr").write_bytes(stderr)
    result = json.loads(stdout)
    if absent is not None:
        require(
            process.returncode == 1
            and result["status"] == "refused"
            and result["reason"] == f"ConfigParam {absent} is absent from the proven configuration",
            f"{label} did not prove ConfigParam {absent} absent: {result}",
        )
    else:
        require(process.returncode == 0 and result["status"] == "verified", f"{label}: {result}")
        require(
            all(result["target"][key] == value for key, value in target.items()),
            "wrong proof block",
        )
    return result


async def collect_proof(install, installs, receipt, target, lite, members, cohorts):
    receipt.mkdir()
    material = receipt / "material"
    # The verifier retains the exact proof before verification. Include the
    # absence paths for both parameters in that one lite-server response.
    await verify(
        install,
        receipt,
        "capture",
        target,
        [8, 34, 49, 50],
        ["--liteserver", lite, "--save-material", material],
        absent=49,
    )
    material_args = ["--material", material]
    config_hashes = []
    for cohort, verifier_install in installs.items():
        result = await verify(verifier_install, receipt, cohort, target, [8, 34], material_args)
        require(
            decode_governed_parameter(8, proven_config(result, 8)) == 16,
            "v16 did not remain active",
        )
        committee = decode_validator_set(proven_config(result, 34))
        require(
            committee_members(committee) == members, "CP34 no longer contains the genesis seats"
        )
        config_hashes.append({row["index"]: row["cell_hash"] for row in result["config_params"]})
        for index in (49, 50):
            await verify(
                verifier_install,
                receipt,
                f"{cohort}-absent-{index}",
                target,
                [8, 34, index],
                material_args,
                absent=index,
            )
    require(config_hashes[0] == config_hashes[1], "native verifiers disagree on CP8 or CP34")
    signatures = proof_signers(
        material,
        target,
        committee,
        cohorts,
        require_mixed=list(cohorts.values()).count("baseline") == 2,
    )
    return {"config_hashes": config_hashes[0], "certificate": signatures}


async def head_at(client, height):
    async def usable():
        try:
            head = await current_head(client)
            return head if head.seqno >= height else None
        except ToslibError as error:
            if not _retryable_startup_lite_error(error):
                raise
            return None

    return await eventually(f"lite server at masterchain height {height}", usable, 120)


def node_process(node, install):
    pid = node.process_id
    require(pid is not None, f"{node.name} has no validator process")
    require(
        Path(f"/proc/{pid}/exe").samefile(install.validator_engine_exe),
        f"{node.name} is running a different binary",
    )
    database = node.directory.stat()
    return {"pid": pid, "db_device": database.st_dev, "db_inode": database.st_ino}


async def witness(nodes, installs, versions, members, out, stage):
    clients = [await node.toslib_client() for node in nodes]
    heads = await asyncio.gather(*(head_at(client, 4) for client in clients))
    # Pick a genuinely later target after all restarted processes answer.
    block = await head_at(clients[0], max(head.seqno for head in heads) + 4)
    target = target_identity(block)
    await asyncio.gather(*(head_at(client, block.seqno) for client in clients))
    cohorts = {
        node.pq_initial_validator.validator_id.hex(): version
        for node, version in zip(nodes, versions, strict=True)
    }
    stage_dir = out / f"stage-{stage}"
    stage_dir.mkdir()
    processes = {}
    providers = {}
    for seat, (node, client, version) in enumerate(zip(nodes, clients, versions, strict=True)):
        observed = await client.lookup_block(block.workchain, block.shard, seqno=block.seqno)
        require(target_identity(observed) == target, f"{node.name} serves a different block")
        processes[seat] = {"cohort": version, **node_process(node, installs[version])}
        if version not in providers:
            lite = stage_dir / f"{version}-lite.json"
            lite.write_text(node.liteserver_config.to_json())
            providers[version] = await collect_proof(
                installs[version], installs, stage_dir / version, target, lite, members, cohorts
            )
    require(
        all(
            row["config_hashes"] == next(iter(providers.values()))["config_hashes"]
            for row in providers.values()
        ),
        "old and new lite servers serve different configuration",
    )
    result = {"target": target, "providers": providers, "processes": processes}
    write_json(stage_dir / "witness.json", result)
    print(f"stage {stage} verified on all four v16 validators at height {block.seqno}", flush=True)
    return result


async def run(installs, out, base_port):
    legacy = installs["baseline"]
    async with Network(legacy, out.parent / "network", base_port=base_port) as net:
        net.config.global_id = GLOBAL_ID
        net.config.global_version = 16
        net.config.shard_validators = SEATS
        net.config.auth_network_tag = hashlib.sha256(
            b"isolated v16 rolling binary compatibility"
        ).digest()
        dht = net.create_dht_node()
        nodes = [net.create_full_node() for _ in range(SEATS)]
        members = {}
        for seat, node in enumerate(nodes):
            make_deterministic_pq_initial_validator(node, seat, algorithm_id=MLDSA44)
            node.announce_to(dht)
            key = node.pq_initial_validator
            require(key is not None, "missing genesis key")
            members[key.validator_id.hex()] = (MLDSA44, key.key_id.hex(), key.adnl_id.hex())

        await dht.run(StartOptions(threads=1, verbosity=2))
        for node in nodes:
            await node.run(StartOptions(threads=1, verbosity=2))
        (out / "anchor.json").write_bytes(
            subprocess.check_output(
                [verifier(legacy), "anchor", "--zerostate", net.zerostate.masterchain.file],
                timeout=15,
            )
        )
        versions = ["baseline"] * SEATS
        current = await witness(nodes, installs, versions, members, out, 0)
        for seat, node in enumerate(nodes):
            previous = current
            await node.stop()
            survivor = nodes[(seat + 1) % SEATS]
            during_restart = await head_at(
                await survivor.toslib_client(), previous["target"]["seqno"] + 4
            )
            await node.run(StartOptions(install=installs["candidate"], threads=1, verbosity=2))
            versions[seat] = "candidate"
            current = await witness(nodes, installs, versions, members, out, seat + 1)
            old_process, new_process = previous["processes"][seat], current["processes"][seat]
            require(
                new_process["pid"] != old_process["pid"]
                and all(new_process[key] == old_process[key] for key in ("db_device", "db_inode")),
                "replacement did not restart on the original database directory",
            )
            require(
                all(
                    current["processes"][other]["pid"] == previous["processes"][other]["pid"]
                    for other in range(SEATS)
                    if other != seat
                ),
                "more than one validator was restarted",
            )
            client = await node.toslib_client()
            retained = await client.lookup_block(-1, -(1 << 63), seqno=previous["target"]["seqno"])
            require(
                target_identity(retained) == previous["target"],
                "the upgraded validator did not serve the earlier full block identity",
            )
            write_json(
                out / f"stage-{seat + 1}" / "restart.json",
                {
                    "seat": seat,
                    "before": old_process,
                    "after": new_process,
                    "production_during_stop": target_identity(during_restart),
                    "earlier_block_from_reopened_database": target_identity(retained),
                },
            )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--baseline", nargs=2, type=Path, required=True, metavar=("BUILD", "SOURCE")
    )
    parser.add_argument("--candidate-build", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--base-port", type=int, default=31800)
    args = parser.parse_args()
    installs = {
        "baseline": Install(*args.baseline),
        "candidate": Install(args.candidate_build, ROOT),
    }
    baseline_source = subprocess.check_output(
        ["git", "-C", installs["baseline"].source_dir, "rev-parse", "HEAD"], text=True, timeout=10
    ).strip()
    require(baseline_source == BASELINE, "wrong original genesis source revision")
    subprocess.run(
        [
            "git",
            "-C",
            installs["baseline"].source_dir,
            "diff",
            "--quiet",
            "HEAD",
            "--",
            "crypto/fift/lib",
            "crypto/smartcont",
        ],
        check=True,
        timeout=10,
    )
    identities = {
        variant: build_identity(install, revision)
        for (variant, install), revision in zip(
            installs.items(), [BASELINE, CANDIDATE], strict=True
        )
    }
    args.out.mkdir(parents=True)
    reports = args.out / "receipts"
    reports.mkdir()
    write_json(reports / "builds.json", identities)
    asyncio.run(run(installs, reports, args.base_port))
    write_json(reports / "result.json", {"status": "pass", "global_version": 16, "stages": 5})


if __name__ == "__main__":
    main()
