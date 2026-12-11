"""Execute one process specification received from RemoteCommandBackend."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import signal
import subprocess
import time
from pathlib import Path

from .n6_clock import linux_monotonic_identity
from .n6_host_cpu import linux_cpu_evidence
from .n6_resources import ResourceSampler, stopped_sample


def answer_clock_probe(spec: dict[str, object], received_ns: int) -> None:
    if (
        set(spec) != {"operation", "run_id", "node_name", "nonce", "phase"}
        or spec["phase"] not in ("before", "after")
        or any(
            not isinstance(spec[key], str) or not spec[key]
            for key in ("run_id", "node_name", "nonce")
        )
    ):
        raise ValueError("invalid N6 clock probe request")
    response = {**spec, "clock": linux_monotonic_identity(), "received_ns": received_ns}
    try:
        machine_id = Path("/etc/machine-id").read_bytes().strip().lower()
    except FileNotFoundError:
        machine_id = b""
    if re.fullmatch(rb"[0-9a-f]{32}", machine_id) and machine_id != b"0" * 32:
        response["machine_identity_sha256"] = hashlib.sha256(machine_id).hexdigest()
        response["cpu_evidence"] = linux_cpu_evidence()
    response["sent_ns"] = time.monotonic_ns()
    print(json.dumps(response), flush=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--spec-base64", required=True)
    args = parser.parse_args()
    received_ns = time.monotonic_ns()
    spec = json.loads(base64.urlsafe_b64decode(args.spec_base64).decode())
    if spec.get("operation") == "clock_probe":
        answer_clock_probe(spec, received_ns)
        return
    env = os.environ.copy()
    env.update(spec["env"])
    resource_path = spec["env"].get("TOS_N6_RESOURCE_JSONL")
    if resource_path is None:
        os.chdir(spec["cwd"])
        os.execvpe(spec["executable"], [spec["executable"], *spec["args"]], env)
    process = subprocess.Popen([spec["executable"], *spec["args"]], cwd=spec["cwd"], env=env)

    def terminate(_signal: int, _frame: object) -> None:
        process.terminate()

    signal.signal(signal.SIGTERM, terminate)
    source = spec["env"].get("TOS_N6_VALIDATOR_IPV4")
    peers = spec["env"].get("TOS_N6_VALIDATOR_PEERS")
    with Path(resource_path).open("w") as stream:
        try:
            if process.poll() is None:
                sampler = ResourceSampler(
                    process.pid,
                    spec.get("node_name", ""),
                    spec["env"].get("TOS_N6_RESOURCE_RUN_ID"),
                    route_requirements=(source, peers.split(",")) if source and peers else None,
                )
                while process.poll() is None:
                    stream.write(json.dumps(sampler.sample(), sort_keys=True) + "\n")
                    stream.flush()
                    time.sleep(0.2)
        except OSError as error:
            stream.write(json.dumps(stopped_sample(error), sort_keys=True) + "\n")
    raise SystemExit(process.wait())


if __name__ == "__main__":
    main()
