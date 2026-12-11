"""Execute one process specification received from RemoteCommandBackend."""

from __future__ import annotations

import argparse
import base64
import json
import os
import signal
import subprocess
import time
from pathlib import Path

from .n6_resources import ResourceSampler, stopped_sample


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--spec-base64", required=True)
    args = parser.parse_args()
    spec = json.loads(base64.urlsafe_b64decode(args.spec_base64).decode())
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
    with Path(resource_path).open("w") as stream:
        try:
            if process.poll() is None:
                sampler = ResourceSampler(
                    process.pid,
                    spec.get("node_name", ""),
                    spec["env"].get("TOS_N6_RESOURCE_RUN_ID"),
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
