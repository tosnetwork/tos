#!/usr/bin/env python3
"""Check what getVersion answers on the real standalone JSON-RPC service.

The role and the build values in the answer are set by each entry point, so a
test of the server alone cannot see an entry point that sets the wrong ones.
This starts the standalone service on a loopback port, with a liteserver
configuration that names a closed loopback port, and requires that:

  * getVersion answers although no node can be reached;
  * the role is "gateway";
  * the commit and its date are the ones the engine binary of the same build
    prints for --version, or null where that binary prints nothing of the
    right shape;
  * the answer is the fixed object, byte for byte, on the JSON-RPC route.
"""

from __future__ import annotations

import argparse
import json
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

COMMIT = re.compile(r"[0-9a-f]{40}")
COMMIT_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4}")
VERSION_LINE = re.compile(r"\[ Commit: (.*), Date: (.*)\]")
STARTUP_SECONDS = 60
# A syntactically valid configuration; nothing listens on the port it names.
LITESERVERS = {
    "@type": "config.global",
    "liteservers": [
        {
            "@type": "liteserver.desc",
            "ip": 2130706433,
            "port": 1,
            "id": {"@type": "pub.ed25519", "key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
        }
    ],
}


class CheckError(Exception):
    pass


def free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def recorded_build(engine: Path) -> tuple[str | None, str | None]:
    """The commit and date the build recorded, as getVersion must report them."""
    completed = subprocess.run(
        [str(engine), "--version"], capture_output=True, text=True, timeout=60, check=False
    )
    match = VERSION_LINE.search(completed.stdout)
    if completed.returncode != 0 or match is None:
        raise CheckError(f"{engine.name} --version printed no build information")
    commit, date = match.group(1), match.group(2)
    return (
        commit if COMMIT.fullmatch(commit) else None,
        date if COMMIT_DATE.fullmatch(date) else None,
    )


def fetch(url: str, body: bytes | None = None) -> str:
    request = urllib.request.Request(url, data=body)
    if body is not None:
        request.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.read().decode()


def wait_until_listening(base: str, service: subprocess.Popen) -> None:
    deadline = time.monotonic() + STARTUP_SECONDS
    while time.monotonic() < deadline:
        if service.poll() is not None:
            raise CheckError(f"the service exited with status {service.returncode} at startup")
        try:
            if fetch(base + "/healthcheck") == "OK":
                return
        except (urllib.error.URLError, OSError):
            time.sleep(0.1)
    raise CheckError(f"the service did not listen within {STARTUP_SECONDS} s")


def check(service_binary: Path, engine: Path, workdir: Path) -> str:
    commit, date = recorded_build(engine)
    config = workdir / "liteservers.json"
    config.write_text(json.dumps(LITESERVERS))
    port = free_loopback_port()
    base = f"http://127.0.0.1:{port}"
    with (workdir / "service.log").open("w") as log:
        service = subprocess.Popen(
            [str(service_binary), "-C", str(config), "--listen", f"127.0.0.1:{port}", "--readonly"],
            cwd=workdir,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        try:
            wait_until_listening(base, service)
            expected = {
                "client": "tos",
                "commit": commit,
                "commit_date": date,
                "rpc_api": None,
                "role": "gateway",
            }
            wire = json.dumps(expected, separators=(",", ":"))
            answer = fetch(base + "/jsonRPC", b'{"jsonrpc":"2.0","id":1,"method":"getVersion"}')
            if answer != '{"jsonrpc":"2.0","id":1,"result":' + wire + "}":
                raise CheckError(f"POST /jsonRPC answered {answer!r}, expected result {wire}")
            answer = fetch(base + "/getVersion")
            if answer != '{"jsonrpc":"2.0","id":null,"result":' + wire + "}":
                raise CheckError(f"GET /getVersion answered {answer!r}, expected result {wire}")
            return wire
        finally:
            service.terminate()
            try:
                service.wait(timeout=30)
            except subprocess.TimeoutExpired:
                service.kill()
                service.wait(timeout=30)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True, help="the standalone service")
    parser.add_argument("--engine", type=Path, required=True, help="the engine of the same build")
    args = parser.parse_args()
    for path in (args.binary, args.engine):
        if not path.resolve().is_file():
            print(f"RPC_GATEWAY_VERSION_FAILURE: missing binary {path}", file=sys.stderr)
            return 1
    try:
        with tempfile.TemporaryDirectory(prefix="rpc-gateway-version-") as tmp:
            wire = check(args.binary.resolve(), args.engine.resolve(), Path(tmp))
    except (CheckError, OSError, subprocess.SubprocessError, urllib.error.URLError) as error:
        print(f"RPC_GATEWAY_VERSION_FAILURE: {error}", file=sys.stderr)
        return 1
    print(f"rpc gateway version: {wire}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
