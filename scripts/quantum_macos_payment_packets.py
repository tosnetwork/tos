#!/usr/bin/env python3
"""Exchange immutable public rehearsal packets through same-run Actions artifacts."""

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
import zipfile
from pathlib import Path, PurePosixPath

MAX_BLOB = 32 * 1024 * 1024
MAX_FILES = 128


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(path):
    with path.open("rb") as data:
        return hashlib.file_digest(data, "sha256").hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def run_binding(repository, run_id, run_attempt, revision):
    require(re.fullmatch(r"[\w.-]+/[\w.-]+", repository), "invalid workflow repository")
    require(run_id > 0 and run_attempt > 0, "invalid workflow run")
    require(re.fullmatch(r"[a-f0-9]{40}", revision), "invalid source revision")
    return {
        "repository": repository,
        "run_id": run_id,
        "run_attempt": run_attempt,
        "revision": revision,
    }


def github_binding():
    return run_binding(
        os.environ["GITHUB_REPOSITORY"],
        int(os.environ["GITHUB_RUN_ID"]),
        int(os.environ["GITHUB_RUN_ATTEMPT"]),
        os.environ["GITHUB_SHA"],
    )


def inventory(directory):
    files = {}
    for path in sorted(directory.rglob("*")):
        require(not path.is_symlink(), f"packet file is not regular: {path.name}")
        if path.is_dir() or path == directory / "packet.json":
            continue
        require(path.is_file() and path.stat().st_size <= MAX_BLOB, "invalid packet file")
        files[path.relative_to(directory).as_posix()] = digest(path)
    require(len(files) <= MAX_FILES, "packet inventory exceeds file limit")
    return files


def make_packet(directory, run, phase, claims):
    value = {"run": run, "phase": phase, "claims": claims, "files": inventory(directory)}
    require(not (directory / "packet.json").exists(), "packet already sealed")
    write_json(directory / "packet.json", value)
    return value


def read_packet(directory, run, phase):
    path = directory / "packet.json"
    require(
        path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_BLOB,
        "packet manifest is not regular",
    )
    value = json.loads(path.read_bytes())
    require(value["run"] == run, "packet belongs to another run")
    require(value["phase"] == phase, "packet belongs to another phase")
    require(value["files"] == inventory(directory), "packet inventory or digest differs")
    return value


def fresh(gen_utime, now, limit):
    require(0 <= now - gen_utime <= limit, "checkpoint exceeds rehearsal freshness budget")


def relayable(gen_utime, expiry, now):
    require(expiry == gen_utime + 120, "signed expiry differs from authenticated checkpoint")
    require(now + 10 <= expiry, "remaining relay deadline is below ten seconds")


def artifact_name(run, phase):
    return f"apple-paid-{run['run_id']}-{run['run_attempt']}-{phase}"


def select_artifact(rows, run, expected):
    matches = [row for row in rows if row["name"] == expected and not row["expired"]]
    require(len(matches) <= 1, f"duplicate rehearsal artifact {expected}")
    if not matches:
        return None
    row = matches[0]
    require(
        row["workflow_run"]["id"] == run["run_id"]
        and row["workflow_run"]["head_sha"] == run["revision"]
        and re.fullmatch(r"sha256:[a-f0-9]{64}", row.get("digest") or ""),
        "artifact lacks matching run, checkout or digest",
    )
    return row


def extract_checked(archive, out):
    with zipfile.ZipFile(archive) as bundle:
        rows = bundle.infolist()
        require(len(rows) <= MAX_FILES + 1, "too many archive entries")
        names = set()
        for row in rows:
            name = PurePosixPath(row.filename)
            mode = stat.S_IFMT(row.external_attr >> 16)
            require(
                row.filename == name.as_posix()
                and not name.is_absolute()
                and all(part not in {".", ".."} for part in name.parts)
                and not row.is_dir()
                and mode in {0, stat.S_IFREG}
                and name not in names
                and row.file_size <= MAX_BLOB,
                "unsafe or duplicate artifact entry",
            )
            names.add(name)
            target = out.joinpath(*name.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with bundle.open(row) as source, target.open("xb") as destination:
                shutil.copyfileobj(source, destination)


def download(run, name, out, timeout):
    prefix = f"repos/{run['repository']}/actions"
    end = time.monotonic() + timeout
    interval = 1 if timeout <= 480 else 10
    while time.monotonic() < end:
        result = subprocess.check_output(
            [
                "gh",
                "api",
                "--paginate",
                "--slurp",
                f"{prefix}/runs/{run['run_id']}/artifacts?per_page=100",
            ],
            timeout=12,
        )
        rows = [row for page in json.loads(result) for row in page["artifacts"]]
        artifact = select_artifact(rows, run, name)
        if artifact is not None:
            with tempfile.TemporaryDirectory(dir=out.parent) as scratch:
                archive = Path(scratch) / "artifact.zip"
                with archive.open("xb") as destination:
                    subprocess.run(
                        ["gh", "api", f"{prefix}/artifacts/{int(artifact['id'])}/zip"],
                        stdout=destination,
                        check=True,
                        timeout=25,
                    )
                require(
                    "sha256:" + digest(archive) == artifact["digest"], "artifact digest differs"
                )
                unpack = Path(scratch) / "files"
                unpack.mkdir()
                extract_checked(archive, unpack)
                require(not out.exists(), "artifact output already exists")
                unpack.rename(out)
            print(f"Verified Actions artifact {artifact['id']}: {artifact['digest']}")
            return
        time.sleep(interval)
    raise TimeoutError(f"rehearsal did not receive {name} in {timeout}s")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase")
    parser.add_argument("out", type=Path)
    parser.add_argument("--timeout", type=int, default=25)
    parser.add_argument("--literal-name", action="store_true")
    args = parser.parse_args()
    run = github_binding()
    name = args.phase if args.literal_name else artifact_name(run, args.phase)
    download(run, name, args.out, args.timeout)
    if not args.literal_name:
        read_packet(args.out, run, args.phase)


if __name__ == "__main__":
    main()
