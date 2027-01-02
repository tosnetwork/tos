#!/usr/bin/env python3
"""Package and exercise the wallet tools of an offline signing machine that runs Windows.

Run it in the x64 Native Tools prompt the tools were built in: dumpbin and the C/C++
runtime come from there. A new Windows has no Visual C++ runtime, and an offline one
cannot fetch it, so the DLLs of the runtime are put beside the programs.
"""

import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS = {
    "tosctl.exe": "tosctl-target/release/tosctl.exe",
    "tos-proof-verify.exe": "lite-client/proof-verify/tos-proof-verify.exe",
}
RUNTIME = re.compile(r"^(vcruntime140(_1)?|msvcp140(_[0-9a-z]+)?)\.dll$")
SYSTEM = re.compile(
    r"^(api-ms-win-.*|ucrtbase|kernel32|ntdll|user32|advapi32|ole32|oleaut32|shell32|ws2_32|"
    r"mswsock|iphlpapi|bcrypt|bcryptprimitives|crypt32|secur32|ncrypt|userenv|dbghelp|psapi|"
    r"powrprof|ktmw32|combase|normaliz)\.dll$"
)
LICENSES = {
    "mldsa-native.txt": "third-party/mldsa-native/LICENSE",
    "slhdsa-c.txt": "third-party/slhdsa-c/LICENSE",
    "lms-reference.txt": "third-party/lms-reference/license.txt",
    "openssl.txt": "third-party/openssl/LICENSE.txt",
}


def require(ok, message):
    if not ok:
        raise SystemExit(f"windows-wallet-tools-package: {message}")


def output(*args, status=0):
    result = subprocess.run(args, capture_output=True, text=True, timeout=120, check=False)
    require(result.returncode == status, f"{args[0]}: exit {result.returncode}\n{result.stderr}")
    return result.stdout


def needed(program):
    """The DLLs a file loads at its start; none at all would mean unread output."""
    text = output("dumpbin", "/nologo", "/dependents", str(program))
    names = sorted({name.lower() for name in re.findall(r"(?mi)^\s+(\S+\.dll)\s*$", text)})
    require(names, f"dumpbin lists no DLL for {program.name}")
    return names


def add_runtime(out):
    """Copy what the programs need of the runtime, and what that needs in turn."""
    source = Path(os.environ["VCToolsRedistDir"]) / "x64"
    found = {path.name.lower(): path for path in source.glob("Microsoft.VC*.CRT/*.dll")}
    record, pending, unknown = {}, sorted(TOOLS), []
    while pending:
        name = pending.pop()
        record[name] = needed(out / name)
        for library in record[name]:
            if SYSTEM.match(library) or library in record or library in pending:
                continue
            if not RUNTIME.match(library) or library not in found:
                unknown.append(f"{name} loads {library}")
                continue
            shutil.copyfile(found[library], out / library)
            pending.append(library)
    require(not unknown, f"not known to be in a new Windows: {', '.join(unknown)}")
    return record


def exercise(out):
    """The packaged files themselves: a true proof, a false one, three new wallets and three
    whose keys are known."""
    spec = importlib.util.spec_from_file_location(
        "quantum_wallet_tools", ROOT / "scripts/quantum-wallet-tools-package.py"
    )
    shared = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(shared)
    fixture = ROOT / shared.PROOF_FIXTURE
    # tosctl hands over the directory in this form.
    resolved = "\\\\?\\" + str(fixture / "historical")
    for request, status, answer in (
        ("historical-request.json", 0, "verified"),
        ("wrong-target-request.json", 1, "refused"),
    ):
        text = output(
            str(out / "tos-proof-verify.exe"),
            "verify",
            "--anchor",
            str(fixture / "anchor.json"),
            "--request",
            str(fixture / request),
            "--material",
            str((fixture / "historical") if status else resolved),
            status=status,
        )
        require(json.loads(text).get("status") == answer, f"{request} was not {answer}")
    with tempfile.TemporaryDirectory(prefix="tos-wallet-") as scratch:
        shared.smoke_wallet(out / "tosctl.exe", Path(scratch))
        shared.golden_wallets(out / "tosctl.exe", Path(scratch))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    require(not args.out.exists(), f"{args.out} already exists")
    changed = output("git", "-C", str(ROOT), "status", "--porcelain", "--untracked-files=no")
    require(not changed, f"the checkout has local changes:\n{changed}")
    commit = output("git", "-C", str(ROOT), "rev-parse", "HEAD").strip()
    args.out.mkdir()
    out = args.out.resolve()
    for name, built in TOOLS.items():
        shutil.copyfile(args.build / built, out / name)
    record = add_runtime(out)
    version = output(str(out / "tosctl.exe"), "--version")
    require(f"COMMIT_ID: {commit}" in version.splitlines(), "tosctl.exe is of another commit")
    exercise(out)
    (out / "licenses").mkdir()
    for name, source in LICENSES.items():
        shutil.copyfile(ROOT / source, out / "licenses" / name)
    for name in ("LICENSE", "THIRD_PARTY_NOTICES.md"):
        shutil.copyfile(ROOT / name, out / name)
    lines = [
        f"tos_revision {commit}",
        "platform windows-x86_64",
        "profile quantum-wallet-tools",
        "cargo_features pq-wallet",
        "cargo_profile release",
        "proof_interface tos-proof-verify/1",
    ]
    lines += [f"needed {name} {' '.join(names)}" for name, names in sorted(record.items())]
    (out / "BUILD-INFO").write_text("\n".join(lines) + "\n", newline="\n")
    files = sorted(path for path in out.rglob("*") if path.is_file())
    sums = [
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(out).as_posix()}"
        for path in files
    ]
    (out / "SHA256SUMS").write_text("\n".join(sums) + "\n", newline="\n")
    print("\n".join(lines + sums))


if __name__ == "__main__":
    main()
