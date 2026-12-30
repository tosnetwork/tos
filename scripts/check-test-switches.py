#!/usr/bin/env python3
"""Keep the switches that only tests may have out of every production build.

Some tests need a node that misbehaves on purpose. The code for it is behind a CMake option each,
and the build has to be given that option by hand.

Without arguments this checks the source: every option is off by default and warns when it is on,
its code is compiled only with it, no recipe turns it on, and the recipes of the node binaries
check what they have built.

    check-test-switches.py --build <build directory> <binary>...

checks a build: the cache of CMake, which keeps an option that was on once, and the binaries.
"""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CMAKE = "validator/CMakeLists.txt"


@dataclass(frozen=True)
class Switch:
    option: str
    # The environment variable that the code behind the option reads.
    variable: str
    # Files that are compiled only with the option.
    files: tuple[str, ...] = ()


SWITCHES = (
    Switch("TOS_ARCHIVE_IMPORT_FAULT_INJECTION", "TOS_TEST_ARCHIVE_SHARD_FAIL_PERCENT"),
    Switch("TOS_PUBLIC_DOWNLOAD_FAULT_INJECTION", "TOS_TEST_NO_PUBLIC_DOWNLOADS"),
    Switch("TOS_INTERNAL_SOURCE_FAULT_INJECTION", "TOS_TEST_INTERNAL_SOURCES"),
    Switch(
        "TOS_SHORT_WAITS",
        "TOS_TEST_ISOLATION_WAITS",
        ("validator/test-waits.cpp", "validator/test-waits.h"),
    ),
    Switch(
        "TOS_ARCHIVE_LOAD_CLIENT",
        "TOS_TEST_ARCHIVE_LOAD",
        ("validator/test-archive-load.cpp", "validator/test-archive-load.h"),
    ),
    Switch(
        "TOS_INTERNAL_ANSWER_FAULT_INJECTION",
        "TOS_TEST_INTERNAL_ANSWERS",
        (
            "validator/test-internal-answers.cpp",
            "validator/test-internal-answers.h",
            "validator/test-downloads.cpp",
            "validator/test-downloads.h",
        ),
    ),
)
# Whatever may build something that is released, or tell somebody how to.
RECIPES = (".github", "assembly", "docker", "Dockerfile*", "CMakePresets.json", "flake.nix")
# These build a validator engine that others run.
CHECKED_RECIPES = ("assembly/native/build-node-binaries.sh", "Dockerfile")
CHECK = re.compile(r"python3 \S*scripts/check-test-switches\.py --build \S+ \S")
SOURCE_DIRS = ("validator", "validator-engine", "overlay", "adnl", "quic", "rldp2", "dht")
OPTION = re.compile(r'^\s*option\((\w+)\s+"([^"]*)"\s*(\w*)\)', re.MULTILINE)


def unguarded(text: str, option: str, variable: str) -> bool:
    """Whether the variable is named outside `#ifdef <option>`."""
    inside: list[bool] = []
    for line in text.splitlines():
        directive = re.match(r"\s*#\s*(ifdef|ifndef|if|elif|else|endif)\b\s*(\w*)", line)
        if directive:
            kind, name = directive.groups()
            if kind in ("ifdef", "ifndef", "if"):
                inside.append(kind == "ifdef" and name == option)
            elif kind == "endif":
                if inside:
                    inside.pop()
            elif inside:
                inside[-1] = False
        elif variable in line and not any(inside):
            return True
    return False


def block_of(cmake: str, option: str) -> str:
    found = re.search(rf"^if \({option}\)\n(.*?)^endif\(\)", cmake, re.MULTILINE | re.DOTALL)
    return found[1] if found else ""


def source_problems(root: Path) -> list[str]:
    problems: list[str] = []
    cmake = (root / CMAKE).read_text()
    options = {name: (text, default) for name, text, default in OPTION.findall(cmake)}
    known = {switch.option for switch in SWITCHES}
    for name, (text, _) in options.items():
        if "test builds only" in text and name not in known:
            problems.append(f"{CMAKE}: {name} is for tests only and is not listed here")
    for switch in SWITCHES:
        if options.get(switch.option, ("", ""))[1] != "OFF":
            problems.append(f"{CMAKE}: {switch.option} is not off by default")
        block = block_of(cmake, switch.option)
        if "message(WARNING" not in block:
            problems.append(f"{CMAKE}: {switch.option} does not warn when it is on")
        for file in switch.files:
            name = Path(file).name
            if not (root / file).is_file():
                problems.append(f"{file} is missing")
            if name in cmake.replace(block, ""):
                problems.append(f"{CMAKE}: {name} is compiled without {switch.option}")
            if name.endswith(".cpp") and name not in block:
                problems.append(f"{CMAKE}: {switch.option} does not compile {name}")
    for directory in SOURCE_DIRS:
        for path in sorted((root / directory).rglob("*")):
            if path.suffix not in (".cpp", ".h", ".hpp") or not path.is_file():
                continue
            name, text = str(path.relative_to(root)), path.read_text(errors="replace")
            for switch in SWITCHES:
                if name in switch.files:
                    continue
                needles = (switch.variable, *(Path(f).name for f in switch.files if f[-2:] == ".h"))
                for needle in needles:
                    if needle in text and unguarded(text, switch.option, needle):
                        problems.append(f"{name}: {needle} is not behind {switch.option}")
    for pattern in RECIPES:
        for top in sorted(root.glob(pattern)):
            for path in sorted(top.rglob("*")) if top.is_dir() else [top]:
                if not path.is_file():
                    continue
                text = path.read_text(errors="replace")
                problems += [
                    f"{path.relative_to(root)} names {switch.option}"
                    for switch in SWITCHES
                    if switch.option in text
                ]
    for recipe in CHECKED_RECIPES:
        if not CHECK.search((root / recipe).read_text()):
            problems.append(f"{recipe} does not check the engine it has built")
    return problems


def build_problems(build: Path, binaries: list[Path]) -> list[str]:
    problems: list[str] = []
    cache = (build / "CMakeCache.txt").read_text()
    for switch in SWITCHES:
        value = re.search(rf"^{switch.option}:\w+=(.*)$", cache, re.MULTILINE)
        if value is None or value[1] != "OFF":
            problems.append(f"{switch.option} is {value[1] if value else 'not known'}, not OFF")
    for binary in binaries:
        data = binary.read_bytes()
        problems += [
            f"{binary} contains the test switch {switch.variable}"
            for switch in SWITCHES
            if switch.variable.encode() in data
        ]
    return problems


# Each mutation of the source has to be found.
MUTATIONS = (
    (
        "on by default",
        CMAKE,
        'at a given rate (test builds only)" OFF)',
        'at a given rate (test builds only)" ON)',
    ),
    (
        "silent",
        CMAKE,
        '  message(WARNING "TOS_INTERNAL_SOURCE_FAULT_INJECTION',
        '  message(STATUS "',
    ),
    (
        "a switch nobody listed",
        CMAKE,
        "add_library(validator-disk ",
        'option(TOS_NEW_FAULT "Break it (test builds only)" OFF)\nadd_library(validator-disk ',
    ),
    (
        "always compiled",
        CMAKE,
        "add_library(full-node STATIC ",
        "add_library(full-node STATIC test-archive-load.cpp ",
    ),
    (
        "code without the option",
        "validator/full-node-fast-sync-overlays.cpp",
        "#ifdef TOS_INTERNAL_SOURCE_FAULT_INJECTION",
        "#if 1",
    ),
    (
        "code when the option is off",
        "validator/full-node.cpp",
        "#ifdef TOS_PUBLIC_DOWNLOAD_FAULT_INJECTION",
        "#ifndef TOS_PUBLIC_DOWNLOAD_FAULT_INJECTION",
    ),
    (
        "a wait that production reads",
        "validator/isolation-policy.cpp",
        "#ifdef TOS_SHORT_WAITS\n#include",
        "#if 1\n#include",
    ),
    (
        "a recipe turns it on",
        "Dockerfile",
        "-DTOS_USE_JEMALLOC=ON",
        "-DTOS_USE_JEMALLOC=ON -DTOS_ARCHIVE_LOAD_CLIENT=ON",
    ),
    (
        "a recipe does not look",
        "assembly/native/build-node-binaries.sh",
        "python3 scripts/check-test-switches.py",
        "true",
    ),
)


def self_test() -> None:
    needed = {CMAKE, *CHECKED_RECIPES}
    for switch in SWITCHES:
        needed |= set(switch.files)
    for directory in SOURCE_DIRS:
        for path in (ROOT / directory).rglob("*"):
            if path.suffix in (".cpp", ".h", ".hpp") and path.is_file():
                text = path.read_text(errors="replace")
                if any(s.variable in text or s.option in text for s in SWITCHES):
                    needed.add(str(path.relative_to(ROOT)))
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        for name in needed:
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_bytes((ROOT / name).read_bytes())
        assert not source_problems(root), source_problems(root)
        for what, name, old, new in MUTATIONS:
            text = (root / name).read_text()
            assert old in text, f"nothing to change for: {what}"
            (root / name).write_text(text.replace(old, new, 1))
            assert source_problems(root), f"not found: {what}"
            (root / name).write_text(text)

        build, clean, dirty = root / "build", root / "clean", root / "dirty"
        build.mkdir()
        good = "".join(f"{switch.option}:BOOL=OFF\n" for switch in SWITCHES)
        clean.write_bytes(b"\x7fELF nothing")
        (build / "CMakeCache.txt").write_text(good)
        assert not build_problems(build, [clean])
        for switch in SWITCHES:
            dirty.write_bytes(b"\x7fELF\0" + switch.variable.encode() + b"\0")
            assert build_problems(build, [clean, dirty]), switch
        for bad in (good.replace("=OFF", "=ON", 1), good.split("\n", 1)[1]):
            (build / "CMakeCache.txt").write_text(bad)
            assert build_problems(build, [clean]), bad
    print("test switches: the self-test passed")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--build", type=Path)
    parser.add_argument("binaries", type=Path, nargs="*")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if (args.build is None) != (not args.binaries):
        parser.error("--build and the binaries belong together")
    problems = (
        source_problems(ROOT) if args.build is None else build_problems(args.build, args.binaries)
    )
    for problem in problems:
        print(f"TEST_SWITCH_FAILURE: {problem}", file=sys.stderr)
    if not problems:
        print("test switches: none is in a production build")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
