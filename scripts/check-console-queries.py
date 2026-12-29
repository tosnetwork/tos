#!/usr/bin/env python3
"""The Python clients may ask a node only what the console client lets through.

`is_engine_console_query` has a list of the queries it knows. A driver that uses another one
compiles, and passes every test without a node; it fails when the network is up. This finds the
queries in the sources of the drivers and compares them with the list. With `--library` each of
them also goes through the real library: it refuses a query before it connects to anything, so no
node is needed.
"""

import argparse
import ast
import base64
import importlib.util
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLIENT = "toslib/toslib/EngineConsoleClient.cpp"
DRIVERS = ("test/integration", "test/pq-native", "test/tostester/src", "scripts")
REQUEST = re.compile(r"Engine_validator_(\w+)Request")
REFUSED = b"Query is not an engine console query"
# What the bindings are made of, and not a use of it.
GENERATED = "test/tostester/src/tosapi"
# A query of the node that no driver has a use for.
OTHER = "exportPrivateKey"


def names_in(source: str) -> set[str]:
    """The queries a program makes. A name in a text or a comment is none."""
    found: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        name = node.attr if isinstance(node, ast.Attribute) else None
        if isinstance(node, ast.Name):
            name = node.id
        elif isinstance(node, ast.alias):
            name = node.name
        if name and (match := REQUEST.fullmatch(name)):
            found.add(match[1])
    return found


def used(root: Path) -> dict[str, list[str]]:
    where: dict[str, list[str]] = defaultdict(list)
    for directory in DRIVERS:
        for path in sorted((root / directory).rglob("*.py")):
            at = path.relative_to(root).as_posix()
            if not at.startswith(GENERATED):
                for name in names_in(path.read_text()):
                    where[name].append(at)
    return where


def let_through(source: str) -> set[str]:
    body = re.search(r"^bool is_engine_console_query\(.*?^}", source, re.MULTILINE | re.DOTALL)
    if body is None:
        raise SystemExit(f"{CLIENT}: is_engine_console_query is not there")
    code = re.sub(r"//[^\n]*|/\*.*?\*/", "", body[0], flags=re.DOTALL)
    return set(re.findall(r"case tos::tos_api::engine_validator_(\w+)::ID:", code))


def refused_by(library: Path, names: list[str]) -> set[str]:
    """What the library refuses. A query it takes is left waiting for a connection."""
    path = ROOT / "test/tostester/src/toslib/toslib_cdll.py"
    spec = importlib.util.spec_from_file_location("toslib_cdll", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    toslib = module.ToslibCDLL(str(library))
    key = base64.b64encode(b"\x58" + b"\x66" * 31).decode()
    config = {
        "@type": "engineConsoleClient.config",
        "address": "127.0.0.1:1",
        "server_public_key": {"@type": "pub.ed25519", "key": key},
        "client_private_key": {"@type": "pk.ed25519", "key": key},
    }
    loop = toslib.event_loop_create(1)
    console = toslib.engine_console_create(loop, json.dumps(config).encode())
    if toslib.engine_console_is_error(console):
        raise SystemExit(f"no console: {toslib.engine_console_get_error_message(console)}")
    refused: set[str] = set()
    for name in names:
        query = json.dumps({"@type": f"engine.validator.{name}"}).encode()
        response = toslib.engine_console_request(console, query)
        if toslib.response_await_ready(response) and toslib.response_is_error(response):
            message = toslib.response_get_error_message(response)
            if message == REFUSED:
                refused.add(name)
            elif not message.startswith(b"Connection"):
                raise SystemExit(f"{name}: {message}")
        toslib.response_destroy(response)
    toslib.engine_console_destroy(console)
    return refused


def self_test():
    source = (ROOT / CLIENT).read_text()
    listed = let_through(source)
    line = "    case tos::tos_api::engine_validator_getStats::ID:\n"
    assert "getStats" in listed and source.count(line) == 1
    assert let_through(source.replace(line, "")) == listed - {"getStats"}
    assert let_through(source.replace(line, "//" + line)) == listed - {"getStats"}
    program = "import x\n# Engine_validator_aRequest\nx.Engine_validator_bRequest()\n"
    assert names_in(program + "'Engine_validator_cRequest'\n") == {"b"}
    assert names_in("from x import Engine_validator_dRequest as d") == {"d"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", type=Path, help="libtoslibjson, to ask it as well")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
    where = used(ROOT)
    if not where:
        raise SystemExit("no driver asks a node anything: the search is broken")
    missing = set(where) - let_through((ROOT / CLIENT).read_text())
    if args.library:
        # One that is not for the console shows that the library is really asked.
        refused = refused_by(args.library, [*sorted(where), OTHER])
        if OTHER not in refused:
            raise SystemExit(f"the library lets {OTHER} through")
        missing |= refused - {OTHER}
    for name in sorted(missing):
        print(f"CONSOLE_QUERY_REFUSED: {name}, used in {', '.join(where[name])}")
    if missing:
        sys.exit(1)
    print(f"{len(where)} console queries of the drivers are let through")


if __name__ == "__main__":
    main()
