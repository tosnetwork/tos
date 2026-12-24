#!/usr/bin/env python3
"""Drive a JSON-RPC server with the inputs the hardening work was about.

Run against an ASAN build of validator-engine. The point is not that the
assertions pass -- most of these requests are expected to fail at the
application level -- but that the sanitizer stays quiet while they do.

Two things are required all the same, because without them the
getBlockProduction section exercises nothing past its first query and a
quiet sanitizer would mean nothing: the node serves a masterchain head
above zero, and a well-formed getBlockProduction request is answered with
a result that lists validators. If either is missing the script says so
and exits nonzero.

The batch cases are the ones that matter most. A parsed JSON value
borrows from the buffer it was decoded from, and the batch driver resumes
on a later actor message, so elements after the first are read once the
caller that owned that buffer has returned. Crucially, an unknown method
is answered locally, without a liteserver query, so these reach the
lifetime bug on a node with no chain behind it.

Usage: asan-corpus.py http://127.0.0.1:8081/
"""

import concurrent.futures
import sys
import time

import requests

# How long the node is given to serve a masterchain head, and the pause
# between two tries of a required request.
HEAD_WAIT_SECONDS = 180
RETRY_PAUSE_SECONDS = 3
# How many times the required getBlockProduction request is tried: it comes
# after the bursts of its section, and a refusal for load says nothing about
# whether the method is served.
PRODUCTION_ATTEMPTS = 5


class MissingPrerequisite(Exception):
    """Something the getBlockProduction section cannot do its work without."""


def post_raw(base, body, timeout=15):
    return requests.post(
        base + "jsonRPC",
        data=body.encode(),
        headers={"Content-Type": "application/json"},
        timeout=timeout,
    )


def post_json(base, obj, timeout=15):
    return requests.post(base + "jsonRPC", json=obj, timeout=timeout)


def case(name, fn):
    try:
        fn()
        print(f"  ok    {name}")
        return True
    except Exception as exc:  # noqa: BLE001 - a failed request is still a result
        print(f"  note  {name}: {type(exc).__name__}: {exc}")
        return True


def main() -> int:
    base = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8081/"
    if not base.endswith("/"):
        base += "/"

    print("batch sizes (the buffer-lifetime path)")
    for n in (1, 2, 3, 100):
        case(
            f"batch of {n}",
            lambda n=n: post_json(
                base,
                [
                    {"jsonrpc": "2.0", "id": i, "method": "noSuchMethod", "params": {}}
                    for i in range(n)
                ],
            ),
        )
    # Distinct method names per element: if a later element is read from
    # released storage, the reply names something other than what was sent.
    case(
        "batch with distinct unknown methods",
        lambda: post_json(
            base,
            [
                {"jsonrpc": "2.0", "id": i, "method": f"unknownMethod{i:04d}", "params": {}}
                for i in range(50)
            ],
        ),
    )
    case(
        "batch over the element cap",
        lambda: post_json(
            base,
            [
                {"jsonrpc": "2.0", "id": i, "method": "noSuchMethod", "params": {}}
                for i in range(150)
            ],
        ),
    )
    case("batch of non-objects", lambda: post_raw(base, '[null,null,1,"x"]'))
    case(
        "batch mixing objects and non-objects",
        lambda: post_raw(base, '[null,{"jsonrpc":"2.0","id":2,"method":"noSuchMethod"},3]'),
    )

    print("request ids")
    for raw in (".", "--", "1e+-.3", "0", "-1", "1.5", "1e10", "1" * 4096):
        case(
            f"id {raw[:16]!r}",
            lambda raw=raw: post_raw(
                base, '{"jsonrpc":"2.0","id":%s,"method":"noSuchMethod","params":{}}' % raw
            ),
        )
    case(
        "very long string id",
        lambda: post_raw(
            base, '{"jsonrpc":"2.0","id":"%s","method":"noSuchMethod","params":{}}' % ("x" * 100000)
        ),
    )

    print("body shapes")
    case(
        "4 MiB body",
        lambda: post_raw(
            base,
            '{"jsonrpc":"2.0","id":1,"method":"noSuchMethod","params":{"pad":"%s"}}'
            % ("a" * (4 * 1024 * 1024 - 200)),
        ),
    )
    case(
        "body over the cap",
        lambda: post_raw(
            base,
            '{"jsonrpc":"2.0","id":1,"method":"noSuchMethod","params":{"pad":"%s"}}'
            % ("a" * (5 * 1024 * 1024)),
        ),
    )
    case("truncated json", lambda: post_raw(base, '{"jsonrpc":"2.0","id":1,"method":'))
    case(
        "deeply nested params",
        lambda: post_raw(
            base,
            '{"jsonrpc":"2.0","id":1,"method":"noSuchMethod","params":%s}' % ("[" * 90 + "]" * 90),
        ),
    )
    case("empty body", lambda: post_raw(base, ""))
    case("array of arrays", lambda: post_raw(base, "[[],[],[]]"))

    print("envelope rules (each answered locally, before any node query)")
    for raw in (
        '{"id":1,"method":"noSuchMethod","params":{}}',
        '{"jsonrpc":"1.0","id":1,"method":"noSuchMethod","params":{}}',
        '{"jsonrpc":2.0,"id":1,"method":"noSuchMethod","params":{}}',
        '{"jsonrpc":"2.0","id":1,"method":12,"params":{}}',
        '{"jsonrpc":"2.0","id":1,"method":"noSuchMethod","params":"x"}',
        '{"jsonrpc":"2.0","id":1,"method":"noSuchMethod","params":null}',
        '{"jsonrpc":"2.0","id":1,"method":"getMasterchainInfo","params":[1,2]}',
        '{"jsonrpc":"2.0","id":{"x":1},"method":"noSuchMethod","params":{}}',
        '{"jsonrpc":"2.0","method":"noSuchMethod","params":{}}',
        '[{"jsonrpc":"2.0","method":"noSuchMethod"},{"jsonrpc":"2.0","method":"x"}]',
        '[{"jsonrpc":"1.0","method":"noSuchMethod"},{"jsonrpc":"2.0","id":2,"method":"x"}]',
        "42",
        '"x"',
        "true",
    ):
        case(f"envelope {raw[:40]!r}", lambda raw=raw: post_raw(base, raw))
    for path, params in (
        ("lookupBlock", {"workchain": "-1", "shard": "zz", "seqno": "abc"}),
        ("getBlockHeader", {"workchain": -1, "shard": "9223372036854775808", "seqno": -3}),
        ("shards", {"seqno": "abc"}),
        ("getConfigAll", {"seqno": 1.5}),
    ):
        case(
            f"strict params POST /{path}",
            lambda path=path, params=params: requests.post(base + path, json=params, timeout=15),
        )
        case(
            f"strict params GET /{path}",
            lambda path=path, params=params: requests.get(base + path, params=params, timeout=15),
        )
    case("api-info", lambda: requests.get(base + "api-info", timeout=15))

    print("malformed payloads on the write surface")
    for boc in ("", "!!!!", "AAAA", "A" * 200000):
        case(
            f"sendBoc {len(boc)} chars",
            lambda boc=boc: post_json(
                base, {"jsonrpc": "2.0", "id": 1, "method": "sendBoc", "params": {"boc": boc}}
            ),
        )
    case(
        "runGetMethod with junk stack",
        lambda: post_json(
            base,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "runGetMethod",
                "params": {
                    "address": "0:" + "0" * 64,
                    "method": "seqno",
                    "stack": [["num", "!!!"]] * 300,
                },
            },
        ),
    )

    print("account reads")
    for addr in ("", "0:", "0:" + "0" * 64, "-1:" + "f" * 64, "x" * 500):
        case(
            f"getAddressInformation {addr[:12]!r}",
            lambda addr=addr: post_json(
                base,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "getAddressInformation",
                    "params": {"address": addr},
                },
            ),
        )
    case(
        "getAccountEvents at the page cap",
        lambda: post_json(
            base,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "getAccountEvents",
                "params": {"address": "0:" + "0" * 64, "limit": 1000},
            },
        ),
    )

    # Each well-formed request below starts a request actor that fixes a
    # block and then waits on that block's computation; requests for one
    # block share the computation and, once it has finished, its kept
    # result. The refused ones never get that far, which is its own path:
    # the promise is answered before any actor exists. All of it needs a
    # node that already serves a head, or every request ends at its first
    # query. The whole section stays well inside the per-source request
    # budget, so the sections after it are still served.
    print("getBlockProduction")
    # Not through case(): that reports a failure and carries on, and here
    # carrying on would end every request below at its first query.
    try:
        head = wait_for_head(base)
    except MissingPrerequisite as exc:
        return _missing(exc)
    print(f"  ok    a chain to read from (masterchain head {head})")
    # Before anything is kept: more requests at once than one block takes
    # waiters and than the server computes blocks. Some are answered and some
    # refused, all while others wait on a computation.
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
        futures = [
            pool.submit(
                post_json,
                base,
                {
                    "jsonrpc": "2.0",
                    "id": i,
                    "method": "getBlockProduction",
                    "params": {"seqno": 1 if i < 40 else 2 + i % 8} if i % 12 else {},
                },
                60,
            )
            for i in range(64)
        ]
        done = sum(1 for f in concurrent.futures.as_completed(futures) if f.exception() is None)
    print(f"  ok    64 concurrent getBlockProduction requests ({done} answered)")
    # The caller goes away while its request is in flight: the answer is
    # produced for a connection that no longer exists.
    case(
        "getBlockProduction requests then abandon",
        lambda: [_send_and_drop(base, 10 + i % 4) for i in range(8)],
    )
    production = (
        ("no seqno", {}),
        ("seqno 1", {"seqno": 1}),
        ("seqno 2", {"seqno": 2}),
        ("seqno 0", {"seqno": 0}),
        ("seqno above the head", {"seqno": 2147483647}),
        ("seqno out of range", {"seqno": 2147483648}),
        ("negative seqno", {"seqno": -1}),
        ("fractional seqno", {"seqno": 1.5}),
        ("string seqno", {"seqno": "1"}),
        ("non-numeric seqno", {"seqno": "abc"}),
        ("boolean seqno", {"seqno": True}),
        ("array seqno", {"seqno": [1]}),
        ("unknown member", {"seqno": 1, "workchain": -1}),
    )
    for label, params in production:
        case(
            f"getBlockProduction {label} POST /jsonRPC",
            lambda params=params: post_json(
                base, {"jsonrpc": "2.0", "id": 1, "method": "getBlockProduction", "params": params}
            ),
        )
        case(
            f"getBlockProduction {label} POST /getBlockProduction",
            lambda params=params: requests.post(
                base + "getBlockProduction", json=params, timeout=30
            ),
        )
        case(
            f"getBlockProduction {label} GET /getBlockProduction",
            lambda params=params: requests.get(
                base + "getBlockProduction", params=params, timeout=30
            ),
        )
    # Spellings a JSON library would not write.
    for raw in ("null", "01", "-0", "1.0", "1e0", "1" * 400, '{"seqno":1}', '""'):
        case(
            f"getBlockProduction raw seqno {raw[:16]!r}",
            lambda raw=raw: post_raw(
                base,
                '{"jsonrpc":"2.0","id":1,"method":"getBlockProduction","params":{"seqno":%s}}'
                % raw,
            ),
        )
    case(
        "getBlockProduction without params",
        lambda: post_raw(base, '{"jsonrpc":"2.0","id":1,"method":"getBlockProduction"}'),
    )
    case(
        "getBlockProduction batch for one block",
        lambda: post_json(
            base,
            [
                {"jsonrpc": "2.0", "id": i, "method": "getBlockProduction", "params": {"seqno": 1}}
                for i in range(40)
            ],
            timeout=60,
        ),
    )
    case(
        "getBlockProduction batch over many blocks, refusals among them",
        lambda: post_json(
            base,
            [
                {
                    "jsonrpc": "2.0",
                    "id": i,
                    "method": "getBlockProduction" if i % 5 else "noSuchMethod",
                    "params": {"seqno": i % 12},
                }
                for i in range(60)
            ],
            timeout=60,
        ),
    )
    # Everything above in this section is allowed to be refused. This is not:
    # it is what shows the requests reached the method at all.
    try:
        validators = require_block_production(base)
    except MissingPrerequisite as exc:
        return _missing(exc)
    print(f"  ok    getBlockProduction answered with {validators} validator(s)")

    print("connection handling")
    case("headers then abandon", lambda: _abandon(base))
    case("probe burst", lambda: [requests.get(base + "readyz", timeout=10) for _ in range(40)])

    print("concurrency (promises in flight while the server is busy)")
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
        futures = [
            pool.submit(
                post_json,
                base,
                [
                    {"jsonrpc": "2.0", "id": i, "method": f"unknownMethod{i}", "params": {}}
                    for i in range(8)
                ],
            )
            for _ in range(200)
        ]
        done = sum(1 for f in concurrent.futures.as_completed(futures) if f)
    print(f"  ok    200 concurrent batches ({done} completed)")

    print()
    print("corpus finished. The result that matters is whether the server's")
    print("sanitizer output stayed empty; check its stderr.")
    return 0


def _abandon(base):
    """Send headers, then drop the connection before the body arrives."""
    import socket
    from urllib.parse import urlparse

    parsed = urlparse(base)
    sock = socket.create_connection((parsed.hostname, parsed.port or 80), timeout=5)
    sock.sendall(b"POST /jsonRPC HTTP/1.1\r\nHost: x\r\nContent-Length: 4194304\r\n\r\n")
    sock.sendall(b'{"jsonrpc":"2.0","id":1,')
    sock.close()


def _missing(exc):
    print(f"  FAIL  {exc}")
    print(f"asan-jsonrpc-corpus: FAIL: {exc}", file=sys.stderr)
    return 1


def _result_of(base, method, timeout):
    """The `result` object of one well-formed request, or None with the reason."""
    try:
        answer = post_json(
            base, {"jsonrpc": "2.0", "id": 1, "method": method, "params": {}}, timeout
        ).json()
    except (requests.RequestException, ValueError) as exc:
        return None, f"{type(exc).__name__}: {exc}"
    if not isinstance(answer, dict) or not isinstance(answer.get("result"), dict):
        return None, f"no result: {str(answer)[:200]}"
    return answer["result"], ""


def served_head(base):
    """The masterchain seqno the node serves now; with None, why there is none."""
    result, reason = _result_of(base, "getMasterchainInfo", 15)
    if result is None:
        return None, reason
    last = result.get("last")
    seqno = last.get("seqno") if isinstance(last, dict) else None
    if isinstance(seqno, bool) or not isinstance(seqno, int) or seqno <= 0:
        return None, f"masterchain head seqno is {seqno!r}"
    return seqno, ""


def wait_for_head(base):
    """Wait, within a bound, for a masterchain head above zero; return its seqno."""
    deadline = time.monotonic() + HEAD_WAIT_SECONDS
    while True:
        seqno, reason = served_head(base)
        if seqno is not None:
            return seqno
        if time.monotonic() > deadline:
            raise MissingPrerequisite(
                f"the node at {base} served no masterchain head above zero within "
                f"{HEAD_WAIT_SECONDS} s ({reason}); getBlockProduction has nothing to read"
            )
        time.sleep(RETRY_PAUSE_SECONDS)


def require_block_production(base):
    """Require one getBlockProduction result that lists validators; return how many."""
    reason = ""
    for attempt in range(PRODUCTION_ATTEMPTS):
        if attempt:
            time.sleep(RETRY_PAUSE_SECONDS)
        result, reason = _result_of(base, "getBlockProduction", 60)
        if result is None:
            continue
        validators = result.get("validators")
        if isinstance(validators, list) and validators:
            return len(validators)
        reason = f"a result without validators: {str(result)[:200]}"
    raise MissingPrerequisite(
        f"no getBlockProduction request to {base} was answered with a result that lists "
        f"validators in {PRODUCTION_ATTEMPTS} tries (last: {reason}); the method was not exercised"
    )


def _send_and_drop(base, seqno):
    """Send one whole getBlockProduction request and close without reading."""
    import socket
    from urllib.parse import urlparse

    parsed = urlparse(base)
    body = (
        '{"jsonrpc":"2.0","id":1,"method":"getBlockProduction","params":{"seqno":%d}}' % seqno
    ).encode()
    sock = socket.create_connection((parsed.hostname, parsed.port or 80), timeout=5)
    sock.sendall(
        b"POST /jsonRPC HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
        b"Content-Length: %d\r\n\r\n" % len(body)
    )
    sock.sendall(body)
    sock.close()


if __name__ == "__main__":
    sys.exit(main())
