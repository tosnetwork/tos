#!/usr/bin/env python3
"""The request corpus must fail when it had nothing to exercise.

The corpus is lenient about every hostile request it sends, so the only
things that can make it fail are its two requirements: a masterchain head
above zero, and one getBlockProduction result that lists validators. Each
case here runs the whole corpus, through its own main(), against a local
stand-in server and checks the exit status:

  - nothing listens, the head request is answered with an error, or the
    head is zero: nonzero, and the getBlockProduction requests are not sent;
  - a head is served but getBlockProduction only ever answers with an error,
    or with a result that lists no validators: nonzero;
  - both are served: zero.

No node is needed. The corpus speaks HTTP through `requests`; where that
package is not installed a stand-in over urllib with the few calls the
corpus makes is put in its place, so the test also runs on a bare
interpreter.
"""

from __future__ import annotations

import contextlib
import http.client
import importlib.util
import io
import json
import socket
import sys
import threading
import types
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

CORPUS = Path(__file__).resolve().parent / "asan-jsonrpc-corpus.py"

HEAD = {
    "@type": "blocks.masterchainInfo",
    "last": {"workchain": -1, "shard": "-9223372036854775808", "seqno": 7},
}
PRODUCTION = {
    "block": {"workchain": -1, "shard": "-9223372036854775808", "seqno": 7},
    "block_utime": 1798086772,
    "validators": [{"validator_id": "00" * 32, "weight": "17", "stats": None}],
}
REFUSED = {"error": {"code": -32004, "message": "not available"}}


def stand_in_requests() -> types.ModuleType:
    """The calls the corpus makes on `requests`, over urllib."""

    class RequestException(OSError):
        pass

    class Response:
        def __init__(self, status: int, content: bytes) -> None:
            self.status_code = status
            self.content = content

        def json(self):
            return json.loads(self.content)

    def send(request: urllib.request.Request, timeout) -> Response:
        try:
            with urllib.request.urlopen(request, timeout=timeout) as reply:
                return Response(reply.status, reply.read())
        except urllib.error.HTTPError as error:
            return Response(error.code, error.read())
        except (OSError, http.client.HTTPException) as error:
            raise RequestException(str(error)) from error

    def post(url, data=None, json=None, headers=None, timeout=None) -> Response:
        headers = dict(headers or {})
        if json is not None:
            data = encode(json)
            headers.setdefault("Content-Type", "application/json")
        return send(urllib.request.Request(url, data=data or b"", headers=headers), timeout)

    def get(url, params=None, timeout=None) -> Response:
        if params:
            url += "?" + urllib.parse.urlencode(params)
        return send(urllib.request.Request(url), timeout)

    module = types.ModuleType("requests")
    module.RequestException = RequestException  # type: ignore[attr-defined]
    module.post = post  # type: ignore[attr-defined]
    module.get = get  # type: ignore[attr-defined]
    return module


def encode(value) -> bytes:
    return json.dumps(value).encode()


def load_corpus() -> types.ModuleType:
    try:
        import requests  # noqa: F401 - only whether it can be imported
    except ImportError:
        sys.modules["requests"] = stand_in_requests()
    spec = importlib.util.spec_from_file_location("asan_jsonrpc_corpus", CORPUS)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {CORPUS}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    # A node is given minutes to come up; a stand-in answers at once or never.
    module.HEAD_WAIT_SECONDS = 0.3
    module.RETRY_PAUSE_SECONDS = 0.05
    return module


class Node(ThreadingHTTPServer):
    """Answers every request; `answers` maps a method to its result or error."""

    daemon_threads = True
    request_queue_size = 256

    def __init__(self, answers: dict[str, dict]) -> None:
        super().__init__(("127.0.0.1", 0), Handler)
        self.answers = answers
        self.lock = threading.Lock()
        self.seen: dict[str, int] = {}

    def answer(self, request) -> dict:
        if not isinstance(request, dict) or not isinstance(request.get("method"), str):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid"}}
        method = request["method"]
        with self.lock:
            self.seen[method] = self.seen.get(method, 0) + 1
        reply = {"jsonrpc": "2.0", "id": request.get("id")}
        # Only a well-formed request is served; the corpus sends many that
        # are not, and a real node refuses those.
        known = self.answers.get(method) if request.get("params") == {} else None
        if known is None:
            reply["error"] = {"code": -32601, "message": "refused"}
        elif "error" in known:
            reply["error"] = known["error"]
        else:
            reply["result"] = known
        return reply

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}/"


class Handler(BaseHTTPRequestHandler):
    server: Node

    def log_message(self, format, *args) -> None:
        pass

    def reply(self, body: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        with contextlib.suppress(OSError):
            self.wfile.write(body)

    def do_GET(self) -> None:
        self.reply(encode({"ok": False}))

    def do_POST(self) -> None:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        body = self.rfile.read(length)
        # A caller that went away before its whole body arrived.
        if len(body) < length:
            self.close_connection = True
            return
        try:
            request = json.loads(body)
        except (ValueError, RecursionError):
            request = None
        if isinstance(request, list) and request:
            answer = [self.server.answer(element) for element in request]
        else:
            answer = self.server.answer(request)
        self.reply(encode(answer))


class CorpusRequirements(unittest.TestCase):
    corpus: types.ModuleType

    @classmethod
    def setUpClass(cls) -> None:
        cls.corpus = load_corpus()

    def run_corpus(self, base: str) -> tuple[int, str]:
        output = io.StringIO()
        argv = sys.argv
        sys.argv = [str(CORPUS), base]
        try:
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                status = self.corpus.main()
        finally:
            sys.argv = argv
        return status, output.getvalue()

    def run_against(self, answers: dict[str, dict]) -> tuple[int, str, dict[str, int]]:
        node = Node(answers)
        thread = threading.Thread(target=node.serve_forever, daemon=True)
        thread.start()
        try:
            status, output = self.run_corpus(node.base)
        finally:
            node.shutdown()
            node.server_close()
            thread.join()
        return status, output, node.seen

    def test_nothing_listening_fails(self) -> None:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        status, output = self.run_corpus(f"http://127.0.0.1:{port}/")
        self.assertEqual(status, 1, output)
        self.assertIn("served no masterchain head above zero", output)

    def test_a_listener_without_a_head_fails(self) -> None:
        status, output, seen = self.run_against({"getMasterchainInfo": REFUSED})
        self.assertEqual(status, 1, output)
        self.assertIn("served no masterchain head above zero", output)
        self.assertGreater(seen.get("getMasterchainInfo", 0), 1)
        # The section stops there: nothing is sent to a method with nothing to read.
        self.assertNotIn("getBlockProduction", seen)
        self.assertNotIn("corpus finished", output)

    def test_a_head_of_zero_fails(self) -> None:
        head = {"last": dict(HEAD["last"], seqno=0)}
        status, output, seen = self.run_against(
            {"getMasterchainInfo": head, "getBlockProduction": PRODUCTION}
        )
        self.assertEqual(status, 1, output)
        self.assertIn("masterchain head seqno is 0", output)
        self.assertNotIn("getBlockProduction", seen)

    def test_a_method_that_only_refuses_fails(self) -> None:
        status, output, seen = self.run_against(
            {"getMasterchainInfo": HEAD, "getBlockProduction": REFUSED}
        )
        self.assertEqual(status, 1, output)
        self.assertIn("a chain to read from (masterchain head 7)", output)
        self.assertIn("the method was not exercised", output)
        self.assertGreater(seen.get("getBlockProduction", 0), self.corpus.PRODUCTION_ATTEMPTS)
        self.assertNotIn("corpus finished", output)

    def test_a_result_without_validators_fails(self) -> None:
        status, output, _ = self.run_against(
            {"getMasterchainInfo": HEAD, "getBlockProduction": dict(PRODUCTION, validators=[])}
        )
        self.assertEqual(status, 1, output)
        self.assertIn("a result without validators", output)

    def test_a_served_method_passes(self) -> None:
        status, output, seen = self.run_against(
            {"getMasterchainInfo": HEAD, "getBlockProduction": PRODUCTION}
        )
        self.assertEqual(status, 0, output)
        self.assertIn("a chain to read from (masterchain head 7)", output)
        self.assertIn("getBlockProduction answered with 1 validator(s)", output)
        self.assertIn("corpus finished", output)
        # The lenient cases stay lenient: refusals did not fail the run.
        self.assertGreater(seen.get("noSuchMethod", 0), 0)


if __name__ == "__main__":
    unittest.main()
