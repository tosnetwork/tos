#!/usr/bin/env python3
"""The vector download tries again when the host is busy, and only then. No network."""

from __future__ import annotations

import io
import sys
import urllib.error
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import prepare_vectors  # noqa: E402

URL = "https://example.invalid/vectors.json"


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def http_error(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(URL, code, "status", None, None)


def run(outcomes):
    """Feed one outcome per attempt; return (result or error, attempts made, waits asked for)."""
    pending, waits, attempts = list(outcomes), [], 0

    def opener(url, timeout):
        nonlocal attempts
        assert url == URL and timeout == 60
        attempts += 1
        outcome = pending.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return Response(outcome)

    try:
        result = prepare_vectors.fetch(
            URL, opener=opener, sleep=waits.append, log=lambda *a, **k: None
        )
    except Exception as error:
        result = error
    return result, attempts, waits


def main() -> None:
    waits = list(prepare_vectors.RETRY_WAITS)
    assert waits and all(w > 0 for w in waits) and sum(waits) <= 120

    # A host that is busy once, then answers.
    assert run([http_error(503), b"ok"]) == (b"ok", 2, waits[:1])
    # Every kind of "try later" is tried again; the file comes on the last attempt.
    busy = [
        http_error(503),
        http_error(429),
        http_error(500),
        urllib.error.URLError("reset"),
        TimeoutError(),
    ]
    assert len(busy) == len(waits)
    assert run([*busy, b"ok"]) == (b"ok", len(waits) + 1, waits)
    # A host that stays busy fails with its own error after the last attempt, and no wait follows it.
    result, attempts, asked = run([http_error(503)] * (len(waits) + 1))
    assert isinstance(result, urllib.error.HTTPError) and result.code == 503
    assert (attempts, asked) == (len(waits) + 1, waits)
    # What a second attempt cannot change is not tried again.
    for code in (400, 403, 404):
        result, attempts, asked = run([http_error(code), b"never read"])
        assert isinstance(result, urllib.error.HTTPError) and result.code == code
        assert (attempts, asked) == (1, [])
    # Neither is a file over the size bound.
    result, attempts, asked = run([b"x" * (prepare_vectors.MAX_SOURCE_BYTES + 1), b"never read"])
    assert isinstance(result, RuntimeError) and (attempts, asked) == (1, [])
    # A first answer is returned as it is.
    assert run([b"first"]) == (b"first", 1, [])
    print("PREPARE_VECTORS_FETCH_OK")


if __name__ == "__main__":
    main()
