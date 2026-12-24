"""
Shared fixtures for the TOS JSON-RPC test suite.

Usage:
    pytest test/json-rpc/ --endpoint http://127.0.0.1:8011/
    pytest test/json-rpc/ --endpoint http://127.0.0.1:8011/ --method get
    pytest test/json-rpc/ --endpoint http://127.0.0.1:8011/ --method post --method jsonrpc

A run that knows which process answers states what getVersion must report:
    pytest test/json-rpc/ --endpoint http://127.0.0.1:8011/ \\
        --expect-role node --expect-build-from build/validator-engine/validator-engine
Without the two options the exact getVersion test is skipped. A job that is
meant to state them adds --require-version-expectations, or sets
TOS_JSONRPC_REQUIRE_VERSION_EXPECTATIONS=1, so that leaving them out, a binary
without build values or an endpoint that never becomes ready fails the run
instead of skipping.
"""

import os
import time
from pathlib import Path
from typing import Optional

import pytest
import requests
from build_version import BuildVersionError, recorded_build
from rpc_contract import is_retryable_error

API_CALL_MODES = ["get", "post", "jsonrpc"]
SERVER_ROLES = ["node", "gateway"]
REQUIRE_VERSION_EXPECTATIONS_ENV = "TOS_JSONRPC_REQUIRE_VERSION_EXPECTATIONS"


def _call_with_retry(method, *, retries: int = 8, delay_s: float = 0.5):
    last = None
    for _ in range(retries):
        try:
            last = method()
        except requests.RequestException:
            time.sleep(delay_s)
            continue
        try:
            data = last.json()
        except Exception:
            return last
        if is_retryable_error(data):
            time.sleep(delay_s)
            continue
        return last
    return last


def pytest_addoption(parser):
    parser.addoption(
        "--endpoint",
        action="store",
        default="http://127.0.0.1:8011/",
        help="TOS JSON-RPC endpoint URL (no /api/v2 prefix)",
    )
    parser.addoption(
        "--apikey",
        action="store",
        default=None,
        help="API key to pass in X-API-Key header",
    )
    parser.addoption(
        "--method",
        action="append",
        choices=API_CALL_MODES + ["all"],
        default=[],
        help="Which API modes to run (may be repeated). "
        "Examples: --method get  |  --method get --method post  |  --method all",
    )
    parser.addoption(
        "--expect-role",
        action="store",
        choices=SERVER_ROLES,
        default=None,
        help="The role getVersion must report: node for an engine's own listener, "
        "gateway for the standalone service. Given together with --expect-build-from.",
    )
    parser.addoption(
        "--expect-build-from",
        action="store",
        type=Path,
        default=None,
        help="A binary of the build that started the endpoint; the commit and date it "
        "prints for --version are the ones getVersion must report.",
    )
    parser.addoption(
        "--require-version-expectations",
        action="store_true",
        default=False,
        help="Fail, instead of skipping, when the two expectations are not given, when "
        "the binary recorded no build values, or when the endpoint is not ready. "
        f"{REQUIRE_VERSION_EXPECTATIONS_ENV}=1 does the same.",
    )


def _version_expectations_required(config) -> bool:
    if config.getoption("--require-version-expectations"):
        return True
    value = os.environ.get(REQUIRE_VERSION_EXPECTATIONS_ENV, "")
    if value not in ("", "0", "1"):
        raise pytest.UsageError(f"{REQUIRE_VERSION_EXPECTATIONS_ENV} must be 0 or 1, not {value!r}")
    return value == "1"


def pytest_configure(config):
    role = config.getoption("--expect-role")
    binary = config.getoption("--expect-build-from")
    if (role is None) != (binary is None):
        raise pytest.UsageError("--expect-role and --expect-build-from are given together")
    # Read the switch here so that a malformed value stops the run at once.
    _version_expectations_required(config)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def endpoint(request) -> str:
    base = request.config.getoption("--endpoint").rstrip("/") + "/"
    return base


@pytest.fixture(scope="session", autouse=True)
def wait_for_endpoint_ready(request):
    endpoint = request.config.getoption("--endpoint").rstrip("/") + "/"
    # An endpoint with an API key configured refuses both readiness calls
    # without it, so they carry the key the tests were given.
    api_key = request.config.getoption("--apikey")
    key_headers = {"X-API-Key": api_key} if api_key else {}
    deadline = time.time() + 45
    last_error = None
    while time.time() < deadline:
        try:
            ready = requests.get(endpoint + "readyz", headers=key_headers, timeout=3)
            if ready.status_code != 200:
                time.sleep(1)
                continue
            try:
                ready_body = ready.json()
                is_ready = ready_body.get("ready") is True
            except (ValueError, AttributeError):
                # Keep compatibility with nodes predating the structured
                # readiness response.
                is_ready = ready.text.strip() == "OK"
            if not is_ready:
                time.sleep(1)
                continue
            probe = requests.get(endpoint + "getMasterchainInfo", headers=key_headers, timeout=5)
            data = probe.json()
            if probe.status_code == 200 and isinstance(data, dict) and "result" in data:
                return
            last_error = str(data.get("error", "") if isinstance(data, dict) else data)
        except Exception as exc:
            last_error = str(exc)
        time.sleep(1)
    message = f"TOS endpoint not ready for live JSON-RPC tests: {last_error}"
    if _version_expectations_required(request.config):
        pytest.fail(message)
    pytest.skip(message)


@pytest.fixture(scope="session")
def expected_version(request) -> dict:
    """What getVersion must report on this endpoint, as the run stated it.

    Skips when the run stated nothing, unless the run requires the
    expectations; then their absence is a failure, and so is a binary that
    recorded no build values, because null expectations cannot tell an
    endpoint that was never given its build values from one that was.
    """
    config = request.config
    required = _version_expectations_required(config)
    role = config.getoption("--expect-role")
    binary = config.getoption("--expect-build-from")
    if role is None or binary is None:
        message = "--expect-role and --expect-build-from were not given"
        if required:
            pytest.fail(f"{message}, and this run requires them")
        pytest.skip(f"{message}; the exact getVersion answer is not checked")
    try:
        commit, commit_date = recorded_build(binary)
    except BuildVersionError as error:
        pytest.fail(str(error))
    if required and (commit is None or commit_date is None):
        pytest.fail(f"{binary} recorded no commit or no commit date, and this run requires both")
    return {"role": role, "commit": commit, "commit_date": commit_date}


@pytest.fixture(scope="module")
def api_key(request) -> Optional[str]:
    return request.config.getoption("--apikey")


def _selected_modes(config) -> list:
    opts = config.getoption("--method") or []
    return (
        API_CALL_MODES if (not opts or "all" in opts) else [m for m in opts if m in API_CALL_MODES]
    )


def pytest_generate_tests(metafunc):
    if "api_mode" in metafunc.fixturenames:
        modes = _selected_modes(metafunc.config)
        metafunc.parametrize("api_mode", modes, ids=modes, scope="module")
    if "api_mode_no_get" in metafunc.fixturenames:
        modes = [x for x in _selected_modes(metafunc.config) if x != "get"]
        metafunc.parametrize("api_mode_no_get", modes, ids=modes, scope="module")


@pytest.fixture(scope="module")
def headers(api_key):
    h = {}
    if api_key:
        h["X-API-Key"] = api_key
    return h


@pytest.fixture(scope="module")
def api_method_call(endpoint, headers, api_mode):
    """
    Call the REST or JSON-RPC endpoint according to the selected api_mode.

    TOS has no /api/v2 prefix -- methods live directly at the root:
        GET  /<method>?param=value
        POST /<method>  {json body}
        POST /jsonRPC   {jsonrpc: "2.0", method: ..., params: {...}, id: 1}
    """

    def _call(__method: str, **kwargs):
        url = endpoint  # already has trailing slash
        with requests.Session() as session:
            if api_mode == "get":
                return _call_with_retry(
                    lambda: session.get(url + __method, params=kwargs, headers=headers, timeout=10)
                )
            if api_mode == "post":
                return _call_with_retry(
                    lambda: session.post(url + __method, json=kwargs, headers=headers, timeout=10)
                )
            # jsonrpc
            return _call_with_retry(
                lambda: session.post(
                    url + "jsonRPC",
                    json={"jsonrpc": "2.0", "method": __method, "params": kwargs, "id": 1},
                    headers=headers,
                    timeout=10,
                )
            )

    return _call


@pytest.fixture(scope="module")
def api_method_call_no_get(endpoint, headers, api_mode_no_get):
    """
    Same as api_method_call but excludes GET mode.
    Use for POST-only methods (sendBoc, runGetMethod, etc.).
    """

    def _call(__method: str, **kwargs):
        url = endpoint
        with requests.Session() as session:
            if api_mode_no_get == "post":
                return _call_with_retry(
                    lambda: session.post(url + __method, json=kwargs, headers=headers, timeout=10)
                )
            # jsonrpc
            return _call_with_retry(
                lambda: session.post(
                    url + "jsonRPC",
                    json={"jsonrpc": "2.0", "method": __method, "params": kwargs, "id": 1},
                    headers=headers,
                    timeout=10,
                )
            )

    return _call


@pytest.fixture(scope="module")
def api_method_call_get(endpoint, headers):
    """Direct GET call, bypassing mode parameterisation."""

    def _call(__method: str, **kwargs):
        with requests.Session() as session:
            return _call_with_retry(
                lambda: session.get(endpoint + __method, params=kwargs, headers=headers, timeout=10)
            )

    return _call


@pytest.fixture(scope="module")
def last_mc_seqno(api_method_call_get):
    """Fetch the latest masterchain seqno (used by many tests as a reference point)."""
    resp = api_method_call_get("getMasterchainInfo")
    resp.raise_for_status()
    return resp.json()["result"]["last"]["seqno"]


# ---------------------------------------------------------------------------
# Header output
# ---------------------------------------------------------------------------


def pytest_report_header(config):
    role = config.getoption("--expect-role")
    binary = config.getoption("--expect-build-from")
    expectations = "none" if role is None else f"role {role}, build values of {binary}"
    if _version_expectations_required(config):
        expectations += " (required)"
    return [
        f"Selected API modes: {', '.join(_selected_modes(config))}",
        f"getVersion expectations: {expectations}",
    ]
