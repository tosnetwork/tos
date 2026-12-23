"""
Infrastructure / operational endpoint tests for the TOS JSON-RPC server.

Covers:
  - GET /healthcheck   -> 200 OK text
  - GET /readyz        -> JSON with ready, sync_lag_seconds
  - OPTIONS (any path) -> 204 with CORS headers
  - Batch JSON-RPC support (spec-compliant array → array)
  - Method not found -> error -32601 (spec-compliant `error.code`)
  - GET /api-info      -> served method list and its derived count
  - getVersion         -> build and role of the answering process
"""

import pytest
import requests
from build_version import COMMIT, COMMIT_DATE
from rpc_contract import assert_error, expect_error, expect_result

# ═══════════════════════════════════════════════════════════════════════════
#  1. Healthcheck
# ═══════════════════════════════════════════════════════════════════════════


class TestHealthcheck:
    def test_healthcheck_returns_200(self, endpoint, headers):
        """GET /healthcheck should return 200 with a text body."""
        url = endpoint.rstrip("/") + "/healthcheck"
        resp = requests.get(url, headers=headers)
        assert resp.status_code == 200
        # Body should be non-empty text (typically "OK" or similar).
        assert len(resp.text) > 0

    def test_healthcheck_trailing_slash(self, endpoint, headers):
        url = endpoint.rstrip("/") + "/healthcheck/"
        resp = requests.get(url, headers=headers)
        assert resp.status_code == 200


# ═══════════════════════════════════════════════════════════════════════════
#  2. Readyz
# ═══════════════════════════════════════════════════════════════════════════


class TestReadyz:
    def test_readyz_returns_json(self, endpoint, headers):
        """GET /readyz should return JSON with at least 'ready' and 'sync_lag_seconds'."""
        url = endpoint.rstrip("/") + "/readyz"
        resp = requests.get(url, headers=headers)
        assert resp.status_code in {200, 503}  # 503 when still syncing
        data = resp.json()
        assert "ready" in data
        assert isinstance(data["ready"], bool)
        assert "sync_lag_seconds" in data
        assert isinstance(data["sync_lag_seconds"], (int, float))

    def test_readyz_trailing_slash(self, endpoint, headers):
        url = endpoint.rstrip("/") + "/readyz/"
        resp = requests.get(url, headers=headers)
        assert resp.status_code in {200, 503}


# ═══════════════════════════════════════════════════════════════════════════
#  3. CORS preflight (OPTIONS)
# ═══════════════════════════════════════════════════════════════════════════


class TestCORS:
    @pytest.mark.parametrize("path", ["/", "/jsonRPC", "/getMasterchainInfo", "/healthcheck"])
    def test_options_returns_204(self, endpoint, headers, path):
        """OPTIONS on any path should return 204 with CORS headers."""
        url = endpoint.rstrip("/") + path
        resp = requests.options(url, headers=headers)
        assert resp.status_code == 204
        assert "Access-Control-Allow-Origin" in resp.headers
        assert "Access-Control-Allow-Methods" in resp.headers

    def test_cors_headers_on_normal_response(self, endpoint, headers):
        """Regular GET responses should also include Access-Control-Allow-Origin."""
        url = endpoint.rstrip("/") + "/healthcheck"
        resp = requests.get(url, headers=headers)
        assert "Access-Control-Allow-Origin" in resp.headers


# ═══════════════════════════════════════════════════════════════════════════
#  4. Batch request support (JSON-RPC 2.0)
# ═══════════════════════════════════════════════════════════════════════════


class TestBatch:
    def test_batch_returns_array(self, endpoint, headers):
        """A JSON-RPC batch must be processed and return an array of responses
        (spec section 6).  Pre-fix the server rejected batches with a single
        error -- that broke indexer catchup pipelines."""
        url = endpoint.rstrip("/") + "/jsonRPC"
        batch = [
            {"jsonrpc": "2.0", "method": "getMasterchainInfo", "params": {}, "id": 1},
            {"jsonrpc": "2.0", "method": "getConsensusBlock", "params": {}, "id": 2},
        ]
        resp = requests.post(url, json=batch, headers=headers)
        assert resp.status_code == 200
        data = resp.json()
        assert isinstance(data, list), f"expected JSON array, got {type(data).__name__}"
        assert len(data) == 2
        # Each element is a spec-shape JSON-RPC response.
        for elem, src in zip(data, batch):
            assert elem.get("jsonrpc") == "2.0"
            assert elem.get("id") == src["id"]
            # Must contain either result or error -- not both.
            assert ("result" in elem) ^ ("error" in elem)

    def test_empty_batch_returns_invalid_request(self, endpoint, headers):
        """Per spec, an empty batch must return a single -32600 error."""
        url = endpoint.rstrip("/") + "/jsonRPC"
        resp = requests.post(url, json=[], headers=headers)
        data = resp.json()
        assert isinstance(data, dict)
        expect_error(resp, -32600, "INVALID_REQUEST", retryable=False)

    def test_batch_notification_returns_204(self, endpoint, headers):
        """An all-notification batch (no `id` fields) must produce no body."""
        url = endpoint.rstrip("/") + "/jsonRPC"
        batch = [{"jsonrpc": "2.0", "method": "getMasterchainInfo", "params": {}}]
        resp = requests.post(url, json=batch, headers=headers)
        assert resp.status_code == 204
        assert resp.text == ""

    def test_batch_too_large_rejected(self, endpoint, headers):
        """Batches over the 100-element cap are rejected with -32600."""
        url = endpoint.rstrip("/") + "/jsonRPC"
        batch = [
            {"jsonrpc": "2.0", "id": i, "method": "getMasterchainInfo", "params": {}}
            for i in range(150)
        ]
        resp = requests.post(url, json=batch, headers=headers)
        data = resp.json()
        assert isinstance(data, dict)
        error = expect_error(resp, -32600, "INVALID_REQUEST", retryable=False)
        assert "too large" in error["message"].lower()

    def test_batch_mixes_answers_and_notifications(self, endpoint, headers):
        """Notifications inside a batch run but produce no element; every
        other element is answered in order, failures as error objects."""
        url = endpoint.rstrip("/") + "/jsonRPC"
        batch = [
            {"jsonrpc": "2.0", "method": "getMasterchainInfo", "params": {}, "id": "a"},
            {"jsonrpc": "2.0", "method": "getMasterchainInfo", "params": {}},
            {"jsonrpc": "2.0", "method": "detectAddress", "params": {"address": "x"}, "id": 7},
            {"jsonrpc": "1.0", "method": "getMasterchainInfo", "id": 8},
            {"jsonrpc": "2.0", "method": "noSuchMethod", "params": {}, "id": None},
        ]
        resp = requests.post(url, json=batch, headers=headers)
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert isinstance(data, list)
        assert [e.get("id") for e in data] == ["a", 7, 8, None]
        assert "result" in data[0] and "ok" not in data[0]
        assert_error(data[1], -32602, "INVALID_ARGUMENT", retryable=False)
        assert_error(data[2], -32600, "INVALID_REQUEST", retryable=False)
        assert_error(data[3], -32601, "METHOD_NOT_FOUND", retryable=False)


# ═══════════════════════════════════════════════════════════════════════════
#  5. Method not found
# ═══════════════════════════════════════════════════════════════════════════


class TestMethodNotFound:
    def test_unknown_method_jsonrpc(self, endpoint, headers):
        """An unknown method via JSON-RPC must return spec-shape -32601."""
        url = endpoint.rstrip("/") + "/jsonRPC"
        payload = {
            "jsonrpc": "2.0",
            "method": "thisMethodDoesNotExist",
            "params": {},
            "id": 1,
        }
        resp = requests.post(url, json=payload, headers=headers)
        # Spec shape: HTTP 200, body has nested error.code/error.message
        assert resp.status_code == 200
        data = resp.json()
        assert "error" in data and isinstance(data["error"], dict)
        assert data["error"].get("code") == -32601
        assert data.get("id") == 1

    def test_unknown_method_rest_post(self, endpoint, headers):
        """An unknown method via REST POST returns an error.  POST to a
        non-REST URL falls through the JSON-RPC envelope handler so the
        body must be valid JSON-RPC; we send an empty object which lacks
        the required `method` field."""
        url = endpoint.rstrip("/") + "/thisMethodDoesNotExist"
        resp = requests.post(url, json={}, headers=headers)
        expect_error(resp, -32600, "INVALID_REQUEST", retryable=False)

    def test_unknown_method_in_envelope_on_any_path(self, endpoint, headers):
        url = endpoint.rstrip("/") + "/thisMethodDoesNotExist"
        payload = {"jsonrpc": "2.0", "method": "thisMethodDoesNotExist", "params": {}, "id": 3}
        resp = requests.post(url, json=payload, headers=headers)
        error = expect_error(resp, -32601, "METHOD_NOT_FOUND", retryable=False)
        assert resp.json()["id"] == 3
        assert "thisMethodDoesNotExist" in error["message"]

    def test_unknown_method_rest_get(self, endpoint, headers):
        """GET of an unknown path is refused before dispatch: HTTP 404 with
        the same error object every other answer uses."""
        url = endpoint.rstrip("/") + "/thisMethodDoesNotExist"
        resp = requests.get(url, headers=headers)
        expect_error(resp, -32601, "METHOD_NOT_FOUND", retryable=False, status=404)
        assert resp.json()["id"] is None


# ═══════════════════════════════════════════════════════════════════════════
#  6. /api-info
# ═══════════════════════════════════════════════════════════════════════════


class TestApiInfo:
    def test_methods_count_is_derived(self, endpoint, headers):
        resp = requests.get(endpoint.rstrip("/") + "/api-info", headers=headers)
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert "ok" not in data
        methods = data["methods"]
        assert isinstance(methods, list) and methods
        assert len(set(methods)) == len(methods), "method names must be unique"
        assert data["methods_count"] == len(methods)
        for name in (
            "getMasterchainInfo",
            "shards",
            "getShards",
            "getConfigParam",
            "sendBoc",
            "getAccountDelegations",
        ):
            assert name in methods

    def test_rest_get_routes_are_served_methods(self, endpoint, headers):
        data = requests.get(endpoint.rstrip("/") + "/api-info", headers=headers).json()
        methods = set(data["methods"])
        rest_get = data["endpoints"]["rest_get"]
        assert rest_get, data["endpoints"]
        for route in rest_get:
            assert route.startswith("/")
            assert route[1:] in methods, route
        assert data["endpoints"]["jsonrpc"] == "/jsonRPC"

    def test_admin_method_listed_only_when_served(self, endpoint, headers):
        """The admin consensus-status method is counted only when the operator
        exposes it; the count follows the list either way."""
        data = requests.get(endpoint.rstrip("/") + "/api-info", headers=headers).json()
        listed = "getNodeConsensusStatus" in data["methods"]
        resp = requests.post(
            endpoint.rstrip("/") + "/jsonRPC",
            json={"jsonrpc": "2.0", "method": "getNodeConsensusStatus", "params": {}, "id": 1},
            headers=headers,
        )
        body = resp.json()
        if listed:
            assert "error" not in body or body["error"]["code"] != -32601, body
        else:
            assert_error(body, -32601, "METHOD_NOT_FOUND")


# ═══════════════════════════════════════════════════════════════════════════
#  7. getVersion
# ═══════════════════════════════════════════════════════════════════════════

VERSION_MEMBERS = ["client", "commit", "commit_date", "rpc_api", "role"]


class TestGetVersion:
    def test_result_is_the_fixed_object(self, api_method_call):
        """Five members in a fixed order; the build values are well formed or
        null, and the answer does not depend on the route."""
        resp = api_method_call("getVersion")
        result = expect_result(resp)
        assert list(result) == VERSION_MEMBERS, result
        assert result["client"] == "tos"
        assert result["commit"] is None or COMMIT.fullmatch(result["commit"]), result
        assert result["commit_date"] is None or COMMIT_DATE.fullmatch(result["commit_date"]), result
        assert result["rpc_api"] is None
        assert result["role"] in ("node", "gateway")
        # The wire form has no whitespace between members.
        assert '"result":{"client":"tos","commit":' in resp.text
        assert ',"rpc_api":null,"role":"' in resp.text

    def test_role_and_build_values_are_the_expected_ones(self, api_method_call, expected_version):
        """The role and the build values are set by the entry point that
        started the answering process, so only a run that states what that
        process must answer can tell a wrong or missing value from a right
        one. Every selected route must give exactly the stated values."""
        result = expect_result(api_method_call("getVersion"))
        assert result == {
            "client": "tos",
            "commit": expected_version["commit"],
            "commit_date": expected_version["commit_date"],
            "rpc_api": None,
            "role": expected_version["role"],
        }

    def test_members_of_params_are_ignored(self, endpoint, headers):
        url = endpoint.rstrip("/") + "/jsonRPC"
        plain = requests.post(
            url, json={"jsonrpc": "2.0", "method": "getVersion", "id": 1}, headers=headers
        )
        extra = requests.post(
            url,
            json={"jsonrpc": "2.0", "method": "getVersion", "params": {"unexpected": 1}, "id": 1},
            headers=headers,
        )
        assert expect_result(plain) == expect_result(extra)
        assert plain.text == extra.text

    @pytest.mark.parametrize(
        ("params", "code", "reason"),
        [
            ([], -32602, "INVALID_ARGUMENT"),
            (["x"], -32602, "INVALID_ARGUMENT"),
            ("x", -32600, "INVALID_REQUEST"),
            (7, -32600, "INVALID_REQUEST"),
        ],
    )
    def test_params_that_are_not_an_object_are_refused(
        self, endpoint, headers, params, code, reason
    ):
        resp = requests.post(
            endpoint.rstrip("/") + "/jsonRPC",
            json={"jsonrpc": "2.0", "method": "getVersion", "params": params, "id": 1},
            headers=headers,
        )
        expect_error(resp, code, reason, retryable=False)

    def test_api_info_lists_the_name_and_none_of_the_values(self, endpoint, headers):
        version = expect_result(
            requests.post(
                endpoint.rstrip("/") + "/jsonRPC",
                json={"jsonrpc": "2.0", "method": "getVersion", "id": 1},
                headers=headers,
            )
        )
        info = requests.get(endpoint.rstrip("/") + "/api-info")
        assert info.status_code == 200, info.text
        data = info.json()
        assert "getVersion" in data["methods"]
        assert "/getVersion" in data["endpoints"]["rest_get"]
        for member in ("commit", "commit_date"):
            assert member not in data
            if version[member] is not None:
                assert version[member] not in info.text

    def test_refused_without_the_key_when_one_is_configured(self, endpoint, api_key):
        if not api_key:
            pytest.skip("the endpoint under test has no API key configured")
        resp = requests.post(
            endpoint.rstrip("/") + "/jsonRPC",
            json={"jsonrpc": "2.0", "method": "getVersion", "id": 1},
        )
        expect_error(resp, -32000, "UNAUTHORIZED", retryable=False, status=401)
        assert "commit" not in resp.text
