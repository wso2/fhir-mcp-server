# Copyright (c) 2026, WSO2 LLC. (https://www.wso2.com/) All Rights Reserved.

# WSO2 LLC. licenses this file to you under the Apache License,
# Version 2.0 (the "License"); you may not use this file except
# in compliance with the License.
# You may obtain a copy of the License at

# http://www.apache.org/licenses/LICENSE-2.0

# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied. See the License for the
# specific language governing permissions and limitations
# under the License.

"""Agent session bookkeeping: store keys, token refresh outcomes, link tickets, and
validation of the FHIR server's discovery and token responses."""

import time

from typing import Any, Callable, Dict
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest

from starlette.requests import Request

from fhir_mcp_server import fhir_connect as fhir_connect_module
from fhir_mcp_server.fhir_connect import (
    FhirConnect,
    FhirConnectError,
    FhirTokenUnavailable,
    _link_key,
    _session_key,
)
from fhir_mcp_server.oauth.types import ServerConfigs

TOKEN_URL = "https://ehr.example.com/token"


@pytest.fixture
def connect() -> FhirConnect:
    fc = FhirConnect(
        ServerConfigs(
            _env_file=None,
            server_client_id="ehr-app",
            server_base_url="https://ehr.example.com/fhir",
            server_authorize_url="https://ehr.example.com/authorize?tenant=demo",
            server_token_url=TOKEN_URL,
        )
    )
    return fc


def _record(**overrides: Any) -> Dict[str, Any]:
    record = {
        "access_token": "old",
        "refresh_token": "r1",
        "refresh_at": 0,
        "expires_at": time.time() + 600,
        "identity": "Patient/1",
        "tools": ["read"],
        "link_id": "link-1",
    }
    return {**record, **overrides}


def _token_endpoint(monkeypatch: pytest.MonkeyPatch, handler: Callable[[httpx2.Request], httpx2.Response]) -> None:
    """Route the module's HTTP calls to `handler`."""
    real = httpx2.AsyncClient

    def client(*args: Any, **kwargs: Any) -> httpx2.AsyncClient:
        kwargs.pop("verify", None)
        return real(*args, transport=httpx2.MockTransport(handler), **kwargs)

    monkeypatch.setattr(fhir_connect_module.httpx2, "AsyncClient", client)


# Store keys


def test_agent_keys_keep_the_client_and_subject_apart():
    assert _session_key("a:b", "c") != _session_key("a", "b:c")
    assert _link_key("a:b", "c") != _link_key("a", "b:c")
    assert _session_key("a", "b") != _link_key("a", "b")


# Refresh outcomes


async def test_refused_refresh_token_ends_the_link(connect, monkeypatch):
    _token_endpoint(monkeypatch, lambda request: httpx2.Response(400, json={"error": "invalid_grant"}))
    await connect._sessions.put(_session_key("agent", "agent"), _record(), 3600)

    assert await connect.user_token("agent", "agent") is None
    assert await connect.session("agent", "agent") is None


async def test_temporary_refresh_failure_keeps_the_link_and_a_valid_token(connect, monkeypatch):
    _token_endpoint(monkeypatch, lambda request: httpx2.Response(503, text="maintenance"))
    await connect._sessions.put(_session_key("agent", "agent"), _record(), 3600)

    assert await connect.user_token("agent", "agent") == "old", "the token still works"
    record = await connect.session("agent", "agent")
    assert record is not None and record["refresh_at"] > time.time(), "retried later, not on every call"


async def test_temporary_refresh_failure_with_an_expired_token_keeps_the_link(connect, monkeypatch):
    _token_endpoint(monkeypatch, lambda request: httpx2.Response(500, json={"error": "server_error"}))
    await connect._sessions.put(_session_key("agent", "agent"), _record(expires_at=time.time() - 1), 3600)

    with pytest.raises(FhirTokenUnavailable):
        await connect.user_token("agent", "agent")
    assert await connect.session("agent", "agent") is not None, "no new consent needed"


async def test_refresh_result_is_discarded_when_the_link_was_revoked_meanwhile(connect, monkeypatch):
    key = _session_key("agent", "agent")

    async def revoke_then_answer(form: Dict[str, str]) -> Dict[str, Any]:
        await connect._sessions.delete(key)  # the user revokes while the refresh runs
        return {"access_token": "new", "refresh_token": "r2", "expires_in": 3600}

    monkeypatch.setattr(connect, "_fhir_token_request", revoke_then_answer)
    await connect._sessions.put(key, _record(), 3600)

    assert await connect.user_token("agent", "agent") is None
    assert await connect.session("agent", "agent") is None, "the revoked link is not restored"


async def test_refresh_result_is_discarded_when_the_user_consented_again_meanwhile(connect, monkeypatch):
    key = _session_key("agent", "agent")

    async def relink_then_answer(form: Dict[str, str]) -> Dict[str, Any]:
        await connect._sessions.put(key, _record(access_token="relinked", tools=["read", "search"],
                                                 link_id="link-2", refresh_at=time.time() + 600), 3600)
        return {"access_token": "new", "refresh_token": "r2", "expires_in": 3600}

    monkeypatch.setattr(connect, "_fhir_token_request", relink_then_answer)
    await connect._sessions.put(key, _record(), 3600)

    assert await connect.user_token("agent", "agent") == "relinked"
    record = await connect.session("agent", "agent")
    assert record["tools"] == ["read", "search"] and record["link_id"] == "link-2"


async def test_refresh_keeps_the_agent_on_its_users_agents_page(connect, monkeypatch):
    async def answer(form: Dict[str, str]) -> Dict[str, Any]:
        return {"access_token": "new", "expires_in": 3600}

    monkeypatch.setattr(connect, "_fhir_token_request", answer)
    await connect._sessions.put(_session_key("agent", "agent"), _record(), 3600)

    assert await connect.user_token("agent", "agent") == "new"
    assert await connect._linked("Patient/1") == [{"client": "agent", "sub": "agent"}]


async def test_rejected_token_is_not_reused_when_the_refresh_fails_for_now(connect, monkeypatch):
    """After FHIR rejected the token, a passing refresh failure must not hand the same token
    out again (the retry would fail with a 401 and ask the user to sign in)."""
    _token_endpoint(monkeypatch, lambda request: httpx2.Response(503, text="maintenance"))
    await connect._sessions.put(_session_key("agent", "agent"), _record(refresh_at=time.time() + 600), 3600)

    assert await connect.expire_token("agent", "agent", access_token="old") is True
    with pytest.raises(FhirTokenUnavailable):
        await connect.user_token("agent", "agent")
    assert await connect.session("agent", "agent") is not None, "the link is kept"


async def test_expire_token_keeps_a_newer_token(connect):
    await connect._sessions.put(_session_key("agent", "agent"), _record(access_token="newer", refresh_at=1e12), 3600)

    assert await connect.expire_token("agent", "agent", access_token="older") is True
    assert (await connect.session("agent", "agent"))["refresh_at"] == 1e12, "the newer token is untouched"


# Link tickets


async def test_a_new_link_replaces_the_older_ticket(connect):
    first = await connect.connect_link("agent", "agent", None, ["fhir-read"], "read")
    second = await connect.connect_link("agent", "agent", None, ["fhir-read"], "search")
    old_ticket = parse_qs(urlsplit(first).query)["ticket"][0]
    new_ticket = parse_qs(urlsplit(second).query)["ticket"][0]

    assert await connect._sessions.get(f"ticket:{old_ticket}") is None
    await connect.cancel_link("agent", "agent")
    assert await connect._sessions.get(f"ticket:{new_ticket}") is None, "declining withdraws the live link"


async def test_token_user_must_match_the_linked_account(connect):
    await connect._sessions.put(_session_key("agent", "agent"), _record(), 3600)

    assert await connect.matches_token_user("agent", "agent", None)
    assert await connect.matches_token_user("agent", "agent", "https://ehr.example.com/fhir/Patient/1")
    assert not await connect.matches_token_user("agent", "agent", "Patient/2")
    assert await connect.matches_token_user("other", "other", "Patient/2"), "not linked yet"


# Sign-in redirect


async def test_authorize_url_keeps_its_own_query(connect):
    scope = {"type": "http", "method": "GET", "path": "/connect/agents", "headers": [], "query_string": b""}
    response = await connect._redirect_to_fhir(Request(scope), {"purpose": "manage"})
    location = urlsplit(response.headers["location"])
    query = parse_qs(location.query)

    assert location.path == "/authorize"
    assert query["tenant"] == ["demo"]
    assert query["response_type"] == ["code"]


# Response validation


@pytest.mark.parametrize(
    "response",
    [
        httpx2.Response(200, text="<html>maintenance</html>"),
        httpx2.Response(200, json=["not", "an", "object"]),
        httpx2.Response(200, json={"access_token": ""}),
        httpx2.Response(200, json={"access_token": "t", "expires_in": "soon"}),
        httpx2.Response(200, json={"access_token": "t", "expires_in": "NaN"}),
        httpx2.Response(200, content=b'{"access_token": "t", "expires_in": NaN}'),
        httpx2.Response(200, content=b'{"access_token": "t", "expires_in": Infinity}'),
        httpx2.Response(200, json={"access_token": "t", "expires_in": 0}),
        httpx2.Response(200, json={"access_token": "t", "expires_in": True}),
        httpx2.Response(200, json={"access_token": "t", "refresh_token": 42}),
        httpx2.Response(400, json=["error"]),
        httpx2.Response(400, text="Bad Request"),
    ],
    ids=["html", "array", "empty-token", "bad-expires-in", "nan-string", "nan", "infinity", "zero",
         "boolean", "bad-refresh-token", "array-error", "text-error"],
)
async def test_malformed_token_responses_are_controlled_errors(connect, monkeypatch, response):
    _token_endpoint(monkeypatch, lambda request: response)

    with pytest.raises(FhirConnectError):
        await connect._fhir_token_request({"grant_type": "refresh_token", "refresh_token": "r1"})


@pytest.mark.parametrize("lifetime", [3600, 1.5, "3600"], ids=["int", "float", "string"])
async def test_ordinary_token_lifetimes_are_accepted(connect, monkeypatch, lifetime):
    _token_endpoint(monkeypatch, lambda request: httpx2.Response(200, json={"access_token": "t", "expires_in": lifetime}))

    tokens = await connect._fhir_token_request({"grant_type": "refresh_token", "refresh_token": "r1"})
    assert tokens["access_token"] == "t"


async def test_token_error_keeps_the_oauth_error_code(connect, monkeypatch):
    _token_endpoint(monkeypatch, lambda request: httpx2.Response(400, json={"error": "invalid_grant"}))

    with pytest.raises(FhirConnectError) as error:
        await connect._fhir_token_request({"grant_type": "refresh_token", "refresh_token": "r1"})
    assert error.value.error == "invalid_grant"


@pytest.mark.parametrize(
    "response",
    [httpx2.Response(200, text="<html>maintenance</html>"), httpx2.Response(200, json=["x"])],
    ids=["html", "array"],
)
async def test_malformed_smart_discovery_is_a_controlled_error(monkeypatch, response):
    fc = FhirConnect(ServerConfigs(_env_file=None, server_client_id="ehr-app", server_base_url="https://ehr.example.com"))
    _token_endpoint(monkeypatch, lambda request: response)

    with pytest.raises(FhirConnectError):
        await fc._fhir()
    assert fc._fhir_endpoints is None, "nothing cached"
