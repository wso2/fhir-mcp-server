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

"""IdP discovery and issuer checks, and the request body limit of the per-tool scope check."""

import json

from types import SimpleNamespace
from typing import Any, Dict, List

import pytest

from fhir_mcp_server.auth.scopes import ToolScopeMiddleware
from fhir_mcp_server.auth.verifiers import IdpTokenVerifier, discovery_urls
from fhir_mcp_server.oauth.types import ServerConfigs


# Discovery and issuer


def test_rfc8414_metadata_url_puts_the_well_known_segment_before_the_issuer_path():
    assert discovery_urls("https://idp.example/tenant") == [
        "https://idp.example/.well-known/oauth-authorization-server/tenant",
        "https://idp.example/tenant/.well-known/openid-configuration",
        "https://idp.example/tenant/.well-known/oauth-authorization-server",
    ]


def test_issuer_without_a_path_has_two_locations():
    assert discovery_urls("https://idp.example") == [
        "https://idp.example/.well-known/oauth-authorization-server",
        "https://idp.example/.well-known/openid-configuration",
    ]


@pytest.mark.parametrize(
    "configured, token_issuer, accepted",
    [
        ("https://idp.example", "https://idp.example", True),
        ("https://idp.example", "https://idp.example/", False),
        ("https://idp.example/", "https://idp.example", False),
        ("https://idp.example/", "https://idp.example/", True),
    ],
)
def test_token_issuer_must_match_exactly(configured, token_issuer, accepted):
    verifier = IdpTokenVerifier(ServerConfigs(_env_file=None, mcp_idp_issuer=configured))
    claims = {"iss": token_issuer, "aud": verifier.resource, "sub": "agent", "exp": 9999999999}
    assert (verifier._access_token("t", claims) is not None) is accepted


# Request body limit


def _scope(content_length: int | None = None) -> Dict[str, Any]:
    headers = [] if content_length is None else [(b"content-length", str(content_length).encode())]
    return {
        "type": "http",
        "method": "POST",
        "path": "/mcp",
        "headers": headers,
        "auth": SimpleNamespace(scopes=["fhir-read"]),
        "user": SimpleNamespace(is_authenticated=True),
    }


async def _run(scope: Dict[str, Any], chunks: List[bytes], limit: int) -> tuple[int, bool, int]:
    """Send the body in chunks; returns (status, whether the app ran, chunks read)."""
    reached = []
    read = []
    sent: List[Dict[str, Any]] = []

    async def app(scope: Any, receive: Any, send: Any) -> None:
        reached.append(True)
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    async def receive() -> Dict[str, Any]:
        index = len(read)
        read.append(index)
        return {"type": "http.request", "body": chunks[index], "more_body": index < len(chunks) - 1}

    async def send(message: Dict[str, Any]) -> None:
        sent.append(message)

    middleware = ToolScopeMiddleware(app, {"read": "fhir-read"}, "https://mcp/.well-known/x", max_body_size=limit)
    await middleware(scope, receive, send)
    return sent[0]["status"], bool(reached), len(read)


async def test_body_over_the_limit_is_refused_before_it_is_all_read():
    status, reached, read = await _run(_scope(), [b"x" * 60, b"x" * 60, b"x" * 60], limit=100)
    assert status == 413 and not reached
    assert read == 2, "stops at the chunk that crosses the limit"


async def test_declared_length_over_the_limit_is_refused_without_reading():
    status, reached, read = await _run(_scope(content_length=500), [b"x" * 500], limit=100)
    assert status == 413 and not reached and read == 0


async def test_body_within_the_limit_reaches_the_app():
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read"}}).encode()
    status, reached, _ = await _run(_scope(), [body], limit=len(body))
    assert status == 200 and reached
