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

"""call_fhir: a rejected token is refreshed and the request retried once; the FHIR
server's 401 and 403 become OperationOutcomes that say what happened."""

from typing import Any, List

import pytest

from fhirpy.base.exceptions import AuthorizationError, ForbiddenError, OperationOutcome
from mcp.server.auth.provider import AccessToken

from fhir_mcp_server import server as server_module
from fhir_mcp_server.backend_auth import BackendAuthError
from fhir_mcp_server.fhir_connect import FhirTokenUnavailable

AGENT = AccessToken(token="mcp-token", client_id="agent-1", scopes=["fhir_read"], subject="agent-1")


@pytest.fixture
def setup(monkeypatch: pytest.MonkeyPatch) -> List[Any]:
    """Agent sign-in on, with a fake client; returns the (sub, client) pairs whose token expired."""
    expired: List[Any] = []
    monkeypatch.setattr(server_module.configs, "server_client_id", "fhir-app")
    monkeypatch.setattr(server_module, "get_access_token", lambda: AGENT)

    async def fake_client() -> tuple[object, str]:
        return object(), "fhir-token-1"

    async def expire_token(sub: str, client_id: str = "", access_token: str | None = None) -> bool:
        expired.append((sub, client_id, access_token))
        return True

    async def allows(sub: str, client_id: str, tool: str) -> bool:
        return True

    monkeypatch.setattr(server_module, "get_fhir_client_and_token", fake_client)
    monkeypatch.setattr(server_module.fhir_connect, "expire_token", expire_token)
    monkeypatch.setattr(server_module.fhir_connect, "allows", allows)
    return expired


def failing(*errors: Exception) -> Any:
    """An operation that raises the given errors in turn, then returns 'ok'."""
    calls: List[int] = []

    async def operation(client: object) -> str:
        calls.append(1)
        if len(calls) <= len(errors):
            raise errors[len(calls) - 1]
        return "ok"

    operation.calls = calls  # type: ignore[attr-defined]
    return operation


async def test_rejected_token_is_expired_and_retried_once(setup):
    operation = failing(AuthorizationError(""))

    assert await server_module.call_fhir(operation) == "ok"
    assert setup == [("agent-1", "agent-1", "fhir-token-1")], "only the rejected token is expired"
    assert len(operation.calls) == 2


async def test_second_rejection_reports_the_401(setup):
    operation = failing(AuthorizationError(""), AuthorizationError(""))

    with pytest.raises(OperationOutcome) as error:
        await server_module.call_fhir(operation)

    issue = error.value.resource["issue"][0]
    assert issue["code"] == "login" and "HTTP 401" in issue["diagnostics"]
    assert len(operation.calls) == 2, "only one retry"


async def test_session_lost_on_retry_reports_the_401(setup, monkeypatch):
    """The refresh failed, so the session ended: the retry has no token to use."""
    calls: List[int] = []

    async def client_then_none() -> tuple[object, str]:
        calls.append(1)
        if len(calls) > 1:
            raise BackendAuthError("No user has linked this agent")
        return object(), "fhir-token-1"

    monkeypatch.setattr(server_module, "get_fhir_client_and_token", client_then_none)

    with pytest.raises(OperationOutcome) as error:
        await server_module.call_fhir(failing(AuthorizationError("")))
    assert error.value.resource["issue"][0]["code"] == "login"


async def test_forbidden_is_reported_without_retry(setup):
    operation = failing(ForbiddenError(""))

    with pytest.raises(OperationOutcome) as error:
        await server_module.call_fhir(operation)

    issue = error.value.resource["issue"][0]
    assert issue["code"] == "forbidden" and "HTTP 403" in issue["diagnostics"]
    assert setup == [] and len(operation.calls) == 1


async def test_no_retry_without_fhir_sign_in(setup, monkeypatch):
    monkeypatch.setattr(server_module.configs, "server_client_id", "")
    operation = failing(AuthorizationError(""))

    with pytest.raises(OperationOutcome):
        await server_module.call_fhir(operation)
    assert setup == [] and len(operation.calls) == 1


async def test_no_credential_on_the_first_attempt_reports_login_without_sending(setup, monkeypatch):
    """The link ended after the access check: nothing is sent, and the user is told to sign in."""

    async def no_credential() -> tuple[object, str]:
        raise BackendAuthError("No user has linked this agent")

    monkeypatch.setattr(server_module, "get_fhir_client_and_token", no_credential)
    operation = failing()

    with pytest.raises(OperationOutcome) as error:
        await server_module.call_fhir(operation, tool="read")
    assert error.value.resource["issue"][0]["code"] == "login"
    assert operation.calls == [], "nothing was sent"


async def test_refresh_unavailable_reports_a_transient_error(setup, monkeypatch):
    async def unavailable() -> tuple[object, str]:
        raise FhirTokenUnavailable("token endpoint timed out")

    monkeypatch.setattr(server_module, "get_fhir_client_and_token", unavailable)

    with pytest.raises(OperationOutcome) as error:
        await server_module.call_fhir(failing(), tool="read")
    assert error.value.resource["issue"][0]["code"] == "transient"


def grant_removed_after(checks: int) -> Any:
    """`allows` that answers yes `checks` times, then no: the user removed the tool."""
    seen: List[int] = []

    async def allows(sub: str, client_id: str, tool: str) -> bool:
        seen.append(1)
        return len(seen) <= checks

    return allows


async def test_no_retry_after_the_tool_was_removed(setup, monkeypatch):
    """The user removed the tool while the first attempt was in flight: the retry is a new
    request, so it needs the grant to still be there."""
    monkeypatch.setattr(server_module.fhir_connect, "allows", grant_removed_after(1))
    operation = failing(AuthorizationError(""))

    with pytest.raises(OperationOutcome) as error:
        await server_module.call_fhir(operation, tool="read")
    issue = error.value.resource["issue"][0]
    assert issue["code"] == "forbidden" and "'read'" in issue["diagnostics"]
    assert len(operation.calls) == 1, "not retried"


async def test_grant_is_checked_after_the_retry_credential_is_obtained(setup, monkeypatch):
    """Getting the retry's credential can wait on a refresh, during which the user may
    re-consent without the tool: the grant is checked after that wait, before sending."""
    monkeypatch.setattr(server_module.fhir_connect, "allows", grant_removed_after(1))
    order: List[str] = []

    async def client_then_record() -> tuple[object, str]:
        order.append("credential")
        return object(), "fhir-token-1"

    real_allowed = server_module.tool_still_allowed

    async def allowed_then_record(tool: str) -> bool:
        order.append("grant")
        return await real_allowed(tool)

    monkeypatch.setattr(server_module, "get_fhir_client_and_token", client_then_record)
    monkeypatch.setattr(server_module, "tool_still_allowed", allowed_then_record)

    with pytest.raises(OperationOutcome):
        await server_module.call_fhir(failing(AuthorizationError("")), tool="read")
    assert order == ["credential", "grant", "credential", "grant"]


async def test_tool_removed_while_waiting_for_the_first_credential_sends_nothing(setup, monkeypatch):
    monkeypatch.setattr(server_module.fhir_connect, "allows", grant_removed_after(0))
    operation = failing()

    with pytest.raises(OperationOutcome) as error:
        await server_module.call_fhir(operation, tool="read")
    assert error.value.resource["issue"][0]["code"] == "forbidden"
    assert operation.calls == [], "nothing was sent"
