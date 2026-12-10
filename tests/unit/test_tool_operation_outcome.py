"""A FHIR OperationOutcome error is returned to the client as a dictionary."""

from unittest.mock import AsyncMock, Mock, patch

import pytest
from fhirpy.base.exceptions import OperationOutcome
from mcp.server.fastmcp import FastMCP

from fhir_mcp_server.server import register_mcp_tools

OUTCOME = {
    "resourceType": "OperationOutcome",
    "issue": [{"severity": "error", "code": "invalid", "diagnostics": "type mismatch"}],
}


def _client_raising_outcome() -> Mock:
    resource = Mock()
    resource.execute = AsyncMock(side_effect=OperationOutcome(resource=OUTCOME))
    client = Mock()
    client.resource = Mock(return_value=resource)
    return client


@pytest.mark.asyncio
async def test_create_returns_the_operation_outcome_dict():
    mcp = FastMCP("test")
    register_mcp_tools(mcp)
    with patch(
        "fhir_mcp_server.server.get_async_fhir_client",
        AsyncMock(return_value=_client_raising_outcome()),
    ):
        _, structured = await mcp.call_tool(
            "create",
            {"type": "Patient", "payload": {"resourceType": "Observation"}},
        )
    assert structured["result"] == OUTCOME
