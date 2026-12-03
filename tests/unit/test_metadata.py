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

"""The FHIR metadata request: the configured FHIR CA is trusted, and a rejected agent
credential falls back to anonymous access (metadata is public under SMART)."""

from typing import Any, List

import pytest

from fhir_mcp_server import server as server_module
from fhir_mcp_server.utils import MetadataUnauthorized

STATEMENT = {"resourceType": "CapabilityStatement"}


@pytest.fixture
def calls(monkeypatch: pytest.MonkeyPatch) -> List[Any]:
    seen: List[Any] = []

    async def token() -> str:
        return "agent-fhir-token"

    async def fetch(url: str, access_token: str | None, verify: Any) -> dict:
        seen.append((access_token, verify))
        if access_token:
            raise MetadataUnauthorized("401")
        return STATEMENT

    monkeypatch.setattr(server_module, "get_metadata_access_token", token)
    monkeypatch.setattr(server_module, "get_capability_statement", fetch)
    return seen


async def test_rejected_credential_falls_back_to_anonymous_metadata(calls):
    assert await server_module.fetch_capability_statement() == STATEMENT
    assert [token for token, _ in calls] == ["agent-fhir-token", None]


async def test_metadata_uses_the_configured_fhir_ca(calls, monkeypatch):
    sentinel = object()
    monkeypatch.setattr(server_module, "fhir_tls", lambda configs: sentinel)
    await server_module.fetch_capability_statement()
    assert all(verify is sentinel for _, verify in calls)


async def test_other_metadata_failures_are_not_retried(monkeypatch):
    seen: List[Any] = []

    async def token() -> str:
        return "agent-fhir-token"

    async def fetch(url: str, access_token: str | None, verify: Any) -> dict:
        seen.append(access_token)
        raise ValueError("Unable to fetch FHIR metadata")

    monkeypatch.setattr(server_module, "get_metadata_access_token", token)
    monkeypatch.setattr(server_module, "get_capability_statement", fetch)
    with pytest.raises(ValueError):
        await server_module.fetch_capability_statement()
    assert seen == ["agent-fhir-token"]
