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

"""FHIR token refreshes lock per agent session: one slow refresh does not hold up
other agents, and concurrent calls for the same agent still refresh only once."""

import gc

from typing import Any, Dict, List

import anyio
import pytest

from fhir_mcp_server.fhir_connect import FhirConnect, _session_key
from fhir_mcp_server.oauth.types import ServerConfigs


def _expired(refresh_token: str) -> Dict[str, Any]:
    return {"access_token": "old", "refresh_token": refresh_token, "refresh_at": 0, "expires_at": 0}


@pytest.fixture
async def connect() -> FhirConnect:
    fc = FhirConnect(ServerConfigs(_env_file=None, server_client_id="ehr-app"))
    await fc._sessions.put(_session_key("slow-agent", "slow-agent"), _expired("slow"), 3600)
    await fc._sessions.put(_session_key("fast-agent", "fast-agent"), _expired("fast"), 3600)
    return fc


def _stub_refresh(fc: FhirConnect, slow_release: anyio.Event, calls: List[str]) -> None:
    async def token_request(form: Dict[str, str]) -> Dict[str, Any]:
        calls.append(form["refresh_token"])
        if form["refresh_token"] == "slow":
            await slow_release.wait()  # a token endpoint that hangs
        return {"access_token": f"new-{form['refresh_token']}"}

    async def save(client: str, sub: str, tokens: Dict[str, Any], record: Dict[str, Any]) -> str:
        key = _session_key(client, sub)
        await fc._sessions.put(key, {**record, "access_token": tokens["access_token"], "refresh_at": 1e12}, 3600)
        return tokens["access_token"]

    fc._fhir_token_request = token_request  # type: ignore[method-assign]
    fc._save_session = save  # type: ignore[method-assign]


async def test_a_slow_refresh_does_not_block_other_agents(connect):
    release, calls = anyio.Event(), []
    _stub_refresh(connect, release, calls)
    results: Dict[str, str | None] = {}

    async def refresh(agent: str) -> None:
        results[agent] = await connect.user_token(agent, agent)

    async with anyio.create_task_group() as tg:
        tg.start_soon(refresh, "slow-agent")
        await anyio.sleep(0.05)  # the slow refresh now holds its lock
        with anyio.fail_after(2):
            await refresh("fast-agent")
        assert results == {"fast-agent": "new-fast"}, "the other agent refreshed while the slow one waited"
        release.set()

    assert results["slow-agent"] == "new-slow"


async def test_concurrent_calls_for_one_agent_refresh_once(connect):
    release, calls = anyio.Event(), []
    _stub_refresh(connect, release, calls)
    tokens: List[str | None] = []

    async def refresh() -> None:
        tokens.append(await connect.user_token("slow-agent", "slow-agent"))

    async with anyio.create_task_group() as tg:
        for _ in range(3):
            tg.start_soon(refresh)
        await anyio.sleep(0.05)
        release.set()

    assert calls == ["slow"], "one refresh; the other calls waited for it"
    assert tokens == ["new-slow"] * 3


async def test_locks_are_not_kept_after_the_refresh(connect):
    release, calls = anyio.Event(), []
    release.set()
    _stub_refresh(connect, release, calls)
    await connect.user_token("fast-agent", "fast-agent")
    gc.collect()
    assert len(connect._refresh_locks) == 0
