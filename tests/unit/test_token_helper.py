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

"""examples/agents/token_helper.py: the cached token is private and reused only for the
same agent settings."""

import importlib.util
import json
import os
import stat
import sys
import time

from pathlib import Path
from typing import Any, List

import pytest

HELPER = Path(__file__).resolve().parents[2] / "examples" / "agents" / "token_helper.py"


@pytest.fixture
def helper(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    config = tmp_path / "agent.json"
    monkeypatch.setenv("FHIR_AGENT_CONFIG", str(config))
    spec = importlib.util.spec_from_file_location("token_helper_under_test", HELPER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    fetched: List[dict] = []

    def fetch_token(cfg: dict) -> dict:
        fetched.append(cfg)
        return {"access_token": f"token-{len(fetched)}", "expires_at": time.time() + 3600}

    monkeypatch.setattr(module, "fetch_token", fetch_token)
    module.fetched = fetched
    module.write_config = lambda **values: config.write_text(json.dumps({
        "client_id": "agent-a", "client_secret": "s", "token_endpoint": "https://idp/token",
        "resource": "http://localhost:8000/mcp", "scope": "fhir-read", **values,
    }))
    return module


def test_token_is_reused_for_the_same_settings(helper, capsys):
    helper.write_config()
    helper.main()
    helper.main()
    assert len(helper.fetched) == 1
    assert "token-1" in capsys.readouterr().out.splitlines()[-1]


@pytest.mark.parametrize(
    "change",
    [{"client_id": "agent-b"}, {"token_endpoint": "https://other/token"},
     {"resource": "https://mcp.example/mcp"}, {"scope": "fhir-read fhir-write"}],
    ids=["client_id", "token_endpoint", "resource", "scope"],
)
def test_token_is_fetched_again_for_other_settings(helper, capsys, change):
    helper.write_config()
    helper.main()
    helper.write_config(**change)
    helper.main()
    assert len(helper.fetched) == 2
    assert "token-2" in capsys.readouterr().out.splitlines()[-1]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file permissions")
def test_cache_is_readable_by_its_owner_only(helper):
    helper.write_config()
    helper.CACHE.write_text("{}")
    os.chmod(helper.CACHE, 0o644)  # an existing cache with wider permissions
    helper.main()
    assert stat.S_IMODE(helper.CACHE.stat().st_mode) == 0o600
