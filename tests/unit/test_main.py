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

"""The command line exits with status 1 when the server cannot start, so Docker,
Kubernetes and systemd see the failure."""

from unittest.mock import patch

from click.testing import CliRunner

from fhir_mcp_server import server as server_module
from fhir_mcp_server.oauth.types import ConfigurationError, ServerConfigs


def _invoke() -> int:
    return CliRunner().invoke(server_module.main, ["--transport", "streamable-http"]).exit_code


def test_invalid_configuration_exits_with_status_1():
    with patch.object(ServerConfigs, "validate_for_startup", side_effect=ConfigurationError("bad")):
        assert _invoke() == 1


def test_startup_crash_exits_with_status_1():
    with patch.object(ServerConfigs, "validate_for_startup"), patch.object(
        server_module, "configure_mcp_server", side_effect=RuntimeError("boom")
    ):
        assert _invoke() == 1


def test_clean_shutdown_exits_with_status_0():
    with patch.object(ServerConfigs, "validate_for_startup"), patch.object(
        server_module, "configure_mcp_server"
    ), patch.object(server_module, "register_mcp_tools"), patch.object(
        server_module, "build_http_app"
    ), patch.object(server_module.uvicorn, "run"):
        assert _invoke() == 0
