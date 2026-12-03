# Copyright (c) 2025-2026, WSO2 LLC. (https://www.wso2.com/) All Rights Reserved.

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

import pytest
import os
from unittest.mock import patch
from fhir_mcp_server.oauth.types import (
    ConfigurationError,
    ServerConfigs,
)


class TestServerConfigs:
    """Test the ServerConfigs class."""

    def test_default_config(self):
        """Test default server configuration."""
        # Use empty environment and mock file loading to avoid loading existing config
        with patch.dict(os.environ, {}, clear=True):
            config = ServerConfigs(_env_file=None)
            
            assert config.mcp_host == "localhost"
            assert config.mcp_port == 8000
            assert config.mcp_server_url is None
            assert config.server_client_id == ""
            assert config.server_client_secret == ""
            assert config.server_scopes == ""
            assert config.server_base_url == ""
            assert config.mcp_request_timeout == 30
            assert config.fhir_sign_in is False

    def test_effective_server_url_default(self):
        """Test effective server URL with default values."""
        with patch.dict(os.environ, {}, clear=True):
            config = ServerConfigs(_env_file=None)
            assert config.effective_server_url == "http://localhost:8000"

    def test_effective_server_url_custom_host_port(self):
        """Test effective server URL with custom host and port."""
        with patch.dict(os.environ, {}, clear=True):
            config = ServerConfigs(mcp_host="0.0.0.0", mcp_port=9000, _env_file=None)
            assert config.effective_server_url == "http://0.0.0.0:9000"

    def test_effective_server_url_explicit(self):
        """Test effective server URL with explicit server_url."""
        with patch.dict(os.environ, {}, clear=True):
            config = ServerConfigs(mcp_server_url="https://my-server.com", _env_file=None)
            assert config.effective_server_url == "https://my-server.com"

    def test_config_with_server_values(self):
        """Test server configuration with server values."""
        with patch.dict(os.environ, {}, clear=True):
            config = ServerConfigs(
                server_client_id="test_client",
                server_base_url="https://example.com/fhir",
                mcp_request_timeout=120,
                _env_file=None
            )

            assert config.server_client_id == "test_client"
            assert config.server_base_url == "https://example.com/fhir"
            assert config.mcp_request_timeout == 120

    def test_default_authorization_settings(self):
        """MCP authorization defaults to resource-server mode with per-tool scopes."""
        with patch.dict(os.environ, {}, clear=True):
            config = ServerConfigs(_env_file=None)
            assert config.mcp_auth_mode == "resource_server"
            assert (config.mcp_read_scope, config.mcp_write_scope, config.mcp_delete_scope) == (
                "fhir-read", "fhir-write", "fhir-delete"
            )

    def test_effective_resource_url_defaults_to_mcp_endpoint(self):
        with patch.dict(os.environ, {}, clear=True):
            config = ServerConfigs(mcp_server_url="https://mcp.example.com/", _env_file=None)
            assert config.effective_resource_url == "https://mcp.example.com/mcp"

    def test_effective_resource_url_explicit(self):
        with patch.dict(os.environ, {}, clear=True):
            config = ServerConfigs(mcp_resource_url="https://mcp.example.com/fhir/mcp/", _env_file=None)
            assert config.effective_resource_url == "https://mcp.example.com/fhir/mcp"

    def test_fhir_sign_in_follows_the_client_id(self):
        with patch.dict(os.environ, {}, clear=True):
            assert ServerConfigs(_env_file=None).fhir_sign_in is False
            assert ServerConfigs(server_client_id="app", _env_file=None).fhir_sign_in is True

    def test_local_mode_without_any_sign_in_passes(self):
        with patch.dict(os.environ, {}, clear=True):
            ServerConfigs(mcp_auth_mode="disabled", _env_file=None).validate_for_startup()

    def test_allowed_hosts_and_origins_split(self):
        with patch.dict(os.environ, {}, clear=True):
            config = ServerConfigs(
                mcp_allowed_hosts="mcp.example.com, mcp.example.com:443",
                mcp_allowed_origins="https://app.example.com",
                _env_file=None,
            )
            assert config.allowed_hosts == ["mcp.example.com", "mcp.example.com:443"]
            assert config.allowed_origins == ["https://app.example.com"]

    def test_startup_requires_issuer_in_resource_server_mode(self):
        with patch.dict(os.environ, {}, clear=True):
            with pytest.raises(ConfigurationError, match="FHIR_MCP_IDP_ISSUER"):
                ServerConfigs(_env_file=None).validate_for_startup()
            ServerConfigs(mcp_auth_mode="disabled", _env_file=None).validate_for_startup()
            ServerConfigs(mcp_idp_issuer="https://idp.example.com", _env_file=None).validate_for_startup()

    def test_metadata_url_property(self):
        """Test metadata URL property."""
        with patch.dict(os.environ, {}, clear=True):
            config = ServerConfigs(server_base_url="https://custom.fhir.org/R4", _env_file=None)
            assert config.metadata_url == "https://custom.fhir.org/R4/metadata?_format=json"

    def test_metadata_url_with_trailing_slash(self):
        """Test metadata URL property with trailing slash."""
        with patch.dict(os.environ, {}, clear=True):
            config = ServerConfigs(server_base_url="https://custom.fhir.org/R4/", _env_file=None)
            assert config.metadata_url == "https://custom.fhir.org/R4/metadata?_format=json"

    def test_scopes_property_with_string(self):
        """Test scopes property with string scope."""
        with patch.dict(os.environ, {}, clear=True):
            config = ServerConfigs(server_scopes="read write admin", _env_file=None)
            assert config.scopes == ["read", "write", "admin"]

    def test_scopes_property_empty(self):
        """Test scopes property with empty scope."""
        with patch.dict(os.environ, {}, clear=True):
            config = ServerConfigs(server_scopes="", _env_file=None)
            assert config.scopes == []

    def test_scopes_property_with_extra_spaces(self):
        """Test scopes property with extra spaces."""
        with patch.dict(os.environ, {}, clear=True):
            config = ServerConfigs(server_scopes="  read   write   admin  ", _env_file=None)
            assert config.scopes == ["read", "write", "admin"]


class TestAgentSignInConfiguration:
    """FHIR_SERVER_CLIENT_ID set: users sign in at the FHIR server for the agents they link."""

    def test_requires_resource_server_mode(self):
        with patch.dict(os.environ, {}, clear=True):
            config = ServerConfigs(
                mcp_auth_mode="disabled", server_client_id="a", server_scopes="openid fhirUser", _env_file=None
            )
            with pytest.raises(ConfigurationError, match="FHIR_MCP_AUTH_MODE=resource_server"):
                config.validate_for_startup()

    def test_requires_openid_scope(self):
        with patch.dict(os.environ, {}, clear=True):
            config = ServerConfigs(
                mcp_idp_issuer="https://idp.example.com", server_client_id="a", server_scopes="patient/*.read",
                _env_file=None,
            )
            with pytest.raises(ConfigurationError, match="openid"):
                config.validate_for_startup()

    def test_requires_fhir_user_scope(self):
        with patch.dict(os.environ, {}, clear=True):
            config = ServerConfigs(
                mcp_idp_issuer="https://idp.example.com", server_client_id="a",
                server_scopes="openid launch/patient patient/*.read", _env_file=None,
            )
            with pytest.raises(ConfigurationError, match="missing: fhirUser"):
                config.validate_for_startup()

    def test_complete_configuration_passes(self):
        with patch.dict(os.environ, {}, clear=True):
            ServerConfigs(
                mcp_idp_issuer="https://idp.example.com", server_client_id="a", server_scopes="openid fhirUser",
                _env_file=None,
            ).validate_for_startup()


class TestAllowedOrigins:
    def test_origins_without_hosts_stop_startup(self):
        with patch.dict(os.environ, {"FHIR_MCP_AUTH_MODE": "disabled"}, clear=True):
            config = ServerConfigs(mcp_allowed_origins="https://app.example.com", _env_file=None)
            with pytest.raises(ConfigurationError, match="FHIR_MCP_ALLOWED_HOSTS is empty"):
                config.validate_for_startup()

    @pytest.mark.parametrize(
        "values",
        [{}, {"mcp_allowed_hosts": "mcp.example.com"},
         {"mcp_allowed_hosts": "mcp.example.com", "mcp_allowed_origins": "https://app.example.com"}],
        ids=["neither", "hosts-only", "both"],
    )
    def test_other_combinations_pass(self, values):
        with patch.dict(os.environ, {"FHIR_MCP_AUTH_MODE": "disabled"}, clear=True):
            ServerConfigs(_env_file=None, **values).validate_for_startup()


class TestRemovedSettings:
    """Settings removed in this version stop startup with a migration hint, from the
    environment or from .env, instead of being silently ignored."""

    BASE = {"FHIR_MCP_IDP_ISSUER": "https://idp.example.com"}

    @pytest.mark.parametrize(
        "name, value, hint",
        [
            ("FHIR_SERVER_ACCESS_TOKEN", "abc", "FHIR_SERVER_CLIENT_ID"),
            ("FHIR_SERVER_DISABLE_AUTHORIZATION", "true", "FHIR_MCP_AUTH_MODE=disabled"),
            ("FHIR_SERVER_DISABLE_AUTHORIZATION", "false", "FHIR_MCP_AUTH_MODE=disabled"),
        ],
    )
    def test_removed_setting_in_the_environment_stops_startup(self, name, value, hint):
        with patch.dict(os.environ, {**self.BASE, name: value}, clear=True):
            with pytest.raises(ConfigurationError, match=f"{name} is no longer supported") as error:
                ServerConfigs(_env_file=None).validate_for_startup()
        assert hint in str(error.value)

    def test_removed_setting_in_the_env_file_stops_startup(self, tmp_path):
        env_file = tmp_path / ".env"
        env_file.write_text("FHIR_SERVER_ACCESS_TOKEN=abc\n", encoding="utf-8")
        with patch.dict(os.environ, self.BASE, clear=True):
            with pytest.raises(ConfigurationError, match="FHIR_SERVER_ACCESS_TOKEN is no longer supported"):
                ServerConfigs(_env_file=env_file).validate_for_startup()

    def test_without_removed_settings_startup_passes(self):
        with patch.dict(os.environ, self.BASE, clear=True):
            ServerConfigs(_env_file=None).validate_for_startup()
