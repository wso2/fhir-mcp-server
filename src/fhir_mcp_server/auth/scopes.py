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

"""Per-tool scopes.

The SDK enforces one scope set for the whole MCP endpoint. Tools here need
different scopes (reading vs. changing vs. deleting FHIR data), so a tool call
whose token lacks the tool's scope is answered with HTTP 403
`insufficient_scope` naming the missing scope, as the MCP authorization
specification describes for step-up authorization.
"""

import json
import logging

from typing import Dict, List

from mcp.server.transport_security import DEFAULT_MAX_REQUEST_BODY_SIZE
from starlette.responses import Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from fhir_mcp_server.oauth.types import ServerConfigs

logger: logging.Logger = logging.getLogger(__name__)

READ_TOOLS = ("get_capabilities", "search", "read", "get_user")
WRITE_TOOLS = ("create", "update")
DELETE_TOOLS = ("delete",)


def tool_scopes(configs: ServerConfigs) -> Dict[str, str]:
    """The scope each tool requires."""
    scopes: Dict[str, str] = {}
    scopes.update({tool: configs.mcp_read_scope for tool in READ_TOOLS})
    scopes.update({tool: configs.mcp_write_scope for tool in WRITE_TOOLS})
    scopes.update({tool: configs.mcp_delete_scope for tool in DELETE_TOOLS})
    return scopes


def _called_tools(body: bytes) -> List[str]:
    """Names of the tools a JSON-RPC request body calls, if any."""
    try:
        payload = json.loads(body)
    except ValueError:
        return []
    messages = payload if isinstance(payload, list) else [payload]
    names = []
    for message in messages:
        if isinstance(message, dict) and message.get("method") == "tools/call":
            params = message.get("params") or {}
            if isinstance(params, dict) and isinstance(params.get("name"), str):
                names.append(params["name"])
    return names


class ScopeChallengeMiddleware:
    """ASGI middleware, outermost: adds `scope="..."` to the SDK's 401 challenge.

    The MCP authorization spec (Scope Selection Strategy) says servers SHOULD name the
    scopes to request in `WWW-Authenticate`, and clients use them before falling back
    to `scopes_supported`. The SDK's challenge carries only `resource_metadata`.
    """

    def __init__(self, app: ASGIApp, scopes: str) -> None:
        self.app = app
        self.scopes = scopes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_scope(message: Message) -> None:
            if message["type"] == "http.response.start" and message.get("status") == 401:
                headers = []
                for name, value in message.get("headers", []):
                    if name.lower() == b"www-authenticate" and b"scope=" not in value:
                        value = value + f', scope="{self.scopes}"'.encode()
                    headers.append((name, value))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_scope)


class ToolScopeMiddleware:
    """ASGI middleware, placed after the SDK's bearer authentication."""

    def __init__(
        self,
        app: ASGIApp,
        scopes: Dict[str, str],
        resource_metadata_url: str,
        max_body_size: int = DEFAULT_MAX_REQUEST_BODY_SIZE,
    ) -> None:
        self.app = app
        self.scopes = scopes
        self.resource_metadata_url = resource_metadata_url
        # The body is read here, before the SDK's transport applies its own limit, so the
        # same limit applies here: a larger body is refused before it is held in memory.
        self.max_body_size = max_body_size

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        auth = scope.get("auth")
        authenticated = getattr(scope.get("user"), "is_authenticated", False)
        if scope["type"] != "http" or scope.get("method") != "POST" or auth is None or not authenticated:
            # Unauthenticated requests are answered 401 by the SDK's RequireAuthMiddleware.
            await self.app(scope, receive, send)
            return

        for name, value in scope.get("headers", []):
            if name == b"content-length":
                try:
                    declared = int(value)
                except ValueError:
                    continue
                if declared > self.max_body_size:
                    await Response("Request body too large", status_code=413)(scope, receive, send)
                    return

        messages: List[Message] = []
        body = bytearray()
        while True:
            message = await receive()
            messages.append(message)
            if message["type"] != "http.request":
                break
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > self.max_body_size:
                # The same answer as the SDK's RequestBodyLimitMiddleware.
                await Response("Request body too large", status_code=413)(scope, receive, send)
                return
            body.extend(chunk)
            if not message.get("more_body"):
                break

        missing = sorted(
            {
                self.scopes[name]
                for name in _called_tools(bytes(body))
                if name in self.scopes and self.scopes[name] not in auth.scopes
            }
        )
        # 403 invites the client to sign in again for the missing scope (step-up).
        if missing:
            logger.info("Rejected tool call: token lacks scope(s) %s", " ".join(missing))
            await self._insufficient_scope(send, " ".join(missing))
            return

        async def replay() -> Message:
            return messages.pop(0) if messages else await receive()

        await self.app(scope, replay, send)

    async def _insufficient_scope(self, send: Send, required: str) -> None:
        description = f"This tool requires the scope: {required}"
        challenge = (
            f'Bearer error="insufficient_scope", scope="{required}", '
            f'resource_metadata="{self.resource_metadata_url}", error_description="{description}"'
        )
        body = json.dumps({"error": "insufficient_scope", "error_description": description}).encode()
        await send(
            {
                "type": "http.response.start",
                "status": 403,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                    (b"www-authenticate", challenge.encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})
