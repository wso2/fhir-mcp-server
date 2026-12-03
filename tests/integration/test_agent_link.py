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

"""Linking an agent to its user (FHIR_SERVER_CLIENT_ID is set).

An agent calls with its own MCP token from the IdP stub. On the first FHIR call
the server asks the client to open a link (URL-mode elicitation). Following it in
a "browser" shows the consent page, where the user chooses the agent's tools,
then signs in at the SMART stub. The server keeps the user's FHIR token and the
chosen tools in the agent's session, and later calls use them.
"""

import re
import time

from contextlib import contextmanager
from types import SimpleNamespace
from typing import Any, Iterator, List
from unittest.mock import patch
from urllib.parse import urlsplit

import httpx2
import pytest

from mcp.client import InputRequiredRoundsExceededError
from mcp.shared.exceptions import UrlElicitationRequiredError
from mcp_types import ElicitResult

from fhir_mcp_server import fhir_connect as fhir_connect_module
from fhir_mcp_server import server as server_module
from fhir_mcp_server.fhir_connect import AGENTS_PATH, CONNECT_PATH, REVOKE_PATH
from fhir_mcp_server.oauth.types import ConfigurationError, ServerConfigs
from tests.integration.mcp_client import LEGACY, MODERN, connect
from tests.integration.stubs.smart_auth_stub import EHR_CLIENT, SmartAuthStub


@pytest.fixture
def smart_auth() -> Iterator[SmartAuthStub]:
    stub = SmartAuthStub()
    stub.start()
    try:
        yield stub
    finally:
        stub.stop()


@pytest.fixture
def serve_federated(serve_with_idp, smart_auth):
    # The FHIR sign-in names the same person as the IdP stub's default MCP token.
    smart_auth.fhir_user = "Practitioner/practitioner-1"

    @contextmanager
    def serve(scopes: str = "openid fhirUser user/Patient.read") -> Iterator[str]:
        with serve_with_idp(
            server_client_id=EHR_CLIENT[0],
            server_client_secret=EHR_CLIENT[1],
            server_authorize_url=f"{smart_auth.base_url}/authorize",
            server_token_url=f"{smart_auth.base_url}/token",
            server_scopes=scopes,
        ) as url:
            yield url

    return serve


def mcp_token(idp_stub, url: str, sub: str = "user-1") -> str:
    return idp_stub.token(url, "fhir-read", sub=sub)


def agent_token(idp_stub, url: str, scope: str = "fhir-read", agent: str = "agent-1") -> str:
    """A client credentials token: it names only the agent (no user, no fhirUser)."""
    return idp_stub.token(url, scope, sub=agent, client_id=agent, fhirUser=None)


def _form(page: str) -> tuple[str, List[str]]:
    ticket = re.search(r"name='ticket' value='([^']+)'", page)
    assert ticket, "the consent page carries the ticket"
    return ticket.group(1), re.findall(r"name='tools' value='([^']+)'", page)


def _csrf(page: str) -> str:
    csrf = re.search(r"name='csrf' value='([^']+)'", page)
    assert csrf, "the consent page carries a CSRF token"
    return csrf.group(1)


async def consent(browser: httpx2.AsyncClient, link: str, tools: List[str] | None = None) -> httpx2.Response:
    """Open the link, choose tools (all offered ones by default) and submit."""
    page = await browser.get(link)
    if page.status_code != 200:
        return page
    ticket, offered = _form(page.text)
    origin = "{0.scheme}://{0.netloc}".format(urlsplit(link))
    chosen = offered if tools is None else tools
    return await browser.post(
        f"{origin}{CONNECT_PATH}",
        data={"ticket": ticket, "csrf": _csrf(page.text), "tools": chosen},
        headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"},
    )


async def open_in_browser(link: str, tools: List[str] | None = None) -> httpx2.Response:
    """Follow the link through the consent page and the FHIR sign-in, as a browser would."""
    async with httpx2.AsyncClient(follow_redirects=True, timeout=30) as browser:
        return await consent(browser, link, tools)


class BrowserCallback:
    """Client elicitation handler that completes the link before accepting."""

    def __init__(self, tools: List[str] | None = None) -> None:
        self.tools = tools
        self.links: List[str] = []
        self.responses: List[httpx2.Response] = []

    async def __call__(self, context: Any, params: Any) -> ElicitResult:
        assert params.mode == "url"
        self.links.append(params.url)
        self.responses.append(await open_in_browser(params.url, self.tools))
        return ElicitResult(action="accept")


async def test_first_call_asks_to_link_then_uses_the_users_fhir_token(
    serve_federated, idp_stub, smart_auth, fhir_stub
):
    callback = BrowserCallback()
    with serve_federated() as url:
        async with connect(url, MODERN, token=mcp_token(idp_stub, url), elicitation_callback=callback) as session:
            first = await session.call_tool("read", {"type": "Patient", "id": "123"})
            second = await session.call_tool("read", {"type": "Patient", "id": "123"})

    assert first.text["id"] == "123" and second.text["id"] == "123"
    assert len(callback.links) == 1, "only the first call should ask the user to link the agent"
    assert "/connect/fhir?ticket=" in callback.links[0]
    assert callback.responses[0].status_code == 200
    assert [r.authorization for r in fhir_stub.requests] == ["Bearer ehr-user-token-1"] * 2

    sign_in = smart_auth.authorize_requests[0]
    assert sign_in["client_id"] == EHR_CLIENT[0]
    assert sign_in["aud"] == fhir_stub.base_url
    assert sign_in["code_challenge_method"] == "S256"
    assert sign_in["scope"] == "openid fhirUser user/Patient.read"


async def test_agent_token_without_a_user_links_to_whoever_signs_in(serve_federated, idp_stub, smart_auth, fhir_stub):
    # A client credentials token names only the agent. The user who opens the link and
    # signs in at the FHIR server becomes the user the agent acts for.
    smart_auth.fhir_user, smart_auth.patient = "Patient/123", "123"  # a patient (MyChart) login
    callback = BrowserCallback()
    with serve_federated() as url:
        async with connect(url, MODERN, token=agent_token(idp_stub, url), elicitation_callback=callback) as session:
            result = await session.call_tool("get_user", {})
        assert await server_module.fhir_connect.user_identity("agent-1", "agent-1") == "Patient/123"

    assert result.text["id"] == "123"
    assert fhir_stub.requests[-1].path.endswith("/Patient/123")


async def test_consent_page_offers_only_the_tools_the_token_allows(serve_federated, idp_stub):
    with serve_federated():
        link = await server_module.fhir_connect.connect_link("agent-1", "agent-1", None, ["fhir-read"], "read")
        async with httpx2.AsyncClient(timeout=30) as browser:
            page = await browser.get(link)
        wider = await server_module.fhir_connect.connect_link(
            "agent-2", "agent-2", None, ["fhir-read", "fhir-write"], "read"
        )
        async with httpx2.AsyncClient(timeout=30) as browser:
            wider_page = await browser.get(wider)

    _, offered = _form(page.text)
    assert offered == ["search", "read", "get_user"], "no write or delete tools without their scopes"
    assert "name='tools' value='read' checked" in page.text, "the requested tool is ticked"
    assert "name='tools' value='search' checked" not in page.text
    _, wider_offered = _form(wider_page.text)
    assert wider_offered == ["search", "read", "get_user", "create", "update"]
    assert page.headers["x-frame-options"] == "DENY"


async def test_unlinked_agent_without_fhir_user_shows_the_warning(serve_federated, idp_stub):
    # A client credentials agent that is not yet linked is trust on first use: the page warns.
    with serve_federated():
        unbound = await server_module.fhir_connect.connect_link("agent-1", "agent-1", None, ["fhir-read"], "read")
        bound = await server_module.fhir_connect.connect_link(
            "user-1", "mcp-client", "Practitioner/practitioner-1", ["fhir-read"], "read"
        )
        async with httpx2.AsyncClient(timeout=30) as browser:
            unbound_page = await browser.get(unbound)
            bound_page = await browser.get(bound)

    assert "role='alert'" in unbound_page.text
    assert "Only continue if you set up this agent yourself" in unbound_page.text
    assert "<code>agent-1</code>" in unbound_page.text
    assert "role='alert'" not in bound_page.text, "a token naming its user needs no warning"


async def _forged_post(link: str, **kwargs: Any) -> tuple[httpx2.Response, httpx2.Response]:
    """Read the ticket from the page, submit the form as a forgery, then let the real
    user finish. Returns (forged response, real user's response)."""
    origin = "{0.scheme}://{0.netloc}".format(urlsplit(link))
    async with httpx2.AsyncClient(timeout=30) as browser:
        page = await browser.get(link)
        ticket, _ = _form(page.text)
        data = {"ticket": ticket, "tools": ["read"], **kwargs.pop("data", {})}
        if kwargs.pop("with_csrf", False):
            data["csrf"] = _csrf(page.text)
        else:
            browser.cookies.clear()  # another site's page has no access to the cookie
        forged = await browser.post(f"{origin}{CONNECT_PATH}", data=data, **kwargs)
    return forged, await open_in_browser(link)


async def test_consent_post_without_the_csrf_cookie_is_refused(serve_federated, idp_stub, smart_auth):
    # Another site auto-submits the form with the ticket in the victim's browser.
    with serve_federated():
        link = await server_module.fhir_connect.connect_link("agent-1", "agent-1", None, ["fhir-read"], "read")
        forged, real = await _forged_post(link, data={"csrf": "guessed"})

    assert forged.status_code == 403
    assert real.status_code == 200, "the forged submit must not use up the real link"
    assert len(smart_auth.authorize_requests) == 1, "only the real user reached the FHIR sign-in"


async def test_consent_post_with_a_mismatched_csrf_token_is_refused(serve_federated, idp_stub, smart_auth):
    with serve_federated():
        link = await server_module.fhir_connect.connect_link("agent-1", "agent-1", None, ["fhir-read"], "read")
        origin = "{0.scheme}://{0.netloc}".format(urlsplit(link))
        async with httpx2.AsyncClient(timeout=30) as browser:
            page = await browser.get(link)
            ticket, _ = _form(page.text)
            response = await browser.post(
                f"{origin}{CONNECT_PATH}", data={"ticket": ticket, "csrf": "wrong", "tools": ["read"]}
            )

    assert response.status_code == 403
    assert smart_auth.authorize_requests == []


@pytest.mark.parametrize(
    "headers",
    [{"Sec-Fetch-Site": "cross-site"}, {"Origin": "https://attacker.example"}],
    ids=["sec-fetch-site", "origin"],
)
async def test_consent_post_from_another_site_is_refused(serve_federated, idp_stub, smart_auth, headers):
    with serve_federated():
        link = await server_module.fhir_connect.connect_link("agent-1", "agent-1", None, ["fhir-read"], "read")
        forged, real = await _forged_post(link, with_csrf=True, headers=headers)

    assert forged.status_code == 403
    assert real.status_code == 200
    assert len(smart_auth.authorize_requests) == 1


async def test_agents_page_sign_ins_are_rate_limited_per_address(serve_federated, smart_auth):
    with serve_federated() as url, patch.object(fhir_connect_module, "SIGN_IN_RATE_LIMIT", 3):
        origin = url.removesuffix("/mcp")
        async with httpx2.AsyncClient(timeout=30) as browser:
            statuses = [(await browser.get(f"{origin}{AGENTS_PATH}")).status_code for _ in range(5)]
            limited = await browser.get(f"{origin}{AGENTS_PATH}")

    assert statuses == [303, 303, 303, 429, 429]
    assert limited.headers["retry-after"] == str(fhir_connect_module.SIGN_IN_RATE_WINDOW_SECONDS)


async def test_pending_sign_ins_are_capped(serve_federated, idp_stub):
    with serve_federated() as url:
        origin = url.removesuffix("/mcp")
        link = await server_module.fhir_connect.connect_link("agent-1", "agent-1", None, ["fhir-read"], "read")
        with patch.object(fhir_connect_module, "MAX_PENDING_SIGN_INS", 2):
            async with httpx2.AsyncClient(timeout=30) as browser:
                statuses = [(await browser.get(f"{origin}{AGENTS_PATH}")).status_code for _ in range(3)]
                consent_submit = await consent(browser, link)
        page = await open_in_browser(link)  # the cap is back to normal

    assert statuses == [303, 303, 503]
    assert consent_submit.status_code == 503
    assert page.status_code == 200, "a refused consent submit must leave the link usable"


async def test_a_tool_the_user_did_not_allow_asks_again(serve_federated, idp_stub, fhir_stub):
    callback = BrowserCallback(tools=["read"])
    with serve_federated() as url:
        async with connect(url, MODERN, token=agent_token(idp_stub, url), elicitation_callback=callback) as session:
            read = await session.call_tool("read", {"type": "Patient", "id": "123"})
            callback.tools = None  # this time the user allows every offered tool
            search = await session.call_tool("search", {"type": "Patient", "searchParam": {}})
        record = await server_module.fhir_connect.session("agent-1", "agent-1")

    assert read.text["id"] == "123"
    assert len(callback.links) == 2, "search was not allowed, so the user is asked again"
    assert not isinstance(search.text, dict) or "issue" not in search.text
    assert record["tools"] == ["search", "read", "get_user"]


async def test_declined_tool_is_not_run(serve_federated, idp_stub, fhir_stub):
    with serve_federated() as url:
        async with connect(url, MODERN, token=agent_token(idp_stub, url),
                           elicitation_callback=BrowserCallback(tools=["read"])) as session:
            await session.call_tool("read", {"type": "Patient", "id": "123"})
        async with connect(url, MODERN, token=agent_token(idp_stub, url),
                           elicitation_callback=DecliningCallback("decline")) as session:
            result = await session.call_tool("search", {"type": "Patient", "searchParam": {}})

    assert result.text["issue"][0]["code"] == "login"
    assert len(fhir_stub.requests) == 1, "only the allowed read reached the FHIR server"


async def test_changing_tools_needs_the_same_account(serve_federated, idp_stub, smart_auth, fhir_stub):
    # Once linked, nobody else can take the agent over, or widen it, by signing in as someone else.
    with serve_federated() as url:
        async with connect(url, MODERN, token=agent_token(idp_stub, url),
                           elicitation_callback=BrowserCallback(tools=["read"])) as session:
            await session.call_tool("read", {"type": "Patient", "id": "123"})
        smart_auth.fhir_user = "Practitioner/someone-else"
        link = await server_module.fhir_connect.connect_link("agent-1", "agent-1", None, ["fhir-read"], "search")
        response = await open_in_browser(link)
        record = await server_module.fhir_connect.session("agent-1", "agent-1")

    assert response.status_code == 403
    assert record["tools"] == ["read"] and record["identity"] == "Practitioner/practitioner-1"


async def test_no_tools_chosen_is_refused(serve_federated, idp_stub, smart_auth):
    with serve_federated():
        link = await server_module.fhir_connect.connect_link("agent-1", "agent-1", None, ["fhir-read"], "read")
        response = await open_in_browser(link, tools=[])

    assert response.status_code == 400
    assert smart_auth.authorize_requests == []


async def test_user_sees_and_revokes_their_agents(serve_federated, idp_stub, smart_auth, fhir_stub):
    with serve_federated() as url:
        async with connect(url, MODERN, token=agent_token(idp_stub, url),
                           elicitation_callback=BrowserCallback(tools=["read"])) as session:
            await session.call_tool("read", {"type": "Patient", "id": "123"})
        origin = url.removesuffix("/mcp")
        async with httpx2.AsyncClient(follow_redirects=True, timeout=30) as browser:
            page = await browser.get(f"{origin}{AGENTS_PATH}")
            manage = re.search(r"name='manage' value='([^']+)'", page.text).group(1)
            after = await browser.post(
                f"{origin}{REVOKE_PATH}", data={"manage": manage, "client": "agent-1", "sub": "agent-1"}
            )
        revoked = await server_module.fhir_connect.session("agent-1", "agent-1")

    assert "agent-1" in page.text and "read" in page.text
    assert "No agents are linked" in after.text
    assert revoked is None


async def test_others_cannot_revoke_an_agent(serve_federated, idp_stub, smart_auth):
    with serve_federated() as url:
        async with connect(url, MODERN, token=agent_token(idp_stub, url),
                           elicitation_callback=BrowserCallback(tools=["read"])) as session:
            await session.call_tool("read", {"type": "Patient", "id": "123"})
        smart_auth.fhir_user = "Practitioner/someone-else"
        origin = url.removesuffix("/mcp")
        async with httpx2.AsyncClient(follow_redirects=True, timeout=30) as browser:
            page = await browser.get(f"{origin}{AGENTS_PATH}")
            manage = re.search(r"name='manage' value='([^']+)'", page.text)
            assert manage is None, "someone else's page lists no agents"
        assert await server_module.fhir_connect.session("agent-1", "agent-1") is not None


async def test_revoke_post_checks_the_account(serve_federated, idp_stub, smart_auth):
    # The listing hides other people's agents, but the POST itself must also refuse: a
    # second account with its own valid management token tries to revoke agent-1.
    with serve_federated() as url:
        async with connect(url, MODERN, token=agent_token(idp_stub, url),
                           elicitation_callback=BrowserCallback(tools=["read"])) as session:
            await session.call_tool("read", {"type": "Patient", "id": "123"})
        smart_auth.fhir_user = "Practitioner/someone-else"
        async with connect(url, MODERN, token=agent_token(idp_stub, url, agent="agent-2"),
                           elicitation_callback=BrowserCallback(tools=["read"])) as session:
            await session.call_tool("read", {"type": "Patient", "id": "123"})
        origin = url.removesuffix("/mcp")
        async with httpx2.AsyncClient(follow_redirects=True, timeout=30) as browser:
            page = await browser.get(f"{origin}{AGENTS_PATH}")  # signs in as someone-else
            assert "agent-2" in page.text and "agent-1" not in page.text
            manage = re.search(r"name='manage' value='([^']+)'", page.text).group(1)
            await browser.post(
                f"{origin}{REVOKE_PATH}", data={"manage": manage, "client": "agent-1", "sub": "agent-1"}
            )
        first = await server_module.fhir_connect.session("agent-1", "agent-1")
        second = await server_module.fhir_connect.session("agent-2", "agent-2")

    assert first is not None and first["identity"] == "Practitioner/practitioner-1", "agent-1 stays linked"
    assert second is not None


async def test_legacy_client_without_declared_capabilities_gets_the_link_as_text(serve_federated, idp_stub, fhir_stub):
    # Pre-2026 requests to this stateless endpoint carry no client capabilities. The
    # server must not send an elicitation mode the client has not declared, so it gives
    # the link as text rather than the -32042 URL elicitation error.
    with serve_federated() as url:
        async with connect(url, LEGACY, token=mcp_token(idp_stub, url), elicitation_callback=BrowserCallback()) as session:
            first = await session.call_tool("read", {"type": "Patient", "id": "123"})
            issue = first.text["issue"][0]
            assert issue["code"] == "login"
            link = issue["diagnostics"].split()[-1]
            assert "/connect/fhir?ticket=" in link
            assert (await open_in_browser(link)).status_code == 200
            result = await session.call_tool("read", {"type": "Patient", "id": "123"})

    assert result.text["id"] == "123"
    assert [r.authorization for r in fhir_stub.requests] == ["Bearer ehr-user-token-1"]


async def test_legacy_client_that_declared_url_elicitation_gets_the_error(serve_federated, idp_stub):
    # With declared URL support, an earlier-protocol request gets the -32042 error.
    with serve_federated():
        token = server_module.AccessToken(token="t", client_id="mcp-client", scopes=["fhir-read"], subject="user-1")
        capabilities = SimpleNamespace(elicitation=SimpleNamespace(url=SimpleNamespace()))
        ctx = SimpleNamespace(input_responses=None, client_capabilities=capabilities, protocol_version="2025-11-25")
        with patch.object(server_module, "get_access_token", lambda: token):
            with pytest.raises(UrlElicitationRequiredError) as error:
                await server_module.check_tool_access("read", ctx)

    elicitation = error.value.error.data["elicitations"][0]
    assert elicitation["mode"] == "url" and elicitation["elicitationId"]
    assert "/connect/fhir?ticket=" in elicitation["url"]


async def test_token_without_sub_is_refused_up_front(serve_federated, idp_stub):
    # Without `sub` the agent cannot be identified: fail closed with a clear message,
    # not a generic error later when the FHIR request finds no credential.
    with serve_federated():
        token = server_module.AccessToken(token="t", client_id="mcp-client", scopes=["fhir-read"], subject=None)
        ctx = SimpleNamespace(input_responses=None, client_capabilities=None, protocol_version="2026-07-28")
        with patch.object(server_module, "get_access_token", lambda: token):
            outcome = await server_module.check_tool_access("read", ctx)

    issue = outcome["issue"][0]
    assert issue["code"] == "forbidden"
    assert issue["diagnostics"] == server_module.FHIR_NO_SUBJECT_MESSAGE


class DecliningCallback:
    def __init__(self, action: str) -> None:
        self.action = action
        self.links: List[str] = []

    async def __call__(self, context: Any, params: Any) -> ElicitResult:
        self.links.append(params.url)
        return ElicitResult(action=self.action)


@pytest.mark.parametrize("action", ["decline", "cancel"])
async def test_declined_link_stops_the_request_and_is_withdrawn(serve_federated, idp_stub, smart_auth, fhir_stub, action):
    callback = DecliningCallback(action)
    with serve_federated() as url:
        async with connect(url, MODERN, token=mcp_token(idp_stub, url), elicitation_callback=callback) as session:
            result = await session.call_tool("read", {"type": "Patient", "id": "123"})
        opened = await open_in_browser(callback.links[0])

    issue = result.text["issue"][0]
    assert issue["code"] == "login"
    assert issue["diagnostics"] == server_module.FHIR_CONNECT_DECLINED_MESSAGE
    assert len(callback.links) == 1, "a declined link must not be offered again on the same request"
    assert opened.status_code == 400, "a declined link must stop working"
    assert smart_auth.authorize_requests == [] and fhir_stub.requests == []


async def test_each_agent_is_linked_separately(serve_federated, idp_stub, fhir_stub):
    # A session belongs to one agent (MCP client and subject), so another agent of the
    # same user is linked on its own.
    first, second = BrowserCallback(), BrowserCallback()
    with serve_federated() as url:
        async with connect(url, MODERN, token=mcp_token(idp_stub, url), elicitation_callback=first) as session:
            await session.call_tool("read", {"type": "Patient", "id": "123"})
        other = idp_stub.token(url, "fhir-read", sub="user-1", client_id="other-client")
        async with connect(url, MODERN, token=other, elicitation_callback=second) as session:
            result = await session.call_tool("read", {"type": "Patient", "id": "123"})
        assert await server_module.fhir_connect.user_token("user-1", "mcp-client") is not None
        assert await server_module.fhir_connect.user_token("user-1", "other-client") is not None

    assert result.text["id"] == "123"
    assert len(first.links) == 1 and len(second.links) == 1
    assert first.links[0] != second.links[0]


async def test_fhir_login_handed_to_another_browser_is_refused(serve_federated, idp_stub, smart_auth, fhir_stub):
    # The user submits the consent page, then hands the FHIR login URL to someone else.
    # That browser has no binding cookie, so its FHIR account must not be attached.
    with serve_federated():
        link = await server_module.fhir_connect.connect_link(
            "user-1", "mcp-client", "Practitioner/practitioner-1", ["fhir-read"], "read"
        )
        async with httpx2.AsyncClient(timeout=30) as owner, httpx2.AsyncClient(timeout=30, follow_redirects=True) as other:
            submitted = await consent(owner, link)
            assert submitted.headers["location"].startswith(smart_auth.base_url)
            handed_over = await other.get(submitted.headers["location"])
        assert await server_module.fhir_connect.user_token("user-1", "mcp-client") is None

    assert handed_over.status_code == 403
    assert handed_over.text == "Forbidden"
    assert smart_auth.grants == [], "the FHIR code must not be exchanged"
    assert fhir_stub.requests == []


async def test_callback_from_another_browser_leaves_the_sign_in_usable(serve_federated, idp_stub, smart_auth):
    # A refused callback must not use up the state: the real browser can still finish.
    with serve_federated():
        link = await server_module.fhir_connect.connect_link("agent-1", "agent-1", None, ["fhir-read"], "read")
        async with httpx2.AsyncClient(timeout=30) as owner, httpx2.AsyncClient(timeout=30) as other:
            submitted = await consent(owner, link)
            callback_url = (await owner.get(submitted.headers["location"])).headers["location"]
            refused = await other.get(callback_url)
            finished = await owner.get(callback_url)
        record = await server_module.fhir_connect.session("agent-1", "agent-1")

    assert refused.status_code == 403
    assert finished.status_code == 200 and "Agent linked" in finished.text
    assert record is not None


async def test_two_sign_ins_in_one_browser_both_finish(serve_federated, idp_stub, smart_auth):
    # Linking an agent, then opening the agents page in another tab before finishing:
    # the second sign-in must not break the first one's callback.
    with serve_federated() as url:
        origin = url.removesuffix("/mcp")
        link = await server_module.fhir_connect.connect_link("agent-1", "agent-1", None, ["fhir-read"], "read")
        async with httpx2.AsyncClient(timeout=30) as browser:
            first = (await consent(browser, link)).headers["location"]
            second = (await browser.get(f"{origin}{AGENTS_PATH}")).headers["location"]
            second_callback = (await browser.get(second)).headers["location"]
            first_callback = (await browser.get(first)).headers["location"]
            agents_page = await browser.get(second_callback)
            linked = await browser.get(first_callback)

    assert agents_page.status_code == 200
    assert linked.status_code == 200 and "Agent linked" in linked.text


async def test_a_second_first_time_sign_in_cannot_replace_the_link(serve_federated, idp_stub, smart_auth):
    # Two sign-ins start before the agent is linked. The first links it; the second, by
    # another account, must not replace that link.
    with serve_federated():
        fc = server_module.fhir_connect
        link_a = await fc.connect_link("agent-1", "agent-1", None, ["fhir-read"], "read")
        async with httpx2.AsyncClient(timeout=30) as a:
            to_fhir_a = (await consent(a, link_a)).headers["location"]
            link_b = await fc.connect_link("agent-1", "agent-1", None, ["fhir-read"], "search")
            async with httpx2.AsyncClient(timeout=30) as b:
                to_fhir_b = (await consent(b, link_b)).headers["location"]
                callback_a = (await a.get(to_fhir_a)).headers["location"]
                smart_auth.fhir_user = "Practitioner/someone-else"
                callback_b = (await b.get(to_fhir_b)).headers["location"]
                smart_auth.fhir_user = "Practitioner/practitioner-1"
                first = await a.get(callback_a)
                smart_auth.fhir_user = "Practitioner/someone-else"
                second = await b.get(callback_b)
        record = await fc.session("agent-1", "agent-1")

    assert first.status_code == 200
    assert second.status_code == 409
    assert record["identity"] == "Practitioner/practitioner-1"


async def test_token_naming_another_user_cannot_use_the_linked_account(serve_federated, idp_stub, fhir_stub):
    # Linked by Practitioner/practitioner-1; a later token for the same agent names someone else.
    with serve_federated() as url:
        async with connect(url, MODERN, token=mcp_token(idp_stub, url), elicitation_callback=BrowserCallback()) as session:
            await session.call_tool("read", {"type": "Patient", "id": "123"})
        other = idp_stub.token(url, "fhir-read", fhirUser="Practitioner/someone-else")
        async with connect(url, MODERN, token=other) as session:
            result = await session.call_tool("read", {"type": "Patient", "id": "123"})

    issue = result.text["issue"][0]
    assert issue["code"] == "login"
    assert issue["diagnostics"].startswith(server_module.FHIR_OTHER_USER_MESSAGE)
    assert len(fhir_stub.requests) == 1, "the second call did not reach the FHIR server"


async def test_connect_link_works_once(serve_federated, idp_stub):
    callback = BrowserCallback()
    with serve_federated() as url:
        async with connect(url, MODERN, token=mcp_token(idp_stub, url), elicitation_callback=callback) as session:
            await session.call_tool("read", {"type": "Patient", "id": "123"})
        replay = await open_in_browser(callback.links[0])

    assert replay.status_code == 400


async def test_expiring_token_is_refreshed_once(serve_federated, idp_stub, smart_auth, fhir_stub):
    callback = BrowserCallback()
    with serve_federated() as url:
        async with connect(url, MODERN, token=mcp_token(idp_stub, url), elicitation_callback=callback) as session:
            await session.call_tool("read", {"type": "Patient", "id": "123"})
            # An hour later the user's FHIR token is about to expire.
            later = SimpleNamespace(time=lambda: time.time() + 3590)
            with patch.object(fhir_connect_module, "time", later):
                await session.call_tool("read", {"type": "Patient", "id": "123"})

    assert smart_auth.grants == ["authorization_code", "refresh_token"]
    assert len(callback.links) == 1, "a refresh must not ask the user to sign in again"
    assert [r.authorization for r in fhir_stub.requests] == [
        "Bearer ehr-user-token-1",
        "Bearer ehr-user-token-2",
    ]


async def test_short_lived_tokens_are_not_refreshed_on_every_call(serve_federated, idp_stub, smart_auth):
    smart_auth.expires_in = 30
    with serve_federated() as url:
        async with connect(url, MODERN, token=mcp_token(idp_stub, url), elicitation_callback=BrowserCallback()) as session:
            await session.call_tool("read", {"type": "Patient", "id": "123"})
            await session.call_tool("read", {"type": "Patient", "id": "123"})

    assert smart_auth.grants == ["authorization_code"]


async def test_failed_refresh_asks_the_user_to_link_again(serve_federated, idp_stub, smart_auth):
    callback = BrowserCallback()
    with serve_federated() as url:
        async with connect(url, MODERN, token=mcp_token(idp_stub, url), elicitation_callback=callback) as session:
            await session.call_tool("read", {"type": "Patient", "id": "123"})
            smart_auth._refresh_tokens.clear()  # the EHR revoked the refresh token
            later = SimpleNamespace(time=lambda: time.time() + 3590)
            with patch.object(fhir_connect_module, "time", later):
                result = await session.call_tool("read", {"type": "Patient", "id": "123"})

    assert result.text["id"] == "123"
    assert len(callback.links) == 2, "the user is asked to sign in again"


async def test_client_without_url_elicitation_gets_the_link_as_text(serve_federated, idp_stub, fhir_stub):
    with serve_federated() as url:
        async with connect(url, MODERN, token=mcp_token(idp_stub, url)) as session:
            result = await session.call_tool("read", {"type": "Patient", "id": "123"})

    issue = result.text["issue"][0]
    assert issue["code"] == "login"
    assert "/connect/fhir?ticket=" in issue["diagnostics"]
    assert fhir_stub.requests == []


async def test_agents_do_not_share_sessions(serve_federated, idp_stub, fhir_stub):
    with serve_federated() as url:
        async with connect(url, MODERN, token=mcp_token(idp_stub, url), elicitation_callback=BrowserCallback()) as session:
            await session.call_tool("read", {"type": "Patient", "id": "123"})
        assert await server_module.fhir_connect.user_token("user-1", "mcp-client") is not None
        assert await server_module.fhir_connect.user_token("user-2", "mcp-client") is None


async def test_retry_before_signing_in_gets_the_same_link(serve_federated, idp_stub):
    with serve_federated() as url:
        async with connect(url, MODERN, token=mcp_token(idp_stub, url)) as session:
            first = await session.call_tool("read", {"type": "Patient", "id": "123"})
            second = await session.call_tool("read", {"type": "Patient", "id": "123"})

    assert first.text["issue"][0]["diagnostics"] == second.text["issue"][0]["diagnostics"]


EPIC_BASE = "https://fhir.example.org/api/FHIR/R4"


@pytest.fixture
def serve_fhir_user_check(serve_federated):
    """Patient-scoped sign-in; each test sets who signs in at the FHIR server."""
    return lambda: serve_federated(scopes="openid fhirUser patient/Patient.read")


async def test_fhir_user_check_links_when_the_fhir_sign_in_matches(
    serve_fhir_user_check, idp_stub, smart_auth, fhir_stub
):
    # The MCP token's fhirUser is a full URL; the FHIR server's ID token names the same patient.
    smart_auth.fhir_user = f"{EPIC_BASE}/Patient/123"
    callback = BrowserCallback()
    with serve_fhir_user_check() as url:
        token = idp_stub.token(url, "fhir-read", fhirUser=f"{EPIC_BASE}/Patient/123")
        async with connect(url, MODERN, token=token, elicitation_callback=callback) as session:
            result = await session.call_tool("read", {"type": "Patient", "id": "123"})

    assert result.text["id"] == "123"
    assert callback.responses[0].status_code == 200
    assert smart_auth.authorize_requests[0]["scope"] == "openid fhirUser patient/Patient.read"
    assert [r.authorization for r in fhir_stub.requests] == ["Bearer ehr-user-token-1"]


async def test_sign_in_without_fhir_user_is_refused_even_with_a_patient_context(
    serve_federated, idp_stub, smart_auth, fhir_stub
):
    # The patient context names the selected patient (a practitioner's choice, a parent's
    # child), not who signed in, so it must never identify the agent's user.
    smart_auth.fhir_user, smart_auth.patient = None, "123"
    callback = BrowserCallback()
    with serve_federated() as url:
        async with connect(url, MODERN, token=agent_token(idp_stub, url), elicitation_callback=callback) as session:
            # The link never completes, so the server keeps asking for it until the
            # client gives up; the tool never runs.
            with pytest.raises(InputRequiredRoundsExceededError):
                await session.call_tool("read", {"type": "Patient", "id": "123"})
        assert await server_module.fhir_connect.session("agent-1", "agent-1") is None

    assert callback.responses[0].status_code == 400
    assert "did not say who signed in" in callback.responses[0].text
    assert fhir_stub.requests == []


async def test_fhir_user_check_refuses_a_different_person(serve_fhir_user_check, idp_stub, smart_auth, fhir_stub):
    # A user's own MCP token names them, so someone signing in as another patient is refused.
    smart_auth.fhir_user = f"{EPIC_BASE}/Patient/someone-else"
    callback = BrowserCallback()
    with serve_fhir_user_check() as url:
        token = idp_stub.token(url, "fhir-read", fhirUser=f"{EPIC_BASE}/Patient/123")
        async with connect(url, MODERN, token=token, elicitation_callback=callback) as session:
            # The sign-in is refused, so the server keeps asking for the link until the
            # client gives up; the tool never runs with the other person's account.
            with pytest.raises(InputRequiredRoundsExceededError):
                await session.call_tool("read", {"type": "Patient", "id": "123"})
        assert await server_module.fhir_connect.user_token("user-1", "mcp-client") is None

    assert callback.responses[0].status_code == 403
    assert callback.responses[0].text == "Forbidden"
    assert fhir_stub.requests == []


class TestConfiguration:
    def _configs(self, **values: Any) -> ServerConfigs:
        base = {
            "_env_file": None,
            "mcp_auth_mode": "resource_server",
            "mcp_idp_issuer": "https://idp.example.com",
            "server_client_id": "ehr-user-app",
            "server_scopes": "openid fhirUser patient/Patient.read",
        }
        return ServerConfigs(**{**base, **values})

    def test_requires_mcp_login(self):
        with pytest.raises(ConfigurationError, match="FHIR_MCP_AUTH_MODE=resource_server"):
            self._configs(mcp_auth_mode="disabled").validate_for_startup()

    def test_needs_openid_in_the_fhir_scopes(self):
        with pytest.raises(ConfigurationError, match="openid fhirUser"):
            self._configs(server_scopes="patient/Patient.read").validate_for_startup()

    def test_needs_fhir_user_in_the_fhir_scopes(self):
        with pytest.raises(ConfigurationError, match="missing: fhirUser"):
            self._configs(server_scopes="openid patient/Patient.read").validate_for_startup()

    def test_without_a_fhir_client_id_there_is_no_sign_in(self):
        configs = self._configs(server_client_id="")
        configs.validate_for_startup()
        assert configs.fhir_sign_in is False

    def test_complete_configuration_passes(self):
        self._configs().validate_for_startup()
