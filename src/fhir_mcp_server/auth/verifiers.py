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

"""Validate access tokens issued by the identity provider (IdP).

The MCP server is an OAuth resource server: it never issues tokens. Every
request's bearer token is checked here against the IdP's signing keys (JWKS).
"""

import logging
import ssl

from typing import Any, Dict, Iterable
from urllib.parse import urlsplit, urlunsplit

import anyio
import httpx2
import jwt

from mcp.server.auth.provider import AccessToken, TokenVerifier

from fhir_mcp_server.oauth.types import ServerConfigs

logger: logging.Logger = logging.getLogger(__name__)

# Asymmetric algorithms only: never "none" or HMAC, which would let a holder of
# public material forge tokens.
ALLOWED_ALGORITHMS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384"]
CLOCK_SKEW_SECONDS = 60
def discovery_urls(issuer: str) -> list[str]:
    """Where the IdP's metadata may be published, in order: RFC 8414 (the well-known
    segment goes before the issuer's path), OpenID Connect discovery (appended to the
    issuer), then the RFC 8414 name appended, which some IdPs use for issuers with a path."""
    parts = urlsplit(issuer)
    origin = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
    path = parts.path.rstrip("/")
    base = issuer.rstrip("/")
    urls = [
        f"{origin}/.well-known/oauth-authorization-server{path}",
        f"{base}/.well-known/openid-configuration",
        f"{base}/.well-known/oauth-authorization-server",
    ]
    return list(dict.fromkeys(urls))


def ssl_context(ca_cert: str | None) -> ssl.SSLContext:
    return ssl.create_default_context(cafile=ca_cert) if ca_cert else ssl.create_default_context()


def _same_url(a: str, b: str) -> bool:
    return a.rstrip("/") == b.rstrip("/")


def _audiences(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, Iterable):
        return [str(item) for item in value]
    return []


def _scopes(claims: Dict[str, Any]) -> list[str]:
    scope = claims.get("scope", claims.get("scp", ""))
    if isinstance(scope, str):
        return scope.split()
    return [str(item) for item in scope or []]


class IdpTokenVerifier(TokenVerifier):
    """Issuer and audience checks, and IdP discovery."""

    def __init__(self, configs: ServerConfigs) -> None:
        # Kept exactly as configured: issuer identifiers are compared character for
        # character (RFC 8414 section 3.3, RFC 9068), trailing slash included.
        self.issuer = configs.mcp_idp_issuer
        self.resource = configs.effective_resource_url
        self._configs = configs
        self._tls = ssl_context(configs.mcp_idp_ca_cert)
        self._metadata: Dict[str, Any] | None = None
        self._metadata_lock = anyio.Lock()

    async def metadata(self) -> Dict[str, Any]:
        """The IdP's authorization server metadata (RFC 8414 or OIDC discovery)."""
        async with self._metadata_lock:
            if self._metadata is None:
                self._metadata = await self._discover()
            return self._metadata

    async def _discover(self) -> Dict[str, Any]:
        async with httpx2.AsyncClient(verify=self._tls, timeout=10) as client:
            for url in discovery_urls(self.issuer):
                response = await client.get(url)
                if response.status_code == 200:
                    try:
                        metadata = response.json()
                    except ValueError:
                        continue
                    if not isinstance(metadata, dict):
                        continue
                    if metadata.get("issuer") != self.issuer:
                        raise ValueError(
                            f"IdP metadata issuer {metadata.get('issuer')!r} does not match "
                            f"FHIR_MCP_IDP_ISSUER {self.issuer!r}"
                        )
                    return metadata
        raise ValueError(f"No authorization server metadata found for issuer {self.issuer!r}")

    def _access_token(self, token: str, claims: Dict[str, Any]) -> AccessToken | None:
        """Check the issuer and audience and build the SDK's AccessToken."""
        if claims.get("iss") != self.issuer:
            logger.info("Rejected token: issuer %r is not the configured IdP", claims.get("iss"))
            return None
        if not any(_same_url(aud, self.resource) for aud in _audiences(claims.get("aud"))):
            logger.info("Rejected token: audience %r is not %s", claims.get("aud"), self.resource)
            return None
        expires_at = claims.get("exp")
        return AccessToken(
            token=token,
            client_id=str(claims.get("client_id") or claims.get("azp") or ""),
            scopes=_scopes(claims),
            expires_at=int(expires_at) if expires_at is not None else None,
            resource=self.resource,
            subject=claims.get("sub"),
            claims=claims,
        )


class JwksTokenVerifier(IdpTokenVerifier):
    """Checks the token's signature against the IdP's published keys, then its claims."""

    def __init__(self, configs: ServerConfigs) -> None:
        super().__init__(configs)
        self._jwks_client: jwt.PyJWKClient | None = None

    async def _keys(self) -> jwt.PyJWKClient:
        if self._jwks_client is None:
            uri = self._configs.mcp_jwks_uri or (await self.metadata()).get("jwks_uri")
            if not uri:
                raise ValueError("The IdP publishes no jwks_uri; set FHIR_MCP_JWKS_URI")
            # Keys are cached and re-fetched when a token names an unknown key ID.
            self._jwks_client = jwt.PyJWKClient(uri, cache_keys=True, ssl_context=self._tls)
        return self._jwks_client

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            keys = await self._keys()
            signing_key = await anyio.to_thread.run_sync(keys.get_signing_key_from_jwt, token)
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=ALLOWED_ALGORITHMS,
                options={"require": ["exp", "iss", "aud"], "verify_aud": False, "verify_iss": False},
                leeway=CLOCK_SKEW_SECONDS,
            )
        except jwt.PyJWTError as ex:
            logger.info("Rejected token: %s", ex)
            return None
        except Exception as ex:
            logger.error("Unable to validate token against the IdP's keys: %s", ex)
            return None
        return self._access_token(token, claims)


def create_token_verifier(configs: ServerConfigs) -> IdpTokenVerifier:
    return JwksTokenVerifier(configs)
