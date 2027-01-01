"""The OIDC authorization code flow with PKCE (Requirements 4.3 and 4.4).

Every address the server calls passes ``connections.check_endpoint`` first,
redirects are not followed, TLS certificates are verified and each call has a
timeout.
"""

import json
import re
from typing import NamedTuple

import requests
from authlib.integrations.requests_client import OAuth2Session
from joserfc import jwt
from joserfc.jwk import KeySet

from services import clock
from services.sso import connections

TIMEOUT_SECONDS = 10
MAX_DOCUMENT_BYTES = 1024 * 1024
LEEWAY_SECONDS = 60  # clock difference to the provider
# Never HS* or "none": the client secret must not be able to sign an ID token
ALGORITHMS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
              "ES256", "ES384", "ES512", "EdDSA", "Ed25519"]


class SignInRefused(Exception):
    """Why a sign-in is refused. The text goes to the audit log, not to the page."""

    def __init__(self, reason: str, user_message: str = None):
        super().__init__(reason)
        self.user_message = user_message


# Provider error text is shown to an Admin and audited, so it is cut and cleaned
MAX_ERROR_LENGTH = 200
MAX_ERROR_BYTES = 8192
# Long unbroken runs may be codes, tokens or keys the provider echoes back
_OPAQUE = re.compile(r"[A-Za-z0-9_+=\-]{32,}")
_HINTS = {
    "not an oidc application": (
        "In Cloudflare Zero Trust, add a SaaS application with the OIDC protocol "
        "and use its client ID and client secret."),
}


def provider_error(error, description=None, secrets=()) -> str:
    """The provider's ``error`` and ``error_description`` as one safe line, or ''."""
    parts = []
    for value in (error, description):
        if not isinstance(value, str):
            continue
        for secret in secrets:
            if secret:
                value = value.replace(secret, "***")
        value = "".join(c if c.isprintable() else " " for c in value[:MAX_ERROR_BYTES])
        value = _OPAQUE.sub("***", " ".join(value.split()))
        if value:
            parts.append(value)
    text = ": ".join(parts)
    hint = next((h for sign, h in _HINTS.items() if sign in text.lower()), "")
    if len(text) > MAX_ERROR_LENGTH:
        text = text[:MAX_ERROR_LENGTH] + "..."
    return f"{text}. Hint: {hint}" if hint else text


def _error_of(body: bytes, secrets=()) -> str:
    """``": error: description"`` from an error response, or ''."""
    try:
        document = json.loads(body[:MAX_ERROR_BYTES])
        text = provider_error(document.get("error"), document.get("error_description"), secrets)
    except (ValueError, AttributeError, RecursionError):
        return ""
    return f": {text}" if text else ""


def request_scopes(scopes: str, preset: str, mapped: bool) -> str:
    """The scopes to ask for: ``groups`` only when Group_Mappings need it."""
    names = scopes.split()
    wanted = mapped and (preset == "cloudflare" or "groups" in names)
    names = [name for name in names if name != "groups"]
    return " ".join(names + ["groups"] if wanted else names)


class Identity(NamedTuple):
    subject: str
    name: str
    email: str
    groups: list

    @property
    def display_name(self) -> str:
        """The session's user name. Marked, so audit entries cannot pass for a local account."""
        return f"{(self.name or self.email or self.subject)[:120]} (SSO)"


def _get_json(url: str) -> dict:
    with requests.get(url, timeout=TIMEOUT_SECONDS, allow_redirects=False, verify=True,
                      stream=True, headers={"Accept": "application/json"}) as response:
        if response.status_code != 200:
            start = next(response.iter_content(MAX_ERROR_BYTES), b"")
            raise SignInRefused(f"the provider answered HTTP {response.status_code}"
                                + _error_of(start))
        body = bytearray()
        for chunk in response.iter_content(65536):
            body.extend(chunk)
            if len(body) > MAX_DOCUMENT_BYTES:
                raise SignInRefused("the provider's document is too large")
    document = json.loads(bytes(body))
    if not isinstance(document, dict):
        raise SignInRefused("the provider's document is not a JSON object")
    return document


def discover(issuer: str) -> dict:
    """The provider's metadata, with every address in it checked."""
    connections.check_endpoint(issuer, issuer)
    metadata = _get_json(issuer.rstrip("/") + "/.well-known/openid-configuration")
    if metadata.get("issuer") != issuer:
        raise SignInRefused("the discovery document names another issuer")
    for name in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        connections.check_endpoint(metadata.get(name), issuer)
    return metadata


def _client(connection, secret, redirect_uri, metadata) -> OAuth2Session:
    methods = metadata.get("token_endpoint_auth_methods_supported") or ["client_secret_basic"]
    post = "client_secret_basic" not in methods and "client_secret_post" in methods
    return OAuth2Session(
        connection["client_id"], secret, scope=connection["scopes"],
        redirect_uri=redirect_uri, code_challenge_method="S256",
        token_endpoint_auth_method="client_secret_post" if post else "client_secret_basic")


def authorization_url(metadata: dict, connection, redirect_uri: str, pending: dict) -> str:
    with _client(connection, None, redirect_uri, metadata) as client:
        url, _ = client.create_authorization_url(
            metadata["authorization_endpoint"], state=pending["state"],
            nonce=pending["nonce"], code_verifier=pending["code_verifier"])
    return url


def _require_ok(secrets):
    def check(response):
        if response.status_code != 200:
            raise SignInRefused(f"the token endpoint answered HTTP {response.status_code}"
                                + _error_of(response.content, secrets))
        return response
    return check


def sign_in(connection, secret: str, code: str, pending: dict, redirect_uri: str) -> Identity:
    """Exchange *code* and return the identity from a valid ID token."""
    issuer = connection["issuer"]
    metadata = discover(issuer)
    with _client(connection, secret, redirect_uri, metadata) as client:
        client.register_compliance_hook(
            "access_token_response", _require_ok((secret, code, pending["code_verifier"])))
        token = client.fetch_token(
            metadata["token_endpoint"], grant_type="authorization_code", code=code,
            code_verifier=pending["code_verifier"], timeout=TIMEOUT_SECONDS,
            allow_redirects=False, verify=True)
    id_token = token.get("id_token")
    if not isinstance(id_token, str):
        raise SignInRefused("the token response has no ID token")
    claims = verify_id_token(id_token, _get_json(metadata["jwks_uri"]), issuer,
                             connection["client_id"], pending["nonce"])
    return identity(claims, connection["group_claim"])


def verify_id_token(id_token: str, jwks: dict, issuer: str, client_id: str, nonce: str) -> dict:
    """The claims of *id_token*.

    Raises:
        SignInRefused, joserfc.errors.JoseError or ValueError: For a bad
        signature, algorithm, issuer, audience, nonce or time.
    """
    keys = jwks.get("keys")
    if not isinstance(keys, list):
        raise SignInRefused("the provider published no keys")
    keys = [k for k in keys if isinstance(k, dict)
            and k.get("kty") in ("RSA", "EC", "OKP") and k.get("use", "sig") == "sig"]
    if not keys:
        raise SignInRefused("the provider published no signing keys")
    claims = jwt.decode(id_token, KeySet.import_key_set({"keys": keys}),
                        algorithms=ALGORITHMS).claims
    jwt.JWTClaimsRegistry(
        now=int(clock.now().timestamp()), leeway=LEEWAY_SECONDS,
        iss={"essential": True, "value": issuer},
        aud={"essential": True, "value": client_id},
        exp={"essential": True},
        iat={"essential": True},
        sub={"essential": True},
        nonce={"essential": True, "value": nonce},
    ).validate(claims)
    audience = claims["aud"]
    several = isinstance(audience, list) and len(audience) > 1
    if (several or "azp" in claims) and claims.get("azp") != client_id:
        raise SignInRefused("the ID token was issued to another client")
    return claims


def identity(claims: dict, group_claim: str) -> Identity:
    def text(name):
        value = claims.get(name)
        return value if isinstance(value, str) else ""

    subject = text("sub")
    if not subject or len(subject) > 255:
        raise SignInRefused("the ID token has no usable subject")
    groups = claims.get(group_claim)
    if isinstance(groups, str):
        groups = [groups]
    elif not isinstance(groups, list):
        groups = []
    return Identity(subject, text("name") or text("preferred_username"), text("email"),
                    [g for g in groups if isinstance(g, str)])
