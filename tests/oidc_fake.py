"""A small OIDC provider on localhost, with a real signing key and real HTTP.

``claims`` overrides ID token claims (None removes one). The token endpoint
checks the client secret, the code, the redirect address and the PKCE verifier.
"""

import base64
import hashlib
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from joserfc import jwt
from joserfc.jwk import RSAKey

CLIENT_ID = "ip-active-response"
CLIENT_SECRET = "fake-provider-secret"


class Provider:
    def __init__(self):
        self.key = RSAKey.generate_key(2048, parameters={"kid": "k1"})
        self.claims, self.metadata, self.codes = {}, {}, {}
        self.forge = None  # (valid ID token) -> the token to send instead
        self.refusal = None  # (status, document) to answer the discovery request with
        provider = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def answer(self, status, document):
                body = json.dumps(document).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path == "/.well-known/openid-configuration":
                    self.answer(*(provider.refusal or (200, provider.discovery())))
                elif self.path == "/jwks":
                    self.answer(200, {"keys": [provider.key.as_dict(private=False)]})
                else:
                    self.answer(404, {})

            def do_POST(self):
                length = int(self.headers["Content-Length"])
                form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
                self.answer(*provider.token(form, self.headers.get("Authorization", "")))

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.issuer = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def discovery(self):
        return {"issuer": self.issuer, "authorization_endpoint": f"{self.issuer}/authorize",
                "token_endpoint": f"{self.issuer}/token", "jwks_uri": f"{self.issuer}/jwks",
                **self.metadata}

    def authorize(self, url, subject="subject-1"):
        """Approve the authorization request *url*; return the code and state."""
        query = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        assert query["response_type"] == "code" and query["client_id"] == CLIENT_ID
        assert query["code_challenge_method"] == "S256"
        code = secrets.token_urlsafe(16)
        self.codes[code] = (query, subject)
        return code, query["state"]

    def token(self, form, authorization):
        basic = base64.b64encode(f"{CLIENT_ID}:{CLIENT_SECRET}".encode()).decode()
        if authorization != f"Basic {basic}":
            return 401, {"error": "invalid_client"}
        query, subject = self.codes.pop(form.get("code"), (None, None))
        challenge = base64.urlsafe_b64encode(hashlib.sha256(
            form.get("code_verifier", "").encode()).digest()).rstrip(b"=").decode()
        if (query is None or challenge != query["code_challenge"]
                or form.get("redirect_uri") != query["redirect_uri"]):
            return 400, {"error": "invalid_grant"}
        id_token = self.id_token(subject, query["nonce"])
        return 200, {"access_token": "unused", "token_type": "Bearer",
                     "id_token": self.forge(id_token) if self.forge else id_token}

    def id_token(self, subject, nonce, key=None, header=None):
        now = int(time.time())
        claims = {"iss": self.issuer, "aud": CLIENT_ID, "sub": subject, "nonce": nonce,
                  "iat": now, "exp": now + 300, "name": "Sam Example",
                  "email": "sam@example.invalid", **self.claims}
        claims = {k: v for k, v in claims.items() if v is not None}
        return jwt.encode(header or {"alg": "RS256", "kid": "k1"}, claims, key or self.key)
