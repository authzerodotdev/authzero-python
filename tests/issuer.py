from __future__ import annotations

import json
import secrets
import threading
from collections import Counter
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from authzero import Refusal, Request, Response, Verifier
from authzero._encoding import hash64
from authzero._keys import SigningKey

API = "https://api.example.com/v1"
ISSUER = "https://north.example.com"
START = 1_800_000_000
AT = {"typ": "at+jwt", "kid": "one"}

MAKERS: dict[str, Callable[[], object]] = {
    "ES256": lambda: ec.generate_private_key(ec.SECP256R1()),
    "ES384": lambda: ec.generate_private_key(ec.SECP384R1()),
    "RS256": lambda: rsa.generate_private_key(65537, 2048),
    "EdDSA": ed25519.Ed25519PrivateKey.generate,
}


def new_key(name: str | None = None, algorithm: str = "ES256") -> SigningKey:
    if algorithm == "PS256":
        made = SigningKey.of(MAKERS["RS256"](), name)
        return SigningKey(algorithm, made.key, name, made.jwk)
    return SigningKey.of(MAKERS[algorithm](), name)


def answer(body: object = None, status: int = 200, headers: Mapping[str, str] | None = None) -> Response:
    return Response(status, headers or {}, b"" if body is None else json.dumps(body).encode())


class FakeIssuer:
    def __init__(self) -> None:
        self.key = new_key("one")
        self.keys = [self.key]
        self.at: float = START
        self.hits: Counter[str] = Counter()
        self.down = False
        self.status = 200
        self.answer: object = {}
        self.metadata: dict[str, Any] = {
            "issuer": ISSUER,
            "jwks_uri": f"{ISSUER}/keys",
            "token_endpoint": f"{ISSUER}/token",
            "introspection_endpoint": f"{ISSUER}/introspect",
        }
        self.respond: Callable[[str, Request], Response] | None = None
        self.sent: Request
        self.form: dict[str, str] = {}
        self._lock = threading.Lock()

    def now(self) -> float:
        return self.at

    def fetch(self, request: Request) -> Response:
        path = urlsplit(request.url).path
        with self._lock:
            self.hits[path] += 1
        if self.down:
            return answer(status=502)
        if path == "/.well-known/oauth-authorization-server":
            return answer(self.metadata)
        if path == "/keys":
            return answer({"keys": [{**key.jwk, "kid": key.id, "use": "sig", "alg": key.algorithm} for key in self.keys]})
        self.sent = request
        self.form = dict(parse_qsl((request.body or b"").decode()))
        return self.respond(path, request) if self.respond else answer(self.answer, self.status)

    def claims(self, **change: Any) -> dict[str, Any]:
        claims = {
            "iss": ISSUER,
            "sub": "user-1",
            "aud": API,
            "client_id": "web-app",
            "scope": "invoices:read invoices:write",
            "jti": "token-1",
            "iat": int(self.at),
            "exp": int(self.at) + 3600,
            **change,
        }
        return {name: value for name, value in claims.items() if value is not ...}

    def signed(self, key: SigningKey, header: Mapping[str, Any], **change: Any) -> str:
        return key.sign(header, self.claims(**change))

    def token(self, **change: Any) -> str:
        return self.signed(self.key, AT, **change)

    def verifier(self, **change: Any) -> Verifier:
        return Verifier(**{"issuer": ISSUER, "audience": API, "fetch": self.fetch, "now": self.now, **change})

    def proof(
        self,
        key: SigningKey,
        token: str = "",
        method: str = "GET",
        address: str = f"{API}/invoices",
        at: float | None = None,
        header: Mapping[str, Any] | None = None,
        claims: Mapping[str, Any] | None = None,
    ) -> str:
        made = {"htm": method, "htu": address, "jti": secrets.token_hex(16), "iat": int(self.at if at is None else at)}
        if token:
            made["ath"] = hash64(token)
        return key.sign({"typ": "dpop+jwt", "jwk": key.jwk, **(header or {})}, {**made, **(claims or {})})


def code_of(work: Callable[..., object], *args: Any, **kwargs: Any) -> str:
    try:
        work(*args, **kwargs)
    except Refusal as e:
        return e.code
    except Exception as e:
        return f"another error: {e!r}"
    return ""
