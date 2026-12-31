from __future__ import annotations

import asyncio
import re
import threading
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, NoReturn

from ._encoding import equal, hash64, text_of, to_json, utf8, words
from ._errors import Refusal, Unavailable
from ._http import Clock, Fetch, list_of, parse_address, seconds_of, split_address
from ._issuer import Credential, Issuer, Keys, KeySet
from ._keys import MAX_TOKEN, PROVED_WITH, AlgorithmName, Jwk, PrivateKey, looks_signed, parse_token, thumbprint
from ._store import MemoryStore, SeenStore
from ._web import ASGIApp, Headers, Receive, Reply, Scope, Send, asgi_headers, asgi_path, asgi_send, header, wsgi_path, wsgi_send

if TYPE_CHECKING:
    from _typeshed.wsgi import StartResponse, WSGIApplication, WSGIEnvironment

LEEWAY = 30
ANSWER_KEPT = 10
MAX_ANSWERS = 10_000
PROOF_MAX_AGE = 60
PROOF_MAX_ID = 200
TOKEN_KEY = "authzero.token"

_AUTHORIZATION = re.compile(r"(bearer|dpop) +([!-+\--~]+)", re.IGNORECASE | re.ASCII)
_OPAQUE = re.compile(r"[!-~]+")
_NOT_PUBLIC = ("d", "k", "p", "q", "dp", "dq", "qi", "oth")


@dataclass(frozen=True)
class Token:
    id: str
    subject: str
    client_id: str
    tenant: str
    scopes: tuple[str, ...]
    entitlements: tuple[str, ...]
    actors: tuple[str, ...]
    authorization_details: tuple[Mapping[str, Any], ...]
    issued_at: datetime | None
    expires_at: datetime
    key_thumbprint: str
    claims: Mapping[str, Any]


def _invalid(reason: str) -> NoReturn:
    raise Refusal("invalid_token", reason)


def _unproved(reason: str) -> NoReturn:
    raise Refusal("invalid_dpop_proof", reason)


def _unreadable() -> NoReturn:
    _invalid("the claims cannot be read")


def _moment(seconds: float) -> datetime:
    return datetime.fromtimestamp(seconds, timezone.utc)


def _text(claims: Mapping[str, Any], name: str) -> str:
    value = claims.get(name)
    if value is not None and not isinstance(value, str):
        _unreadable()
    return value or ""


def _list(claims: Mapping[str, Any], name: str, kind: type) -> tuple[Any, ...]:
    value = claims.get(name)
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(one, kind) for one in value):
        _unreadable()
    return tuple(value)


def _chain(actor: object) -> tuple[str, ...]:
    out = []
    while actor is not None:
        if not isinstance(actor, dict):
            _unreadable()
        out.append(_text(actor, "sub"))
        actor = actor.get("act")
    return tuple(out)


def _allowed(token: Token, scopes: Iterable[str]) -> Token:
    for scope in scopes:
        if scope not in token.scopes:
            raise Refusal("insufficient_scope", f"the token does not have the scope {scope}")
    return token


class Verifier:
    def __init__(
        self,
        *,
        issuer: str,
        audience: str,
        scopes: Sequence[str] = (),
        algorithms: Sequence[AlgorithmName] = ("ES256", "RS256"),
        require_dpop: bool = False,
        client_id: str | None = None,
        client_secret: str | None = None,
        private_key: PrivateKey | None = None,
        proofs: SeenStore | None = None,
        fetch: Fetch | None = None,
        now: Clock = time.time,
    ) -> None:
        self._issuer = Issuer(issuer, fetch, now)
        self._address = parse_address("the audience", audience)
        self._credential = Credential(client_id, client_secret, private_key)
        self._keys = KeySet(self._issuer.transport, now, lambda: self._issuer.endpoint("jwks_uri"))
        self._algorithms = list_of("algorithms", algorithms)
        if not self._algorithms or not all(name in PROVED_WITH for name in self._algorithms):
            raise ValueError("an algorithm is not known")
        self._proofs = MemoryStore(now) if proofs is None else proofs
        self._requires = require_dpop
        self._scopes = list_of("scopes", scopes)
        self._answers: dict[str, tuple[Token | None, float]] = {}
        self._lock = threading.Lock()
        self.audience = audience
        self.metadata_path = f"/.well-known/oauth-protected-resource{self._address.path.removesuffix('/')}"

    def verify(self, token: str, *, scopes: Sequence[str] = ()) -> Token:
        wanted = list_of("scopes", scopes)
        t = self._read(token)
        if t.key_thumbprint or self._requires:
            _unproved("the token needs a proof, so the whole request has to be checked")
        return _allowed(t, wanted)

    def verify_request(self, method: str, path: str, headers: Headers, *, scopes: Sequence[str] = ()) -> Token:
        wanted = list_of("scopes", scopes)
        pairs = list(headers.items())
        return self._check(method, path.partition("?")[0], header(pairs, "authorization"), header(pairs, "dpop"), wanted)

    def refusal(self, error: Exception, *, scopes: Sequence[str] = (), authorization: str | None = None) -> Reply:
        headers = {"content-type": "application/json", "cache-control": "no-store"}
        if not isinstance(error, Refusal):
            return Reply(503, headers, '{"error":"temporarily_unavailable"}')
        code = error.code
        bound = self._requires or code == "invalid_dpop_proof" or (authorization or "").lower().startswith("dpop ")
        params = [f'algs="{" ".join(PROVED_WITH)}"'] if bound else []
        if code != "missing_token":
            params.append(f'error="{code}"')
        if scopes:
            params.append(f'scope="{" ".join(list_of("scopes", scopes))}"')
        params.append(f'resource_metadata="{self._address.origin}{self.metadata_path}"')
        headers["www-authenticate"] = f"{'DPoP' if bound else 'Bearer'} {', '.join(params)}"
        return Reply(403 if code == "insufficient_scope" else 401, headers, to_json({"error": code}).decode("ascii"))

    def metadata(self) -> dict[str, Any]:
        return {
            "resource": self.audience,
            "authorization_servers": [self._issuer.name],
            **({"scopes_supported": list(self._scopes)} if self._scopes else {}),
            "bearer_methods_supported": ["header"],
            **({"dpop_bound_access_tokens_required": True} if self._requires else {}),
            "dpop_signing_alg_values_supported": list(PROVED_WITH),
        }

    def serve_metadata(self, method: str = "GET") -> Reply:
        if method not in ("GET", "HEAD"):
            return Reply(405, {"allow": "GET, HEAD"})
        headers = {"content-type": "application/json", "cache-control": "max-age=300", "access-control-allow-origin": "*"}
        return Reply(200, headers, to_json(self.metadata()).decode("ascii"))

    def wsgi(self, app: WSGIApplication, *, scopes: Sequence[str] = ()) -> WSGIApplication:
        wanted = list_of("scopes", scopes)

        def protected(environ: WSGIEnvironment, start_response: StartResponse) -> Iterable[bytes]:
            method, path = environ["REQUEST_METHOD"], wsgi_path(environ)
            if path == self.metadata_path:
                return wsgi_send(start_response, self.serve_metadata(method), method)
            authorization = environ.get("HTTP_AUTHORIZATION")
            try:
                token = self._check(method, path, authorization, environ.get("HTTP_DPOP"), wanted)
            except Exception as e:
                return wsgi_send(start_response, self.refusal(e, scopes=wanted, authorization=authorization), method)
            environ[TOKEN_KEY] = token
            return app(environ, start_response)

        return protected

    def asgi(self, app: ASGIApp, *, scopes: Sequence[str] = ()) -> ASGIApp:
        wanted = list_of("scopes", scopes)

        async def protected(scope: Scope, receive: Receive, send: Send) -> None:
            kind = scope["type"]
            if kind == "lifespan":
                return await app(scope, receive, send)
            if kind not in ("http", "websocket"):
                raise ValueError(f"a connection of the type {kind} cannot be checked")
            method, path = scope.get("method", "GET"), asgi_path(scope)
            if kind == "http" and path == self.metadata_path:
                return await asgi_send(send, self.serve_metadata(method), method)
            pairs = asgi_headers(scope)
            authorization = header(pairs, "authorization")
            try:
                token = await asyncio.to_thread(self._check, method, path, authorization, header(pairs, "dpop"), wanted)
            except Exception as e:
                if kind == "websocket":
                    return await send({"type": "websocket.close", "code": 1008})
                return await asgi_send(send, self.refusal(e, scopes=wanted, authorization=authorization), method)
            await app({**scope, TOKEN_KEY: token}, receive, send)

        return protected

    def _check(self, method: str, path: str, authorization: str | None, dpop: str | None, scopes: tuple[str, ...]) -> Token:
        if authorization is None:
            raise Refusal("missing_token", "there is no token")
        sent = _AUTHORIZATION.fullmatch(authorization)
        if not sent:
            _invalid("the Authorization header holds no token")
        token = sent[2]
        t = self._read(token)
        bound = bool(t.key_thumbprint)
        if bound != (sent[1].lower() == "dpop"):
            _invalid("the scheme does not fit the token")
        if self._requires and not bound:
            _invalid("the token is not bound to a key")
        if bound:
            self._prove(dpop, method, path, token, t.key_thumbprint)
        return _allowed(t, scopes)

    def _read(self, token: str) -> Token:
        if not isinstance(token, str) or not token:
            _invalid("it is not a signed JWT")
        if not looks_signed(token):
            return self._introspect(token)
        t = parse_token(token)
        if not t:
            _invalid("it is not a signed JWT")
        if not t.is_type("at+jwt"):
            _invalid("it is not an access token")
        algorithm, kid = t.header.get("alg"), t.header.get("kid")
        if algorithm not in self._algorithms:
            _invalid("the algorithm is not allowed")
        if not isinstance(kid, str) or not kid:
            _invalid("the token names no key")

        def named(keys: Keys) -> Jwk | None:
            return next((key for key in keys if key.get("kid") == kid and key.get("use") in (None, "sig")), None)

        key = self._keys.find(named)
        if key is None:
            _invalid("the key of the token is unknown")
        if key.get("alg") not in (None, algorithm):
            _invalid("the key does not fit")
        if not t.signed_with(key):
            _invalid("the signature is not valid")
        return self._claims(t.claims, signed=True)

    def _claims(self, c: Mapping[str, Any], *, signed: bool) -> Token:
        now = self._issuer.now()
        exp, iat, nbf = (seconds_of(c.get(name)) for name in ("exp", "iat", "nbf"))
        subject, client, name, tenant = (_text(c, name) for name in ("sub", "client_id", "jti", "tenant_id"))
        audience, bound = c.get("aud"), c.get("cnf")
        audiences = _list(c, "aud", str) if isinstance(audience, list) else (_text(c, "aud"),)
        thumb = text_of(bound.get("jkt")) if isinstance(bound, dict) else ""
        starts = c.get("nbf")
        token_scopes, entitlements = words(_text(c, "scope")), _list(c, "entitlements", str)
        actors, details = _chain(c.get("act")), _list(c, "authorization_details", dict)
        if (signed or "iss" in c) and c.get("iss") != self._issuer.name:
            _invalid("it is from another issuer")
        if self.audience not in audiences:
            _invalid("it is for another audience")
        if exp is None or now >= exp + (LEEWAY if signed else 0):
            _invalid("it has expired")
        if iat > now + LEEWAY if iat is not None else signed or "iat" in c:
            _invalid("it was not issued yet")
        if nbf > now + LEEWAY if nbf is not None else isinstance(starts, bool) or starts not in (None, 0):
            _invalid("it is not valid yet")
        if signed and not (subject and client and name):
            _invalid("a claim is missing")
        if "cnf" in c and (not thumb or len(c["cnf"]) != 1):
            _invalid("it is bound in a way that cannot be checked")
        return Token(
            id=name,
            subject=subject,
            client_id=client,
            tenant=tenant,
            scopes=token_scopes,
            entitlements=entitlements,
            actors=actors,
            authorization_details=details,
            issued_at=None if iat is None else _moment(iat),
            expires_at=_moment(exp),
            key_thumbprint=thumb,
            claims=c,
        )

    def _introspect(self, token: str) -> Token:
        if not self._credential.present or len(token) > MAX_TOKEN or not _OPAQUE.fullmatch(token):
            _invalid("it is not a signed JWT")
        now, name = self._issuer.now(), hash64(token)
        with self._lock:
            t, until = self._answers.get(name, (None, 0.0))
        if now >= until:
            address = self._issuer.endpoint("introspection_endpoint")
            said = self._credential.post(self._issuer, address, {"token": token, "token_type_hint": "access_token"})
            if said is None or not isinstance(said.get("active"), bool):
                raise Unavailable("the token could not be introspected")
            t = self._claims(said, signed=False) if said["active"] else None
            self._keep(name, t, now)
        return t or _invalid("it is not active")

    def _keep(self, name: str, token: Token | None, now: float) -> None:
        until = now + ANSWER_KEPT
        with self._lock:
            if len(self._answers) >= MAX_ANSWERS:
                self._answers = {known: kept for known, kept in self._answers.items() if now < kept[1]}
                if len(self._answers) >= MAX_ANSWERS:
                    self._answers = {}
            self._answers[name] = token, min(until, token.expires_at.timestamp()) if token else until

    def _prove(self, sent: str | None, method: str, path: str, token: str, bound: str) -> None:
        if not sent or "," in sent:
            _unproved("the request needs exactly one proof")
        p = parse_token(sent)
        if not p:
            _unproved("it is not a signed JWT")
        jwk = p.header.get("jwk")
        if not p.is_type("dpop+jwt") or not isinstance(jwk, dict) or any(name in jwk for name in _NOT_PUBLIC):
            _unproved("it is not a proof with a public key")
        if not p.signed_with(jwk):
            _unproved("the signature is not valid")
        if not equal(thumbprint(jwk), bound):
            _unproved("the token is bound to another key")
        c = p.claims
        at, name, address = seconds_of(c.get("iat")), text_of(c.get("jti")), split_address(c.get("htu"))
        if c.get("htm") != method:
            _unproved("the proof is for another method")
        if not address or (address.origin, address.path or "/") != (self._address.origin, path or "/"):
            _unproved("the proof is for another address")
        if at is None or abs(self._issuer.now() - at) > PROOF_MAX_AGE:
            _unproved("the proof is too old or too new")
        if not equal(text_of(c.get("ath")), hash64(token)):
            _unproved("the proof is for another token")
        if not name or len(utf8(name)) > PROOF_MAX_ID:
            _unproved("the proof has no usable ID")
        if not self._proofs.add(f"proof:{hash64(f'{bound} {name}')}", at + PROOF_MAX_AGE + 1):
            _unproved("the proof was used before")
