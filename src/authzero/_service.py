from __future__ import annotations

import re
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal, TypedDict
from urllib.parse import unquote

from ._encoding import to_json, words
from ._errors import Unavailable, problem_of
from ._http import LATEST, Answer, Clock, Fetch, list_of
from ._issuer import Credential, Issuer
from ._keys import PrivateKey, SigningKey
from ._mcpservers import McpServers

REFRESH_BEFORE = 60


@dataclass(frozen=True, repr=False)
class AccessToken:
    value: str
    type: Literal["Bearer", "DPoP"]
    scopes: tuple[str, ...]
    expires_at: datetime

    def __repr__(self) -> str:
        return "<authzero.AccessToken>"


def _usable(value: object) -> bool:
    return isinstance(value, str) and value.isascii() and value.isprintable() and " " not in value and bool(value)


class Service:
    def __init__(
        self,
        *,
        issuer: str,
        client_id: str,
        client_secret: str | None = None,
        private_key: PrivateKey | None = None,
        resource: str | None = None,
        scopes: Sequence[str] = (),
        dpop: bool = False,
        fetch: Fetch | None = None,
        now: Clock = time.time,
    ) -> None:
        self._issuer = Issuer(issuer, fetch, now)
        self._credential = Credential(client_id, client_secret, private_key)
        if not self._credential.present:
            raise ValueError("a service needs its client_id and a credential")
        self._resource = resource
        self._scopes = list_of("scopes", scopes)
        self._key = SigningKey.fresh() if dpop else None
        self._lock = threading.Lock()
        self._token: AccessToken | None = None
        self._until = 0.0

    def token(self) -> AccessToken:
        return self._get(None)

    def headers(self, method: str, address: str) -> dict[str, str]:
        return self._headers(method, address, self._get(None))

    def call(self, method: str, address: str, body: object = None) -> Any:
        raw = None if body is None else to_json(body)
        token = self._get(None)
        answer = self._send(method, address, raw, token)
        if answer.status == 401:
            answer = self._send(method, address, raw, self._get(token.value))
        if not 200 <= answer.status <= 299:
            raise problem_of(answer.status, answer.headers, answer.body)
        if answer.body is None and not answer.empty:
            raise Unavailable("the answer is not the expected JSON")
        return answer.body

    def _send(self, method: str, address: str, body: bytes | None, token: AccessToken) -> Answer:
        headers = self._headers(method, address, token)
        if body is not None:
            headers["content-type"] = "application/json"
        return self._issuer.transport.send(address, method, headers, body)

    def _headers(self, method: str, address: str, token: AccessToken) -> dict[str, str]:
        return {"authorization": f"{token.type} {token.value}", **self._proof(method, address, token.value)}

    def _proof(self, method: str, address: str, token: str | None = None) -> dict[str, str]:
        return {"dpop": self._key.proof(method, address, token, self._issuer.now())} if self._key else {}

    def _get(self, refused: str | None) -> AccessToken:
        with self._lock:
            if self._token and self._token.value != refused and self._issuer.now() < self._until:
                return self._token
            self._token = None
            address = self._issuer.endpoint("token_endpoint")
            now = self._issuer.now()
            values = {"grant_type": "client_credentials"}
            if self._resource:
                values["resource"] = self._resource
            if self._scopes:
                values["scope"] = " ".join(self._scopes)
            said = self._credential.post(self._issuer, address, values, self._proof("POST", address)) or {}
            value, lifetime, scope = said.get("access_token"), said.get("expires_in"), said.get("scope") or ""
            kind: Literal["Bearer", "DPoP"] = "DPoP" if self._key else "Bearer"
            if (
                not _usable(value)
                or str(said.get("token_type")).lower() != kind.lower()
                or not isinstance(scope, str)
                or isinstance(lifetime, bool)
                or not isinstance(lifetime, (int, float))
                or not 0 <= lifetime < LATEST - now
            ):
                raise Unavailable("the token endpoint answered without a usable token")
            self._token = AccessToken(str(value), kind, words(scope), datetime.fromtimestamp(now + lifetime, timezone.utc))
            self._until = now + lifetime - min(REFRESH_BEFORE, lifetime / 5)
            return self._token


class _Optional(TypedDict, total=False):
    properties: Mapping[str, Any]


class Entity(_Optional):
    type: str
    id: str


class Action(_Optional):
    name: str


class _Context(TypedDict, total=False):
    context: Mapping[str, Any]


class Question(_Context):
    subject: Entity
    action: Action
    resource: Entity


@dataclass(frozen=True)
class Decision:
    allowed: bool
    context: Mapping[str, Any] = field(default_factory=dict)

    def __bool__(self) -> bool:
        return self.allowed


def _decision_of(said: object) -> Decision:
    allowed = said.get("decision") if isinstance(said, dict) else None
    context = (said.get("context") if isinstance(said, dict) else None) or {}
    if not isinstance(allowed, bool) or not isinstance(context, dict):
        raise Unavailable("the answer holds no decision")
    return Decision(allowed, context)


class Decisions:
    def __init__(
        self,
        *,
        issuer: str,
        client_id: str,
        client_secret: str | None = None,
        private_key: PrivateKey | None = None,
        resource: str | None = None,
        scopes: Sequence[str] = ("authzero:evaluate",),
        dpop: bool = False,
        fetch: Fetch | None = None,
        now: Clock = time.time,
    ) -> None:
        self._service = Service(
            issuer=issuer,
            client_id=client_id,
            client_secret=client_secret,
            private_key=private_key,
            resource=resource or f"{issuer}/access",
            scopes=scopes,
            dpop=dpop,
            fetch=fetch,
            now=now,
        )
        self._base = f"{issuer}/access/v1"

    def evaluate(self, question: Question) -> Decision:
        return _decision_of(self._service.call("POST", f"{self._base}/evaluation", question))

    def evaluate_all(self, questions: Sequence[Question]) -> list[Decision]:
        if not questions:
            return []
        said = self._service.call("POST", f"{self._base}/evaluations", {"evaluations": list(questions)})
        found = said.get("evaluations") if isinstance(said, dict) else None
        if not isinstance(found, list) or len(found) != len(questions):
            raise Unavailable("the answer holds no decision")
        return [_decision_of(one) for one in found]


class Management:
    def __init__(
        self,
        *,
        client_id: str,
        client_secret: str | None = None,
        private_key: PrivateKey | None = None,
        issuer: str = "https://console.authzero.dev",
        resource: str | None = None,
        scopes: Sequence[str] = ("op:manage",),
        fetch: Fetch | None = None,
        now: Clock = time.time,
    ) -> None:
        self._service = Service(
            issuer=issuer,
            client_id=client_id,
            client_secret=client_secret,
            private_key=private_key,
            resource=resource or f"{issuer}/api",
            scopes=scopes,
            dpop=True,
            fetch=fetch,
            now=now,
        )
        self._base = f"{issuer}/api/v1"

    def call(self, method: str, path: str, body: object = None) -> Any:
        if not path.startswith("/"):
            raise ValueError("the path has to begin with a slash, such as /applications")
        named = re.split(r"[?#]", path, maxsplit=1)[0][1:].split("/")
        if any(unquote(part) in ("", ".", "..") for part in named):
            raise ValueError("a part of the path cannot be empty or only dots")
        return self._service.call(method, self._base + path, body)

    def mcp_servers(self, application: str) -> McpServers:
        return McpServers(self, application)
