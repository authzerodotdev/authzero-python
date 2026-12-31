from __future__ import annotations

import secrets
import threading
from collections.abc import Callable, Mapping
from typing import Any, TypeVar
from urllib.parse import quote_plus, urlencode

from ._encoding import to_base64, utf8
from ._errors import Unavailable, problem_of
from ._http import Clock, Fetch, Transport, parse_address
from ._keys import PrivateKey, SigningKey

METADATA_FRESH = 3600
KEYS_FRESH = 300
KEYS_USABLE = 3600
KEYS_INTERVAL = 60
KEYS_RETRY = 5
MAX_KEYS = 100
ASSERTION_LIFETIME = 60

Keys = list[dict[str, Any]]
Found = TypeVar("Found")


class KeySet:
    def __init__(self, transport: Transport, now: Clock, locate: Callable[[], str]) -> None:
        self._transport = transport
        self._now = now
        self._locate = locate
        self._lock = threading.Lock()
        self._keys: Keys | None = None
        self._loaded = 0.0
        self._tried = float("-inf")
        self._failure: Unavailable | None = None

    def find(self, matches: Callable[[Keys], Found | None]) -> Found | None:
        with self._lock:
            now = self._now()
            fresh = self._keys is not None and now - self._loaded < KEYS_FRESH
            if fresh and self._keys is not None and (found := matches(self._keys)):
                return found
            if now - self._tried >= (KEYS_INTERVAL if fresh else KEYS_RETRY):
                self._tried = now
                try:
                    self._keys, self._loaded, self._failure = self._load(), now, None
                except Unavailable as e:
                    self._failure = e
            if self._keys is not None and now - self._loaded < KEYS_USABLE:
                return matches(self._keys)
            raise Unavailable(str(self._failure or "the keys are too old")) from self._failure

    def _load(self) -> Keys:
        address = self._locate()
        answer = self._transport.send(address)
        keys = (answer.body or {}).get("keys")
        if answer.status != 200 or not isinstance(keys, list) or len(keys) > MAX_KEYS:
            raise Unavailable(f"{address} answered {answer.status} and no key set")
        return [key for key in keys if isinstance(key, dict)]


class Issuer:
    def __init__(self, name: str, fetch: Fetch | None, now: Clock) -> None:
        self.name = name
        self.address = parse_address("the issuer", name)
        if "?" in name or name.endswith("/"):
            raise ValueError("the issuer is the address of the application without a slash at the end")
        self.transport = Transport(fetch)
        self.now = now
        self._lock = threading.Lock()
        self._metadata: dict[str, Any] | None = None
        self._loaded = 0.0

    def metadata(self) -> dict[str, Any]:
        with self._lock:
            if self._metadata is not None and self.now() - self._loaded < METADATA_FRESH:
                return self._metadata
            answer = self.transport.send(f"{self.address.origin}/.well-known/oauth-authorization-server{self.address.path}")
            if answer.status == 404:
                answer = self.transport.send(f"{self.name}/.well-known/openid-configuration")
            if answer.status != 200 or answer.body is None:
                raise Unavailable(f"{self.name} answered {answer.status} and no metadata")
            if answer.body.get("issuer") != self.name:
                raise Unavailable(f"the metadata at {self.name} belongs to another issuer")
            self._metadata, self._loaded = answer.body, self.now()
            return self._metadata

    def endpoint(self, member: str) -> str:
        try:
            address = parse_address(f"{member} of the issuer", self.metadata().get(member))
        except ValueError as e:
            raise Unavailable(str(e)) from None
        if address.scheme != "https" and self.address.scheme == "https":
            raise Unavailable(f"{member} of the issuer has to be an https address")
        return address.text


class Credential:
    def __init__(self, client_id: str | None, client_secret: str | None, private_key: PrivateKey | None) -> None:
        if client_secret and private_key:
            raise ValueError("give client_secret or private_key, not both")
        self.present = bool(client_secret or private_key)
        if self.present and not client_id:
            raise ValueError("a credential needs its client_id")
        self._client_id = client_id or ""
        self._secret = client_secret or ""
        self._key = SigningKey.read(private_key) if private_key else None

    def post(self, issuer: Issuer, address: str, values: Mapping[str, str], headers: Mapping[str, str] | None = None) -> dict[str, Any] | None:
        form = dict(values)
        sent = {"content-type": "application/x-www-form-urlencoded", **(headers or {})}
        if self._key:
            now = int(issuer.now())
            claims = {"iss": self._client_id, "sub": self._client_id, "aud": issuer.name, "jti": secrets.token_urlsafe(24), "iat": now, "exp": now + ASSERTION_LIFETIME}
            header = {"typ": "JWT", **({"kid": self._key.id} if self._key.id else {})}
            form["client_id"] = self._client_id
            form["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
            form["client_assertion"] = self._key.sign(header, claims)
        else:
            sent["authorization"] = f"Basic {to_base64(utf8(f'{quote_plus(self._client_id)}:{quote_plus(self._secret)}'))}"
        answer = issuer.transport.send(address, "POST", sent, urlencode(form).encode("ascii"))
        if answer.status != 200:
            raise problem_of(answer.status, answer.headers, answer.body)
        return answer.body
