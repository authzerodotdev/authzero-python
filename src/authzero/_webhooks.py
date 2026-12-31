from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import inspect
import re
import time
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ._encoding import from_base64, parse_object, utf8
from ._errors import Refusal
from ._http import Clock, Fetch, Transport, list_of, parse_address
from ._issuer import Keys, KeySet
from ._keys import PublicKey, public_key, signed_by
from ._store import MemoryStore, SeenStore
from ._web import ASGIApp, Headers, Receive, Reply, Scope, Send, asgi_headers, asgi_send, header, wsgi_send

if TYPE_CHECKING:
    from _typeshed.wsgi import StartResponse, WSGIApplication, WSGIEnvironment

TOLERANCE = 300
REMEMBERED = 73 * 3600
MAX_DELIVERY = 1 << 20
MIN_SECRET = 16

_TIMESTAMP = re.compile(r"[0-9]{1,12}")


@dataclass(frozen=True)
class Event:
    id: str
    source: str
    type: str
    subject: str
    time: str
    application: str
    tenant: str
    sequence: int
    data: Mapping[str, Any]


def _event_of(body: bytes) -> Event:
    said = parse_object(body)
    if said is None:
        raise ValueError("the body is not an event")

    def text(name: str) -> str:
        value = said.get(name)
        if value is not None and not isinstance(value, str):
            raise ValueError("the body is not an event")
        return value or ""

    sequence, data = said.get("sequence") or 0, said.get("data") or {}
    if not isinstance(sequence, int) or not isinstance(data, dict):
        raise ValueError("the body is not an event")
    return Event(
        id=text("id"),
        source=text("source"),
        type=text("type"),
        subject=text("subject"),
        time=text("time"),
        application=text("applicationid"),
        tenant=text("orgid"),
        sequence=sequence,
        data=data,
    )


def _seen_id(name: str) -> str:
    return f"webhook:{name}"


class Webhooks:
    def __init__(
        self,
        *,
        keys: Sequence[str] = (),
        key_set: str | None = None,
        seen: SeenStore | None = None,
        fetch: Fetch | None = None,
        now: Clock = time.time,
    ) -> None:
        self._secrets: list[bytes] = []
        self._public: list[PublicKey] = []
        for key in list_of("keys", keys):
            self._add(key)
        self._now = now
        self._seen = MemoryStore(now) if seen is None else seen
        self._published: KeySet | None = None
        if key_set:
            address = parse_address("the key set", key_set).text
            self._published = KeySet(Transport(fetch), now, lambda: address)
        if not self._secrets and not self._public and not self._published:
            raise ValueError("webhooks need a key or the address of a key set")

    def _add(self, key: str) -> None:
        raw = from_base64(key[key.find("_") + 1 :]) or b""
        if key.startswith("whsec_") and len(raw) >= MIN_SECRET:
            self._secrets.append(raw)
        elif key.startswith("whpk_") and len(raw) == 32:
            self._public.append(Ed25519PublicKey.from_public_bytes(raw))
        else:
            raise ValueError("the key of a webhook begins with whsec_ or whpk_")

    def verify(self, headers: Headers, body: bytes | str) -> None:
        pairs = list(headers.items())
        name, timestamp = header(pairs, "webhook-id"), header(pairs, "webhook-timestamp") or ""
        now = self._now()
        if not name or not _TIMESTAMP.fullmatch(timestamp):
            raise Refusal("bad_signature", "a header is missing")
        if int(timestamp) < int(now) - TOLERANCE:
            raise Refusal("timestamp_too_old", "it was signed more than 5 minutes ago")
        if int(timestamp) > int(now) + TOLERANCE:
            raise Refusal("timestamp_too_new", "it was signed in the future")
        message = utf8(f"{name}.{timestamp}.") + (utf8(body) if isinstance(body, str) else bytes(body))
        if not self._signed(message, header(pairs, "webhook-signature") or ""):
            raise Refusal("bad_signature", "no signature fits a key")
        if not self._seen.add(_seen_id(name), now + REMEMBERED):
            raise Refusal("duplicate_id", "it arrived before")

    def _signed(self, message: bytes, sent: str) -> bool:
        given: dict[str, list[bytes]] = {"v1": [], "v1a": []}
        for one in sent.split(" "):
            version, _, encoded = one.partition(",")
            if version in given and (raw := from_base64(encoded)):
                given[version].append(raw)
        for secret in self._secrets:
            mac = hmac.digest(secret, message, hashlib.sha256)
            if any(hmac.compare_digest(mac, raw) for raw in given["v1"]):
                return True

        def fits(key: PublicKey) -> bool:
            return any(signed_by(key, "EdDSA", raw, message) for raw in given["v1a"])

        def published(keys: Keys) -> bool:
            usable = (public_key(key) for key in keys if key.get("kty") == "OKP" and key.get("use") in (None, "sig"))
            return any(fits(key) for key in usable if key)

        if any(fits(key) for key in self._public):
            return True
        return bool(self._published and given["v1a"] and self._published.find(published))

    def _refused(self, headers: Headers, body: bytes | None) -> int | None:
        if body is None:
            return 400
        try:
            self.verify(headers, body)
        except Refusal as e:
            return 204 if e.code == "duplicate_id" else 401
        except Exception:
            return 503
        return None

    def _forget(self, headers: Headers) -> None:
        with contextlib.suppress(Exception):
            self._seen.remove(_seen_id(header(headers.items(), "webhook-id") or ""))

    def wsgi(self, handler: Callable[[Event], object]) -> WSGIApplication:
        if inspect.iscoroutinefunction(handler):
            raise TypeError("a function of WSGI cannot be async")

        def receive(environ: WSGIEnvironment, start_response: StartResponse) -> Iterable[bytes]:
            method = environ["REQUEST_METHOD"]
            if method != "POST":
                return wsgi_send(start_response, Reply(405, {"allow": "POST"}), method)
            headers = {name[5:].replace("_", "-"): value for name, value in environ.items() if name.startswith("HTTP_WEBHOOK_")}
            body = _wsgi_body(environ)
            status = self._refused(headers, body)
            if status is None and body is not None:
                status = self._handle(headers, body, handler)
            return wsgi_send(start_response, Reply(status or 500), method)

        return receive

    def _handle(self, headers: Headers, body: bytes, handler: Callable[[Event], object]) -> int:
        try:
            if inspect.isawaitable(handler(_event_of(body))):
                raise TypeError("a function of WSGI cannot be async")
        except BaseException as e:
            self._forget(headers)
            if isinstance(e, Exception):
                return 500
            raise
        return 204

    def asgi(self, handler: Callable[[Event], Awaitable[object] | object]) -> ASGIApp:

        async def app(scope: Scope, receive: Receive, send: Send) -> None:
            if scope["type"] != "http":
                raise ValueError("webhooks come over HTTP")
            method = scope["method"]
            if method != "POST":
                return await asgi_send(send, Reply(405, {"allow": "POST"}), method)
            headers = _Pairs(asgi_headers(scope))
            body = await _asgi_body(receive)
            claim = asyncio.ensure_future(asyncio.to_thread(self._refused, headers, body))
            try:
                status = await asyncio.shield(claim)
            except asyncio.CancelledError:
                if body is not None and await claim is None:
                    await asyncio.to_thread(self._forget, headers)
                raise
            if status is None and body is not None:
                status = await self._handle_async(headers, body, handler)
            await asgi_send(send, Reply(status or 500), method)

        return app

    async def _handle_async(self, headers: Headers, body: bytes, handler: Callable[[Event], Awaitable[object] | object]) -> int:
        try:
            result = await asyncio.to_thread(handler, _event_of(body))
            if inspect.isawaitable(result):
                await result
        except BaseException as e:
            await asyncio.shield(asyncio.to_thread(self._forget, headers))
            if isinstance(e, Exception):
                return 500
            raise
        return 204


class _Pairs:
    def __init__(self, pairs: list[tuple[str, str]]) -> None:
        self._pairs = pairs

    def items(self) -> Iterable[tuple[str, str]]:
        return self._pairs


def _wsgi_body(environ: WSGIEnvironment) -> bytes | None:
    length = environ.get("CONTENT_LENGTH") or ""
    if not length and environ.get("wsgi.input_terminated"):
        body: bytes = environ["wsgi.input"].read(MAX_DELIVERY + 1)
        return body if len(body) <= MAX_DELIVERY else None
    if length and (not re.fullmatch(r"[0-9]{1,9}", length) or int(length) > MAX_DELIVERY):
        return None
    body = environ["wsgi.input"].read(int(length)) if length else b""
    return body if len(body) == int(length or 0) else None


async def _asgi_body(receive: Receive) -> bytes | None:
    parts, size, more = [], 0, True
    while more:
        message = await receive()
        if message["type"] != "http.request":
            return None
        part = message.get("body", b"")
        size += len(part)
        if size > MAX_DELIVERY:
            return None
        parts.append(part)
        more = message.get("more_body", False)
    return b"".join(parts)
