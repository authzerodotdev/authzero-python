from __future__ import annotations

from collections.abc import Awaitable, Callable, Iterable, Mapping, MutableMapping
from dataclasses import dataclass, field
from http import HTTPStatus
from typing import TYPE_CHECKING, Any, Protocol
from urllib.parse import quote

if TYPE_CHECKING:
    from _typeshed.wsgi import StartResponse, WSGIEnvironment

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

_KEPT = "/!$&'()*+,;=:@~"


class Headers(Protocol):
    def items(self) -> Iterable[tuple[str, str]]: ...


@dataclass(frozen=True)
class Reply:
    status: int
    headers: Mapping[str, str] = field(default_factory=dict)
    body: str = ""


def header(pairs: Iterable[tuple[str, str]], name: str) -> str | None:
    found = [value for key, value in pairs if key.lower() == name]
    return ", ".join(found) if found else None


def asgi_headers(scope: Scope) -> list[tuple[str, str]]:
    return [(bytes(name).decode("latin-1"), bytes(value).decode("latin-1")) for name, value in scope["headers"]]


def asgi_path(scope: Scope) -> str:
    raw = scope.get("raw_path")
    path = bytes(raw).decode("latin-1") if raw else quote(scope["path"], _KEPT)
    return path.partition("?")[0]


def wsgi_path(environ: WSGIEnvironment) -> str:
    for name in ("REQUEST_URI", "RAW_URI"):
        raw = environ.get(name)
        if isinstance(raw, str) and raw.startswith("/"):
            return raw.partition("?")[0]
    path = environ.get("SCRIPT_NAME", "") + environ.get("PATH_INFO", "")
    return quote(path.encode("latin-1"), _KEPT)


def _complete(reply: Reply, method: str) -> tuple[list[tuple[str, str]], bytes]:
    body = reply.body.encode()
    if method == "HEAD":
        return list(reply.headers.items()), b""
    return [*reply.headers.items(), *([] if reply.status == 204 else [("content-length", str(len(body)))])], body


async def asgi_send(send: Send, reply: Reply, method: str) -> None:
    headers, body = _complete(reply, method)
    raw = [(name.encode("latin-1"), value.encode("latin-1")) for name, value in headers]
    await send({"type": "http.response.start", "status": reply.status, "headers": raw})
    await send({"type": "http.response.body", "body": body})


def wsgi_send(start_response: StartResponse, reply: Reply, method: str) -> list[bytes]:
    headers, body = _complete(reply, method)
    start_response(f"{reply.status} {HTTPStatus(reply.status).phrase}", headers)
    return [body]
