from __future__ import annotations

import asyncio
import io
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote
from wsgiref.util import setup_testing_defaults


@dataclass
class Got:
    status: int
    headers: dict[str, str]
    body: bytes


def call_wsgi(app: Any, path: str, headers: Mapping[str, str] | None = None, method: str = "GET", body: bytes = b"", **more: Any) -> Got:
    where, _, query = path.partition("?")
    environ: dict[str, Any] = {"REQUEST_METHOD": method, "PATH_INFO": unquote(where, "latin-1"), "QUERY_STRING": query, "wsgi.input": io.BytesIO(body)}
    environ["CONTENT_LENGTH"] = str(len(body)) if body else ""
    setup_testing_defaults(environ)
    environ |= {"HTTP_" + name.upper().replace("-", "_"): value for name, value in (headers or {}).items()}
    environ |= more
    seen: list[Any] = []

    def start_response(status: str, answered: list[tuple[str, str]], exc_info: object = None) -> None:
        seen.extend([int(status.split()[0]), dict(answered)])

    raw = b"".join(app(environ, start_response))
    return Got(seen[0], seen[1], raw)


def call_asgi(
    app: Any, path: str, headers: Mapping[str, str] | Iterable[tuple[str, str]] | None = None, method: str = "GET", body: bytes = b"", kind: str = "http", raw: bool = True
) -> Got:
    where, _, query = path.partition("?")
    pairs = headers.items() if isinstance(headers, Mapping) else headers or []
    scope: dict[str, Any] = {
        "type": kind,
        "path": unquote(where),
        "query_string": query.encode(),
        "headers": [(name.lower().encode(), value.encode()) for name, value in pairs],
    }
    if kind == "http":
        scope["method"] = method
    if raw:
        scope["raw_path"] = where.encode()
    middle = len(body) // 2
    incoming: list[dict[str, Any]] = [
        {"type": "http.request", "body": body[:middle], "more_body": True},
        {"type": "http.request", "body": body[middle:]},
        {"type": "http.disconnect"},
    ]
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return incoming.pop(0)

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    asyncio.run(app(scope, receive, send))
    if kind == "websocket":
        return Got(sent[0].get("code", 0), {}, sent[0]["type"].encode())
    return Got(
        sent[0]["status"],
        {name.decode(): value.decode() for name, value in sent[0]["headers"]},
        b"".join(message["body"] for message in sent[1:]),
    )
