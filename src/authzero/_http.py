from __future__ import annotations

import http.client
import ipaddress
import re
import time
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from ._encoding import parse_object
from ._errors import Unavailable

TIMEOUT = 10.0
MAX_ANSWER = 4 << 20
LATEST = 253_402_300_800

Clock = Callable[[], float]

_PRINTABLE = re.compile(r"[!-\[\]-~]+")
_DEFAULT_PORTS = {"https": ":443", "http": ":80"}


@dataclass(frozen=True)
class Request:
    method: str
    url: str
    headers: Mapping[str, str] = field(repr=False)
    body: bytes | None = field(default=None, repr=False)


@dataclass(frozen=True)
class Response:
    status: int
    headers: Mapping[str, str] = field(repr=False)
    body: bytes = field(repr=False)


Fetch = Callable[[Request], Response]


@dataclass(frozen=True)
class Address:
    text: str
    scheme: str
    host: str
    path: str

    @property
    def origin(self) -> str:
        return f"{self.scheme}://{self.host}"


def split_address(text: object) -> Address | None:
    if not isinstance(text, str) or not _PRINTABLE.fullmatch(text):
        return None
    try:
        u = urlsplit(text)
        name, _ = u.hostname, u.port
    except ValueError:
        return None
    if not name or "@" in u.netloc or u.scheme not in _DEFAULT_PORTS:
        return None
    return Address(text, u.scheme, u.netloc.lower().removesuffix(_DEFAULT_PORTS[u.scheme]), u.path)


def _local(address: Address) -> bool:
    name = urlsplit(address.text).hostname or ""
    try:
        return name == "localhost" or ipaddress.ip_address(name).is_loopback
    except ValueError:
        return False


def parse_address(name: str, text: object) -> Address:
    address = split_address(text)
    if not address or "#" in address.text or (address.scheme != "https" and not _local(address)):
        raise ValueError(f"{name} has to be an https address")
    return address


def list_of(name: str, given: Sequence[str]) -> tuple[str, ...]:
    if isinstance(given, str):
        raise TypeError(f"{name} has to be a list")
    return tuple(given)


def seconds_of(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 < value < LATEST:
        return None
    return int(value) or None


@dataclass(frozen=True)
class Answer:
    status: int
    headers: Mapping[str, str]
    empty: bool
    body: dict[str, Any] | None


def _default_fetch() -> Fetch:
    opener = urllib.request.OpenerDirector()
    for handler in (urllib.request.ProxyHandler(), urllib.request.HTTPHandler(), urllib.request.HTTPSHandler(), urllib.request.UnknownHandler()):
        opener.add_handler(handler)

    def fetch(request: Request) -> Response:
        end = time.monotonic() + TIMEOUT
        sent = urllib.request.Request(request.url, request.body, dict(request.headers), method=request.method)
        parts: list[bytes] = []
        size = 0
        with opener.open(sent, timeout=TIMEOUT) as answer:
            while size <= MAX_ANSWER and (part := answer.read1(1 << 16)):
                parts.append(part)
                size += len(part)
                if time.monotonic() > end:
                    raise TimeoutError("the answer takes too long")
            if size <= MAX_ANSWER and answer.length:
                raise http.client.HTTPException("the answer broke off")
            return Response(answer.status, dict(answer.headers.items()), b"".join(parts))

    return fetch


class Transport:
    def __init__(self, fetch: Fetch | None) -> None:
        self._fetch = fetch or _default_fetch()

    def send(self, address: str, method: str = "GET", headers: Mapping[str, str] | None = None, body: bytes | None = None) -> Answer:
        host = urlsplit(address).netloc
        sent = {"accept": "application/json", "user-agent": "authzero-python", **(headers or {})}
        try:
            response = self._fetch(Request(method, address, sent, body))
        except Exception as e:
            raise Unavailable(f"{host} could not be asked") from e
        if len(response.body) > MAX_ANSWER:
            raise Unavailable(f"the answer of {host} is too long")
        found = {name.lower(): value for name, value in response.headers.items()}
        return Answer(response.status, found, not response.body, parse_object(response.body))
