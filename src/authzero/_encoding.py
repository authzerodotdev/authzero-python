from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from typing import Any

_BASE64URL = re.compile(r"[A-Za-z0-9_-]*")


def utf8(text: str) -> bytes:
    return text.encode("utf-8", "surrogatepass")


def equal(a: str, b: str) -> bool:
    return hmac.compare_digest(utf8(a), utf8(b))


def to_base64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def from_base64(text: str) -> bytes | None:
    try:
        raw = base64.b64decode(text, validate=True)
    except ValueError:
        return None
    return raw if to_base64(raw) == text else None


def to_base64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def from_base64url(text: object) -> bytes | None:
    if not isinstance(text, str) or not _BASE64URL.fullmatch(text):
        return None
    return from_base64(text.replace("-", "+").replace("_", "/") + "=" * (-len(text) % 4))


def hash64(text: str) -> str:
    return to_base64url(hashlib.sha256(utf8(text)).digest())


def _refuse_constant(name: str) -> None:
    raise ValueError(f"{name} is not JSON")


def parse_object(raw: bytes) -> dict[str, Any] | None:
    try:
        value = json.loads(raw.decode("utf-8"), parse_constant=_refuse_constant)
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def to_json(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":"), allow_nan=False).encode("ascii")


def text_of(value: object) -> str:
    return value if isinstance(value, str) else ""


def words(value: str) -> tuple[str, ...]:
    return tuple(word for word in value.split(" ") if word)
