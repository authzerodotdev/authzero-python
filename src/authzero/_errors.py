from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any, Literal

from ._encoding import text_of

RefusalCode = Literal[
    "missing_token",
    "invalid_token",
    "invalid_dpop_proof",
    "insufficient_scope",
    "timestamp_too_old",
    "timestamp_too_new",
    "bad_signature",
    "duplicate_id",
]

_SECONDS = re.compile(r"[0-9]{1,9}")


class Refusal(Exception):
    def __init__(self, code: RefusalCode, reason: str) -> None:
        super().__init__(code, reason)
        self.code: RefusalCode = code
        self.reason = reason

    def __str__(self) -> str:
        return f"{self.code}: {self.reason}"


class Unavailable(Exception):
    pass


class Problem(Exception):
    def __init__(self, status: int, code: str, title: str = "", detail: str = "", retry_after: int = 0, body: Mapping[str, Any] | None = None) -> None:
        super().__init__(status, code, title, detail, retry_after, body)
        self.status = status
        self.code = code
        self.title = title
        self.detail = detail
        self.retry_after = retry_after
        self.body = body

    def __str__(self) -> str:
        more = self.detail or self.title
        return f"{self.status} {self.code}" + (f": {more}" if more else "")

    def __repr__(self) -> str:
        return f"Problem({str(self)!r})"


def problem_of(status: int, headers: Mapping[str, str], body: Mapping[str, Any] | None) -> Problem:
    said = body or {}
    detail = text_of(said.get("detail")) or text_of(said.get("error_description"))
    problems = said.get("problems")
    if not detail and isinstance(problems, list):
        detail = "; ".join(f"{text_of(p.get('at'))}: {text_of(p.get('message'))}" for p in problems if isinstance(p, dict))
    wait = headers.get("retry-after", "")
    return Problem(
        status,
        text_of(said.get("code")) or text_of(said.get("error")) or "unknown",
        text_of(said.get("title")),
        detail,
        int(wait) if _SECONDS.fullmatch(wait) else 0,
        body,
    )
