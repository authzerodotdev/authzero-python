from __future__ import annotations

import threading
import time
from typing import Protocol

from ._http import Clock

CLEAN_AT = 1024


class SeenStore(Protocol):
    def add(self, id: str, until: float) -> bool: ...

    def remove(self, id: str) -> None: ...


class MemoryStore:
    def __init__(self, now: Clock = time.time) -> None:
        self._now = now
        self._lock = threading.Lock()
        self._until: dict[str, float] = {}
        self._clean = CLEAN_AT

    def add(self, id: str, until: float) -> bool:
        with self._lock:
            now = self._now()
            if id in self._until and now < self._until[id]:
                return False
            if len(self._until) >= self._clean:
                self._until = {known: end for known, end in self._until.items() if now < end}
                self._clean = max(CLEAN_AT, 2 * len(self._until))
            self._until[id] = until
            return True

    def remove(self, id: str) -> None:
        with self._lock:
            self._until.pop(id, None)
