from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import secrets
import threading
import unittest
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from authzero import Event, MemoryStore, Request, Response, Unavailable, Webhooks
from authzero._encoding import to_base64url

from .issuer import START, answer, code_of
from .web import call_asgi, call_wsgi

DELIVERED = json.dumps(
    {"id": "e1", "type": "io.authzero.user.created.v1", "subject": "user-1", "applicationid": "t1", "sequence": 7, "data": {"email": "person@example.com"}}
)


class Sender:
    def __init__(self) -> None:
        self._raw = secrets.token_bytes(32)
        self._key = Ed25519PrivateKey.generate()
        public = self._key.public_key().public_bytes_raw()
        self.secret = f"whsec_{base64.b64encode(self._raw).decode()}"
        self.public = f"whpk_{base64.b64encode(public).decode()}"
        self.jwk = {"kty": "OKP", "crv": "Ed25519", "x": to_base64url(public), "use": "sig"}

    def delivery(self, name: str, at: float, body: str = DELIVERED) -> dict[str, str]:
        message = f"{name}.{int(at)}.{body}".encode()
        mac = base64.b64encode(hmac.digest(self._raw, message, hashlib.sha256)).decode()
        signature = base64.b64encode(self._key.sign(message)).decode()
        return {"webhook-id": name, "webhook-timestamp": str(int(at)), "webhook-signature": f"v2,AAAA v1,{mac} v1a,{signature}"}


class Deliveries(unittest.TestCase):
    def test_deliveries_are_verified(self) -> None:
        s, stranger = Sender(), Sender()
        at = float(START)
        for key in (s.secret, s.public):
            w = Webhooks(keys=[stranger.secret, stranger.public, key], now=lambda: at)
            other = Webhooks(keys=[stranger.secret, stranger.public], now=lambda: at)
            sent = s.delivery("e2", at)
            unsigned = {name: value for name, value in sent.items() if name != "webhook-signature"}
            cases: list[tuple[str, str, Webhooks, dict[str, str], str | bytes]] = [
                ("a changed body", "bad_signature", w, s.delivery("e1", at), f"{DELIVERED} "),
                ("another ID", "bad_signature", w, {**sent, "webhook-id": "e3"}, DELIVERED),
                ("no signature", "bad_signature", w, unsigned, DELIVERED),
                ("a signature with more behind it", "bad_signature", w, {**sent, "webhook-signature": sent["webhook-signature"].replace("= ", "=,a ") + ",a"}, DELIVERED),
                ("no headers", "bad_signature", w, {}, DELIVERED),
                ("a time with a sign", "bad_signature", w, {**sent, "webhook-timestamp": f"+{int(at)}"}, DELIVERED),
                ("a time in other digits", "bad_signature", w, {**sent, "webhook-timestamp": "\u0661\u0662"}, DELIVERED),
                ("another key", "bad_signature", other, s.delivery("e1", at), DELIVERED),
                ("too old", "timestamp_too_old", w, s.delivery("e1", at - 301), DELIVERED),
                ("too new", "timestamp_too_new", w, s.delivery("e1", at + 301), DELIVERED),
                ("good", "", w, s.delivery("e1", at - 300), DELIVERED),
                ("again", "duplicate_id", w, s.delivery("e1", at), DELIVERED),
                ("the next one, as bytes", "", w, {name.title(): value for name, value in sent.items()}, DELIVERED.encode()),
            ]
            for name, want, by, headers, body in cases:
                self.assertEqual(code_of(by.verify, headers, body), want, f"{key[:5]}, {name}")
        raw = base64.b64encode(bytes(32)).decode()
        for key in ("", "whsec_", "whsec_YWJj", "whsk_AAAA", "whpk_AAAA", s.public[5:], f"whpk_whsec_{raw}", f"whsec_{raw}\n"):
            with self.subTest(key), self.assertRaises(ValueError):
                Webhooks(keys=[key])
        with self.assertRaises(ValueError):
            Webhooks()
        with self.assertRaises(ValueError):
            Webhooks(key_set="http://example.com/keys")

    def test_published_keys_need_no_change_after_a_rotation(self) -> None:
        first, second = Sender(), Sender()
        at, loads, down, published = float(START), 0, False, [first]

        def fetch(request: Request) -> Response:
            nonlocal loads
            loads += 1
            return answer(status=503) if down else answer({"keys": [None, {"kty": "RSA"}, *(s.jwk for s in published)]})

        w = Webhooks(key_set="https://north.example.com/keys", fetch=fetch, now=lambda: at)
        n = 0

        def check(s: Sender, want: str, want_loads: int) -> None:
            nonlocal n
            n += 1
            self.assertEqual(code_of(w.verify, s.delivery(f"e{n}", at), DELIVERED), want)
            self.assertEqual(loads, want_loads)

        check(first, "", 1)
        check(first, "", 1)
        published = [second, first]
        at += 60
        check(second, "", 2)
        check(first, "", 2)
        check(Sender(), "bad_signature", 2)
        down = True
        at += 300
        check(second, "", 3)
        at += 3600
        with self.assertRaises(Unavailable):
            w.verify(second.delivery("late", at), DELIVERED)

    def test_clients_for_deliveries(self) -> None:
        s = Sender()
        at = float(START)
        got: list[Event] = []
        fails = True

        def handle(event: Event) -> None:
            if fails:
                raise RuntimeError("the database is away")
            got.append(event)

        async def handle_async(event: Event) -> None:
            handle(event)

        def webhooks() -> Webhooks:
            return Webhooks(keys=[s.public], now=lambda: at)

        apps: list[tuple[str, Any, Any]] = [
            ("wsgi", call_wsgi, webhooks().wsgi(handle)),
            ("asgi", call_asgi, webhooks().asgi(handle)),
            ("asgi, async", call_asgi, webhooks().asgi(handle_async)),
        ]
        for kind, call, app in apps:
            got.clear()
            fails = True

            def send(name: str, signed: str = DELIVERED, body: str | None = None) -> int:
                status: int = call(app, "/hooks", s.delivery(name, at, signed), "POST", (signed if body is None else body).encode()).status
                return status

            with self.subTest(kind):
                self.assertEqual(send("e1"), 500)
                fails = False
                self.assertEqual((send("e1"), send("e1"), len(got)), (204, 204, 1))
                e = got[0]
                self.assertEqual((e.id, e.type, e.subject, e.application, e.sequence, e.source), ("e1", "io.authzero.user.created.v1", "user-1", "t1", 7, ""))
                self.assertEqual(e.data["email"], "person@example.com")
                self.assertEqual(send("e2", DELIVERED, f"{DELIVERED} "), 401)
                self.assertEqual(send("e3", " " * ((1 << 20) + 1)), 400)
                self.assertEqual(send("e4", "[]"), 500)
                self.assertEqual(send("e5", '{"id":5}'), 500)
                self.assertEqual(call(app, "/hooks").status, 405)
        down = Webhooks(key_set="https://north.example.com/keys", fetch=lambda _: answer(status=503), now=lambda: at)
        self.assertEqual(call_wsgi(down.wsgi(handle), "/", s.delivery("e1", at), "POST", DELIVERED.encode()).status, 503)
        self.assertEqual(call_asgi(down.asgi(handle), "/", s.delivery("e1", at), "POST", DELIVERED.encode()).status, 503)
        with self.assertRaises(TypeError):
            webhooks().wsgi(handle_async)

    def test_a_delivery_that_is_cancelled_can_come_again(self) -> None:
        s, at = Sender(), float(START)
        inside, go_on = threading.Event(), threading.Event()
        got: list[Event] = []

        class Slow(MemoryStore):
            def add(self, id: str, until: float) -> bool:
                inside.set()
                go_on.wait(10)
                return super().add(id, until)

        app = Webhooks(keys=[s.public], seen=Slow(lambda: at), now=lambda: at).asgi(got.append)
        headers = [(name.lower().encode(), value.encode()) for name, value in s.delivery("e1", at).items()]

        async def receive() -> dict[str, Any]:
            return {"type": "http.request", "body": DELIVERED.encode()}

        async def send(_: Any) -> None:
            return None

        async def cancelled() -> None:
            task = asyncio.ensure_future(app({"type": "http", "method": "POST", "path": "/", "headers": headers}, receive, send))
            await asyncio.to_thread(inside.wait, 10)
            task.cancel()
            asyncio.get_running_loop().call_later(0.05, go_on.set)
            with self.assertRaises(asyncio.CancelledError):
                await task

        asyncio.run(cancelled())
        self.assertEqual(got, [])
        self.assertEqual(call_asgi(app, "/", s.delivery("e1", at), "POST", DELIVERED.encode()).status, 204)
        self.assertEqual(len(got), 1)

    def test_wsgi_bodies(self) -> None:
        s, at = Sender(), float(START)
        app = Webhooks(keys=[s.secret], now=lambda: at).wsgi(lambda _: None)

        def send(name: str, **more: Any) -> int:
            return call_wsgi(app, "/", s.delivery(name, at), "POST", DELIVERED.encode(), **more).status

        self.assertEqual(send("e1", CONTENT_LENGTH="", **{"wsgi.input_terminated": True}), 204)
        self.assertEqual(send("e2", CONTENT_LENGTH=""), 401)
        self.assertEqual(send("e3", CONTENT_LENGTH="5000"), 400)
        self.assertEqual(send("e4", CONTENT_LENGTH="-1"), 400)


if __name__ == "__main__":
    unittest.main()
