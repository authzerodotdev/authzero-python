from __future__ import annotations

import base64
import json
import threading
import traceback
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from authzero import Decision, Decisions, Management, MemoryStore, Problem, Request, Response, Service, Unavailable
from authzero._encoding import hash64, to_base64url
from authzero._http import Transport
from authzero._keys import Jwt, SigningKey, parse_token

from .issuer import API, ISSUER, FakeIssuer, answer, new_key


def bearer(value: str) -> dict[str, Any]:
    return {"access_token": value, "token_type": "Bearer", "expires_in": 300, "scope": "a b"}


def options(f: FakeIssuer, **change: Any) -> dict[str, Any]:
    return {"issuer": ISSUER, "client_id": "reports", "client_secret": "pa55word", "fetch": f.fetch, "now": f.now, **change}


def pem(key: Any, kind: PrivateFormat = PrivateFormat.PKCS8) -> str:
    raw: bytes = key.private_bytes(Encoding.PEM, kind, NoEncryption())
    return raw.decode()


def number(value: int, size: int | None = None) -> str:
    return to_base64url(value.to_bytes(size or (value.bit_length() + 7) // 8, "big"))


def secret_jwk(key: Any) -> dict[str, str]:
    jwk = dict(SigningKey.of(key, None).jwk)
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return {**jwk, "d": to_base64url(key.private_bytes_raw())}
    numbers = key.private_numbers()
    if isinstance(key, rsa.RSAPrivateKey):
        return {**jwk, "d": number(numbers.d), "p": number(numbers.p), "q": number(numbers.q)}
    return {**jwk, "d": number(numbers.private_value, (key.key_size + 7) // 8)}


class Services(unittest.TestCase):
    def setUp(self) -> None:
        self.f = FakeIssuer()

    def read(self, token: str, jwk: dict[str, str]) -> Jwt:
        t = parse_token(token)
        assert t is not None
        self.assertTrue(t.signed_with(jwk))
        return t

    def test_a_service_gets_a_token_and_keeps_it(self) -> None:
        f = self.f
        f.answer = bearer("first")
        s = Service(**options(f, resource=API, scopes=["a", "b"]))
        with ThreadPoolExecutor(50) as pool:
            self.assertEqual({t.value for t in pool.map(lambda _: s.token(), range(50))}, {"first"})
        self.assertEqual(f.hits["/token"], 1)
        self.assertEqual(base64.b64decode(f.sent.headers["authorization"].split(" ")[1]), b"reports:pa55word")
        self.assertEqual(f.form, {"grant_type": "client_credentials", "resource": API, "scope": "a b"})
        f.answer = bearer("second")
        f.at += 239
        self.assertEqual(s.token().value, "first")
        f.at += 1
        t = s.token()
        self.assertEqual((t.value, t.type, t.scopes), ("second", "Bearer", ("a", "b")))
        self.assertEqual(t.expires_at, datetime.fromtimestamp(f.at + 300, timezone.utc))
        self.assertNotIn("second", f"{t} {t!r} {[t]}")

    def test_a_service_signs_with_its_key(self) -> None:
        f = self.f
        key = new_key("key-1")
        f.answer = {"access_token": "bound", "token_type": "DPoP", "expires_in": 300}
        s = Service(**options(f, client_secret=None, private_key={**secret_jwk(key.key), "kid": "key-1"}, dpop=True))
        headers = s.headers("PUT", f"{API}/a%20b?x=1")
        t = self.read(f.form["client_assertion"], key.jwk)
        self.assertEqual(t.header["kid"], "key-1")
        self.assertGreater(len(t.claims.pop("jti")), 20)
        self.assertEqual(t.claims, {"iss": "reports", "sub": "reports", "aud": ISSUER, "iat": int(f.at), "exp": int(f.at) + 60})
        self.assertEqual(f.form["client_id"], "reports")
        self.assertNotIn("authorization", f.sent.headers)
        sent = parse_token(f.sent.headers["dpop"])
        assert sent is not None
        jwk = sent.header["jwk"]
        self.assertNotIn("d", jwk)
        first, second = self.read(f.sent.headers["dpop"], jwk), self.read(headers["dpop"], jwk)
        self.assertEqual((first.claims["htm"], first.claims["htu"], "ath" in first.claims), ("POST", f"{ISSUER}/token", False))
        self.assertEqual(headers["authorization"], "DPoP bound")
        self.assertEqual((second.claims["htm"], second.claims["htu"], second.claims["ath"]), ("PUT", f"{API}/a%20b", hash64("bound")))
        with self.assertRaises(ValueError):
            s.headers("GET", "/invoices")

    def test_no_token_is_an_error(self) -> None:
        f = self.f
        s = Service(**options(f))
        f.answer, f.status = {"error": "invalid_client", "error_description": "No."}, 401
        with self.assertRaises(Problem) as caught:
            s.token()
        p = caught.exception
        self.assertEqual((p.status, p.code, p.detail, str(p)), (401, "invalid_client", "No.", "401 invalid_client: No."))
        f.status = 200
        changes: list[dict[str, Any]] = [
            {"token_type": "DPoP"},
            {"token_type": None},
            {"access_token": None},
            {"access_token": "a\r\nb: c"},
            {"expires_in": None},
            {"expires_in": "300"},
            {"expires_in": -1},
            {"expires_in": True},
            {"expires_in": 1e300},
            {"scope": ["a"]},
        ]
        for change in changes:
            f.answer = {**bearer("a"), **change}
            with self.subTest(change), self.assertRaisesRegex(Unavailable, "without a usable token"):
                s.token()
        for change in ({"client_id": ""}, {"client_secret": None}, {"issuer": "http://north.example.com"}, {"private_key": "x"}):
            with self.subTest(change), self.assertRaises(ValueError):
                Service(**options(f, **change))

    def test_private_keys(self) -> None:
        p384, long = ec.generate_private_key(ec.SECP384R1()), rsa.generate_private_key(65537, 2048)
        edwards = ed25519.Ed25519PrivateKey.generate()
        good: list[tuple[str, Any]] = [
            ("ES256", pem(ec.generate_private_key(ec.SECP256R1()))),
            ("ES384", pem(p384)),
            ("RS256", pem(long)),
            ("EdDSA", pem(edwards)),
            ("RS256", secret_jwk(long)),
            ("EdDSA", secret_jwk(edwards)),
            ("ES384", json.dumps(secret_jwk(p384))),
        ]
        for want, given in good:
            key = SigningKey.read(given)
            self.assertEqual(key.algorithm, want)
            self.read(key.sign({}, {}), key.jwk)
        other, small = secret_jwk(ec.generate_private_key(ec.SECP384R1())), rsa.generate_private_key(65537, 1024)
        bad: dict[str, Any] = {
            "nothing": "",
            "an empty object": "{}",
            "only the public part": SigningKey.of(p384, None).jwk,
            "a short RSA key": pem(small),
            "another curve": pem(ec.generate_private_key(ec.SECP521R1())),
            "another format": pem(long, PrivateFormat.TraditionalOpenSSL),
            "another private part": {**secret_jwk(p384), "d": other["d"]},
            "another RSA part": {**secret_jwk(long), "d": number(12345)},
            "no primes": {name: value for name, value in secret_jwk(long).items() if name not in ("p", "q")},
            "a prime of one": {**secret_jwk(long), "p": "AQ"},
            "another Ed25519 part": {**secret_jwk(edwards), "d": to_base64url(bytes(32))},
            "a broken file": "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        }
        for name, given in bad.items():
            with self.subTest(name), self.assertRaises(ValueError) as caught:
                SigningKey.read(given)
            shown = "".join(traceback.format_exception(caught.exception))
            self.assertIn("PKCS #8", str(caught.exception))
            if isinstance(given, dict) and "d" in given:
                self.assertNotIn(given["d"], shown)

    def test_decisions(self) -> None:
        f = self.f
        said: dict[str, Any] = {
            "view": {"decision": True, "context": {"reason": "role_grants_action"}},
            "edit": {"decision": False},
            "text": {"decision": "true"},
            "one": {"decision": 1},
            "odd": {"decision": True, "context": "yes"},
            "nothing": {},
        }
        calls = 0

        def respond(path: str, request: Request) -> Response:
            nonlocal calls
            if path == "/token":
                return answer(bearer("first"))
            calls += 1
            body = json.loads(request.body or b"")
            if "evaluations" in body:
                return answer({"evaluations": [said["view"], said["edit"]]})
            if body["action"]["name"] == "broken":
                return answer({"decision": True}, 500)
            return answer(said[body["action"]["name"]])

        f.respond = respond
        d = Decisions(**options(f))

        def ask(name: str) -> Any:
            return {"subject": {"type": "user", "id": "user-1"}, "action": {"name": name}, "resource": {"type": "document", "id": "a"}}

        self.assertEqual(d.evaluate(ask("view")), Decision(True, {"reason": "role_grants_action"}))
        self.assertEqual(d.evaluate(ask("edit")), Decision(False, {}))
        self.assertTrue(d.evaluate(ask("view")))
        self.assertFalse(d.evaluate(ask("edit")))
        for name in ("text", "one", "odd", "nothing"):
            with self.subTest(name), self.assertRaisesRegex(Unavailable, "no decision"):
                d.evaluate(ask(name))
        with self.assertRaises(Problem):
            d.evaluate(ask("broken"))
        self.assertEqual([one.allowed for one in d.evaluate_all([ask("view"), ask("edit")])], [True, False])
        with self.assertRaisesRegex(Unavailable, "no decision"):
            d.evaluate_all([ask("view"), ask("edit"), ask("view")])
        was = calls
        self.assertEqual(d.evaluate_all([]), [])
        self.assertEqual(calls, was)

    def test_the_management_api(self) -> None:
        f = self.f
        tokens = refused = 0

        def respond(path: str, request: Request) -> Response:
            nonlocal tokens, refused
            if path == "/token":
                tokens += 1
                return answer({"access_token": f"token-{tokens}", "token_type": "DPoP", "expires_in": 300})
            if "dpop" not in request.headers or request.headers["authorization"] == "DPoP token-1":
                refused += 1
                return answer(status=401)
            if path == "/api/v1/missing":
                problem = {"title": "Not Found", "status": 404, "code": "not_found", "detail": "There is no such application."}
                return answer(problem, 404, {"Retry-After": "7"})
            if path == "/api/v1/wrong":
                return answer({"code": "invalid", "problems": [{"at": "/name", "message": "is missing"}, {"at": "/key", "message": "is short"}]}, 422)
            if path == "/api/v1/text":
                return Response(200, {}, b"hello")
            if request.method == "DELETE":
                return answer(status=204)
            return answer({"name": json.loads(request.body or b"")["name"]})

        f.respond = respond
        m = Management(**options(f))
        self.assertEqual(m.call("POST", "/applications?limit=2", {"name": "north"}), {"name": "north"})
        self.assertEqual(f.sent.url, f"{ISSUER}/api/v1/applications?limit=2")
        self.assertEqual((tokens, refused), (2, 1))
        with self.assertRaises(Problem) as caught:
            m.call("GET", "/missing")
        p = caught.exception
        self.assertEqual((p.status, p.code, p.retry_after, str(p)), (404, "not_found", 7, "404 not_found: There is no such application."))
        with self.assertRaisesRegex(Problem, "^422 invalid: /name: is missing; /key: is short$"):
            m.call("GET", "/wrong")
        with self.assertRaisesRegex(Unavailable, "not the expected JSON"):
            m.call("GET", "/text")
        self.assertIsNone(m.call("DELETE", "/applications/north"))
        with self.assertRaises(ValueError):
            m.call("GET", "applications")
        for path in ("/", "/applications/", "/applications//users", "/applications/a/..", "/applications/a/%2E./b", "/a/./b", "/a/..?b=c", "/a/..#b"):
            with self.subTest(path), self.assertRaises(ValueError):
                m.call("DELETE", path)
        servers = m.mcp_servers("north")
        for name in ("", ".", ".."):
            with self.assertRaises(ValueError):
                servers.delete_tool("support", name)
        with self.assertRaises(ValueError):
            servers.publish("support", "orders", {})
        servers.forget_plan("support", "a/b")
        self.assertEqual(f.sent.url, f"{ISSUER}/api/v1/applications/north/relay/mcp-servers/support/plans/a%2Fb")
        Management(client_id="a", client_secret="b")

    def test_a_second_refusal_is_a_problem(self) -> None:
        f = self.f
        f.respond = lambda path, _: answer(bearer("same")) if path == "/token" else answer(status=401)
        with self.assertRaises(Problem) as caught:
            Service(**options(f)).call("GET", f"{ISSUER}/x")
        self.assertEqual((caught.exception.status, f.hits["/x"], f.hits["/token"]), (401, 2, 2))

    def test_the_memory_store_forgets(self) -> None:
        now = 0.0
        s = MemoryStore(lambda: now)
        self.assertEqual([s.add("a", 60), s.add("a", 60), s.add("b", 60)], [True, False, True])
        s.remove("a")
        self.assertTrue(s.add("a", 60))
        now = 60
        self.assertTrue(s.add("a", 120))
        for n in range(5000):
            now += 1
            s.add(str(n), now + 60)
        self.assertLessEqual(len(s._until), 2048)


class Handler(BaseHTTPRequestHandler):
    seen: list[str] = []

    def do_GET(self) -> None:
        self.seen.append(self.path)
        if self.path == "/moved":
            self.send_response(302)
            self.send_header("location", "/other")
            self.send_header("content-length", "0")
            self.end_headers()
        elif self.path == "/long":
            self.send_response(200)
            self.end_headers()
            try:
                self.wfile.write(b" " * ((4 << 20) + 1))
            except OSError:
                pass
        elif self.path == "/short":
            self.send_response(200)
            self.send_header("content-length", "10")
            self.end_headers()
            self.wfile.write(b"{}")
        else:
            self.send_response(404)
            self.send_header("X-Agent", self.headers["user-agent"])
            self.end_headers()
            self.wfile.write(b'{"a":1}')

    def log_message(self, format: str, *args: Any) -> None: ...


class Requests(unittest.TestCase):
    def test_the_own_client(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_port}"
        t = Transport(None)
        moved = t.send(f"{base}/moved")
        self.assertEqual((moved.status, moved.empty, Handler.seen), (302, True, ["/moved"]))
        other = t.send(f"{base}/other")
        self.assertEqual((other.status, other.body, other.headers["x-agent"]), (404, {"a": 1}, "authzero-python"))
        with self.assertRaisesRegex(Unavailable, "too long"):
            t.send(f"{base}/long")
        for address in (f"{base}/short", "file:///etc/hosts", "http://127.0.0.1:1/"):
            with self.subTest(address), self.assertRaises(Unavailable):
                t.send(address)

    def test_requests_do_not_print_their_secrets(self) -> None:
        r = Request("GET", ISSUER, {"authorization": "Bearer abc"}, b"client_secret=abc")
        self.assertNotIn("abc", repr(r))
        self.assertNotIn("abc", repr(Response(200, {"a": "abc"}, b"abc")))


if __name__ == "__main__":
    unittest.main()
