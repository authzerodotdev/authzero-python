from __future__ import annotations

import base64
import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any

from cryptography.hazmat.primitives.asymmetric import rsa

from authzero import Problem, Refusal, Unavailable, Verifier
from authzero._encoding import to_base64url
from authzero._keys import _ALGORITHMS, SigningKey, thumbprint

from .issuer import API, AT, ISSUER, FakeIssuer, code_of, new_key
from .web import call_asgi, call_wsgi

BAD = "invalid_dpop_proof"
METADATA = 'resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/v1"'
DOCUMENT = {
    "resource": API,
    "authorization_servers": [ISSUER],
    "scopes_supported": ["invoices:read"],
    "bearer_methods_supported": ["header"],
    "dpop_signing_alg_values_supported": ["ES256", "ES384", "RS256", "PS256", "EdDSA"],
}


def raw_token(key: SigningKey, payload: bytes) -> str:
    head, _, _ = key.sign(AT, {}).split(".")
    message = f"{head}.{to_base64url(payload)}"
    return f"{message}.{to_base64url(_ALGORITHMS[key.algorithm].sign(key.key, message.encode()))}"


class Tokens(unittest.TestCase):
    def setUp(self) -> None:
        self.f = FakeIssuer()

    def test_a_verified_token_says_who_calls(self) -> None:
        f = self.f
        token = f.token(
            tenant_id="tenant-1",
            entitlements=["invoices:read"],
            aud=["https://other.example.com", API],
            act={"sub": "agent-1", "act": {"sub": "agent-2"}},
            authorization_details=[{"type": "payment", "amount": 12.5}],
        )
        got = f.verifier().verify(token, scopes=["invoices:read"])
        self.assertEqual((got.id, got.subject, got.client_id, got.tenant), ("token-1", "user-1", "web-app", "tenant-1"))
        self.assertEqual((got.scopes, got.entitlements), (("invoices:read", "invoices:write"), ("invoices:read",)))
        self.assertEqual((got.actors, got.authorization_details), (("agent-1", "agent-2"), ({"type": "payment", "amount": 12.5},)))
        self.assertEqual(got.issued_at, datetime.fromtimestamp(f.at, timezone.utc))
        self.assertEqual(got.expires_at, datetime.fromtimestamp(f.at + 3600, timezone.utc))
        self.assertEqual((got.key_thumbprint, got.claims["jti"]), ("", "token-1"))

    def test_refused_tokens(self) -> None:
        f, now = self.f, int(self.f.at)
        stranger, edwards = new_key("one"), new_key("ed", "EdDSA")
        f.keys.append(edwards)
        good = f.token()
        head, payload, signature = good.split(".")
        none = to_base64url(b'{"alg":"none","typ":"at+jwt","kid":"one"}')
        claims = json.dumps(f.claims())
        refused: dict[str, Any] = {
            "expired": f.token(exp=now - 60),
            "at the last second": f.token(exp=now - 30),
            "without an end": f.token(exp=...),
            "from another issuer": f.token(iss="https://other.example.com"),
            "without an issuer": f.token(iss=...),
            "for another audience": f.token(aud="https://api.example.com"),
            "without an audience": f.token(aud=...),
            "with an audience that is no text": f.token(aud=[API, 1]),
            "issued in the future": f.token(iat=now + 60),
            "without the time of issue": f.token(iat=...),
            "not valid yet": f.token(nbf=now + 60),
            "with a start as text": f.token(nbf="now"),
            "with a start that is false": f.token(nbf=False),
            "without a subject": f.token(sub=...),
            "with a number as the subject": f.token(sub=1),
            "without a client": f.token(client_id=...),
            "without an ID": f.token(jti=...),
            "bound to a certificate": f.token(cnf={"x5t#S256": "abc"}),
            "bound in two ways": f.token(cnf={"jkt": "abc", "x5t#S256": "abc"}),
            "bound to nothing": f.token(cnf=None),
            "bound to an empty object": f.token(cnf={}),
            "with an end as text": f.token(exp="tomorrow"),
            "with an end that is true": f.token(exp=True),
            "with an end far too large": f.token(exp=1e300),
            "with scopes as a list": f.token(scope=["admin"]),
            "with entitlements as text": f.token(entitlements="admin"),
            "with an actor as text": f.token(act="agent"),
            "with details as an object": f.token(authorization_details={}),
            "an ID token": f.signed(f.key, {"typ": "JWT", "kid": "one"}),
            "without a type": f.signed(f.key, {"kid": "one"}),
            "without the ID of the key": f.signed(f.key, {"typ": "at+jwt"}),
            "with an unknown key": f.signed(stranger, {**AT, "kid": "two"}),
            "signed by a stranger": f.signed(stranger, AT),
            "with an algorithm not listed": f.signed(edwards, {**AT, "kid": "ed"}),
            "with a critical header": f.signed(f.key, {**AT, "crit": ["b64"]}),
            "with an empty critical header": f.signed(f.key, {**AT, "crit": None}),
            "without a signature": f"{head}.{payload}.",
            "with the algorithm none": f"{none}.{payload}.",
            "with a line break": f"{good}\n",
            "with other claims": f"{head}.{f.token(scope='admin').split('.')[1]}.{signature}",
            "with an end that is no number": raw_token(f.key, claims.replace(str(now + 3600), "Infinity").encode()),
            "with claims far too deep": raw_token(f.key, b'{"a":' + b"[" * 9000),
            "with claims that are no text": raw_token(f.key, b'{"a":"\xff"}'),
            "not a JWT": "abc",
            "empty": "",
            "three empty parts": "..",
            "far too long": good + "A" * 20_000,
            "no text": None,
        }
        v = f.verifier()
        for name, token in refused.items():
            with self.subTest(name), self.assertRaises(Refusal) as caught:
                v.verify(token)
            self.assertEqual(caught.exception.code, "invalid_token", name)
            if token and len(token) > 5:
                self.assertNotIn(token, str(caught.exception))
        v.verify(good)
        self.assertEqual(code_of(v.verify, good, scopes=["invoices:read", "admin"]), "insufficient_scope")
        v.verify(f.token(exp=now - 29, iat=now + 30, nbf=now + 30))
        v.verify(f.token(nbf=0))
        self.assertTrue(code_of(v.verify, good, scopes="invoices:read").startswith("another error: TypeError"))

    def test_rs256_and_nothing_else(self) -> None:
        f = self.f
        key, tight = new_key("rsa", "RS256"), SigningKey.of(rsa.generate_private_key(65537, 3072), "long")
        f.keys += [key, tight]
        token = f.signed(key, {"typ": "application/at+jwt", "kid": "rsa"})
        f.verifier().verify(token)
        f.verifier().verify(f.signed(tight, {**AT, "kid": "long"}))
        self.assertEqual(code_of(f.verifier(algorithms=["ES256"]).verify, token), "invalid_token")
        for algorithms in (["none"], []):
            with self.assertRaises(ValueError):
                f.verifier(algorithms=algorithms)

    def test_every_algorithm(self) -> None:
        f = self.f
        for algorithm in ("ES256", "ES384", "RS256", "PS256", "EdDSA"):
            f.keys = [new_key("one", algorithm)]
            token = f.signed(f.keys[0], AT)
            f.verifier(algorithms=[algorithm]).verify(token)
            head, payload, signature = token.split(".")
            raw = bytearray(base64.urlsafe_b64decode(signature + "=="))
            raw[5] ^= 1
            broken = f"{head}.{payload}.{to_base64url(bytes(raw))}"
            self.assertEqual(code_of(f.verifier(algorithms=[algorithm]).verify, broken), "invalid_token", algorithm)

    def test_keys_are_kept_and_loaded_again(self) -> None:
        f = self.f
        v = f.verifier()

        def check(token: str, want: str, loads: int) -> None:
            self.assertEqual(code_of(v.verify, token), want)
            self.assertEqual(f.hits["/keys"], loads)

        with ThreadPoolExecutor(50) as pool:
            self.assertEqual(set(pool.map(lambda _: code_of(v.verify, f.token()), range(50))), {""})
        self.assertEqual(f.hits["/keys"], 1)
        following = new_key("two")

        def rotated(kid: str = "two") -> str:
            return f.signed(following, {"typ": "at+jwt", "kid": kid})

        check(rotated(), "invalid_token", 1)
        f.keys = [following, f.key]
        f.at += 60
        check(rotated(), "", 2)
        for _ in range(3):
            check(rotated("three"), "invalid_token", 2)
        f.keys = [following]
        f.at += 300
        check(f.token(), "invalid_token", 3)
        f.down = True
        f.at += 300
        check(rotated(), "", 4)
        check(rotated(), "", 4)
        f.at += 3600
        with self.assertRaises(Unavailable):
            v.verify(rotated())
        f.down = False
        f.at += 5
        check(rotated(), "", f.hits["/keys"] + 1)

    def test_the_issuer_has_to_be_the_right_one(self) -> None:
        for change in ({"issuer": "https://other.example.com"}, {"jwks_uri": None}, {"jwks_uri": "http://keys.example.com/"}, {"jwks_uri": "http://127.0.0.1/"}):
            f = FakeIssuer()
            f.metadata |= change
            with self.subTest(change), self.assertRaises(Unavailable):
                f.verifier().verify(f.token())
        for name in ("", "north.example.com", "http://north.example.com", f"{ISSUER}/", "https://a:b@north.example.com", f"{ISSUER}?x=1", f"{ISSUER}#a", f"{ISSUER}\n", "https://a:b"):
            with self.subTest(name), self.assertRaises(ValueError):
                Verifier(issuer=name, audience=API)
        Verifier(issuer="http://localhost:8080", audience="http://[::1]:9000/a")

    def test_opaque_tokens_are_introspected(self) -> None:
        f = self.f

        def said(**change: Any) -> dict[str, Any]:
            return {**f.claims(**change), "active": True, "token_type": "Bearer"}

        self.assertEqual(code_of(f.verifier().verify, "opaque"), "invalid_token")
        self.assertEqual(f.hits["/introspect"], 0)
        v = f.verifier(client_id="my api", client_secret="a:b c")
        f.answer = said()
        for _ in range(3):
            self.assertEqual(v.verify("opaque", scopes=["invoices:read"]).subject, "user-1")
        self.assertEqual((f.hits["/introspect"], f.form["token"]), (1, "opaque"))
        self.assertEqual(base64.b64decode(f.sent.headers["authorization"].split(" ")[1]), b"my+api:a%3Ab+c")
        f.answer = {"active": False}
        f.at += 10
        for _ in range(2):
            self.assertEqual(code_of(v.verify, "opaque"), "invalid_token")
        self.assertEqual(f.hits["/introspect"], 2)
        f.answer = said(exp=int(f.at) + 4)
        v.verify("short")
        f.at += 4
        self.assertEqual(code_of(v.verify, "short"), "invalid_token")
        self.assertEqual(f.hits["/introspect"], 4)
        changes: list[dict[str, Any]] = [
            {"aud": "https://other.example.com"},
            {"aud": ...},
            {"iss": "https://other.example.com"},
            {"iss": None},
            {"exp": ...},
            {"iat": 0},
            {"cnf": {"x5t#S256": "a"}},
        ]
        for n, change in enumerate(changes):
            f.answer = said(**change)
            self.assertEqual(code_of(v.verify, f"other-{n}"), "invalid_token", change)
        f.answer = said(iss=..., iat=..., sub=..., jti=...)
        v.verify("little")
        for unusable in ("a b", "a\n", "\ud800"):
            self.assertEqual(code_of(v.verify, unusable), "invalid_token")
        unclear: list[object] = [{}, {"active": "true"}, []]
        for f.answer in unclear:
            with self.assertRaises(Unavailable):
                v.verify("unclear")
        f.answer, f.status = {"error": "invalid_client"}, 401
        with self.assertRaises(Problem) as caught:
            v.verify("failed")
        self.assertEqual((caught.exception.code, caught.exception.status), ("invalid_client", 401))
        with self.assertRaises(ValueError):
            f.verifier(client_secret="x")


class Proofs(unittest.TestCase):
    def test_proofs(self) -> None:
        f = FakeIssuer()
        device, other = new_key(), new_key()
        token, plain = f.token(cnf={"jkt": thumbprint(device.jwk)}), f.token()
        v = f.verifier()

        def check(scheme: str, sent: str, *proofs: str) -> str:
            pairs = [("Authorization", f"{scheme} {sent}"), *(("DPoP", proof) for proof in proofs)]

            class Sent:
                def items(self) -> list[tuple[str, str]]:
                    return pairs

            return code_of(v.verify_request, "GET", "/v1/invoices?page=2", Sent())

        def prove(key: SigningKey = device, sent: str = token, **change: Any) -> str:
            return f.proof(key, sent, **change)

        cases: list[tuple[str, str, str, str, list[str]]] = [
            ("good", "", "DPoP", token, [prove()]),
            ("small letters", "", "dpop", token, [prove()]),
            ("another writing of the host", "", "DPoP", token, [prove(address="HTTPS://API.example.com:443/v1/invoices?a=b")]),
            ("no proof", BAD, "DPoP", token, []),
            ("two proofs", BAD, "DPoP", token, [prove(), prove()]),
            ("as a Bearer token", "invalid_token", "Bearer", token, [prove()]),
            ("an unbound token as DPoP", "invalid_token", "DPoP", plain, [prove()]),
            ("another key", BAD, "DPoP", token, [prove(other)]),
            ("another method", BAD, "DPoP", token, [prove(method="POST")]),
            ("another path", BAD, "DPoP", token, [prove(address="https://api.example.com/v1/users")]),
            ("a path with dots", BAD, "DPoP", token, [prove(address="https://api.example.com/v1/a/../invoices")]),
            ("another host", BAD, "DPoP", token, [prove(address="https://10.0.0.1/v1/invoices")]),
            ("another port", BAD, "DPoP", token, [prove(address="https://api.example.com:80/v1/invoices")]),
            ("another scheme", BAD, "DPoP", token, [prove(address="http://api.example.com/v1/invoices")]),
            ("a user in the address", BAD, "DPoP", token, [prove(address="https://a@api.example.com/v1/invoices")]),
            ("another token", BAD, "DPoP", token, [prove(sent="other")]),
            ("no token", BAD, "DPoP", token, [prove(sent="")]),
            ("a strange hash of the token", BAD, "DPoP", token, [prove(claims={"ath": "\u00e9"})]),
            ("too old", BAD, "DPoP", token, [prove(at=f.at - 61)]),
            ("too new", BAD, "DPoP", token, [prove(at=f.at + 61)]),
            ("no ID", BAD, "DPoP", token, [prove(claims={"jti": ""})]),
            ("a number as the ID", BAD, "DPoP", token, [prove(claims={"jti": 7})]),
            ("a long ID", BAD, "DPoP", token, [prove(claims={"jti": "a" * 201})]),
            ("a long ID in bytes", BAD, "DPoP", token, [prove(claims={"jti": "\u00e9" * 101})]),
            ("half a character as the ID", "", "DPoP", token, [prove(claims={"jti": "\ud800"})]),
            ("another type", BAD, "DPoP", token, [prove(header={"typ": "JWT"})]),
            ("a private key", BAD, "DPoP", token, [prove(header={"jwk": {**device.jwk, "d": "AAAA"}})]),
            ("a prime of a private key", BAD, "DPoP", token, [prove(header={"jwk": {**device.jwk, "p": None}})]),
            ("a key that is no object", BAD, "DPoP", token, [prove(header={"jwk": "abc"})]),
            ("a point that is not on the curve", BAD, "DPoP", token, [prove(header={"jwk": {**device.jwk, "y": device.jwk["x"]}})]),
            ("a key with numbers", BAD, "DPoP", token, [prove(header={"jwk": {"kty": "EC", "crv": ["P-256"], "x": 1, "y": 2}})]),
            ("the token as its own proof", BAD, "DPoP", token, [token]),
            ("two tokens in one header", "invalid_token", "Bearer", f"{plain}, Bearer x", []),
            ("a user name and password", "invalid_token", "Basic", "YTpi", []),
            ("nothing after the scheme", "invalid_token", "Bearer", "", []),
            ("an unbound token as a bearer", "", "Bearer", plain, []),
        ]
        for name, want, scheme, sent, proofs in cases:
            self.assertEqual(check(scheme, sent, *proofs), want, name)
        once = prove()
        self.assertEqual((check("DPoP", token, once), check("DPoP", token, once)), ("", BAD))
        self.assertEqual(code_of(v.verify, token), BAD)
        v = f.verifier(require_dpop=True)
        self.assertEqual(check("Bearer", plain), "invalid_token")
        self.assertEqual(check("DPoP", token, prove()), "")
        self.assertEqual(code_of(v.verify, plain), BAD)

    def test_proofs_with_every_algorithm(self) -> None:
        f = FakeIssuer()
        v = f.verifier()
        for algorithm in ("ES256", "ES384", "RS256", "PS256", "EdDSA"):
            device = new_key(None, algorithm)
            token = f.token(cnf={"jkt": thumbprint(device.jwk)})
            headers = {"authorization": f"DPoP {token}", "dpop": f.proof(device, token)}
            self.assertEqual(code_of(v.verify_request, "GET", "/v1/invoices", headers), "", algorithm)

    def test_the_thumbprint_of_the_standard(self) -> None:
        n = (
            "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v"
            "-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8aw"
            "apJzKnqDKgw"
        )
        self.assertEqual(thumbprint({"kty": "RSA", "n": n, "e": "AQAB", "alg": "RS256", "kid": "2011-04-29"}), "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs")

    def test_a_store_that_all_share(self) -> None:
        class Shared:
            added: list[tuple[str, float]] = []

            def add(self, id: str, until: float) -> bool:
                self.added.append((id, until))
                return False

            def remove(self, id: str) -> None: ...

        f, device = FakeIssuer(), new_key()
        token = f.token(cnf={"jkt": thumbprint(device.jwk)})
        headers = {"authorization": f"DPoP {token}", "dpop": f.proof(device, token)}
        self.assertEqual(code_of(f.verifier(proofs=Shared()).verify_request, "GET", "/v1/invoices", headers), BAD)
        self.assertEqual(Shared.added[0][1], f.at + 61)


class Clients(unittest.TestCase):
    def setUp(self) -> None:
        self.f = FakeIssuer()
        self.v = self.f.verifier(scopes=["invoices:read"])

    def answers(self) -> list[tuple[str, str | None, int, str | None, str]]:
        f = self.f
        few, bound = f.token(scope="openid"), f.token(cnf={"jkt": "a"})
        return [
            ("a good token", f"Bearer {f.token()}", 200, None, "user-1"),
            ("no token", None, 401, f'Bearer scope="invoices:read", {METADATA}', '{"error":"missing_token"}'),
            ("a bad token", "Bearer abc", 401, f'Bearer error="invalid_token", scope="invoices:read", {METADATA}', '{"error":"invalid_token"}'),
            ("too few scopes", f"Bearer {few}", 403, f'Bearer error="insufficient_scope", scope="invoices:read", {METADATA}', '{"error":"insufficient_scope"}'),
            (
                "no proof",
                f"DPoP {bound}",
                401,
                f'DPoP algs="ES256 ES384 RS256 PS256 EdDSA", error="invalid_dpop_proof", scope="invoices:read", {METADATA}',
                '{"error":"invalid_dpop_proof"}',
            ),
        ]

    def check(self, call: Any, protect: Any, app: Any) -> None:
        protected = protect(app, scopes=["invoices:read"])
        for name, authorization, status, challenge, body in self.answers():
            got = call(protected, "/v1/invoices", {"authorization": authorization} if authorization else {})
            self.assertEqual((got.status, got.headers.get("www-authenticate"), got.body.decode()), (status, challenge, body), name)
        self.assertEqual(self.v.metadata_path, "/.well-known/oauth-protected-resource/v1")
        got = call(protected, self.v.metadata_path)
        self.assertEqual((got.status, json.loads(got.body)), (200, DOCUMENT))
        self.assertEqual(call(protected, self.v.metadata_path, method="HEAD").body, b"")
        self.assertEqual(call(protected, self.v.metadata_path, method="POST").status, 405)
        device = new_key()
        token = self.f.token(cnf={"jkt": thumbprint(device.jwk)})
        headers = {"authorization": f"DPoP {token}", "dpop": self.f.proof(device, token, address=f"{API}/a%20b")}
        self.assertEqual(call(protected, "/v1/a%20b?c=d", headers).status, 200)
        self.assertEqual(call(protected, "/v1/a%20b?c=d", headers).status, 401)
        token = self.f.token()
        self.f.at += 400
        self.f.down = True
        fresh = self.f.verifier()
        got = call(getattr(fresh, protect.__name__)(app), "/v1/invoices", {"authorization": f"Bearer {token}"})
        self.assertEqual((got.status, got.headers.get("www-authenticate")), (503, None))

    def test_wsgi(self) -> None:
        def app(environ: Any, start_response: Any) -> list[bytes]:
            start_response("200 OK", [])
            return [environ["authzero.token"].subject.encode()]

        self.check(call_wsgi, self.v.wsgi, app)
        device = new_key()
        token = self.f.token(cnf={"jkt": thumbprint(device.jwk)})
        self.f.down = False
        given: list[dict[str, Any]] = [{"REQUEST_URI": "/v1/a%2Fb?c"}, {"RAW_URI": "/v1/a%2Fb"}]
        for raw in given:
            headers = {"authorization": f"DPoP {token}", "dpop": self.f.proof(device, token, address=f"{API}/a%2Fb")}
            self.assertEqual(call_wsgi(self.v.wsgi(app), "/v1/a%2Fb", headers, **raw).status, 200)

    def test_asgi(self) -> None:
        async def app(scope: Any, receive: Any, send: Any) -> None:
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": scope["authzero.token"].subject.encode()})

        self.check(call_asgi, self.v.asgi, app)

    def test_asgi_checks_websockets(self) -> None:
        async def app(scope: Any, receive: Any, send: Any) -> None:
            await send({"type": "websocket.accept", "code": len(scope["authzero.token"].subject)})

        protected = self.v.asgi(app, scopes=["invoices:read"])
        self.assertEqual(call_asgi(protected, "/v1/live", kind="websocket").body, b"websocket.close")
        got = call_asgi(protected, "/v1/live", {"authorization": f"Bearer {self.f.token()}"}, kind="websocket")
        self.assertEqual(got.body, b"websocket.accept")
        with self.assertRaises(ValueError):
            call_asgi(protected, "/v1/live", kind="other")

    def test_an_error_of_the_client_stays_its_own(self) -> None:
        def app(environ: Any, start_response: Any) -> list[bytes]:
            raise Refusal("invalid_token", "mine")

        with self.assertRaises(Refusal):
            call_wsgi(self.v.wsgi(app), "/v1/invoices", {"authorization": f"Bearer {self.f.token()}"})


if __name__ == "__main__":
    unittest.main()
