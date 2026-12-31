from __future__ import annotations

import http.client
import json
import os
import ssl
import unittest
from functools import partial
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from authzero import Decisions, Fetch, Management, Problem, Request, Response, Service, Verifier, Webhooks

from .issuer import code_of
from .web import call_asgi, call_wsgi

FILE = os.environ.get("AUTHZERO_TEST_SERVER")


def reach(address: str, certificate: str) -> Fetch:
    host, port = address.rsplit(":", 1)
    context = ssl.create_default_context(cadata=certificate)

    class Connection(http.client.HTTPSConnection):
        name: str | None = None

        def connect(self) -> None:
            http.client.HTTPConnection.connect(self)
            self.sock = context.wrap_socket(self.sock, server_hostname=self.name)

    def fetch(request: Request) -> Response:
        u = urlsplit(request.url)
        connection = Connection(host, int(port), timeout=10)
        connection.name = u.hostname
        try:
            path = u.path + (f"?{u.query}" if u.query else "")
            connection.request(request.method, path, request.body, {**request.headers, "host": u.netloc})
            answer = connection.getresponse()
            return Response(answer.status, dict(answer.getheaders()), answer.read())
        finally:
            connection.close()

    return fetch


@unittest.skipUnless(FILE, "AUTHZERO_TEST_SERVER is not set")
class ARealServer(unittest.TestCase):
    s: dict[str, Any]
    fetch: Any

    @classmethod
    def setUpClass(cls) -> None:
        cls.s = json.loads(Path(FILE or "").read_text())
        cls.fetch = staticmethod(reach(cls.s["address"], cls.s["certificate"]))

    def options(self, credential: str = "with_secret", **change: Any) -> dict[str, Any]:
        base = {"issuer": self.s["issuer"], "fetch": self.fetch, "resource": self.s["audience"], "scopes": ["invoices:read"]}
        return {**base, **self.s[credential], **change}

    def management(self) -> Management:
        console = self.s["console"]
        return Management(issuer=console["issuer"], client_id=console["client_id"], private_key=console["private_key"], fetch=self.fetch)

    def test_tokens(self) -> None:
        def wsgi(environ: Any, start_response: Any) -> list[bytes]:
            start_response("200 OK", [])
            token = environ["authzero.token"]
            return [json.dumps([token.client_id, bool(token.key_thumbprint)]).encode()]

        async def asgi(scope: Any, receive: Any, send: Any) -> None:
            token = scope["authzero.token"]
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": json.dumps([token.client_id, bool(token.key_thumbprint)]).encode()})

        cases: list[tuple[str, dict[str, Any], str, int]] = [
            ("with a secret", self.options(), "invoices:read", 200),
            ("with a key", self.options("with_key"), "invoices:read", 200),
            ("bound", self.options("with_key", resource=self.s["strict_audience"], dpop=True), "invoices:read", 200),
            ("without the scope", self.options(), "invoices:write", 403),
        ]
        for name, options, scope, status in cases:
            strict = options.get("dpop", False)
            v = Verifier(issuer=self.s["issuer"], audience=options["resource"], require_dpop=strict, fetch=self.fetch)
            service = Service(**options)
            address = f"{options['resource']}/invoices"
            apps: list[tuple[Any, Any]] = [(call_wsgi, v.wsgi(wsgi, scopes=[scope])), (call_asgi, v.asgi(asgi, scopes=[scope]))]
            for call, app in apps:
                got = call(app, f"{urlsplit(address).path}?page=2", service.headers("GET", f"{address}?page=2"))
                self.assertEqual(got.status, status, name)
                if status == 200:
                    self.assertEqual(json.loads(got.body), [options["client_id"], strict], name)
        with self.assertRaises(Problem) as caught:
            Service(**self.options(client_secret="wrong")).token()
        self.assertEqual((caught.exception.status, caught.exception.code), (401, "invalid_client"))

    def test_opaque_tokens(self) -> None:
        s = self.s
        token = Service(**self.options(resource=s["opaque_audience"])).token().value
        self.assertNotIn(".", token)
        asked = 0

        def counted(request: Request) -> Response:
            nonlocal asked
            asked += urlsplit(request.url).path.endswith("/introspect")
            answer: Response = self.fetch(request)
            return answer

        v = Verifier(issuer=s["issuer"], audience=s["opaque_audience"], **s["reader"], fetch=counted)
        for _ in range(2):
            self.assertEqual(v.verify(token, scopes=["invoices:read"]).client_id, s["with_secret"]["client_id"])
        self.assertEqual(asked, 1)
        self.assertEqual(code_of(v.verify, f"{token}x"), "invalid_token")
        alone = Verifier(issuer=s["issuer"], audience=s["opaque_audience"], fetch=self.fetch)
        self.assertEqual(code_of(alone.verify, token), "invalid_token")

    def test_decisions(self) -> None:
        s = self.s
        d = Decisions(issuer=s["issuer"], **s["with_secret"], fetch=self.fetch)
        self.assertTrue(d.evaluate(s["allowed"]).allowed)
        self.assertFalse(d.evaluate(s["denied"]).allowed)
        self.assertEqual([one.allowed for one in d.evaluate_all([s["denied"], s["allowed"]])], [False, True])
        empty: Any = {}
        with self.assertRaises(Problem):
            d.evaluate(empty)

    def test_management(self) -> None:
        m = self.management()
        path = f"/applications/{self.s['console']['application']}/tenants"
        made = m.call("POST", path, {"name": "from-the-python-sdk"})
        self.assertEqual(m.call("GET", f"{path}/{made['id']}")["name"], "from-the-python-sdk")
        self.assertIsNone(m.call("DELETE", f"{path}/{made['id']}"))
        with self.assertRaises(Problem) as caught:
            m.call("GET", f"{path}/{made['id']}")
        self.assertEqual((caught.exception.status, caught.exception.code), (404, "tenant_not_found"))

    def test_mcp_servers(self) -> None:
        m, application = self.management(), self.s["console"]["application"]
        servers = m.mcp_servers(application)
        route = {"key": "python-orders", "server": "https://orders.example", "token": {"api": self.s["audience"], "scopes": ["invoices:read"]}}
        m.call("POST", f"/applications/{application}/relay/routes", route)
        api = servers.describe_api("python-orders", self.s["openapi"])
        self.assertEqual([one["tool"] for one in api["operations"]], ["get_order"])
        made = servers.create("python-support", name="Support", plans=[{"route": "python-orders", "operations": ["getOrder"]}])
        self.assertEqual(made["url"], f"{self.s['issuer']}/mcp/python-support")
        source = servers.draft("python-orders", "getOrder")
        self.assertEqual(servers.check("python-orders", source)["problems"], [])
        better = {**source, "says": "One order with its state. Use it when the number is known."}
        for following, version in ((source, 1), (better, 2), (better, 2)):
            tool = servers.publish("python-support", "python-orders", following)
            self.assertEqual((tool["published_version"], tool["latest_version"], tool["says"]), (version, version, following["says"]))
        self.assertEqual(servers.version("python-support", "get_order", 1)["says"], source["says"])
        with self.assertRaises(Problem) as caught:
            servers.publish("python-support", "python-orders", {"name": "get_order"})
        self.assertEqual(caught.exception.code, "invalid_tool")
        self.assertRegex(caught.exception.detail, "^/language: ")
        with self.assertRaises(ValueError):
            servers.publish("python-support", "python-orders", {})
        servers.allow("python-support", "python-orders", ["read"])
        changed = servers.change("python-support", paused=True, plans=[])
        self.assertEqual((changed["paused"], changed["plans"], changed["name"], len(changed["routes"])), (True, [], "Support", 1))
        self.assertEqual(changed["tools"][0]["state"], "open")
        self.assertEqual(servers.plans("python-support"), [])
        with self.assertRaises(Problem) as caught:
            servers.forget_plan("python-support", "a/b")
        self.assertEqual(caught.exception.code, "mcp_plan_not_found")
        servers.disallow("python-support", "python-orders")
        servers.unpublish("python-support", "get_order")
        servers.delete_tool("python-support", "get_order")
        self.assertEqual(servers.get("python-support")["tools"], [])
        servers.delete("python-support")
        self.assertNotIn("python-support", [one["key"] for one in servers.list()])

    def test_webhooks(self) -> None:
        self.assertTrue(self.s["deliveries"])
        for d in self.s["deliveries"]:
            w = Webhooks(keys=d.get("keys", []), key_set=d.get("key_set"), now=partial(float, d["now"]), fetch=self.fetch)
            for _ in range(d["times"] - 1):
                w.verify(d["headers"], d["body"])
            self.assertEqual(code_of(w.verify, d["headers"], d["body"]), d["want"], d["name"])


if __name__ == "__main__":
    unittest.main()
