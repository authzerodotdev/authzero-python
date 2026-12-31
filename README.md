<a href="https://authzero.dev"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/authzerodotdev/authzerodotdev/main/logo-light.png"><img src="https://raw.githubusercontent.com/authzerodotdev/authzerodotdev/main/logo-dark.png" alt="AuthZero" width="228"></picture></a>

# AuthZero for Python

This library connects a Python program to [AuthZero](https://authzero.dev). It has six parts, and each works alone. Its only dependency is `cryptography`.

| Part | What it does |
| --- | --- |
| `Verifier` | Checks the access tokens your API receives, with scopes, DPoP and the metadata that MCP clients look for |
| `Webhooks` | Checks deliveries with a secret, a public key or the published keys of the endpoint |
| `Service` | Gets access tokens for a service with a secret or a private key, and keeps them until shortly before they end |
| `Decisions` | Asks whether somebody may do something, with AuthZEN |
| `Management` | Calls the management API and turns its problems into errors |
| `Management.mcp_servers` | Turns APIs into MCP servers and publishes their tools |

```sh
pip install authzero
```

## Protect an API

```python
from authzero import Verifier

verifier = Verifier(
    issuer="https://YOUR-APPLICATION.authzero.dev",
    audience="https://api.example.com",
    scopes=["invoices:read"],
)


def invoices(environ, start_response):
    token = environ["authzero.token"]
    start_response("200 OK", [("Content-Type", "text/plain")])
    return [f"read by {token.subject}\n".encode()]


app = verifier.wsgi(invoices, scopes=["invoices:read"])
```

`verifier.asgi` does the same for ASGI, and the token is in `scope["authzero.token"]`. It checks WebSockets too. Both answer the address of the metadata themselves, so wrap the whole application or send `verifier.metadata_path` to it.

To check a request yourself, use `verify_request` and `refusal`:

```python
from authzero import Refusal


def read_invoices(method, path, headers):
    try:
        token = verifier.verify_request(method, path, headers, scopes=["invoices:read"])
    except Refusal as error:
        return verifier.refusal(error, scopes=["invoices:read"], authorization=headers.get("authorization"))
    return token.subject
```

Give the path as the caller sent it, with its percent signs. The answer of `refusal` has a `status`, `headers` and a `body`.

The other parts are shown in the [documentation](https://developers.authzero.dev/sdks).

## What it checks

- The token has the type `at+jwt`, so an ID token is refused. It is signed with `ES256` or `RS256` by a key that the issuer publishes. `algorithms` changes the list.
- The issuer and the audience are exactly the ones you named. The token has not ended. Clocks may differ by 30 seconds.
- A token that is bound to a key comes with a proof for this request, and the proof was not used before. `require_dpop` refuses all other tokens.
- A token that is not a JWT is sent to the introspection endpoint if you gave a `client_id` with a `client_secret` or a `private_key`. Otherwise it is refused.

The address in a proof is compared with the origin of `audience` and the path of the request. If a proxy in front of your API changes the path, proofs do not fit.

## Errors

A `Refusal` means that a token or a delivery is not good. Its `code` is stable. A `Problem` is an answer of AuthZero with an error, with `status`, `code` and, after a `429`, `retry_after` in seconds. `Unavailable` means that AuthZero could not be asked. A wrong setting is a `ValueError` or a `TypeError`. No error contains a token or a secret.

A decision with an error is never a yes: `evaluate` raises. A `Decision` counts as true only if it allows.

## Webhooks need the unchanged body

Give `verify` the body as it arrived, as text or bytes. A framework that has parsed the JSON already has thrown it away. `webhooks.wsgi` and `webhooks.asgi` make a client from your function, call it once for each event and read the body themselves. With `webhooks.asgi`, the function may be `async`. If it is not, it runs in a thread.

## More than one process

Used proofs and the IDs of webhooks are kept in memory. If your service runs in more than one process, give `proofs` and `seen` a store that all of them share. It has two methods: `add(id, until)` answers whether the ID is new and remembers it in the same step, `remove(id)` forgets it.

## Your own HTTP client and clock

Every part takes `fetch` and `now`. `fetch` gets a `Request` with `method`, `url`, `headers` and `body`, and returns a `Response` with `status`, `headers` and `body`. It must not follow redirects, and it needs its own time limit. `now` returns the Unix time in seconds.

## Requirements

Python 3.10 or later. The library is synchronous and can be used from many threads. In ASGI, checks run in a thread. Private keys are PKCS #8 PEM or JWK. Addresses have to use HTTPS, except on your own computer. The package has types.

Questions and security reports: [isroil@authzero.dev](mailto:isroil@authzero.dev). The license is [Apache 2.0](LICENSE).
