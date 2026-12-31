from __future__ import annotations

import re
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal, Protocol, Union

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA256, SHA384, HashAlgorithm
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from ._encoding import from_base64url, hash64, parse_object, to_base64url, to_json, utf8
from ._http import split_address

MAX_TOKEN = 16 << 10
MIN_RSA_BYTES = 256

AlgorithmName = Literal["ES256", "ES384", "RS256", "PS256", "EdDSA"]
Jwk = Mapping[str, Any]
PrivateKey = Union[str, Jwk]
PublicKey = Union[ec.EllipticCurvePublicKey, ed25519.Ed25519PublicKey, rsa.RSAPublicKey]
SecretKey = Union[ec.EllipticCurvePrivateKey, ed25519.Ed25519PrivateKey, rsa.RSAPrivateKey]

_CURVES: dict[str, tuple[ec.EllipticCurve, int]] = {"P-256": (ec.SECP256R1(), 32), "P-384": (ec.SECP384R1(), 48)}
_MEMBERS = {"EC": ("crv", "kty", "x", "y"), "OKP": ("crv", "kty", "x"), "RSA": ("e", "kty", "n")}
_PEM = re.compile(r"\s*-----BEGIN PRIVATE KEY-----[\sA-Za-z0-9+/=]+-----END PRIVATE KEY-----\s*")
_NOT_A_KEY = "the private key has to be PKCS #8 PEM or a JWK with an EC P-256 or P-384, Ed25519 or RSA key of at least 2048 bits"


class _Algorithm(Protocol):
    def check(self, key: PublicKey, signature: bytes, message: bytes) -> bool: ...

    def sign(self, key: SecretKey, message: bytes) -> bytes: ...


@dataclass(frozen=True)
class _Curve:
    name: str
    digest: HashAlgorithm

    def check(self, key: PublicKey, signature: bytes, message: bytes) -> bool:
        curve, size = _CURVES[self.name]
        if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != curve.name or len(signature) != 2 * size:
            return False
        r, s = int.from_bytes(signature[:size], "big"), int.from_bytes(signature[size:], "big")
        key.verify(encode_dss_signature(r, s), message, ec.ECDSA(self.digest))
        return True

    def sign(self, key: SecretKey, message: bytes) -> bytes:
        assert isinstance(key, ec.EllipticCurvePrivateKey)
        size = _CURVES[self.name][1]
        r, s = decode_dss_signature(key.sign(message, ec.ECDSA(self.digest)))
        return r.to_bytes(size, "big") + s.to_bytes(size, "big")


@dataclass(frozen=True)
class _Rsa:
    padding: padding.AsymmetricPadding

    def check(self, key: PublicKey, signature: bytes, message: bytes) -> bool:
        if not isinstance(key, rsa.RSAPublicKey):
            return False
        key.verify(signature, message, self.padding, SHA256())
        return True

    def sign(self, key: SecretKey, message: bytes) -> bytes:
        assert isinstance(key, rsa.RSAPrivateKey)
        return key.sign(message, self.padding, SHA256())


class _Edwards:
    def check(self, key: PublicKey, signature: bytes, message: bytes) -> bool:
        if not isinstance(key, ed25519.Ed25519PublicKey):
            return False
        key.verify(signature, message)
        return True

    def sign(self, key: SecretKey, message: bytes) -> bytes:
        assert isinstance(key, ed25519.Ed25519PrivateKey)
        return key.sign(message)


_ALGORITHMS: dict[str, _Algorithm] = {
    "ES256": _Curve("P-256", SHA256()),
    "ES384": _Curve("P-384", SHA384()),
    "RS256": _Rsa(padding.PKCS1v15()),
    "PS256": _Rsa(padding.PSS(padding.MGF1(SHA256()), 32)),
    "EdDSA": _Edwards(),
}

PROVED_WITH = tuple(_ALGORITHMS)


def public_key(jwk: Jwk) -> PublicKey | None:
    kind, curve = jwk.get("kty"), jwk.get("crv")
    try:
        if kind == "EC" and isinstance(curve, str) and curve in _CURVES:
            made, size = _CURVES[curve]
            x, y = from_base64url(jwk.get("x")), from_base64url(jwk.get("y"))
            if x and y and len(x) == len(y) == size:
                return ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), made).public_key()
        if kind == "OKP" and curve == "Ed25519":
            x = from_base64url(jwk.get("x"))
            if x and len(x) == 32:
                return ed25519.Ed25519PublicKey.from_public_bytes(x)
        if kind == "RSA":
            n, e = from_base64url(jwk.get("n")), from_base64url(jwk.get("e"))
            if n and e and len(n) >= MIN_RSA_BYTES and n[0] >= 0x80 and 2 < int.from_bytes(e, "big") < 1 << 31:
                return rsa.RSAPublicNumbers(int.from_bytes(e, "big"), int.from_bytes(n, "big")).public_key()
    except (ValueError, UnsupportedAlgorithm):
        pass
    return None


def thumbprint(jwk: Jwk) -> str:
    return hash64(to_json({name: jwk[name] for name in _MEMBERS[jwk["kty"]]}).decode("ascii"))


def signed_by(key: PublicKey, algorithm: object, signature: bytes, message: bytes) -> bool:
    known = _ALGORITHMS.get(algorithm) if isinstance(algorithm, str) else None
    try:
        return known is not None and known.check(key, signature, message)
    except (InvalidSignature, ValueError, UnsupportedAlgorithm):
        return False


@dataclass(frozen=True)
class Jwt:
    header: dict[str, Any]
    claims: dict[str, Any]
    signature: bytes
    message: bytes

    def is_type(self, name: str) -> bool:
        kind = self.header.get("typ")
        return isinstance(kind, str) and kind.lower().removeprefix("application/") == name

    def signed_with(self, jwk: Jwk) -> bool:
        key = public_key(jwk)
        return key is not None and signed_by(key, self.header.get("alg"), self.signature, self.message)


def looks_signed(token: str) -> bool:
    return token.count(".") == 2


def parse_token(token: str) -> Jwt | None:
    if len(token) > MAX_TOKEN or not looks_signed(token):
        return None
    head, payload, signature = (from_base64url(part) for part in token.split("."))
    header = parse_object(head) if head else None
    claims = parse_object(payload) if payload else None
    if header is None or claims is None or not signature or "crit" in header:
        return None
    return Jwt(header, claims, signature, utf8(token.rpartition(".")[0]))


@dataclass(frozen=True, repr=False)
class SigningKey:
    algorithm: str
    key: SecretKey
    id: str | None
    jwk: dict[str, str]

    @classmethod
    def fresh(cls) -> SigningKey:
        return cls.of(ec.generate_private_key(ec.SECP256R1()), None)

    @classmethod
    def read(cls, given: PrivateKey) -> SigningKey:
        try:
            if isinstance(given, str) and _PEM.fullmatch(given):
                return cls.of(load_pem_private_key(utf8(given), None), None)
            jwk = parse_object(utf8(given)) if isinstance(given, str) else given
            if isinstance(jwk, Mapping):
                name = jwk.get("kid")
                return cls.of(_secret_key(jwk), name if isinstance(name, str) and name else None)
        except (ValueError, TypeError, ArithmeticError, UnsupportedAlgorithm):
            pass
        raise ValueError(_NOT_A_KEY) from None

    @classmethod
    def of(cls, key: object, name: str | None) -> SigningKey:
        if isinstance(key, ec.EllipticCurvePrivateKey):
            for algorithm, crv in (("ES256", "P-256"), ("ES384", "P-384")):
                curve, size = _CURVES[crv]
                if key.curve.name == curve.name:
                    point = key.public_key().public_numbers()
                    x, y = (to_base64url(n.to_bytes(size, "big")) for n in (point.x, point.y))
                    return cls(algorithm, key, name, {"crv": crv, "kty": "EC", "x": x, "y": y})
        if isinstance(key, ed25519.Ed25519PrivateKey):
            return cls("EdDSA", key, name, {"crv": "Ed25519", "kty": "OKP", "x": to_base64url(key.public_key().public_bytes_raw())})
        if isinstance(key, rsa.RSAPrivateKey) and key.key_size >= MIN_RSA_BYTES * 8:
            numbers = key.public_key().public_numbers()
            e, n = (to_base64url(v.to_bytes((v.bit_length() + 7) // 8, "big")) for v in (numbers.e, numbers.n))
            return cls("RS256", key, name, {"e": e, "kty": "RSA", "n": n})
        raise ValueError(_NOT_A_KEY)

    def sign(self, header: Mapping[str, Any], claims: Mapping[str, Any]) -> str:
        message = f"{to_base64url(to_json({**header, 'alg': self.algorithm}))}.{to_base64url(to_json(claims))}"
        return f"{message}.{to_base64url(_ALGORITHMS[self.algorithm].sign(self.key, utf8(message)))}"

    def proof(self, method: str, address: str, token: str | None, now: float) -> str:
        u = split_address(address)
        if not u:
            raise ValueError("the address of a request has to be a whole http or https address")
        claims = {"htm": method, "htu": f"{u.origin}{u.path or '/'}", "jti": secrets.token_urlsafe(24), "iat": int(now)}
        if token:
            claims["ath"] = hash64(token)
        return self.sign({"typ": "dpop+jwt", "jwk": self.jwk}, claims)


def _secret_key(jwk: Jwk) -> SecretKey:
    public, d = public_key(jwk), from_base64url(jwk.get("d"))
    key: SecretKey | None = None
    if public and d:
        number = int.from_bytes(d, "big")
        if isinstance(public, ec.EllipticCurvePublicKey) and len(d) == _CURVES[jwk["crv"]][1]:
            key = ec.derive_private_key(number, public.curve)
        elif isinstance(public, ed25519.Ed25519PublicKey):
            key = ed25519.Ed25519PrivateKey.from_private_bytes(d)
        elif isinstance(public, rsa.RSAPublicKey):
            p, q = (int.from_bytes(from_base64url(jwk.get(name)) or b"", "big") for name in ("p", "q"))
            parts = rsa.rsa_crt_dmp1(number, p), rsa.rsa_crt_dmq1(number, q), rsa.rsa_crt_iqmp(p, q)
            key = rsa.RSAPrivateNumbers(p, q, number, *parts, public.public_numbers()).private_key()
    if key is None or key.public_key() != public:
        raise ValueError(_NOT_A_KEY)
    return key
