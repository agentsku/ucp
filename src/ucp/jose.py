"""Thin JOSE facade shared by UCP and its extensions, built on `joserfc` and `rfc8785`.

Restricts keys to EC P-256/P-384/P-521 and OKP Ed25519 (ES256/ES384/ES512/EdDSA) and adds
the small helpers the protocols need: strict base64url, JWK Set parsing and selection by `kid`,
raw (non-JWS) signatures for RFC 9421, a single async `Signer` protocol, and RFC 8785 JCS.

There is exactly one signing abstraction. `Signer` exposes `kid`, `alg`, `public_jwk()` and
`async sign(data)`; `LocalSigner` implements it for in-process EC/Ed25519 keys, and a KMS/HSM
adapter implements the same four members (one key version per instance, so `kid` never changes
underneath an in-flight signature). `KeyRing` adds overlapping retiring keys for publication.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable

import rfc8785
from joserfc import jwk, jws
from joserfc.errors import JoseError

type JWSAlgorithm = Literal["ES256", "ES384", "ES512", "Ed25519"]
type AsymmetricKey = jwk.ECKey | jwk.OKPKey

ECDSA_ALGORITHMS: frozenset[str] = frozenset({"ES256", "ES384", "ES512"})
ALL_ALGORITHMS: frozenset[str] = ECDSA_ALGORITHMS | {"Ed25519"}
_JWS_REGISTRY = jws.JWSRegistry(algorithms=ALL_ALGORITHMS)
_LEGACY_ALIASES: frozendict[str, str] = frozendict({"Ed25519": "EdDSA"})
FORBIDDEN_JWS_HEADERS: frozenset[str] = frozenset({"jku", "x5u", "jwk", "x5c", "crit"})
"""Key-injection and critical-extension headers never honored (RFC 8725 §3.10, SEC-09)."""

_ALG_BY_CURVE: frozendict[str, JWSAlgorithm] = frozendict(
    {"P-256": "ES256", "P-384": "ES384", "P-521": "ES512", "Ed25519": "Ed25519"}
)
_CURVE_BY_ALG: frozendict[str, str] = frozendict({v: k for k, v in _ALG_BY_CURVE.items()})


class JOSEError(ValueError):
    """Raised on malformed or unverifiable JOSE input (encoding, keys, headers, signatures)."""


@runtime_checkable
class Signer(Protocol):
    """The one signing abstraction: a single key version that never exposes private material."""

    @property
    def kid(self) -> str:
        """Return the key identifier (`kid`)."""

    @property
    def alg(self) -> JWSAlgorithm:
        """Return the JWS algorithm for this key."""

    def public_jwk(self) -> dict[str, Any]:
        """Return the public JWK (no private key material)."""

    async def sign(self, data: bytes) -> bytes:
        """Return the raw JWS-encoded signature over `data` (r||s for ECDSA)."""


def published_jwks(signer: Signer) -> list[dict[str, Any]]:
    """Public JWKs to advertise for `signer`: its retiring keys too when it is a `KeyRing`."""
    keys = getattr(signer, "public_jwks", None)
    return [dict(k) for k in keys()] if callable(keys) else [signer.public_jwk()]


def b64url_encode(data: bytes) -> str:
    """Encode bytes as unpadded URL-safe base64."""
    return base64.urlsafe_b64encode(data, padded=False).decode("ascii")


def b64url_decode(text: str) -> bytes:
    """Strict unpadded base64url decoding (rejects padding and non-alphabet characters)."""
    if not isinstance(text, str):
        raise JOSEError("Invalid base64url segment")
    try:
        return base64.b64decode(text, altchars=b"-_", padded=False, ignorechars=b"", canonical=True)
    except (binascii.Error, ValueError) as exc:
        raise JOSEError("Invalid base64url segment") from exc


def sha256_b64url(data: bytes | str) -> str:
    """Return unpadded base64url-encoded SHA-256 digest of `data`."""
    raw = data.encode("ascii") if isinstance(data, str) else data
    return b64url_encode(hashlib.sha256(raw).digest())


def jcs(value: Any) -> bytes:
    """RFC 8785 canonical JSON (rejects NaN/Infinity and integers beyond 2**53)."""
    try:
        return rfc8785.dumps(value)
    except rfc8785.CanonicalizationError as exc:
        raise JOSEError(f"JCS cannot canonicalize value: {exc}") from exc


def json_compact(value: Any) -> bytes:
    """Serialize `value` as compact UTF-8 JSON without whitespace."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode(
        "utf-8"
    )


def json_strict(raw: bytes) -> Any:
    """Reject ambiguous JSON (duplicate keys, NaN/Infinity, excessive nesting)."""

    def unique(items: list[tuple[str, Any]]) -> dict[str, Any]:
        doc = dict(items)
        if len(doc) != len(items):
            raise ValueError("Duplicate key")
        return doc

    try:
        parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
        json_compact(parsed)
        return parsed
    except RecursionError as exc:
        raise ValueError("JSON nesting too deep") from exc


def alg_for_jwk(key: Mapping[str, Any]) -> JWSAlgorithm:
    """Derive the JWS algorithm from a JWK's kty/crv and verify optional `alg` matches."""
    kty, crv = key.get("kty"), key.get("crv")
    if kty in ("EC", "OKP") and isinstance(crv, str) and crv in _ALG_BY_CURVE:
        alg = _ALG_BY_CURVE[crv]
        if (kty == "OKP") == (alg == "Ed25519"):
            declared = key.get("alg")
            if declared is not None and declared not in (alg, _LEGACY_ALIASES.get(alg)):
                raise JOSEError(f"JWK alg {declared!r} conflicts with crv {crv!r}")
            return alg
    raise JOSEError(f"Unsupported JWK kty/crv: {kty!r}/{crv!r}")


def is_signature_key(key: Mapping[str, Any]) -> bool:
    """False for keys reserved for encryption (`use: enc` or `key_ops` without verify)."""
    operations = key.get("key_ops", ("verify",))
    return (
        key.get("use", "sig") == "sig"
        and isinstance(operations, (list, tuple))
        and "verify" in operations
    )


def import_public_jwk(key: Mapping[str, Any]) -> AsymmetricKey:
    """Import and validate a public JWK (point-on-curve, coordinate sizes) via joserfc."""
    key_class = jwk.OKPKey if alg_for_jwk(key) == "Ed25519" else jwk.ECKey
    public = {k: list(v) if isinstance(v, tuple) else v for k, v in key.items() if k != "d"}
    try:
        return key_class.import_key(public)
    except (JoseError, ValueError, TypeError) as exc:
        raise JOSEError(f"Invalid JWK: {exc}") from exc


def find_jwk(keys: Collection[Mapping[str, Any]], kid: str | None) -> Mapping[str, Any] | None:
    """Select a signature-capable JWK by `kid` (or the only key when no kid is given)."""
    candidates = [k for k in keys if isinstance(k, Mapping) and is_signature_key(k)]
    if kid is None:
        return candidates[0] if len(candidates) == 1 else None
    if not kid:
        return None
    matches = [k for k in candidates if k.get("kid") == kid]
    return matches[0] if len(matches) == 1 else None


def parse_jwk_set(document: Any, *, max_keys: int = 32) -> tuple[dict[str, Any], ...]:
    """Validate a JWK Set (`{"keys": [...]}` or a bare list) once; drop non-signature keys.

    Every key must be a public EC/OKP signature JWK of a supported curve with a unique `kid`.
    """
    keys = document.get("keys") if isinstance(document, Mapping) else document
    if not isinstance(keys, (list, tuple)) or len(keys) > max_keys:
        raise JOSEError(f"JWK Set must be a list of at most {max_keys} keys")
    parsed: list[dict[str, Any]] = []
    for key in keys:
        if not isinstance(key, Mapping) or "d" in key:
            raise JOSEError("JWK Set entries must be public JWK objects")
        if not is_signature_key(key):
            continue
        import_public_jwk(key)
        parsed.append(dict(key))
    kids = [k.get("kid") for k in parsed]
    if len(set(kids)) != len(kids):
        raise JOSEError("JWK Set has duplicate kid values")
    return tuple(parsed)


def verify_raw(
    key: Mapping[str, Any],
    signature: bytes,
    data: bytes,
    *,
    alg: str | None = None,
    allowed_algs: Collection[str] = ALL_ALGORITHMS,
) -> bool:
    """Verify a raw JWS-encoded signature (r||s for ECDSA) over `data`. Never raises."""
    try:
        key_alg = alg_for_jwk(key)
        if (alg is not None and alg not in (key_alg, _LEGACY_ALIASES.get(key_alg))) or (
            key_alg not in allowed_algs
        ):
            return False
        if not is_signature_key(key):
            return False
        public = import_public_jwk(key)
        return _JWS_REGISTRY.get_alg(key_alg).verify(data, signature, public)  # type: ignore[arg-type]
    except JOSEError, JoseError, ValueError:
        return False


@dataclass(frozen=True, slots=True)
class LocalSigner:
    """In-process `Signer` over a private joserfc EC (P-256/384/521) or Ed25519 key."""

    key: AsymmetricKey = field(repr=False)

    def __post_init__(self) -> None:
        if not self.key.is_private or self.key.curve_name not in _ALG_BY_CURVE:
            raise JOSEError("LocalSigner needs a private Ed25519 or EC P-256/P-384/P-521 key")
        if not self.key.kid:
            raise JOSEError("LocalSigner key needs a kid")

    @classmethod
    def generate(cls, alg: JWSAlgorithm = "ES256", *, kid: str) -> LocalSigner:
        """Generate a new private EC or Ed25519 signing key."""
        if alg == "Ed25519":
            return cls(jwk.OKPKey.generate_key("Ed25519", parameters={"kid": kid}, private=True))
        if alg not in _CURVE_BY_ALG:
            raise JOSEError(f"Unsupported algorithm {alg!r}")
        curve = _CURVE_BY_ALG[alg]
        return cls(jwk.ECKey.generate_key(curve, parameters={"kid": kid}, private=True))  # type: ignore[arg-type]

    @classmethod
    def from_pem(cls, pem: bytes | str, *, kid: str) -> LocalSigner:
        """Load a private EC (P-256/384/521) or Ed25519 key from PEM."""
        for key_class in (jwk.ECKey, jwk.OKPKey):
            try:
                loaded = key_class.import_key(pem, parameters={"kid": kid})
            except JoseError, ValueError, TypeError:
                continue
            if loaded.is_private and loaded.curve_name in _ALG_BY_CURVE:
                return cls(loaded)
        raise JOSEError("PEM key must be a private Ed25519 or EC P-256/P-384/P-521 key")

    @property
    def kid(self) -> str:
        """Return the key identifier (`kid`)."""
        return str(self.key.kid)

    @property
    def alg(self) -> JWSAlgorithm:
        """Return the JWS algorithm derived from this key's curve."""
        return _ALG_BY_CURVE[self.key.curve_name]

    def to_pem(self) -> bytes:
        """Export the private key in PEM format."""
        return self.key.as_pem(private=True)

    def public_jwk(self) -> dict[str, Any]:
        """Return the public JWK representation without private key material."""
        return dict(self.key.as_dict(private=False))

    async def sign(self, data: bytes) -> bytes:
        """Raw JWS-encoded signature over `data` (r||s for ECDSA)."""
        return _JWS_REGISTRY.get_alg(self.alg).sign(data, self.key)  # type: ignore[arg-type]


class KeyRing:
    """`Signer` that signs with `active` and also publishes overlapping retiring keys."""

    def __init__(self, active: Signer, *retiring: Signer | Mapping[str, Any]) -> None:
        self.active = active
        self._retiring = tuple(
            dict(k) if isinstance(k, Mapping) else k.public_jwk() for k in retiring
        )
        for key in self._retiring:
            if "d" in key:
                raise JOSEError("Retiring keys must be public JWKs")
            alg_for_jwk(key)

    @property
    def kid(self) -> str:
        """Return the active key identifier."""
        return self.active.kid

    @property
    def alg(self) -> JWSAlgorithm:
        """Return the active key algorithm."""
        return self.active.alg

    def public_jwk(self) -> dict[str, Any]:
        """Return the active public JWK."""
        return self.active.public_jwk()

    def public_jwks(self) -> list[dict[str, Any]]:
        """Return the active and retiring public JWKs for profile publication."""
        return [self.active.public_jwk(), *(dict(k) for k in self._retiring)]

    async def sign(self, data: bytes) -> bytes:
        """Sign `data` with the active key."""
        return await self.active.sign(data)


@dataclass(frozen=True, slots=True)
class DecodedJWS:
    """Verified JWS protected header and payload bytes."""

    header: dict[str, Any]
    payload: bytes


def _encode_jws_header(header: Mapping[str, Any] | None, *, alg: str, kid: str) -> str:
    protected = {**(header or {}), "alg": alg, "kid": kid}
    if forbidden := FORBIDDEN_JWS_HEADERS & protected.keys():
        raise JOSEError(f"Forbidden JWS header parameter(s): {sorted(forbidden)}")
    try:
        _JWS_REGISTRY.check_header(protected)
    except JoseError as exc:
        raise JOSEError(f"Invalid JWS header: {exc}") from exc
    return b64url_encode(json_compact(protected))


async def jws_sign(
    payload: bytes,
    *,
    signer: Signer,
    header: Mapping[str, Any] | None = None,
    detached: bool = False,
    allowed_algs: Collection[str] = ALL_ALGORITHMS,
) -> str:
    """RFC 7515 compact JWS (`detached`: Appendix F `header..sig`); `alg`/`kid` from `signer`."""
    kid, alg = signer.kid, signer.alg
    if alg not in allowed_algs:
        raise JOSEError(f"Algorithm {alg!r} is not allowed")
    header_b64 = _encode_jws_header(header, alg=alg, kid=kid)
    payload_b64 = b64url_encode(payload)
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig_b64 = b64url_encode(await signer.sign(signing_input))
    return f"{header_b64}..{sig_b64}" if detached else f"{header_b64}.{payload_b64}.{sig_b64}"


def jws_header(token: str) -> dict[str, Any]:
    """Decode a compact/detached JWS header without verifying the signature."""
    try:
        return dict(jws.extract_compact(token.encode("ascii"), payload=b"").headers())
    except (JoseError, ValueError, AttributeError) as exc:
        raise JOSEError(f"Malformed JWS: {exc}") from exc


def jws_verify(
    token: str,
    key: Mapping[str, Any],
    *,
    allowed_algs: Collection[str] = ALL_ALGORITHMS,
    detached_payload: bytes | None = None,
    typ: str | Collection[str | None] | None = None,
) -> DecodedJWS:
    """Verify a compact (or detached `header..sig`) JWS with a JWK; raise JOSEError if invalid.

    `typ` pins the explicit token type (RFC 8725 §3.11): a string requires that exact value; a
    collection lists the accepted values (`None` in it accepts an absent `typ`).
    """
    if not is_signature_key(key):
        raise JOSEError("JWK is not permitted for digital signatures")
    public = import_public_jwk(key)
    key_alg = alg_for_jwk(key)
    if key_alg not in allowed_algs:
        raise JOSEError(f"Key algorithm {key_alg!r} is not allowed")
    if detached_payload is not None and token.count(".") == 2 and token.split(".")[1]:
        raise JOSEError("Detached JWS must have an empty payload segment")
    algorithms = [key_alg, *([_LEGACY_ALIASES[key_alg]] if key_alg in _LEGACY_ALIASES else [])]
    try:
        verified = jws.deserialize_compact(
            token, public, algorithms=algorithms, payload=detached_payload
        )
    except (JoseError, ValueError) as exc:
        raise JOSEError(f"JWS verification failed: {exc}") from exc
    header = dict(verified.headers())
    if forbidden := FORBIDDEN_JWS_HEADERS & header.keys():
        raise JOSEError(f"Forbidden JWS header parameter(s): {sorted(forbidden)}")
    if typ is not None:
        accepted = {typ} if isinstance(typ, str) else set(typ)
        if header.get("typ") not in accepted:
            raise JOSEError(f"Unexpected JWS typ {header.get('typ')!r}")
    return DecodedJWS(header=header, payload=verified.payload)
