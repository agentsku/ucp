"""UCP HTTP Message Signatures (RFC 9421) with Content-Digest (RFC 9530).

UCP signs with label `sig1`, carries `keyid` (no `alg`: the algorithm is derived from the
key's kty/crv), encodes ECDSA signatures as raw r||s, and uses `sha-256` content digests.
`created` is optional in UCP; this SDK requires it by default. Every signature carries a
random RFC 9421 `nonce`; verifiers given a `ReplayCache` reject a `(keyid, nonce)` pair seen
within the freshness window. Structured fields (RFC 8941) are parsed and serialized with
`http-sf`.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, cast
from urllib.parse import urlsplit

import http_sf

from ucp.core.errors import SignatureError
from ucp.jose import JOSEError, Signer, alg_for_jwk, find_jwk, verify_raw
from ucp.protocol.policy import normalize_authority

SIGNATURE_LABEL = "sig1"
MUTATING_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})
MAX_NONCE_LENGTH = 128
_RFC9421_ALG_NAMES: frozendict[str, str] = frozendict(
    {
        "ES256": "ecdsa-p256-sha256",
        "ES384": "ecdsa-p384-sha384",
        "ES512": "ecdsa-p521-sha512",
        "Ed25519": "ed25519",
    }
)

type HeadersLike = Mapping[str, str]
"""Any header mapping (a dict, `httpx2.Headers`, ...); names are matched case-insensitively."""


@dataclass(frozen=True, slots=True)
class _Target:
    """The request target exactly as sent on the wire (already percent-encoded ASCII)."""

    scheme: str
    raw: str
    path: str
    query: str


def _target(url: object) -> _Target:
    raw = str(url)
    if not raw.isascii() or any(ord(c) <= 32 for c in raw):
        raise SignatureError("URL must be percent-encoded ASCII", reason="signature_invalid")
    parts = urlsplit(raw)
    return _Target((parts.scheme or "https").lower(), raw, parts.path or "/", parts.query)


def header_map(headers: HeadersLike) -> dict[str, str]:
    """Lower-cased header dict; repeated fields are joined with `", "` (RFC 9110 §5.3)."""
    merged: dict[str, str] = {}
    for name, value in headers.items():
        key, value = name.lower(), value.strip()
        merged[key] = f"{merged[key]}, {value}" if key in merged else value
    return merged


class ReplayCache(Protocol):
    """Atomic seen-set for RFC 9421 signature nonces (SEC-17).

    Implementations must be safe under concurrency: `first_use` records `key` for `ttl` seconds
    and returns True only for the first caller that presents it.
    """

    def first_use(self, key: str, ttl: float) -> bool:
        """Record `key`; return False if it was already recorded and has not expired."""


def agent_header(profile_url: str) -> str:
    """Serialize UCP-Agent as a structured dictionary."""
    return http_sf.ser({"profile": (profile_url, {})})


def content_digest(body: bytes) -> str:
    """RFC 9530 `Content-Digest` header value using sha-256."""
    return http_sf.ser({"sha-256": (hashlib.sha256(body).digest(), {})})


@dataclass(frozen=True, slots=True)
class _SignatureParams:
    components: tuple[str, ...]
    params: dict[str, Any]

    def header_value(self) -> str:
        """The full `Signature-Input` header value (`sig1=(...);params`)."""
        inner = [(component, {}) for component in self.components]
        return http_sf.ser(cast(Any, {SIGNATURE_LABEL: (inner, self.params)}))

    def serialize(self) -> str:
        """The `@signature-params` value: the Signature-Input member without its label."""
        return self.header_value().removeprefix(f"{SIGNATURE_LABEL}=")


def _component_value(
    name: str, *, method: str, url: _Target, headers: dict[str, str], status: int | None
) -> str:
    match name:
        case "@method":
            return method.upper()
        case "@authority":
            return normalize_authority(url.raw, default_scheme=url.scheme)
        case "@path":
            return url.path
        case "@query":
            return "?" + url.query
        case "@status":
            if status is None:
                raise SignatureError(
                    "@status is only valid for responses", reason="coverage_insufficient"
                )
            return str(status)
    if name.startswith("@"):
        raise SignatureError(
            f"Unsupported derived component {name!r}", reason="coverage_insufficient"
        )
    if name not in headers:
        raise SignatureError(f"Covered header {name!r} is missing", reason="signature_invalid")
    return headers[name]


def _signature_base(
    sig: _SignatureParams,
    *,
    method: str,
    url: _Target,
    headers: dict[str, str],
    status: int | None,
) -> bytes:
    lines = [
        f'"{c}": {_component_value(c, method=method, url=url, headers=headers, status=status)}'
        for c in sig.components
    ]
    lines.append(f'"@signature-params": {sig.serialize()}')
    return "\n".join(lines).encode("utf-8")


def default_request_components(
    *, url: _Target, headers: dict[str, str], has_body: bool
) -> list[str]:
    """Covered components required by UCP for REST request signing."""
    components = ["@method", "@authority", "@path"]
    if url.query:
        components.append("@query")
    components += [
        h
        for h in (
            "ucp-agent",
            "signature-agent",
            "idempotency-key",
            "webhook-id",
            "webhook-timestamp",
        )
        if h in headers
    ]
    if has_body:
        components += ["content-digest", "content-type"]
    return components


def _prepare_signature(
    *,
    method: str,
    url: object,
    headers: HeadersLike,
    body: bytes | None,
    kid: str,
    created: int | None,
    components: Sequence[str] | None,
    nonce: str | None,
) -> tuple[dict[str, str], _SignatureParams, bytes]:
    target = _target(url)
    all_headers = header_map(headers)
    added: dict[str, str] = {}
    if body is not None:
        added["Content-Digest"] = all_headers["content-digest"] = content_digest(body)
    covered = (
        components
        if components is not None
        else default_request_components(url=target, headers=all_headers, has_body=body is not None)
    )
    params: dict[str, Any] = {
        "created": created if created is not None else int(time.time()),
        "keyid": kid,
    }
    if nonce:
        params["nonce"] = nonce
    sig = _SignatureParams(components=tuple(covered), params=params)
    base = _signature_base(sig, method=method, url=target, headers=all_headers, status=None)
    return added, sig, base


async def sign_request(
    *,
    method: str,
    url: object,
    headers: HeadersLike,
    body: bytes | None,
    signer: Signer,
    created: int | None = None,
    components: Sequence[str] | None = None,
    nonce: str | None = "",
) -> dict[str, str]:
    """Return the headers (`Content-Digest`, `Signature-Input`, `Signature`) to add to a request.

    A fresh random `nonce` is added unless one is given; pass `nonce=None` to omit it.
    """
    added, sig, base = _prepare_signature(
        method=method,
        url=url,
        headers=headers,
        body=body,
        kid=signer.kid,
        created=created,
        components=components,
        nonce=secrets.token_urlsafe(16) if nonce == "" else nonce,
    )
    try:
        raw_sig = await signer.sign(base)
    except JOSEError as exc:
        raise SignatureError(str(exc), reason="key_not_found") from exc
    added["Signature-Input"] = sig.header_value()
    added["Signature"] = http_sf.ser({SIGNATURE_LABEL: (raw_sig, {})})
    return added


def _parse_dictionary(value: str, *, what: str) -> dict[str, Any]:
    try:
        parsed = http_sf.parse(value.encode("ascii"), tltype="dictionary")
        return cast(dict[str, Any], parsed)
    except (http_sf.StructuredFieldError, UnicodeEncodeError, ValueError) as exc:
        raise SignatureError(f"Malformed {what}", reason="signature_invalid") from exc


def _parse_signature_params(member: Any) -> _SignatureParams:
    inner, params = member
    if not isinstance(inner, list) or not all(
        isinstance(item, str) and not item_params for item, item_params in inner
    ):
        raise SignatureError(
            "Signature-Input must be an inner list of plain component names",
            reason="signature_invalid",
        )
    return _SignatureParams(components=tuple(item for item, _ in inner), params=dict(params))


def _extract_signature_envelope(
    all_headers: dict[str, str],
) -> tuple[_SignatureParams, Any]:
    if "signature-input" not in all_headers or "signature" not in all_headers:
        raise SignatureError(
            "Missing Signature / Signature-Input headers", reason="signature_missing"
        )
    inputs = _parse_dictionary(all_headers["signature-input"], what="Signature-Input")
    signatures = _parse_dictionary(all_headers["signature"], what="Signature")
    label = SIGNATURE_LABEL if SIGNATURE_LABEL in inputs else next(iter(inputs), None)
    if label is None or label not in signatures:
        raise SignatureError("No matching signature label", reason="signature_missing")
    return _parse_signature_params(inputs[label]), signatures[label][0]


def _check_freshness_and_coverage(
    sig: _SignatureParams,
    *,
    target: _Target,
    all_headers: dict[str, str],
    body: bytes | None,
    required_components: Iterable[str],
    status: int | None,
    now: float | None,
    max_age: float | None,
) -> None:
    required = set(required_components)
    if target.query:
        required.add("@query")
    if "idempotency-key" in all_headers:
        required.add("idempotency-key")
    created = sig.params.get("created")
    current = time.time() if now is None else now
    if (
        status is None
        and max_age is not None
        and (type(created) is not int or not current - max_age <= created <= current + 60)
    ):
        raise SignatureError("Missing or stale signature creation time", reason="signature_stale")
    if "ucp-agent" in all_headers:
        required.add("ucp-agent")
    if "signature-agent" in all_headers:
        required.add("signature-agent")
    if body is not None:
        required |= {"content-digest", "content-type"}
    if missing := required - set(sig.components):
        raise SignatureError(
            f"Signature does not cover {sorted(missing)}", reason="coverage_insufficient"
        )


def _verify_content_digest(all_headers: dict[str, str], body: bytes | None) -> None:
    offered = _parse_dictionary(all_headers.get("content-digest", ""), what="Content-Digest")
    got = offered.get("sha-256", (b"", {}))[0]
    if not isinstance(got, bytes) or not hmac.compare_digest(
        got, hashlib.sha256(body or b"").digest()
    ):
        raise SignatureError("Content-Digest does not match body", reason="digest_mismatch")


def _resolve_verification_key(
    keys: Collection[Mapping[str, Any]], params: Mapping[str, Any]
) -> tuple[Mapping[str, Any], str]:
    kid = params.get("keyid")
    jwk = find_jwk(keys, kid if isinstance(kid, str) else None)
    if jwk is None:
        raise SignatureError(f"No signing key found for keyid={kid!r}", reason="key_not_found")
    try:
        alg = alg_for_jwk(jwk)
    except JOSEError as exc:
        raise SignatureError("Unsupported signing key", reason="algorithm_unsupported") from exc
    if "alg" in params and params["alg"] != _RFC9421_ALG_NAMES.get(alg):
        raise SignatureError("Signature alg does not match key", reason="algorithm_unsupported")
    return jwk, alg


def _precheck(
    target: _Target,
    all_headers: dict[str, str],
    *,
    body: bytes | None,
    required_components: Iterable[str],
    status: int | None,
    now: float | None,
    max_age: float | None,
    require_nonce: bool,
) -> tuple[_SignatureParams, Any]:
    sig, signature = _extract_signature_envelope(all_headers)
    _check_freshness_and_coverage(
        sig,
        target=target,
        all_headers=all_headers,
        body=body,
        required_components=required_components,
        status=status,
        now=now,
        max_age=max_age,
    )
    nonce = sig.params.get("nonce")
    if require_nonce and (not isinstance(nonce, str) or not 16 <= len(nonce) <= MAX_NONCE_LENGTH):
        raise SignatureError("Signature nonce required", reason="signature_invalid")
    return sig, signature


def precheck_request(
    *,
    url: object,
    headers: HeadersLike,
    body: bytes | None,
    required_components: Iterable[str] = ("@method", "@authority", "@path"),
    now: float | None = None,
    max_age: float | None = 300,
    require_nonce: bool = False,
) -> str | None:
    """Cheap, key-free RFC 9421 checks to run before fetching the signer's keys (SEC-11).

    Parses `Signature-Input`, then enforces `created` freshness, required component coverage
    and (optionally) a nonce, so a stale or under-covered request never triggers an outbound
    profile fetch. Returns the declared `keyid` (unauthenticated until `verify_request`).
    """
    sig, _ = _precheck(
        _target(url),
        header_map(headers),
        body=body,
        required_components=required_components,
        status=None,
        now=now,
        max_age=max_age,
        require_nonce=require_nonce,
    )
    kid = sig.params.get("keyid")
    return kid if isinstance(kid, str) else None


def verify_request(
    *,
    method: str,
    url: object,
    headers: HeadersLike,
    body: bytes | None,
    keys: Collection[Mapping[str, Any]],
    required_components: Iterable[str] = ("@method", "@authority", "@path"),
    status: int | None = None,
    now: float | None = None,
    max_age: float | None = 300,
    replay_cache: ReplayCache | None = None,
) -> str:
    """Verify an RFC 9421 signature (UCP profile) and return the `keyid` that signed it.

    `body` must be the exact received bytes: `b""` is a real (empty) body whose digest is
    checked, `None` means the message has no body. With `replay_cache`, a `nonce` is required
    and is consumed only after the signature verifies.
    """
    target = _target(url)
    all_headers = header_map(headers)
    sig, signature = _precheck(
        target,
        all_headers,
        body=body,
        required_components=required_components,
        status=status,
        now=now,
        max_age=max_age,
        require_nonce=replay_cache is not None,
    )
    nonce = sig.params.get("nonce")
    if "content-digest" in sig.components:
        _verify_content_digest(all_headers, body)
    jwk, alg = _resolve_verification_key(keys, sig.params)
    if not isinstance(signature, bytes):
        raise SignatureError("Signature must be a byte sequence", reason="signature_invalid")
    base = _signature_base(sig, method=method, url=target, headers=all_headers, status=status)
    if not verify_raw(jwk, signature, base, alg=alg):
        raise SignatureError(
            "HTTP message signature verification failed", reason="signature_invalid"
        )
    kid = str(jwk.get("kid", ""))
    if replay_cache is not None and not replay_cache.first_use(
        f"{kid}\x00{nonce}", (max_age or 300) + 60
    ):
        raise SignatureError("Replayed request signature", reason="signature_replayed")
    return kid
