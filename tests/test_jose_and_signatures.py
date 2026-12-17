import base64
import json

import httpx2
import pytest
from joserfc import jwk as joserfc_jwk
from joserfc import jws

from ucp.jose import (
    JOSEError,
    JWSAlgorithm,
    LocalSigner,
    alg_for_jwk,
    b64url_decode,
    b64url_encode,
    find_jwk,
    import_public_jwk,
    jcs,
    jws_header,
    jws_sign,
    jws_verify,
    verify_raw,
)
from ucp.protocol import (
    AgentProfile,
    AllowlistHostPolicy,
    SignatureError,
    UCPError,
    content_digest,
    negotiate_session,
    parse_merchant_profile,
    sign_request,
    verify_request,
)
from ucp.server import MokaReplayCache
from ucp.transports import RESTTransport

AP2_EXTENSION = "dev.ucp.common.payment.ap2_mandate"


@pytest.mark.parametrize("alg", ["ES256", "ES384", "ES512", "Ed25519"])
async def test_signing_keys_round_trip_all_algorithms(alg: JWSAlgorithm) -> None:
    key = LocalSigner.generate(alg, kid="k1")
    assert key.alg == alg
    jwk = key.public_jwk()
    assert "d" not in jwk
    assert alg_for_jwk(jwk) == alg
    token = await jws_sign(b'{"a":1}', signer=key, header={"typ": "JWT"})
    decoded = jws_verify(token, jwk)
    assert decoded.header == {"typ": "JWT", "alg": alg, "kid": "k1"}
    assert decoded.payload == b'{"a":1}'
    assert verify_raw(jwk, await key.sign(b"data"), b"data")

    reloaded = LocalSigner.from_pem(key.to_pem().decode(), kid="k1")
    assert reloaded.public_jwk() == jwk


async def test_legacy_eddsa_header_is_accepted_for_ed25519_keys() -> None:
    key = LocalSigner.generate("Ed25519", kid="e")
    with pytest.warns(Warning):
        legacy = jws.serialize_compact(
            {"alg": "EdDSA", "kid": "e"}, b"{}", key.key, algorithms=["EdDSA"]
        )
    with pytest.warns(Warning):
        assert jws_verify(legacy, key.public_jwk()).header["alg"] == "EdDSA"
    assert verify_raw(key.public_jwk(), await key.sign(b"m"), b"m", alg="EdDSA")


async def test_jose_error_paths() -> None:
    key = LocalSigner.generate(kid="k1")
    jwk = key.public_jwk()
    other = LocalSigner.generate(kid="k2").public_jwk()
    token = await jws_sign(b"{}", signer=key)
    detached = await jws_sign(b"{}", signer=key, detached=True)

    with pytest.raises(JOSEError, match="base64url"):
        b64url_decode("ab==")
    with pytest.raises(JOSEError, match="base64url"):
        b64url_decode("a*b")
    with pytest.raises(JOSEError, match="Malformed JWS"):
        jws_header("a.b")
    assert jws_header(detached) == {"alg": "ES256", "kid": "k1"}
    assert jws_verify(detached, jwk, detached_payload=b"{}").payload == b"{}"
    with pytest.raises(JOSEError, match="empty payload"):
        jws_verify(token, jwk, detached_payload=b"{}")
    with pytest.raises(JOSEError, match="verification failed"):
        jws_verify(detached, jwk, detached_payload=b"[]")
    with pytest.raises(JOSEError, match="not allowed"):
        jws_verify(token, jwk, allowed_algs={"Ed25519"})
    with pytest.raises(JOSEError, match="verification failed"):
        jws_verify(token, other)
    with pytest.raises(JOSEError, match="not permitted"):
        jws_verify(token, {**jwk, "use": "enc"})
    with pytest.raises(JOSEError, match="not permitted"):
        jws_verify(token, {**jwk, "key_ops": ["encrypt"]})

    with pytest.raises(JOSEError, match="Forbidden"):
        await jws_sign(b"{}", signer=key, header={"crit": ["typ"], "typ": "JWT"})
    for forbidden in ({"crit": ["typ"]}, {"jku": "https://x"}, {"jwk": jwk}, {"x5u": "https://x"}):
        with pytest.raises(JOSEError, match=r"Forbidden|crit"):
            jws_verify(await forge_jws(key, forbidden), jwk)
    typed = await jws_sign(b"{}", signer=key, header={"typ": "kb+sd-jwt"})
    assert jws_verify(typed, jwk, typ="kb+sd-jwt").header["typ"] == "kb+sd-jwt"
    assert jws_verify(token, jwk, typ=("JWT", None)).payload == b"{}"
    for wrong in ("JWT", ("dc+sd-jwt",)):
        with pytest.raises(JOSEError, match="Unexpected JWS typ"):
            jws_verify(typed, jwk, typ=wrong)

    with pytest.raises(JOSEError, match="Unsupported JWK"):
        alg_for_jwk({"kty": "RSA"})
    with pytest.raises(JOSEError, match="Unsupported JWK"):
        alg_for_jwk({"kty": "EC", "crv": "Ed25519"})
    with pytest.raises(JOSEError, match="conflicts"):
        alg_for_jwk({**jwk, "alg": "ES384"})
    with pytest.raises(JOSEError, match="Invalid JWK"):
        import_public_jwk({**jwk, "y": "AA"})
    with pytest.raises(JOSEError, match="Invalid JWK"):
        import_public_jwk({**jwk, "y": b64url_encode(b"\x01" * 32)})
    assert "d" not in import_public_jwk({**jwk, "d": "secret"}).as_dict(private=False)

    sig = await key.sign(b"data")
    assert not verify_raw({"kty": "RSA"}, sig, b"data")
    assert not verify_raw(jwk, sig, b"data", alg="ES384")
    assert not verify_raw(jwk, sig, b"data", allowed_algs={"Ed25519"})
    assert not verify_raw({**jwk, "use": "enc"}, sig, b"data")
    assert not verify_raw({**jwk, "key_ops": ["encrypt"]}, sig, b"data")
    assert not verify_raw(jwk, sig[:-1], b"data")
    assert not verify_raw(jwk, sig, b"other")

    rsa_pem = joserfc_jwk.RSAKey.generate_key(2048).as_pem(private=True)
    with pytest.raises(JOSEError, match="PEM key"):
        LocalSigner.from_pem(rsa_pem, kid="r")
    with pytest.raises(JOSEError, match="PEM key"):
        LocalSigner.from_pem("not a pem", kid="r")

    assert find_jwk([jwk], None) == jwk
    assert find_jwk([jwk], "") is None
    assert find_jwk([jwk, other], None) is None
    assert find_jwk([jwk, other], "k2") == other


def test_jcs_rfc8785_vectors() -> None:
    assert jcs({"b": 2, "a": 1, "c": {"z": None, "y": [True, False]}}) == (
        b'{"a":1,"b":2,"c":{"y":[true,false],"z":null}}'
    )
    numbers = [0.0, -0.0, 1e21, 1e-7, 0.000001, 123.456, -1.5, 1e20, 5e-324]
    assert jcs(numbers) == b"[0,0,1e+21,1e-7,0.000001,123.456,-1.5,100000000000000000000,5e-324]"
    assert (
        jcs({chr(0xFB33): 2, chr(0x1F600): 1})
        == f'{{"{chr(0x1F600)}":1,"{chr(0xFB33)}":2}}'.encode()
    )
    with pytest.raises(JOSEError, match="canonicalize"):
        jcs(float("nan"))
    with pytest.raises(JOSEError, match="canonicalize"):
        jcs(2**60)


async def test_rfc9421_request_signing_and_verification() -> None:
    """Checks, in order:

    - SEC-17: with a replay cache the nonce is mandatory and single-use (only once verified).
    - SEC-03: an empty body is still a body: its digest is signed and verified.
    """
    key = LocalSigner.generate(kid="platform-2026")
    body = b'{"query":"shoe"}'
    url = "https://shop.example:8443/ucp/catalog/search?lang=en"
    headers = {
        "Content-Type": "application/json",
        "UCP-Agent": 'profile="https://agent.example/.well-known/ucp"',
        "Idempotency-Key": "k-1",
    }
    nonce = "n" * 22
    added = await sign_request(
        method="post", url=url, headers=headers, body=body, signer=key, created=1, nonce=nonce
    )
    assert added["Content-Digest"] == content_digest(body)
    assert added["Signature-Input"] == (
        'sig1=("@method" "@authority" "@path" "@query" "ucp-agent" "idempotency-key" '
        f'"content-digest" "content-type");created=1;keyid="platform-2026";nonce="{nonce}"'
    )
    signed = {**headers, **added}
    assert (
        verify_request(
            method="POST", url=url, headers=signed, body=body, now=1, keys=[key.public_jwk()]
        )
        == "platform-2026"
    )

    def fails(reason: str, **overrides: object) -> None:
        kwargs: dict = {
            "method": "POST",
            "url": url,
            "headers": signed,
            "now": 1,
            "body": body,
            "keys": [key.public_jwk()],
        }
        kwargs.update(overrides)
        with pytest.raises(SignatureError) as exc_info:
            verify_request(**kwargs)
        assert exc_info.value.reason == reason

    fails("signature_missing", headers=headers)
    fails("signature_missing", headers={**signed, "Signature": "other=:AA:"})
    fails("signature_invalid", headers={**signed, "Signature-Input": "sig1=bad"})
    fails("coverage_insufficient", required_components=["@method", "@target-uri"])
    fails("digest_mismatch", body=b"{}")
    fails("key_not_found", keys=[])
    fails("algorithm_unsupported", keys=[{"kty": "RSA", "kid": "platform-2026"}])
    fails(
        "algorithm_unsupported",
        headers={**signed, "Signature-Input": added["Signature-Input"] + ';alg="rsa-v1_5-sha256"'},
    )
    fails("signature_invalid", headers={**signed, "Signature": "sig1=AA"})
    fails("signature_invalid", headers={**signed, "Signature": "sig1=:!!:"})
    fails("signature_invalid", headers={**signed, "Idempotency-Key": "k-2"})
    fails("signature_invalid", method="PUT")

    fails("signature_invalid", headers={k: v for k, v in signed.items() if k != "Idempotency-Key"})

    cache = MokaReplayCache()
    fails("signature_invalid", replay_cache=cache, headers={**signed, "Signature": "sig1=:AA==:"})
    assert verify_request(
        method="POST",
        url=url,
        headers=signed,
        body=body,
        now=1,
        keys=[key.public_jwk()],
        replay_cache=cache,
    )
    fails("signature_replayed", replay_cache=cache)
    no_nonce = {
        **headers,
        **await sign_request(
            method="POST", url=url, headers=headers, body=body, signer=key, created=1, nonce=None
        ),
    }
    assert "nonce" not in no_nonce["Signature-Input"]
    fails("signature_invalid", replay_cache=MokaReplayCache(), headers=no_nonce)
    with pytest.raises(ValueError, match="TTL"):
        MokaReplayCache(ttl_seconds=10).first_use("k", 60)

    empty = await sign_request(method="POST", url=url, headers=headers, body=b"", signer=key)
    assert empty["Content-Digest"] == content_digest(b"")
    assert '"content-digest"' in empty["Signature-Input"]
    fails("digest_mismatch", headers={**headers, **empty}, body=b"{}", now=None)
    with pytest.raises(SignatureError, match="responses"):
        await sign_request(
            method="GET",
            url="https://s.example/x",
            headers={},
            body=None,
            signer=key,
            components=["@status"],
        )
    with pytest.raises(SignatureError, match="Unsupported derived"):
        await sign_request(
            method="GET",
            url="https://s.example/",
            headers={},
            body=None,
            signer=key,
            components=["@target-uri"],
        )
    resp_sig = {
        "Signature-Input": 'sig1=("@status");keyid="platform-2026"',
    }
    base = b'"@status": 200\n"@signature-params": ("@status");keyid="platform-2026"'
    resp_sig["Signature"] = f"sig1=:{base64.b64encode(await key.sign(base)).decode()}:"
    assert verify_request(
        method="GET",
        url="https://s.example/",
        headers=resp_sig,
        body=None,
        keys=[key.public_jwk()],
        required_components=[],
        status=200,
    )

    fails("signature_invalid", headers={**signed, "Signature-Input": 'sig1=("@method";sf)'})
    fails("digest_mismatch", headers={**signed, "Content-Digest": "sha-256=nope"})


async def test_signed_rest_transport_requests() -> None:
    key = LocalSigner.generate(kid="agent-key")
    seen: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        seen.append(request)
        verify_request(
            method=request.method, url=request.url, headers=request.headers,
            body=request.content or None, keys=[key.public_jwk()],
        )  # fmt: skip
        if request.url.path.endswith("/complete"):
            return httpx2.Response(
                422,
                json={
                    "messages": [{"type": "error", "code": "version_unsupported", "content": "no"}]
                },
            )
        if request.url.raw_path.endswith(b"/orders/o%201"):
            return httpx2.Response(200, text="not json")
        return httpx2.Response(200, json={"id": "x"})

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler)) as http:
        rest = RESTTransport(http, signer=key, max_retries=0)
        await rest.invoke(
            endpoint="https://s.example/ucp/",
            operation="get_checkout",
            payload={"id": "c 1"},
            agent_profile_url="https://a",
        )
        await rest.invoke(
            endpoint="https://s.example/ucp",
            operation="lookup_catalog",
            payload={"catalog": {"ids": ["p1"]}},
            agent_profile_url="https://a",
        )
        with pytest.raises(UCPError) as exc_info:
            await rest.invoke(
                endpoint="https://s.example/ucp",
                operation="complete_checkout",
                payload={"id": "c1", "checkout": {}},
                agent_profile_url="https://a",
            )
        assert exc_info.value.code == 422
        assert exc_info.value.reason == "version_unsupported"
        with pytest.raises(UCPError, match="non-JSON"):
            await rest.invoke(
                endpoint="https://s.example/ucp",
                operation="get_order",
                payload={"id": "o 1"},
                agent_profile_url="https://a",
            )

    assert seen[0].url.raw_path == b"/ucp/checkout-sessions/c%201"
    assert "Idempotency-Key" not in seen[0].headers
    assert seen[1].method == "POST" and json.loads(seen[1].content) == {"ids": ["p1"]}
    assert seen[1].headers["Idempotency-Key"]


def _profile(services: list[dict], capabilities: dict) -> dict:
    return {
        "ucp": {
            "version": "2026-08-25",
            "services": {"dev.ucp.shopping": services},
            "capabilities": capabilities,
            "payment_handlers": {},
        }
    }


def test_negotiation_versions_and_extension_pruning() -> None:
    policy = AllowlistHostPolicy(["shop.example"])
    agent = AgentProfile(profile_url="https://agent.example/.well-known/ucp")
    mcp = {"transport": "mcp", "endpoint": "https://shop.example/mcp"}
    rest = {"transport": "rest", "endpoint": "https://shop.example/rest"}

    merchant = parse_merchant_profile(
        _profile(
            [
                {**mcp, "version": "2025-01-01"},
                {**rest, "version": "2026-01-11"},
                {**rest, "version": "2026-08-25"},
            ],
            {
                "dev.ucp.shopping.catalog": [{"version": "2026-08-25"}],
                AP2_EXTENSION: [{"version": "2026-08-25", "extends": "dev.ucp.shopping.checkout"}],
                "dev.ucp.shopping.order": [{"version": "2026-08-25", "extends": [AP2_EXTENSION]}],
            },
        ),
        merchant_host="shop.example",
        policy=policy,
    )
    session = negotiate_session(agent, merchant)
    assert session.binding.transport == "rest"
    assert session.version == "2026-08-25"
    assert dict(session.capabilities) == {"dev.ucp.shopping.catalog": "2026-08-25"}
    assert session.supports(AP2_EXTENSION) is False

    old_only = parse_merchant_profile(
        _profile([{**mcp, "version": "2025-01-01"}], {}),
        merchant_host="shop.example",
        policy=policy,
    )
    with pytest.raises(UCPError) as exc_info:
        negotiate_session(agent, old_only)
    assert exc_info.value.reason == "version_unsupported"


async def forge_jws(key, header: dict, payload: bytes = b"{}") -> str:
    """Sign an arbitrary protected header (bypassing jws_sign's header policy)."""
    from ucp.jose import b64url_encode, json_compact

    h = b64url_encode(json_compact({**header, "alg": key.alg, "kid": key.kid}))
    p = b64url_encode(payload)
    return f"{h}.{p}.{b64url_encode(await key.sign(f'{h}.{p}'.encode()))}"
